# keyproxy

A per-seat reverse proxy that injects the key, so model API keys never live in a seat. It uses only the stdlib.

```
harness in seat  --plain HTTP-->  keyproxy (this seat's route table + key files)  --HTTPS-->  openrouter.ai
baseURL http://127.0.0.1:9081/openrouter/v1             adds Authorization: Bearer <key>
```

A CONNECT proxy can't add a header inside TLS. So the seat talks plain HTTP to keyproxy, and keyproxy opens its own
verified HTTPS connection upstream.

Run it with `python -m keyproxy.server --config /etc/office/keyproxy/<seat>.toml`. The config shape is in
`example.toml`, with the full set of keys in the `server.py` docstring. Use one instance and one config per seat:
the route table and the keys belong to that seat.

## What the code enforces (each one has a test in `tests/test_keyproxy.py`)

The config decides policy: which routes, which upstreams, which keys and which header to use. The code enforces
only these invariants, and on any doubt it refuses.

- **Routes.**
  - The first path segment must equal a route name exactly. Anything else gets a 404, and nothing reaches upstream.
  - Route names must match `^[a-z0-9][a-z0-9_-]{0,63}$`, which is checked when the config loads.
  - The proxy refuses absolute-form targets, `CONNECT`, `OPTIONS *` and `TRACE`.
- **Paths.** The proxy answers 400 to:
  - `.`, `..` or `//` segments;
  - a backslash, NUL or control character;
  - a `.` or `..` segment carrying path parameters (`..;`, `.;x`);
  - an encoded `.`, `/`, `\` or NUL (`%2e`, `%2f`, `%5c`, `%00`, any case), whether raw or after one decode.

  It checks the raw request-line target, because `http.server` rewrites a leading `//`.
- **Upstreams** must be `https://host[:port][/path]`, with no userinfo, query or encoded or dotted path. Plain HTTP
  is allowed only for a loopback upstream through `load_config(..., insecure_loopback_upstream=True)`, a
  constructor argument the tests use. No config key or CLI flag turns it on.
- **Keys.**
  - A key file is opened with `O_NOFOLLOW`. It must be a regular file owned by the proxy's user, mode `0600` or
    stricter (opened non-blocking, so a FIFO is refused rather than hanging), and hold one token of `[A-Za-z0-9._~+/=:-]` (one trailing newline is allowed). A key with CR/LF can't
    become a header.
  - The proxy checks this at startup, when it refuses to start, and again on every request, when it answers 503.
    Rotating a key needs no restart.
- **Headers.** The proxy rebuilds the header list instead of copying it.
  - It drops every `Authorization`, `Proxy-Authorization`, `x-api-key`, `api-key`, `Cookie` and the route's own key
    header the seat sent, in any case and including duplicates.
  - It also drops `Host`, `Content-Length`, `Expect`, hop-by-hop headers and any header named in `Connection`.
  - Then it sets `Host` to the upstream and adds `<header>: [<scheme> ]<key>`. The default is
    `Authorization: Bearer`.
  - A header with a control character or a non-token name gets a 400. That includes bare CR, NUL and obs-fold
    continuations.
  - It drops `Set-Cookie` from upstream answers.
- **Bodies.** The proxy accepts Content-Length bodies only, up to `max_body_bytes`, which defaults to 32 MiB.
  Any request `Transfer-Encoding` (chunked or not, first or later) gets a 411, and a Content-Length that isn't
  plain ASCII digits gets a 400. Model API clients send JSON with a length.
- **Streaming.** It copies the answer with `read1` and a flush per chunk, so each SSE event goes through as it
  arrives. The response is close-delimited unless upstream sent a Content-Length.
- **Logs.** It writes one line per request: seat, method, route name, status and ms. It never logs keys, headers,
  paths, queries or bodies. On an error it logs only the exception class name, because `http.client` messages can
  echo header values. The default `http.server` access and error lines, and its traceback printer, are turned off.

## What it does not do

- It does not rewrite request bodies. Routing preferences in the body come from the seat, so the seat can change
  them. Enforcement lives on the key, in OpenRouter guardrails (below).
- It does not authenticate the seat. Anything that can reach the listen address spends that seat's key. Bind it
  where only that seat can connect.
- It does not follow redirects. A 3xx goes back to the seat, which would follow it without the key.

## Deployment notes (not done here; outside this component)

- Inside a seat container, `127.0.0.1` is the seat itself. The proxy must share the seat's network namespace as a
  pod sidecar, with its own read-only mount for the key files. Otherwise the baseURL has to name the proxy's
  address on `office-seats`.
- The seat units set `HTTP_PROXY=http://office-egress:8888`, so a plain-HTTP baseURL is sent to tinyproxy unless
  the proxy's host is in `NO_PROXY`. That host is `127.0.0.1` for a sidecar.
- A sidecar has no direct egress. Set `upstream_proxy = "http://office-egress:8888"` and allow `^openrouter\.ai$`
  in the egress list. That puts the host on the seat's allow-list too, which is harmless without a key but should
  be noted. A proxy on the gate host can go direct.
- The seat env must not carry `OPENROUTER_API_KEY`. The opencode config puts a placeholder in its place.

## OpenRouter: guardrails on the key, routing in the request

Sources: openrouter.ai/docs/guides/features/guardrails and openrouter.ai/docs/features/provider-routing, read on
21 Dec 2026 through a summarising fetch rather than verbatim. Re-check both pages before relying on them.

### Per-key guardrails (the real enforcement)

Give each seat its own OpenRouter key and assign it a guardrail. A route forwards every path under its base URL,
not just completions, so use an ordinary inference key covered by a guardrail. Never use a provisioning or
management key. A guardrail can set:

- **Allowed models** and **allowed providers.** An empty list allows everything, so always fill both.
- **Data policy and ZDR.** Zero Data Retention is enforced per model group (Anthropic, OpenAI, Google, all others),
  along with the safety-retention settings. Data regions and content filters are also available.
- **Budget.** A USD spending cap that resets daily, weekly or monthly. Requests are rejected once it is reached. The
  key's own credit limit still applies, and the lower limit wins.

A guardrail enforces nothing until it is assigned. A key or a member can have only one guardrail assigned directly.

**The layers intersect, and the stricter rule always wins:**

1. Account-wide privacy and provider settings (Settings > Privacy) always apply.
2. Each workspace has a default guardrail for all of its traffic.
3. A member guardrail is the baseline for every key that member owns.
4. The key's own guardrail sits on top.

How the layers combine:

- Model and provider allow-lists are intersected: only what every layer allows is reachable.
- ZDR is OR'd per model group: if any layer requires it, it applies.
- Data regions are intersected.
- Budgets are checked independently, per key and per user, not pooled across everyone sharing a guardrail.

The practical rule: change the account or workspace settings and every seat's effective policy changes too. When
something is refused, check every layer.

### Per-request routing (the `provider` object in the request body)

| Field | Meaning |
|---|---|
| `order: [slugs]` | providers to try, in order |
| `allow_fallbacks: bool` | default `true`; `false` means fail rather than use a provider outside `order` |
| `data_collection: "allow" \| "deny"` | default `allow`; `deny` routes only to providers that don't collect data (also an account-wide setting) |
| `zdr: bool` | `true` routes only to ZDR endpoints. It is OR'd with account and guardrail ZDR: it can turn ZDR on, never off |
| `only` / `ignore: [slugs]` | an account-wide allow-list is a ceiling and `only` narrows within it (a 404 if nothing is left); `ignore` merges with the account's ignore list |
| `require_parameters`, `sort`, `max_price`, `quantizations`, ... | see the page |

Example of a seat request that wants ZDR, no data collection and a pinned provider order:

```json
{"model": "...", "messages": [...],
 "provider": {"order": ["<slug-a>", "<slug-b>"], "allow_fallbacks": false, "data_collection": "deny", "zdr": true}}
```

These fields come from the seat's harness. They can only narrow what the key's guardrail and the account allow,
because the account and guardrail settings act as ceilings. So they are hygiene, not a wall. If the harness can't
set them, nothing is lost as long as the guardrail already requires ZDR and lists the providers. Whether opencode
can add them per model is [A]: see `launchers/opencode/README.md`.
