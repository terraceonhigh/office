# Office v1: build spec

Status: spec, 21 Dec 2026. Source of scope: `docs/V1-SCOPE.md` (what we build) and `docs/DESIGN.md`
(why). This file is the contract each component is built and tested against. `[A]` marks anything
assumed and not verified; everything else was checked against upstream source or docs on 21 Dec 2026.

The tests in `tests/` encode the invariants in section 7 and the runner and keyproxy rules in sections
9 and 10. All of them pass (635 on 21 Dec 2026; 11 opt-in live tests skipped by default). A component is done when its pytest command (section 8)
passes.

## 0. What was verified

### 0.1 agentgateway: how the plugin hooks in

Checked against `github.com/agentgateway/agentgateway` main at `a0979709` (20 Dec 2026) and the
v1.8.1 release tag (1 Dec 2026). The same CEL fields, `mcpGuardrails` schema and `ext_mcp.proto`
are present at v1.8.1.

agentgateway has four relevant hooks. The plugin uses **`mcpGuardrails` with `kind: remote`**,
whose wire protocol is `ExtMcp`:

| Hook | Sees arguments? | Verdict |
|---|---|---|
| `mcpAuthorization` (CEL rules) | **No.** The docs say: "`mcp.tool.arguments` is not set when `mcpAuthorization` rules run". It does see `jwt.*`, `mcp.tool.name` and `mcp.tool.target`, and **denied tools are removed from `tools/list`**. | Use it for per-seat tool allow-lists. It is the first layer and the one that hides tools. |
| `extAuthz` (HTTP or gRPC, under `mcp.policies`) | Not documented. Source: `MCPInfo::from_request` (`crates/agentgateway/src/proxy/httpproxy.rs:155`, `mcp/mod.rs:711`) captures arguments for HTTP-layer policies, but that is a code path, not a contract. [A] | Not used. Its default callout timeout is 2 s (`http/ext_authz.rs:577`). It only fires when `mcp.tool` resolves, so a name that fails to resolve would skip it. |
| `mcpGuardrails` `kind: expression` (CEL on `mcp.params`) | Yes. | Not used for policy: it has no state, so it can't do caps or approvals. v1 config forbids `transform` processors, so nothing rewrites a call after the gate has hashed it. |
| **`mcpGuardrails` `kind: remote` → `ExtMcp` gRPC** | **Yes: raw JSON-RPC `params` bytes**, exactly what is forwarded upstream. | **Used.** |

What `ExtMcp` gives the plugin (`crates/protos/proto/ext_mcp.proto`,
`crates/agentgateway/src/mcp/guardrails/{client.rs,mod.rs,phase.rs}`):

- `CheckRequest(McpRequest)`. Fields:
  - `service_names`: exactly one entry for `tools/call`;
  - `method`;
  - `mcp_request`: raw `params` JSON, i.e. `{name, arguments, _meta}`;
  - `metadata_context`: a Struct whose fields are **CEL expressions set in the gateway config**, evaluated per request, e.g. `actor: jwt.sub`;
  - `headers`: filtered.
- Returns one of:
  - `Pass`;
  - `mutated`;
  - `AuthorizationError{code, reason, mcp_error}`. The proto calls `mcp_error` "an explicit JSON-RPC error payload", but **live on v1.8.1** (and in its source, `guardrails/client.rs` `translate_error` plus `mcp/mod.rs` `jsonrpc_error_body`) it behaves like this for `tools/call`: code `PERMISSION_DENIED`, `RESOURCE_EXHAUSTED` or `INVALID` becomes a `CallToolResult` with `isError` and the reason as its only text, and `mcp_error` is dropped. Only code `UNKNOWN` comes back as a JSON-RPC error: `{code: -32603, message: reason, data: <mcp_error JSON>}`. The gate therefore answers every non-allow verdict with `UNKNOWN` and puts the data object itself in `mcp_error` (section 3.6).
- `CheckResponse(McpResponse)`, run on responses for the methods configured. `"*/list": response` is a supported pattern (a unit test in `guardrails/mod.rs`), so the plugin *could* filter `tools/list` results. v1 doesn't configure it (section 3.6).
- **The tool name is the resolved upstream name.** `session.rs` sets `ctr.params.name = tn` before `authorize_with_ctx`. So the gate sees `(service_names[0], upstream_tool_name)`, not the multiplexed name the seat typed.
- **`failureMode` defaults to `failClosed`** (`guardrails/mod.rs`, `enum FailureMode`, `#[default] FailClosed`). We still set it explicitly, and `deploy/check_config.py` requires it.
- **A metadata CEL expression that fails is skipped, not fatal** (`client.rs` `build_metadata`, logged at debug level). The gate must therefore treat a missing `actor` as deny.
- **The default timeout is 10 s** (`client.rs` `with_default_timeout`). Overriding it through `processors[].policies.http.requestTimeout` is [A]. The design doesn't depend on it, because the gate never holds a call (next point).
- **Transport is gRPC only.** The processor schema has `host`/`service`/`backend` and no `protocol.http`. So the plugin's adapter needs `grpcio` (Apache-2.0) and `protobuf` (BSD-3-Clause). Both are confined to `gate/extmcp_server.py`; the decision core is stdlib.
- `mutated` on a request is **not** re-checked by gateway RBAC (comment in the proto). The gate therefore never returns `mutated` for `tools/call`; it returns only `Pass` or `Error`. On a `tools/list` response it may return a filtered list.

**Can the plugin hold a call while a human decides? No, not safely.** The gateway callout times
out at 10 s, and harness MCP clients have their own per-call timeouts. So the design is
**deny-pending plus client retry**:

1. The gate records a pending approval.
2. It answers immediately with an `AuthorizationError` (code `UNKNOWN`, reason `approval pending`) carrying
   `mcp_error = {status: "pending", gate_code: -32001, approval_id, request_hash, expires_at}`. The seat receives
   the JSON-RPC error `{code: -32603, message: "approval pending", data: <that object>}` (verified live, v1.8.1).
3. The `office` CLI inside the seat sees `status: pending`. It waits and re-submits the **identical**
   call within the timeout the model set for its `office.bash` command.
4. When the hash matches an approved, unexpired, unconsumed approval, the gate consumes it and
   returns `Pass`. This happens atomically, in the same transaction as the audit row.

The "hold" is therefore the client blocking, never an open gateway connection. This also keeps
Phase 0's outage rule ("Seats say so and don't hang"). Checked end to end against the v1.8.1 binary in
`tests/test_live_agentgateway.py` (opt-in: `OFFICE_SMOKE=1`, `OFFICE_AGENTGATEWAY_BIN`).

**Also seen in the live smoke (v1.8.1, git b22a72a):**
- **Guardrails run before `mcpAuthorization`** (`mcp/session.rs`: "run guardrails before other policies"). A seat
  that calls a hidden tool by name reaches the gate first; the gate denies it (default deny) and audits the attempt.
  With no guardrail, `mcpAuthorization` alone answers `-32602 unknown resource`. Hiding in `tools/list` works.
- The gate sees the resolved upstream name and `service_names = [target]` under `prefixMode: always`; the exposed
  name is `<target>_<tool>`.
- agentgateway adds `"_meta": {}` to the params it forwards upstream; the gate accepts an empty `_meta`.
- Gate down: `{code: -32603, message: "guardrail check failed"}` with no data; `office` exits 2 (denied), and nothing
  reaches upstream.
- `mcp.port` is deprecated and listens on every interface. Use `gateways.<name>.{port, bindAddress}` with
  `mcp.gateways`. The stats (15020) and readiness (15021) listeners bind `[::]` unless `config.statsAddr` /
  `config.readinessAddr` are set; `deploy.check_config` requires all three management addresses to be loopback,
  `unix:` or `off`.
- With a writable config file and no session key, agentgateway generates `config.session.key` and **rewrites the
  config file** (as YAML) to store it. Mount the config read-only and pass `SESSION_KEY` (64 hex chars) in the
  environment from a secret file.
- The default `jwtAuth` JWKS is read from the file at start; a JWT signed by another key gets HTTP 401, and nothing
  reaches the gate.

**Licence and size:**
- agentgateway is **Apache-2.0**. It runs unmodified as a separate binary or container and is not vendored.
- The release binary is `agentgateway-linux-amd64` v1.8.1, **100,952,616 bytes** (about 101 MB); `linux-arm64` is 92,431,200 bytes (GitHub release API, 21 Dec 2026).
- We vendor only `ext_mcp.proto` (Apache-2.0). Its licence text and attribution go in `gate/_vendor/agentgateway/` and THIRD_PARTY.md.

Doc URLs:
- https://agentgateway.dev/docs/standalone/latest/documentation/configuration/security/authorization/mcp-authz/
  (tools/list filtering; arguments not available in `mcpAuthorization`)
- https://github.com/agentgateway/agentgateway/blob/v1.8.1/crates/protos/proto/ext_mcp.proto
- https://github.com/agentgateway/agentgateway/blob/v1.8.1/schema/config.md (`mcp.policies.mcpGuardrails.*`)
- https://github.com/agentgateway/agentgateway/blob/v1.8.1/schema/cel.md (`mcp.tool.arguments`, `mcp.params`, `jwt.*`)
- https://github.com/agentgateway/agentgateway/tree/main/examples/mcp-guardrails/expression (processor syntax)

**Fallback, if a smoke test shows `ExtMcp` unusable:** put the same `gate.core` behind a small
streamable-HTTP MCP proxy between agentgateway and the tool servers. agentgateway keeps JWT and
tool hiding; the proxy reads `actor` from a header that agentgateway sets from `jwt.sub`, and
strips any client copy of it. No other component changes. This is not built in v1.

### 0.2 FreeHand: what office.bash vendors

Source: `github.com/microsoft/FreeHand` at `6c7f58f` (20 Dec 2026). MIT, © Microsoft Corporation.
Read-only clone in `.cache/freehand`.

- The bash tool is `Agent.tool_bash` in `src/freehand/runtime/agent.py` (lines 1589-1669), plus:
  - `_tool_specs` (308-332);
  - the `timeout_s` validation in `invalid_arguments` (384-397) and `tool_bash`: an integer from 1 to 86400 s, default `bash_timeout_s` = 120;
  - `truncate_middle` (550-557, default 40,000 chars, full output kept on disk).
- How it works: `Popen([bash, "-lc", cmd], cwd=workdir, stdout=file, stderr=STDOUT, stdin=DEVNULL, start_new_session=True, env=filtered)`. The whole process group gets `SIGKILL` on timeout. Output goes to a file; at most 4 MB is read back (2 MB head and 2 MB tail). The result ends in `[exit N, Ds]` or `[killed after Ts timeout]`.
- **Detach is not a mechanism.** The tool description tells the model: "For a job that should keep running, start it detached and log to a file: `nohup CMD > LOG 2>&1 &` then read LOG later." That works because the command returns once bash exits; only a timeout triggers `killpg`. We keep exactly this. A jobs API would be YAGNI.
- Whole files vendored unchanged: `src/freehand/runtime/shellenv.py` (env filter, 43 lines) and `src/freehand/safepath.py` (`check_within`, path confinement without following links).
- **Not vendored:**
  - the rest of `agent.py`: the model loop, prompt-cache keepalive in `_wait_command`/`_refresh_cache`, `tools_gate` snapshot wait, pre/post bash hooks, cancel lock, journal, meter;
  - `providers.py`, `auth.py` and everything else.
- **Optionally vendored, trimmed:** the `Http` and `Client` classes of `src/freehand/mcp.py` (stdlib streamable-HTTP MCP client), for the `office` CLI. Drop the `auth.home()` socket daemon and the `freehand.__version__` import.
- Every vendored file keeps its header and gets a `# Vendored from microsoft/FreeHand@6c7f58f, MIT` line. `office_bash/_vendor/freehand/LICENSE` is a copy of upstream LICENSE.

## 1. Components

| Dir | Builds | New code |
|---|---|---|
| `office_bash/` | stdio MCP server exposing one tool `bash`; the `office` CLI (MCP client to the gateway) | about 300 lines plus vendored code |
| `gate/` | policy, approvals, caps, audit (`gate.core`, stdlib); the `ExtMcp` gRPC adapter; approver CLI and webhook | about 500 lines |
| `deploy/` | quadlet template, seat env example, egress proxy config, agentgateway example config, `check_config.py` | config plus about 100 lines |
| `launchers/` | `office-launch` for Claude Code, Codex and opencode, built-in tools off, Office MCP only | shell plus JSON |
| `runner/` | one job per seat over an ordered engine array: load-time checks, outcome classifier tables, cooldown state, failover (section 9) | about 800 lines |
| `keyproxy/` | per-seat reverse proxy that injects a model API key so it never enters the seat (section 10) | about 400 lines |

Python 3.11+ (for `tomllib`). Stdlib everywhere except `gate/extmcp_server.py` (grpcio, protobuf).
Tests use pytest only and make no network calls.

## 2. office.bash (stdio MCP server)

Module `office_bash.runtime`:

```python
class BashError(ValueError): ...           # bad input; nothing was run

@dataclass
class BashResult:
    text: str              # combined stdout+stderr, middle-truncated to max_chars, plus the trailer line
    exit_code: int | None  # None when killed
    killed: bool           # True when the timeout fired
    duration_s: float
    output_path: Path      # full output on disk (under log_dir/outputs/)

def run_bash(command: str, *, seat_root: Path, timeout_s: int | float | str | None = None,
             cwd: str | None = None, log_dir: Path | None = None,
             default_timeout_s: int = 120, max_chars: int = 40000,
             env_policy: dict | None = None) -> BashResult
```

- **Timeout:** `timeout_s` is set by the model per call, defaulting to `default_timeout_s`. It must be an integer from 1 to 86400 (FreeHand's rule); anything else raises `BashError` and nothing runs. When it expires, the whole process group is killed, `killed=True`, and the trailer is `[killed after {t}s timeout]`.
- **Detach:** as in FreeHand, `nohup CMD > LOG 2>&1 &` returns at once and the job survives. The tool description says so, verbatim from FreeHand.
- **cwd confinement:**
  - `seat_root` is resolved with `realpath`. The default cwd is `seat_root/workspace` if it exists, otherwise `seat_root`.
  - A `cwd` argument is resolved relative to `seat_root` and must pass `safepath.check_within(seat_root, path, allow_root=True)` (no `..`, no symlinked directories on the way). Note that `check_within` does not follow the *last* name.
  - In addition, `os.path.realpath(path)` must equal `realpath(seat_root)` or start with `realpath(seat_root) + os.sep`, and it must be an existing directory. This catches a final-component symlink.
  - If any of these checks fails, `BashError` is raised and nothing runs.
  - This is a starting point, not a wall: `cd /` still works inside the command. The container mounts are the wall (section 6).
- **Env:** `shellenv.filter_env(os.environ, policy)`. The default policy is `{"inherit": "all", "ignore_default_excludes": False, "exclude": ["*JWT*", "OFFICE_SEAT_JWT*"]}`, so `*KEY*`, `*SECRET*`, `*TOKEN*` and `*JWT*` are dropped. This prevents accidental exposure only; it is not a boundary.
- **Log:** one JSON line per command, appended to `log_dir/commands.jsonl` with fields `{ts, command, cwd, timeout_s, exit_code, killed, duration_s, output_path}`. `log_dir` defaults to `seat_root/scratch/office-bash`. If the log can't be written, the command still runs and the result says so: the gateway audit is the record of authority, and this log is the record of work.

Module `office_bash.server`: newline-delimited JSON-RPC 2.0 over stdio (MCP stdio transport).

```python
class Server:
    def __init__(self, seat_root: Path, log_dir: Path | None = None, default_timeout_s: int = 120): ...
    def handle(self, message: dict) -> dict | None   # None for notifications
def main() -> int                                   # `python -m office_bash.server --seat-root /seat`
```

- `initialize` returns `protocolVersion` (echoes the client's if it is in `{"2025-06-18", "2025-03-26", "2024-11-05"}`, else `"2025-06-18"`), `capabilities: {tools: {}}` and `serverInfo: {name: "office", version}`.
- `tools/list` returns exactly one tool:

```json
{"name": "bash",
 "description": "Run a bash command (bash -lc) in the seat folder. Returns combined stdout+stderr and the exit code; the process group is killed after timeout_s seconds (default 120). For a job that should keep running, start it detached and log to a file: nohup CMD > LOG 2>&1 &  then read LOG later. `office` on PATH reaches the gateway: office tools; office call TOOL --args JSON [--wait S].",
 "inputSchema": {"type": "object",
   "properties": {"command": {"type": "string"},
                  "timeout_s": {"type": "integer", "minimum": 1, "maximum": 86400,
                                "description": "seconds before the command is killed"},
                  "cwd": {"type": "string", "description": "directory under the seat folder"}},
   "required": ["command"], "additionalProperties": false}}
```

- `tools/call` with `name == "bash"`:
  - returns `{content: [{type: "text", text}], isError: killed or exit_code != 0}`;
  - a `BashError` becomes `isError: true` with the message, and nothing runs;
  - an unknown tool name gets JSON-RPC error `-32602`;
  - an unknown method gets `-32601`.
- `ping` returns `{}`. Commands run one at a time, in order.

`office` CLI (`office_bash/cli.py`, installed as `office` on PATH): a thin MCP streamable-HTTP client
to the gateway.

- Environment:
  - `OFFICE_GATEWAY_URL`;
  - `OFFICE_SEAT_JWT_FILE`, a file holding the seat JWT and readable by the seat user. The JWT is not in the env (see the risks).
- Commands:
  - `office tools [--json]` lists the tools this seat can see.
  - `office call TOOL --args JSON [--wait SECONDS] [--poll SECONDS]` runs `tools/call`. On an error whose `data.status == "pending"` it prints `pending approval <id> (hash <h>)` to stderr. It then re-submits the identical call every `--poll` seconds (default 5) until it is allowed, denied, or `--wait` runs out (default 0, which means don't wait).
- Exit codes:

  | Code | Meaning |
  |---|---|
  | 0 | Result printed |
  | 1 | Tool returned `isError` |
  | 2 | Denied |
  | 3 | Still pending when `--wait` ran out |
  | 4 | Gateway unreachable or bad response |

- Every network call has a 10 s connect timeout and a total of `--wait` + 30 s. It never prompts.
- Testable seam (no network):

  ```python
  def call_until_settled(send: Callable[[str, dict], dict], tool: str, arguments: dict, *,
                         wait_s: float, poll_s: float = 5,
                         sleep: Callable[[float], None] = time.sleep,
                         clock: Callable[[], float] = time.monotonic) -> int
  ```

  - `send(tool, arguments)` returns the JSON-RPC response object (`{"result": ...}` or `{"error": ...}`), or raises when the transport fails.
  - The same `arguments` object is re-sent unchanged, so its canonical bytes are identical each time.
  - Exit codes as above:
    - `error.data.status == "pending"`: wait `poll_s` and retry while `clock() + poll_s <= start + wait_s`; otherwise 3;
    - any other `error`: 2;
    - `result.isError`: 1;
    - `result`: 0;
    - an exception or a malformed reply: 4.
- In the seat image, `office` lives in `/usr/local/bin`. Debian's `/etc/profile` resets `PATH` in `bash -l`, so a venv bin directory would vanish.

`office context` (local: no gateway, no JWT; `office_bash/cli.py` over `runner/context.py`). The seat asks; the
runner acts after the current harness turn ends.

- Commands:
  - `office context list [--json] [--limit N]` reads `scratch/office-context/session.json` (written by the runner)
    and that claude session's transcript. It prints, per turn: the message id, `*` if it is a safe cut point, the role,
    approximate tokens and an 80-character printable preview. With `--json` it prints `{session_id, harness, fill,
    turns, omitted}`. `fill` is `{used_tokens, window_tokens, compaction_point, advise_at, fill}`. `window_tokens` is
    the engine's `context_window` (carried in `session.json`), else `OFFICE_CONTEXT_WINDOW`, else 200000 [A]. It is
    advisory only, so a seat-forged value changes nothing but the display.
  - `office context cut --at ID [--note TEXT]` first checks that `ID` is a safe point of the current session, then
    records the request.
  - `office context compact [--note TEXT]` and `office context reset [--note TEXT]` record the request.
- A request is one file, `scratch/office-context/request.json`:
  `{version: 1, action: cut|compact|reset, at: <lowercase UUID>|null, note, requested_at}`. A later request replaces
  an earlier one. It is written atomically through a directory fd opened component by component with `O_NOFOLLOW`.
- Refusals: anything but a lowercase UUID for `at`, `--at` on reset or compact, a note over 4000 characters (control
  characters and lone surrogates are stripped first), unknown keys, duplicate keys and NaN.
- The runner consumes the request after an ok turn. It removes the file first and applies nothing it could not
  remove. It checks the request again against its own session id (from the harness's `system/init`, never from a seat
  file) and applies at most `--ctx-max-ops` requests per job. A request left over at job start or failover is
  dropped. What each action does is in section 9.
- Exit codes: 0 recorded or listed; 1 not available (no session, not claude, unreadable transcript) or refused, with
  nothing recorded; 64 usage.

## 3. gate: the decision API

Package `gate`; stdlib only in `gate.core`, `gate.policy`, `gate.store`.

### 3.1 Request and decision

```python
@dataclass(frozen=True)
class CallRequest:
    actor: str | None          # verified seat id = jwt.sub, from gateway metadata only
    subject: str | None        # on whose authority: jwt claim `office_subject`; None -> policy.sponsor
    target: str                # service_names[0] (upstream MCP target)
    tool: str                  # upstream tool name (post-resolution)
    arguments: dict            # tools/call params.arguments ({} if absent)
    session_id: str | None = None
    exposed_name: str | None = None   # the name the seat saw, for the approver's view only

@dataclass(frozen=True)
class Decision:
    verdict: str               # "allow" | "deny" | "pending"
    reason: str
    request_hash: str | None
    policy_version: str | None
    approval_id: str | None = None
    audit_id: int | None = None
    @property
    def allowed(self) -> bool: return self.verdict == "allow"

def canonical_json(obj) -> bytes      # json.dumps(obj, sort_keys=True, separators=(",", ":"),
                                      #            ensure_ascii=False, allow_nan=False).encode()
def request_hash(actor, subject, target, tool, arguments) -> str
    # sha256 hex of canonical_json({"actor":..,"subject":..,"target":..,"tool":..,"arguments":..})
```

### 3.2 The Gate

```python
class Gate:
    def __init__(self, policies: PolicySource, store: Store, *,
                 clock: Callable[[], float] = time.time,
                 notify: Callable[[dict], None] | None = None): ...
    def decide(self, req: CallRequest) -> Decision
    def filter_tools(self, actor: str | None, target: str, tools: list[dict]) -> list[dict]
    def approve(self, approval_id: str, approver: str, ttl_s: float | None = None) -> dict
    def reject(self, approval_id: str, approver: str, reason: str = "") -> dict

class PolicySource(Protocol):
    def get(self, actor: str) -> Policy | None    # current policy for that seat, or None
class DirPolicySource:                              # policies/<seat>.toml, read and hashed on EVERY get()
    def __init__(self, directory: Path): ...          #   (files are tiny; no mtime cache, so no missed edits)
                                                      # seat ids must match ^[a-z0-9][a-z0-9-]{0,62}$ (else None)
class StaticPolicySource:                           # tests: mapping seat -> Policy; .set(seat, policy)
    def __init__(self, policies: dict[str, Policy]): ...   # plain class, no __slots__ (tests patch .get)
```

`decide`, in this order. The first failing step decides; **every exception at every step means
deny** with reason `fail-closed: <ExcClass>`.

1. **Actor:** `actor` missing or empty: deny `no actor`.
2. **Policy:** `policies.get(actor)` is None, or `policy.seat != actor`: deny `no policy`.
3. **Subject:** `subject = req.subject or policy.sponsor`. Never read from `arguments`.
4. **Tool rule:**
   - `rule = policy.tool(target, tool)`. If there is no rule, or `rule.mode == "deny"`: deny `tool not allowed`.
   - `arguments` must be a dict; otherwise deny `bad arguments`.
5. **Argument checks:** run `rule.args` (section 3.4). Any failure: deny `argument <name>: <why>`.
6. **Hash and version:** compute `h = request_hash(...)`, and `v = policy.version`.
7. **One transaction** (`BEGIN IMMEDIATE` on the store):
   1. **Caps:** for each cap in `policy.caps` that matches `(target, tool)`, sum the audit rows with `verdict = 'allow'` for this actor (**any session**) inside the cap's window, and add this call's contribution. If that exceeds the cap: deny `cap <name> exceeded`.
   2. **Allow mode:** if `rule.mode == "allow"`, the verdict is allow.
   3. **Gate mode** (`rule.mode == "gate"`). First void every approval for this actor whose `policy_version != v` and whose status is pending or approved (`status = 'void'`). Then look up the approval for `(h, v)` whose status is pending or approved:
      - approved, and `expires_at <= now`: mark it `expired`; deny `approval expired`.
      - approved and unexpired: `UPDATE approvals SET status='consumed', consumed_at=? WHERE approval_id=? AND status='approved'`. It must report **rowcount == 1**, or the verdict is deny `approval already used`. Otherwise the verdict is allow, with `approver` taken from the approval.
      - pending and unexpired: the verdict is pending (same `approval_id`, no new notification).
      - pending and expired: mark it `expired`; create a new pending approval.
      - no approval: insert a pending approval, with `expires_at = now + policy.pending_ttl_s`; the verdict is pending.
   4. **Audit:** append the audit row (section 3.5) for every verdict, inside the same transaction.
   5. **Commit.** If the commit or the audit insert fails, roll back and deny `fail-closed`.
8. **Notify:** after commit, for a *new* pending approval, call `notify(approval_view)`. A notify failure is logged and changes nothing: the approval stays pending.

Denials from steps 1 to 5 are also audited (best effort, own transaction). If that audit write
fails, the verdict is still deny.

`approve(approval_id, approver, ttl_s)`:
- The approval must be `pending` and unexpired, and `approver` must be non-empty and **not equal to the approval's actor** (a seat can't approve itself). Otherwise `ValueError`.
- It then sets `status = 'approved'`, `approver`, `decided_at = now` and `expires_at = now + (ttl_s or policy.approval_ttl_s)`.
- `reject` sets `status = 'rejected'`. A later identical call gets a new pending approval.

`filter_tools(actor, target, tools)` keeps only entries whose `name` has a rule with mode `allow`
or `gate`, or an appealable `deny` (as `cel_rules` does), for `(target, name)`. When the multiplexed name is `<target>_<name>` (verified at integration: agentgateway `mcp/handler.rs` `DELIMITER = "_"`, split on the first `_` in `mcp/mod.rs` `mcp_request_name`; deploy sets `prefixMode: always` and refuses target names containing `_`) the prefix is
stripped before matching. With no actor or no policy it returns `[]`.

### 3.3 Policy file (one per seat), `policies/<seat>.toml`

```toml
seat = "researcher"                  # must equal jwt.sub
sponsor = "alice@example.org"        # accountable human; default subject
approval_ttl_s = 3600                # how long a yes stays valid (default 3600)
pending_ttl_s = 86400                # how long an unanswered request stays open (default 86400)

[[tools]]
target = "chat"
name = "send_message"
mode = "gate"                        # "allow" | "gate" (alias "ask") | "deny"; a tool with no entry is denied
  [tools.args.channel]
  allow = ["#lab", "#ops"]           # value must equal one of these
  [tools.args.text]
  max_len = 4000

[[tools]]
target = "mail"
name = "send"
mode = "gate"
  [tools.args.to]
  allow_pattern = '^[a-z0-9._-]+@example\.org$'   # re.fullmatch; for a list value, every element must match

[[tools]]
target = "pay"
name = "create_payment"
mode = "gate"
  [tools.args.amount]
  type = "number"
  min = 0
  max = 50

[[caps]]
name = "daily-spend"
tools = ["pay.create_payment"]       # "target.tool"; "*" = every tool
sum_arg = "amount"                   # sum this argument over allowed calls
max = 50
window_s = 86400

[[caps]]
name = "chat-rate"
tools = ["chat.send_message"]
count_max = 20                       # count allowed calls
window_s = 3600
```

- `Policy.load(path)` uses `tomllib`, and `version = sha256(file bytes)`. `Policy.from_dict(d)` computes `version = sha256(canonical_json(d))`.
- Validation is strict. Unknown keys, a bad `mode`, a bad regex, or a cap with neither or both of `sum_arg` and `count_max` raise `PolicyError`. The source then treats the seat as having no policy, which means deny.
- Argument constraint keys:

  | Key | Rule |
  |---|---|
  | `allow` | list of exact scalar values; the whole value is compared, so a list or dict value never matches |
  | `allow_pattern` | regex, matched with `re.fullmatch` |
  | `type` | `"string"`, `"number"`, `"integer"`, `"boolean"`; `bool` is not a number |
  | `min`, `max` | numeric bounds |
  | `max_len` | string length |
  | `required` | default `true` |

- If an argument has a constraint and is missing while `required` is true: deny. A string or number that doesn't match: deny.
- `strict_args = true` on a tool denies argument keys that have no constraint.
- `mode = "ask"` is an alias of `"gate"` (the allow / ask / deny lists of section 3.7). `appealable = true` is valid
  only on a deny entry: with a bench (3.7) the seat may petition a court against it. A deny entry without it, and an
  unlisted tool, is absolute.
- The target name `office` is reserved for the seat's channel to the gate (3.7); a policy that names it is invalid.
- A `sum_arg` value that is missing or not a number, on a call the cap covers: deny.
- `tools.args.*` constraints and caps apply to `allow` and `gate` mode alike.
- A seat **can't edit its own policy**: the policy directory is not mounted in any seat (section 6).

### 3.4 Approvals store (SQLite, WAL, `busy_timeout = 2000`)

```sql
CREATE TABLE approvals (
  approval_id     TEXT PRIMARY KEY,          -- uuid4 hex
  request_hash    TEXT NOT NULL,
  policy_version  TEXT NOT NULL,
  actor           TEXT NOT NULL,
  subject         TEXT NOT NULL,
  target          TEXT NOT NULL,
  tool            TEXT NOT NULL,
  exposed_name    TEXT,
  arguments_json  TEXT NOT NULL,             -- canonical_json(arguments)
  status          TEXT NOT NULL CHECK (status IN
                    ('pending','approved','rejected','consumed','expired','void')),
  created_at      REAL NOT NULL,
  expires_at      REAL NOT NULL,             -- pending: answer-by; approved: use-by
  decided_at      REAL,
  approver        TEXT,
  consumed_at     REAL,
  reason          TEXT
);
CREATE UNIQUE INDEX approvals_open ON approvals(request_hash, policy_version)
  WHERE status IN ('pending','approved');
```

`Store` API, which the tests use:

```python
class StoreUnavailable(RuntimeError): ...
class Store:
    def __init__(self, path: Path): ...              # creates schema; raises StoreUnavailable
    def close(self) -> None
    def approval(self, approval_id: str) -> dict | None
    def approvals(self, actor: str | None = None, status: str | None = None) -> list[dict]
    def audit(self, actor: str | None = None) -> list[dict]   # oldest first
    def append_audit(self, row: dict, *, conn=None) -> int    # used by Gate inside its transaction
    def transaction(self) -> ContextManager[sqlite3.Connection]  # BEGIN IMMEDIATE ... COMMIT/ROLLBACK
```

The approvals and audit tables may share one database file. After `close()`, every method raises.
`Gate.decide` turns that into deny.

`Store` must be safe to use from several threads, and from several `Store` objects or processes
on the same file. Use one connection per call, or a lock around one connection opened with
`check_same_thread=False`. The consume step relies on `BEGIN IMMEDIATE` plus the
`rowcount == 1` check.

### 3.5 Audit record (`audit` table; also emitted as one JSON line to stderr for OTel/syslog)

```sql
CREATE TABLE audit (
  audit_id        INTEGER PRIMARY KEY AUTOINCREMENT,
  ts              REAL NOT NULL,
  actor           TEXT,          -- which seat (jwt.sub); NULL only on "no actor" denials
  subject         TEXT,          -- on whose authority (jwt office_subject, else policy sponsor)
  approver        TEXT,          -- who said yes, for calls allowed by an approval; else NULL
  session_id      TEXT,
  target          TEXT,
  tool            TEXT,
  exposed_name    TEXT,
  arguments_json  TEXT,          -- canonical JSON
  request_hash    TEXT,
  policy_version  TEXT,
  verdict         TEXT NOT NULL CHECK (verdict IN ('allow','deny','pending')),
  reason          TEXT NOT NULL,
  approval_id     TEXT,
  cap_amount      REAL           -- this call's contribution to sum caps (NULL if none)
);
CREATE INDEX audit_actor_ts ON audit(actor, ts);
```

The audit table is append-only. The Store exposes no update or delete. Retention and export
belong to the host.

### 3.6 ExtMcp adapter (`gate/extmcp_server.py`, gRPC; not imported by the tests)

- Listens on `127.0.0.1:9070` (or a unix socket); never on a seat-reachable address.
- `CheckRequest`:
  - Only `method == "tools/call"` is decided. `actor = metadata_context["actor"]`, `subject = metadata_context.get("subject")`, `session_id = metadata_context.get("session")`.
  - `len(service_names) != 1`, or `mcp_request` that isn't a JSON object with a string `name`: deny.
  - A method other than `tools/call` (if it is ever configured): `Pass` only for `initialize`, `ping`, `notifications/*` and `*/list`; otherwise deny.
- `CheckResponse` is **not configured in v1**. `mcpAuthorization` hides denied tools natively, and filtering a list depends on the multiplexed-name prefix form (now verified, see 3.2); if that were ever wrong, the seat would see no tools at all. `Gate.filter_tools` exists for the fallback proxy (section 0.1) and for the tests.
- Verdict mapping:

  | Verdict | Response |
  |---|---|
  | allow | `Pass{}` |
  | deny | `AuthorizationError{code: UNKNOWN, reason, mcp_error: {"status": "denied", "gate_code": -32003, "request_hash"}}` |
  | pending | `AuthorizationError{code: UNKNOWN, reason: "approval pending", mcp_error: {"status": "pending", "gate_code": -32001, "approval_id", "request_hash", "expires_at"}}` |
  | cap exceeded | as deny, plus `"cap_exceeded": true` |
  | (any) | deny and pending data also carry `call_id` (the audit row id, which `office petition` cites) and `case_id` (3.7) |
  | `office` target | `AuthorizationError{code: UNKNOWN, reason: "office", mcp_error: {"status": "office", "gate_code": -32010, "ok", "result" or "error"}}`, answered by the gate, never forwarded |

  The code is always `UNKNOWN` because that is the only code agentgateway v1.8.1 returns as a JSON-RPC error with
  `mcp_error` as its `data` (section 0.1); the others become a plain `isError` tool result and lose the data. The
  seat sees `{code: -32603, message: reason, data: mcp_error}`, and `office` reads `data.status`.

- Any exception in the handler returns a deny (fail closed). The gateway's `failClosed` covers the case where the gate is down.
- The proto is vendored at `gate/_vendor/agentgateway/ext_mcp.proto`. Stubs are generated at build time with `grpcio-tools` (Apache-2.0); they are not committed.
- Approver surface:
  - `gate/approve_cli.py`: `office-gate list|show|approve|reject` on the gate host.
  - `notify` = POST JSON to `OFFICE_APPROVAL_WEBHOOK`, with a 5 s timeout. The body is the approval row plus `exposed_name`. Chat adapters consume it. With a bench (3.7) a second body shape is posted too: `{"kind": "case", ...the case row, "notice"}` for every new case (a referred ask, after its approval body; a petition; an appeal). Consumers must tell them apart by `kind`.
  - Approving from chat means the adapter calls the approver CLI or a localhost HTTP endpoint with an approver token. No seat network can reach that endpoint.

### 3.7 Warrants and courts (`gate/bench.py`, `gate/court.py`; stdlib)

Optional: `Gate(..., bench=FileBench(bench_file, key_file))` (env `OFFICE_BENCH_FILE` + `OFFICE_GATE_KEY_FILE` for the
adapter; `--bench`/`--key` for the CLI). Without a bench nothing below applies and 3.2 is unchanged. With one, ask-list
(`gate`) and appealable deny-list calls take the court path; allow-list calls never read the bench. An unreadable
bench file or key, or an unreadable warrant table, makes those calls deny `fail-closed: <Exc>`.

**Defaults.** The default bench is the core court:
- one trial judge: an eligible justice, else (`principal_fallback`, default on) a principal acting alone;
- the three verbs;
- petitions.

Off until configured:
- appeals (`panel_size`, default 0: `appeal` is refused);
- clerks (`clerks`, default 0);
- reports (`reports`, default false: `stats` and `export` are refused);
- tiers, classes and SLAs (none by default: every case has the court's `trial_ttl_s`, and a timeout leaves it
  pending).

**Bench file** (TOML, re-read on every use; example `deploy/bench.example.toml`):
- `[court]`: `trial_ttl_s`, `appeal_ttl_s` (used when a tier has no `sla_s`), `panel_size` (0 or odd), `panel_require_human`,
  `petition_judge_human`, `overturn_deny_human_only`, `agent_precedent`, `petition_min_reason`, `text_max`, `clerks`,
  `max_open_per_seat`, `principal_fallback`, `reports`.
- `[[identities]]`: `id`, `kind` (human | agent; an agent's id is its seat id), `tags` (`role:principal`,
  `role:sysadmin`, `justice:<target glob>`), `lineage` (default the id; the operator's claim [A]), `tier`. An agent
  can't hold a role.
- `[[tiers]]` (lowest first): `name`, `sla_s`, `on_timeout` = pending | escalate | deny.
- `[[classes]]` (first match wins): `name`, `tools` (globs), optional `arg` with `min`/`max` or `values`,
  `trial_tier`, `appeal_tier`, `agents_bind`. An unreadable magnitude takes the most senior class the call could be
  in, with `agents_bind` off. Unmatched calls fall in class `default` (trial: lowest tier; appeal: the next one).
- `[conflicts]`: `seat = [identity ids]` that never sit on that seat's cases.
- The key file: regular, not a link, owned by the gate user, mode 0600 or stricter, at least 32 bytes.

**Warrants** (`warrants` table; `Gate.issue_warrant / revoke_warrant / warrants`):
- Body `{v, warrant_id, grantor, grantee, scope: {tools, args, strict_args}, caps: {count_max, window_s} | null,
  not_before, expires_at, revocable, policy_version, issued_at, note}`, stored as canonical JSON with its sha256 and
  `HMAC-SHA256(key, body)`. Every field used at match time comes from the verified body, never the row.
- Issue: the grantor must be a principal or sysadmin in the bench and not the grantee; the grantee must have a
  policy; the scope must cover at least one of its ask-list tools and never `office`; argument constraints are
  validated by the policy's own `_arg_rule`. An irrevocable warrant needs an expiry, and only a sysadmin can revoke
  it.
- Match (ask-list tools only), for live warrants whose signature, hash, grantee and `policy_version` check out and
  that are inside `not_before`/`expires_at`:
  - the tool must match a glob, and constrained arguments must pass the policy checks: **in**;
  - a glob miss, a clear constraint failure, or an unlisted argument under `strict_args`: **out**;
  - a required constrained argument missing, or a value the constraint can't be evaluated on: **ambiguous**.

  The first warrant (by issue time) that is in and within its own cap allows the call. The audit row carries
  `warrant_id` and `warrant_hash`, `subject` = grantor and `approver` = grantor. An ambiguous match opens a
  `warrant` case.
- Revocation is one transaction and also overrules every precedent bound to the warrant.

**Decision order** for a court-path call, inside the 3.2 transaction (after caps, which still apply):
1. An approved, unexpired approval for `(h, v)`, i.e. one-time leave, is consumed: allow.
2. A live deny-shape precedent: deny (forbid wins).
3. A warrant that is in: allow.
4. A live allow-shape precedent: allow.
5. An open appeal for `(h, v)`: pending. A decided court refusal for `(h, v)`: deny, citing the case. Neither re-rolls
   the judge.
6. An appealable deny entry: deny `deny entry (appealable): ...`.
7. Ask: an open pending stays pending. Otherwise, while the seat has fewer than `max_open_per_seat` open cases, a new
   pending approval and a trial case (`ask`, or `warrant` if a warrant was ambiguous) are opened; the reason stays
   `approval pending`. Past the limit: deny `docket full`.

**Precedent** (`precedents` table): a signed body `{precedent_id, actor, subject, target, tool, policy_version,
warrant_id, warrant_hash, shape: {keys, pinned, varied}, outcome, binding, case_id, created_at, created_by}`.
- It matches when the seat, subject, tool and policy version are the same; the argument key set is identical; every
  pinned value is canonically equal; and every varied argument has the same JSON type.
- A warrant-bound precedent also needs that warrant live with the same body hash, and the call not out of its
  scope.
- Order: binding before trial; at equal standing, deny before allow; then the newest.
- A bad signature is ignored. Overrule needs a principal or sysadmin.

**Cases** (`cases`; votes, opinions, filings and rulings in the append-only `court_events`, each also a JSON line):
- `kind` is ask, petition or warrant; `stage` is trial (one binding judge) or appeal (a panel of `panel_size`).
- Bench draw (`secrets`):
  - justices for the target, holding at least the class's tier;
  - human, or an agent if `agents_bind` (never for a petition when its human-only flag is on);
  - on appeal, at least one human if `panel_require_human`;
  - excluding the requester, its lineage, the call's subject, the seat's sponsor, `[conflicts]`, and on appeal the
    trial bench and its lineages.

  Remaining agent justices become `clerks` (advisory). With too few eligible justices the case is `no_bench` and
  nothing is granted.
- Verbs: `deny`, `leave` (approves exactly `(h, v)` once), `precedent` with `outcome` and `vary`.
  - A trial precedent from an agent judge needs `agent_precedent`.
  - A trial court can't set an allow precedent on a petition.
- Appeals:
  - A panel decides once every member has voted. Leave and allow precedents count as allow. An allow precedent needs
    its own majority, with the intersection of its voters' `vary` sets; else leave. Without an allow majority: deny,
    or a deny precedent if that has its own majority.
  - Panel rulings are binding precedent and final.
  - One appeal per side per `(h, v)`. The seat appeals a refusal (with a reason). A principal appeals a grant, which
    withdraws the unconsumed leave and ends that trial's precedent while the appeal runs.
- Sovereign: `Gate.sovereign(case, principal, verb, ...)` rules directly on any non-void case, binding, and ends any
  precedent the old ruling set.
- Petition: `office petition CALL_ID` is valid only for the seat's own audit row denied as an appealable entry under
  the current policy version, once per `(h, v)`. It needs a reason of at least `petition_min_reason` characters.
  Control characters are stripped from every text, and it is kept as data.
- SLA: an open case past its deadline expires, and the tier's `on_timeout` applies:
  - `pending`: nothing more happens (a principal can still decide the request);
  - `deny`: decided deny;
  - `escalate`: a new case at the next tier.

  None of them ever allows.
- `office-gate approve/reject` on a court-held request: only its trial judge or a principal, and only with the bench
  configured.
- A ruling whose seat policy changed since the call voids the case.

**Court graph** (`[[courts]]`; `Bench.courts`, `route`, `next_court`):
- Without `[[courts]]` the bench synthesises `trial` (jurisdiction `*`, one judge drawn as above, powers deny, leave,
  precedent; appeals to `appellate` if `panel_size > 0`) and `appellate` (the panel above, full-panel tally, plus
  `overturn_deny`). With it, `court.panel_size` must be 0, and tiers and classes keep only their classification role
  (`class:<name>` jurisdictions); `principal_fallback` applies to the synthesised trial court only.
- A court: `name`, `jurisdiction` (globs on `target.tool`, or `class:<name>`), `bench` (identity ids or tags),
  `panel_size` (1, odd N, or `"all"`), `quorum` (`"majority"` of the panel, or of the binding members for `"all"`;
  or an integer), `powers` (deny is always available; `leave`, `precedent`, `overturn_deny`, `lift_absolute`),
  `binding` (`human`: agents only advise; `any`), `appeals_to`, `first_instance`, `ttl_s`, `on_timeout`, `clerks`,
  `cooling_off_s`, `allow_cap_override`, `absolute_precedent`.
- Routing: among courts of first instance (not named by any `appeals_to`, or `first_instance = true`), the most
  specific match: `class:` beats globs, more literal characters beat fewer, then file order. No match: `no_bench`.
- Draw: never the requester, its lineage, `[conflicts]`; a drawn panel also excludes subject, sponsor and the bench
  below; `"all"` seats every remaining member. Too few binding members for the panel (or for the quorum): `no_bench`.
- Tally: a single judge rules at once (the synthesised trial court as before); a configured panel decides as soon as
  ayes reach the quorum or can no longer reach it; the synthesised appellate court waits for the full panel. An open
  case's quorum is the larger of the one it was filed with and the current one.
- `office-gate approve/reject` decides a held request only for a single-judge court (or a principal).
- `refer` (single judge only): refuse here and file the seat's appeal to the next court that can hear it.
- Members may `withdraw` an aye (host CLI, humans) until what it granted is used; a decided case whose ayes fall short
  reopens and its lift, leave and precedent end; otherwise it is re-decided with the remaining votes.
- SLA on a configured court: `pending`, `deny`, or `escalate` (a new case at `appeals_to`, appellant `sla`).
- Removed court: its open cases become `no_bench` (`court_removed`), nothing granted, not reopened by re-adding it.
- Validation (load): unique names, `appeals_to` exists, acyclic, quorum reachable, `binding = "human"` selects a
  human, `on_timeout = "escalate"` needs `appeals_to`, `lift_absolute` on a court no appeal reaches needs
  `first_instance = true`, `binding = "any"` with `lift_absolute` needs `autonomy_acknowledged` (exact string
  `"no human review; I accept the consequences"`). Coverage (`Bench.uncovered`): every ask-list and appealable deny
  entry has a court; `deploy.check_config` with a bench and the gate's start-up refuse otherwise.

**Lifting an absolute deny entry** (`lifts` table; invariant 20). Only when some court holds `lift_absolute`; else
absolute entries are refused before the bench is read, exactly as before (`tool not allowed`).
- Decide: an absolute entry reaches the gate's court path only with such a bench. Argument checks apply. Caps apply
  once a usable lift exists (unless it names a cap override); without one the refusal is `deny entry (absolute): ...`,
  which `office petition` accepts (once per `(h, v)`, if the call's court can reach a lifting court). Order: a live
  lift for `(h, v)` (consumed, `rowcount == 1`; in its cooling-off: pending); a deny precedent; an allow precedent
  from a lifting court with `absolute_precedent` (after its cooling-off); an open higher case: pending; a court's
  refusal: deny; else deny. Warrants and approvals never apply.
- Votes: an allow-side vote on an absolute case needs the court's `lift_absolute` and the case's exact
  `request_hash`; agent votes bind only on a `binding = "any"` court (acknowledged). `sovereign` may only refuse.
- Lift body `{lift_id, case_id, court, actor, subject, target, tool, request_hash, policy_version, ayes, nays,
  quorum, eligible, cap_override, autonomous, not_before, expires_at, precedent_id, created_at, created_by}`,
  HMAC-signed; `cap_override` only if the court allows it and a quorum of ayes named it; `not_before` = decision +
  `cooling_off_s`; `expires_at` = `not_before` + the seat's `approval_ttl_s`. Used only while the body verifies, the
  court still holds the power, and the policy version matches.
- Audit of the lifted call: subject `<court>:<case>`, approver the ayes, reason with the quorum; `Decision.lift_id`.
  The adapter's Pass then carries guardrail metadata `office_lift = <lift_id>`, which the call-only gateway rule
  `... && mcpGuardrails.office_lift != ""` (rendered by `cel_rules(policies, bench)`) requires; `tools/list` has no
  guardrail metadata, so the tool stays hidden.
- Webhook bodies: `{"kind": "case", "case_kind", "court", "members", ...}` for every new case (before this change
  the row's own `kind` overwrote `"case"`), `{"kind": "lift", ...the body}` for every lift.
- Audit column `autonomous`: 1 on a court-path allow or deny whose deciding case had no human vote and no sovereign
  act (or whose lift says so).

**The seat's channel:** gateway target `office` (stub upstream `gate/office_target.py`, served by the gate on
`OFFICE_TARGET_LISTEN`, loopback). `Gate.selfservice(actor, tool, args)` answers `warrants`, `cases`, `petition`,
`appeal`, `docket`, `rule`, and with `Gate(constitution=...)` (set when `OFFICE_GENERATIONS_DIR` is) `amendments`
and `amend_vote` (3.8). The actor is the gateway's `jwt.sub`, unknown arguments are refused, and agent judges and
clerks rule only this way (the host CLI's `--as` accepts humans only).

**Reports, never applied:** `office-gate courts stats` (per class: advisory opinions that matched an all-human
bench's ruling) and `office-gate precedent export` (live allow precedents and tools allowed at least N times, as
candidate policy entries: ask to allow, appealable deny to ask).

### 3.8 Constitution and generations (`constitution/`; stdlib)

Optional. Without an `office.toml`, nothing in 3.1–3.7 changes. Host CLI: `python -m constitution` (`office-gen`),
never in a seat.

**office.toml.** Top-level keys:
- `constitution`, `seats`, `gateway`, `tickets`, `deploy`;
- the bench file's keys at top level: `court`, `identities`, `tiers`, `classes`, `conflicts`, `courts`,
  `autonomy_acknowledged`.

`[seats.<seat>]` (seat ids match `SEAT_RE`):
- `brief`: a relative path, no `..`, no symlink, at most 1 MiB;
- `attrs`, `engines`, `requires`;
- the policy's `sponsor`, `approval_ttl_s`, `pending_ttl_s`, `tools` and `caps`;
- `tickets`: the adapter's `[[seats]]` row without `name` and `attrs`.

`render(doc, base_dir)` returns `{path: bytes}` for the files in the README table, and loads each piece with its own
loader:
- `Policy.from_bytes`;
- `Bench` plus `uncovered`;
- `runner.config.from_dict`;
- `tickets.config.from_dict`;
- `deploy.check_config.check(config, policies, bench)`, after setting `mcpAuthorization.rules` to `cel_rules`. A
  `rules` key in `[gateway]` is refused.

A tickets row's `engines` defaults to `<deploy.current>/engines/<seat>.toml`. `constitution/tomlw.dumps` is
deterministic, and `tomllib.loads(dumps(d)) == d`. `from_pieces` is render's inverse, and render(from_pieces(x)) == x
holds for the example configs.

**[constitution]** (`check_constitution`; a [[courts]] graph is required):

| Key | Rule |
|---|---|
| `amendment_court`, `entrenched_court` | configured courts (default: the amendment court) whose jurisdiction lists `class:amendment` |
| `ordinary_quorum` | `"majority"`, an integer, or a fraction `"a/b"` (default `"majority"`) |
| `entrenched_quorum` | the same forms (default `"2/3"`) |
| `entrenched` | extra path globs |
| `sovereign` | `{members, quorum}`: known identities that sit on the entrenched court; agents only with `agents_may_amend = "all"` |
| `root_key` | `ed25519:<64 hex>` |
| `agents_may_amend` | `none` \| `ordinary` \| `all`; anything but `none` needs `autonomy_acknowledged` (exact phrase) here and in the bench |
| `ttl_s`, `ruling_ttl_s` | seconds (default 7 days each) |

`class:amendment` is reserved in the bench: it needs no `[[classes]]` entry, a class of that name is refused, and no
call is classified as it.

**Generations** (`constitution/gens.py`).
- Build: `generations/<n>/` (n = the highest + 1), written under `.build-*` and renamed into place under a flock on
  `generations/.lock`. Files are 0444, directories 0555.
- `manifest.json`: canonical JSON `{v: 1, generation, created_at, source_sha256, files: {path: sha256}}`, with the
  exact file set. It excludes `manifest.json`, `manifest.sig` and `root.sig`.
- `manifest.sig` = hex HMAC-SHA256(constitution key, manifest bytes). The key file has the gate key's rules and is a
  separate file.
- The generation hash is sha256(manifest bytes).
- `root.sig` (generation 0 only) = Ed25519 by the pinned root key over canonical `{v: 1, action: "genesis",
  generation: 0, manifest: <hash>}`, and generation 0's `root_key` must equal the pin.
- `current`: a symlink to `^(0|[1-9][0-9]{0,8})$`, replaced with `rename`.
- `verify(n)` reads from directory fds with `O_NOFOLLOW`. Only regular files are allowed, at the top and in
  `policies/`, `engines/` and `briefs/`. The file set and every hash must match, the MAC must verify, and
  `generation == n`. Anything else is GenError.
- `Generations(dir, key=None)` is the gate's read-only view: it checks structure and hashes, not the MAC or the root
  signature, and cannot build, attach or flip.

**Diff** (`constitution/diff.py`).
- `normalize` keys everything by name, maps `gate` to `ask` and `deny` + appealable to `deny(appealable)`, and fills
  in defaults.
- `sovereignty` resolves through the bench:
  - the principals (role tags), as `[id, kind, lineage]`;
  - the sovereign members and quorum;
  - each amendment court's resolved members, binding, quorum and panel size;
  - `root_key`, `agents_may_amend` and both autonomy acknowledgements.
- `changes` is a recursive dict diff.
- A change is entrenched when its dotted path matches a pattern (fnmatch, or a prefix at a `.`). The patterns are:
  - `constitution`, `sovereignty`, `autonomy_acknowledged`, `deploy`, `tickets`, `seats.*.tickets`;
  - `courts.<amendment_court>` and `courts.<entrenched_court>` of either generation;
  - either generation's `entrenched`.
- `affected_seats` are the seats with any change. `widened` covers:
  - a tool added as non-deny, or whose mode moved up (deny < deny(appealable) < ask < allow);
  - an argument changed, unless only `strict_args` was turned on;
  - a cap changed or removed;
  - a new seat.

**Amendments** (`constitution/amend.py`; tables `amendments`, `generation_switches`, `root_nonces`; votes, opinions
and filings are `court_events`, with `case_id` = the amendment id).
- `propose(n, proposer)`:
  - The proposer is an identity of the constitution in force; a human on the CLI. An agent may not propose a change
    to its own seat.
  - It classifies current → n. Court: `entrenched_court` if entrenched, else `amendment_court`.
  - Bench: the court's members, minus agents whose own seat (or lineage) the diff affects. Agents bind only if the
    court is `binding = "any"` and `agents_may_amend` is `all`, or `ordinary` on an ordinary amendment. Other
    agents are advisory.
  - Quorum q: the largest of the court's quorum, `quorum_of(spec, n_full)` and, if entrenched, `n_full // 2 + 1`.
    `n_full` counts the binding-eligible members before exclusions.
  - Entrenched: `sovereign.quorum` among the sovereign members' ayes.
  - Too few binding members for either quorum: `no_bench`. Deadline: `ttl_s`.
- `vote(id, voter, aye|nay, to_hash, via)`:
  - Humans vote on the host CLI, agents with `via="seat"` (the gate's `office` channel: `amendments`,
    `amend_vote`). An advisory member's vote is an `amend_opinion`.
  - `to_hash` must equal the target's. One vote per member.
  - Granted when the ayes reach q and the sovereign ayes reach their quorum. Refused when either can no longer be
    reached.
  - The grant is a ruling `{v, amendment_id, kind, court, switches, from_gen, from_hash, to_gen, to_hash, ayes,
    nays, quorum, sovereign_ayes, sovereign_quorum, autonomous, decided_at, expires_at}`, HMAC'd with the gate key.
  - Past its deadline an open amendment expires. Any open or granted amendment whose `from_hash` is not the
    current hash goes stale.
- `in_force()` refuses when `current`'s hash is not the last recorded switch's `to_hash` (moved by hand).
- `switch(n, amendment_id | genesis | statement + root_sig)` needs the constitution key. Under the flock and one
  `BEGIN IMMEDIATE`, it re-verifies the target and then checks one of:
  - genesis: nothing in force, n = 0, no switch on record;
  - amendment: no drift; status granted; a valid signature; `to_hash`/`to_gen` = the target; `from_hash` = current;
    `switches` = the count on record; not expired; `granted → enacted` with `rowcount == 1`;
  - break-glass: Ed25519 over exactly-canonical `{v, action: "break-glass", generation, to, from, nonce, issued_at,
    expires_at}` against the pin; `to`/`from`/`generation` match; not expired; the nonce inserted once.

  It then voids (below), records the switch, appends an audit row (`target office`, `tool generation.switch`, actor
  `constitution` or `root`), writes a court event (`generation_switch` or `break_glass`), marks other amendments
  stale, and flips `current` as the last step in the transaction. After the commit it emits a JSON line (WARNING for
  any root use), posts the webhook body `{kind: "constitution", event, ..., loud}`, and runs the reload plan.
- Void: for each seat whose `policies/<seat>.toml` hash differs, or every seat at genesis:
  - approvals pending or approved with another `policy_version` become `void`;
  - live lifts become `withdrawn`;
  - live precedents become `overruled`;
  - live warrants whose body's `policy_version` differs become `revoked`.
- `reload_plan`:
  - `gateway` if `agentgateway.json` changed;
  - `seat` for each changed `engines/<seat>.toml`;
  - `tickets` if `tickets.toml` changed.

  The argv comes from the `[deploy.reload]` of the generation in force before the switch (the target's at genesis),
  with `{seat}` substituted. It runs without a shell or stdin and is bounded at 120 s.
- `previous()`: the last switch whose `to_hash` is the current hash names the generation to roll back to.

## 4. deploy

- **`deploy/quadlet/seat@.container`** (Podman quadlet template; `%i` = seat id):
  - `ContainerName=seat-%i`: Podman enforces one copy per host.
  - `EnvironmentFile=/etc/office/seats/%i.env`.
  - `Volume=/srv/office/seats/%i:/seat:Z`: the only mount the seat user can write.
  - `Volume=/srv/office/runner-state/%i:/run/office-runner:Z`: the runner's state, root-owned 0700.
  - `Volume=/etc/office/seats/%i.engines.toml:/run/office/engines.toml:ro,Z`.
  - `Secret=office-seat-%i-jwt,type=mount,target=/run/office/seat.jwt,uid=1000,gid=1000,mode=0400`.
  - `ReadOnly=true`, `Tmpfs=/tmp`.
  - `Network=office-seats.network`: `Internal=true`, so there's no route out except the proxy.
  - `Environment=HTTPS_PROXY=http://office-egress:8888 HTTP_PROXY=... NO_PROXY=office-gateway,127.0.0.1,localhost`.
  - `DropCapability=ALL`, then `AddCapability=SETUID SETGID KILL CHOWN DAC_OVERRIDE FOWNER` for the root runner
    only (the harness runs as `seat`, which clears them), `NoNewPrivileges=true`, `PidsLimit=512`, `Memory=4g`.
  - `Restart=always`.
  - `Exec=office-launch idle`: the container waits; jobs are `podman exec seat-X office-runner run "<prompt>"`.
- **`deploy/quadlet/office-seats.network`**: `Internal=true`.
- **`deploy/images/seat.Containerfile`**: Debian slim, python3, the harnesses (codex via npm, opencode release
  binary with sha256 check, claude via npm [A]), `office_bash`/`runner`/`launchers` in `/opt/office`, `office`,
  `office-launch` and `office-runner` in `/usr/local/bin`; user `seat` (uid 1000); no credentials. The container's
  user is root so `podman exec` is the runner; it drops to `seat` for every harness (`OFFICE_HARNESS_USER=seat`,
  `OFFICE_RUNNER_STATE_DIR=/run/office-runner`).
- **`deploy/images/gateway.Containerfile`**: agentgateway (release binary, sha256-checked), the gate in a venv with
  pinned grpcio/protobuf and stubs generated at build, keyproxy; users `agw` 1101, `gate` 1102, `keyproxy` 1103.
- **`deploy/quadlet/office-gateway.pod`** + **`office-agentgateway.container`** + **`office-gate.container`**: one
  network namespace on `office-seats` (alias `office-gateway`); config, JWKS and policies read-only;
  `SESSION_KEY` from a podman secret; the gate DB in a volume owned by the gate user.
- **`deploy/quadlet/seat-keyproxy@.container`**: keyproxy in the seat container's network namespace
  (`Network=container:seat-%i`), key from a podman secret, never in the seat.
- **`deploy/quadlet/office-egress.container`**: tinyproxy (GPL-2.0, unmodified image, not linked or vendored). It sits on both `office-seats` and the default network.
- **`deploy/egress/tinyproxy.conf`** plus `deploy/egress/allow.txt`:
  - `FilterDefaultDeny Yes`, `FilterType ere`, `ConnectPort 443`.
  - One anchored host regex per line: the model API hosts (`^api\.anthropic\.com$`, `^api\.openai\.com$`, `^chatgpt\.com$`, `^auth\.openai\.com$` [A], `^claude\.ai$` [A]) and the gateway.
- **`deploy/seat.env.example`**: see section 5.
- **`deploy/policies/*.toml`**: at least one example seat policy in section 3.3 format. The example gateway config must pass `check` against these files.
- **`deploy/agentgateway/config.example.json`** (JSON, which is valid YAML):
  - `gateways.office = {port: 3000, bindAddress}` and `mcp.gateways: "office"` (`mcp.port` is deprecated and binds
    every interface);
  - `config.adminAddr`, `config.statsAddr`, `config.readinessAddr` on loopback (or `unix:`/`off`);
  - `mcp.policies.jwtAuth` with `mode: "strict"` (agentgateway's default is `optional`, `http/jwt.rs`), `issuer: "office"`, `audiences: ["office-gateway"]` and `jwks.file`;
  - `mcp.policies.mcpAuthorization.rules`, one rule per (seat, target), in exactly this form: `jwt.sub == "<seat>" && mcp.tool.target == "<target>" && mcp.tool.name in ["a", "b"]`;
  - `mcp.policies.mcpGuardrails.processors` holding exactly one processor:
    ```json
    {"kind": "remote", "host": "127.0.0.1:9070", "failureMode": "failClosed",
     "methods": {"tools/call": "request"},
     "metadata": {"actor": "jwt.sub", "subject": "jwt.office_subject"}}
    ```
  - `mcp.targets`;
  - an OTel endpoint: `config.tracing.otlpEndpoint` (schema/config.md, verified at integration).
- **`deploy/check_config.py`** (stdlib; `deploy/__init__.py` makes it importable):
  - `cel_rules(policies: dict[str, Policy]) -> list[str]` renders the rule list above: tools with mode allow or gate, plus appealable deny entries (a court can lift one, so the gateway must route it; the gate refuses it until then), sorted, one rule per (seat, target). The reserved `office` target needs no rule: the gate answers it before the rules run.
  - `check(config: dict, policies: dict[str, Policy]) -> list[str]` returns problems, an empty list if none. It checks that:
    - `jwtAuth` is present;
    - the `mcpAuthorization.rules` set equals `cel_rules(policies)`, so a forbidden tool can't be allowed;
    - exactly one remote guardrail processor exists, with `failureMode == "failClosed"`, `methods["tools/call"]` including the request phase, and `metadata.actor == "jwt.sub"`;
    - no processor of kind `expression` has `transform`;
    - no guardrail has `failOpen`;
    - the gate processor's `host` is a loopback `ip:port` (default `127.0.0.1:9070`), with no `service`/`backend`;
    - the three management addresses are loopback, `unix:` or `off`; top-level `gateways` carry only `port` and
      `bindAddress`, and `mcp.gateways` names one of them.
  - CLI: `python -m deploy.check_config CONFIG.json POLICY_DIR [BENCH.toml]`, exit 1 on problems. This is v1's
    `office policy check`. With a bench: the rules include the lift rules (3.7) and the courts must cover the
    policies; fully autonomous mode prints a warning.
- Freezing a seat: remove its key from the gateway's JWKS file and reload the gateway; then remove its JWT (`podman secret rm office-seat-<seat>-jwt` and the host file). Podman keeps its own copy of a secret, so deleting the host file alone does nothing. One documented line in the README; there is no command.

## 5. Seat env file (`/etc/office/seats/<seat>.env`; example in `deploy/seat.env.example`)

Podman env files do not strip inline comments, so the real file (`deploy/seat.env.example`) keeps each
comment on its own line; the block below is annotated for reading only.

```sh
OFFICE_SEAT=researcher                 # must equal the JWT sub
OFFICE_ENGINE=codex                    # claude | codex | opencode
OFFICE_MODEL=gpt-6.3-astra             # passed to the harness as-is
OFFICE_EFFORT=medium                   # optional; codex model_reasoning_effort, claude --effort if supported [A]
OFFICE_GATEWAY_URL=http://office-gateway:3000/mcp
OFFICE_SEAT_JWT_FILE=/run/office/seat.jwt
OFFICE_SEAT_ROOT=/seat
OFFICE_BASH_TIMEOUT_S=120              # default timeout when the model sets none
# API-key engines only (subscription engines log in once into /seat/home):
# ANTHROPIC_API_KEY= / OPENAI_API_KEY=
```

The runner (section 9) also reads `OFFICE_ENGINES_FILE` (default `/run/office/engines.toml`, operator-owned,
read-only, never under `/seat`) and sets `OFFICE_ENGINE`, `OFFICE_MODEL`, `OFFICE_EFFORT` and `OFFICE_EVENTS`
per attempt, overriding the env file. A seat whose model traffic goes through keyproxy (section 10) must not
carry the key (`OPENROUTER_API_KEY` and the like) in its env file.

The seat folder is `/seat`, holding `brief.md`, `handover.md`, `memory/`, `workspace/`, `scratch/`
and `home/` (`HOME=/seat/home`, which holds the harness login and sessions).

## 6. launchers

`launchers/office-launch` (POSIX sh). Subcommands:
- `argv`: print the harness argv as JSON on one line and exit (used by the tests);
- `run PROMPT`: exec that argv headless, with PROMPT as the task;
- `idle`: `exec sleep infinity`.

It reads the section 5 env. Missing `OFFICE_ENGINE`, `OFFICE_SEAT_ROOT` or `OFFICE_MODEL`, or an
unknown engine: exit 2 with a message. The Office MCP server command is always
`python3 -m office_bash.server --seat-root $OFFICE_SEAT_ROOT`.

**claude** (flags checked against `claude --help`, v2.1.353):

```
claude -p --model $OFFICE_MODEL --tools "" --strict-mcp-config
       --mcp-config $LAUNCHERS/mcp/claude-office.json
       --allowedTools mcp__office__bash --permission-mode dontAsk PROMPT
```

- `--tools ""` turns off all built-in tools.
- `--strict-mcp-config` ignores every MCP source except the file.
- `dontAsk` with the allow-list means no in-harness prompts and nothing else runs.
- `claude-office.json` = `{"mcpServers": {"office": {"command": "python3", "args": ["-m", "office_bash.server", "--seat-root", "/seat"]}}}`.

**codex** (verified on 0.172.0 per V1-SCOPE; argv[0] is the native binary behind npm's `bin/codex.js` when it can
be found, checked with 0.179.0, else `codex`; a `codex` that resolves inside the seat folder is refused):

```
codex exec -m $OFFICE_MODEL -s read-only
      -c 'mcp_servers.office.command="python3"'
      -c 'mcp_servers.office.args=["-m","office_bash.server","--seat-root","/seat"]'
      -c 'mcp_servers.office.default_tools_approval_mode="approve"'
      [-c model_reasoning_effort="$OFFICE_EFFORT"] PROMPT
```

- `CODEX_HOME=/seat/home/.codex`, a dedicated home with no other `mcp_servers`.
- `-s read-only` blocks `apply_patch` and shell writes. The Office MCP server is not confined by Codex's sandbox, by design.

**opencode** (verified live with 2.6.6, `tests/test_live_opencode.py`; details in `launchers/README.md`):
- `OPENCODE_CONFIG=$LAUNCHERS/opencode/office.json`: `{"mcp": {"servers": {"office": {"type": "local", "command": [...]}}}, "permissions": [deny *, allow office_*], "policies": [tool.use deny * / allow office_*, provider.use deny * / allow openrouter], "share": "disabled", "providers": {"openrouter": {"settings": {"baseURL", "apiKey"}}}}`;
- `XDG_CONFIG_HOME=$LAUNCHERS/opencode/xdg` (empty, read-only), `OPENCODE_DISABLE_PROJECT_CONFIG=1`, `OPENCODE_DISABLE_CLAUDE_CODE=1`, `OPENCODE_DISABLE_AUTOUPDATE=1`; `OPENCODE_CONFIG_CONTENT`, `OPENCODE_CLI_CONFIG_CONTENT` and `OPENCODE_CONFIG_DIR` unset;
- then `opencode run --standalone -m $OFFICE_MODEL PROMPT`.

## 7. Security invariants (each has a test)

1. **Default deny.**
   - A tool with no rule, or with `mode = "deny"`, is denied.
   - It is absent from `filter_tools`, and from the gateway's `mcpAuthorization` rules (`check_config`).
2. **Approval is bound to the exact request.**
   - Approvals are keyed on `request_hash` (actor, subject, target, upstream tool and canonical arguments) and on `policy_version`.
   - Changing any argument after a yes produces a different hash, so the call is not allowed; it gets a new pending approval, and the old approval is untouched.
3. **Consumed once.** An approved call runs exactly once. The approval moves `approved → consumed` atomically (`rowcount == 1`), and a second identical call is not allowed, even from another `Gate` or process on the same DB.
4. **Expiry.** An approved approval past `expires_at` is denied and marked `expired`.
5. **Policy change voids.** Any change in the seat's policy version marks that seat's open approvals `void`, and the call is not allowed.
6. **Caps are global per seat.** Sum and count caps are computed from the audit table over all sessions inside the window. The audit row is written in the same transaction as the cap check, so concurrent calls can't both pass.
7. **Fail closed.** If the policy, store or audit can't be read or written, the verdict is deny. Specifically: store closed or unavailable, `append_audit` raising, policy parse error, a missing actor, or any exception. The gateway processor is `failClosed`.
8. **Argument allow-lists.** `allow`, `allow_pattern`, `type`, `min`, `max`, `max_len` and `strict_args` are enforced. A constrained argument that is missing is denied.
9. **Identity.**
   - `actor` comes only from gateway metadata (`jwt.sub`), and `subject` only from a JWT claim or the policy sponsor.
   - Neither is ever read from tool arguments.
   - Both are recorded on every audit row, with `approver` for approval-allowed calls.
   - A seat can't approve its own request.
10. **No in-harness review, no other tools.**
    - Launchers turn off built-in tools and load only the Office MCP.
    - Codex runs `-s read-only` with `default_tools_approval_mode="approve"`.
11. **office.bash bounds.**
    - Timeouts are set by the model, from 1 to 86400 s, and kill the process group.
    - Detach is `nohup … &`.
    - The cwd starts in the seat folder; a `cwd` outside it is rejected before anything runs.
    - Every command is logged.
13. **Warrants are signed and narrow** (3.7). A warrant is issued only by a known principal and never to itself. It
    covers only ask-list tools, so it can't reach allow or deny entries, and caps still apply. A tampered body, hash,
    signature or grantee never matches. Expiry and revocation take effect at once, and a policy change voids it.
14. **Courts never widen past the policy.** Absolute deny entries (unless invariant 20) and unlisted tools are never heard. Only a panel or
    the sovereign can set a precedent that lifts an appealable deny. Leave is one-time and bound to the exact hash.
    Precedent binds to seat, subject, tool, policy version and an exact argument shape.
15. **Forbid wins; no re-roll.** A standing refusal beats warrants and equal allow precedents. A refused request stays
    refused, a request on appeal stays pending, and one appeal per side per request.
16. **Bench integrity.** The requester, its lineage, subject, sponsor and conflicts never sit. Binding votes need a
    human holding the tier unless leadership delegates the class. Too few eligible justices means no bench, and
    nothing is granted.
17. **Timeouts never allow.** SLA expiry stays pending, escalates or denies.
18. **The office channel is the gate's.** Calls to `office` are answered by the gate (actor = `jwt.sub`) and never
    forwarded. Agent judges rule only through it.
19. **Walls are the boundary.** In-seat measures (cwd, env filter) are conveniences. The boundary is:
    - the container: one mount the seat user can write, a read-only root, no capabilities for the seat user
      (only the root runner holds a few), an internal network;
    - the egress allow-list;
    - the JWT-scoped gateway.

    Secrets for tool servers never enter a seat.

20. **Absolute denies yield only to a properly permissioned majority** (3.7). Unless a court holds
    `lift_absolute`, absolute deny entries behave as before. With one, only the binding votes of that court, reaching
    its quorum, each naming the exact request hash, lift one exact request, once, via an HMAC-signed lift that
    expires and dies with a policy change or the court's power; no single identity can (sovereign, approve, a trial
    judge), agent votes bind only under the explicit autonomy acknowledgement, caps hold unless the quorum names an
    override the court allows, and the gateway routes only the marked call while the tool stays hidden.

21. **Every switch is authorised** (3.8). `current` moves only:
    - by genesis: generation 0, signed by the pinned root key, as the first switch ever;
    - by an amendment ruling that the constitution in force granted. The ruling is bound to the from and to
      manifest hashes and to the switch count, used once, and refused on drift;
    - by a root-signed break-glass statement, whose nonce is used once.

    Rollback is a switch. Every use of the root key is audited loudly.
22. **Generations are immutable and verified** (3.8). The exact file set is checked, every file's sha256, the
    manifest's MAC under a key the gate does not hold, and the generation number. No symlinks are followed. The
    target is re-verified under the lock right before the flip.
23. **Entrenched clauses need the supermajority and the sovereign** (3.8). The classifier compares resolved
    sovereignty, not text. The mandatory entrenched paths cannot be removed. The constitution in force judges.
    Agents bind only under `agents_may_amend` with the autonomy acknowledgement. An agent never sits on an amendment
    that changes its own seat. Exclusions never lower a quorum, and a timeout never grants.
24. **A switch voids what a policy change voids** (3.8), eagerly, for each seat whose policy changed: approvals,
    warrants, lifts and precedents. So a rollback revives none of them.

## 8. Tests and per-component commands

Run from the repo root as `(ulimit -c 0; ulimit -v 4000000; timeout 600 nice -n 10 .venv/bin/python -m pytest -q tests/...)`.

| Component | Tests |
|---|---|
| office_bash | `tests/test_office_bash.py` |
| gate | `tests/test_gate_policy.py tests/test_gate_approvals.py tests/test_gate_caps_audit.py` |
| deploy | `tests/test_deploy.py` (needs `gate.policy` for `Policy.from_dict`) |
| launchers | `tests/test_launchers.py` |
| runner | `tests/test_runner.py` (fake `claude`/`codex` replaying `tests/fixtures/runner/*.jsonl`) |
| keyproxy | `tests/test_keyproxy.py` (loopback upstream only) |
| whole path | `tests/test_e2e.py` |
| live gateway (opt-in) | `tests/test_live_agentgateway.py`: `OFFICE_SMOKE=1 OFFICE_AGENTGATEWAY_BIN=/path/to/agentgateway` (checked with v1.8.1 linux-amd64, sha256 `69ed119d…bb191`); needs the `openssl` CLI; loopback only |
| tickets | `tests/test_tickets.py` (loopback HTTP only; fake runner and `office`) |
| warrants and courts | `tests/test_gate_court.py` (also `test_e_office_channel_warrant_and_agent_judge` in the live smoke) |
| constitution and generations | `tests/test_constitution.py` (the OpenSSL cross-check runs only with the `openssl` CLI) |

## 9. runner (engines and failover)

DESIGN section 9. `python -m runner check [--config FILE]` and `python -m runner run [--config FILE]
[--seat-dir DIR] [--state-dir DIR] [--liveness-s] [--attempt-max-s] [--job-max-s] [--retry-max] [--backoff-s] [--quota-used-pct] [--quota-cooldown-s]
[--auth-cooldown-s] [--context-lines] [--announce-tool ...] PROMPT`. Stdlib.

- **Config.** One ordered array per seat (TOML): optional `requires = [labels]`, then `[[engines]]` with
  `harness` (claude | codex | opencode), `model`, optional `effort`, `auth` (`sub:<login-dir-name>` |
  `key:<key-name>` | `none`), `labels` and optional `context_window`. Labels are the sysadmin's claims; Office
  does not verify them.
  A config path inside the seat folder is refused.
- **Load-time checks, fail closed** (`ConfigError`, exit 2):
  - schema: unknown keys, wrong types, an empty array, a duplicate engine;
  - check 1: every engine carries every label in `requires`;
  - check 2: `sub:codex*` only with codex, `sub:claude*` only with claude, opencode never takes a `sub:`,
    and at most one distinct `sub:` login per harness (no account rotation within a vendor).
- **State dir.** `runner-state.json`, `.runner.lock` and `runner-forks.json` live in `--state-dir`
  (`OFFICE_RUNNER_STATE_DIR`), default the seat folder for back-compat. Recommended: a runner-owned directory outside
  the seat, created 0700; it protects only if the seat's uid cannot write it. `--harness-user NAME|UID[:GID]`
  (`OFFICE_HARNESS_USER`) runs the harness as another user (`Popen(user=, group=, extra_groups=[])`; the PDEATHSIG
  preexec runs after the id switch); it requires `--state-dir` outside the seat folder (exit 64) and refuses a state
  dir that user owns or can write (exit 2). Context folders the runner creates are chowned to that user. tickets: per-seat `state_dir` (host path, where the lock is probed) and `runner_state_dir` (as
  the runner sees it, passed as `--state-dir`); a `state_dir` inside any seat folder is refused.
- **Walk.** A non-blocking flock in the state dir (second job: exit 4, nothing launched). Each job starts
  at the top and skips engines cooling down (`runner-state.json`, keyed by harness/model/effort/auth, so
  reordering keeps cooldowns; a corrupt state file is exit 2). Within a job it only moves forward.
- **Env.** The same inherited env for every engine. Only `OFFICE_ENGINE`, `OFFICE_MODEL`, `OFFICE_EFFORT`,
  `OFFICE_EVENTS=json` and `OFFICE_AUTH` are set, plus `OFFICE_RESUME`, `OFFICE_FORK` and `OFFICE_RESUME_AT` for a
  claude context request (UUID-checked again by office-launch). Inherited copies of all of these are dropped. The
  harness is launched through `office-launch run` in its own session.
- **Context requests** (section 2, `office context`):
  - cut: `--resume S --fork-session --resume-session-at ID`, at a checked safe point;
  - compact: a `/compact` on a fork taken at the newest safe point, then `--resume` on the fork;
  - reset: a fresh start from `handover.md`.

  A refused request resumes the same session with a line saying why. A failed resume falls back to a reset, once.
  codex and opencode always reset.
- **Forks the runner created.**
  - When a fork launch's `system/init` shows a new session id, the runner records it in `runner-forks.json` in the
    state dir before the launch ends.
  - If the launch ends ok, the entry is dropped: that fork is now the live session, and it is kept.
  - An unconfirmed fork is deleted when a later launch in the job supersedes it (retry, hung retry, reset fallback,
    failed compact, failover). It is also deleted at the next job start if the runner died first.
  - The fork the job ends on is kept as the record of how it ended.
  - Deletion removes only `<claude config dir>/projects/<dir>/<uuid>.jsonl`, where the config dir is derived from
    the engine config, never from the record. It is never done through a symlink (config dir, projects dir, project
    dir or the file itself).
  - The record may be seat-writable (state dir = seat folder), so at job start it is acted on only when the engine's claude config dir is inside
    the seat folder (a `sub:` login, or `HOME`/`CLAUDE_CONFIG_DIR` under the seat), where a forged entry names
    nothing the seat could not delete itself. Otherwise those leftovers stay and the runner says so. Forks deleted
    within a job are known from `system/init`, held in memory, never read back from the file.
- **Engine `context_window`** (optional integer, 1000 to 100M): the window `office context list` measures against.
  It is not part of the engine key, so adding it keeps cooldowns.
- **Restart prompt.** After a failover the prompt is prefixed with `handover.md` and the last
  `--context-lines` office.bash commands, wrapped as "context, not a new instruction". NUL is stripped. Every
  seat-written block (handover, commands, the agent's note, also in the cut and compact prompts) sits between
  markers carrying a 64-bit random tag, fresh per prompt and never one that occurs in the text; the prompt says only
  tagged markers are real, so a forged `--- end of context ---` stays inside the fence.
- **Classifier** (`runner/classify.py`): rule tables over JSON events, stderr and exit code; the first
  match per event wins, and across hard signals the priority is refusal, config, auth, quota, crash, retry, task.
  - A retry signal seen *before* the last turn-ending event (claude `result`, codex `turn.completed`/`turn.failed`)
    was recovered from, so it is dropped: a codex "stream disconnected" `error` or a claude `assistant` `server_error`
    followed by a final task failure is task, not retry. A transient final outcome is still retry.
  - stderr also carries the MCP servers' logs, so only clear login phrases (`invalid api key`, `not logged in`,
    `please run /login`) mean auth anywhere. The broad words (`401`, `oauth`, `authentication`, `unauthorized`,
    `token expired`) count only on a line shaped like the harness's own error output (`Error: ...`, `ERROR ...`,
    `fatal: ...`) [A]. Events are not narrowed: they are the harness's own.

  | Class | Action | Exit |
  |---|---|---|
  | ok | done; a soft quota reading (>= `--quota-used-pct`) cools the engine for later jobs | 0 |
  | retry | same engine, exponential backoff, at most `--retry-max`, then fail over | |
  | quota | cool until the reported reset (else `--quota-cooldown-s`), fail over | |
  | auth | cool `--auth-cooldown-s`, sponsor alert, fail over | |
  | config | stop and alert, no failover | 2 |
  | refusal (claude `stop_reason: "refusal"`, usage-policy error text; codex content filter or `refusal` item [A]) | stop: no retry, no failover (that would be policy-shopping), no cooldown; sponsor alert "a human may re-run it explicitly on another engine"; outranks every other signal, even a later success | 7 |
  | task (also the default for anything unexplained) | report, no failover | 1 |
  | hung (no event for `--liveness-s`, default 1200) | kill the group, retry once, then fail over; ok if a success result was already seen | |
  | timeout: one launch past `--attempt-max-s` (default 14400), events or not | kill the group, fail over, no retry or cooldown; ok if a success result was already seen | |
  | timeout: the job past `--job-max-s` (default 43200), backoff and failovers included | kill the group, stop, no further launch | 6 |
  | every engine failed or cooling | stop | 3 |

  SIGTERM, SIGINT or SIGHUP: the runner SIGKILLs the harness's process group, then exits 5 (`stopped`); every harness
  is launched with `PR_SET_PDEATHSIG = SIGKILL` on Linux, so a SIGKILLed runner takes the harness with it.
  Usage errors exit 64: unknown flags, and numbers out of range (non-finite; `--liveness-s` <= 0; negative
  backoff or cooldowns; `--retry-max` or `--ctx-max-ops` above 100; `--quota-used-pct` outside (0, 100]). `run` also
  exits 64 when an explicit `--liveness-s` <= `OFFICE_BASH_MAX_TIMEOUT_S` (default 900) + 60, because a silent
  office.bash command that long would be killed as hung; without the flag the default 1200 is raised to the ceiling
  + 120 when that is larger. An uncaught exception in the runner exits 70 (internal), never 1. Detail text is passed through `classify.redact()` before it reaches the state file,
  the announce line or the JSON result.
- **Known deviations** (decisions pending): `auth` is a load-time check only, with no per-engine login dir
  at runtime. (A harness that dies by a signal is class crash and fails over at once, as DESIGN says.)

## 10. keyproxy

`python -m keyproxy.server --config /etc/office/keyproxy/<seat>.toml`. Stdlib. One instance and one config
per seat, never mounted in a seat. Config shape: `keyproxy/example.toml`. Invariants (each tested; full list
in `keyproxy/README.md`):

- the first path segment must equal a route name exactly (else 404); dot, `//`, control, encoded and
  `..;`-style segments get 400; absolute-form targets, CONNECT, `OPTIONS *` and TRACE are refused;
- upstreams are `https://` only (plain HTTP to loopback only through a constructor argument the tests use);
- key files: `O_NOFOLLOW|O_NONBLOCK`, regular, owned by the proxy user, mode 0600 or stricter, one token;
  checked at startup (refuse to start) and per request (503);
- headers are rebuilt: every seat-sent credential header, Host, Content-Length and hop-by-hop headers are
  dropped, then `<header>: [<scheme> ]<key>` is added; the key header can't be a hop-by-hop or framing header;
- Content-Length bodies only (ASCII digits, capped); any Transfer-Encoding gets 411;
- SSE streams through chunk by chunk; `Set-Cookie` from upstream is dropped; no redirects followed;
- logs: one line per request (seat, method, route, status, ms), exception class names only.

opencode reaches OpenRouter through it (`launchers/opencode/office.json`, `providers.openrouter.settings`,
verified with opencode 2.6.6); enforcement is the per-key OpenRouter guardrail (models, providers, ZDR, budget). keyproxy does not
authenticate the seat.

## 11. Open risks

- egress, booted 21 Dec 2026 (one tinyproxy 1.11.0 per seat, each on the seat's own internal network): works with
  `FilterExtended On` (1.11.0 refuses `FilterType`), and needs its own resolv.conf (the internal network's resolver
  answers NXDOMAIN for outside names). A tool server that must reach a host process cannot use a unix socket under
  SELinux (container_t may not connectto an unconfined process); a file queue in a shared directory works.
- agy harness (21 Dec 2026): its tool lock-down is agy's own permission list (allow `mcp(office/*)` only), set by
  root-owned read-only config the launcher verifies, plus `--settings`. Whether every native tool honours it, and
  whether agy reads other seat-plantable config, is [A]. If it leaks, native actions are bounded by the container
  walls but are not gate-audited; agy's server-side tools are outside the egress allow-list. agy's quota, auth-expiry
  and refusal event shapes are [A].
- (Resolved 21 Dec 2026, live on agentgateway v1.8.1: the `mcp_error` passthrough, which works only with code
  `UNKNOWN`, and the multiplexed-name prefix form. See section 0.1.)
- an upstream tool server that returns a JSON-RPC error with `data.status == "pending"` makes `office call --wait`
  re-send the call, which runs that tool again. Tool servers are operator-run, but don't point the gateway at one
  you don't trust;
- the seat can read its own JWT;
- (Resolved 21 Dec 2026: the opencode flags and config schema, verified live with opencode 2.6.6.) Still [A]:
  whether real OpenRouter model ids are available to opencode without catalogue egress, and opencode has no
  harness-side MCP tool timeout set;
- the grpcio dependency;
- runner: `auth` does nothing at runtime; opencode may still use an OAuth in its own auth store;
- runner: a SIGKILLed runner takes the harness with it (`PR_SET_PDEATHSIG`, Linux only), but only the process
  office-launch execs. For npm codex that is now the native binary (office-launch resolves it behind
  `bin/codex.js`; the wrapper is used only when no native binary is found, and then the gap is back). The harness's
  own children are not covered: an office.bash command already running when the runner dies can outlast it, and the next job;
- runner: the harness-error-line shape that gates broad stderr auth words is assumed [A]; a harness that prints a
  login failure on stderr in another shape, with no event, is classed task (stop and report), not auth;
- runner: by default `runner-state.json`, `.runner.lock` and `runner-forks.json` are in the seat folder, so the seat
  can change its own cooldowns. `--state-dir` plus `--harness-user` fixes that, and `seat@.container` uses both (booted
  21 Dec 2026: state dir 0:0 0700, the harness as uid 1000 with no capabilities). The runner is then root in the seat container with SETUID, SETGID, KILL, CHOWN,
  DAC_OVERRIDE and FOWNER, so its own file handling in the seat folder must stay symlink-safe (it opens seat paths
  one component at a time with O_NOFOLLOW), and Python must not load code from the seat: it starts in `/seat` with
  `HOME=/seat/home`, so the image sets `PYTHONSAFEPATH=1` and `PYTHONNOUSERSITE=1`, and `office-runner` runs
  `cd / && python3 -s -P -m runner` (`-P` alone still runs a `.pth` from the user site; checked). `handover.md` is still seat-written content in the restart prompt (fenced, not trusted);
- (Resolved 21 Dec 2026, rootless Podman 6.1.3: both images built and the units started. `NetworkAlias=` in a `.pod`
  works (seats resolve `office-gateway`); `Secret=` with `uid`/`gid`/`mode` gives 1000:1000 0400 and 1103:1103 0400;
  `Network=seat@%i.container` is refused by quadlet for a template, so the keyproxy unit uses
  `Network=container:seat-%i`, and it rejoins the new namespace when the seat restarts. Two unit fixes from the boot:
  quadlet has no optional `EnvironmentFile=-`, and agentgateway now `Wants=` the gate, since `Requires=` stopped it with
  the gate.) Still [A]: `office-egress` (tinyproxy) has not been started, and the gateway pod's second network
  (`Network=podman`, for upstreams and OTel) was left out of the boot;
- keyproxy: no seat authentication; bind it where only that seat can connect;
- agentgateway runs the gate before its `mcpAuthorization` rules. While the gateway config lags a policy edit, a
  call the rules would block can still be decided by the gate first: an allow there counts toward caps (and an
  approved call consumes its approval) even though the gateway then refuses it. Re-run `deploy.check_config` and
  reload the gateway with every policy change;
- tickets: the gate's subject for a ticket job is the seat JWT's `office_subject`, not the labeller; the labeller is
  only in the adapter's own audit log (fix: a short-lived per-job JWT carrying `office_subject`);
- tickets: HMAC does not stop a replay of a captured signed body. The delivery-id header is not covered by the MAC,
  so the delivery-id check absorbs only honest retries; dedupe bounds a replay to one job per ticket at a time;
- tickets: provenance memory is bounded (5000 tickets, 64 labels each); an evicted ticket falls back to
  `default_data_class`, which should therefore be the strict one;
- tickets: label provenance needs every label change sent to the adapter; a removal it never sees, then a re-add by
  a non-dispatcher, still counts as vouched for;
- tickets: a stale entry is detected by its owner's pid; pid reuse can keep one alive (it then blocks that ticket);
- tickets: one shared secret for every endpoint, and the MAC covers the body, not the path. Shapes are disjoint, so
  a signed body replayed to another path is a 400, but per-endpoint secrets would be stronger;
- tickets: at `job_timeout_s` the runner gets SIGTERM, kills the harness's group and exits 5. Killing a `podman exec`
  client may not deliver that signal to the runner inside the container [A]; set `job_timeout_s` above the
  runner's `--job-max-s` so the runner stops itself first (the adapter passes `--job-max-s` a little below it);
- tickets: the lock probe holds a shared flock for an instant, so a runner started by hand at that same instant
  exits 4 (busy);
- tickets: after a restart, a job left running is labelled needs-human even if its runner is still alive;
- tickets: the vendor payload shapes and signature headers marked [A] in `tickets/parse.py` are unverified.
- courts:
  - Only the bodies are signed. A writer of the gate DB can still delete a revocation, overrule or
    court-denial row, or insert an approved approval (as before 3.7). The DB is gate-user-only, and the key is a
    separate 0600 file.
  - Rotating the key silently ends every warrant and precedent.
- courts: identities, tiers and lineages are the operator's claims in the bench file [A], not IdP groups. `--as` on the
  host CLI is trusted like `approve --as`.
- courts: agent justices that judge each other's seats could collude; lineage and `[conflicts]` are the only guards,
  and agent votes are advisory unless a class is delegated.
- courts: an agent justice's docket shows other seats' call arguments for its `justice:` targets.
- courts: listing calls on the `office` channel are not audit rows; filings, votes and rulings are `court_events`.
- courts: a seat can still try many argument variants, each a separate request and case, up to `max_open_per_seat`.
- courts: the `office` stub runs in the gate process, so with the gate down agentgateway 1.8.1 fails `initialize`
  ("failed to send message", `office` exit 4) instead of answering `guardrail check failed` (exit 2). Both are
  refusals; checked live. A stdio stub is not used: it made every agentgateway session a plain UUID (checked live).
- courts (opt-in tiers): an SLA escalation opens the next-tier case without a webhook notice, and deadlines are applied
  lazily, when a call or a court command next touches the docket (no timer).
- courts: the quadlet change (`OFFICE_TARGET_LISTEN` on 127.0.0.1:9071, the `office` target in the example gateway
  config) is checked by the live smoke on loopback but has not been booted in the pod [A].
- court graph: a removed court's open cases stay `no_bench` even if the court is re-added (fail-closed; a principal can
  still refuse, or the seat calls again after a policy edit).
- lifts: the gateway's lift rule needs the bench at render time; with lift power added to a bench, re-render the
  rules (`deploy.check_config ... BENCH`) and reload the gateway, or the lifted call is refused at the gateway after
  the gate has consumed the lift (fail-closed, but the lift is spent).
- lifts: a call refused by a cap before any lift exists is reported as the absolute refusal (so it can be petitioned);
  once a lift exists the cap applies.
- lifts: `mcpGuardrails.<key>` as the CEL name of guardrail metadata is read from agentgateway's source at v1.8.1 and
  checked live (`tests/test_live_lift.py`); the vendored proto's comment says `extMcp.<key>`, which is not what 1.8.1
  exposes. Re-check on upgrade.
- fully autonomous mode: agents cannot `withdraw` (host CLI, humans only); agent judges in that mode act only by
  their votes.
- courts: a Pass is final once returned; a revocation that lands between the gate's Pass and the upstream run does
  not stop that one call (the same as approvals).
- constitution: the gate reads the policy and the bench through `current/` separately. A decision that straddles a
  flip can pair a policy from one generation with the bench of the next. Each is valid alone, and a coverage gap
  fails closed (`no_bench`), but that pairing was never ratified as a whole. The window is one decision.
- constitution: between a switch's verification and the gate's later reads, integrity rests on filesystem
  permissions. The generations directory belongs to the registry and is read-only to the gate and unmounted in
  seats. The gate checks hashes, not the MAC, on its amendment view only. `office-gen list` and `verify` detect
  tampering after the fact.
- constitution: a writer of the gate DB can delete `generation_switches` rows and so defeat the switch-count binding
  of an old ruling (as for courts, only the bodies are signed). The DB is gate-user-only.
- constitution: the reload commands in `deploy/office.example.toml` (systemctl unit names) and the unit wiring
  (`OFFICE_POLICY_DIR` and the config paths through `current/`, the whole directory mounted read-only) have not been
  booted [A].
- constitution: the stdlib Ed25519 signer is not constant-time. Sign root statements on an offline machine, with
  OpenSSL (the same bytes, tested) or this helper.
- constitution: after an amendment rotates `root_key`, the pin (`OFFICE_ROOT_PUB_FILE`) must be updated by hand.
  Until then, break-glass is checked against the old pin.
- constitution: the first switch from hand-written files to rendered ones changes every policy version, so all open
  grants are voided once.
- constitution: amendment votes cannot be withdrawn (court votes can). A member who changes their mind votes nay on
  a new proposal, or the sovereign lets the ruling expire unused.
- constitution: a gate (or anyone) holding the gate key and write access to its DB can forge a granted amendment
  ruling for a generation the registry has already built, and `office-gen switch --amendment` accepts it. This is the
  same trust class as lifts and warrants. Such a gate still cannot build or sign a generation: the constitution key
  is separate, and `office-gen` refuses it if it equals the gate key.
- constitution: if the process dies between the flip of `current` and the COMMIT (SIGKILL, power loss), the new
  generation is in force with nothing on record. Any other failure there puts `current` back (tested). Drift
  detection then refuses every amendment until break-glass names what is in force.
