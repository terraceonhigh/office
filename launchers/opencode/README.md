# opencode config (`office.json`)

JSON has no comments, so the per-key notes are here. Checked on 21 Dec 2026 against opencode **2.6.6** (the
official `opencode-linux-x64.tar.gz` release, sha256 `66c93950…6aa5072e`) and its published schema
(`https://opencode.ai/config.json`): `office.json` validates against the schema, uses no deprecated key, and
`tests/test_live_opencode.py` (opt-in: `OFFICE_SMOKE=1 OFFICE_OPENCODE_BIN=...`) runs it for real. The npm package
`opencode-ai` was still at 1.19.6 that day; the seat image should install the release binary, not the npm package.

```json
{"$schema": "https://opencode.ai/config.json",
 "mcp": {"servers": {"office": {"type": "local", "command": ["python3", "-m", "office_bash.server", "--seat-root", "/seat"]}}},
 "permissions": [{"action": "*", "resource": "*", "effect": "deny"},
                 {"action": "office_*", "resource": "*", "effect": "allow"}],
 "policies": [{"action": "tool.use", "resource": "*", "effect": "deny"},
              {"action": "tool.use", "resource": "office_*", "effect": "allow"},
              {"action": "provider.use", "resource": "*", "effect": "deny"},
              {"action": "provider.use", "resource": "openrouter", "effect": "allow"}],
 "share": "disabled",
 "providers": {"openrouter": {"settings": {"baseURL": "http://127.0.0.1:9081/openrouter/v1",
                                           "apiKey": "office-keyproxy-injects-the-real-key"}}}}
```

| Key | Status (2.6.6) |
|---|---|
| `mcp.servers.office` (`type: local`, `command`) | verified: the model is offered one tool, `office_bash` (MCP tools are named `<server>_<tool>`), and it runs |
| `permissions` (ordered rules, later rules win) | verified together with `policies`: built-ins are absent from the tool list, and a call to `bash`, `shell` or `write` is refused with "No tool named ... is currently available". The older `tools` / `permission` keys still load (opencode migrates them into `permissions`) but are deprecated, so they are gone |
| `policies` `tool.use` | as above |
| `policies` `provider.use` | verified: with openrouter the only allowed provider, opencode's own hosted models (`opencode/...`) are refused at once ("Model unavailable") and no request is made. Without it, opencode tried to reach its hosted model (in the offline check it hung until killed) |
| `share: disabled` | schema-valid; no sharing links [A: behaviour not exercised] |
| `providers.openrouter.settings.{baseURL, apiKey}` | verified: requests go to `baseURL` (`/models/user?output_modalities=all` for discovery, `/chat/completions` for turns) with `Authorization: Bearer <placeholder>`, and no `OPENROUTER_API_KEY` is needed in the env. The singular `provider.<id>.options` form is the deprecated one |
| model ids `openrouter/<vendor>/<model>` | verified for the form. A model is used only if opencode knows it: discovery through `baseURL` plus its model catalogue. The fake model in the live check is in no catalogue, so the check adds `providers.openrouter.models = {"acme/fake-model": {}}`, which makes it available. With real OpenRouter through keyproxy, whether discovery alone is enough with the seat's egress (no models.dev) is [A]; if a seat reports "Model unavailable", list its models under `providers.openrouter.models` |
| per-request OpenRouter `provider` routing (`order`, `zdr`, ...) | [A] not used. Enforce on the key's guardrail instead (see `keyproxy/README.md`) |
| MCP tool timeout (`mcp.servers.office.timeout.execution`) | [A] in the schema, unit undocumented; not set, so opencode has no harness-side backstop like claude's `MCP_TOOL_TIMEOUT`. office.bash's own per-call timeout still applies |

The rest of the protection is in `office-launch` (see `../README.md`): the global config directory is the
launcher's empty `xdg/opencode/` (opencode loads that directory whole, so keep it empty apart from `.keep`), project
config is off, and inline-config variables are dropped.
