# launchers

`office-launch` starts one seat's harness with its built-in tools off and only the Office MCP
server loaded (SPEC.md sections 5 and 6, invariant 10). POSIX sh; needs `python3` for JSON.

```
office-launch argv          # print the harness argv as one JSON line (tests use this)
office-launch run PROMPT    # exec the harness with PROMPT as the task
office-launch idle          # exec sleep infinity
```

Env (SPEC section 5): `OFFICE_ENGINE` (claude|codex|opencode), `OFFICE_MODEL`, `OFFICE_SEAT_ROOT`,
optional `OFFICE_EFFORT`.

Fails closed (stderr message, nothing on stdout, exit 2) when:
- a required variable is missing or empty, or the engine is unknown;
- `OFFICE_SEAT_ROOT` is not an absolute path made of `A-Za-z0-9_./-`, or is not normalised (`/` alone, `.`/`..`
  components, `//`, trailing `/`): it is used as-is for `--seat-root` and `CODEX_HOME`;
- `OFFICE_MODEL` starts with `-`, or `OFFICE_EFFORT` is not lowercase letters (it goes into a TOML `-c` value);
- the engine is claude or opencode and `OFFICE_SEAT_ROOT` is not `/seat`: their config files are static and name
  `--seat-root /seat`, so a different root would point the MCP server at the wrong folder;
- `run` gets no prompt, an empty one, one starting with `-` (it would be read as a flag), or a single bare word
  (it could be taken as a harness subcommand such as `claude update`);
- codex `run`: `$CODEX_HOME/config.toml` defines any `mcp_servers` (top level or in a profile) or does not parse.
  `-c` only overrides keys and cannot remove a table the seat planted in its writable home;
- opencode `run` [A]: a global opencode config exists under `${XDG_CONFIG_HOME:-$HOME/.config}/opencode/`
  (it would be merged in). `OPENCODE_CONFIG_CONTENT` and `OPENCODE_CONFIG_DIR` are unset before exec.

`run` execs the harness with stdin from `/dev/null`, so a never-closing pipe can't hang it and piped text
can't join the task. The config checks run just before `exec`; a concurrent writer could still change the
file in between (accepted for v1: the seat is idle while a job starts). A project-level `opencode.json` in
the working directory or its parents is not checked.

The Office MCP server command is always `python3 -m office_bash.server --seat-root <root>`.

## claude (verified: flags checked against `claude --help` 2.1.353, per SPEC)

`claude -p --model M --tools "" --strict-mcp-config --mcp-config <abs>/launchers/mcp/claude-office.json --allowedTools mcp__office__bash --permission-mode dontAsk PROMPT`

| Flag | What it does |
|---|---|
| `-p` | headless print mode: run the prompt and exit |
| `--model M` | the seat's model, as-is |
| `--tools ""` | turns off every built-in tool (Bash, Edit, Read, WebFetch...) |
| `--strict-mcp-config` | ignore all MCP sources (user, project, plugins) except `--mcp-config` |
| `--mcp-config FILE` | `mcp/claude-office.json`: one server, `office` |
| `--allowedTools mcp__office__bash` | the only tool allowed to run without a prompt |
| `--permission-mode dontAsk` | anything not allowed is refused, never asked about |

Never `bypassPermissions` or `--dangerously-skip-permissions`. `OFFICE_EFFORT` is not passed to claude
(SPEC marks `--effort` [A]).

## codex (verified on 0.172.0, per SPEC / V1-SCOPE)

`codex exec -m M -s read-only -c 'mcp_servers.office.command="python3"' -c 'mcp_servers.office.args=["-m","office_bash.server","--seat-root","<root>"]' -c 'mcp_servers.office.default_tools_approval_mode="approve"' [-c 'model_reasoning_effort="E"'] PROMPT`

| Flag | What it does |
|---|---|
| `exec` | non-interactive run |
| `-m M` | model |
| `-s read-only` | sandbox: blocks `apply_patch` and shell writes (the Office MCP server is outside the sandbox by design) |
| `-c mcp_servers.office.command / .args` | the only MCP server; args are JSON-encoded, so the root is escaped |
| `-c mcp_servers.office.default_tools_approval_mode="approve"` | Office tools run without an in-harness prompt; the gate does the reviewing |
| `-c model_reasoning_effort="E"` | only when `OFFICE_EFFORT` is set |

`run` exports `CODEX_HOME=$OFFICE_SEAT_ROOT/home/.codex`, a dedicated home that must hold no other
`mcp_servers` (the deploy step owns that file). No `--dangerously-bypass-approvals-and-sandbox`,
`workspace-write` or `danger-full-access`.

## opencode [A] (not installed here; nothing below is verified)

`opencode run -m M PROMPT`, with `OPENCODE_CONFIG=<abs>/launchers/opencode/office.json` exported by `run`.

| Item | Status |
|---|---|
| `opencode run` (non-interactive) and `-m provider/model` | [A] from memory of the opencode CLI docs; not checked against a live binary or current docs (no network in this build) |
| `OPENCODE_CONFIG` env var pointing at a config file | [A] same; note opencode **merges** this with global/project configs rather than replacing them, so a seat's `HOME` must hold no other opencode config |
| `mcp.office` `type: "local"`, `command` array, `enabled` | [A] |
| `tools: {"*": false, "office_*": true}` (glob keys; MCP tools named `<server>_<tool>`) | [A]; newer opencode releases may deprecate `tools` in favour of `permission` |
| `permission: edit/bash/webfetch = deny` | [A]; belt and braces with `tools` |

Before using opencode: install it, run `opencode run --help`, read the config schema at
opencode.ai/docs (config, mcp-servers, tools, permissions), and run one seat with a prompt that tries a
built-in tool to confirm it is refused.
