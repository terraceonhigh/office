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
- opencode `run`: the launcher's own global config dir `launchers/opencode/xdg/opencode/` is missing.

`run` execs the harness with stdin from `/dev/null`, so a never-closing pipe can't hang it and piped text
can't join the task. The config checks run just before `exec`; a concurrent writer could still change the
file in between (accepted for v1: the seat is idle while a job starts).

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

**Native binary.** If `codex` on PATH is npm's `bin/codex.js`, the launcher runs the native binary that wrapper
would run (`@openai/codex-<platform>/vendor/<triple>/bin/codex`, beside the package or inside its `node_modules`,
or the older `@openai/codex/vendor/<triple>/bin/codex`), and sets `CODEX_MANAGED_PACKAGE_ROOT` and
`CODEX_MANAGED_BY_NPM=1` as the wrapper does. On Node 20 the wrapper spawns the native binary instead of `execve`ing
it, so the runner's `PR_SET_PDEATHSIG` would reach only Node; checked with 0.179.0 (README "When the runner itself
is stopped"). No native binary found: the wrapper runs as before. A `codex` that resolves (through links) inside
the seat folder is refused, since the seat can write there.

## opencode (verified live with opencode 2.6.6, 21 Dec 2026: `tests/test_live_opencode.py`)

`opencode run --standalone -m M PROMPT`, with this environment set by `run`:

| Variable | Why |
|---|---|
| `OPENCODE_CONFIG=<abs>/launchers/opencode/office.json` | the seat's config (shape in `opencode/README.md`) |
| `XDG_CONFIG_HOME=<abs>/launchers/opencode/xdg` | opencode loads its global config *directory* whole and merges it first. This points it at the launcher's empty, read-only one instead of the seat's writable `$HOME/.config/opencode` |
| `OPENCODE_DISABLE_PROJECT_CONFIG=1` | without it, an `opencode.json` the seat writes into its working directory (or a parent) is merged in; in the live check a planted one re-enabled every built-in tool |
| `OPENCODE_DISABLE_CLAUDE_CODE=1`, `OPENCODE_DISABLE_AUTOUPDATE=1` | don't read `CLAUDE.md`/`.claude` skills from the seat [A: effect not observed]; no update checks |
| unset `OPENCODE_CONFIG_CONTENT`, `OPENCODE_CLI_CONFIG_CONTENT`, `OPENCODE_CONFIG_DIR` | inline or extra config from the caller's environment |

These variables are inherited by the Office MCP server and so by every office.bash command in an opencode seat:
there, tools that read `$XDG_CONFIG_HOME` see the launcher's empty directory, not `/seat/home/.config`.

`--standalone` runs a private server that ends with the process, instead of connecting to (or starting) opencode's
shared background service. Without it a detached service could outlive the job [A: not observed either way].

The live check runs the real binary with the env and argv `office-launch run` produces, in a network namespace with
only loopback, against a fake model on 127.0.0.1. It showed that the config sources are exactly the launcher's
global dir and `office.json`, even with an `opencode.json` planted in the working directory; that the model is
offered only `office_bash`; that calls to `bash`/`shell`/`write` are refused ("No tool named ... is currently
available") and do nothing; and that `office_bash` runs.
