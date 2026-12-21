# Third-party code

Each vendored file keeps its upstream copyright header. Each vendor directory contains a copy of
the upstream LICENSE.

## microsoft/FreeHand (MIT)

- Upstream: https://github.com/microsoft/FreeHand, commit `6c7f58f374badb8b1636b99f519088097da3039f` (20 Dec 2026).
- Licence: MIT, Copyright (c) Microsoft Corporation. The full text is in `office_bash/_vendor/freehand/LICENSE`.
- Vendored into `office_bash/`:
  - `src/freehand/runtime/shellenv.py`, whole and unchanged, as `office_bash/_vendor/freehand/shellenv.py`.
  - `src/freehand/safepath.py`, the `check_within` function, its `OutsideRoot` exception and its `_is_link` helper (module docstring and imports kept; `make_parents`, `write_bytes`, `remove` left out), as `office_bash/_vendor/freehand/safepath.py`.
  - Extracts from `src/freehand/runtime/agent.py`, adapted in `office_bash/runtime.py`:
    - `_tool_specs` (bash tool description);
    - the `timeout_s` validation (1 to 86400 s);
    - the body of `Agent.tool_bash`: Popen with `start_new_session`, `killpg` on timeout, an output file, a 4 MB read cap and the trailer line (the `$ cmd` line FreeHand writes at the top of the output file is dropped; the command is in `commands.jsonl`);
    - `truncate_middle`.
  - The `office` CLI (`office_bash/cli.py`) does not vendor `src/freehand/mcp.py`. Its transport is modelled on the `Http` class there (a POST per message, JSON or event-stream answers, no redirects followed) and rewritten on `http.client` for a separate connect timeout; FreeHand's `Client.request` was not used because it drops `error.data`.
  - Each vendored file's first line is `# Vendored from microsoft/FreeHand@6c7f58f, MIT`; `shellenv.py` is otherwise byte-identical to upstream.
- Not vendored: the model loop, providers, auth, prompt-cache keepalive (`_wait_command`, `_refresh_cache`), `tools_gate`, pre/post bash hooks, cancel lock, journal and meter.

## agentgateway/agentgateway (Apache-2.0)

- Upstream: https://github.com/agentgateway/agentgateway, tag `v1.8.1` (proto unchanged on main at `a0979709`).
- Vendored: `crates/protos/proto/ext_mcp.proto` only, byte-identical, as `gate/_vendor/agentgateway/ext_mcp.proto`, copied from main at `a0979709c08b4ff96189133945c02fb0b03e8c35`. The Apache-2.0 LICENSE (upstream copyright notice "Copyright 2017 Solo.io, Inc.") is at `gate/_vendor/agentgateway/LICENSE`; provenance is in `gate/_vendor/agentgateway/README.md`. Upstream ships no NOTICE file. `python -m gate.build_stubs` generates the gRPC stubs into `gate/_gen/` at build time; they are not committed.
- agentgateway itself runs as an unmodified separate binary or container (v1.8.1 `linux-amd64` is 100,952,616 bytes). It is not vendored or linked.

## agentgateway configuration (no code copied)

- `deploy/agentgateway/config.example.json` and `deploy/check_config.py` follow the documented agentgateway config
  schema (`schema/config.md` at `a0979709`) and the example configs under `examples/` (Apache-2.0). Key names and
  defaults were read from there; no agentgateway source or example file is copied into this repo.

## T3 Code (MIT): logic ported to Python, no files vendored

- Upstream: T3 Code, commit `9528e0d2342a04286a254194fe3db202ea9ba93f` (20 Dec 2026). No TypeScript or Effect code is
  copied. Small pure functions were re-written in Python in `runner/context.py`, and its module docstring names
  each one. From `apps/server/src/orchestration-v2/Adapters/claudePreparedCompaction.ts`:
  - the transcript reader's give-up rule;
  - `activeChain`, `isChainEntry`, `isCompletedEntry`, `blockIds` and `messageIdOf`;
  - `compactedAfter`;
  - `claudeCompactionCutPoint`, generalised to list every safe point.

  From `ClaudeAdapter.ts`: the 33,000-token auto-compact reserve. From `BackgroundCompaction.ts`: the 0.65 start
  ratio. The fork-at-a-cut and resume-at approach follows `rollbackThread`, `resumeSessionAt` and
  `claudeHistoryWorker.ts`'s `forkSession(upToMessageId)`, done here with the CLI's own flags.
- Licence text, as in upstream `LICENSE`:

```
MIT License

Copyright (c) 2026 T3 Tools Inc.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Runtime dependencies (not vendored)

- `grpcio` and `grpcio-tools` (Apache-2.0) and `protobuf` (BSD-3-Clause): used only by `gate/extmcp_server.py`, the ExtMcp adapter, and `gate/build_stubs.py` (grpcio-tools, build time). agentgateway's remote guardrail processor speaks only gRPC. Tested with grpcio 1.86.1, grpcio-tools 1.86.1 and protobuf 7.37.1. `gate.core`, `gate.policy`, `gate.store`, `gate.notify` and `gate.approve_cli` use only the stdlib.
- tinyproxy (GPL-2.0-or-later): the egress allow-list proxy. It runs as a separate, unmodified container image and is not linked or distributed with Office code.
- pytest (MIT): tests only. The end-to-end test (`tests/test_e2e.py`) also uses grpcio/protobuf, and skips without them.
