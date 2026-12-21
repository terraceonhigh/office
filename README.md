# Office

An open-source control plane for AI agent seats.

- The agent is everything outside the model.
- Each seat runs in its own container, and its only tool is `office.bash` over MCP.
- A gateway checks every call against per-seat policy, requires approvals bound to the exact request, and keeps an
  audit log.

See [docs/DESIGN.md](docs/DESIGN.md) for the full design, [docs/V1-SCOPE.md](docs/V1-SCOPE.md) for what v1 builds,
and [SPEC.md](SPEC.md) for the contract each component is built and tested against.

Status: v1 is built and tested offline. It has not yet been smoke-tested against a live agentgateway, a Podman host
or a harness.

## How a call flows

```
harness (claude / codex / opencode, built-in tools off)
  └─ office.bash  (stdio MCP server, the seat's one tool; bash -lc in /seat, model-set timeout)
       └─ office call mail_send --args '{...}' --wait 600      (CLI on PATH, seat JWT from a read-only file)
            └─ agentgateway  (strict JWT → per-seat CEL tool allow-list, which also hides the rest)
                 └─ gate  (ExtMcp gRPC on 127.0.0.1:9070: argument checks, caps, approvals, audit; fail closed)
                      └─ upstream tool server   (its secrets live here, never in a seat)
```

A gated call is never held open. The gate records a pending approval and answers `-32001 approval pending` with the
`approval_id` and `request_hash`. `office call --wait S` re-sends the identical call until one of three things
happens: a human approves that exact hash, the call is denied, or the wait runs out (exit 3). An approval is
consumed by the one call it allowed.

## Quickstart (offline: tests and the config check)

Needs Python 3.11 or later.

```sh
python3 -m venv .venv
.venv/bin/pip install pytest grpcio grpcio-tools protobuf    # grpc*: only the gate's ExtMcp adapter needs them
.venv/bin/python -m gate.build_stubs                         # generates gate/_gen/ (not committed)
.venv/bin/python -m pytest -q                                # network-free; tests/test_e2e.py runs the whole path
.venv/bin/python -m deploy.check_config deploy/agentgateway/config.example.json deploy/policies
```

## Quickstart (one host, Podman)

1. **Policies.** These live on the gate host only and are never mounted in a seat. Write
   `/etc/office/policies/<seat>.toml`, starting from `deploy/policies/researcher.toml` (SPEC 3.3). A tool with no
   entry is denied.
2. **Gateway config.** Copy `deploy/agentgateway/config.example.json`. Add one target per upstream tool server;
   target names must not contain `_`, because agentgateway uses it as the prefix delimiter. Paste in the
   `mcpAuthorization.rules` that `deploy.check_config.cel_rules` renders. Then run
   `python -m deploy.check_config CONFIG.json /etc/office/policies` until it prints `ok`. Re-run it after every
   policy change: it is v1's `office policy check`.
3. **Seat keys.** Issue each seat a JWT with `iss: office`, `aud: office-gateway`, `sub: <seat>` and an optional
   `office_subject`. Put the public key in the gateway's JWKS file and the token in
   `/etc/office/seats/<seat>.jwt` (mode 0600).
4. **Gate.** Run `OFFICE_GATE_DB=/var/lib/office/gate.db OFFICE_POLICY_DIR=/etc/office/policies
   [OFFICE_APPROVAL_WEBHOOK=https://...] python -m gate.extmcp_server`. It listens only on 127.0.0.1:9070, so run it
   in the same network namespace as agentgateway (the same pod, or both on the host).
5. **Seats.** Install `deploy/quadlet/*` and `deploy/egress/*`, following the comments at the top of each file.
   Create `/etc/office/seats/<seat>.env` from `deploy/seat.env.example`, then run `systemctl start seat@<seat>`. To
   give a seat a job, run `podman exec seat-<seat> office-launch run "<prompt>"`.
6. **Approvals.** The webhook receives each new pending approval as JSON. Decide on the gate host with
   `python -m gate.approve_cli list | show ID | approve ID --as you@example.org | reject ID --as ...`.
7. **Freeze a seat.** Delete or rotate `/etc/office/seats/<seat>.jwt` and its JWKS entry, then reload the gateway.

## Security model

The boundary is the walls around the seat, not anything inside it:

- **Container:**
  - one writable mount (`/seat`) and a read-only root;
  - `DropCapability=ALL` and `NoNewPrivileges`;
  - pids and memory limits;
  - an `Internal=true` network.
- **Egress:** the only way out is a tinyproxy on port 443 with a default-deny, anchored host allow-list (the model
  APIs).
- **Gateway:**
  - every tool call carries the seat's JWT (`jwtAuth` mode `strict`);
  - per-seat CEL rules list the allowed tools and hide the rest;
  - the gate is the one remote guardrail, with `failureMode: failClosed`;
  - the actor is `jwt.sub` and nothing else.

  `deploy.check_config` refuses a config that drifts from any of this.
- **Gate:** default deny, and any error means deny.
  - Arguments are checked: allow-lists, patterns, types, ranges, lengths and `strict_args`.
  - Spend and rate caps are summed over every session in the window, in the same transaction as the audit row.
  - Approvals are bound to the hash of actor, subject, target, tool and canonical arguments, plus the policy
    version.
  - Approvals expire, are consumed once, and are voided by any policy change. A seat can't approve its own request.
  - Raw params with duplicate keys, NaN or unexpected fields are refused.
- **Audit:** an append-only SQLite table in an owner-only file, plus one JSON line per decision on stderr. Each row
  holds the actor (which seat) and the subject (on whose authority). Calls allowed by an approval also record the
  approver.
- **Secrets:** tool-server credentials live with the tool servers, never in a seat. `office.bash` strips `*KEY*`,
  `*SECRET*`, `*TOKEN*` and `*JWT*` from command environments. That is a convenience, not a wall: the seat can read
  its own JWT file, but the JWT only reaches what its policy allows.
- **Harness:** launchers turn off built-in tools and load only the Office MCP server, and Codex runs with
  `-s read-only`. There is no in-harness review to bypass; the gate does the reviewing.

## What v1 does NOT do

- Not built in v1:
  - a seat compiler (`seat.toml`);
  - an Office-owned transcript;
  - a seat lease;
  - LOG_ONLY policy shadowing;
  - a meter;
  - automatic engine failover;
  - capability records and tier defaults.

  An engine switch is manual: edit the env file, restart the seat, and the seat reads `handover.md`.
- No `infra.provision` and no subset rule. Provisioning is an approved `host.shell`-style call.
- No device posture, multi-node HA or egress key injection. HA is `Restart=always` plus host backups.
- It does not hold a gateway connection open while a human decides. The client polls with the identical call.
- It does not rate-limit pending approvals, so a seat can open many by varying its arguments.
- It does not authenticate the approver. `--as` is free text, and only access to the gate host and DB guards it.
- It does not hide tool arguments from the audit sinks. The stderr audit line and the webhook body both carry
  arguments, so treat both as sensitive.
- It does not ship the seat image, a pod unit for agentgateway and the gate, or a JWT issuer. Those are host
  deployment work.
- In-seat cwd confinement and the env filter are not security boundaries: `cd /` works.
- It has not been smoke-tested live. Still unverified:
  - that agentgateway passes `mcp_error` through verbatim;
  - that no client or gateway adds `_meta` keys other than `progressToken` (the gate denies any other);
  - the opencode flags;
  - the egress hosts that subscription logins need.

## No hangs
A stuck command can never stall a seat indefinitely. There are three layers:
1. **Per call:** `office.bash` kills the command's process group at the model-set `timeout_s`. The seat ceiling `OFFICE_BASH_MAX_TIMEOUT_S` (default 900 s) refuses any call that asks for longer, and nothing runs. Long work is detached (`nohup CMD > LOG 2>&1 &`) and checked in later calls.
2. **Harness backstop:** the launchers set the harness's own MCP tool timeout to the ceiling + 60 s (Claude `MCP_TOOL_TIMEOUT`, Codex `mcp_servers.office.tool_timeout_sec`). So even a wedged server returns an error to the model instead of blocking the turn.
3. **Seat:** the container's health check and `Restart=` restart a seat that stops making progress. The seat resumes from its `handover.md`.
