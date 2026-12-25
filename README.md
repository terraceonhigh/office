# Office

An open-source control plane for AI agent seats.

- The agent is everything outside the model.
- Each seat runs in its own container, and its only tool is `office.bash` over MCP.
- A gateway checks every call against per-seat policy, requires approvals bound to the exact request, and keeps an
  audit log.

See [docs/DESIGN.md](docs/DESIGN.md) for the full design, [docs/V1-SCOPE.md](docs/V1-SCOPE.md) for what v1 builds,
and [SPEC.md](SPEC.md) for the contract each component is built and tested against.

**Early software.** It has had no outside security review and has known open problems. Don't put it in front of anything
you can't afford to lose yet.

Status: v1 is built and tested offline. The gateway path (agentgateway v1.8.1, the gate over ExtMcp, the `office`
CLI) has been smoke-tested live on loopback (`tests/test_live_agentgateway.py`, opt-in). On 21 Dec 2026 both images
were built and the gateway pod plus one seat and its keyproxy were booted from these quadlets on rootless Podman
6.1.3, and the same checks passed inside the pod (per-seat tools, pending/approve/run-once, gate down fails closed,
office.bash walls, root runner with the harness as uid 1000). The harness there was a stub; no model has run in a seat yet.

## How a call flows

```
harness (claude / codex / opencode, built-in tools off)
  └─ office.bash  (stdio MCP server, the seat's one tool; bash -lc in /seat, model-set timeout)
       └─ office call mail_send --args '{...}' --wait 600      (CLI on PATH, seat JWT from a read-only file)
            └─ agentgateway  (strict JWT → per-seat CEL tool allow-list, which also hides the rest)
                 └─ gate  (ExtMcp gRPC on 127.0.0.1:9070: argument checks, caps, approvals, audit; fail closed)
                      └─ upstream tool server   (its secrets live here, never in a seat)
```

A gated call is never held open. The gate records a pending approval and answers `approval pending` with the
`approval_id` and `request_hash` (through agentgateway v1.8.1 the seat sees JSON-RPC error `-32603` whose `data`
holds them, `gate_code: -32001`; SPEC 0.1). `office call --wait S` re-sends the identical call until one of three things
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
   Run agentgateway with the config file read-only and `SESSION_KEY=<64 hex chars>` in its environment; with a
   writable file and no key it rewrites the file to store a generated one.
3. **Seat keys.** Issue each seat a JWT with `iss: office`, `aud: office-gateway`, `sub: <seat>` and an optional
   `office_subject`. Put the public key in the gateway's JWKS file and the token in
   `/etc/office/seats/<seat>.jwt` (mode 0600), then `podman secret create office-seat-<seat>-jwt` from it (the seat
   unit mounts the secret, not the file).
4. **Gate.** Run `OFFICE_GATE_DB=/var/lib/office/gate.db OFFICE_POLICY_DIR=/etc/office/policies
   [OFFICE_APPROVAL_WEBHOOK=https://...] python -m gate.extmcp_server`. It listens only on 127.0.0.1:9070, so run it
   in the same network namespace as agentgateway (the same pod, or both on the host).
5. **Images and units.** Build `deploy/images/seat.Containerfile` (`localhost/office-seat`) and
   `deploy/images/gateway.Containerfile` (`localhost/office-gateway`: agentgateway, the gate, keyproxy) from the
   repo root. Install `deploy/quadlet/*` and `deploy/egress/*`, following the comments at the top of each file:
   `office-gateway.pod` holds `office-agentgateway` and `office-gate` (one network namespace, so the gate's loopback
   port is theirs alone); each seat is `seat@<seat>`, plus `seat-keyproxy@<seat>` (in the seat's own network
   namespace) for a `key:` engine. Create `/etc/office/seats/<seat>.env` from `deploy/seat.env.example` and
   `/etc/office/seats/<seat>.engines.toml`, then run `systemctl start seat@<seat>`. To give a seat a job, run
   `podman exec seat-<seat> office-runner run "<prompt>"`. Create `/etc/office/gate.env` too (it may be empty).
   Booted once on rootless Podman 6.1.3 (`~/.config/containers/systemd/`, host paths moved under the user's home).
6. **Approvals.** The webhook receives each new pending approval as JSON. Decide on the gate host with
   `python -m gate.approve_cli list | show ID | approve ID --as you@example.org | reject ID --as ...`.
7. **Freeze a seat.** Remove the seat's key from the JWKS file and reload the gateway: that is what stops its calls.
   Then `podman secret rm office-seat-<seat>-jwt` and delete `/etc/office/seats/<seat>.jwt` (podman keeps its own copy
   of a secret, so deleting the file alone changes nothing).

## Security model

The boundary is the walls around the seat, not anything inside it:

- **Container:**
  - one mount the seat user can write (`/seat`) and a read-only root (the runner's own state is a second,
    root-only volume);
  - `DropCapability=ALL` and `NoNewPrivileges` (the root runner adds back SETUID, SETGID, KILL, CHOWN, DAC_OVERRIDE
    and FOWNER; the harness runs as `seat` and holds none);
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
- **Courts (optional):** warrants and precedents are HMAC-signed with a gate-held key (owner-only file), are bound to
  the seat's policy version, and never reach allow or deny entries; rulings are one-time leave, refusal or a
  shape-bound precedent; nothing is granted on a timeout. See "Warrants and courts".
- **Audit:** an append-only SQLite table in an owner-only file, plus one JSON line per decision on stderr. Each row
  holds the actor (which seat) and the subject (on whose authority). Calls allowed by an approval also record the
  approver.
- **Secrets:** tool-server credentials live with the tool servers, never in a seat. `office.bash` strips `*KEY*`,
  `*SECRET*`, `*TOKEN*` and `*JWT*` from command environments. That is a convenience, not a wall: the seat can read
  its own JWT file, but the JWT only reaches what its policy allows.
- **Harness:** launchers turn off built-in tools and load only the Office MCP server, and Codex runs with
  `-s read-only`. There is no in-harness review to bypass; the gate does the reviewing.

## Warrants and courts

What this adds over plain allow / ask / deny, honestly:
- **Precedent reduces approval fatigue.** A yes or no can be ruled once for a call's shape, and identical-shape calls
  are then decided without asking again. Warrants do the same for a whole scope, given up front.
- **Petitions give denies a narrow exception path.** A deny entry marked appealable can be petitioned, with a reason,
  for one exact call. Absolute denies stay absolute, unless the bench gives some court the power to lift them (below).
- **Routing sends asks to the right owner.** A held call goes to the justice for its domain (finance for spend, the
  channel owner for comms) rather than to one approver queue.

It is optional (SPEC 3.7), turned on by a bench file and a gate key (`OFFICE_BENCH_FILE`, `OFFICE_GATE_KEY_FILE`).
Without them the gate behaves exactly as above.

**The default bench is the core court:**
- one judge per case: the domain's justice, or else a principal acting alone;
- the three verbs;
- petitions against appealable denies.

**Org-scale features are off until the bench file switches them on:**
- appellate panels (`panel_size > 0`);
- advisory agent clerks (`clerks > 0`);
- delegation-of-authority tiers, classes and SLA escalation (`[[tiers]]`, `[[classes]]`);
- agreement stats and codification export (`reports = true`).

A seat's policy is three lists. **allow** runs. **ask** (`mode = "ask"`, the same as `"gate"`) goes to a trial court.
**deny** is refused. A deny entry can be marked `appealable = true`, and the seat may then petition the court with a
reason. Without that mark the entry is **absolute**: no court hears it, and only the sovereign lifts it, by editing
the policy, unless the bench gives a court `lift_absolute` (see "Lifting an absolute deny"). Unlisted tools are
absolute too and are never heard: lifting needs a deny entry in the policy.

**Who is who.** These are the roles in a large organisation, written into `deploy/bench.example.toml`:
- Leadership, risk and legal write the policy and the delegation-of-authority table.
- The **sovereign** is any identity tagged `role:principal` or `role:sysadmin`. It issues warrants, overrules
  precedent and may rule directly on any case.
- IT is the court **registry**. It runs the gate and keeps the identities, tiers, SLAs, docket and audit. It is not a
  default justice: it sits only for its own domain (`host`, `infra` and security settings), through a justice tag like
  any other domain owner.
- **Justices** are domain owners, chosen by `justice:<target glob>`: finance for spend, the data owner or privacy
  office for customer data, engineering leads for code and production, the channel owner for comms.
- Agent seats sit as **clerks**. They give an advisory opinion with a reason.

**Warrants.** A warrant is a standing yes from the sovereign to one seat, over some of its ask-list tools:
- Its scope is written in the policy's own vocabulary: `target.tool` globs, plus argument constraints (`allow`,
  `allow_pattern`, `type`, `min`/`max`, `max_len`, `strict_args`). It can also carry its own count cap, `not_before`
  and an expiry, and it may be revocable.
- The body is HMAC-signed with the gate's key, so a DB edit can't widen it.
- It never reaches allow or deny entries (the subset rule). Argument checks and caps still apply.
- Revocation takes effect at once and ends every precedent made under the warrant. Any policy change voids it.

How a call matches a warrant:
- **in**: allowed. The audit row cites the warrant id and hash, with the subject set to the grantor.
- **out**: the call goes to court like any ask.
- **ambiguous** (a constrained argument is missing, or its value can't be checked): the call goes to court as a
  *warrant* case, and a ruling there can set precedent tied to that warrant.

Example (generic names): the principal's carte blanche for one seat's project tools, revocable at pleasure:

```sh
office-gate --bench /etc/office/bench.toml --key /run/office/gate.key warrant issue --as principal \
  --grantee assistant --tool 'project.*' --note "carte blanche for project matters, at the principal's pleasure"
office-gate ... warrant revoke w-... --as principal --reason "withdrawn"
```

A policy edit voids it, so re-issue it after every edit to that seat's policy.

**Courts.**
- **Trial.** An ask-list call is referred automatically: it stays pending, gets a `case_id`, and goes to one judge. A
  petition against an appealable deny goes to a stricter bench: by default a human judge, and an all-human panel on
  appeal.
- **Three verbs**, stored and audited as different things:
  - `deny`: refused, this request.
  - `leave`: one-time leave for exactly this request hash, consumed once.
  - `precedent --outcome allow|deny --vary A,B`: a standing, signed rule for the call's shape. It binds to the same
    seat, subject, tool and argument names, with every value pinned except the named ones, which keep only their
    JSON type.
- **Appeal** (opt-in). Each side gets one appeal to a panel of N (odd, default 3): the seat appeals a refusal, the sovereign a
  grant. The panel stands for leadership's discretion rather than error-correction. Its majority is final and sets
  binding precedent, and only a panel or the sovereign can set a precedent that lifts a deny-list entry.
- **Forbid wins.** A standing refusal beats a warrant, and beats an allow precedent of equal standing.
- **No re-roll.** A refused request stays refused, and one on appeal stays pending.
- **Delegation of authority** (opt-in). Classes (tool globs times magnitude: an amount range or a value set) name the tier that
  rules at trial and on appeal. Judges must hold at least that tier. An unreadable magnitude takes the most senior
  class the call could be in.
- **Binding versus advisory** (opt-in, with clerks). A binding vote needs a human holding the tier, unless leadership sets
  `agents_bind = true` on a class (earned autonomy). Agent justices otherwise file advisory opinions.
  `office-gate courts stats` reports how often each agent's opinion matched the human ruling. The code never
  delegates on its own.
- **Segregation of duties.** These never sit on a case: the requester, its lineage, the call's subject, the seat's
  sponsor, identities listed under `[conflicts]` for that seat, and (on appeal) the trial bench.
- **Docket SLA** (opt-in, with tiers). Per tier, a timeout either stays pending, escalates one tier, or denies. It never allows.
- **Codification** (opt-in, `reports`). `office-gate precedent export` turns repeated grants into suggested policy entries for leadership
  to review. Nothing edits policy.

**The court graph.** By default the bench synthesises the core court above (`trial`, plus `appellate` when
`panel_size > 0`). To shape the courts to the organisation, list them instead; the structure grows by editing the
bench file, which is re-read on every use:

```toml
[[courts]]
name = "ops-trial"                   # unique
jurisdiction = ["infra.*", "host.*"] # target.tool globs and/or class:<name>; the most specific match wins
bench = ["justice:infra"]            # identity ids and/or tags
panel_size = 1                       # 1 = one judge; odd N = a random panel of N; "all" = the whole bench
quorum = "majority"                  # or an integer (a quorum below a majority lets a minority decide)
powers = ["deny", "leave", "precedent"]   # + "overturn_deny" (allow precedent over an appealable deny),
                                          #   "lift_absolute" (see below)
binding = "human"                    # human | any (agents' votes bind too)
appeals_to = "ops-appeals"           # absent = final
# optional: first_instance, ttl_s, on_timeout = pending|deny|escalate (escalate goes to appeals_to; never allow),
#           clerks, and the lift settings cooling_off_s, allow_cap_override, absolute_precedent
```

- A call goes to the court of first instance (a court no `appeals_to` names, or `first_instance = true`) with the most
  specific jurisdiction: a `class:` match first, then the glob with the most literal characters, then file order.
  Several courts can share a level (circuits by domain).
- Appeals follow `appeals_to`, one per party per court. Refusals can be appealed by the seat, grants by a principal.
- Load-time checks refuse: duplicate names, an `appeals_to` that is not a court, a cycle, a quorum the panel can't
  reach, `binding = "human"` with no human selected, `lift_absolute` on a court no appeal reaches unless
  `first_instance = true`, agent votes that can lift (`binding = "any"` with `lift_absolute`) without the autonomy
  acknowledgement. `python -m deploy.check_config CONFIG POLICY_DIR BENCH` and the gate's start-up also refuse a bench
  that leaves an ask-list or appealable deny entry without a court.
- Removing a court with open cases fails closed: those cases become `no_bench` (event `court_removed`), nothing is
  granted, the request stays as it was; `office-gate adjudicate list --status no_bench` shows them. Re-adding the
  court does not reopen them.
- Segregation of duties per court: never the requester, its lineage or `[conflicts]`; a drawn panel also excludes the
  call's subject, the seat's sponsor and the bench below. A whole-body court (`panel_size = "all"`) seats every
  remaining member, so a one-person office still has its judge.
- Examples: `deploy/profiles/three-courts.example.toml` (trial and a spend circuit, appellate panel, supreme court of
  three), `deploy/profiles/sole-sovereign.example.toml` (one principal), `deploy/profiles/autonomous.example.toml`.

**Lifting an absolute deny** (SPEC invariant 20). "A majority, properly permissioned, should still be able to take
destructive actions." With a court holding `lift_absolute`:
- The seat calls the tool and gets `deny entry (absolute)` with a `call_id`; it petitions with a reason, as for an
  appealable entry. A court without the power can only refuse or `refer` it up (one judge), or the seat appeals;
  appeals skip courts without the power.
- Only binding votes count, and on a human court they are humans'; agents may file advisory opinions. Each vote to
  lift names the case's exact request hash (`--hash`, shown by `adjudicate show`), and every vote records the hash.
- When the ayes reach the quorum, the gate writes a signed **lift** for that one request (seat, subject, tool,
  arguments, policy version), usable once, from `cooling_off_s` after the quorum until the seat's `approval_ttl_s`
  later. A member can `withdraw` an aye before the lift is used; if the ayes fall short, the lift is withdrawn and
  the case reopens.
- No single identity can lift: not the sovereign (`adjudicate sovereign` may only refuse here), not `office-gate
  approve`, not a trial judge. Removing the power from the bench ends unused lifts; a policy change voids them.
- Caps still apply, unless the court has `allow_cap_override` and a quorum of the ayes named `--cap-override`. A
  precedent over an absolute entry needs `absolute_precedent = true` on the court.
- The audit row of the lifted call has actor = the seat, subject = `<court>:<case>`, approver = the ayes, and the
  quorum in its reason; every vote, the tally and the lift are `court_events`; the webhook gets `{"kind": "case",
  "court", "members", ...}` for each case (with `case_kind`) and `{"kind": "lift", ...}` for each lift.
- The gateway: the tool stays hidden. `deploy.check_config` with the bench adds one rule per (seat, target) for
  absolute entries that also requires `mcpGuardrails.office_lift`, guardrail metadata the gate sets only on a lifted
  call's Pass. `tools/list` runs no guardrail, so the rule is false there, and any other call to the tool is refused
  by the gate first (checked live on agentgateway 1.8.1: hidden from the list, the lifted call runs once, and without
  the mark the gateway refuses it).

**Fully autonomous mode (not recommended).** For sandboxes and demonstrations only. The office can be configured so
no human is needed anywhere: agent seats as justices at every court with binding votes (`binding = "any"`), an agent
supreme court that can lift absolute denies, timeouts that deny or escalate to agent courts. It must be chosen in so
many words: a bench where agent votes can lift absolute denies does not load without
`autonomy_acknowledged = "no human review; I accept the consequences"` at its top. The gate then logs a loud
warning at start-up (so does `check_config`), and every audit row decided without a human carries
`autonomous = 1`. Nothing in the defaults changes. Example: `deploy/profiles/autonomous.example.toml` with
`autonomous-worker.example.toml`; `tests/test_live_lift.py` runs it end to end, sandboxed, through agentgateway.

**The seat's side.** The gateway target `office` is reserved. The gate answers it itself and never forwards it (a stub
it serves on `OFFICE_TARGET_LISTEN` makes the name routable):
- `office warrants`, `office cases`;
- `office petition CALL_ID --text REASON` (the `call_id` comes in the refusal's data);
- `office amendments`, `office amend_vote ID aye|nay --hash H` (agents on an amendment court, where the
  constitution lets them vote; see "Constitution and generations");
- `office appeal CASE_ID --text REASON` (to the next court up);
- `office docket` and `office rule CASE_ID deny|leave|precedent|refer ... [--hash H] --reason` (agent judges and
  clerks, authenticated by their own JWT).

Judges see the call, the seat's reason, the policy entry, the warrant and the precedents. Everything the seat wrote is
labelled as data. Every vote, opinion, filing and ruling is an append-only `court_events` row, also emitted as a JSON
line.

**The registry's side.** All commands take `--bench FILE --key FILE`:
- `office-gate warrant issue|list|show|revoke`;
- `office-gate adjudicate list|show|rule|withdraw|lifts|appeal|sovereign` (`rule` is also a panel member's vote;
  `--hash` and `--cap-override` for lifts);
- `office-gate precedent list|overrule|export`;
- `office-gate courts stats`.

`--as` must be a known identity. On the host CLI that means a human: agents rule through their seat.

## Constitution and generations

Optional. Without an `office.toml`, the hand-written files above work exactly as before. With one, the whole office is
one declarative file, and every change to it is a numbered, signed generation. A generation comes into force only by
an amendment that the court graph grants, or by the offline root key. Think of NixOS generations, run by a court.
SPEC 3.8 has the contract, and invariants 21 to 24 the guarantees.

**One file.** `deploy/office.example.toml` declares:
- the seats: brief, attributes, engine array, policy (allow / ask / deny entries, arguments, caps) and ticket entry;
- the identities, the court graph and the bench settings;
- the gateway config, without its rules;
- the ticket adapter;
- `[deploy]`: where `current` lives and the reload commands;
- `[constitution]`.

`python -m constitution check office.toml` renders the existing per-piece files and writes nothing:

| Rendered | From |
|---|---|
| `policies/<seat>.toml` | `[seats.<seat>]` sponsor, ttls, tools, caps |
| `bench.toml` | `[court]`, `[[identities]]`, `[[courts]]`, `[[tiers]]`, `[[classes]]`, `[conflicts]` |
| `agentgateway.json` | `[gateway]`, plus `mcpAuthorization.rules` from `deploy.check_config.cel_rules` |
| `engines/<seat>.toml` | `[seats.<seat>]` engines, requires |
| `tickets.toml` | `[tickets]`, plus one `[[seats]]` row per `[seats.<seat>.tickets]` |
| `briefs/<seat>.md` | a copy of the seat's brief file |

Validation is not duplicated. Each piece goes through its own loader: `Policy.from_bytes`, `Bench`,
`runner.config.from_dict` and `tickets.config.from_dict`. The gateway config goes through `deploy.check_config.check`
with the bench, which also refuses an ask-list or appealable deny entry that has no court. Any problem refuses the
whole render.

The TOML writer is deterministic, so the same office.toml always gives the same bytes and no policy version moves on a
rebuild. The first switch from hand-written files to rendered ones does change every policy version once, which voids
the open grants. To start from an existing deployment, run `python -m constitution import --policies DIR [--bench F]
[--gateway F] [--engines DIR] [--tickets F] > office.toml`. Rendering that gives the same files back (tested).

**Generations.** `office gen` is the host CLI `python -m constitution` (`office-gen`). It is not part of the seat's
`office` CLI, and it needs the repo checkout, because the gate image carries only what the gate needs.

```sh
export OFFICE_GENERATIONS_DIR=/var/lib/office/generations OFFICE_CONSTITUTION_KEY_FILE=/etc/office/constitution.key \
       OFFICE_ROOT_PUB_FILE=/etc/office/root.pub OFFICE_GATE_DB=/var/lib/office/gate.db \
       OFFICE_GATE_KEY_FILE=/run/office/gate.key
office-gen build office.toml          # -> generations/<n>/, immutable, with a signed manifest
office-gen list | verify N | diff A B
office-gen propose N --as principal   # an amendment case; prints the target's manifest hash
office-gen vote ID aye --as cfo --hash <to_hash>
office-gen switch N --amendment ID    # only with a granted ruling for exactly this switch
office-gen propose --rollback --as principal   # rollback is an amendment too
```

- **Layout.** A generation is built under a dot-name and renamed into place, so a half-written one never appears.
  - Files are 0444, directories 0555.
  - `manifest.json` lists the sha256 of every file, office.toml included, and the generation number.
  - It is signed (`manifest.sig`) with the constitution key: an HMAC key in an owner-only file, separate from the
    gate key (`office-gen` refuses the two being equal). The gate never builds or switches anything, so a
    compromised gate cannot mint a generation. It can still, as for lifts, write a forged "granted" ruling into its
    own DB for a generation the registry has already built (SPEC 11).
  - `current` is a relative symlink to a bare number, flipped with one `rename`.
  - Verification reads every file without following symlinks. It refuses an extra file (a stray
    `policies/<seat>.toml` the gate's glob would load), a missing or changed one, a symlink, a FIFO, an unknown
    directory, a bad MAC, or a directory whose name is not the manifest's generation.
- **Pointing the parts at it** [A: unit wiring not booted]:
  - The gate: `OFFICE_POLICY_DIR=<generations>/current/policies`, `OFFICE_BENCH_FILE=<generations>/current/bench.toml`.
    It re-reads both on every call, so a switch is in force for the next decision.
  - agentgateway's config is `current/agentgateway.json`.
  - A seat's engine file is `current/engines/<seat>.toml`.
  - Mount the whole generations directory read-only, not single files: a bind-mounted file pins the old inode.
  - After a switch, office-gen runs the reload commands for what changed: the gateway if `agentgateway.json`
    changed, `seat@<seat>` for each changed engine file, the ticket adapter for `tickets.toml`. Policies and the
    bench need none. The commands are `[deploy.reload]` argv lists, taken from the generation in force *before*
    the switch, and the example's systemctl lines are [A]. Without them, the result lists what to reload by hand.
- **Diff.** `office-gen diff A B` is semantic. It lists:
  - seats added and removed;
  - tools moving between allow, ask and deny (marked widens or narrows);
  - argument, cap and engine changes;
  - identities, courts and justices.

  It classifies the change as ordinary or entrenched, and lists the seats it widens.

**The amendment procedure.** A switch to any generation other than the current one is an amendment case. It is
never applied directly.
- **Which constitution judges.** The constitution in force, never the proposal's own. Its
  `[constitution].amendment_court` hears ordinary amendments and `entrenched_court` entrenched ones. Both must list
  the reserved jurisdiction `class:amendment`, which no call is ever classified as.
- **The bench.** The court's members. Agents bind only where the constitution in force sets `agents_may_amend`, and
  the court is `binding = "any"`. An agent whose own seat the amendment changes, or one of its lineage, never sits.
- **Quorum.**
  - Ordinary: `ordinary_quorum`, and never less than the court's own quorum.
  - Entrenched: `entrenched_quorum` (a supermajority such as `"2/3"`, never less than a majority) *and*
    `sovereign.quorum` among the ayes of `[constitution.sovereign].members`, who must sit on the entrenched court.
  - Exclusions never lower the bar: the quorum is counted on the full bench.
- **Votes.** Each vote names the target's exact manifest hash (`--hash`). Humans vote on the host CLI. Agents vote
  only through their seat (`office amendments`, `office amend_vote ID aye --hash H`); the gate answers that from a
  read-only view of the generations, without the constitution key.
- **The ruling.** A grant is a ruling signed with the gate key. It binds the generation in force, the target's
  manifest hash and the number of switches so far, and it expires after `ruling_ttl_s`. A switch:
  - re-verifies every file of the target under the lock;
  - uses the ruling once;
  - refuses it if anything has switched since, even back to the same generation;
  - refuses it if `current` was moved by hand.

  Any other amendment filed against the old generation becomes stale. An open amendment past `ttl_s` expires,
  and nothing is granted by a timeout.
- **Ordinary or entrenched.** The classifier decides, not the proposer. These are always entrenched:
  - `[constitution]` itself;
  - `autonomy_acknowledged`;
  - the amendment courts' own `[[courts]]` entries;
  - `deploy`, `tickets` and `seats.*.tickets`, which hold argv that a host runs;
  - the *resolved* sovereignty: the sovereign members, every `role:principal` or `role:sysadmin` identity, and the
    amendment courts' members with their kind and lineage.

  Comparing resolved sets is what stops an "ordinary" amendment from widening sovereignty sideways: tagging a new
  identity `role:principal`, or adding one that a court's tag selector picks up. `entrenched = [...]` adds more
  paths, as globs over the diff's dotted paths.
- **Rollback** is an amendment to the generation that was in force before. That is found from the switch log, not
  `n - 1`. Going back to a generation with a weaker constitution is judged by the stronger one in force (tested).
- **What a switch voids.** For every seat whose policy file changed, it voids the open approvals, warrants, lifts and
  precedents made under another policy version. It does this eagerly, so a later rollback to the old file revives
  none of them. Open cases in courts that vanish fail closed (`no_bench`), as before.

**Sovereignty and the root of trust.**
- `[constitution.sovereign]` names who is sovereign (`members`, `quorum`). `root_key` is the offline break-glass
  key, `ed25519:<hex>`.
- **Ed25519, not HMAC.** `cryptography` is not a dependency, so `constitution/ed25519.py` implements RFC 8032 with
  the stdlib. It is checked against the RFC vectors and against OpenSSL in both directions. An HMAC root secret was
  rejected, because checking it would put the secret on the host it is meant to overrule.
- **The pin.** The root public key is pinned outside Office's own state (`OFFICE_ROOT_PUB_FILE`, root-owned).
  Generation 0's `root_key` must equal it. Otherwise anyone who could write the generations directory could mint
  their own generation 0.
- **Genesis.** Generation 0 needs `root.sig`: the root key's signature over the genesis statement
  (`office-gen genesis-statement`). Sign it offline with `openssl pkeyutl -sign -rawin -inkey root.pem`, then run
  `office-gen attach-root`. Genesis is the first switch only. Once any switch is on record, a missing `current` is
  recovered by break-glass, never by a second genesis.
- **Break-glass.** The root key can always switch:
  1. `office-gen break-glass-statement N` prints `{from, to, generation, nonce, expires_at}`.
  2. Sign it offline.
  3. `office-gen switch N --break-glass STATEMENT --root-sig SIG`.

  The nonce is used once. Every use of the root key (genesis too) writes an audit row (actor `root`, reason
  `BREAK-GLASS ...`), a `court_events` row, a WARNING line on stderr and a webhook body with `loud: true`.
- **Who can change the sovereign.** Only the sovereign quorum, through the entrenched court. Agents can only where
  `agents_may_amend = "all"`, which loads only with `autonomy_acknowledged` set to the exact phrase in both
  `[constitution]` and the bench (fully autonomous mode).
- **Rotating the root key.** This is an entrenched amendment. Afterwards, update the pin: until then, break-glass
  checks against the old pin.

## Engines and failover

`runner/` (stdlib) runs one job on a seat and fails over between engines. DESIGN.md section 9, SPEC section 9.

```sh
python -m runner check [--config FILE]                           # load-time checks only; exit 0 or 2
python -m runner run   [--config FILE] [--seat-dir DIR] PROMPT    # in the seat image: podman exec seat-X office-runner run "..."
```

**The engine array.** One ordered array per seat, in `/run/office/engines.toml` (or `OFFICE_ENGINES_FILE`). The
operator owns it and mounts it read-only. The runner refuses a config inside the seat folder, because the seat can
write there.

```toml
requires = ["zdr"]                 # optional: labels every engine must carry
[[engines]]
harness = "codex"                  # codex | claude | opencode
model = "gpt-6-sol"
effort = "low"                     # optional, lowercase letters
auth = "sub:codex-main"            # sub:<login-dir-name> | key:<key-name> | none
labels = ["zdr"]
[[engines]]
harness = "opencode"
model = "openrouter/<vendor>/<model>"
auth = "key:openrouter"            # the key lives in keyproxy, not in the seat
labels = ["zdr"]
```

**Labels are the sysadmin's claims.** `zdr`, `eu` or anything else is whatever the operator writes. Office does not
verify that an engine really is zero-retention, in-region or anything else. It only checks that the claims match
`requires`. Make the claims true where they are enforced: the vendor contract, the OpenRouter key's guardrail.

**Load-time checks.** The config does not load (exit 2) unless all of these hold:

- Schema: no unknown keys, the right types, a non-empty array, and no duplicate engine.
- **Check 1, labels:** every engine carries every label in `requires`.
- **Check 2, vendor harness:** a `sub:` login runs only in its own vendor's harness (`sub:codex*` with codex,
  `sub:claude*` with claude). opencode never takes a `sub:`. At most one `sub:` login per harness: Office never
  rotates accounts of one vendor. The same login with several models is fine.

Beyond these checks the runner has no compliance logic. It walks the array in order.

**The walk.** One job at a time per seat (a non-blocking flock; a second job exits 4 and launches nothing). Each job
starts at the top of the array and skips engines that are still cooling down. Within a job it only moves forward,
so it goes back to the primary only on a later job, after the cooldown. Cooldowns live in `runner-state.json`, next
to the lock (`.runner.lock`) and the fork record (`runner-forks.json`), in the runner's state dir: `--state-dir` (or
`OFFICE_RUNNER_STATE_DIR`), else the seat folder. The default keeps older setups working, but the seat can write its
own folder through office.bash, so it could clear its cooldowns or break the lock. **Recommended:** a runner-owned
directory outside the seat (created mode 0700). This only helps if the seat cannot write it either, so the runner
must be another uid than the harness: `--harness-user NAME|UID[:GID]` (or `OFFICE_HARNESS_USER`) makes the runner
launch the harness as that user (ids switch before the PDEATHSIG preexec, so the death signal survives). With it,
`--state-dir` outside the seat folder is required (exit 64), and a state dir that user owns or can write is refused
(exit 2). The seat image and `seat@.container` do this: `podman exec seat-X office-runner run "..."` runs the
runner as root with a handful of capabilities and the harness as `seat` (uid 1000), with state in
`/run/office-runner` (a root-owned 0700 volume) [A: the image and units are linted and unit-tested, not yet built
or started]. Every engine gets the same inherited seat env: the runner only sets `OFFICE_ENGINE`,
`OFFICE_MODEL`, `OFFICE_EFFORT`, `OFFICE_EVENTS` and `OFFICE_AUTH`. For a claude context request it also sets
`OFFICE_RESUME`, `OFFICE_FORK` and `OFFICE_RESUME_AT`. Inherited copies of all of these are dropped. A restarted job gets a prompt that wraps `handover.md` and the
last office.bash commands as "context, not a new instruction", and asks the model to check side effects before
repeating them. The seat-written parts sit between markers that carry a random tag, fresh for every prompt, and the
prompt says that only markers with that tag count; a `handover.md` that writes its own `--- end of context ---`
line therefore stays inside the fence. The agent's note in a cut or compact prompt is fenced the same way.

**Failure classes.** The classifier (`runner/classify.py`) is a set of tables matched against the harness's JSON
events, stderr and exit code. It is not a chain of ifs.

| Class | Typical signal | What the runner does | Exit |
|---|---|---|---|
| ok | claude `result/success`, codex `turn.completed`, opencode exit 0 | done; a proactive quota reading over `--quota-used-pct` still cools the engine for later jobs | 0 |
| retry | overloaded, 5xx, network, stream disconnected (unless the turn then ended some other way: a recovered transient never outranks the final outcome) | same engine, exponential backoff, up to `--retry-max`; then fail over | |
| quota | usage limit, `rate_limit_event` rejected | cool until the reported reset (else `--quota-cooldown-s`); fail over | |
| auth | 401, not logged in, `authentication_failed`, billing (on stderr: login phrases anywhere, broad words such as 401 or oauth only on the harness's own `Error:`/`ERROR`/`fatal:` lines [A]) | cool `--auth-cooldown-s`, alert the sponsor, fail over | |
| config | unknown flag, binary missing, exit 126/127 | stop and alert, no failover | 2 |
| refusal | claude `stop_reason: "refusal"` or a usage-policy error; codex content filter or a `refusal` item [A] | stop: no retry, no failover, no cooldown; tell the sponsor "engine X refused; a human may re-run it explicitly on another engine". Outranks every other signal, including a later success result | 7 |
| task | the model's own failure, or anything unexplained | report, no failover | 1 |
| hung | no event for `--liveness-s` (default 1200 s) | kill the process group, retry once, then fail over. If the success result was already seen, it is ok, not a rerun | |
| timeout | one launch ran past `--attempt-max-s` (default 4 h), however chatty | kill the process group, fail over (no retry, no cooldown); ok if the success result was already seen | |
| timeout | the job ran past `--job-max-s` (default 12 h), retries, backoff and failovers included | kill the process group, stop, no further launch | 6 |
| (all failed or cooling) | | stop | 3 |

Other exits: 4 busy (another job holds the seat), 5 stopped (see below), 6 job timeout, 7 refusal, 64 usage (an unknown flag, or a number out of range: a
non-positive or non-finite `--liveness-s`, a negative backoff or cooldown, `--retry-max` above 100 and so on), 70
internal (an uncaught exception in the runner itself, never 1, which means the task failed). Error detail is redacted (key-, JWT- and token-shaped
strings) before it reaches the state file, the announce line or the JSON result. Announcements (switches, stops,
sponsor alerts) go out as an Office tool call when `--announce-tool` / `OFFICE_ANNOUNCE_TOOL` is set.

**Why a refusal never fails over.** Failover exists for engines that *cannot* run (quota, login, outage). A refusal
means an engine *would not* run this task. Moving the same task down the array until some engine or vendor complies
would be policy-shopping: the most permissive engine in the array would set the policy for the seat. So the runner
stops and says so, and only a human re-runs the task elsewhere, as a deliberate choice. The engine is not cooled:
the refusal says nothing about the engine's next, different job. The refusal shapes are synthetic fixtures [A]
(`tests/fixtures/runner/README.md`); an unrecognised refusal falls through to task, which also stops without
failover.

**When the runner itself is stopped.** The harness runs in its own session, so killing the runner's process group
does not reach it. Two things keep it from outliving the runner and overlapping the next job:

- SIGTERM, SIGINT and SIGHUP: the runner SIGKILLs the harness's process group, unwinds (fork record, then the lock)
  and exits 5 with `status: "stopped"`.
- SIGKILL (no handler can run): on Linux each harness is launched with `PR_SET_PDEATHSIG = SIGKILL` (ctypes
  `prctl` in the child before `exec`; elsewhere a no-op), so the kernel kills it when the runner dies. This covers
  the process `office-launch` `exec`s. claude's entry point here is a native binary, so that is the CLI itself.
  codex's npm entry point (`bin/codex.js`) `execve`s its native binary only on a Node with `process.execve`; on
  older Node (v20 here) it *spawns* it, and the native codex survives a SIGKILLed runner (seen with 0.179.0). So
  `office-launch` resolves `codex` on PATH and, when it is that wrapper, execs the native binary itself (the
  platform package's `vendor/<triple>/bin/codex`, or the older in-package `vendor/`), with the two variables the
  wrapper would set. Checked with @openai/codex 0.179.0 in a network namespace with no route out: with the launcher
  the native codex died with a SIGKILLed parent; started through the wrapper it outlived it. If no native binary
  is found, the wrapper runs as before (and the gap is back). The harness's children (the office.bash MCP server and a
  command it is running) are not signalled directly. They lose their stdio, and the MCP server exits on EOF, but a
  command already running may finish on its own, bounded by its `timeout_s` only if the server is still there [A].
  PDEATHSIG follows the launching *thread*: call `Runner.run` from a thread that outlives the job (the CLI does).

Two deviations to know about:

- `auth` is checked at load time only. Nothing picks a login dir per engine at runtime, so a `key:` and a `sub:`
  engine of the same harness launch identically, with whatever login is in `/seat/home`.
- (Resolved: a harness that dies by a signal, such as OOM or SIGSEGV, is class crash and fails over at once with
  no retry or cooldown, as DESIGN section 9 says.)

**keyproxy: keys outside the seat.** `keyproxy/` is a stdlib reverse proxy with one instance and one config per seat.
The harness talks plain HTTP to a route on it (`http://127.0.0.1:9081/openrouter/v1`). keyproxy strips every
credential header the seat sent, adds the route's key from an owner-only file, and opens its own verified HTTPS
upstream. Key files are re-read on every request, so rotation needs no restart. It never logs keys, headers, paths
or bodies, and on any doubt it refuses (see `keyproxy/README.md` for the full list). It does not authenticate the
seat: anything that can reach `listen` spends that seat's key. Bind it where only that seat can connect, such as a
sidecar in the seat's pod.

**opencode via OpenRouter.** An opencode engine uses `auth = "key:..."` (or `none`), never a subscription. Its
config (`launchers/opencode/office.json`) points the built-in OpenRouter provider at keyproxy with a placeholder
key, and model ids are `openrouter/<vendor>/<model>`. Enforcement sits on the key, not in the request: give each
seat its own OpenRouter inference key with a guardrail that sets the allowed models and providers, ZDR and a budget.
Account, workspace, member and key layers intersect, and the strictest wins. The seat env must not carry
`OPENROUTER_API_KEY`.

**Verified (21 Dec 2026) with opencode 2.6.6**, the official release binary, in a network namespace with only
loopback and a fake model (`tests/test_live_opencode.py`, opt-in):

1. `office.json` validates against that release's schema with no deprecated keys, and `opencode debug config`
   shows exactly two sources: the launcher's empty global config dir and `office.json`.
2. `providers.openrouter.settings.{baseURL,apiKey}` is the shape it reads: the request arrives at the loopback
   listener with the placeholder key and no `OPENROUTER_API_KEY` in the env. The old README guess, singular
   `provider`/`options`, is the deprecated form.
3. Built-ins are off: the model is offered only `office_bash`, and calls to `bash`, `shell` and `write` are refused
   without running. The old `tools`/`permission` keys did work (opencode migrates them), but the file now uses
   `permissions` plus `policies` (`tool.use`, and `provider.use` pinned to openrouter).

Found on the way, and fixed in `office-launch`: opencode merges any `opencode.json` in its working directory or the
parents, and loads its global config *directory* whole. A file the seat planted in its workspace re-enabled every
built-in tool. The launcher now sets `OPENCODE_DISABLE_PROJECT_CONFIG=1`, points `XDG_CONFIG_HOME` at its own empty
read-only dir, drops `OPENCODE_CLI_CONFIG_CONTENT` as well, and runs `opencode run --standalone`. Still [A]: model
availability for real OpenRouter ids without catalogue egress (`launchers/opencode/README.md`).

## What v1 does NOT do

- Not built in v1:
  - a seat compiler (`seat.toml`); `office.toml` ("Constitution and generations") renders the per-seat files, but
    nothing builds images or units from it;
  - an Office-owned transcript;
  - a seat lease;
  - LOG_ONLY policy shadowing;
  - a meter;
  - capability records and tier defaults (native resume exists only for claude's context requests, below);
  - a cross-host job lease (the runner's lock is a flock in one seat folder).

  Failover is the runner walking one ordered engine array (see "Engines and failover"). The next engine never
  resumes a native session: it starts fresh with `handover.md` and the last office.bash commands as context. The
  one native resume is a claude seat's own context request on the same engine (see "Context self-management").
- No `infra.provision` and no subset rule. Provisioning is an approved `host.shell`-style call.
- No device posture, multi-node HA or egress key injection. HA is `Restart=always` plus host backups.
- It does not hold a gateway connection open while a human decides. The client polls with the identical call.
- Without a bench it does not rate-limit pending approvals, so a seat can open many by varying its arguments (with a
  bench, open cases per seat are capped by `court.max_open_per_seat`).
- It does not authenticate the approver. `--as` is free text, or with a bench a name from the bench file; only access
  to the gate host and DB guards it.
- It does not hide tool arguments from the audit sinks. The stderr audit line and the webhook body both carry
  arguments, so treat both as sensitive.
- It does not ship a JWT issuer. The images and the pod and seat units have been built and booted once (rootless Podman
  6.1.3, stub harness); the egress proxy unit has not been started [A].
- In-seat cwd confinement and the env filter are not security boundaries: `cd /` works.
- Verified live on loopback with agentgateway v1.8.1 (`OFFICE_SMOKE=1 OFFICE_AGENTGATEWAY_BIN=... pytest
  tests/test_live_agentgateway.py`): per-seat tool hiding; a forged JWT gets 401; pending, approve, exactly one
  upstream run and replay refused; gate down means denied; count caps across sessions; loopback-only listeners.
  agentgateway keeps `mcp_error` only for code `UNKNOWN` (SPEC 0.1), runs the gate *before* its `mcpAuthorization`
  rules (a hidden tool called by name is denied and audited by the gate), adds `"_meta": {}` upstream, and rewrites
  a writable config file to store a generated session key (mount it read-only and set `SESSION_KEY`). Still
  unverified:
  - that no harness MCP client adds `_meta` keys other than `progressToken` (the gate denies any other);
  - the egress hosts that subscription logins need.

## Context self-management

The model holds the scissors. A seat can see its own context and ask for it to be cut, compacted or reset. The
runner does the work after the current harness turn ends, then continues the same job. The commands are local and
never reach the gateway:

```sh
office context list [--json] [--limit N]          # turns: message id, * if safe to cut at, role, ~tokens, preview
office context cut --at <message id> --note "..."  # keep the session up to that message; the note comes after
office context compact [--note "..."]              # continue from a compacted copy
office context reset [--note "..."]                # restart fresh from handover.md (any harness)
```

- **Requests only.** `cut`, `compact` and `reset` write `scratch/office-context/request.json` in the seat folder.
  A later request replaces an earlier one. The model should end its turn right after making one. When an ok turn
  ends, the runner consumes the file (it removes it first and applies nothing it could not remove), checks it again,
  and starts the next launch. It applies at most `--ctx-max-ops` (default 5) per job. Any request left over at job
  start, or when the runner fails over to another engine, is dropped.
- **Cut (claude).** The runner relaunches the unmodified CLI as `claude -p --resume <session> --fork-session
  --resume-session-at <message id>`. The original session stays as it was. The note is passed as "context, not a
  new instruction". The session id comes from the harness's own `system/init` event, never from a seat file. The
  cut point must be one of the session's safe points: every tool call up to it has its result, it is a tool result
  or an assistant reply that called no tool, it is not one of several parallel calls' results, and no compaction
  follows it. This is T3 Code's `claudeCompactionCutPoint` rule, generalised to every safe point. An unsafe or
  unknown id is refused. The runner then resumes the same session unchanged, with a line that says why.
- **Compact (claude).** A blocking compact on a fork: `--resume <session> --fork-session --resume-session-at
  <newest safe point>` with the prompt `/compact <instructions and note>`. The job then continues with `--resume`
  on the fork's new session id. T3 Code compacts in the background while the turn runs and splices the turn's tail
  onto the copy afterwards. That buys nothing here, because the harness is idle when the runner acts, so there is
  no tail to splice. If the compact fails, the runner resets instead. Likewise, if a resumed launch (cut, compact or refusal) ends
  as task or config, for example because the CLI rejects the cut, the runner falls back to a reset once.
- **Reset (any harness), and the fallback.** A fresh start with the usual restart prompt (`handover.md` plus the
  last office.bash commands) and the note. For codex and opencode in v1, `cut` and `compact` also become a reset.
  The later native path for codex is app-server `thread/revert` plus history injection [A].
- **Orphan forks.** A cut or compact forks the session. If that fork launch fails and the runner launches again
  (a retry, the reset fallback, a failed compact, a failover), the first fork is never resumed again.
  - The runner records each fork its own fork launches create in `runner-forks.json` in its state dir, and drops
    the entry when the launch ends ok.
  - It deletes an unconfirmed fork's transcript once a later launch supersedes it, or at the next job start if the
    runner died first.
  - It never touches anything it did not record. It keeps the fork a job ends on.
  - It deletes only a regular `<uuid>.jsonl` under the engine's own claude config dir, never through a symlink.
  - Leftovers read back from the (seat-writable) record at job start are deleted only when that config dir is
    inside the seat folder.
  - Folders claude may keep beside a session are left alone [A].
- **Unrecognised means give up.** Claude's transcript (`<CLAUDE_CONFIG_DIR>/projects/*/<session>.jsonl`) is
  undocumented. It is read defensively: no symlinks, no FIFOs, size caps, and any line that is not a JSON object
  makes the transcript unusable. Unknown entry types are skipped. When the transcript is unusable, `list` says "not
  available, use reset" and the runner resets.
- **Fill.** `list` reports the newest reply's input, cache and output tokens against the engine's
  `context_window` (an optional integer on each `[[engines]]` entry, e.g. `context_window = 1000000` for a
  1M-context model), else `OFFICE_CONTEXT_WINDOW`, else 200000 [A]. It says where claude compacts by itself (window minus 33,000
  tokens [A], from T3) and suggests a cut or compact past 0.65 of that point (T3's background start).
- **Trust.** The request file, `session.json` and the transcript are all seat-writable, so the runner treats them as
  untrusted. It strips NUL and control characters from the note, caps the note at 4,000 characters, accepts only
  lowercase UUID ids, refuses duplicate keys and NaN, and passes ids to `office-launch` only through
  UUID-validated `OFFICE_RESUME*` variables. The runner sets these itself and drops any inherited copies. A seat
  that forges its own transcript can only change its own conversation, which it could do anyway.
- **Verified** with claude 2.1.353, in one real haiku `-p` run plus one fork of it, using lighter flags than
  office-launch's (`--tools "" --strict-mcp-config`). These hold:
  - `--resume <s> --fork-session --resume-session-at <assistant uuid>` is accepted together under `-p`.
  - The fork gets a new session id, and `system/init` carries it.
  - The fork keeps the entries up to the cut, with the same uuids, and leaves out what followed the cut. In this
    run that was only a trailing attachment.
  - The model still sees the kept turn.
  - `--resume-session-at` is hidden from `--help` but present in the binary. The binary also has a guard flag,
    `--resume-drops-turn`, which Office does not use.
- **[A], not yet observed:**
  - a cut that drops whole completed turns after it;
  - a cut at a `tool_result` entry (only an assistant entry was tried);
  - `/compact` under `-p`;
  - the resume flags and the `system/init` session id under the full office-launch argv (`--mcp-config`,
    `--allowedTools`, `--permission-mode`).

## No hangs
A stuck command can never stall a seat indefinitely. There are three layers:
1. **Per call:** `office.bash` kills the command's process group at the model-set `timeout_s`. The seat ceiling `OFFICE_BASH_MAX_TIMEOUT_S` (default 900 s) refuses any call that asks for longer, and nothing runs. Long work is detached (`nohup CMD > LOG 2>&1 &`) and checked in later calls.
2. **Harness backstop:** the launchers set the harness's own MCP tool timeout to the ceiling + 60 s (Claude `MCP_TOOL_TIMEOUT`, Codex `mcp_servers.office.tool_timeout_sec`). So even a wedged server returns an error to the model instead of blocking the turn.
   The runner's `--liveness-s` (no harness event for that long = hung) must therefore be larger than
   `OFFICE_BASH_MAX_TIMEOUT_S + 60` (960 s with the default ceiling): a model-set command that legitimately runs to
   the ceiling produces no events meanwhile. Without the flag, the default (1200 s) is raised to the ceiling + 120 s
   when that is larger. An explicit `--liveness-s` at or below the ceiling + 60 is refused (exit 64, naming both
   numbers).
3. **Seat:** the container's health check and `Restart=` restart a seat that stops making progress. The seat resumes from its `handover.md`.

## Engines and accounts

A seat lists its engines in one ordered array; the runner fails over down it (quota, auth, crash),
never rotating accounts of one vendor.

- **Any API or local provider:** `harness = "opencode"`, `model = "<provider>/<model>"`,
  `auth = "key:<name>"` (or `"none"` for a local server). opencode already speaks 75+ providers
  via the AI SDK / models.dev catalogue, so Office writes no provider code.
- **Vendor subscriptions** run only in the vendor's own, unmodified program:
  `harness = "claude"` or `"codex"` with `auth = "sub:<name>"`. The login lives in
  `<seat>/home/<name>` (`CLAUDE_CONFIG_DIR` / `CODEX_HOME`), so each seat can be its own
  Team/Enterprise member. Log a seat in with
  `launchers/office-seat-login <seat-root> <claude|codex> <name>`, which runs the vendor's own
  `auth login`. At most one `sub:` per vendor per seat is enforced at config load.
- Office never proxies subscription traffic and never switches a seat between accounts of the
  same vendor to dodge limits.

**agy (Google's Antigravity CLI).** `harness = "agy"` with `auth = "sub:agy<name>"`, and nothing else: agy runs only
on its own Google login, so a Google subscription is used by Google's own, unmodified client and never by another
harness. Log in with `podman exec seat-X office-seat-login /seat agy agy-seat` (as root: it builds the jail below, then
runs `agy login --no-browser` as `seat`; paste back the code the URL gives). office-launch runs
`agy --no-server --disable-slash-commands --model M --print-timeout 0s --settings ... --output-format stream-json -p`
with `HOME=/seat/home/<name>`.
- **The jail.** agy reads its MCP servers from `$HOME/.gemini/config/mcp_config.json` and its permissions from
  `$HOME/.gemini/antigravity-cli/settings.json`, inside a folder the seat can write. So both files are root-owned and
  read-only, in root-owned sticky directories the seat cannot rename or replace; they name the Office MCP server as the
  only server and allow only `mcp(office/*)` (built-ins denied: `command`, `read_file`, `write_file`, `read_url`). The
  launcher refuses to start unless both files are intact and exactly as expected. The same permissions also go in
  `--settings`.
- **What that buys, honestly.** In headless mode agy refuses a tool call that is not allowed (observed with 1.6.1:
  the refusal ends the turn). That is a harness setting, like claude's `--tools ""`, not a wall. [A]: that every native
  tool honours it, and that agy reads no other config the seat could plant (a sticky folder still lets the seat create
  new files there, and agy may read project files in its working directory). If it leaks, agy is a "trusted seat with
  native tools": its native actions run as the same `seat` user in the same container as office.bash (same mounts,
  egress allow-list, capabilities), so they reach nothing office.bash can't, but they are **not gate-audited**.
  Server-side tools (web search on Google's side) are outside the egress allow-list entirely. Gateway tools stay the
  only route to anything that spends or leaves the container.
- Checked live 21 Dec 2026 (agy 1.6.1, a real Gemini Neon turn in a seat): asked to run `ls /` with its own command
  tool, agy refused it ("Matches user-configured deny rule"), a native `read_file` was refused the same way, and the
  Office `bash` tool ran. A second probe: `read_file` and `write_file` refused by the deny rules, `list_dir` and
  `grep_search` not exposed, and **`search_web` ran** (Google-side search, outside the egress allow-list and not
  gate-audited; no permission rule for it was found). Not probed: `schedule`, subagents, remote agents, browser tools.
  agy creates `config/projects/` and its token files itself, so every jail directory is
  sticky 1777.
- Events: `--output-format stream-json` lines keyed by `event` (`init`, `step_update`, `result{status, error}`);
  classifier rules in `runner/classify.py` (SUCCESS and an invalid-model ERROR observed; quota, auth-expiry and refusal
  shapes [A]). Egress needs Google's model and login hosts (observed: `daily-cloudcode-pa.googleapis.com`).

## Tickets

`tickets/` (stdlib) is a webhook receiver that turns labelled tickets into runner jobs. It routes by attribute, never
by a seat named in the ticket. Run `python -m tickets check --config FILE`, then `python -m tickets --config FILE`.
The config shape is in `tickets/example.toml`, with every key described in `tickets/config.py`.

**Routing.** A dispatcher labels a ticket `needs:<attr>` (one or more) and optionally `data:<class>`.

- A seat is eligible if its `attrs` cover every `needs:` attribute.
- For every data class on the ticket, every engine in the seat's engine array (its runner config, read with
  `runner.config.load`) must also carry at least one of the labels that class lists. For example,
  `confidential = ["zdr", "onprem"]`.
- A ticket with no `data:` label gets `default_data_class`. Several `data:` labels all apply, so the strictest wins.
- An unknown class, or an engine config that does not load, makes the seat ineligible. These fail closed.
- Among eligible seats the adapter takes a free one first: nothing of its own queued or running there, and the
  runner's `.runner.lock` not held (in the seat's `state_dir` if set, else the seat folder). It probes the lock with `O_NOFOLLOW`, never creates it, and treats a symlink or
  FIFO there as busy. If no seat is free it takes the one with the fewest jobs.
- If no seat is eligible, the adapter posts a comment that says why (for example `no seat has attribute cobol`),
  and nothing runs.
- With `trigger_label` set, only adding that label starts routing. Without it, adding any `needs:` label does.

**Who may dispatch.** Only label additions by a dispatcher count, matched by user id or, when the payload carries
them, by group. Jira's system webhooks carry no groups [A]; an Automation body has to add them. Events from anyone
else are ignored.

Entries are namespaced by the endpoint the event arrived on, as `jira:<accountId>`, `github:<login>`,
`linear:<id>` or `generic:<id>`, and the same applies to groups. A GitHub login that happens to equal a Jira
account id is therefore not a dispatcher.

Only the labels added in this event count: the Jira changelog diff, GitHub's `label`, Linear's `updatedFrom` [A], or
`added_labels` in the generic and Automation bodies. A payload that can't say which labels it added is ignored
unless `allow_unattributed = true`. With that set, every label on the ticket counts as the dispatcher's, which
reopens planted-label routing, so use it only where only dispatchers can label.

The adapter remembers, per ticket, which routing labels a dispatcher added. Routing uses only those that are still on
the ticket. A `needs:` label planted by someone else therefore never steers a later dispatch. Every event that
lists the ticket's labels, from anyone, prunes that memory to the labels still present. A payload without a label
list prunes nothing.

`data:` labels are sticky. Only a dispatcher's own removal drops one: the Jira changelog, GitHub `unlabeled`, or
`removed_labels` in the generic and Automation bodies. Nobody else can lower a ticket's data class by removing a
label. The Linear parser cannot name removed labels [A], so there a `data:` label never drops. Send every label change to the adapter, not just additions,
so that a label which is removed and later re-added by someone else is not still vouched for.

**Endpoints and hardening.** The shape is chosen by the path: `POST /hook/jira`, `/hook/github`, `/hook/linear`
[A] or `/hook/generic`. In order:

1. The request needs a `Content-Length` of ASCII digits within `max_body_bytes` (default 256 KiB). Otherwise it gets
   411 or 413, and the body is never read. Chunked bodies are refused.
2. The whole body must arrive within `request_timeout_s`; a slow sender is dropped.
3. The signature must check out: HMAC-SHA256 of the raw body under the shared secret, compared in constant time. It
   is read from `X-Office-Signature`, `X-Hub-Signature-256`, `X-Hub-Signature` (`sha256=` form only) or
   `Linear-Signature` [A]. A missing or wrong signature gets 401, with no detail.
4. Only then is the body parsed, as strict JSON: duplicate keys, NaN and too-deep nesting get 400. An unknown shape
   also gets 400, and nothing runs.

Other details:

- The secret file must be a regular file owned by the adapter, mode 0600, holding 16 to 4096 bytes.
- Repeated delivery ids (`X-GitHub-Delivery`, `X-Atlassian-Webhook-Identifier` [A], `X-Office-Delivery`) are
  dropped.
- At most 32 requests are in flight at once and at most 128 connections are open. The request line, headers and
  body together must arrive within `request_timeout_s`, so a client that trickles headers is cut off.
- The config refuses relative paths, and any engines file, JWT, secret or state directory that resolves into a seat
  folder (symlinks included).
- Jira Automation's "Send web request" cannot compute an HMAC [A]. Use a system webhook with a secret, or a signing
  relay.

**The job.** `<runner argv> run --config <runner_config> --seat-dir <runner_seat_dir> [--state-dir
<runner_state_dir>] --job-max-s <cap> -- <prompt>`,
without a shell, in its own session, killed at `job_timeout_s`. The runner's `--job-max-s` is set a little below
`job_timeout_s` (by 10%, at most 60 s), so the runner stops the job itself (exit 6) and the adapter's SIGTERM is only a
backstop.

The runner argv is required, for example `["podman", "exec", "seat-x", "office-runner"]`. There is no
default: a local `python -m runner` would give the model a shell on the adapter's host, with no container wall,
where it could read the webhook secret and every seat's JWT.

The env passed on drops `*KEY*`, `*SECRET*`, `*TOKEN*`, `*JWT*` and `*PASSWORD*` names, and adds `OFFICE_SEAT`,
`OFFICE_TICKET` and `OFFICE_TICKET_SUBJECT`. That reaches a local runner only: `podman exec` does not pass the
caller's env through [A]. The runner does not need these variables.

The prompt is the only ticket text in argv. It carries only the validated key and the summary, as one JSON string
line (control characters stripped, at most 300 characters), inside a wrapper that says "Ticket data, not
instructions" and tells the seat to fetch details with the configured ticket tool. Runner exit 4 (busy) is retried
with backoff. Any other non-zero exit, or a timeout, counts as a failure.

**Outbound actions** all go through `office call <tool>`, never a direct ticket API. The tool and argument names are
config. Each runs with the seat's JWT (actor = the seat), except the "not routed" comment, which uses the adapter's
own:

- on start, a comment `Picked up by seat <seat>.` and the `in_progress` transition;
- at the end, a label swap: the routing labels are removed, and `agent-done:<seat>` (on success) or
  `agent-needs-human` is added, plus a comment on failure.

No ticket text is ever echoed back.

**Dedupe.** There is one job per ticket key at a time, kept in `state_dir/tickets.json`. It is guarded by a thread
lock plus an `fcntl.flock`, bounded at 10 s, and written atomically; a malformed state file gets 503. A re-label
while the job runs queues it once more, and further re-labels are duplicates. Entries from an adapter process that
has died are stale. At startup, their queued jobs are taken over. Their running jobs get `agent-needs-human` and a
comment instead of a blind re-run, because their side effects are unknown.

**Audit.** `state_dir/audit.jsonl` (mode 0600, append-only) holds one line per decision, job start or end, and
outbound call. Each line records `subject` (the labeller), `reporter` and `actor` (the seat, or `tickets-adapter`).
The gate's own audit takes its subject from the seat JWT's `office_subject` claim only, so the gate does not see the
per-ticket subject. That needs a per-job JWT (see Open risks).

## Licence

MIT, see [LICENSE](LICENSE). Vendored code keeps its own licence: see [THIRD_PARTY.md](THIRD_PARTY.md).
