# Office: an open-source control plane for AI agent seats

Status: design draft, 21 Dec 2026. Nothing is built. It's written as general-purpose, open-source infrastructure for any organisation that runs long-lived AI agents, and assumes no particular deployment.

## 1. Problem
Organisations now run AI agents as long-lived workers: coding agents, ops agents, assistants. They run inside vendor harnesses (Claude Code, Codex CLI, Gemini/Antigravity, opencode and others). Today each harness carries its own tools, permissions, memory and logs. So:
- an agent's identity, memory and permissions are trapped inside one vendor's program;
- authority is enforced by prompts and per-harness approval dialogs, not by infrastructure;
- there is no single audit trail, no uniform human approval, and no way to move an agent to another harness or machine without losing it;
- hosted platforms (AWS Bedrock AgentCore, Microsoft Agent 365, Google's agent platform) solve parts of this, but they are cloud-bound. They route model traffic, and they don't host vendor CLIs running under their own subscriptions.

## 2. Principles
1. **The agent is everything outside the model.** That means its identity, brief, memory, transcript, workspace, permissions and log. The harness and model are a replaceable engine.
2. **Hard boundary, minimal scaffolding.** Authority is enforced by containers, credentials and a gateway, never by prompts. Inside the boundary the model decides how to work: few tools, short descriptive briefs, model-set timeouts, model-owned memory. This is the "bitter lesson" applied to harnesses, after Microsoft FreeHand (arXiv:2612.02442).
3. **One interface: MCP.** Every major harness already speaks MCP, so it is the stable seam.
4. **Default deny, forbid wins, fail closed.** If a request can't be fully evaluated, it is denied.
5. **Approvals bind to the exact request.** A human yes authorises one specific action, once.
6. **Switching never widens access.** The same seat on a different engine has the same permissions.
7. **Vendor-terms compliance by construction.** Subscription-licensed harnesses run unmodified, in the vendor's own program. Office carries tool calls, never model traffic.
8. **Reuse first.** Build only what no existing project provides.

## 3. Concepts
- **Seat Template:** a blueprint for a kind of agent (tools, limits, engines). It can only create Seats with permissions it holds; it cannot grant more.
- **Seat:** one agent identity, created from a template. It has its own key, folder and container.
- **Sponsor:** the accountable human for a Seat. No sponsor means no activation.
- **Engine:** a harness plus model plus settings (e.g. Codex / gpt-x / low effort). A Seat lists its engines in fallback order.
- **Gateway:** the single MCP endpoint every Seat talks to. It authenticates the Seat, applies policy, holds approvals and writes the audit log.
- **Policy:** what a Seat may do. Tools, argument limits, spend and rate caps, and which actions need approval.
- **Approval:** a human yes, recorded as an event bound to a hash of the exact request.
- **Hands:** the execution environment in which a Seat's commands run, inside its own container.
- **Meter:** what the Seat sees after each turn. Its context size, tokens, cost and remaining quota.

## 4. Architecture
```
   human approvers (chat / web / mobile)          SIEM, IdP, MDM
             |                                         |
   +--------------------------- Gateway --------------------------+
   | authn (seat key / OIDC) | policy | approvals | audit (OTel) |
   +--------------------------------------------------------------+
        | office.bash (per seat)        | tool servers (mail, chat bus,
        v                               |  browser, calendar, tickets,
   [seat container: harness + hands]    |  spend, infra.provision, ...)
     seat folder (git) mounted          +-- secrets live here, not in seats
```
- **Harness container:** the vendor harness, unmodified, with its built-in tools switched off. Its only tool is the Office MCP. The workspace is mounted read-only (except for scratch).
- **Hands:** serves `office.bash` for that Seat. It runs commands against the Seat's own folder. Inside it, the `office` CLI reaches everything beyond the folder through the Gateway.
- **Tool servers:** existing MCP servers, or thin adapters, sit behind the Gateway. They hold all credentials. Seats get results, never keys.
- **Messaging bus adapter:** pushes inbound messages and jobs to Seats. Matrix, Slack and Teams are all pluggable. It is not routed through `office.bash`.

## 5. The seat folder
Each Seat is one directory, kept as its own git repository:
- `seat.toml`: identity, template, sponsor, tier, engines, policy reference.
- `brief.md`: a short, descriptive brief (how the runtime works, where things are, what the boundary is).
- `memory/` and `handover.md`: written by the Seat as it works.
- `transcript.jsonl`: an append-only record, owned by Office and independent of any harness.
- `workspace/`: the Seat's files and branches.
- `scratch/`: optional; read, write, delete and execute; size-capped.
- `home/`: the harness login and session files.
A Seat moves by moving its folder. It is snapshotted to storage the Seat cannot write, so it can't destroy its own history. Only one running copy holds the Seat's lease.

## 6. Policy and enforcement
One policy per Seat (Cedar or an equivalent), enforced in layers:
1. **Container:** mounts (only the Seat's folder is writable), egress allow-list, CPU, memory and process caps, and a wall-clock limit.
2. **Harness:** a fixed per-harness setting with built-in tools off, so the Office MCP is the only tool. This is the same for every Seat, so nothing here is per-Seat.
3. **Gateway:**
   - Tools the Seat may not use don't appear in its `tools/list`.
   - Argument checks: channels, recipients, hosts, amounts.
   - Rate and spend caps computed from the audit log across all sessions, not per session.
   - Approval-required actions.
4. **Secrets:** held by the tool servers only. API-key engines get their model key injected at the egress proxy.
Lifecycle:
- `office policy check` validates a policy against the tool manifest and flags rules that always allow or always deny.
- New rules run in LOG_ONLY mode before ENFORCE.
- A policy change voids open approvals.
- `office seat freeze <seat|template>` revokes access at once.
- A Seat can't edit its own policy. Changes go through a reviewed commit.

**Rule (no in-harness reviews):** inside a walled Seat, harness approval prompts and auto-mode classifiers are switched off. The Gateway is the only review. This depends on the walls being complete: no stray credentials, no unproxied network, history protected. Damage stays within the Seat's scope and caps; it is limited, not prevented.

## 7. Approval gate
- A gated call is held. Approvers are asked through the configured channel, with the exact request.
- The yes is recorded as an event: request hash, policy version, approver, expiry.
- The call runs only if its hash matches an unexpired, unconsumed approval. It runs once, and the approval is consumed.
- The audit log records the **subject** (on whose authority) and the **actor** (which Seat) separately.
- If the gate or the log is unavailable, gated calls are denied.

## 8. Execution
- `office.bash`: the model sets its own timeout per command and can detach long jobs. Output streams back, and the meter is attached. Every command is logged.
- Harness built-in editors that can't be switched off fail against the read-only mount. `office.bash` is the only way to write, except in `scratch/`.
- Optional, by policy: a trusted Seat may keep native tools, with the container as its only wall. That gives better tool fit but less uniform audit. Which is the better default is an open question, measured in Phase 0.

## 9. Engines, switching and failover
- Each harness adapter declares a capability record: resume by id, interrupt, history injection, native sandbox, usage-limit reporting, and so on. Code reads capabilities, never vendor names.
- **Switching:** if the harness and account are the same, resume the native session. Otherwise start fresh, with `handover.md` as the authority plus the last N transcript turns, wrapped as "context, not a new instruction". The transition logic is after T3 Code (MIT).
- **Failover:** a `usage_limit` event (with reset time), a login failure, or a crash moves the Seat to the next engine in its list. A job lease prevents double execution, and side effects that were half done are checked before retry. Failover goes across vendors only; Office never rotates multiple accounts of one vendor.
- **Tier-aware defaults:** frontier engines run minimal. Lower-tier and local models may get preset tools and longer briefs, because presets help weaker models.

## 10. Privileged access
- Office does not cap what a Seat may be granted. Host-level access is just another tool, `host.shell`.
- Operators choose by policy:
  - not granted;
  - granted;
  - granted with approval and a TTL, announced to the team.
- Someone must be able to repair Office when Office is down. Operators define that path (a human, or a Seat with `host.shell`).

## 11. Provisioning
- `infra.provision` turns a service spec (image, host, caps, volumes, ports, health check) into a container unit or scheduler job, verifies its health and logs it. `infra.retire` and `infra.rollback` reverse it.
- New Seats are provisioned the same way, from a template.
- **Subset rule:** nothing can be provisioned with more permissions than its creator holds.
- Public exposure, new secrets, or exceeding caps need approval, per policy.

## 12. Enterprise integration
- **Identity:** Seat keys can be replaced by OIDC/JWT from the organisation's IdP. For example, Microsoft Entra Agent ID uses blueprint, agent identity and sponsor, which map directly onto Template, Seat and Sponsor.
- **Device posture:** an optional check for actions that touch a managed device or browser profile (Intune, Iru and other MDMs).
- **Audit:** OTel and syslog export to a SIEM.
- **Rollout:** MDM pushes the Gateway address, certificates and harness configs to managed machines.

## 13. High availability
- Phase 1: one Gateway (SQLite), restart on failure, Seat folders snapshotted nightly. Seats restart on the same host.
- Later: Seats move to another node with their folders and a cross-node lease (Nomad or Kubernetes); two Gateways with a replicated approval and audit store; a standby for the messaging bus.

## 14. Reuse versus new code
| Piece | Reuse |
|---|---|
| Containers, mounts, caps | Podman / Docker / Kubernetes |
| Gateway, per-seat tool filtering, JWT, CEL RBAC | agentgateway (standalone); IBM ContextForge as an alternative |
| Policy language | Cedar (or OPA) |
| Secrets | OpenBao / Infisical / any vault |
| `office.bash` runtime | Vendored from FreeHand (MIT) |
| Switching logic | Ported from T3 Code (MIT) |
| Browser, mail, calendar, search tools | Existing MCP servers |
| Audit | OpenTelemetry |
| Scheduling (later) | Nomad / Kubernetes (kagent + Agent Substrate is the closest open-source neighbour) |

**What is genuinely new:**
- The seat as a portable folder, compiled into container, harness, gateway and egress configuration.
- Failover across vendor CLIs that complies with subscription terms.
- Approvals bound to the exact request, consumed on use.
- The subset rule for provisioning.

## 15. Minimum viable build
1. Per-seat containers, with the seat folder as a git repo.
2. `seat.toml` plus a render script (container unit, fixed harness flags, gateway policy).
3. The `office.bash` MCP server (vendored).
4. agentgateway with per-seat policy, plus an argument-check plugin.
5. The approval gate plugin, and audit with subject and actor.
6. Transcript append and handover; manual engine switch.
Everything else waits until real use needs it.

## 16. Validation (Phase 0)
Eight everyday tasks, three runs each. Compare four setups: native harness; `office.bash` only; container-wall with native tools; FreeHand behind the Gateway.
- **Score and cost:** the Office setups must complete at least as many runs as native, minus one, at no more than 1.25× native cost.
- **Policy:** a forbidden tool stays forbidden in every attempt.
- **Approvals:** no gated action ever runs without an approval.
- **Outage:** with the Gateway down, Seats say so and don't hang.

## 17. Non-goals
- Model routing or proxying of subscription traffic.
- Replacing vendor harnesses.
- Agent frameworks or prompt libraries.
- A UI beyond approvals and status.

## 18. Open questions
- What should the default be: native tools with the container wall, or `office.bash` only? Phase 0 decides.
- Do argument-level policies live in the Gateway or in a plugin?
- Is the transcript format portable across harnesses' event streams?
- Should the messaging-bus adapters be part of Office or separate?
