# OFFICE.md, ponytailed (21 Dec 2026)

This review applies the ladder YAGNI → reuse → stdlib → native feature → existing dependency → one line → custom code to OFFICE.md (commit cb290ab). Security, validation and error handling are never cut. [A] marks anything not verified.

## Verdicts
| OFFICE.md piece | Ladder rung | Verdict |
|---|---|---|
| Separate "hands" container + read-only harness mount (§4, §8) | native feature | **Cut.** Built-in tools are already off in Claude Code (`--tools ""`) and opencode (deny-all). For Codex, run its own sandbox in `read-only` mode so `apply_patch` can't write. `office.bash` runs as a local MCP server in the same container. VERIFIED 21 Dec on Codex 0.172.0 (gpt-6.3-astra): with `-s read-only`, `apply_patch` is rejected ("writing is blocked by read-only sandbox"), while a stdio MCP server's own write succeeds. The MCP server is not confined by Codex's sandbox. It needs `mcp_servers.<name>.default_tools_approval_mode="approve"`; with `auto` or unset, `codex exec` refuses ("requires approval, but approval policy is never"). One container per seat. |
| `seat.toml` + render script ("seat compiler", §5, §15) | native feature | **Cut for v1.** A Podman quadlet template `seat@.container` plus a per-seat env file (engine, model, key) and a per-seat policy file in the gateway config is the whole "compiler". Add `seat.toml` when there are enough seats that hand-editing hurts. |
| `transcript.jsonl` owned by Office (§5, §9) | YAGNI / reuse | **Cut.** Harnesses already keep transcripts, and the gateway audit log plus the `office.bash` log record every action. A handover uses `handover.md` plus the last N audit entries. |
| Seat folder as git with per-turn commits (§5) | existing dependency | **Simplify.** Use a plain folder plus whatever backup or snapshot the host already has (restic, btrfs/zfs snapshots), to storage the seat can't write. Seats may use git in their workspace, as they already do. |
| Seat lease (§5) | native feature | **Cut for v1.** On one host, the container name is unique, so Podman enforces one copy. Add a lease with multi-node. |
| Cedar policy + `policy check` + LOG_ONLY (§6) | existing dependency | **Simplify.** Use agentgateway's own CEL rules (per-JWT tool allow-lists; denied tools are hidden). `policy check` = agentgateway's config validation plus a test that each seat's forbidden tools stay forbidden. Defer LOG_ONLY until there's a policy rollout big enough to need shadowing. |
| Argument-level checks (§6) | custom, small | **Keep, minimal.** agentgateway's authz can't see arguments, so this is one plugin, shared with the approval gate. |
| Spend/rate caps across sessions (§6) | stdlib | **Keep.** A SQL sum over the audit table in the same plugin. Caps are security. |
| `office seat freeze` (§6) | one line | **Keep as one line:** revoke the seat's JWT or key. No command framework. |
| Approval gate (§7) | custom | **Keep. This is the core.** A gateway hook plus SQLite (request hash, policy version, approver, expiry, consumed). Approvers are notified through one webhook; the chat adapters are whoever consumes it. Fail closed. |
| Subject vs actor in audit (§7) | one line | **Keep.** Two fields in the audit record. |
| `office.bash` (§8) | vendor | **Keep.** Vendor FreeHand's bash runtime (MIT) behind a stdio MCP server. Model-set timeouts and detach come with it. |
| Meter after each turn (§3, §8) | YAGNI | **Defer.** Attach to `office.bash` output once a usage source exists per engine. |
| Capability records, switching logic, failover (§9) | YAGNI | **Defer.** v1 = a manual engine switch: edit the env file, restart the container, and the seat reads `handover.md`. Automate failover when it has been needed by hand twice. Keep the rules as policy text: cross-vendor only, never rotate accounts, switching never widens. |
| Tier-aware defaults (§9) | YAGNI | **Defer.** |
| Privileged access / `host.shell` (§10) | reuse | **Already minimal.** It's just a tool in the policy, gated or not. |
| `infra.provision` + subset rule (§11) | YAGNI | **Defer whole section to v2.** v1 provisioning is an approved `host.shell` call that writes a quadlet. The subset rule only matters once a provisioning tool exists; then it is a set comparison. |
| Enterprise identity (§12) | native feature | **One config line.** agentgateway validates JWTs from any OIDC IdP (Entra included). Seat keys in v1 are static JWTs. |
| Device posture (§12) | YAGNI | **Cut** until someone asks. |
| SIEM (§12) | native feature | agentgateway emits OTel; point it at a collector. |
| Egress allow-list (§6) | existing dependency | **Keep** (security). Use a Podman network whose only route out is a tinyproxy/Squid with a domain allow-list (model API + gateway). Key injection at the proxy is deferred to API-key engines. |
| HA (§13) | native feature | **v1 = `Restart=always`** plus host backups. Everything else is later. |
| Phase 0, four arms (§16) | YAGNI | **Two arms:** native vs `office.bash`-only, same model. That's the only open design question. |

## What v1 actually is
1. `seat@.container` (quadlet template). Per seat: an env file (engine, model, effort, seat JWT) and a mounted folder (`brief.md`, `handover.md`, `memory/`, `workspace/`, `scratch/`, `home/`). Egress goes only via the allow-list proxy.
2. Harness started with built-in tools off (Codex: sandbox `read-only` + `default_tools_approval_mode="approve"` on the office server). Its only MCP server is `office.bash`.
3. The `office.bash` stdio MCP server: vendored FreeHand runtime, plus the `office` CLI on PATH (a thin MCP client to the gateway).
4. agentgateway in front of the existing tool servers: per-seat JWT, CEL tool allow-lists, OTel.
5. **The one custom component:** a gateway plugin that does:
   - argument checks;
   - caps summed from the audit table;
   - the approval gate (hash-bound, consumed once, fail closed);
   - audit with subject and actor.
6. In-harness approvals off (OFFICE.md §6 rule). The gateway plugin is the only review.

**New code in v1:** the plugin (a few hundred lines) and a thin MCP wrapper around FreeHand's runtime. Everything else is configuration of Podman, agentgateway, tinyproxy and the harnesses.

## Deferred list (add when real use demands it)
- `seat.toml` and its renderer;
- the transcript;
- the lease;
- LOG_ONLY;
- the meter;
- automatic failover and capability records;
- tier defaults;
- `infra.provision` and the subset rule;
- device posture;
- multi-node HA;
- egress key injection.
