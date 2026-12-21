"""`office policy check` for v1: an agentgateway config must keep every seat's forbidden tools forbidden and the
gate fail-closed (SPEC section 4, invariants 1, 7, 9). Stdlib only.

    python -m deploy.check_config CONFIG.json POLICY_DIR [BENCH.toml]   # exit 0 clean, 1 problems (printed), 2 usage

With a bench file: its courts must cover every ask-list and appealable deny entry, and where a court may lift absolute
deny entries the rules also carry one call-only rule per (seat, target) for them (LIFT_MARK, below).

check() returns a list of problems; empty means the config passed. It is deliberately strict: anything it does
not recognise as safe is a problem, because a missed problem here means a seat can reach a tool it shouldn't.

Checked against agentgateway main a0979709 / v1.8.1 (schema/config.md, crates/agentgateway/src/mcp/*):
- jwtAuth.mode defaults to `optional` (http/jwt.rs), so `strict` is required explicitly.
- With several targets, exposed tool names are `<target>_<tool>` split on the FIRST `_` (mcp/handler.rs DELIMITER,
  mcp/mod.rs mcp_request_name), so a target name containing `_` would be unreachable or mis-resolved: refused.
- `prefixMode: never` with several targets leaves `mcp.tool.target` empty at authorization time, so every rule
  below would deny: it fails closed but breaks every seat, so it is refused too.
"""
from __future__ import annotations

import ipaddress
import json
import sys
from pathlib import Path

from gate.bench import BenchError, load_bench
from gate.court import LIFT_MARK
from gate.policy import Policy, PolicyError

GATE_HOST = "127.0.0.1:9070"             # the default; any loopback ip:port is accepted
# agentgateway 1.8.1 binds stats (15020) and readiness (15021) on all interfaces unless told otherwise (seen live),
# which in a pod on the seats' network would expose them to every seat. Each must be set to loopback, unix: or off.
MGMT_ADDRS = ("adminAddr", "statsAddr", "readinessAddr")
GATEWAY_KEYS = {"port", "bindAddress"}


def _loopback_hostport(v) -> bool:
    if not isinstance(v, str):
        return False
    host, sep, port = v.rpartition(":")
    if not sep or not port.isdigit() or not 0 < int(port) < 65536:
        return False
    host = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _q(s: str) -> str:
    return json.dumps(s, ensure_ascii=False)        # a CEL string literal (JSON escaping is valid CEL escaping)


def cel_rules(policies: dict, bench=None) -> list[str]:
    """One mcpAuthorization rule per (seat, target): the tools with mode allow or gate (ask), plus appealable deny
    entries (a court can lift one, so the gateway must be able to route it; the gate still refuses it until then).
    Absolute deny entries and unlisted tools are absent. The reserved `office` target needs no rule: the gate answers
    those calls before the rules run.

    With a bench where some court may lift absolute deny entries (invariant 20), each seat's absolute entries also get
    a call-only rule per target that requires the guardrail metadata LIFT_MARK. Only the gate sets it, only on the
    Pass of a lifted call, and agentgateway runs the guardrail before these rules; tools/list runs no guardrail, so
    the rule is false there and the tool stays hidden (checked live, tests/test_live_agentgateway.py). Without such a
    bench the output is exactly as before."""
    rules = []
    for seat in sorted(policies):
        pol = policies[seat]
        by_target: dict[str, set] = {}
        for r in pol.tools:
            if r.mode in ("allow", "gate") or (r.mode == "deny" and r.appealable):
                by_target.setdefault(r.target, set()).add(r.name)
        for target in sorted(by_target):
            names = ", ".join(_q(n) for n in sorted(by_target[target]))
            rules.append(f"jwt.sub == {_q(pol.seat)} && mcp.tool.target == {_q(target)} && mcp.tool.name in [{names}]")
    if bench is not None and bench.lifts_absolute:
        for seat in sorted(policies):
            pol = policies[seat]
            by_target = {}
            for r in pol.tools:
                if r.mode == "deny" and not r.appealable:
                    by_target.setdefault(r.target, set()).add(r.name)
            for target in sorted(by_target):
                names = ", ".join(_q(n) for n in sorted(by_target[target]))
                rules.append(f"jwt.sub == {_q(pol.seat)} && mcp.tool.target == {_q(target)} && mcp.tool.name in "
                             f"[{names}] && {LIFT_CEL}")
    return rules


LIFT_CEL = f"mcpGuardrails.{LIFT_MARK} != \"\""


def _get(d, *path):
    for k in path:
        if not isinstance(d, dict) or k not in d:
            return None
        d = d[k]
    return d


def check(config: dict, policies: dict, bench=None) -> list[str]:
    problems: list[str] = []
    try:
        _check(config, policies, problems, bench)
        if bench is not None:
            problems.extend(f"bench: {u}" for u in bench.uncovered(policies))
    except Exception as e:  # noqa: BLE001 - a config the checker can't read is not a safe config
        problems.append(f"config unreadable: {type(e).__name__}: {e}")
    return problems


def _check(config, policies, problems: list[str], bench=None) -> None:
    for seat, pol in policies.items():
        if pol.seat != seat:
            problems.append(f"policy for {seat!r} names seat {pol.seat!r}")
    if not isinstance(config, dict):
        problems.append("config: not an object")
        return
    # binds/routes, backends and services could carry a second path to the tool servers with its own (or no)
    # policies, which this check does not read: v1 uses the `mcp` block only, so anything else is refused.
    # `gateways` only sets a port and bind address; routes attach to it only through `mcp.gateways`.
    for k in sorted(set(config) - {"config", "mcp", "gateways"}):
        problems.append(f"top-level key {k!r} is not allowed (v1 routes everything through the checked `mcp` block)")
    cfg = config.get("config", {})
    if not isinstance(cfg, dict):
        problems.append("config: not an object")
        cfg = {}
    for k in MGMT_ADDRS:
        v = cfg.get(k)
        if v is None:
            problems.append(f"config.{k}: must be set to a loopback ip:port, unix:PATH or off "
                            f"(agentgateway's default may listen on every interface)")
        elif not (v == "off" or (isinstance(v, str) and v.startswith("unix:")) or _loopback_hostport(v)):
            problems.append(f"config.{k}: {v!r} is not loopback, unix: or off")
    mcp = _get(config, "mcp")
    if not isinstance(mcp, dict):
        problems.append("mcp: missing")
        return
    gws = config.get("gateways")
    if gws is not None:
        if not isinstance(gws, dict) or not gws:
            problems.append("gateways: must be a non-empty object")
            gws = {}
        for name, g in gws.items():
            if not isinstance(g, dict) or set(g) - GATEWAY_KEYS or not isinstance(g.get("port"), int):
                problems.append(f"gateways.{name}: only an integer port and a bindAddress are allowed")
        if mcp.get("gateways") not in gws:
            problems.append("mcp.gateways: must name one of the top-level gateways")
        if "port" in mcp:
            problems.append("mcp.port: not with gateways (it opens its own bind on every interface)")
    elif not isinstance(mcp.get("port"), int):
        problems.append("mcp: needs gateways (with a bindAddress) or the deprecated port")
    pols = _get(mcp, "policies")
    if not isinstance(pols, dict):
        problems.append("mcp.policies: missing")
        return

    # identity: strict JWT
    jwt = pols.get("jwtAuth")
    if not isinstance(jwt, dict):
        problems.append("mcp.policies.jwtAuth: missing (seats must authenticate with their JWT)")
    elif jwt.get("mode") != "strict":
        problems.append("mcp.policies.jwtAuth.mode: must be 'strict' (agentgateway's default is 'optional')")

    # tool allow-lists: exactly the rules the policies imply, as plain allow strings
    rules = _get(pols, "mcpAuthorization", "rules")
    if not isinstance(rules, list):
        problems.append("mcp.policies.mcpAuthorization.rules: missing")
    else:
        if not all(isinstance(r, str) for r in rules):
            problems.append("mcp.policies.mcpAuthorization.rules: every rule must be a plain CEL string")
        want = set(cel_rules(policies, bench))
        have = {r for r in rules if isinstance(r, str)}
        for r in sorted(have - want):
            problems.append(f"mcpAuthorization rule not implied by any seat policy: {r}")
        for r in sorted(want - have):
            problems.append(f"mcpAuthorization rule missing (seat policy allows it): {r}")

    # guardrails: exactly one remote processor (the gate), fail-closed, on tools/call requests, actor from jwt.sub
    procs = _get(pols, "mcpGuardrails", "processors")
    if not isinstance(procs, list):
        problems.append("mcp.policies.mcpGuardrails.processors: missing")
        procs = []
    remote = [p for p in procs if isinstance(p, dict) and p.get("kind") == "remote"]
    if len(remote) != 1:
        problems.append(f"mcpGuardrails: need exactly one remote processor (the gate), found {len(remote)}")
    for i, p in enumerate(procs):
        where = f"mcpGuardrails.processors[{i}]"
        if not isinstance(p, dict):
            problems.append(f"{where}: not an object")
            continue
        if p.get("kind") not in ("remote", "expression"):
            problems.append(f"{where}: unknown kind {p.get('kind')!r}")
        if p.get("kind") == "expression" and "transform" in p:
            problems.append(f"{where}: transform rewrites calls after the gate hashed them; not allowed")
        if "failOpen" in json.dumps(p):
            problems.append(f"{where}: failOpen is not allowed")
    for p in remote:
        if p.get("failureMode") != "failClosed":
            problems.append("gate processor: failureMode must be 'failClosed'")
        phase = _get(p, "methods", "tools/call")
        phases = phase if isinstance(phase, list) else [phase]
        if "request" not in phases:
            problems.append("gate processor: methods['tools/call'] must include 'request'")
        md = p.get("metadata")
        if not isinstance(md, dict) or md.get("actor") != "jwt.sub":
            problems.append("gate processor: metadata.actor must be exactly 'jwt.sub'")
        elif md.get("subject", "jwt.office_subject") != "jwt.office_subject":
            problems.append("gate processor: metadata.subject must be absent or exactly 'jwt.office_subject'")
        if not _loopback_hostport(p.get("host")) or any(k in p for k in ("service", "backend")):
            problems.append(f"gate processor: host must be a loopback ip:port such as {GATE_HOST}, with no "
                            f"service or backend (the gate listens on loopback only)")
    if "failOpen" in json.dumps(pols.get("mcpGuardrails", {})):
        problems.append("mcpGuardrails: failOpen is not allowed")

    # targets: names usable as `<target>_<tool>` prefixes
    targets = mcp.get("targets")
    if not isinstance(targets, list) or not targets:
        problems.append("mcp.targets: missing")
        targets = []
    names = [t.get("name") if isinstance(t, dict) else None for t in targets]
    for n in names:
        if not isinstance(n, str) or not n or "_" in n:
            problems.append(f"mcp.targets: name {n!r} must be a non-empty string without '_' (the prefix delimiter)")
    if len(set(map(str, names))) != len(names):
        problems.append("mcp.targets: duplicate target names")
    if mcp.get("prefixMode") == "never" and len(targets) > 1:
        problems.append("mcp.prefixMode 'never' with several targets leaves mcp.tool.target empty; use 'always'")
    if mcp.get("failureMode") == "failOpen":
        problems.append("mcp.failureMode: failOpen is not allowed")


def load_policies(directory) -> dict:
    out = {}
    for p in sorted(Path(directory).glob("*.toml")):
        pol = Policy.load(p)
        if p.stem != pol.seat:
            raise PolicyError(f"{p.name}: file name must be <seat>.toml (seat is {pol.seat!r})")
        out[pol.seat] = pol
    return out


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) not in (2, 3):
        print("usage: python -m deploy.check_config CONFIG.json POLICY_DIR [BENCH.toml]", file=sys.stderr)
        return 2
    try:
        config = json.loads(Path(argv[0]).read_text(encoding="utf-8"))
        policies = load_policies(argv[1])
        bench = load_bench(argv[2]) if len(argv) == 3 else None
    except (OSError, ValueError, PolicyError, BenchError) as e:
        print(f"check_config: {type(e).__name__}: {e}", file=sys.stderr)
        return 1
    if not policies:
        print(f"check_config: no <seat>.toml policies in {argv[1]}", file=sys.stderr)
        return 1
    problems = check(config, policies, bench)
    for p in problems:
        print(p)
    if bench is not None and bench.autonomous:
        print("WARNING: fully autonomous mode: agent votes can lift absolute deny entries with no human review")
    if not problems:
        print(f"ok: {len(policies)} seat(s), {len(cel_rules(policies, bench))} rule(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
