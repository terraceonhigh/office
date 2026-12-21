"""deploy: the agentgateway example config keeps forbidden tools forbidden and the gate fail-closed; quadlet,
env and egress files carry the walls. SPEC sections 4-5, invariants 1, 7, 12. Network-free; no Podman needed."""
import copy
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DEPLOY = ROOT / "deploy"


def example_config():
    return json.loads((DEPLOY / "agentgateway" / "config.example.json").read_text())


def example_policies():
    from gate.policy import Policy
    pols = {}
    for p in sorted((DEPLOY / "policies").glob("*.toml")):
        pol = Policy.load(p)
        pols[pol.seat] = pol
    assert pols, "deploy/policies/ must hold at least one example seat policy"
    return pols


def test_example_config_passes_check():
    from deploy.check_config import check
    assert check(example_config(), example_policies()) == []


def test_cel_rules_omit_denied_and_unlisted_tools(policy_dict):
    from deploy.check_config import cel_rules
    from gate.policy import Policy
    rules = cel_rules({"researcher": Policy.from_dict(policy_dict)})
    text = "\n".join(rules)
    assert '"shell"' not in text                      # mode = deny
    assert '"send_message"' in text and '"read_messages"' in text
    for r in rules:
        assert r.startswith('jwt.sub == "researcher" && mcp.tool.target == ')


def test_check_flags_a_forbidden_tool_added_to_rules():
    from deploy.check_config import check
    cfg = example_config()
    pols = example_policies()
    seat = next(iter(pols))
    cfg["mcp"]["policies"]["mcpAuthorization"]["rules"].append(
        f'jwt.sub == "{seat}" && mcp.tool.target == "host" && mcp.tool.name in ["shell"]')
    assert check(cfg, pols)


@pytest.mark.parametrize("breakage", [
    lambda c: c["mcp"]["policies"]["mcpGuardrails"]["processors"][0].update(failureMode="failOpen"),
    lambda c: c["mcp"]["policies"]["mcpGuardrails"]["processors"][0].pop("failureMode"),
    lambda c: c["mcp"]["policies"]["mcpGuardrails"]["processors"][0]["metadata"].update(actor="request.headers['x-seat']"),
    lambda c: c["mcp"]["policies"]["mcpGuardrails"]["processors"][0]["methods"].pop("tools/call"),
    lambda c: c["mcp"]["policies"]["mcpGuardrails"].update(processors=[]),
    lambda c: c["mcp"]["policies"]["mcpGuardrails"]["processors"].append(
        {"kind": "expression", "methods": {"tools/call": "request"}, "transform": "mcp.params"}),
    lambda c: c["mcp"]["policies"].pop("jwtAuth"),
    lambda c: c["mcp"]["policies"]["jwtAuth"].update(mode="optional"),
    lambda c: c["mcp"]["policies"]["mcpGuardrails"]["processors"][0]["metadata"].update(subject="request.headers['x-subject']"),
    lambda c: c.update(binds=[{"listeners": [{"routes": [{"backends": [{"mcp": {"targets": []}}]}]}]}]),
    lambda c: c["mcp"]["targets"].append({"name": "my_tools", "mcp": {"host": "http://127.0.0.1:7199/mcp"}}),
    # agentgateway 1.8.1 binds stats/readiness on [::] by default (seen live): each must be set to loopback or off
    lambda c: c["config"].pop("statsAddr"),
    lambda c: c["config"].pop("readinessAddr"),
    lambda c: c["config"].update(adminAddr="0.0.0.0:15000"),
    lambda c: c["config"].update(statsAddr="[::]:15020"),
    lambda c: c["gateways"]["office"].update(listeners=[{"name": "x", "routes": []}]),
    lambda c: c["mcp"].update(gateways="other"),
    lambda c: c["mcp"]["policies"]["mcpGuardrails"]["processors"][0].update(host="10.0.0.5:9070"),
    lambda c: c["mcp"]["policies"]["mcpGuardrails"]["processors"][0].update(host="gate.example:9070"),
    lambda c: c["mcp"]["policies"]["mcpGuardrails"]["processors"][0].update(backend="elsewhere"),
])
def test_check_rejects_unsafe_gateway_configs(breakage):
    from deploy.check_config import check
    cfg = copy.deepcopy(example_config())
    breakage(cfg)
    assert check(cfg, example_policies()), "unsafe config passed the check"


@pytest.mark.parametrize("fix", [
    lambda c: c["config"].update(statsAddr="off", readinessAddr="unix:/run/agw-ready.sock"),
    lambda c: c["mcp"]["policies"]["mcpGuardrails"]["processors"][0].update(host="[::1]:9071"),
    lambda c: (c.pop("gateways"), c["mcp"].pop("gateways"), c["mcp"].update(port=3000)),   # the deprecated form
])
def test_check_accepts_safe_variants(fix):
    from deploy.check_config import check
    cfg = copy.deepcopy(example_config())
    fix(cfg)
    assert check(cfg, example_policies()) == []


def test_quadlet_template_walls():
    text = (DEPLOY / "quadlet" / "seat@.container").read_text()
    for needle in ("ContainerName=seat-%i", "EnvironmentFile=", "ReadOnly=true", "DropCapability=ALL",
                   "NoNewPrivileges=true", "Restart=always", "office-seats.network"):
        assert needle in text, needle
    volumes = [l for l in text.splitlines() if l.startswith("Volume=")]
    writable = [v for v in volumes if not v.rstrip().split(":")[-1].split(",").count("ro")]
    assert len(writable) == 1 and ":/seat" in writable[0], volumes
    net = (DEPLOY / "quadlet" / "office-seats.network").read_text()
    assert "Internal=true" in net


def test_seat_env_example_has_required_keys():
    keys = {l.split("=", 1)[0].strip() for l in (DEPLOY / "seat.env.example").read_text().splitlines()
            if l.strip() and not l.lstrip().startswith("#") and "=" in l}
    assert {"OFFICE_SEAT", "OFFICE_ENGINE", "OFFICE_MODEL", "OFFICE_GATEWAY_URL", "OFFICE_SEAT_JWT_FILE",
            "OFFICE_SEAT_ROOT"} <= keys
    assert "OFFICE_SEAT_JWT" not in keys                # the token lives in a file, not the env


def test_egress_proxy_default_deny():
    conf = (DEPLOY / "egress" / "tinyproxy.conf").read_text()
    assert "FilterDefaultDeny Yes" in conf
    allow = [l.strip() for l in (DEPLOY / "egress" / "allow.txt").read_text().splitlines()
             if l.strip() and not l.startswith("#")]
    assert allow and all(l.startswith("^") and l.endswith("$") for l in allow)
    assert not any(l in ("^.*$", "^.+$") for l in allow)
