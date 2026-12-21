"""deploy: the agentgateway example config keeps forbidden tools forbidden and the gate fail-closed; quadlet,
env and egress files carry the walls. SPEC sections 4-5, invariants 1, 7, 12. Network-free; no Podman needed."""
import copy
import json
import re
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
    lambda c: c["mcp"].update(port=3001),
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
    # the seat folder, plus the runner's own state dir (root-owned 0700; the seat user can't write it)
    assert sorted(v.split(":")[1] for v in writable) == ["/run/office-runner", "/seat"], volumes
    assert "Secret=office-seat-%i-jwt,type=mount,target=/run/office/seat.jwt,uid=1000,gid=1000,mode=0400" in text
    assert not any("seat.jwt" in v for v in volumes)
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


# --- images and the gateway pod (deploy/images, deploy/quadlet) ------------------------------------------------

def _units():
    return {p.name: p.read_text() for p in (DEPLOY / "quadlet").iterdir() if p.suffix in (".container", ".pod")}


def _keys(text, key):
    return [l.split("=", 1)[1].strip() for l in text.splitlines() if l.startswith(f"{key}=")]


def test_every_container_unit_is_walled():
    for name, text in _units().items():
        if not name.endswith(".container"):
            continue
        for needle in ("ReadOnly=true", "DropCapability=ALL", "NoNewPrivileges=true", "Restart=always"):
            assert needle in text, (name, needle)
        assert "Privileged" not in text and "--privileged" not in text, name
        for v in _keys(text, "Volume"):
            assert v.split(":")[0].startswith(("/srv/office/", "/etc/office/")), (name, v)
        # secrets only through podman secrets or read-only mounts, never as plain Environment= values
        for e in _keys(text, "Environment"):
            assert not re.search(r"(KEY|SECRET|TOKEN|JWT|PASSWORD)=", e.upper()), (name, e)


def test_capabilities_only_where_the_runner_needs_them():
    units = _units()
    for name, text in units.items():
        caps = _keys(text, "AddCapability")
        if name == "seat@.container":
            assert caps == ["SETUID SETGID KILL CHOWN DAC_OVERRIDE FOWNER"], caps
        else:
            assert caps == [], (name, caps)


def test_gateway_pod_users_and_mounts():
    units = _units()
    agw, gate, kp = units["office-agentgateway.container"], units["office-gate.container"], units["seat-keyproxy@.container"]
    assert _keys(agw, "Pod") == ["office-gateway.pod"] and _keys(gate, "Pod") == ["office-gateway.pod"]
    users = {n: _keys(t, "User") for n, t in (("agw", agw), ("gate", gate), ("keyproxy", kp))}
    assert all(len(u) == 1 and not u[0].startswith("0") for u in users.values()), users
    assert len({u[0] for u in users.values()} | {"1000:1000"}) == 4, users          # all distinct from the seat
    assert "/etc/office/agentgateway.json:/etc/office/agentgateway.json:ro" in agw
    assert "target=SESSION_KEY" in agw and "SESSION_KEY=" not in agw.replace("target=SESSION_KEY", "")
    assert "OFFICE_GATE_LISTEN=127.0.0.1:9070" in gate
    assert "/etc/office/policies:/etc/office/policies:ro" in gate
    assert _keys(kp, "Network") == ["container:seat-%i"]                             # the seat's own netns only
    assert "target=/run/keyproxy/openrouter.key" in kp
    for name, text in units.items():
        if name.startswith("seat@"):
            assert "policies" not in text and "agentgateway" not in text and "keyproxy" not in text, name


def test_images_bake_in_no_credentials_and_run_unprivileged():
    seat = (DEPLOY / "images" / "seat.Containerfile").read_text()
    gw = (DEPLOY / "images" / "gateway.Containerfile").read_text()
    for name, text in (("seat", seat), ("gateway", gw)):
        for line in text.splitlines():
            if line.lstrip().startswith(("ENV", "ARG")) or line.startswith("    "):
                assert not re.search(r"(API_KEY|SECRET|TOKEN|PASSWORD|JWT)\s*=", line.upper()), (name, line)
        assert "COPY . " not in text and "ADD " not in text, name
        assert "sha256sum -c" in text, name                                          # downloads are verified
    assert "useradd --uid 1000" in seat and "OFFICE_HARNESS_USER=seat" in seat
    assert "OFFICE_RUNNER_STATE_DIR=/run/office-runner" in seat and "chmod 0700 /run/office-runner" in seat
    assert "COPY gate" not in seat and "COPY keyproxy" not in seat                   # no gate or key code in a seat
    # the root runner is started in WORKDIR /seat (seat-writable): python must never import from the cwd
    assert "PYTHONSAFEPATH=1" in seat and "PYTHONNOUSERSITE=1" in seat
    assert "cd / || exit 70" in seat and "exec python3 -s -P -m runner" in seat
    # the root runner's announcer runs the `office` stub: no user site there either
    assert "python3 -s -m office_bash.cli" in (ROOT / "office_bash" / "office").read_text()
    assert re.search(r"^USER 1103:1103$", gw, re.M)
    ignore = (ROOT / ".containerignore").read_text().split()
    assert ".git" in ignore and ".venv" in ignore and "gate/_gen" in ignore


def test_dash_s_keeps_seat_planted_user_site_code_out(tmp_path):
    """Why office-runner passes -s: with HOME in the seat, a .pth file in the user site runs on startup even with -P.
    Uses the base interpreter (a venv without system site-packages would hide this)."""
    import subprocess
    import sys
    base = getattr(sys, "_base_executable", sys.executable)
    home = tmp_path / "home"
    env = {"HOME": str(home), "PATH": "/usr/bin:/bin"}
    usersite = subprocess.run([base, "-c", "import site; print(site.getusersitepackages())"], env=env,
                              capture_output=True, text=True, timeout=30).stdout.strip()
    if not usersite.startswith(str(home)):
        pytest.skip(f"user site not under HOME here: {usersite!r}")
    Path(usersite).mkdir(parents=True)
    (Path(usersite) / "zz.pth").write_text('import os; open(os.environ["MARK"], "w").write("x")\n')

    def fires(*flags):
        mark = tmp_path / f"mark{len(flags)}"
        subprocess.run([base, *flags, "-c", "pass"], env={**env, "MARK": str(mark)}, timeout=30, cwd="/",
                       capture_output=True)
        return mark.exists()
    if not fires("-P"):
        pytest.skip("this interpreter does not load the user site at all (control did not fire)")
    assert not fires("-s", "-P")
    assert not subprocess.run([base, "-P", "-c", "pass"], env={**env, "MARK": str(tmp_path / "m"),
                                                                "PYTHONNOUSERSITE": "1"}, timeout=30).returncode
    assert not (tmp_path / "m").exists()
