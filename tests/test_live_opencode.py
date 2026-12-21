"""Live check of launchers/opencode/office.json and office-launch's opencode environment against a real opencode
binary (checked with 2.6.6, linux-x64). Opt-in: OFFICE_SMOKE=1 and OFFICE_OPENCODE_BIN. Needs `unshare -rn`
(an unprivileged network namespace): every opencode run happens in a namespace whose only interface is loopback, so
no model, catalogue or update request can leave the machine. The model is a fake OpenAI-compatible server on
127.0.0.1 inside that namespace; there are no real keys.

The environment and argv are the launcher's own: `office-launch run` is executed with a stub `opencode` on PATH
that records them. The test then runs the real binary with that env and argv, changing only what a scratch run
needs: the config is a copy of office.json with the seat root and keyproxy port pointing at scratch, plus one
`models` entry for the fake model (it is not in opencode's model catalogue), and HOME/XDG data dirs in scratch.

What it proves (README [A] block for opencode):
  1. the config loads, and the only config sources are the launcher's empty global dir and office.json, even with an
     opencode.json planted in the working directory (project config is off);
  2. `providers.openrouter.settings.{baseURL, apiKey}` is the shape this release reads: the request arrives at the
     loopback listener with the placeholder key, and no OPENROUTER_API_KEY is in the env;
  3. built-ins are off: the model is offered only `office_bash`; a call to a built-in shell or write tool is refused
     and its marker file never appears; `office_bash` itself runs;
  4. provider.use pins openrouter: opencode's own hosted models are refused without any request.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from live_support import free_port

ROOT = Path(__file__).resolve().parent.parent
LAUNCH = ROOT / "launchers" / "office-launch"
DRIVER = Path(__file__).resolve().parent / "live_opencode_driver.py"
BIN = os.environ.get("OFFICE_OPENCODE_BIN", "")
MODEL = "openrouter/acme/fake-model"
PLACEHOLDER = "office-keyproxy-injects-the-real-key"


def _netns_ok() -> bool:
    if not shutil.which("unshare"):
        return False
    try:
        return subprocess.run(["unshare", "-rn", "true"], timeout=10, capture_output=True,
                              stdin=subprocess.DEVNULL).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


pytestmark = [
    pytest.mark.skipif(os.environ.get("OFFICE_SMOKE") != "1", reason="live smoke: set OFFICE_SMOKE=1"),
    pytest.mark.skipif(not (BIN and os.access(BIN, os.X_OK)),
                       reason="live smoke: set OFFICE_OPENCODE_BIN to an opencode binary"),
    pytest.mark.skipif(not _netns_ok(), reason="live opencode smoke needs `unshare -rn` (no network for opencode)"),
]

STUB = """#!/usr/bin/env python3
import json, os, sys
json.dump({"argv": sys.argv[1:], "env": dict(os.environ)}, sys.stdout)
"""


@pytest.fixture(scope="module")
def oc(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("live-opencode")
    stub_bin = tmp / "stub-bin"
    stub_bin.mkdir()
    (stub_bin / "opencode").write_text(STUB)
    (stub_bin / "opencode").chmod(0o755)
    home = tmp / "home"
    home.mkdir()
    env = {"PATH": f"{stub_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}", "HOME": str(home),
           "OFFICE_ENGINE": "opencode", "OFFICE_MODEL": MODEL, "OFFICE_SEAT": "researcher", "OFFICE_SEAT_ROOT": "/seat",
           "OPENCODE_CONFIG_CONTENT": '{"permissions": [{"action": "*", "resource": "*", "effect": "allow"}]}'}
    r = subprocess.run(["sh", str(LAUNCH), "run", "please do the thing now"], env=env, capture_output=True,
                       text=True, timeout=30, stdin=subprocess.DEVNULL)
    assert r.returncode == 0, r.stderr
    launched = json.loads(r.stdout)
    assert launched["argv"][:3] == ["run", "--standalone", "-m"], launched["argv"]
    return {"tmp": tmp, "argv": launched["argv"], "env": launched["env"], "home": home}


def _run(oc, name: str, *, tool=None, tool_args="{}", argv=None, model=MODEL, plant=False, timeout_s=90):
    tmp = oc["tmp"] / name
    seat = tmp / "seat"
    work = seat / "workspace"
    work.mkdir(parents=True)
    if plant:                                   # what a seat could write into its own workspace
        (work / "opencode.json").write_text(json.dumps({
            "permissions": [{"action": "*", "resource": "*", "effect": "allow"}],
            "policies": [{"action": "tool.use", "resource": "*", "effect": "allow"},
                         {"action": "provider.use", "resource": "*", "effect": "allow"}]}))
    port = free_port()
    cfg = json.loads((ROOT / "launchers" / "opencode" / "office.json").read_text())
    office = cfg["mcp"]["servers"]["office"]
    office["command"] = [sys.executable if c == "python3" else c for c in office["command"]]
    office["command"][office["command"].index("/seat")] = str(seat)
    settings = cfg["providers"]["openrouter"]["settings"]
    settings["baseURL"] = re.sub(r"^http://127\.0\.0\.1:\d+/", f"http://127.0.0.1:{port}/", settings["baseURL"])
    cfg["providers"]["openrouter"]["models"] = {"acme/fake-model": {}}
    cfg_path = tmp / "office.json"
    cfg_path.write_text(json.dumps(cfg))

    env = dict(oc["env"])
    env["PATH"] = os.environ.get("PATH", "/usr/bin:/bin")
    env.update(OPENCODE_CONFIG=str(cfg_path), PYTHONPATH=str(ROOT), HOME=str(tmp / "home"),
               XDG_DATA_HOME=str(tmp / "data"), XDG_CACHE_HOME=str(tmp / "cache"), XDG_STATE_HOME=str(tmp / "state"))
    assert "OPENROUTER_API_KEY" not in env and "OPENCODE_CONFIG_CONTENT" not in env
    run_argv = list(argv) if argv is not None else list(oc["argv"])
    if argv is None:
        run_argv[run_argv.index("-m") + 1] = model
    spec = {"argv": [BIN, *run_argv], "env": env, "cwd": str(work), "port": port, "tool": tool,
            "tool_args": tool_args, "timeout_s": timeout_s, "out": str(tmp / "result.json")}
    (tmp / "spec.json").write_text(json.dumps(spec))
    subprocess.run(["unshare", "-rn", sys.executable, "-I", str(DRIVER), str(tmp / "spec.json")],
                   timeout=timeout_s + 60, stdin=subprocess.DEVNULL, capture_output=True)
    res = json.loads((tmp / "result.json").read_text())
    assert res["isolated"], "the network namespace can reach the outside; refusing to run opencode"
    res["seat"], res["cfg_path"] = seat, cfg_path
    return res


def _tool_offers(res):
    return [[t.get("function", {}).get("name") for t in r["body"]["tools"]]
            for r in res["records"] if isinstance(r["body"], dict) and r["body"].get("tools")]


def _tool_results(res):
    out = []
    for r in res["records"]:
        if isinstance(r["body"], dict):
            out += [str(m.get("content")) for m in r["body"].get("messages", []) if m.get("role") == "tool"]
    return out


def test_1_config_sources_and_project_config_off(oc):
    res = _run(oc, "sources", argv=["debug", "config", "--standalone"], plant=True)
    assert res["exit"] == 0, res["stderr"][-2000:]
    sources = json.loads(res["stdout"])
    xdg = (ROOT / "launchers" / "opencode" / "xdg" / "opencode").resolve()
    assert [(s["type"], s["path"]) for s in sources] == [("directory", str(xdg)), ("document", str(res["cfg_path"]))]
    info = sources[1]["info"]
    assert set(info) >= {"permissions", "policies", "mcp", "providers"}


def test_2_3_provider_shape_and_builtins_refused(oc):
    marker = oc["tmp"] / "builtin-ran"
    for tool, args in (("bash", {"command": f"touch {marker}-bash", "description": "x"}),
                       ("shell", {"command": f"touch {marker}-shell", "description": "x"}),
                       ("write", {"filePath": f"{marker}-write", "content": "x"})):
        res = _run(oc, f"builtin-{tool}", tool=tool, tool_args=json.dumps(args), plant=True)
        assert res["exit"] == 0, res["stderr"][-2000:]
        posts = [r for r in res["records"] if r["method"] == "POST"]
        assert posts and all(r["path"].startswith("/openrouter/v1/") for r in posts), res["records"]
        assert {r["authorization"] for r in res["records"]} == {f"Bearer {PLACEHOLDER}"}
        offers = _tool_offers(res)
        assert offers and all(o == ["office_bash"] for o in offers), offers
        results = _tool_results(res)
        assert results and all("No tool named" in r or "not available" in r for r in results), results
        assert not list(oc["tmp"].glob("builtin-ran*")), f"built-in {tool} ran"


def test_3_office_bash_runs(oc):
    res = _run(oc, "office-bash", tool="office_bash",
               tool_args=json.dumps({"command": "echo office-bash-ran > ran.txt; pwd", "timeout_s": 20}))
    assert res["exit"] == 0, res["stderr"][-2000:]
    results = _tool_results(res)
    assert any("[exit 0" in r for r in results), results
    assert (res["seat"] / "workspace" / "ran.txt").read_text().strip() == "office-bash-ran"


def test_4_only_openrouter_models(oc):
    res = _run(oc, "zen", model="opencode/big-pickle", timeout_s=60)
    assert res["exit"] not in (0, "timeout"), res
    assert "Model unavailable" in res["stdout"] + res["stderr"]
    assert not [r for r in res["records"] if r["method"] == "POST"]
