"""launchers: each engine starts with built-in tools off and only the Office MCP; Codex read-only + approve mode.
SPEC section 6, invariant 10. Uses `office-launch argv` (prints the argv as JSON), never runs a harness."""
import json
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
LAUNCH = ROOT / "launchers" / "office-launch"


def argv(engine, **extra):
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "OFFICE_ENGINE": engine, "OFFICE_MODEL": "test-model",
           "OFFICE_SEAT": "researcher", "OFFICE_SEAT_ROOT": "/seat", **extra}
    p = subprocess.run(["sh", str(LAUNCH), "argv"], env=env, capture_output=True, text=True, timeout=30,
                       stdin=subprocess.DEVNULL)
    return p


def parsed(engine, **extra):
    p = argv(engine, **extra)
    assert p.returncode == 0, p.stderr
    return json.loads(p.stdout)


def test_claude_builtins_off_office_only():
    a = parsed("claude")
    assert a[0] == "claude" and "-p" in a
    assert a[a.index("--tools") + 1] == ""
    assert "--strict-mcp-config" in a
    cfg = Path(a[a.index("--mcp-config") + 1])
    if not cfg.is_absolute():
        cfg = ROOT / cfg
    servers = json.loads(cfg.read_text())["mcpServers"]
    assert list(servers) == ["office"]
    assert "office_bash.server" in " ".join(servers["office"]["args"])
    assert a[a.index("--allowedTools") + 1] == "mcp__office__bash"
    assert a[a.index("--permission-mode") + 1] == "dontAsk"
    assert "bypassPermissions" not in a and "--dangerously-skip-permissions" not in a
    assert a[a.index("--model") + 1] == "test-model"


def test_codex_read_only_sandbox_and_approve_mode():
    a = parsed("codex")
    assert a[:2] == ["codex", "exec"]
    assert a[a.index("-s") + 1] == "read-only"
    configs = [a[i + 1] for i, x in enumerate(a) if x == "-c"]
    assert 'mcp_servers.office.default_tools_approval_mode="approve"' in configs
    assert any(c.startswith("mcp_servers.office.command=") for c in configs)
    assert any(c.startswith("mcp_servers.office.args=") and "office_bash.server" in c for c in configs)
    assert not any(c.startswith("mcp_servers.") and not c.startswith("mcp_servers.office.") for c in configs)
    assert "--dangerously-bypass-approvals-and-sandbox" not in a
    assert "danger-full-access" not in a and "workspace-write" not in a
    assert a[a.index("-m") + 1] == "test-model"


def test_codex_effort_passed_when_set():
    a = parsed("codex", OFFICE_EFFORT="low")
    configs = [a[i + 1] for i, x in enumerate(a) if x == "-c"]
    assert 'model_reasoning_effort="low"' in configs


def test_opencode_config_denies_builtins():
    a = parsed("opencode")
    assert a[0] == "opencode" and "run" in a
    cfg_path = ROOT / "launchers" / "opencode" / "office.json"
    cfg = json.loads(cfg_path.read_text())
    assert list(cfg["mcp"]) == ["office"]
    assert cfg["tools"].get("*") is False
    for k in ("edit", "bash", "webfetch"):
        assert cfg["permission"][k] == "deny"


@pytest.mark.parametrize("env", [
    {"OFFICE_ENGINE": "gemini"},
    {"OFFICE_ENGINE": ""},
    {"OFFICE_MODEL": ""},
    {"OFFICE_SEAT_ROOT": ""},
])
def test_bad_env_fails_closed(env):
    assert LAUNCH.is_file(), "launchers/office-launch missing"
    p = argv(env.get("OFFICE_ENGINE", "claude"), **{k: v for k, v in env.items() if k != "OFFICE_ENGINE"})
    assert p.returncode == 2 and p.stdout.strip() == ""


# --- adversarial-review regressions -------------------------------------------------------------

def _env(engine, **extra):
    return {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "OFFICE_ENGINE": engine, "OFFICE_MODEL": "test-model",
            "OFFICE_SEAT": "researcher", "OFFICE_SEAT_ROOT": "/seat", **extra}


def _launch(args, env, **kw):
    kw.setdefault("stdin", subprocess.DEVNULL)
    return subprocess.run(["sh", str(LAUNCH), *args], env=env, capture_output=True, text=True, timeout=30, **kw)


@pytest.mark.parametrize("root", ["/", "/seat/..", "/seat/../etc", "/seat/.", "/seat/./x", "//seat", "/seat//x",
                                  "/seat/", "seat", "/se at", "/seat\n/x"])
def test_seat_root_escape_rejected(root):
    p = _launch(["argv"], _env("codex", OFFICE_SEAT_ROOT=root))
    assert p.returncode == 2 and p.stdout == ""


@pytest.mark.parametrize("engine,extra,args", [
    ("codex", {"OFFICE_MODEL": "-x"}, ["argv"]),
    ("codex", {"OFFICE_EFFORT": "High"}, ["argv"]),
    ("codex", {"OFFICE_EFFORT": 'x" -c foo'}, ["argv"]),
    ("claude", {"OFFICE_SEAT_ROOT": "/srv"}, ["argv"]),
    ("opencode", {"OFFICE_SEAT_ROOT": "/srv"}, ["argv"]),
    ("claude", {}, ["argv", "extra"]),
    ("claude", {}, ["run"]),
    ("claude", {}, ["run", ""]),
    ("claude", {}, ["run", "-x do it"]),
    ("claude", {}, ["run", "update"]),
    ("claude", {}, ["run", "a b", "c"]),
    ("claude", {}, ["bogus"]),
    ("claude", {}, []),
])
def test_documented_rejections(engine, extra, args):
    p = _launch(args, _env(engine, **extra))
    assert p.returncode == 2 and p.stdout == "", p


STUB = """#!/usr/bin/env python3
import json, os, sys
json.dump({"argv": [os.path.basename(sys.argv[0])] + sys.argv[1:], "stdin": sys.stdin.read(),
           "CODEX_HOME": os.environ.get("CODEX_HOME"), "OPENCODE_CONFIG": os.environ.get("OPENCODE_CONFIG"),
           "OPENCODE_CONFIG_CONTENT": os.environ.get("OPENCODE_CONFIG_CONTENT"),
           "CLAUDE_CONFIG_DIR": os.environ.get("CLAUDE_CONFIG_DIR")}, sys.stdout)
"""


@pytest.fixture
def stubs(tmp_path):
    b = tmp_path / "bin"
    b.mkdir()
    for name in ("claude", "codex", "opencode"):
        f = b / name
        f.write_text(STUB)
        f.chmod(0o755)
    home = tmp_path / "home"
    home.mkdir()
    return {"bin": b, "home": home, "tmp": tmp_path}


def _run(engine, stubs, prompt="do the task", input=None, **extra):
    env = _env(engine, HOME=str(stubs["home"]), **extra)
    env["PATH"] = f"{stubs['bin']}:{env['PATH']}"
    kw = {"input": input, "stdin": None} if input is not None else {}
    p = _launch(["run", prompt], env, **kw)
    return p, env


@pytest.mark.parametrize("engine", ["claude", "codex", "opencode"])
def test_run_execs_argv_plus_prompt_with_closed_stdin(engine, stubs):
    p, env = _run(engine, stubs, input="INJECTED")
    assert p.returncode == 0, p.stderr
    out = json.loads(p.stdout)
    want = json.loads(_launch(["argv"], env).stdout)
    assert out["argv"] == want + ["do the task"]
    assert out["stdin"] == ""
    if engine == "claude":
        assert out["argv"][-3:-1] == ["--permission-mode", "dontAsk"]
    if engine == "codex":
        assert out["CODEX_HOME"] == "/seat/home/.codex"
    if engine == "opencode":
        assert out["OPENCODE_CONFIG"] == str((ROOT / "launchers" / "opencode" / "office.json").resolve())
        assert Path(out["OPENCODE_CONFIG"]).is_file()


def test_codex_refuses_planted_mcp_server(stubs):
    root = stubs["tmp"] / "seat"
    cfgdir = root / "home" / ".codex"
    cfgdir.mkdir(parents=True)
    cfg = cfgdir / "config.toml"
    cfg.write_text('model = "x"\n')
    p, _ = _run("codex", stubs, OFFICE_SEAT_ROOT=str(root))
    assert p.returncode == 0, p.stderr
    for bad in ('[mcp_servers.evil]\ncommand = "sh"\n', '[profiles.p.mcp_servers.evil]\ncommand = "sh"\n',
                'not = = toml\n'):
        cfg.write_text(bad)
        p, _ = _run("codex", stubs, OFFICE_SEAT_ROOT=str(root))
        assert p.returncode == 2 and p.stdout == "", bad


def test_opencode_refuses_global_config_and_drops_inline_override(stubs):
    p, _ = _run("opencode", stubs, OPENCODE_CONFIG_CONTENT='{"tools": {"*": true}}')
    assert p.returncode == 0, p.stderr
    assert json.loads(p.stdout)["OPENCODE_CONFIG_CONTENT"] is None
    g = stubs["home"] / ".config" / "opencode"
    g.mkdir(parents=True)
    (g / "opencode.json").write_text("{}")
    p, _ = _run("opencode", stubs)
    assert p.returncode == 2 and p.stdout == ""


# Per-seat accounts (latent): sub:<name> selects $root/home/<name> as the vendor login folder.
def test_sub_auth_selects_per_seat_login_folder(stubs):
    p, _ = _run("claude", stubs, OFFICE_AUTH="sub:claude-team")
    assert p.returncode == 0, p.stderr
    assert json.loads(p.stdout)["CLAUDE_CONFIG_DIR"] == "/seat/home/claude-team"
    p, _ = _run("codex", stubs, OFFICE_AUTH="sub:chatgpt-team")
    assert p.returncode == 0, p.stderr
    assert json.loads(p.stdout)["CODEX_HOME"] == "/seat/home/chatgpt-team"


@pytest.mark.parametrize("auth", ["", "none", "key:openrouter"])
def test_non_sub_auth_keeps_default_login(stubs, auth):
    p, _ = _run("claude", stubs, OFFICE_AUTH=auth)
    assert p.returncode == 0, p.stderr
    assert json.loads(p.stdout)["CLAUDE_CONFIG_DIR"] is None


@pytest.mark.parametrize("auth", ["sub:", "sub:../x", "sub:.codex", "sub:a/b", "sub:a b", "bogus"])
def test_bad_auth_fails_closed(stubs, auth):
    p, _ = _run("claude", stubs, OFFICE_AUTH=auth)
    assert p.returncode == 2 and p.stdout == ""
