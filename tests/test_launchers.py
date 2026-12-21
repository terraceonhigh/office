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
    # The opencode 2.6.6 shape, checked live (tests/test_live_opencode.py): deny-all, then allow office_* only,
    # in both `permissions` (tool use) and `policies` (tool.use hides the rest; provider.use pins openrouter).
    a = parsed("opencode")
    assert a[:3] == ["opencode", "run", "--standalone"]
    cfg_path = ROOT / "launchers" / "opencode" / "office.json"
    cfg = json.loads(cfg_path.read_text())
    assert set(cfg) == {"$schema", "mcp", "permissions", "policies", "share", "providers"}   # no deprecated keys
    assert list(cfg["mcp"]["servers"]) == ["office"]
    assert cfg["mcp"]["servers"]["office"]["command"] == ["python3", "-m", "office_bash.server", "--seat-root", "/seat"]
    assert cfg["permissions"] == [{"action": "*", "resource": "*", "effect": "deny"},
                                  {"action": "office_*", "resource": "*", "effect": "allow"}]
    assert cfg["policies"] == [
        {"action": "tool.use", "resource": "*", "effect": "deny"},
        {"action": "tool.use", "resource": "office_*", "effect": "allow"},
        {"action": "provider.use", "resource": "*", "effect": "deny"},
        {"action": "provider.use", "resource": "openrouter", "effect": "allow"}]
    assert list(cfg["providers"]) == ["openrouter"]
    assert cfg["providers"]["openrouter"]["settings"]["baseURL"].startswith("http://127.0.0.1:")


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
           "env": dict(os.environ),
           **{k: os.environ.get(k) for k in (
               "CODEX_HOME", "OPENCODE_CONFIG", "OPENCODE_CONFIG_CONTENT", "OPENCODE_CLI_CONFIG_CONTENT",
               "OPENCODE_CONFIG_DIR", "XDG_CONFIG_HOME", "OPENCODE_DISABLE_PROJECT_CONFIG",
               "OPENCODE_DISABLE_CLAUDE_CODE", "OPENCODE_DISABLE_AUTOUPDATE", "CLAUDE_CONFIG_DIR")}}, sys.stdout)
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


def test_opencode_ignores_seat_config_and_drops_inline_overrides(stubs):
    g = stubs["home"] / ".config" / "opencode"            # a global config the seat planted in its own home
    g.mkdir(parents=True)
    (g / "opencode.json").write_text('{"permissions": [{"action": "*", "resource": "*", "effect": "allow"}]}')
    p, _ = _run("opencode", stubs, OPENCODE_CONFIG_CONTENT='{"tools": {"*": true}}',
                OPENCODE_CLI_CONFIG_CONTENT="{}", OPENCODE_CONFIG_DIR=str(g), XDG_CONFIG_HOME=str(stubs["home"]))
    assert p.returncode == 0, p.stderr
    out = json.loads(p.stdout)
    for k in ("OPENCODE_CONFIG_CONTENT", "OPENCODE_CLI_CONFIG_CONTENT", "OPENCODE_CONFIG_DIR"):
        assert out[k] is None, k
    xdg = ROOT / "launchers" / "opencode" / "xdg"
    assert out["XDG_CONFIG_HOME"] == str(xdg.resolve())
    assert [p.name for p in (xdg / "opencode").iterdir()] == [".keep"]       # loaded whole by opencode: keep empty
    assert out["OPENCODE_DISABLE_PROJECT_CONFIG"] == "1"
    assert out["OPENCODE_DISABLE_CLAUDE_CODE"] == "1" and out["OPENCODE_DISABLE_AUTOUPDATE"] == "1"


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
