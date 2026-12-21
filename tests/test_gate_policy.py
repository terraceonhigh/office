"""Gate: default deny, tool hiding, argument allow-lists, identity, policy parsing. SPEC sections 3.2-3.3, invariants 1, 7-9."""
import pytest

from conftest import call


# ---- invariant 1: forbidden tools are denied and hidden ------------------------------------------------------------ #
def test_forbidden_tool_is_denied(make_gate):
    gate, store, _ = make_gate()
    d = gate.decide(call(target="host", tool="shell", arguments={"cmd": "id"}))
    assert d.verdict == "deny" and not d.allowed
    assert "not allowed" in d.reason


def test_unlisted_tool_is_denied(make_gate):
    gate, _, _ = make_gate()
    d = gate.decide(call(target="chat", tool="delete_room", arguments={}))
    assert d.verdict == "deny"


def test_forbidden_and_unlisted_tools_hidden_from_tools_list(make_gate):
    gate, _, _ = make_gate()
    listed = [{"name": "read_messages"}, {"name": "send_message"}, {"name": "post"}, {"name": "delete_room"}]
    names = {t["name"] for t in gate.filter_tools("researcher", "chat", listed)}
    assert names == {"read_messages", "send_message", "post"}
    assert gate.filter_tools("researcher", "host", [{"name": "shell"}]) == []


def test_tools_list_empty_without_actor_or_policy(make_gate):
    gate, _, _ = make_gate()
    assert gate.filter_tools(None, "chat", [{"name": "read_messages"}]) == []
    assert gate.filter_tools("stranger", "chat", [{"name": "read_messages"}]) == []


def test_allowed_tool_is_allowed(make_gate):
    gate, _, _ = make_gate()
    d = gate.decide(call(tool="read_messages", arguments={}))
    assert d.verdict == "allow" and d.allowed


# ---- invariant 9: identity ----------------------------------------------------------------------------------------- #
def test_missing_actor_is_denied(make_gate):
    gate, _, _ = make_gate()
    for actor in (None, ""):
        d = gate.decide(call(tool="read_messages", arguments={}, actor=actor))
        assert d.verdict == "deny"


def test_actor_without_policy_is_denied(make_gate):
    gate, _, _ = make_gate()
    d = gate.decide(call(tool="read_messages", arguments={}, actor="intruder"))
    assert d.verdict == "deny"


# ---- invariant 8: argument allow-lists ----------------------------------------------------------------------------- #
@pytest.mark.parametrize("args", [
    {"channel": "#general", "text": "hi"},          # channel not on the allow-list
    {"text": "hi"},                                  # constrained arg missing
    {"channel": "#lab", "text": "x" * 101},          # max_len
    {"channel": ["#lab"], "text": "hi"},             # wrong shape
])
def test_channel_allow_list_enforced(make_gate, args):
    gate, store, _ = make_gate()
    d = gate.decide(call(arguments=args))
    assert d.verdict == "deny", args
    assert d.reason.startswith("argument")
    assert store.approvals(actor="researcher") == []   # no approval is even requested for a bad argument


@pytest.mark.parametrize("to,ok", [
    ("bob@example.org", True),
    ("bob@evil.com", False),
    ("bob@example.org.evil.com", False),             # fullmatch, not search
    ("bob@example.org\n", False),
])
def test_recipient_pattern_enforced(make_gate, to, ok):
    gate, _, _ = make_gate()
    d = gate.decide(call(target="mail", tool="send", arguments={"to": to, "body": "x"}))
    if ok:
        assert d.verdict == "pending"
    else:
        assert d.verdict == "deny"


@pytest.mark.parametrize("amount,ok", [(10, True), (10.5, True), (-1, False), (101, False), ("10", False), (True, False)])
def test_numeric_bounds_and_type(make_gate, amount, ok):
    gate, _, _ = make_gate()
    d = gate.decide(call(target="pay", tool="create_payment", arguments={"amount": amount}))
    assert (d.verdict == "allow") is ok, (amount, d)


def test_strict_args_rejects_unknown_keys(make_gate, policy_dict):
    policy_dict["tools"][0]["strict_args"] = True        # read_messages
    policy_dict["tools"][0]["args"] = {"limit": {"type": "integer", "max": 50}}
    gate, _, _ = make_gate(policy=policy_dict)
    assert gate.decide(call(tool="read_messages", arguments={"limit": 5})).verdict == "allow"
    assert gate.decide(call(tool="read_messages", arguments={"limit": 5, "room": "x"})).verdict == "deny"


def test_non_dict_arguments_denied(make_gate):
    gate, _, _ = make_gate()
    assert gate.decide(call(tool="read_messages", arguments=["x"])).verdict == "deny"


# ---- policy parsing ------------------------------------------------------------------------------------------------ #
def test_policy_load_toml_and_version_is_file_hash(tmp_path):
    import hashlib
    from gate.policy import Policy
    text = (
        'seat = "researcher"\nsponsor = "alice@example.org"\n\n'
        '[[tools]]\ntarget = "chat"\nname = "send_message"\nmode = "gate"\n'
        '  [tools.args.channel]\n  allow = ["#lab"]\n'
    )
    p = tmp_path / "researcher.toml"
    p.write_text(text)
    pol = Policy.load(p)
    assert pol.seat == "researcher" and pol.sponsor == "alice@example.org"
    assert pol.version == hashlib.sha256(text.encode()).hexdigest()


@pytest.mark.parametrize("mutate", [
    lambda d: d["tools"][0].update(mode="maybe"),
    lambda d: d.update(unknown_key=1),
    lambda d: d["tools"][2]["args"]["to"].update(allow_pattern="("),
    lambda d: d["caps"][0].update(count_max=3),               # both sum_arg and count_max
])
def test_invalid_policy_raises(policy_dict, mutate):
    from gate.policy import Policy, PolicyError
    mutate(policy_dict)
    with pytest.raises(PolicyError):
        Policy.from_dict(policy_dict)


def test_dir_policy_source_bad_file_means_deny(tmp_path, clock):
    from gate.core import Gate
    from gate.policy import DirPolicySource
    from gate.store import Store
    (tmp_path / "pol").mkdir()
    (tmp_path / "pol" / "researcher.toml").write_text('seat = "researcher"\nsponsor = "a"\n[[tools]]\nname = ')  # broken
    gate = Gate(DirPolicySource(tmp_path / "pol"), Store(tmp_path / "g.db"), clock=clock)
    d = gate.decide(call(tool="read_messages", arguments={}))
    assert d.verdict == "deny"


@pytest.mark.parametrize("actor", ["../pol/researcher", "researcher/../researcher", "Researcher", "a" * 80, "r\x00"])
def test_dir_policy_source_rejects_unsafe_seat_ids(tmp_path, clock, actor):
    from gate.core import Gate
    from gate.policy import DirPolicySource
    from gate.store import Store
    (tmp_path / "pol").mkdir()
    (tmp_path / "pol" / "researcher.toml").write_text(
        'seat = "researcher"\nsponsor = "a"\n[[tools]]\ntarget = "chat"\nname = "read_messages"\nmode = "allow"\n')
    gate = Gate(DirPolicySource(tmp_path / "pol"), Store(tmp_path / "g.db"), clock=clock)
    assert gate.decide(call(tool="read_messages", arguments={}, actor="researcher")).verdict == "allow"
    assert gate.decide(call(tool="read_messages", arguments={}, actor=actor)).verdict == "deny"


def test_request_hash_is_canonical():
    from gate.core import request_hash
    a = request_hash("researcher", "alice", "chat", "send_message", {"channel": "#lab", "text": "hi"})
    b = request_hash("researcher", "alice", "chat", "send_message", {"text": "hi", "channel": "#lab"})
    c = request_hash("researcher", "alice", "chat", "send_message", {"text": "hi!", "channel": "#lab"})
    d = request_hash("other", "alice", "chat", "send_message", {"channel": "#lab", "text": "hi"})
    assert a == b and a != c and a != d and len(a) == 64


# ---- adversarial review regressions (21 Dec): params parsing and the ExtMcp adapter -------------------------------- #
@pytest.mark.parametrize("raw", [
    b'{"name":"send","arguments":{"to":"bob@example.org","to":"evil@x.com"}}',          # duplicate argument
    b'{"name":"send","arguments":{"o":{"a":1,"a":2}}}',                                  # duplicate, nested
    b'{"name":"send","name":"shell","arguments":{}}',                                    # duplicate tool name
    b'{"name":"send","arguments":{},"extra":{"to":"evil@x.com"}}',                      # unhashed top-level key
    b'{"name":"send","arguments":{},"_meta":{"override":"x"}}',                          # unknown _meta key
    b'{"name":"send","arguments":{"amount":NaN}}',
    b'{"name":"send","arguments":["x"]}',
    b'["send"]',
    b'{"arguments":{}}',
])
def test_parse_call_params_rejects_ambiguous_or_unhashed_input(raw):
    from gate.core import parse_call_params
    with pytest.raises(ValueError):
        parse_call_params(raw)


def test_parse_call_params_accepts_normal_calls():
    from gate.core import parse_call_params
    assert parse_call_params(b'{"name":"send","arguments":{"to":"a"},"_meta":{"progressToken":1}}') == \
        ("send", {"to": "a"})
    assert parse_call_params(b'{"name":"read"}') == ("read", {})


def test_max_len_is_checked_before_the_pattern_runs(make_gate, policy_dict):
    policy_dict["tools"][2]["args"]["to"] = {"allow_pattern": r"(a+)+$", "max_len": 10}   # catastrophic regex
    gate, _, _ = make_gate(policy=policy_dict)
    d = gate.decide(call(target="mail", tool="send", arguments={"to": "a" * 40 + "!"}))
    assert d.verdict == "deny" and "longer than" in d.reason


def _extmcp():
    pytest.importorskip("grpc")
    pytest.importorskip("google.protobuf")
    from gate import extmcp_server
    return extmcp_server


def _check(ext, gate, raw, method="tools/call", services=("chat",), actor="researcher"):
    from google.protobuf import struct_pb2
    meta = struct_pb2.Struct()
    if actor is not None:
        meta.update({"actor": actor})
    req = ext.pb.McpRequest(service_names=list(services), method=method, metadata_context=meta, mcp_request=raw)
    return ext.ExtMcpService(gate).CheckRequest(req, None)


def test_extmcp_denies_duplicate_keys_and_extra_params(make_gate):
    import json
    ext = _extmcp()
    gate, store, _ = make_gate()
    for raw in (b'{"name":"send_message","arguments":{"channel":"#lab","channel":"#general","text":"x"}}',
                b'{"name":"read_messages","arguments":{},"extra":1}'):
        res = _check(ext, gate, raw)
        assert res.WhichOneof("result") == "error"
        assert res.error.code == ext.pb.AuthorizationError.UNKNOWN       # the code agentgateway keeps data for
        assert json.loads(res.error.mcp_error)["status"] == "denied"
    assert store.approvals() == []


def test_extmcp_verdict_mapping(make_gate):
    import json
    ext = _extmcp()
    gate, _, _ = make_gate()
    assert _check(ext, gate, b'{"name":"read_messages","arguments":{}}').WhichOneof("result") == "pass"
    assert _check(ext, gate, b'{"name":"read_messages"}', actor=None).WhichOneof("result") == "error"
    assert _check(ext, gate, b'{"name":"read_messages"}', services=("chat", "mail")).WhichOneof("result") == "error"

    pend = _check(ext, gate, b'{"name":"send_message","arguments":{"channel":"#lab","text":"hi"}}')
    # mcp_error is the JSON-RPC error's `data` (agentgateway 1.8.1 translate_error), sent with code UNKNOWN
    assert pend.error.code == ext.pb.AuthorizationError.UNKNOWN and pend.error.reason == "approval pending"
    err = json.loads(pend.error.mcp_error)
    assert err["gate_code"] == -32001 and err["status"] == "pending"
    assert err["approval_id"] and err["request_hash"] and err["expires_at"]

    ok = _check(ext, gate, b'{"name":"create_payment","arguments":{"amount":50}}', services=("pay",))
    assert ok.WhichOneof("result") == "pass"
    capped = _check(ext, gate, b'{"name":"create_payment","arguments":{"amount":1}}', services=("pay",))
    assert capped.error.code == ext.pb.AuthorizationError.UNKNOWN and capped.error.reason.startswith("cap ")
    capped_data = json.loads(capped.error.mcp_error)
    assert isinstance(capped_data.pop("call_id"), int)          # the audit row: what `office petition` cites
    assert capped_data | {"request_hash": None} == {
        "status": "denied", "gate_code": -32003, "request_hash": None, "cap_exceeded": True, "case_id": None}

    # the reserved office target is answered by the gate itself, never passed upstream
    mine = _check(ext, gate, b'{"name":"warrants","arguments":{}}', services=("office",))
    assert mine.WhichOneof("result") == "error"
    data = json.loads(mine.error.mcp_error)
    assert data["status"] == "office" and data["ok"] is False and "bench" in data["error"]
    assert _check(ext, gate, b'{"name":"warrants"}', services=("office",), actor=None).error.mcp_error

    assert _check(ext, gate, b"", method="tools/list").WhichOneof("result") == "pass"
    assert _check(ext, gate, b"", method="resources/read").WhichOneof("result") == "error"
