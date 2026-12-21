"""Warrants, trial courts, petitions, appellate panels, precedent, sovereign acts (SPEC 3.7, invariants 13-18)."""
import copy
import json
import sqlite3

import pytest

from conftest import BASE_POLICY, call

KEY = b"k" * 32
BENCH = {
    "court": {"panel_size": 3, "petition_min_reason": 20, "max_open_per_seat": 200, "clerks": 1, "reports": True,
              "principal_fallback": False},
    "identities": [
        {"id": "principal", "kind": "human", "tags": ["role:principal", "justice:*"]},
        {"id": "hana", "kind": "human", "tags": ["justice:*"]},
        {"id": "ivo", "kind": "human", "tags": ["justice:*"]},
        {"id": "jun", "kind": "human", "tags": ["justice:chat"]},
        {"id": "clerk", "kind": "agent", "tags": ["justice:*"]},
        {"id": "researcher-2", "kind": "agent", "tags": ["justice:*"], "lineage": "researcher"},
        {"id": "outsider", "kind": "human", "tags": []},
    ],
}
CLERK_POLICY = {"seat": "clerk", "sponsor": "principal", "tools": []}


def court_policy():
    p = copy.deepcopy(BASE_POLICY)
    p["tools"].append({"target": "chat", "name": "delete_message", "mode": "deny", "appealable": True})
    p["caps"].append({"name": "send-rate", "tools": ["chat.send_message"], "count_max": 3, "window_s": 3600})
    return p


@pytest.fixture
def court(tmp_path, clock):
    """court(bench=None, policy=None, key=KEY) -> (gate, store, source)."""
    def _make(bench=None, policy=None, key=KEY, notify=None, db="gate.db"):
        from gate.bench import StaticBench
        from gate.core import Gate
        from gate.policy import Policy, StaticPolicySource
        from gate.store import Store
        pol = Policy.from_dict(policy or court_policy())
        src = StaticPolicySource({pol.seat: pol, "clerk": Policy.from_dict(CLERK_POLICY)})
        store = Store(tmp_path / db)
        return Gate(src, store, clock=clock, notify=notify, bench=StaticBench(bench or BENCH, key)), store, src
    return _make


def only_humans(bench=BENCH):
    b = copy.deepcopy(bench)
    b["identities"] = [i for i in b["identities"] if i["kind"] == "human"]
    return b


def trial_judge(store, case_id):
    return json.loads(store.rows("cases", "case_id = ?", (case_id,))[0]["bench_json"])[0]


# ---- policy and bench ------------------------------------------------------------------------------------------- #
def test_ask_is_an_alias_and_only_deny_entries_are_appealable():
    from gate.policy import Policy, PolicyError
    p = Policy.from_dict({"seat": "s", "sponsor": "x", "tools": [{"target": "a", "name": "b", "mode": "ask"}]})
    assert p.tool("a", "b").mode == "gate"
    with pytest.raises(PolicyError, match="appealable"):
        Policy.from_dict({"seat": "s", "sponsor": "x",
                          "tools": [{"target": "a", "name": "b", "mode": "gate", "appealable": True}]})
    assert not Policy.from_dict({"seat": "s", "sponsor": "x", "tools": [
        {"target": "a", "name": "b", "mode": "deny"}]}).tool("a", "b").appealable      # default absolute


@pytest.mark.parametrize("bad", [
    {"court": {"panel_size": 2}},
    {"identities": [{"id": "a", "kind": "agent", "tags": ["role:principal"]}]},
    {"identities": [{"id": "a", "kind": "human", "tags": ["role:king"]}]},
    {"identities": [{"id": "a", "kind": "human"}, {"id": "A", "kind": "human"}]},
    {"court": {"nope": 1}},
])
def test_bench_validation_is_strict(bad):
    from gate.bench import Bench, BenchError
    with pytest.raises(BenchError):
        Bench(bad)


def test_gate_key_file_must_be_private(tmp_path):
    from gate.bench import BenchError, read_key
    k = tmp_path / "key"
    k.write_bytes(b"x" * 40)
    k.chmod(0o644)
    with pytest.raises(BenchError, match="0600"):
        read_key(k)
    k.chmod(0o600)
    assert read_key(k) == b"x" * 40
    (tmp_path / "link").symlink_to(k)
    with pytest.raises(BenchError):
        read_key(tmp_path / "link")


# ---- warrants --------------------------------------------------------------------------------------------------- #
def test_warrant_allows_scoped_ask_calls_and_cites_itself(court):
    gate, store, _ = court()
    w = gate.issue_warrant("principal", "researcher", {"tools": ["chat.*"]}, note="standing yes for chat")
    d = gate.decide(call())
    assert d.verdict == "allow" and d.reason == f"warrant {w['warrant_id']}"
    row = store.audit()[-1]
    assert row["warrant_id"] == w["warrant_id"] and row["warrant_hash"] == w["body_hash"]
    assert row["subject"] == "principal" and row["actor"] == "researcher" and row["approver"] == "principal"
    assert store.approvals() == []                                 # no pending, no case


def test_only_a_known_principal_issues_and_never_to_itself(court):
    gate, _, _ = court()
    for who in ("hana", "nobody", "clerk", "researcher"):
        with pytest.raises(ValueError, match="principal"):
            gate.issue_warrant(who, "researcher", {"tools": ["chat.*"]})
    bench = copy.deepcopy(BENCH)
    bench["identities"].append({"id": "researcher", "kind": "human", "tags": ["role:principal"]})
    gate2, _, _ = court(bench=bench)
    with pytest.raises(ValueError, match="itself"):
        gate2.issue_warrant("researcher", "researcher", {"tools": ["chat.*"]})


def test_subset_rule_warrant_never_reaches_deny_or_allow_entries(court):
    gate, _, _ = court()
    with pytest.raises(ValueError, match="ask-list"):
        gate.issue_warrant("principal", "researcher", {"tools": ["host.*", "chat.read_messages"]})
    gate.issue_warrant("principal", "researcher", {"tools": ["*.*"]})
    assert gate.decide(call(target="host", tool="shell", arguments={})).verdict == "deny"
    d = gate.decide(call(tool="delete_message", arguments={"id": 1}))
    assert d.verdict == "deny" and "appealable" in d.reason
    # arguments the base policy refuses stay refused
    assert gate.decide(call(arguments={"channel": "#secret", "text": "x"})).verdict == "deny"


def test_policy_caps_and_warrant_caps_still_apply(court):
    gate, _, _ = court()
    gate.issue_warrant("principal", "researcher", {"tools": ["chat.send_message"]})
    verdicts = [gate.decide(call(arguments={"channel": "#lab", "text": f"m{i}"})).verdict for i in range(4)]
    assert verdicts == ["allow", "allow", "allow", "deny"]          # send-rate cap 3


def test_warrant_own_count_cap(court):
    gate, _, _ = court()
    gate.issue_warrant("principal", "researcher", {"tools": ["chat.send_message"]},
                       caps={"count_max": 1, "window_s": 3600})
    assert gate.decide(call(arguments={"channel": "#lab", "text": "a"})).verdict == "allow"
    assert gate.decide(call(arguments={"channel": "#lab", "text": "b"})).verdict == "pending"


def test_warrant_scope_in_out_ambiguous(court, clock):
    gate, store, _ = court()
    w = gate.issue_warrant("principal", "researcher", {"tools": ["chat.send_message"], "args": {
        "channel": {"allow": ["#lab"]}, "priority": {"allow": ["low"]}}})
    out = gate.decide(call(arguments={"channel": "#ops", "text": "x", "priority": "low"}))
    assert out.verdict == "pending" and store.rows("cases", "case_id=?", (out.case_id,))[0]["kind"] == "ask"
    amb = gate.decide(call(arguments={"channel": "#lab", "text": "x"}))       # constrained arg missing
    case = store.rows("cases", "case_id=?", (amb.case_id,))[0]
    assert amb.verdict == "pending" and case["kind"] == "warrant" and case["warrant_id"] == w["warrant_id"]
    ok = gate.decide(call(arguments={"channel": "#lab", "text": "x", "priority": "low"}))
    assert ok.verdict == "allow"
    unevaluable = gate.decide(call(arguments={"channel": "#lab", "text": "y", "priority": ["low"]}))
    assert store.rows("cases", "case_id=?", (unevaluable.case_id,))[0]["kind"] == "warrant"


def test_scope_eval_strict_args():
    from gate.court import scope_eval
    sc = {"tools": ["chat.send_message"], "args": {}, "strict_args": True}
    assert scope_eval(sc, "chat", "send_message", {"x": 1}) == "out"
    assert scope_eval(dict(sc, strict_args=False), "chat", "send_message", {"x": 1}) == "in"
    assert scope_eval(sc, "chat", "other", {}) == "out"


def test_warrant_not_before_expiry_and_revocation(court, clock):
    gate, _, _ = court()
    w = gate.issue_warrant("principal", "researcher", {"tools": ["chat.*"]}, not_before=clock.t + 10,
                           expires_at=clock.t + 100)
    assert gate.decide(call(arguments={"channel": "#lab", "text": "early"})).verdict == "pending"
    clock.advance(20)
    assert gate.decide(call(arguments={"channel": "#lab", "text": "on time"})).verdict == "allow"
    clock.advance(100)
    assert gate.decide(call(arguments={"channel": "#lab", "text": "late"})).verdict == "pending"
    w2 = gate.issue_warrant("principal", "researcher", {"tools": ["chat.*"]})
    assert gate.decide(call(arguments={"channel": "#lab", "text": "a"})).verdict == "allow"
    with pytest.raises(ValueError, match="principal"):
        gate.revoke_warrant(w2["warrant_id"], "hana")
    gate.revoke_warrant(w2["warrant_id"], "principal", "done")
    assert gate.decide(call(arguments={"channel": "#lab", "text": "b"})).verdict == "pending"
    with pytest.raises(ValueError, match="revoked"):
        gate.revoke_warrant(w2["warrant_id"], "principal")
    assert w["warrant_id"] != w2["warrant_id"]


def test_irrevocable_warrant_needs_expiry_and_sysadmin_to_revoke(court, clock):
    gate, _, _ = court()
    with pytest.raises(ValueError, match="expiry"):
        gate.issue_warrant("principal", "researcher", {"tools": ["chat.*"]}, revocable=False)
    w = gate.issue_warrant("principal", "researcher", {"tools": ["chat.*"]}, revocable=False,
                           expires_at=clock.t + 60)
    with pytest.raises(ValueError, match="irrevocable"):
        gate.revoke_warrant(w["warrant_id"], "principal")


@pytest.mark.parametrize("tamper", ["body", "sig", "hash", "grantee"])
def test_tampered_warrant_never_matches(court, tmp_path, tamper):
    gate, store, _ = court()
    w = gate.issue_warrant("principal", "researcher", {"tools": ["chat.read_messages_x", "chat.send_message"],
                                                       "args": {"channel": {"allow": ["#ops"]}}})
    db = sqlite3.connect(tmp_path / "gate.db")
    body = json.loads(db.execute("SELECT body_json FROM warrants").fetchone()[0])
    if tamper == "body":                      # widen the scope in place
        body["scope"]["args"] = {}
        db.execute("UPDATE warrants SET body_json = ?", (json.dumps(body, sort_keys=True, separators=(",", ":")),))
    elif tamper == "sig":
        db.execute("UPDATE warrants SET sig = ?", ("0" * 64,))
    elif tamper == "hash":
        db.execute("UPDATE warrants SET body_hash = ?", ("0" * 64,))
    else:                                     # move it to another seat
        db.execute("UPDATE warrants SET grantee = 'clerk'")
    db.commit()
    db.close()
    d = gate.decide(call(arguments={"channel": "#lab" if tamper == "body" else "#ops", "text": "x"}))
    assert d.verdict == "pending", (tamper, d)
    if tamper == "sig":
        assert [x["verified"] for x in gate.warrants()] == [False]
    assert w


def test_policy_change_voids_warrants(court):
    gate, _, src = court()
    gate.issue_warrant("principal", "researcher", {"tools": ["chat.*"]})
    assert gate.decide(call()).verdict == "allow"
    from gate.policy import Policy
    p = court_policy()
    p["approval_ttl_s"] = 1800
    src.set("researcher", Policy.from_dict(p))
    assert gate.decide(call(arguments={"channel": "#lab", "text": "after"})).verdict == "pending"
    assert gate.warrants(live_only=True) == []


def test_fail_closed_when_warrant_store_or_key_unreadable(court, tmp_path):
    gate, _, _ = court(key=b"short")
    d = gate.decide(call())
    assert d.verdict == "deny" and d.reason.startswith("fail-closed")
    gate, store, _ = court()
    gate.issue_warrant("principal", "researcher", {"tools": ["chat.*"]})
    db = sqlite3.connect(tmp_path / "gate.db")
    db.execute("DROP TABLE warrants")
    db.commit()
    db.close()
    d = gate.decide(call(arguments={"channel": "#lab", "text": "z"}))
    assert d.verdict == "deny" and d.reason.startswith("fail-closed")
    # allow-list tools never touch the court, so they keep working
    assert gate.decide(call(tool="read_messages", arguments={})).verdict == "allow"


def test_bench_file_unreadable_fails_closed(tmp_path, clock):
    from gate.bench import FileBench
    from gate.core import Gate
    from gate.policy import Policy, StaticPolicySource
    from gate.store import Store
    pol = Policy.from_dict(court_policy())
    g = Gate(StaticPolicySource({"researcher": pol}), Store(tmp_path / "g.db"), clock=clock,
             bench=FileBench(tmp_path / "missing.toml", tmp_path / "missing.key"))
    assert g.decide(call()).reason.startswith("fail-closed")


# ---- trial court: ask ------------------------------------------------------------------------------------------- #
def test_ask_is_referred_to_a_trial_judge_never_the_requester_or_its_lineage(court):
    gate, store, _ = court()
    seen = set()
    for i in range(40):
        d = gate.decide(call(arguments={"channel": "#lab", "text": f"t{i}"}))
        assert d.verdict == "pending" and d.case_id
        seen.add(trial_judge(store, d.case_id))
    assert "researcher-2" not in seen and "researcher" not in seen and "outsider" not in seen
    assert seen <= {"principal", "hana", "ivo", "jun", "clerk"}


def test_leave_is_one_time_for_the_exact_request(court):
    gate, store, _ = court(bench=only_humans())
    d = gate.decide(call())
    judge = trial_judge(store, d.case_id)
    gate.rule(d.case_id, judge, "leave", reason="fine")
    assert gate.decide(call()).verdict == "allow"
    again = gate.decide(call())
    assert again.verdict == "pending" and again.case_id != d.case_id        # leave is spent
    changed = gate.decide(call(arguments={"channel": "#lab", "text": "other"}))
    assert changed.verdict == "pending"


def test_deny_sticks_no_judge_reroll_then_seat_appeals_to_a_panel(court):
    gate, store, _ = court(bench=only_humans())
    d = gate.decide(call())
    judge = trial_judge(store, d.case_id)
    gate.rule(d.case_id, judge, "deny", reason="not now")
    again = gate.decide(call())
    assert again.verdict == "deny" and d.case_id in again.reason
    assert len(store.rows("cases", "stage='trial'")) == 1                    # no second trial for the same call
    with pytest.raises(ValueError, match="characters"):
        gate.appeal(d.case_id, "researcher", "pls")
    ap = gate.appeal(d.case_id, "researcher", "the channel is the team's own; this is routine")
    panel = json.loads(ap["bench_json"])
    assert len(panel) == 3 and judge not in panel and "researcher-2" not in panel
    with pytest.raises(ValueError, match="already appealed"):
        gate.appeal(d.case_id, "researcher", "the channel is the team's own; this is routine")
    gate.rule(ap["case_id"], panel[0], "leave", reason="discretion")
    gate.rule(ap["case_id"], panel[1], "deny", reason="no")
    assert gate.decide(call()).verdict == "pending"                          # on appeal until all have voted
    gate.rule(ap["case_id"], panel[2], "precedent", outcome="allow", vary=["text"], reason="ok")
    assert store.rows("cases", "case_id=?", (ap["case_id"],))[0]["outcome"] == "allow"
    assert gate.decide(call()).verdict == "allow"                            # leave (no precedent majority)
    assert gate.decide(call()).verdict == "deny"                             # spent; the trial deny stands again
    with pytest.raises(ValueError, match="final"):
        gate.appeal(ap["case_id"], "researcher", "the channel is the team's own; this is routine")
    votes = [e for e in store.rows("court_events", "case_id=? AND kind='vote'", (ap["case_id"],))]
    assert [v["who"] for v in votes] == panel[:3] and all(json.loads(v["data_json"])["reason"] for v in votes)


def test_trial_precedent_generalises_only_over_named_arguments(court):
    gate, store, _ = court(bench=only_humans())
    d = gate.decide(call(arguments={"channel": "#lab", "text": "hello"}))
    with pytest.raises(ValueError, match="does not have"):
        gate.rule(d.case_id, trial_judge(store, d.case_id), "precedent", outcome="allow", vary=["nope"])
    gate.rule(d.case_id, trial_judge(store, d.case_id), "precedent", outcome="allow", vary=["text"])
    assert gate.decide(call(arguments={"channel": "#lab", "text": "hello"})).verdict == "allow"
    r = gate.decide(call(arguments={"channel": "#lab", "text": "anything else"}))
    assert r.verdict == "allow" and r.reason.startswith("precedent p-")
    assert store.audit()[-1]["precedent_id"]
    # pinned values, the key set and the varied type all bind
    assert gate.decide(call(arguments={"channel": "#ops", "text": "x"})).verdict == "pending"
    assert gate.decide(call(arguments={"channel": "#lab", "text": "x", "extra": 1})).verdict == "pending"


def test_deny_shape_precedent_refuses_later_calls(court):
    gate, store, _ = court(bench=only_humans())
    d = gate.decide(call(arguments={"channel": "#ops", "text": "a"}))
    gate.rule(d.case_id, trial_judge(store, d.case_id), "precedent", outcome="deny", vary=["text"])
    r = gate.decide(call(arguments={"channel": "#ops", "text": "b"}))
    assert r.verdict == "deny" and "refused" in r.reason


def test_tampered_precedent_is_ignored(court, tmp_path):
    gate, store, _ = court(bench=only_humans())
    d = gate.decide(call(arguments={"channel": "#lab", "text": "a"}))
    gate.rule(d.case_id, trial_judge(store, d.case_id), "precedent", outcome="deny", vary=[])
    db = sqlite3.connect(tmp_path / "gate.db")
    body = json.loads(db.execute("SELECT body_json FROM precedents").fetchone()[0])
    body["outcome"] = "allow"
    body["shape"]["varied"] = {"channel": "string", "text": "string"}
    body["shape"]["pinned"] = {}
    db.execute("UPDATE precedents SET body_json=?, outcome='allow'", (json.dumps(body),))
    db.commit()
    db.close()
    assert gate.decide(call(arguments={"channel": "#ops", "text": "z"})).verdict == "pending"


def test_who_may_rule(court, clock):
    delegated = {"identities": [{"id": "principal", "kind": "human", "tags": ["role:principal"]},
                                {"id": "hana", "kind": "human", "tags": ["justice:mail"]},
                                {"id": "clerk", "kind": "agent", "tags": ["justice:*"]}]}
    delegated["classes"] = [{"name": "chat-routine", "tools": ["chat.*"], "agents_bind": True}]  # earned autonomy
    gate, store, _ = court(bench=delegated)
    d = gate.decide(call())
    assert trial_judge(store, d.case_id) == "clerk"                 # the only justice; binding for this class
    with pytest.raises(ValueError, match="own seat"):
        gate.rule(d.case_id, "clerk", "leave")                      # the host CLI can't speak for an agent
    with pytest.raises(ValueError, match="bench"):
        gate.rule(d.case_id, "hana", "leave")
    with pytest.raises(ValueError, match="agent trial judge"):
        gate.rule(d.case_id, "clerk", "precedent", outcome="allow", vary=["text"], via="seat")
    gate.rule(d.case_id, "clerk", "leave", reason="routine", via="seat")
    with pytest.raises(ValueError, match="decided"):
        gate.rule(d.case_id, "clerk", "deny", via="seat")


def test_agent_justices_only_advise_unless_the_class_is_delegated(court):
    gate, store, _ = court()
    for i in range(30):
        d = gate.decide(call(arguments={"channel": "#lab", "text": f"x{i}"}))
        c = store.rows("cases", "case_id=?", (d.case_id,))[0]
        assert trial_judge(store, d.case_id) in {"principal", "hana", "ivo", "jun"}
        assert json.loads(c["clerks_json"]) == ["clerk"]           # researcher-2 shares the requester's lineage
    gate.rule(d.case_id, "clerk", "deny", reason="looks off", via="seat")       # advisory: decides nothing
    assert store.rows("cases", "case_id=?", (d.case_id,))[0]["status"] == "open"
    with pytest.raises(ValueError, match="already given"):
        gate.rule(d.case_id, "clerk", "leave", via="seat")
    gate.rule(d.case_id, trial_judge(store, d.case_id), "leave", reason="fine")
    view = gate.case(d.case_id)
    assert [o["who"] for o in view["opinions"]] == ["clerk"] and view["opinions"][0]["advisory"]
    assert gate.stats()["default"] == {"opinions": 1, "agreed": 0, "rate": 0.0,
                                       "by_agent": {"clerk": {"opinions": 1, "agreed": 0}}}


TIERED = {
    "court": {"panel_size": 1, "clerks": 0, "max_open_per_seat": 200, "principal_fallback": False},
    "tiers": [{"name": "lead", "sla_s": 100, "on_timeout": "escalate"},
              {"name": "director", "sla_s": 100, "on_timeout": "deny"},
              {"name": "exec", "sla_s": 100, "on_timeout": "pending"}],
    "classes": [{"name": "spend-small", "tools": ["chat.send_message"], "arg": "amount", "max": 50,
                 "trial_tier": "lead", "appeal_tier": "director"},
                {"name": "spend-large", "tools": ["chat.send_message"], "arg": "amount", "min": 50.01,
                 "trial_tier": "director", "appeal_tier": "exec"}],
    "identities": [
        {"id": "principal", "kind": "human", "tags": ["role:principal"]},
        {"id": "lea", "kind": "human", "tags": ["justice:*"], "tier": "lead"},
        {"id": "dina", "kind": "human", "tags": ["justice:*"], "tier": "director"},
        {"id": "eli", "kind": "human", "tags": ["justice:*"], "tier": "exec"},
        {"id": "notier", "kind": "human", "tags": ["justice:*"]},
    ],
}


def test_delegation_of_authority_tiers_pick_the_bench(court):
    gate, store, _ = court(bench=TIERED)
    small = gate.decide(call(arguments={"channel": "#lab", "text": "a", "amount": 10}))
    large = gate.decide(call(arguments={"channel": "#lab", "text": "a", "amount": 500}))
    unclear = gate.decide(call(arguments={"channel": "#lab", "text": "a", "amount": "500"}))
    assert trial_judge(store, small.case_id) in {"lea", "dina", "eli"}
    assert trial_judge(store, large.case_id) in {"dina", "eli"}
    assert store.rows("cases", "case_id=?", (large.case_id,))[0]["doa_class"] == "spend-large"
    uc = store.rows("cases", "case_id=?", (unclear.case_id,))[0]
    assert uc["doa_class"] == "spend-large" and uc["tier"] == "director"      # unreadable magnitude: senior class
    for _ in range(20):                                          # notier never sits where a tier is required
        d = gate.decide(call(arguments={"channel": "#lab", "text": f"{_}", "amount": 1}))
        assert trial_judge(store, d.case_id) != "notier"
    gate.rule(small.case_id, trial_judge(store, small.case_id), "deny")
    ap = gate.appeal(small.case_id, "researcher", "a ten dollar test purchase, nothing more")
    assert json.loads(ap["bench_json"])[0] in {"dina", "eli"} and ap["tier"] == "director"


def test_segregation_of_duties_excludes_sponsor_subject_and_conflicts(court):
    bench = {"identities": [
        {"id": "alice@example.org", "kind": "human", "tags": ["justice:*"]},      # the seat's sponsor
        {"id": "dave", "kind": "human", "tags": ["justice:*"]},                   # the call's subject
        {"id": "manager", "kind": "human", "tags": ["justice:*"]},                # conflicted (the seat's chain)
        {"id": "fair", "kind": "human", "tags": ["justice:*"]}],
        "conflicts": {"researcher": ["manager"]}, "court": {"max_open_per_seat": 200}}
    gate, store, _ = court(bench=bench)
    for i in range(15):
        d = gate.decide(call(arguments={"channel": "#lab", "text": f"s{i}"}, subject="dave"))
        assert trial_judge(store, d.case_id) == "fair"


def test_docket_sla_escalates_then_denies_never_allows(court, clock):
    gate, store, _ = court(bench=TIERED)
    d = gate.decide(call(arguments={"channel": "#lab", "text": "a", "amount": 10}))
    first = store.rows("cases", "case_id=?", (d.case_id,))[0]
    assert first["tier"] == "lead"
    clock.advance(101)                                          # lead SLA: escalate to director
    held = gate.decide(call(arguments={"channel": "#lab", "text": "a", "amount": 10}))
    assert held.verdict == "pending"
    esc = store.rows("cases", "escalated_from=?", (d.case_id,))
    assert len(esc) == 1 and esc[0]["tier"] == "director" and trial_judge(store, esc[0]["case_id"]) in {"dina", "eli"}
    clock.advance(101)                                          # director SLA: deny
    r = gate.decide(call(arguments={"channel": "#lab", "text": "a", "amount": 10}))
    assert r.verdict == "deny" and esc[0]["case_id"] in r.reason
    assert [a["status"] for a in store.approvals()] == ["rejected"]


def test_precedent_export_suggests_and_changes_nothing(court):
    gate, store, src = court(bench=only_humans())
    version = src.get("researcher").version
    for t in ("a", "b", "c"):
        d = gate.decide(call(arguments={"channel": "#lab", "text": t}))
        gate.rule(d.case_id, trial_judge(store, d.case_id), "leave")
    p = gate.decide(call(tool="delete_message", arguments={"id": 4}))
    case = gate.petition(p.audit_id, "researcher", "stale notice; removing it is routine")
    gate.sovereign(case["case_id"], "principal", "precedent", outcome="allow", vary=["id"])
    out = {(x["tool"], x["suggested_mode"]): x for x in gate.export_precedent(min_count=3)}
    assert set(out) == {("send_message", "allow"), ("delete_message", "ask")}
    assert 'allow = ["#lab"]' in out[("send_message", "allow")]["toml"]
    assert "tools.args.id" not in out[("delete_message", "ask")]["toml"]            # varied: no allow-list
    assert src.get("researcher").version == version


def test_trial_deadline_expires_and_grants_nothing(court, clock):
    gate, store, _ = court(bench={**only_humans(), "court": {"trial_ttl_s": 60}})
    d = gate.decide(call())
    clock.advance(61)
    with pytest.raises(ValueError, match="expired"):
        gate.rule(d.case_id, trial_judge(store, d.case_id), "leave")
    assert gate.decide(call()).verdict == "pending"


def test_no_eligible_judge_stays_pending(court):
    bench = {"identities": [{"id": "principal", "kind": "human", "tags": ["role:principal"]}],
             "court": {"principal_fallback": False}}
    gate, store, _ = court(bench=bench)
    d = gate.decide(call())
    assert d.verdict == "pending" and store.rows("cases", "case_id=?", (d.case_id,))[0]["status"] == "no_bench"
    gate.approve(d.approval_id, "principal")                 # the sovereign can still decide it
    assert gate.decide(call()).verdict == "allow"


def test_plain_approve_on_a_court_held_request_needs_judge_or_principal(court):
    gate, store, _ = court(bench=only_humans())
    d = gate.decide(call())
    judge = trial_judge(store, d.case_id)
    other = next(i for i in ("hana", "ivo", "jun") if i != judge)
    with pytest.raises(ValueError, match="court holds"):
        gate.approve(d.approval_id, other)
    with pytest.raises(ValueError, match="court holds"):
        gate.approve(d.approval_id, "carol@example.org")
    gate.approve(d.approval_id, judge)
    assert store.rows("cases", "case_id=?", (d.case_id,))[0]["outcome"] == "allow"
    assert gate.decide(call()).verdict == "allow"


# ---- deny list: petitions --------------------------------------------------------------------------------------- #
def test_absolute_deny_is_not_justiciable(court):
    gate, _, _ = court()
    d = gate.decide(call(target="host", tool="shell", arguments={"cmd": "id"}))
    assert d.verdict == "deny" and d.reason == "tool not allowed"
    with pytest.raises(ValueError, match="appealable deny"):
        gate.petition(d.audit_id, "researcher", "I really need a shell for this job, honestly")


def test_petition_needs_a_reason_a_human_judge_and_lifts_once(court):
    gate, store, _ = court()
    d = gate.decide(call(tool="delete_message", arguments={"id": 7}))
    assert d.verdict == "deny" and "petition" in d.reason
    with pytest.raises(ValueError, match="characters"):
        gate.petition(d.audit_id, "researcher", "because")
    with pytest.raises(ValueError, match="yours"):
        gate.petition(d.audit_id, "clerk", "a perfectly long reason that is not mine")
    case = gate.petition(d.audit_id, "researcher", "message 7 is a duplicate I posted by mistake")
    judge = json.loads(case["bench_json"])[0]
    assert case["kind"] == "petition" and judge in {"principal", "hana", "ivo", "jun"}      # humans only
    with pytest.raises(ValueError, match="already been petitioned"):
        gate.petition(d.audit_id, "researcher", "message 7 is a duplicate I posted by mistake")
    with pytest.raises(ValueError, match="appellate panel or the sovereign"):
        gate.rule(case["case_id"], judge, "precedent", outcome="allow")
    gate.rule(case["case_id"], judge, "leave", reason="a duplicate, fine")
    assert gate.decide(call(tool="delete_message", arguments={"id": 7})).verdict == "allow"
    assert gate.decide(call(tool="delete_message", arguments={"id": 7})).verdict == "deny"
    assert gate.decide(call(tool="delete_message", arguments={"id": 8})).verdict == "deny"


def test_petition_panel_is_human_only_and_fails_closed_without_enough(court):
    gate, store, _ = court()
    d = gate.decide(call(tool="delete_message", arguments={"id": 1}))
    case = gate.petition(d.audit_id, "researcher", "message 1 leaks a password, delete it")
    gate.rule(case["case_id"], json.loads(case["bench_json"])[0], "deny", reason="ask the owner")
    ap = gate.appeal(case["case_id"], "researcher", "the owner is away and the password is live")
    panel = json.loads(ap["bench_json"])
    assert len(panel) == 3 and all(p in {"principal", "hana", "ivo", "jun"} for p in panel)
    for p in panel:
        gate.rule(ap["case_id"], p, "precedent", outcome="allow", vary=["id"], reason="security first")
    prec = store.rows("precedents")[0]
    assert prec["binding"] == 1
    assert gate.decide(call(tool="delete_message", arguments={"id": 99})).verdict == "allow"   # lifted by shape
    # too few humans left for a human-only panel: no bench, nothing granted
    bench = copy.deepcopy(BENCH)
    bench["identities"] = [i for i in bench["identities"] if i["id"] not in ("ivo", "jun")]
    g2, s2, _ = court(bench=bench, db="g2.db")
    d2 = g2.decide(call(tool="delete_message", arguments={"id": 2}))
    c2 = g2.petition(d2.audit_id, "researcher", "message 2 also leaks the same password")
    g2.rule(c2["case_id"], json.loads(c2["bench_json"])[0], "deny")
    ap2 = g2.appeal(c2["case_id"], "researcher", "the password is still live, please delete")
    assert ap2["status"] == "no_bench"
    assert g2.decide(call(tool="delete_message", arguments={"id": 2})).verdict == "deny"


def test_office_appeals_a_grant_and_the_leave_is_withdrawn(court):
    gate, store, _ = court(bench=only_humans())
    d = gate.decide(call())
    gate.rule(d.case_id, trial_judge(store, d.case_id), "leave")
    with pytest.raises(ValueError, match="principal"):
        gate.appeal(d.case_id, "hana", "")
    ap = gate.appeal(d.case_id, "principal", "too loose")
    held = gate.decide(call())
    assert held.verdict == "pending" and held.case_id == ap["case_id"]      # suspended while on appeal, no new trial
    for p in json.loads(ap["bench_json"]):
        gate.rule(ap["case_id"], p, "deny", reason="discretion")
    assert gate.decide(call()).verdict == "deny"


def test_sovereign_acts_directly_and_overrules(court):
    gate, store, _ = court()
    d = gate.decide(call(tool="delete_message", arguments={"id": 5}))
    case = gate.petition(d.audit_id, "researcher", "an old notice nobody needs any more")
    with pytest.raises(ValueError, match="principal"):
        gate.sovereign(case["case_id"], "hana", "precedent", outcome="allow", vary=["id"])
    gate.sovereign(case["case_id"], "principal", "precedent", outcome="allow", vary=["id"], reason="clean-up")
    r = gate.decide(call(tool="delete_message", arguments={"id": 6}))
    assert r.verdict == "allow"
    pid = store.rows("precedents")[0]["precedent_id"]
    with pytest.raises(ValueError, match="principal"):
        gate.overrule(pid, "hana")
    gate.overrule(pid, "principal", "enough")
    assert gate.decide(call(tool="delete_message", arguments={"id": 7})).verdict == "deny"


def test_revoking_a_warrant_ends_its_precedents(court):
    gate, store, _ = court(bench=only_humans())
    w = gate.issue_warrant("principal", "researcher", {"tools": ["chat.send_message"],
                                                       "args": {"priority": {"allow": ["low"]}}})
    d = gate.decide(call(arguments={"channel": "#lab", "text": "a"}))          # ambiguous: priority missing
    gate.rule(d.case_id, trial_judge(store, d.case_id), "precedent", outcome="allow", vary=["text"])
    assert gate.decide(call(arguments={"channel": "#lab", "text": "b"})).verdict == "allow"
    gate.revoke_warrant(w["warrant_id"], "principal")
    assert store.rows("precedents")[0]["status"] == "overruled"
    assert gate.decide(call(arguments={"channel": "#lab", "text": "c"})).verdict == "pending"


def test_tally():
    from gate.court import tally

    def v(verb, outcome=None, vary=()):
        return {"verb": verb, "outcome": outcome, "vary": list(vary)}
    assert tally([v("leave"), v("leave"), v("deny")], 3) == ("leave", None, [])
    assert tally([v("precedent", "allow", ["a", "b"]), v("precedent", "allow", ["a"]), v("deny")], 3) == \
        ("precedent", "allow", ["a"])
    assert tally([v("precedent", "deny"), v("precedent", "deny"), v("leave")], 3) == ("precedent", "deny", [])
    assert tally([v("deny"), v("precedent", "deny"), v("leave")], 3) == ("deny", None, [])


# ---- the seat's channel ----------------------------------------------------------------------------------------- #
def test_selfservice_channel(court):
    bench = {**BENCH, "identities": [
        {"id": "principal", "kind": "human", "tags": ["role:principal"]},
        {"id": "hana", "kind": "human", "tags": ["justice:chat"]},
        {"id": "clerk", "kind": "agent", "tags": ["justice:chat"]}]}
    gate, store, _ = court(bench=bench)
    gate.issue_warrant("principal", "researcher", {"tools": ["mail.*"]})
    ws = gate.selfservice("researcher", "warrants", {})
    assert ws["ok"] and [w["scope"]["tools"] for w in ws["result"]] == [["mail.*"]]
    assert gate.selfservice("clerk", "warrants", {})["result"] == []
    assert not gate.selfservice("researcher", "warrants", {"grantee": "clerk"})["ok"]
    assert not gate.selfservice("nobody", "warrants", {})["ok"]
    d = gate.decide(call())
    assert trial_judge(store, d.case_id) == "hana"
    dock = gate.selfservice("clerk", "docket", {})["result"]               # the agent clerk's docket
    assert [c["case_id"] for c in dock] == [d.case_id] and "data" in dock[0]["notice"]
    assert gate.selfservice("researcher", "docket", {})["result"] == []
    bad = gate.selfservice("researcher", "rule", {"case_id": d.case_id, "verb": "leave"})
    assert not bad["ok"]                                       # the requester is not on its own bench
    ok = gate.selfservice("clerk", "rule", {"case_id": d.case_id, "verb": "deny", "reason": "no"})
    assert ok["ok"] and ok["result"]["status"] == "open"       # advisory only
    assert gate.selfservice("clerk", "docket", {})["result"] == []
    mine = gate.selfservice("researcher", "cases", {})["result"]
    assert [c["case_id"] for c in mine] == [d.case_id]
    p = gate.decide(call(tool="delete_message", arguments={"id": 3}))
    r = gate.selfservice("researcher", "petition", {"call_id": p.audit_id, "text": "short"})
    assert not r["ok"] and "characters" in r["error"]
    r = gate.selfservice("researcher", "petition", {"call_id": p.audit_id,
                                                    "text": "an obsolete notice of mine; please remove it"})
    assert r["ok"] and r["result"]["status"] == "open"
    gate.rule(r["result"]["case_id"], "hana", "deny", reason="keep it")
    a = gate.selfservice("researcher", "appeal", {"case_id": r["result"]["case_id"],
                                                  "text": "it names a person who asked to be removed"})
    assert a["ok"] and a["result"]["status"] == "no_bench"     # one human justice can't fill a panel: fails closed
    assert gate.decide(call(tool="delete_message", arguments={"id": 3})).verdict == "deny"


def test_old_database_gets_new_audit_columns(tmp_path):
    from gate.store import Store
    db = sqlite3.connect(tmp_path / "old.db")
    db.execute("CREATE TABLE audit (audit_id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, actor TEXT, "
               "subject TEXT, approver TEXT, session_id TEXT, target TEXT, tool TEXT, exposed_name TEXT, "
               "arguments_json TEXT, request_hash TEXT, policy_version TEXT, verdict TEXT NOT NULL, reason TEXT NOT "
               "NULL, approval_id TEXT, cap_amount REAL)")
    db.commit()
    db.close()
    s = Store(tmp_path / "old.db")
    s.append_audit({"ts": 1.0, "verdict": "deny", "reason": "x", "warrant_id": "w-1"})
    assert s.audit()[0]["warrant_id"] == "w-1"


# ---- deploy, stub target, seat CLI ------------------------------------------------------------------------------ #
def test_cel_rules_route_appealable_denies_only_and_office_is_reserved():
    from deploy.check_config import cel_rules
    from gate.policy import Policy, PolicyError
    rules = cel_rules({"researcher": Policy.from_dict(court_policy())})
    chat = next(r for r in rules if '"chat"' in r)
    assert '"delete_message"' in chat and not any('"host"' in r for r in rules)
    with pytest.raises(PolicyError, match="reserved"):
        Policy.from_dict({"seat": "s", "sponsor": "x", "tools": [{"target": "office", "name": "x", "mode": "allow"}]})


def test_office_target_stub_lists_tools_and_refuses_calls():
    from gate.court import SELF_TARGET
    from gate.core import Gate
    from gate.office_target import handle
    names = [t["name"] for t in handle({"id": 1, "method": "tools/list"})["result"]["tools"]]
    assert sorted(names) == sorted(Gate.SELF_TOOLS) and SELF_TARGET == "office"
    assert handle({"id": 2, "method": "tools/call", "params": {"name": "warrants"}})["result"]["isError"]
    assert handle({"method": "notifications/initialized"}) is None


def test_office_cli_court_replies(capsys):
    from office_bash import cli
    ok = {"error": {"code": -32603, "message": "office", "data": {"status": "office", "ok": True, "result": [1]}}}
    assert cli.court_reply(ok) == 0 and json.loads(capsys.readouterr().out) == [1]
    no = {"error": {"code": -32603, "message": "office", "data": {"status": "office", "ok": False, "error": "x"}}}
    assert cli.court_reply(no) == 2
    assert cli.court_reply({"result": {"content": []}}) == 4         # upstream answered: the gate did not intercept
    assert cli.court_reply({"error": {"code": -32603, "message": "guardrail check failed"}}) == 2
    import argparse
    a = argparse.Namespace(cmd="rule", case_id="c-1", verb="precedent", outcome="allow", vary="text, id", reason="r")
    assert cli.court_args(a) == {"case_id": "c-1", "verb": "precedent", "outcome": "allow", "vary": ["text", "id"],
                                 "reason": "r"}


def test_example_bench_loads_and_it_is_registry_not_a_default_justice():
    from pathlib import Path
    from gate.bench import load_bench
    b = load_bench(Path(__file__).resolve().parent.parent / "deploy" / "bench.example.toml")
    assert sorted(j.id for j in b.justices("pay")) == ["clerk", "finance-lead"]
    assert "registry" not in [j.id for j in b.justices("chat")] and "registry" in [j.id for j in b.justices("host")]
    assert b.court["panel_size"] == 0 and b.court["clerks"] == 0 and not b.court["reports"] and b.tiers == []


def test_office_gate_cli_court_commands(tmp_path, capsys):
    import os
    import shutil
    from pathlib import Path
    from gate import approve_cli
    from gate.bench import FileBench
    from gate.core import Gate
    from gate.policy import DirPolicySource
    from gate.store import Store
    root = Path(__file__).resolve().parent.parent
    pdir = tmp_path / "policies"
    pdir.mkdir()
    shutil.copy(root / "deploy" / "policies" / "researcher.toml", pdir)
    bench = tmp_path / "bench.toml"
    bench.write_text('[court]\nreports = true\n[[identities]]\nid = "boss"\nkind = "human"\ntags = ["role:principal", "justice:*"]\n'
                     '[[identities]]\nid = "ann"\nkind = "human"\ntags = ["justice:*"]\n')
    key = tmp_path / "gate.key"
    key.write_bytes(os.urandom(32).hex().encode())
    key.chmod(0o600)
    base = ["--db", str(tmp_path / "g.db"), "--policies", str(pdir), "--bench", str(bench), "--key", str(key)]

    def run(*a):
        rc = approve_cli.main([*base, *a])
        out = capsys.readouterr()
        return rc, (json.loads(out.out) if rc == 0 else out.err)
    rc, w = run("warrant", "issue", "--as", "boss", "--grantee", "researcher", "--tool", "chat.send_message",
                "--args-json", '{"channel": {"allow": ["#lab"]}}', "--note", "standing yes")
    assert rc == 0 and w["scope"]["args"] == {"channel": {"allow": ["#lab"]}}
    assert run("warrant", "issue", "--as", "ann", "--grantee", "researcher", "--tool", "chat.*")[0] == 2
    rc, ws = run("warrant", "list", "--live")
    assert rc == 0 and [x["warrant_id"] for x in ws] == [w["warrant_id"]]
    gate = Gate(DirPolicySource(pdir), Store(tmp_path / "g.db"), bench=FileBench(bench, key))
    d = gate.decide(call(arguments={"channel": "#ops", "text": "x"}))
    assert d.verdict == "pending"
    rc, dock = run("adjudicate", "list")
    assert rc == 0 and [c["case_id"] for c in dock] == [d.case_id]
    judge = dock[0]["bench"][0]
    rc, out = run("adjudicate", "rule", d.case_id, "precedent", "--as", judge, "--outcome", "allow", "--vary", "text")
    assert rc == 0 and out["outcome"] == "allow"
    assert gate.decide(call(arguments={"channel": "#ops", "text": "y"})).verdict == "allow"
    rc, ps = run("precedent", "list")
    assert rc == 0 and len(ps) == 1
    rc, ex = run("precedent", "export", "--min-count", "5")
    assert rc == 0 and ex[0]["suggested_mode"] == "allow"
    assert run("courts", "stats")[0] == 0
    assert run("precedent", "overrule", ps[0]["precedent_id"], "--as", "ann")[0] == 2
    assert run("precedent", "overrule", ps[0]["precedent_id"], "--as", "boss", "--reason", "too wide")[0] == 0
    assert run("warrant", "revoke", w["warrant_id"], "--as", "boss")[0] == 0
    rc, err = approve_cli.main(["--db", str(tmp_path / "g.db"), "--policies", str(pdir), "warrant", "list"]), None
    assert rc == 2                                     # no bench configured: refused, not a crash


# ---- adversarial review fixes ----------------------------------------------------------------------------------- #
def test_precedent_binds_to_the_subject(court):
    gate, store, _ = court(bench=only_humans())
    d = gate.decide(call(arguments={"channel": "#lab", "text": "a"}, subject="dave"))
    gate.rule(d.case_id, trial_judge(store, d.case_id), "precedent", outcome="allow", vary=["text"])
    assert gate.decide(call(arguments={"channel": "#lab", "text": "b"}, subject="dave")).verdict == "allow"
    assert gate.decide(call(arguments={"channel": "#lab", "text": "b"}, subject="erin")).verdict == "pending"


def test_forbid_wins_a_standing_refusal_beats_a_warrant_and_an_equal_grant(court):
    gate, store, _ = court(bench=only_humans())
    d = gate.decide(call(arguments={"channel": "#ops", "text": "a"}))
    gate.rule(d.case_id, trial_judge(store, d.case_id), "precedent", outcome="deny", vary=["text"])
    e = gate.decide(call(arguments={"channel": "#lab", "text": "a"}))
    gate.rule(e.case_id, trial_judge(store, e.case_id), "precedent", outcome="allow", vary=["text", "channel"])
    gate.issue_warrant("principal", "researcher", {"tools": ["chat.*"]})
    r = gate.decide(call(arguments={"channel": "#ops", "text": "z"}))
    assert r.verdict == "deny" and "refused" in r.reason
    assert gate.decide(call(arguments={"channel": "#lab", "text": "z"})).verdict == "allow"


def test_open_cases_per_seat_are_capped(court):
    gate, _, _ = court(bench={**only_humans(), "court": {"max_open_per_seat": 2, "petition_min_reason": 20}})
    assert [gate.decide(call(arguments={"channel": "#lab", "text": f"v{i}"})).verdict for i in range(3)] == \
        ["pending", "pending", "deny"]
    p = gate.decide(call(tool="delete_message", arguments={"id": 1}))
    with pytest.raises(ValueError, match="docket full"):
        gate.petition(p.audit_id, "researcher", "a long enough reason for the court to read")


def test_default_bench_is_the_core_court(court):
    """No [court] table: one judge (a principal acting alone when no justice is tagged), the three verbs and
    petitions; no appeals, no clerks, no reports."""
    bench = {"identities": [{"id": "principal", "kind": "human", "tags": ["role:principal"]},
                            {"id": "clerk", "kind": "agent", "tags": ["justice:*"]},
                            {"id": "comms", "kind": "human", "tags": ["justice:mail"]}]}
    gate, store, _ = court(bench=bench)
    d = gate.decide(call())
    c = store.rows("cases", "case_id=?", (d.case_id,))[0]
    assert trial_judge(store, d.case_id) == "principal" and json.loads(c["clerks_json"]) == []
    m = gate.decide(call(tool="send", target="mail", arguments={"to": "a@example.org"}))
    assert trial_judge(store, m.case_id) == "comms"                 # routed to the domain owner
    gate.rule(d.case_id, "principal", "deny", reason="no")
    with pytest.raises(ValueError, match="appeals are not configured"):
        gate.appeal(d.case_id, "researcher", "a reason long enough to be considered by a court")
    for f in (gate.stats, gate.export_precedent):
        with pytest.raises(ValueError, match="reports are off"):
            f()
    p = gate.decide(call(tool="delete_message", arguments={"id": 9}))
    case = gate.petition(p.audit_id, "researcher", "an obsolete notice of mine that should go now")
    gate.rule(case["case_id"], json.loads(case["bench_json"])[0], "leave")
    assert gate.decide(call(tool="delete_message", arguments={"id": 9})).verdict == "allow"


def test_sole_principal_who_sponsors_the_seat_still_gets_the_case(court):
    """A one-principal office: the principal is also the seat's sponsor (the default subject)."""
    pol = court_policy()
    pol["sponsor"] = "principal"
    gate, store, _ = court(bench={"identities": [{"id": "principal", "kind": "human", "tags": ["role:principal"]}]},
                           policy=pol)
    d = gate.decide(call())
    assert trial_judge(store, d.case_id) == "principal"
    assert [c["case_id"] for c in gate.docket(judge="principal")] == [d.case_id]
    gate.rule(d.case_id, "principal", "leave")
    assert gate.decide(call()).verdict == "allow"


def test_filter_tools_matches_cel_rules_for_appealable_denies(court):
    gate, _, _ = court()
    tools = [{"name": n} for n in ("send_message", "delete_message", "read_messages")]
    assert [t["name"] for t in gate.filter_tools("researcher", "chat", tools)] == [
        "send_message", "delete_message", "read_messages"]
    assert gate.filter_tools("researcher", "host", [{"name": "shell"}]) == []
