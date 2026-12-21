"""The court graph and lifting absolute deny entries (SPEC 3.7, invariant 20). Network-free."""
import copy
import json
import sqlite3
import tomllib
from pathlib import Path

import pytest

from conftest import BASE_POLICY, call

ROOT = Path(__file__).resolve().parent.parent
KEY = b"k" * 32
SHELL = {"target": "host", "tool": "shell", "arguments": {"cmd": "uptime"}}
REASON = "the nightly health report needs uptime, once"


def humans(n, tag="justice:*"):
    return [{"id": f"h{i}", "kind": "human", "tags": [tag]} for i in range(1, n + 1)]


def graph(members=3, quorum="majority", **sup):
    """trial (one human judge, refers up) -> supreme (the whole body of `members` humans, may lift)."""
    ids = humans(members, "justice:sup")
    return {"court": {"petition_min_reason": 20, "principal_fallback": False},
            "identities": [{"id": "principal", "kind": "human", "tags": ["role:principal", "justice:*"]},
                           {"id": "trialj", "kind": "human", "tags": ["justice:*"]},
                           {"id": "bot", "kind": "agent", "tags": ["justice:*", "justice:sup"]}, *ids],
            "courts": [{"name": "trial", "jurisdiction": ["*"], "bench": ["trialj"], "appeals_to": "supreme"},
                       {"name": "supreme", "jurisdiction": ["*"], "bench": ["justice:sup"], "panel_size": "all",
                        "quorum": quorum, "powers": ["deny", "leave", "precedent", "overturn_deny", "lift_absolute"],
                        **sup}]}


class MutableBench:
    def __init__(self, d, key=KEY):
        from gate.bench import Bench
        self.d, self.key_, self.Bench = d, key, Bench

    def bench(self):
        return self.Bench(self.d)

    def key(self):
        return self.key_


@pytest.fixture
def make(tmp_path, clock):
    def _make(bench, policy=None, notify=None, extra=(), db="gate.db"):
        from gate.core import Gate
        from gate.policy import Policy, StaticPolicySource
        from gate.store import Store
        pol = Policy.from_dict(policy or BASE_POLICY)
        pols = {pol.seat: pol}
        for e in extra:
            p = Policy.from_dict(e)
            pols[p.seat] = p
        src = StaticPolicySource(pols)
        store = Store(tmp_path / db)
        mb = MutableBench(bench)
        return Gate(src, store, clock=clock, notify=notify, bench=mb), store, src, mb
    return _make


def petition_to_supreme(gate, store, args=None):
    """Call host.shell, petition, the trial judge refers it up; returns the supreme case row."""
    d = gate.decide(call(**{**SHELL, **({"arguments": args} if args else {})}))
    assert d.verdict == "deny" and d.reason.startswith("deny entry (absolute)"), d.reason
    trial = gate.petition(d.audit_id, "researcher", REASON)
    assert trial["court"] == "trial" and trial["absolute"] == 1
    gate.rule(trial["case_id"], "trialj", "refer", reason="for the supreme court")
    (sup,) = [c for c in store.rows("cases") if c["parent_id"] == trial["case_id"]]
    return sup


def vote(gate, case, who, verb="leave", **kw):
    return gate.rule(case["case_id"], who, verb, request_hash=kw.pop("h", case["request_hash"]), **kw)


# ---- quorum math ------------------------------------------------------------------------------------------------ #
def test_quorum_tally():
    from gate.court import quorum_tally

    def v(verb, outcome=None, vary=()):
        return {"verb": verb, "outcome": outcome, "vary": list(vary)}
    assert quorum_tally([], 1, 1) is None and quorum_tally([v("leave")], 1, 1) == ("leave", None, [])
    assert quorum_tally([v("deny")], 1, 1) == ("deny", None, [])
    assert quorum_tally([v("leave")], 3, 2) is None
    assert quorum_tally([v("leave"), v("leave")], 3, 2) == ("leave", None, [])
    assert quorum_tally([v("deny"), v("deny")], 3, 2) == ("deny", None, [])
    assert quorum_tally([v("leave"), v("deny"), v("leave")], 5, 3) is None
    assert quorum_tally([v("leave"), v("deny"), v("deny"), v("deny")], 5, 3) == ("deny", None, [])
    assert quorum_tally([v("leave")], 5, 1) == ("leave", None, [])            # a minority quorum: the file's choice
    assert quorum_tally([v("leave")] * 4 + [v("deny")], 5, 5) == ("deny", None, [])
    assert quorum_tally([v("precedent", "allow", ["a", "b"]), v("precedent", "allow", ["a"])], 3, 2) == \
        ("precedent", "allow", ["a"])
    assert quorum_tally([v("precedent", "allow", ["a"]), v("leave")], 3, 2) == ("leave", None, [])


@pytest.mark.parametrize("members,quorum,ayes_needed", [(1, "majority", 1), (3, "majority", 2), (5, "majority", 3),
                                                        (5, 4, 4), (3, 1, 1)])
def test_quorum_lifts_once_reached(make, members, quorum, ayes_needed):
    gate, store, _, _ = make(graph(members, quorum))
    sup = petition_to_supreme(gate, store)
    body = json.loads(sup["bench_json"])
    assert sorted(body) == [f"h{i}" for i in range(1, members + 1)] and sup["quorum"] == ayes_needed
    for who in body[:ayes_needed - 1]:
        assert vote(gate, sup, who)["status"] == "open"
        assert gate.decide(call(**SHELL)).verdict == "pending"             # before a higher court
    out = vote(gate, sup, body[ayes_needed - 1])
    assert out["status"] == "decided" and out["outcome"] == "allow"
    assert gate.decide(call(**SHELL)).verdict == "allow"
    assert gate.decide(call(**SHELL)).verdict == "deny"                     # consumed once


def test_nays_that_make_quorum_unreachable_refuse(make):
    gate, store, _, _ = make(graph(5, 4))
    sup = petition_to_supreme(gate, store)
    m = json.loads(sup["bench_json"])
    vote(gate, sup, m[0], "deny")
    out = vote(gate, sup, m[1], "deny")
    assert out["outcome"] == "deny"                                          # 3 left, 4 needed
    assert gate.decide(call(**SHELL)).verdict == "deny"


# ---- properly permissioned -------------------------------------------------------------------------------------- #
def test_agents_never_bind_on_a_human_court_and_no_single_identity_lifts(make):
    b = graph(3)
    b["court"]["clerks"] = 1
    b["courts"][1]["clerks"] = 1
    gate, store, _, _ = make(b, extra=[{"seat": "bot", "sponsor": "principal", "tools": []}])
    sup = petition_to_supreme(gate, store)
    assert "bot" not in json.loads(sup["bench_json"]) and json.loads(sup["clerks_json"]) == ["bot"]
    r = gate.selfservice("bot", "rule", {"case_id": sup["case_id"], "verb": "leave",
                                         "request_hash": sup["request_hash"], "reason": "advisory"})
    assert r["ok"] and r["result"]["status"] == "open"                      # an opinion, counts for nothing
    with pytest.raises(ValueError, match="host CLI"):
        gate.rule(sup["case_id"], "bot", "leave", request_hash=sup["request_hash"])
    with pytest.raises(ValueError, match="invariant 20"):
        gate.sovereign(sup["case_id"], "principal", "leave")
    with pytest.raises(ValueError, match="not on this case's bench"):
        vote(gate, sup, "principal")
    with pytest.raises(ValueError, match="already voted"):
        vote(gate, sup, "h1"), vote(gate, sup, "h1")
    assert gate.decide(call(**SHELL)).verdict == "pending"
    # the trial judge alone: refuse or refer, never lift
    d = gate.decide(call(**{**SHELL, "arguments": {"cmd": "id"}}))
    t = gate.petition(d.audit_id, "researcher", REASON)
    with pytest.raises(ValueError, match="cannot lift.*refer"):
        gate.rule(t["case_id"], "trialj", "leave", request_hash=t["request_hash"])
    with pytest.raises(ValueError, match="invariant 20"):
        gate.sovereign(t["case_id"], "principal", "precedent", outcome="allow")
    gate.sovereign(t["case_id"], "principal", "deny", reason="no")          # refusing stays open to the sovereign
    assert store.approvals() == []                                          # nothing for office-gate approve to touch


def test_agent_binding_on_a_lifting_court_needs_the_acknowledgement():
    from gate.bench import AUTONOMY_ACK, Bench, BenchError
    b = graph(3)
    b["courts"][1]["binding"] = "any"
    with pytest.raises(BenchError, match="autonomy_acknowledged"):
        Bench(b)
    with pytest.raises(BenchError, match="exactly"):
        Bench({**b, "autonomy_acknowledged": "yes"})
    assert Bench({**b, "autonomy_acknowledged": AUTONOMY_ACK}).autonomous
    b2 = graph(3)
    b2["courts"][1]["bench"] = ["bot"]
    with pytest.raises(BenchError, match="no human"):                       # binding human, but only agents
        Bench(b2)


def test_vote_is_bound_to_the_exact_request(make):
    gate, store, _, _ = make(graph(1))
    sup = petition_to_supreme(gate, store)
    with pytest.raises(ValueError, match="exact request"):
        gate.rule(sup["case_id"], "h1", "leave")
    with pytest.raises(ValueError, match="mismatch"):
        vote(gate, sup, "h1", h="f" * 64)
    other = petition_to_supreme(gate, store, {"cmd": "uptime -p"})
    with pytest.raises(ValueError, match="mismatch"):                       # a vote replayed across cases
        vote(gate, other, "h1", h=sup["request_hash"])
    vote(gate, sup, "h1")
    assert gate.decide(call(**{**SHELL, "arguments": {"cmd": "uptime -p"}})).verdict == "pending"
    assert gate.decide(call(**SHELL, subject="someone-else")).verdict == "deny"    # another subject: another hash
    assert gate.decide(call(**SHELL)).verdict == "allow"


def test_withdraw_before_use(make):
    gate, store, _, _ = make(graph(3))
    sup = petition_to_supreme(gate, store)
    vote(gate, sup, "h1")
    vote(gate, sup, "h2")
    assert store.rows("lifts")[0]["status"] == "live"
    with pytest.raises(ValueError, match="no aye"):
        gate.withdraw(sup["case_id"], "h3")
    out = gate.withdraw(sup["case_id"], "h2", "changed my mind")
    assert out["status"] == "open" and store.rows("lifts")[0]["status"] == "withdrawn"
    assert gate.decide(call(**SHELL)).verdict == "pending"
    vote(gate, sup, "h3")                                                   # quorum again: a fresh lift
    assert gate.decide(call(**SHELL)).verdict == "allow"
    with pytest.raises(ValueError, match="already been used"):
        gate.withdraw(sup["case_id"], "h3")


def test_withdraw_with_ayes_to_spare_keeps_it_decided(make):
    gate, store, _, _ = make(graph(3, 1))
    sup = petition_to_supreme(gate, store)
    vote(gate, sup, "h1")
    with pytest.raises(ValueError, match="case is decided"):
        vote(gate, sup, "h2")
    gate.withdraw(sup["case_id"], "h1")                                     # reopened, nobody left in favour
    assert gate.case(sup["case_id"])["status"] == "open"
    vote(gate, sup, "h2")
    lifts = store.rows("lifts")
    assert [r["status"] for r in lifts] == ["withdrawn", "live"]
    assert json.loads(lifts[1]["body_json"])["ayes"] == ["h2"]


def test_cooling_off(make, clock):
    gate, store, _, _ = make(graph(1, cooling_off_s=600))
    sup = petition_to_supreme(gate, store)
    vote(gate, sup, "h1")
    d = gate.decide(call(**SHELL))
    assert d.verdict == "pending" and "cooling off" in d.reason
    clock.advance(601)
    assert gate.decide(call(**SHELL)).verdict == "allow"


def test_lift_expires_after_cooling_plus_ttl(make, clock):
    gate, store, _, _ = make(graph(1, cooling_off_s=7200))                 # longer than approval_ttl_s (3600)
    sup = petition_to_supreme(gate, store)
    vote(gate, sup, "h1")
    clock.advance(7200 + 3000)
    assert gate.decide(call(**SHELL)).verdict == "allow"
    sup = petition_to_supreme(gate, store, {"cmd": "w"})
    vote(gate, sup, "h1")
    clock.advance(7200 + 3601)
    assert gate.decide(call(**{**SHELL, "arguments": {"cmd": "w"}})).verdict != "allow"


def test_policy_change_voids_the_lift_and_the_case(make):
    from gate.policy import Policy
    gate, store, src, _ = make(graph(3))
    sup = petition_to_supreme(gate, store)
    vote(gate, sup, "h1")
    p = copy.deepcopy(BASE_POLICY)
    p["approval_ttl_s"] = 1800
    src.set("researcher", Policy.from_dict(p))
    with pytest.raises(ValueError, match="void"):
        vote(gate, sup, "h2")
    assert gate.decide(call(**SHELL)).verdict == "deny"
    # a lift granted before a change is not usable after it
    src.set("researcher", Policy.from_dict(BASE_POLICY))
    sup = petition_to_supreme(gate, store, {"cmd": "w"})
    vote(gate, sup, "h1")
    vote(gate, sup, "h2")
    src.set("researcher", Policy.from_dict(p))
    assert gate.decide(call(**{**SHELL, "arguments": {"cmd": "w"}})).verdict == "deny"


def test_cap_override_only_when_named_by_the_quorum(make):
    pol = copy.deepcopy(BASE_POLICY)
    pol["caps"].append({"name": "shell-rate", "tools": ["host.shell"], "count_max": 1, "window_s": 3600})
    gate, store, _, _ = make(graph(1, allow_cap_override=True), policy=pol)
    for cmd in ("a", "b"):
        sup = petition_to_supreme(gate, store, {"cmd": cmd})
        vote(gate, sup, "h1")
    assert gate.decide(call(**{**SHELL, "arguments": {"cmd": "a"}})).verdict == "allow"
    d = gate.decide(call(**{**SHELL, "arguments": {"cmd": "b"}}))
    assert d.verdict == "deny" and d.reason == "cap shell-rate exceeded"
    sup = petition_to_supreme(gate, store, {"cmd": "c"})
    vote(gate, sup, "h1", cap_override=True)
    d = gate.decide(call(**{**SHELL, "arguments": {"cmd": "c"}}))
    assert d.verdict == "allow" and "cap override" in d.reason
    g2, s2, _, _ = make(graph(1), policy=pol, db="g2.db")
    sup = petition_to_supreme(g2, s2, {"cmd": "z"})
    with pytest.raises(ValueError, match="allow_cap_override"):
        vote(g2, sup, "h1", cap_override=True)


def test_precedent_over_an_absolute_entry_only_when_enabled(make, clock):
    gate, store, _, _ = make(graph(1))
    sup = petition_to_supreme(gate, store)
    with pytest.raises(ValueError, match="absolute_precedent"):
        vote(gate, sup, "h1", "precedent", outcome="allow", vary=["cmd"])
    gate2, store2, _, mb = make(graph(1, absolute_precedent=True, cooling_off_s=60), db="g2.db")
    sup = petition_to_supreme(gate2, store2)
    vote(gate2, sup, "h1", "precedent", outcome="allow", vary=["cmd"])
    assert gate2.decide(call(**{**SHELL, "arguments": {"cmd": "ls"}})).verdict != "allow"   # cooling off
    clock.advance(61)
    assert gate2.decide(call(**SHELL)).verdict == "allow"                   # the lift for the exact request
    assert gate2.decide(call(**{**SHELL, "arguments": {"cmd": "ls"}})).verdict == "allow"   # the shape
    mb.d["courts"][1]["absolute_precedent"] = False                         # the power withdrawn: it stops
    assert gate2.decide(call(**{**SHELL, "arguments": {"cmd": "df"}})).verdict == "deny"


def test_removing_the_power_ends_outstanding_lifts(make):
    gate, store, _, mb = make(graph(1))
    sup = petition_to_supreme(gate, store)
    vote(gate, sup, "h1")
    mb.d["courts"][1]["powers"].remove("lift_absolute")
    assert gate.decide(call(**SHELL)).reason == "tool not allowed"          # no court may lift: as before


def test_audit_events_and_notices(make):
    seen = []
    gate, store, _, _ = make(graph(3), notify=seen.append)
    sup = petition_to_supreme(gate, store)
    kinds = [(n["kind"], n.get("court")) for n in seen]
    assert kinds == [("case", "trial"), ("case", "supreme")]
    assert sorted(seen[1]["members"]) == ["h1", "h2", "h3"] and seen[1]["absolute"] == 1
    vote(gate, sup, "h1")
    vote(gate, sup, "h3")
    lift = seen[-1]
    assert lift["kind"] == "lift" and lift["ayes"] == ["h1", "h3"] and lift["quorum"] == 2
    assert lift["request_hash"] == sup["request_hash"] and lift["autonomous"] is False
    d = gate.decide(call(**SHELL))
    row = store.audit()[-1]
    assert row["audit_id"] == d.audit_id and row["verdict"] == "allow" and row["actor"] == "researcher"
    assert row["subject"] == f"supreme:{sup['case_id']}" and row["approver"] == "h1,h3"
    assert row["case_id"] == sup["case_id"] and row["autonomous"] == 0 and "quorum 2" in row["reason"]
    ev = [(e["kind"], e["who"]) for e in store.rows("court_events", "case_id = ?", (sup["case_id"],), "event_id")]
    assert ("vote", "h1") in ev and ("vote", "h3") in ev and ("tally", None) in ev
    assert ("lift_granted", f"supreme:{sup['case_id']}") in ev
    assert d.lift_id == lift["lift_id"]


def test_tampered_lift_is_ignored(make):
    gate, store, _, _ = make(graph(1))
    sup = petition_to_supreme(gate, store)
    vote(gate, sup, "h1")
    con = sqlite3.connect(gate.store.path)
    body = json.loads(con.execute("SELECT body_json FROM lifts").fetchone()[0])
    body["cap_override"] = True
    con.execute("UPDATE lifts SET body_json = ?", (json.dumps(body),))
    con.commit()
    con.close()
    d = gate.decide(call(**SHELL))
    assert d.verdict == "deny" and d.lift_id is None                        # a bad signature lifts nothing


# ---- no lift power configured: nothing changes ------------------------------------------------------------------ #
def test_without_a_lifting_court_absolute_stays_absolute(make):
    from deploy.check_config import cel_rules
    from gate.bench import Bench
    from gate.policy import Policy
    b = graph(3)
    b["courts"][1]["powers"] = ["deny", "leave", "precedent", "overturn_deny"]
    gate, store, _, _ = make(b)
    d = gate.decide(call(**SHELL))
    assert d.verdict == "deny" and d.reason == "tool not allowed" and d.request_hash is None
    with pytest.raises(ValueError, match="appealable deny"):
        gate.petition(d.audit_id, "researcher", REASON)
    pols = {"researcher": Policy.from_dict(BASE_POLICY)}
    assert cel_rules(pols, Bench(b)) == cel_rules(pols) == cel_rules(pols, Bench({}))
    lifted = cel_rules(pols, Bench(graph(3)))
    assert len(lifted) == len(cel_rules(pols)) + 1 and lifted[-1].endswith('mcpGuardrails.office_lift != ""')
    assert '"shell"' in lifted[-1] and gate.filter_tools("researcher", "host", [{"name": "shell"}]) == []


# ---- the graph -------------------------------------------------------------------------------------------------- #
def chain(n=4, **first):
    """c1 -> c2 -> ... -> cn, each a panel of one human with every power but lift."""
    ids = [{"id": f"j{i}", "kind": "human", "tags": [f"justice:c{i}"]} for i in range(1, n + 1)]
    courts = [{"name": f"c{i}", "jurisdiction": ["*"], "bench": [f"justice:c{i}"],
               "powers": ["deny", "leave", "precedent", "overturn_deny"],
               **({"appeals_to": f"c{i + 1}"} if i < n else {})} for i in range(1, n + 1)]
    courts[0].update(first)
    return {"court": {"petition_min_reason": 20, "principal_fallback": False},
            "identities": [{"id": "principal", "kind": "human", "tags": ["role:principal"]}, *ids],
            "courts": courts}


def test_routing_by_jurisdiction_specificity():
    from gate.bench import Bench
    b = Bench({"identities": [{"id": "a", "kind": "human", "tags": ["justice:x"]}],
               "classes": [{"name": "big", "tools": ["pay.*"], "arg": "amount", "min": 100}],
               "courts": [{"name": "general", "jurisdiction": ["*"], "bench": ["a"]},
                          {"name": "chat", "jurisdiction": ["chat.*"], "bench": ["a"]},
                          {"name": "send", "jurisdiction": ["chat.send_message"], "bench": ["a"]},
                          {"name": "pay", "jurisdiction": ["pay.*"], "bench": ["a"]},
                          {"name": "bigpay", "jurisdiction": ["class:big"], "bench": ["a"]}]})
    assert b.route("chat", "send_message", {}) == "send"
    assert b.route("chat", "read_messages", {}) == "chat"
    assert b.route("mail", "send", {}) == "general"
    assert b.route("pay", "create_payment", {"amount": 5}) == "pay"
    assert b.route("pay", "create_payment", {"amount": 500}) == "bigpay"
    assert b.route("pay", "create_payment", {}) == "bigpay"                 # unreadable magnitude: the senior class


def test_appeal_chain_of_four_one_appeal_per_party_per_court(make):
    gate, store, _, _ = make(chain(4))
    d = gate.decide(call())
    case = store.rows("cases", "case_id = ?", (d.case_id,))[0]
    assert case["court"] == "c1" and json.loads(case["bench_json"]) == ["j1"]
    cid = d.case_id
    for i in range(1, 4):
        gate.rule(cid, f"j{i}", "deny", reason="no")
        up = gate.appeal(cid, "researcher", "please reconsider, it is a routine post")
        assert up["court"] == f"c{i + 1}" and up["stage"] == "appeal" and up["parent_id"] == cid
        with pytest.raises(ValueError, match="already appealed"):
            gate.appeal(cid, "researcher", "please reconsider, it is a routine post")
        assert gate.decide(call()).verdict == "pending"
        cid = up["case_id"]
    gate.rule(cid, "j4", "leave", reason="fine")
    with pytest.raises(ValueError, match="c4 court's ruling is final"):
        gate.appeal(cid, "principal", "")
    assert gate.decide(call()).verdict == "allow"
    assert gate.decide(call()).verdict == "deny"


@pytest.mark.parametrize("mutate,err", [
    (lambda b: b["courts"][3].update(appeals_to="c1"), "cycle"),
    (lambda b: b["courts"][0].update(appeals_to="nowhere"), "not a court"),
    (lambda b: b["courts"][1].update(name="c1"), "duplicate court"),
    (lambda b: b["courts"][0].update(panel_size=2), "panel_size"),
    (lambda b: b["courts"][0].update(quorum=2), "quorum"),
    (lambda b: b["courts"][0].update(powers=["deny", "fly"]), "powers"),
    (lambda b: b["courts"][0].update(bench=["nobody"]), "selects no identity"),
    (lambda b: b["courts"][0].update(jurisdiction=["class:nope"]), "unknown class"),
    (lambda b: b["courts"][0].update(on_timeout="allow"), "never allow"),
    (lambda b: b["courts"][3].update(on_timeout="escalate"), "escalate needs appeals_to"),
    (lambda b: b["court"].update(panel_size=3), "don't mix"),
    (lambda b: b["courts"][0]["powers"].append("lift_absolute"), "first_instance = true"),
    (lambda b: b.update(courts=[]), "non-empty"),
])
def test_graph_validation(mutate, err):
    from gate.bench import Bench, BenchError
    b = chain(4)
    mutate(b)
    with pytest.raises(BenchError, match=err):
        Bench(b)


def test_lift_at_first_instance_is_an_explicit_choice(make):
    from gate.bench import Bench
    b = chain(2, first_instance=True)
    b["courts"][0]["powers"].append("lift_absolute")
    assert Bench(b).lift_cfg("c1")
    gate, store, _, _ = make(b)
    d = gate.decide(call(**SHELL))
    case = gate.petition(d.audit_id, "researcher", REASON)
    gate.rule(case["case_id"], "j1", "leave", request_hash=case["request_hash"])
    assert gate.decide(call(**SHELL)).verdict == "allow"


def test_uncovered_policy_entries_are_refused_at_load():
    from deploy.check_config import check
    from gate.bench import Bench
    from gate.policy import Policy
    b = chain(1)
    b["courts"][0]["jurisdiction"] = ["chat.*"]
    pols = {"researcher": Policy.from_dict(BASE_POLICY)}
    assert Bench(b).uncovered(pols) == ["researcher: mail.send has no court with jurisdiction"]
    assert "bench: researcher: mail.send has no court with jurisdiction" in check({}, pols, Bench(b))


def test_gate_refuses_to_start_on_uncovered_policies(tmp_path):
    from gate.extmcp_server import _bench_startup
    from gate.bench import FileBench
    pdir = tmp_path / "p"
    pdir.mkdir()
    (pdir / "researcher.toml").write_text((ROOT / "deploy" / "policies" / "researcher.toml").read_text())
    bf, kf = tmp_path / "bench.toml", tmp_path / "k"
    kf.write_bytes(b"x" * 40)
    kf.chmod(0o600)
    bf.write_text('[[identities]]\nid = "a"\nkind = "human"\n\n[[courts]]\nname = "chat"\njurisdiction = ["chat.*"]\n'
                  'bench = ["a"]\n')
    with pytest.raises(SystemExit, match="mail.send"):
        _bench_startup(FileBench(bf, kf), pdir)


def test_removing_a_court_with_open_cases_fails_closed(make):
    gate, store, _, mb = make(chain(2))
    d = gate.decide(call())
    gate.rule(d.case_id, "j1", "deny", reason="no")
    up = gate.appeal(d.case_id, "researcher", "please reconsider, it is a routine post")
    mb.d = chain(1)                                                         # c2 removed by a config edit
    assert gate.decide(call()).verdict == "deny"                            # the trial refusal stands
    assert store.rows("cases", "case_id = ?", (up["case_id"],))[0]["status"] == "no_bench"
    assert ("court_removed", None) in [(e["kind"], e["who"]) for e in store.rows("court_events")]
    with pytest.raises(ValueError, match="no_bench"):
        gate.rule(up["case_id"], "j2", "leave")
    mb.d = chain(2)                                                         # restored: the case stays closed
    assert gate.decide(call()).verdict == "deny"


def test_court_sla_escalates_to_the_next_court_never_allows(make, clock):
    gate, store, _, _ = make(chain(2, ttl_s=60, on_timeout="escalate"))
    d = gate.decide(call())
    clock.advance(61)
    assert gate.decide(call()).verdict == "pending"
    cases = store.rows("cases", "", (), "created_at")
    assert [c["court"] for c in cases] == ["c1", "c2"] and cases[0]["status"] == "expired"
    assert cases[1]["escalated_from"] == d.case_id and cases[1]["appellant"] == "sla"


def test_old_database_gets_court_columns(tmp_path):
    from gate.court import court_of
    from gate.store import Store
    db = tmp_path / "old.db"
    Store(db)
    con = sqlite3.connect(db)                       # as a file from before the court graph
    con.execute("INSERT INTO cases (case_id, kind, stage, actor, subject, target, tool, arguments_json, request_hash, "
                "policy_version, bench_json, status, created_at, deadline) VALUES "
                "('c-old','ask','appeal','s','s','t','x','{}','h','v','[]','open',0,1)")
    for col in ("court", "absolute", "quorum"):
        con.execute(f"ALTER TABLE cases DROP COLUMN {col}")
    con.execute("ALTER TABLE audit DROP COLUMN autonomous")
    con.commit()
    con.close()
    Store(db)
    con = sqlite3.connect(db)
    con.row_factory = sqlite3.Row
    assert {"court", "absolute", "quorum"} <= {r[1] for r in con.execute("PRAGMA table_info(cases)")}
    assert "autonomous" in {r[1] for r in con.execute("PRAGMA table_info(audit)")}
    row = dict(con.execute("SELECT * FROM cases").fetchone())
    assert row["court"] is None and row["absolute"] == 0 and court_of(row) == "appellate"


# ---- fully autonomous mode -------------------------------------------------------------------------------------- #
def _profile():
    return tomllib.loads((ROOT / "deploy" / "profiles" / "autonomous.example.toml").read_text())


def test_autonomous_profile_needs_its_acknowledgement():
    from gate.bench import Bench, BenchError
    b = _profile()
    assert Bench(b).autonomous
    b.pop("autonomy_acknowledged")
    with pytest.raises(BenchError, match="autonomy_acknowledged"):
        Bench(b)


def test_autonomous_end_to_end_in_process(make):
    judges = [{"seat": j, "sponsor": j, "tools": []} for j in ("judge-a", "judge-b", "judge-c")]
    pol = tomllib.loads((ROOT / "deploy" / "profiles" / "autonomous-worker.example.toml").read_text())
    gate, store, _, _ = make(_profile(), policy=pol, extra=judges)
    shell = {"target": "host", "tool": "shell", "arguments": {"cmd": "uptime"}, "actor": "worker"}
    d = gate.decide(call(**shell))
    r = gate.selfservice("worker", "petition", {"call_id": d.audit_id, "text": REASON})
    assert r["ok"], r
    trial = store.rows("cases")[0]
    (judge,) = json.loads(trial["bench_json"])
    assert gate.selfservice(judge, "rule", {"case_id": trial["case_id"], "verb": "refer", "reason": "up"})["ok"]
    sup = [c for c in store.rows("cases") if c["court"] == "supreme"][0]
    voters = json.loads(sup["bench_json"])
    assert len(voters) == 3 and sup["quorum"] == 2
    for v in voters[:2]:
        r = gate.selfservice(v, "rule", {"case_id": sup["case_id"], "verb": "leave",
                                         "request_hash": sup["request_hash"], "reason": "ok"})
        assert r["ok"], r
    d = gate.decide(call(**shell))
    assert d.verdict == "allow" and d.lift_id and "autonomous" in d.reason
    row = store.audit("worker")[-1]
    assert row["autonomous"] == 1 and row["subject"] == f"supreme:{sup['case_id']}"
    assert gate.decide(call(**shell)).verdict == "deny"
    # an ask decided by an agent judge is marked too
    d = gate.decide(call(target="chat", tool="send_message", arguments={"text": "hi"}, actor="worker"))
    case = store.rows("cases", "case_id = ?", (d.case_id,))[0]
    (j,) = json.loads(case["bench_json"])
    gate.selfservice(j, "rule", {"case_id": d.case_id, "verb": "leave", "reason": "fine"})
    gate.decide(call(target="chat", tool="send_message", arguments={"text": "hi"}, actor="worker"))
    assert store.audit("worker")[-1]["autonomous"] == 1


def test_review_fixes(make):
    """Adversarial review: a panel member can't decide a first-instance panel alone through office-gate approve; the
    quorum of an open case never drops with a config edit; agents can't withdraw through the host CLI."""
    b = chain(1)
    b["identities"] += [{"id": "k2", "kind": "human", "tags": ["justice:c1"]},
                        {"id": "k3", "kind": "human", "tags": ["justice:c1"]}]
    b["courts"][0]["panel_size"] = 3
    gate, store, _, mb = make(b)
    d = gate.decide(call())
    member = json.loads(store.rows("cases")[0]["bench_json"])[0]
    with pytest.raises(ValueError, match="only its trial judge or a principal"):
        gate.approve(d.approval_id, member)
    case = store.rows("cases")[0]
    mb.d["courts"][0]["quorum"] = 1
    gate.rule(d.case_id, member, "leave")
    assert gate.case(d.case_id)["status"] == "open"                          # still needs 2 of 3
    gate.rule(d.case_id, json.loads(case["bench_json"])[1], "leave")
    assert gate.decide(call()).verdict == "allow"
    g, _, _, _ = make(_profile(), policy=tomllib.loads(
        (ROOT / "deploy" / "profiles" / "autonomous-worker.example.toml").read_text()), db="g3.db")
    with pytest.raises(ValueError, match="human member"):
        g.withdraw("c-any", "judge-a")


@pytest.mark.parametrize("name", ["three-courts", "sole-sovereign", "autonomous"])
def test_example_benches_load_and_cover_the_example_policies(name):
    from deploy.check_config import load_policies
    from gate.bench import load_bench
    b = load_bench(ROOT / "deploy" / "profiles" / f"{name}.example.toml")
    assert b.lifts_absolute and b.uncovered(load_policies(ROOT / "deploy" / "policies")) == []
    assert b.autonomous == (name == "autonomous")


def test_sole_sovereign_lifts_through_the_court(make):
    from gate.bench import load_bench
    raw = tomllib.loads((ROOT / "deploy" / "profiles" / "sole-sovereign.example.toml").read_text())
    load_bench(ROOT / "deploy" / "profiles" / "sole-sovereign.example.toml")
    pol = copy.deepcopy(BASE_POLICY)
    pol["sponsor"] = "principal"                    # the one member sponsors the seat too, and still sits
    gate, store, _, _ = make(raw, policy=pol)
    d = gate.decide(call(**SHELL))
    t = gate.petition(d.audit_id, "researcher", REASON)
    with pytest.raises(ValueError, match="cannot lift"):
        gate.rule(t["case_id"], "principal", "leave", request_hash=t["request_hash"])
    gate.rule(t["case_id"], "principal", "refer")
    (sup,) = [c for c in store.rows("cases") if c["court"] == "supreme"]
    assert json.loads(sup["bench_json"]) == ["principal"] and sup["quorum"] == 1
    vote(gate, sup, "principal")
    assert gate.decide(call(**SHELL)).verdict == "pending"                  # cooling off


def test_caps_hold_under_a_precedent_over_an_absolute_entry(make):
    pol = copy.deepcopy(BASE_POLICY)
    pol["caps"].append({"name": "shell-rate", "tools": ["host.shell"], "count_max": 1, "window_s": 3600})
    gate, store, _, _ = make(graph(1, absolute_precedent=True), policy=pol)
    sup = petition_to_supreme(gate, store)
    vote(gate, sup, "h1", "precedent", outcome="allow", vary=["cmd"])
    assert gate.decide(call(**SHELL)).verdict == "allow"                    # through the lift
    d = gate.decide(call(**{**SHELL, "arguments": {"cmd": "ls"}}))
    assert d.verdict == "deny" and d.reason == "cap shell-rate exceeded"   # the precedent never skips caps


def test_the_requester_never_votes_on_its_own_lift(make):
    b = graph(3)
    b["identities"].append({"id": "researcher", "kind": "agent", "tags": ["justice:*", "justice:sup"]})
    b["courts"][1]["binding"] = "any"
    from gate.bench import AUTONOMY_ACK
    b["autonomy_acknowledged"] = AUTONOMY_ACK
    gate, store, _, _ = make(b)
    sup = petition_to_supreme(gate, store)
    assert "researcher" not in json.loads(sup["bench_json"])
    r = gate.selfservice("researcher", "rule", {"case_id": sup["case_id"], "verb": "leave",
                                                "request_hash": sup["request_hash"], "reason": "mine"})
    assert not r["ok"] and "not on this case's bench" in r["error"]
    r = gate.selfservice("researcher", "rule", {"case_id": sup["case_id"], "verb": "leave", "reason": "x",
                                                "request_hash": sup["request_hash"], "who": "h1"})
    assert not r["ok"] and "unexpected arguments" in r["error"]            # no way to name another voter


def test_revote_after_withdraw(make):
    gate, store, _, _ = make(graph(3))
    sup = petition_to_supreme(gate, store)
    vote(gate, sup, "h1")
    gate.withdraw(sup["case_id"], "h1")
    vote(gate, sup, "h1", "deny")
    out = vote(gate, sup, "h2", "deny")
    assert out["outcome"] == "deny"                                          # ayes can no longer reach 2 of 3
    with pytest.raises(ValueError, match="case is decided"):
        vote(gate, sup, "h3")                                               # a late vote after the deciding one
    assert gate.decide(call(**SHELL)).verdict == "deny"
