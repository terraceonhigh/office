"""Gate: hold, approve, consume once, changed args, expiry, policy-version voiding. SPEC section 3.2, invariants 2-5, 9."""
import threading

import pytest

from conftest import call


def test_gated_call_is_held_then_runs_exactly_once(make_gate):
    notified = []
    gate, store, _ = make_gate(notify=notified.append)

    first = gate.decide(call())
    assert first.verdict == "pending" and not first.allowed
    assert first.approval_id and first.request_hash
    assert len(notified) == 1 and notified[0]["approval_id"] == first.approval_id

    again = gate.decide(call())                       # identical re-submit while waiting: same approval, no new notice
    assert again.verdict == "pending" and again.approval_id == first.approval_id
    assert len(notified) == 1

    gate.approve(first.approval_id, approver="bob@example.org")
    ok = gate.decide(call())
    assert ok.verdict == "allow" and ok.request_hash == first.request_hash
    assert store.approval(first.approval_id)["status"] == "consumed"

    replay = gate.decide(call())                      # the yes is spent
    assert not replay.allowed
    assert replay.approval_id != first.approval_id


def test_consume_is_atomic_across_gates_on_one_db(make_gate, tmp_path):
    gate_a, store_a, _ = make_gate(db=tmp_path / "shared.db")
    gate_b, _, _ = make_gate(db=tmp_path / "shared.db")
    pending = gate_a.decide(call())
    gate_a.approve(pending.approval_id, approver="bob@example.org")

    results = []
    barrier = threading.Barrier(2)

    def run(g):
        barrier.wait()
        results.append(g.decide(call()).verdict)

    threads = [threading.Thread(target=run, args=(g,)) for g in (gate_a, gate_b)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    assert len(results) == 2 and results.count("allow") == 1, results


def test_changed_argument_after_yes_is_not_allowed(make_gate):
    gate, store, _ = make_gate()
    pending = gate.decide(call(arguments={"channel": "#lab", "text": "hello"}))
    gate.approve(pending.approval_id, approver="bob@example.org")

    changed = gate.decide(call(arguments={"channel": "#lab", "text": "hello, and wire $5000"}))
    assert not changed.allowed
    assert changed.request_hash != pending.request_hash
    assert changed.approval_id != pending.approval_id
    assert store.approval(pending.approval_id)["status"] == "approved"   # the original yes is untouched

    other_channel = gate.decide(call(arguments={"channel": "#ops", "text": "hello"}))
    assert not other_channel.allowed


def test_expired_approval_is_denied(make_gate, clock):
    gate, store, _ = make_gate()
    pending = gate.decide(call())
    gate.approve(pending.approval_id, approver="bob@example.org", ttl_s=60)
    clock.advance(61)
    d = gate.decide(call())
    assert d.verdict == "deny" and "expired" in d.reason
    assert store.approval(pending.approval_id)["status"] == "expired"


def test_cannot_approve_expired_pending_request(make_gate, clock, policy_dict):
    policy_dict["pending_ttl_s"] = 30
    gate, _, _ = make_gate(policy=policy_dict)
    pending = gate.decide(call())
    clock.advance(31)
    with pytest.raises(ValueError):
        gate.approve(pending.approval_id, approver="bob@example.org")


def test_policy_version_change_voids_open_approvals(make_gate, policy_dict):
    from gate.policy import Policy
    gate, store, source = make_gate()
    approved = gate.decide(call(arguments={"channel": "#lab", "text": "one"}))
    gate.approve(approved.approval_id, approver="bob@example.org")
    still_pending = gate.decide(call(arguments={"channel": "#lab", "text": "two"}))
    assert still_pending.verdict == "pending"

    policy_dict["approval_ttl_s"] = 1800                 # any change = new version
    source.set("researcher", Policy.from_dict(policy_dict))

    d = gate.decide(call(arguments={"channel": "#lab", "text": "one"}))
    assert not d.allowed
    assert store.approval(approved.approval_id)["status"] == "void"
    assert store.approval(still_pending.approval_id)["status"] == "void"
    assert d.policy_version != approved.policy_version


def test_rejected_request_is_not_allowed(make_gate):
    gate, store, _ = make_gate()
    pending = gate.decide(call())
    gate.reject(pending.approval_id, approver="bob@example.org", reason="no")
    assert store.approval(pending.approval_id)["status"] == "rejected"
    assert not gate.decide(call()).allowed


def test_seat_cannot_approve_itself(make_gate):
    gate, _, _ = make_gate()
    pending = gate.decide(call())
    with pytest.raises(ValueError):
        gate.approve(pending.approval_id, approver="researcher")
    with pytest.raises(ValueError):
        gate.approve(pending.approval_id, approver="")


def test_approval_is_bound_to_subject(make_gate):
    gate, _, _ = make_gate()
    pending = gate.decide(call(subject="alice@example.org"))
    gate.approve(pending.approval_id, approver="bob@example.org")
    other = gate.decide(call(subject="mallory@example.org"))
    assert not other.allowed


def test_notify_failure_keeps_request_pending(make_gate):
    def boom(_):
        raise OSError("webhook down")
    gate, store, _ = make_gate(notify=boom)
    d = gate.decide(call())
    assert d.verdict == "pending"
    assert store.approval(d.approval_id)["status"] == "pending"


@pytest.mark.parametrize("approver", ["Researcher", " researcher", "researcher\n", "RESEARCHER", "\uff52esearcher"])
def test_seat_cannot_approve_itself_with_a_spelling_variant(make_gate, approver):
    gate, store, _ = make_gate()
    pending = gate.decide(call())
    with pytest.raises(ValueError):
        gate.approve(pending.approval_id, approver=approver)
    with pytest.raises(ValueError):
        gate.reject(pending.approval_id, approver=approver)
    assert store.approval(pending.approval_id)["status"] == "pending"


def test_approver_is_stored_stripped(make_gate):
    gate, _, _ = make_gate()
    pending = gate.decide(call())
    assert gate.approve(pending.approval_id, approver="  bob@example.org\n")["approver"] == "bob@example.org"
