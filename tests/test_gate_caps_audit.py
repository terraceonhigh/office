"""Gate: caps summed across sessions from the audit store, fail-closed store/audit, subject/actor recording.
SPEC sections 3.2, 3.4-3.5, invariants 6, 7, 9."""
from conftest import call


def pay(amount, session):
    return call(target="pay", tool="create_payment", arguments={"amount": amount}, session_id=session)


# ---- invariant 6: caps across sessions ----------------------------------------------------------------------------- #
def test_spend_cap_summed_across_sessions(make_gate):
    gate, _, _ = make_gate()
    assert gate.decide(pay(30, "s1")).verdict == "allow"
    d = gate.decide(pay(30, "s2"))                    # 60 > 50, from a different session
    assert d.verdict == "deny" and "daily-spend" in d.reason
    assert gate.decide(pay(20, "s3")).verdict == "allow"   # exactly 50 is within the cap


def test_spend_cap_survives_restart(make_gate, tmp_path):
    gate, store, _ = make_gate(db=tmp_path / "persist.db")
    assert gate.decide(pay(40, "s1")).verdict == "allow"
    store.close()
    gate2, _, _ = make_gate(db=tmp_path / "persist.db")    # a new process: caps come from the audit table
    assert gate2.decide(pay(20, "s9")).verdict == "deny"


def test_spend_cap_window(make_gate, clock):
    gate, _, _ = make_gate()
    assert gate.decide(pay(50, "s1")).verdict == "allow"
    assert gate.decide(pay(1, "s2")).verdict == "deny"
    clock.advance(86401)
    assert gate.decide(pay(50, "s3")).verdict == "allow"


def test_denied_calls_do_not_count_toward_caps(make_gate):
    gate, _, _ = make_gate()
    assert gate.decide(pay(500, "s1")).verdict == "deny"  # over the per-call max
    assert gate.decide(pay(50, "s2")).verdict == "allow"


def test_rate_cap_counted_across_sessions(make_gate):
    gate, _, _ = make_gate()
    assert gate.decide(call(tool="post", arguments={}, session_id="a")).verdict == "allow"
    assert gate.decide(call(tool="post", arguments={}, session_id="b")).verdict == "allow"
    d = gate.decide(call(tool="post", arguments={}, session_id="c"))
    assert d.verdict == "deny" and "post-rate" in d.reason


def test_cap_with_missing_sum_arg_is_denied(make_gate, policy_dict):
    policy_dict["tools"][3]["args"] = {}                  # no per-call constraint on amount
    gate, _, _ = make_gate(policy=policy_dict)
    assert gate.decide(call(target="pay", tool="create_payment", arguments={})).verdict == "deny"
    assert gate.decide(call(target="pay", tool="create_payment", arguments={"amount": "lots"})).verdict == "deny"


# ---- invariant 7: fail closed -------------------------------------------------------------------------------------- #
def test_store_unavailable_means_deny(make_gate):
    gate, store, _ = make_gate()
    store.close()
    assert gate.decide(call(tool="read_messages", arguments={})).verdict == "deny"   # even an "allow" tool
    assert gate.decide(call()).verdict == "deny"                                     # and a gated one


def test_audit_write_failure_means_deny(make_gate, monkeypatch):
    gate, store, _ = make_gate()

    def broken(*a, **k):
        raise OSError("disk full")

    monkeypatch.setattr(store, "append_audit", broken)
    d = gate.decide(call(tool="read_messages", arguments={}))
    assert d.verdict == "deny" and d.reason.startswith("fail-closed")


def test_audit_failure_does_not_consume_approval(make_gate, monkeypatch):
    gate, store, _ = make_gate()
    pending = gate.decide(call())
    gate.approve(pending.approval_id, approver="bob@example.org")

    def broken(*a, **k):
        raise OSError("disk full")

    monkeypatch.setattr(store, "append_audit", broken)
    assert gate.decide(call()).verdict == "deny"
    monkeypatch.undo()
    assert store.approval(pending.approval_id)["status"] == "approved"   # rolled back, still usable once
    assert gate.decide(call()).verdict == "allow"


def test_store_cannot_open_raises_unavailable(tmp_path):
    import pytest
    from gate.store import Store, StoreUnavailable
    (tmp_path / "adir").mkdir()
    with pytest.raises(StoreUnavailable):
        Store(tmp_path / "adir")                          # a directory, not a database file


def test_policy_source_error_means_deny(make_gate):
    gate, _, source = make_gate()

    def broken(actor):
        raise RuntimeError("policy dir unreadable")

    source.get = broken
    assert gate.decide(call(tool="read_messages", arguments={})).verdict == "deny"


# ---- invariant 9: subject and actor recorded ----------------------------------------------------------------------- #
def test_audit_records_subject_actor_and_approver(make_gate):
    gate, store, _ = make_gate()
    pending = gate.decide(call(subject="carol@example.org"))
    gate.approve(pending.approval_id, approver="bob@example.org")
    allowed = gate.decide(call(subject="carol@example.org"))
    assert allowed.allowed

    rows = store.audit(actor="researcher")
    assert [r["verdict"] for r in rows] == ["pending", "allow"]
    last = rows[-1]
    assert last["actor"] == "researcher"
    assert last["subject"] == "carol@example.org"
    assert last["approver"] == "bob@example.org"
    assert last["approval_id"] == pending.approval_id
    assert last["request_hash"] == pending.request_hash
    assert last["policy_version"] and last["ts"] and last["session_id"] == "s1"
    assert last["target"] == "chat" and last["tool"] == "send_message"
    assert last["audit_id"] == allowed.audit_id


def test_subject_defaults_to_sponsor_and_never_comes_from_arguments(make_gate):
    gate, store, _ = make_gate()
    gate.decide(call(tool="read_messages", arguments={"subject": "mallory", "actor": "admin"}))
    row = store.audit(actor="researcher")[-1]
    assert row["subject"] == "alice@example.org"
    assert row["actor"] == "researcher"
    assert row["approver"] is None


def test_denials_are_audited(make_gate):
    gate, store, _ = make_gate()
    gate.decide(call(target="host", tool="shell", arguments={"cmd": "id"}))
    row = store.audit(actor="researcher")[-1]
    assert row["verdict"] == "deny" and row["tool"] == "shell" and row["subject"] == "alice@example.org"


def test_audit_has_no_update_or_delete_api(make_gate):
    _, store, _ = make_gate()
    for name in ("delete_audit", "update_audit", "clear_audit"):
        assert not hasattr(store, name)


# ---- adversarial review regressions (21 Dec) ----------------------------------------------------------------------- #
def test_negative_sum_arg_cannot_open_a_sum_cap(make_gate, policy_dict):
    policy_dict["tools"][3]["args"] = {}                  # no min on amount: only the cap guards it
    gate, _, _ = make_gate(policy=policy_dict)
    d = gate.decide(pay(-1000, "s1"))
    assert d.verdict == "deny" and "negative" in d.reason
    assert gate.decide(pay(50, "s2")).verdict == "allow"
    assert gate.decide(pay(1, "s3")).verdict == "deny"     # the -1000 never lowered the window total


def test_policy_change_voids_approvals_even_on_allow_mode_calls(make_gate, policy_dict):
    from gate.policy import Policy
    gate, store, source = make_gate()
    pending = gate.decide(call())
    gate.approve(pending.approval_id, approver="bob@example.org")
    policy_dict["approval_ttl_s"] = 1800
    source.set("researcher", Policy.from_dict(policy_dict))
    assert gate.decide(call(tool="read_messages", arguments={})).verdict == "allow"
    assert store.approval(pending.approval_id)["status"] == "void"


def test_store_file_is_owner_only(tmp_path):
    import stat
    from gate.store import Store
    Store(tmp_path / "fresh.db")
    assert stat.S_IMODE((tmp_path / "fresh.db").stat().st_mode) == 0o600


def test_webhook_notify_does_not_block_the_gate(monkeypatch):
    import threading
    import time
    import urllib.request
    from gate.notify import webhook_notifier
    started, release = threading.Event(), threading.Event()

    def slow_urlopen(*a, **k):
        started.set()
        release.wait(5)
        raise OSError("webhook down")

    monkeypatch.setattr(urllib.request, "urlopen", slow_urlopen)
    notify = webhook_notifier("http://127.0.0.1:9/hook")
    t0 = time.monotonic()
    notify({"approval_id": "x", "arguments_json": "{}"})
    assert time.monotonic() - t0 < 0.5
    assert started.wait(5)                                 # the POST did run, off the caller's thread
    release.set()


def test_webhook_rejects_non_http_url():
    import pytest
    from gate.notify import webhook_notifier
    with pytest.raises(ValueError):
        webhook_notifier("file:///etc/passwd")
