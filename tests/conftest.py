"""Shared test setup: repo root on sys.path, small builders for policies and gates. Network-free, stdlib + pytest."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


class Clock:
    """A controllable clock for expiry tests."""

    def __init__(self, t: float = 1_000_000.0):
        self.t = t

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


BASE_POLICY = {
    "seat": "researcher",
    "sponsor": "alice@example.org",
    "approval_ttl_s": 3600,
    "pending_ttl_s": 86400,
    "tools": [
        {"target": "chat", "name": "read_messages", "mode": "allow"},
        {"target": "chat", "name": "send_message", "mode": "gate",
         "args": {"channel": {"allow": ["#lab", "#ops"]}, "text": {"max_len": 100}}},
        {"target": "mail", "name": "send", "mode": "gate",
         "args": {"to": {"allow_pattern": r"^[a-z0-9._-]+@example\.org$"}}},
        {"target": "pay", "name": "create_payment", "mode": "allow",
         "args": {"amount": {"type": "number", "min": 0, "max": 100}}},
        {"target": "chat", "name": "post", "mode": "allow"},
        {"target": "host", "name": "shell", "mode": "deny"},
    ],
    "caps": [
        {"name": "daily-spend", "tools": ["pay.create_payment"], "sum_arg": "amount", "max": 50, "window_s": 86400},
        {"name": "post-rate", "tools": ["chat.post"], "count_max": 2, "window_s": 3600},
    ],
}


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def policy_dict():
    import copy
    return copy.deepcopy(BASE_POLICY)


@pytest.fixture
def make_gate(tmp_path, clock, policy_dict):
    """make_gate(policy=None, db=None, notify=None) -> (gate, store, source)."""

    def _make(policy=None, db=None, notify=None):
        from gate.core import Gate
        from gate.policy import Policy, StaticPolicySource
        from gate.store import Store
        pol = Policy.from_dict(policy if policy is not None else policy_dict)
        source = StaticPolicySource({pol.seat: pol})
        store = Store(db or (tmp_path / "gate.db"))
        return Gate(source, store, clock=clock, notify=notify), store, source

    return _make


def call(tool="send_message", target="chat", arguments=None, actor="researcher", subject=None, session_id="s1"):
    from gate.core import CallRequest
    if arguments is None:
        arguments = {"channel": "#lab", "text": "hello"}
    return CallRequest(actor=actor, subject=subject, target=target, tool=tool,
                       arguments=arguments, session_id=session_id)
