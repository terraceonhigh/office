"""office-gate: the approver's CLI on the gate host (SPEC 3.6). Stdlib only.

  office-gate list [--actor SEAT] [--status pending]
  office-gate show APPROVAL_ID
  office-gate approve APPROVAL_ID --as APPROVER [--ttl SECONDS]
  office-gate reject APPROVAL_ID --as APPROVER [--reason TEXT]

--db / OFFICE_GATE_DB and --policies / OFFICE_POLICY_DIR name the store and policy directory.
Output is JSON. Exit 0 on success, 2 on a refused action (ValueError), 1 on any other error.
Never runs inside a seat: the policy dir and DB are not mounted there.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .core import Gate
from .policy import DirPolicySource
from .store import Store


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="office-gate", description="List and decide Office approvals.")
    p.add_argument("--db", default=os.environ.get("OFFICE_GATE_DB"), help="gate SQLite file (OFFICE_GATE_DB)")
    p.add_argument("--policies", default=os.environ.get("OFFICE_POLICY_DIR"),
                   help="policy directory (OFFICE_POLICY_DIR)")
    sub = p.add_subparsers(dest="cmd", required=True)
    ls = sub.add_parser("list", help="list approvals (default: pending)")
    ls.add_argument("--actor")
    ls.add_argument("--status", default="pending", help="pending|approved|rejected|consumed|expired|void|all")
    sh = sub.add_parser("show", help="show one approval")
    sh.add_argument("approval_id")
    ap = sub.add_parser("approve", help="approve a pending request")
    ap.add_argument("approval_id")
    ap.add_argument("--as", dest="approver", required=True, help="who is saying yes")
    ap.add_argument("--ttl", type=float, help="seconds the yes stays valid (default: policy approval_ttl_s)")
    rj = sub.add_parser("reject", help="reject a request")
    rj.add_argument("approval_id")
    rj.add_argument("--as", dest="approver", required=True)
    rj.add_argument("--reason", default="")
    return p


def main(argv=None) -> int:
    args = _parser().parse_args(argv)
    if not args.db:
        print("office-gate: --db or OFFICE_GATE_DB is required", file=sys.stderr)
        return 1
    try:
        store = Store(Path(args.db))
        if args.cmd == "list":
            status = None if args.status == "all" else args.status
            out = store.approvals(actor=args.actor, status=status)
        elif args.cmd == "show":
            out = store.approval(args.approval_id)
            if out is None:
                print("office-gate: no such approval", file=sys.stderr)
                return 2
        else:
            if not args.policies:
                print("office-gate: --policies or OFFICE_POLICY_DIR is required", file=sys.stderr)
                return 1
            gate = Gate(DirPolicySource(Path(args.policies)), store)
            if args.cmd == "approve":
                out = gate.approve(args.approval_id, args.approver, ttl_s=args.ttl)
            else:
                out = gate.reject(args.approval_id, args.approver, reason=args.reason)
    except ValueError as e:
        print(f"office-gate: refused: {e}", file=sys.stderr)
        return 2
    except Exception as e:  # noqa: BLE001
        print(f"office-gate: error: {type(e).__name__}: {e}", file=sys.stderr)
        return 1
    print(json.dumps(out, indent=2, ensure_ascii=False, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
