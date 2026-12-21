"""Approval notifications: POST the approval as JSON to OFFICE_APPROVAL_WEBHOOK (SPEC 3.6). Stdlib only.

The POST runs on a daemon thread and notify() returns at once: urlopen's timeout does not bound DNS
lookups, and a slow webhook must never push the gate's reply past the gateway's 10 s callout (which
would turn "pending" into a deny the client stops polling on). Failures are logged; a notify problem
never changes a verdict.
"""
from __future__ import annotations

import json
import logging
import os
import urllib.parse
import threading
import urllib.request

log = logging.getLogger("gate.notify")

TIMEOUT_S = 5


def webhook_notifier(url: str | None = None):
    """Return a notify(approval_dict) callable, or None if no webhook is configured."""
    url = url if url is not None else os.environ.get("OFFICE_APPROVAL_WEBHOOK", "")
    if not url:
        return None
    if urllib.parse.urlsplit(url).scheme not in ("http", "https"):
        raise ValueError("OFFICE_APPROVAL_WEBHOOK must be an http(s) URL")

    def post(body: bytes, approval_id) -> None:
        try:
            req = urllib.request.Request(url, data=body, method="POST",
                                         headers={"Content-Type": "application/json", "User-Agent": "office-gate"})
            with urllib.request.urlopen(req, timeout=TIMEOUT_S) as resp:
                if not 200 <= resp.status < 300:
                    raise OSError(f"webhook answered HTTP {resp.status}")
        except Exception as e:  # noqa: BLE001 - logged, never changes a verdict
            log.warning("approval webhook failed for %s: %r", approval_id, e)

    def notify(approval: dict) -> None:
        body = json.dumps(approval, ensure_ascii=False, default=str).encode()   # serialise now, on the caller
        threading.Thread(target=post, args=(body, approval.get("approval_id")), daemon=True,
                         name="office-gate-notify").start()

    return notify
