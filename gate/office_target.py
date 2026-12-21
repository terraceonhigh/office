"""Stub upstream for the reserved gateway target `office` (SPEC 3.7). Stdlib only: MCP over loopback HTTP
(serve_http, started by the gate when OFFICE_TARGET_LISTEN is set) or stdio (`python -m gate.office_target`).
Use HTTP: checked live on agentgateway v1.8.1, adding a stdio target made every session a plain stateful UUID, so the
encrypted, SESSION_KEY-backed session ids were lost for the whole gateway.

agentgateway resolves `office_<tool>` only when a target named `office` exists (checked live on v1.8.1: a call to an
unconfigured target fails before the guardrail). The gate answers every `office` call itself, so this server lists
the tools (so a seat can discover them) and refuses any call that reaches it: if one does, the gate did not
intercept it, and nothing happens.
"""
from __future__ import annotations

import ipaddress
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

_S = {"type": "string"}
TOOLS = [
    {"name": "warrants", "description": "Your live warrants (standing approvals).",
     "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
    {"name": "cases", "description": "Your cases before the court.",
     "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
    {"name": "docket", "description": "Cases you sit on as a justice or clerk.",
     "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
    {"name": "petition", "description": "Petition the court against a deny entry (call_id from the refusal).",
     "inputSchema": {"type": "object", "properties": {"call_id": {"type": "integer"}, "text": _S},
                     "required": ["call_id", "text"], "additionalProperties": False}},
    {"name": "appeal", "description": "Appeal a court's refusal to the next court up (once per court).",
     "inputSchema": {"type": "object", "properties": {"case_id": _S, "text": _S},
                     "required": ["case_id", "text"], "additionalProperties": False}},
    {"name": "rule", "description": "Rule (or give an advisory opinion) on a case on your docket.",
     "inputSchema": {"type": "object", "properties": {
         "case_id": _S, "verb": {"enum": ["deny", "leave", "precedent", "refer"]},
         "outcome": {"enum": ["allow", "deny"]}, "vary": {"type": "array", "items": _S}, "reason": _S,
         "request_hash": _S},
         "required": ["case_id", "verb"], "additionalProperties": False}},
    {"name": "amendments", "description": "Open amendments to the constitution you sit on (binding or advisory).",
     "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
    {"name": "amend_vote", "description": "Vote aye or nay on an amendment; name the target's exact manifest hash.",
     "inputSchema": {"type": "object", "properties": {
         "amendment_id": _S, "side": {"enum": ["aye", "nay"]}, "to_hash": _S, "reason": _S},
         "required": ["amendment_id", "side", "to_hash"], "additionalProperties": False}},
]


def handle(msg: dict) -> dict | None:
    mid, method = msg.get("id"), msg.get("method")
    if mid is None:
        return None
    if method == "initialize":
        v = (msg.get("params") or {}).get("protocolVersion")
        return {"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": v if v in ("2025-06-18", "2025-03-26", "2024-11-05") else "2025-06-18",
            "capabilities": {"tools": {}}, "serverInfo": {"name": "office-court", "version": "1"}}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        return {"jsonrpc": "2.0", "id": mid, "result": {"isError": True, "content": [
            {"type": "text", "text": "not answered: the office target is served by the gate, which did not "
                                     "intercept this call; nothing was done"}]}}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": mid, "result": {}}
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "method not found"}}


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_GET(self):  # noqa: N802 - no server-initiated stream
        self._send(405, b"")

    def do_DELETE(self):  # noqa: N802
        self._send(200, b"")

    def do_POST(self):  # noqa: N802
        n = int(self.headers.get("Content-Length") or 0)
        if self.path.split("?")[0] != "/mcp" or not 0 <= n <= 1 << 20:
            return self._send(404, b"")
        try:
            msg = json.loads(self.rfile.read(n))
        except ValueError:
            return self._send(400, b"")
        out = handle(msg) if isinstance(msg, dict) else None
        if out is None:
            return self._send(202, b"")
        self._send(200, json.dumps(out).encode(), {"Mcp-Session-Id": "office"})

    def _send(self, status, data, headers=None):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)


def serve_http(addr: str) -> ThreadingHTTPServer:
    """Serve the stub at http://ADDR/mcp on a daemon thread. Loopback only."""
    host, _, port = addr.rpartition(":")
    host = host.strip("[]")
    if host != "localhost" and not ipaddress.ip_address(host).is_loopback:
        raise SystemExit(f"refusing to serve the office target on non-loopback {addr}")
    httpd = ThreadingHTTPServer((host, int(port)), _Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True, name="office-target").start()
    return httpd


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["--listen"] and len(argv) == 2:
        serve_http(argv[1])
        threading.Event().wait()
        return 0
    for line in sys.stdin:
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        out = handle(msg) if isinstance(msg, dict) else None
        if out is not None:
            sys.stdout.write(json.dumps(out) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
