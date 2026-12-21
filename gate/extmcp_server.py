"""agentgateway ExtMcp adapter: the gate as an `mcpGuardrails` `kind: remote` processor (SPEC 0.1, 3.6).

Dependencies (only this module has any): grpcio (Apache-2.0) and protobuf (BSD-3-Clause).
agentgateway's remote guardrail processor speaks gRPC only, so a gRPC server is unavoidable here;
these are the reference Python implementations. Stubs are generated at build time from the vendored
proto (`python -m gate.build_stubs`, needs grpcio-tools, Apache-2.0).

Fail closed: any exception in a handler answers a deny. CheckResponse is not configured in v1 and is left
UNIMPLEMENTED, which the gateway's failClosed turns into a deny if ever wired.

Every verdict other than allow is an AuthorizationError with code UNKNOWN, on purpose. Checked live against
agentgateway v1.8.1 (and its source, crates/agentgateway/src/mcp/{guardrails/client.rs translate_error, mod.rs
jsonrpc_error_body}): for tools/call, a rejection whose code is PERMISSION_DENIED, RESOURCE_EXHAUSTED or INVALID is
turned into a CallToolResult with isError and the reason as its only text, and mcp_error is dropped. Only UNKNOWN
(mapped to JSON-RPC -32603) is returned as a JSON-RPC error, with message = reason and data = the mcp_error JSON.
So mcp_error carries the `data` object itself ({"status": "pending" | "denied", "gate_code", ...}), which is what
the `office` CLI reads (error.data.status).

Config (environment):
  OFFICE_GATE_DB            SQLite file for approvals + audit (required)
  OFFICE_POLICY_DIR         directory of <seat>.toml policies (required)
  OFFICE_GATE_LISTEN        default 127.0.0.1:9070; loopback or unix: only
  OFFICE_APPROVAL_WEBHOOK   optional http(s) URL; new pending approvals are POSTed there
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import sys
from concurrent import futures
from pathlib import Path

import grpc
from google.protobuf import json_format

from .core import CallRequest, Gate, parse_call_params
from .notify import webhook_notifier
from .policy import DirPolicySource
from .store import Store

_GEN = Path(__file__).resolve().parent / "_gen"
if not (_GEN / "ext_mcp_pb2_grpc.py").exists():
    from .build_stubs import build
    build()
sys.path.insert(0, str(_GEN))          # the generated _pb2_grpc imports ext_mcp_pb2 as a top-level module
import ext_mcp_pb2 as pb  # noqa: E402
import ext_mcp_pb2_grpc as pb_grpc  # noqa: E402

log = logging.getLogger("gate.extmcp")

PENDING_CODE = -32001
DENIED_CODE = -32003
PASS_METHODS = ("initialize", "ping")


# See the module docstring: UNKNOWN is the only code agentgateway 1.8.1 answers as a JSON-RPC error with our data.
WIRE_CODE = pb.AuthorizationError.UNKNOWN


def _error(reason: str, data: dict):
    err = pb.AuthorizationError(code=WIRE_CODE, reason=reason)
    err.mcp_error = json.dumps(data, ensure_ascii=False).encode()
    return pb.McpRequestResult(error=err)


def _denied(reason: str, request_hash=None, *, cap: bool = False):
    data = {"status": "denied", "gate_code": DENIED_CODE, "request_hash": request_hash}
    if cap:
        data["cap_exceeded"] = True
    return _error(reason, data)


def _meta_str(meta: dict, key: str):
    v = meta.get(key)
    return v if isinstance(v, str) and v else None


class ExtMcpService(pb_grpc.ExtMcpServicer):
    def __init__(self, gate: Gate):
        self.gate = gate

    def CheckRequest(self, request, context):  # noqa: N802 - gRPC name
        try:
            return self._check(request)
        except Exception as e:  # noqa: BLE001 - fail closed
            log.warning("CheckRequest fail-closed: %r", e)
            return _denied(f"fail-closed: {type(e).__name__}")

    def _check(self, request):
        method = request.method
        if method != "tools/call":
            if method in PASS_METHODS or method.startswith("notifications/") or method.endswith("/list"):
                return pb.McpRequestResult(**{"pass": pb.Pass()})
            return _denied(f"method {method!r} not allowed")
        meta = json_format.MessageToDict(request.metadata_context) if request.HasField("metadata_context") else {}
        if len(request.service_names) != 1:
            return _denied("tools/call must target exactly one service")
        if not request.HasField("mcp_request"):
            return _denied("missing params")
        try:
            # strict: no duplicate keys, no NaN, no unhashed top-level keys (the upstream reads these same bytes)
            tool, arguments = parse_call_params(request.mcp_request)
        except (ValueError, UnicodeDecodeError, RecursionError) as e:
            return _denied(f"bad params: {type(e).__name__}")
        req = CallRequest(actor=_meta_str(meta, "actor"), subject=_meta_str(meta, "subject"),
                          target=request.service_names[0], tool=tool, arguments=arguments,
                          session_id=_meta_str(meta, "session"), exposed_name=_meta_str(meta, "exposed_name"))
        d = self.gate.decide(req)
        if d.verdict == "allow":
            return pb.McpRequestResult(**{"pass": pb.Pass()})
        if d.verdict == "pending":
            row = self.gate.store.approval(d.approval_id) if d.approval_id else None
            return _error("approval pending",
                          {"status": "pending", "gate_code": PENDING_CODE, "approval_id": d.approval_id,
                           "request_hash": d.request_hash, "expires_at": row["expires_at"] if row else None})
        cap = d.reason.startswith("cap ") and d.reason.endswith(" exceeded")
        return _denied(d.reason, d.request_hash, cap=cap)


def _check_listen(addr: str) -> str:
    if addr.startswith("unix:"):
        return addr
    host, _, port = addr.rpartition(":")
    host = host.strip("[]")
    if host != "localhost" and not ipaddress.ip_address(host).is_loopback:
        raise SystemExit(f"refusing to listen on non-loopback address {addr}")
    int(port)
    return addr


def serve(block: bool = True):
    db, pdir = os.environ.get("OFFICE_GATE_DB"), os.environ.get("OFFICE_POLICY_DIR")
    if not db or not pdir:
        raise SystemExit("OFFICE_GATE_DB and OFFICE_POLICY_DIR are required")
    addr = _check_listen(os.environ.get("OFFICE_GATE_LISTEN", "127.0.0.1:9070"))
    gate = Gate(DirPolicySource(Path(pdir)), Store(Path(db)), notify=webhook_notifier())
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=8))
    pb_grpc.add_ExtMcpServicer_to_server(ExtMcpService(gate), server)
    if server.add_insecure_port(addr) == 0 and not addr.startswith("unix:"):
        raise SystemExit(f"cannot bind {addr}")
    server.start()
    log.info("office gate ExtMcp listening on %s", addr)
    if block:
        server.wait_for_termination()
    return server


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    serve()
