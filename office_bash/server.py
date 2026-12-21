"""office.bash stdio MCP server: newline-delimited JSON-RPC 2.0 on stdin/stdout, one tool, `bash`. SPEC section 2.

    python3 -m office_bash.server --seat-root /seat [--log-dir DIR] [--default-timeout-s N]

The default timeout comes from --default-timeout-s, else $OFFICE_BASH_TIMEOUT_S, else 120. Commands run one at a
time, in order. Only JSON-RPC is written to stdout. Standard library only.
"""
from __future__ import annotations

import argparse
import copy
import os
import sys
import json
from pathlib import Path
from typing import Any

from office_bash import __version__
from office_bash.runtime import TOOL_SPEC, BashError, parse_timeout, run_bash

PROTOCOLS = ("2025-06-18", "2025-03-26", "2024-11-05")
ARG_KEYS = {"command", "timeout_s", "cwd"}


def _error(mid: Any, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}}


def _tool_error(text: str) -> dict:
    return {"content": [{"type": "text", "text": text}], "isError": True}


class Server:
    def __init__(self, seat_root: Path, log_dir: Path | None = None, default_timeout_s: int = 120,
                 max_timeout_s: int = 900):
        self.seat_root = Path(seat_root)
        self.log_dir = Path(log_dir) if log_dir is not None else None
        self.max_timeout_s = parse_timeout(max_timeout_s, "max_timeout_s")
        self.default_timeout_s = parse_timeout(default_timeout_s, "default_timeout_s")
        if self.default_timeout_s > self.max_timeout_s:
            raise BashError(f"default_timeout_s {self.default_timeout_s} is over max_timeout_s {self.max_timeout_s}")

    def handle(self, message: dict) -> dict | None:
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0" or not isinstance(message.get("method"), str):
            if isinstance(message, dict) and "id" not in message:
                return None                          # a malformed notification gets no reply
            mid = message.get("id") if isinstance(message, dict) else None
            return _error(mid, -32600, "invalid request")
        if "id" not in message:
            return None                              # notifications (notifications/initialized, cancelled, ...)
        mid, method = message["id"], message["method"]
        params = message.get("params")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            return _error(mid, -32602, "params must be an object")
        try:
            if method == "initialize":
                asked = params.get("protocolVersion")
                version = asked if asked in PROTOCOLS else PROTOCOLS[0]
                result: dict = {"protocolVersion": version, "capabilities": {"tools": {}},
                                "serverInfo": {"name": "office", "version": __version__}}
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": [copy.deepcopy(TOOL_SPEC)]}
            elif method == "tools/call":
                if params.get("name") != "bash":
                    return _error(mid, -32602, f"unknown tool: {str(params.get('name'))[:100]}")
                result = self._call_bash(params.get("arguments"))
            else:
                return _error(mid, -32601, f"method not found: {method[:100]}")
        except Exception as exc:  # noqa: BLE001 - one bad call must not take the server down
            return _error(mid, -32603, f"internal error: {type(exc).__name__}: {exc}"[:500])
        return {"jsonrpc": "2.0", "id": mid, "result": result}

    def _call_bash(self, args: Any) -> dict:
        if args is None:
            args = {}
        if not isinstance(args, dict):
            return _tool_error("bash: arguments must be a JSON object; nothing was run")
        extra = sorted(set(args) - ARG_KEYS)
        if extra:
            return _tool_error(f"bash: unknown argument(s) {', '.join(map(str, extra))[:200]}; nothing was run")
        if not isinstance(args.get("command"), str):
            return _tool_error("bash: command must be a string; nothing was run")
        cwd = args.get("cwd")
        if cwd is not None and not isinstance(cwd, str):
            return _tool_error("bash: cwd must be a string; nothing was run")
        try:
            r = run_bash(args["command"], seat_root=self.seat_root, timeout_s=args.get("timeout_s"), cwd=cwd,
                         log_dir=self.log_dir, default_timeout_s=self.default_timeout_s,
                         max_timeout_s=self.max_timeout_s)
        except BashError as exc:
            return _tool_error(str(exc))
        return {"content": [{"type": "text", "text": r.text}], "isError": bool(r.killed or r.exit_code != 0)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="office_bash.server", description="office.bash stdio MCP server")
    ap.add_argument("--seat-root", required=True)
    ap.add_argument("--log-dir")
    ap.add_argument("--default-timeout-s", default=os.environ.get("OFFICE_BASH_TIMEOUT_S") or 120)
    # Seat ceiling (no hangs): no single call may block the agent longer than this; longer work must be detached.
    ap.add_argument("--max-timeout-s", default=os.environ.get("OFFICE_BASH_MAX_TIMEOUT_S") or 900)
    a = ap.parse_args(argv)
    if not os.path.isdir(a.seat_root):
        print(f"office_bash.server: --seat-root {a.seat_root} is not a directory", file=sys.stderr)
        return 2
    try:
        srv = Server(Path(a.seat_root), Path(a.log_dir) if a.log_dir else None, a.default_timeout_s, a.max_timeout_s)
    except BashError as exc:
        print(f"office_bash.server: {exc}", file=sys.stderr)
        return 2
    out = sys.stdout
    for line in sys.stdin:
        if not line.strip():
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            reply: dict | None = _error(None, -32700, "parse error")
        else:
            if isinstance(msg, list):
                reply = _error(None, -32600, "batches are not supported")
            else:
                reply = srv.handle(msg)
        if reply is not None:
            out.write(json.dumps(reply, ensure_ascii=False) + "\n")
            out.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
