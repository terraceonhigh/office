"""Driver for tests/test_live_opencode.py. Not a test module. Run inside a fresh network namespace
(`unshare -rn python3 -I live_opencode_driver.py SPEC.json`): it brings loopback up (the namespace has no other
interface, so nothing can reach the outside network), serves a fake OpenAI-compatible model on 127.0.0.1, runs one
opencode command, and writes what the fake model received to the spec's `out` file.

SPEC.json: {"argv": [...], "env": {...}, "cwd": str, "port": int, "tool": str or null, "tool_args": str,
            "timeout_s": int, "out": str}
The fake model answers the first request that offers tools with a call to `tool` (if set), and everything else with
the text "done". GET requests get a one-model OpenRouter-style list.
"""
from __future__ import annotations

import fcntl
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def lo_up() -> None:
    SIOCGIFFLAGS, SIOCSIFFLAGS, IFF_UP = 0x8913, 0x8914, 0x1
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ifr = struct.pack("16sH14s", b"lo", 0, b"")
    flags = struct.unpack("16sH14s", fcntl.ioctl(s, SIOCGIFFLAGS, ifr))[1]
    fcntl.ioctl(s, SIOCSIFFLAGS, struct.pack("16sH14s", b"lo", flags | IFF_UP, b""))
    s.close()


def no_route_out() -> bool:
    c = socket.socket()
    c.settimeout(2)
    try:
        return c.connect_ex(("192.0.2.1", 443)) != 0          # TEST-NET-1: must be unreachable here
    finally:
        c.close()


def serve(port: int, tool, tool_args: str, records: list):
    lock = threading.Lock()
    state = {"n": 0}

    def chunk(delta, finish=None):
        return {"id": "c1", "object": "chat.completion.chunk", "created": 1, "model": "fake",
                "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _record(self, body):
            with lock:
                records.append({"method": self.command, "path": self.path,
                                "authorization": self.headers.get("Authorization"), "body": body})

        def do_GET(self):  # noqa: N802
            self._record(None)
            model = {"id": "acme/fake-model", "name": "fake", "context_length": 128000,
                     "architecture": {"input_modalities": ["text"], "output_modalities": ["text"]},
                     "pricing": {"prompt": "0", "completion": "0"},
                     "supported_parameters": ["tools", "tool_choice"]}
            data = json.dumps({"data": [model]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):  # noqa: N802
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            try:
                body = json.loads(raw)
            except ValueError:
                body = None
            self._record(body)
            offers_tools = isinstance(body, dict) and bool(body.get("tools"))
            with lock:
                if offers_tools:
                    state["n"] += 1
                first = offers_tools and state["n"] == 1
            if first and tool:
                chunks = [chunk({"role": "assistant", "content": None, "tool_calls": [
                    {"index": 0, "id": "call_1", "type": "function",
                     "function": {"name": tool, "arguments": tool_args}}]}), chunk({}, "tool_calls")]
            else:
                chunks = [chunk({"role": "assistant", "content": "done"}), chunk({}, "stop")]
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            for c in chunks:
                self.wfile.write(f"data: {json.dumps(c)}\n\n".encode())
            self.wfile.write(b"data: [DONE]\n\n")

    httpd = ThreadingHTTPServer(("127.0.0.1", port), H)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


def main() -> int:
    spec = json.load(open(sys.argv[1]))
    lo_up()
    result = {"isolated": no_route_out(), "records": [], "exit": None, "stdout": "", "stderr": ""}
    if not result["isolated"]:
        json.dump(result, open(spec["out"], "w"))
        return 2
    httpd = serve(spec["port"], spec.get("tool"), spec.get("tool_args", "{}"), result["records"])
    p = subprocess.Popen(spec["argv"], env=spec["env"], cwd=spec["cwd"], stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
    try:
        out, err = p.communicate(timeout=spec["timeout_s"])
        result["exit"] = p.returncode
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        out, err = p.communicate(timeout=10)
        result["exit"] = "timeout"
    finally:
        try:
            os.killpg(p.pid, signal.SIGKILL)        # anything the harness left behind in its session
        except ProcessLookupError:
            pass
        httpd.shutdown()
    result["stdout"], result["stderr"] = out[-20000:], err[-20000:]
    json.dump(result, open(spec["out"], "w"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
