"""`office`: a thin MCP streamable-HTTP client from a seat to the Office gateway. SPEC section 2.

    office tools [--json]
    office call TOOL --args JSON [--wait SECONDS] [--poll SECONDS]
    office context list [--json] [--limit N]
    office context cut --at MESSAGE_ID [--note TEXT]
    office context reset [--note TEXT]
    office context compact [--note TEXT]
    office warrants | office cases                       your live warrants; your cases before the court
    office petition CALL_ID --text REASON                 ask the court to lift an appealable deny for that call
    office appeal CASE_ID --text REASON                   one appeal per case, to the appellate panel
    office docket                                         (a seat that sits as justice or clerk) cases to rule on
    office rule CASE_ID deny|leave|precedent|refer [--outcome allow|deny] [--vary A,B] [--hash H] --reason TEXT
    office amendments                                     (a seat on an amendment court) open amendments
    office amend_vote AMENDMENT_ID aye|nay --hash TO_HASH [--reason TEXT]

The court commands go to the gateway's reserved `office` target, which the gate answers itself (SPEC 3.7). They
print the gate's JSON answer; exit 0 done, 2 refused, 4 gateway unreachable or bad response.

`office context` is local (no gateway): it reads the current harness session and records a request in the seat
folder, which the runner applies after the current harness turn ends (runner/context.py). Exit 0 recorded or
listed, 1 not available or refused (nothing recorded), 64 usage.

Environment:
    OFFICE_GATEWAY_URL     the gateway's MCP endpoint (default http://office-gateway:3000/mcp, SPEC section 5)
    OFFICE_SEAT_JWT_FILE   file holding the seat JWT (default /run/office/seat.jwt). office.bash's env filter drops
                           *JWT* names from every command's environment, so inside a seat the default is what applies.

Exit codes: 0 result printed, 1 the tool returned isError, 2 denied, 3 still pending when --wait ran out,
4 gateway unreachable or bad response (also: missing configuration or JWT), 64 usage error.

The transport is modelled on the Http class of microsoft/FreeHand@6c7f58f src/freehand/mcp.py (MIT, Copyright (c)
Microsoft Corporation): a POST per message, answered as JSON or as an event stream; redirects are never followed, so
the bearer token only goes to the configured address. It is written on http.client to get a separate 10 s connect
timeout. Standard library only. Never prompts.
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import socket
import sys
import time
import urllib.parse
from typing import Any, Callable

from office_bash import __version__

PROTOCOL = "2025-06-18"
CONNECT_TIMEOUT_S = 10.0
GRACE_S = 30.0
DEFAULT_URL = "http://office-gateway:3000/mcp"
DEFAULT_JWT_FILE = "/run/office/seat.jwt"
MAX_REPLY_BYTES = 16 << 20
EXIT_OK, EXIT_TOOL_ERROR, EXIT_DENIED, EXIT_PENDING, EXIT_TRANSPORT, EXIT_USAGE = 0, 1, 2, 3, 4, 64


class TransportError(Exception):
    """The gateway could not be reached or answered something that is not a JSON-RPC reply."""


def _err(text: str) -> None:
    print(text, file=sys.stderr, flush=True)


def _print_result(result: dict, stream) -> None:
    for item in result.get("content") or []:
        if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
            print(item["text"], file=stream)
        else:
            print(json.dumps(item, ensure_ascii=False), file=stream)
    if "structuredContent" in result and not result.get("content"):
        print(json.dumps(result["structuredContent"], ensure_ascii=False), file=stream)
    stream.flush()


# ---- the testable seam ------------------------------------------------------------------------------------------- #
def call_until_settled(send: Callable[[str, dict], dict], tool: str, arguments: dict, *,
                       wait_s: float, poll_s: float = 5,
                       sleep: Callable[[float], None] = time.sleep,
                       clock: Callable[[], float] = time.monotonic) -> int:
    """Call *tool* until it is allowed, denied, or *wait_s* runs out while the approval is pending. The same
    *arguments* object is sent every time, so its canonical bytes (and the gate's request hash) never change."""
    if not poll_s > 0:
        raise ValueError("poll_s must be positive")
    start = clock()
    announced: set[str] = set()
    while True:
        try:
            reply = send(tool, arguments)
        except Exception as exc:  # noqa: BLE001 - any transport failure is exit 4
            _err(f"office: gateway call failed: {exc}")
            return EXIT_TRANSPORT
        if not isinstance(reply, dict):
            _err("office: malformed reply from the gateway")
            return EXIT_TRANSPORT
        if "error" in reply:
            err = reply["error"]
            if not isinstance(err, dict):
                _err("office: malformed error from the gateway")
                return EXIT_TRANSPORT
            data = err.get("data") if isinstance(err.get("data"), dict) else {}
            if data.get("status") == "pending":
                aid = str(data.get("approval_id"))
                if aid not in announced:
                    announced.add(aid)
                    _err(f"pending approval {aid} (hash {data.get('request_hash')})")
                if clock() + poll_s <= start + wait_s:
                    sleep(poll_s)
                    continue
                _err(f"office: still pending after {wait_s:g}s; re-run the same call to pick up the approval")
                return EXIT_PENDING
            _err(f"office: denied: {err.get('message')}" + (f" {json.dumps(data)}" if data else ""))
            return EXIT_DENIED
        result = reply.get("result")
        if not isinstance(result, dict):
            _err("office: malformed reply from the gateway (no result or error)")
            return EXIT_TRANSPORT
        if result.get("isError"):
            _print_result(result, sys.stdout)
            return EXIT_TOOL_ERROR
        _print_result(result, sys.stdout)
        return EXIT_OK


# ---- transport ---------------------------------------------------------------------------------------------------- #
class Gateway:
    """MCP streamable HTTP: initialize, then requests carrying Mcp-Session-Id and the bearer JWT."""

    def __init__(self, url: str, jwt: str, deadline: float):
        u = urllib.parse.urlsplit(url)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise TransportError(f"OFFICE_GATEWAY_URL is not an http(s) URL: {url!r}")
        self.u = u
        self.path = (u.path or "/") + (f"?{u.query}" if u.query else "")
        self.jwt = jwt
        self.deadline = deadline
        self.session: str | None = None
        self.version: str | None = None
        self.n = 0

    def _post(self, message: dict) -> list[dict]:
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TransportError("out of time")
        cls = http.client.HTTPSConnection if self.u.scheme == "https" else http.client.HTTPConnection
        conn = cls(self.u.hostname, self.u.port, timeout=min(CONNECT_TIMEOUT_S, remaining))
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                   "User-Agent": f"office/{__version__}", "Authorization": f"Bearer {self.jwt}"}
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        if self.version:
            headers["MCP-Protocol-Version"] = self.version
        def time_left() -> float:
            # The total deadline is enforced before every read: a socket timeout alone is per operation, so a
            # gateway trickling bytes (or SSE keep-alives) would otherwise hold the call open forever.
            left = self.deadline - time.monotonic()
            if left <= 0:
                raise TransportError("the gateway did not answer in time")
            if sock.fileno() != -1:          # -1: the response was read to the end and closed its socket
                sock.settimeout(left)
            return left

        sock = None
        try:
            conn.connect()
            # Keep our own reference: http.client sets conn.sock to None inside getresponse() when the reply
            # closes the connection (HTTP/1.0 or Connection: close), while the response keeps reading this socket.
            sock = conn.sock
            time_left()
            conn.request("POST", self.path, body=json.dumps(message).encode("utf-8"), headers=headers)
            time_left()
            resp = conn.getresponse()
            self.session = resp.getheader("Mcp-Session-Id") or self.session
            kind = (resp.getheader("Content-Type") or "").split(";")[0].strip().lower()
            out: list[dict] = []
            total = 0
            if kind == "text/event-stream":
                wanted = message.get("id")
                data: list[str] = []
                while True:
                    time_left()
                    raw = resp.readline(1 << 20)
                    if not raw:
                        break
                    total += len(raw)
                    if total > MAX_REPLY_BYTES:
                        raise TransportError("the gateway's answer is too large")
                    line = raw.decode("utf-8", "replace").rstrip("\r\n")
                    if line.startswith("data:"):
                        data.append(line[5:].lstrip())
                    elif not line and data:
                        out += _parse("\n".join(data))
                        data = []
                        if any(m.get("id") == wanted and ("result" in m or "error" in m) for m in out):
                            break
                if data:
                    out += _parse("\n".join(data))
            else:
                parts: list[bytes] = []
                while True:
                    time_left()
                    chunk = resp.read(min(1 << 16, MAX_REPLY_BYTES + 1 - total))
                    if not chunk:
                        break
                    parts.append(chunk)
                    total += len(chunk)
                    if total > MAX_REPLY_BYTES:
                        raise TransportError("the gateway's answer is too large")
                body = b"".join(parts)
                if body.strip():
                    out = _parse(body.decode("utf-8", "replace"))
            if resp.status >= 300 and not any("error" in m or "result" in m for m in out):
                if resp.status == 404 and self.session:
                    raise _SessionGone()
                raise TransportError(f"the gateway answered HTTP {resp.status}")
            return out
        except (OSError, http.client.HTTPException, AttributeError) as exc:
            raise TransportError(f"could not reach the gateway ({type(exc).__name__}: {exc})") from None
        finally:
            conn.close()

    def notify(self, method: str) -> None:
        self._post({"jsonrpc": "2.0", "method": method})

    def request(self, method: str, params: dict | None = None) -> dict:
        self.n += 1
        mid = self.n
        msg = {"jsonrpc": "2.0", "id": mid, "method": method, **({"params": params} if params is not None else {})}
        for m in self._post(msg):
            if m.get("id") == mid and "method" not in m and ("result" in m or "error" in m):
                return m
        raise TransportError(f"the gateway's answer to {method} held no reply")

    def open(self) -> None:
        self.session = self.version = None
        hello = self.request("initialize", {"protocolVersion": PROTOCOL, "capabilities": {},
                                            "clientInfo": {"name": "office", "version": __version__}})
        if not isinstance(hello.get("result"), dict):
            raise TransportError(f"initialize failed: {json.dumps(hello.get('error'))[:300]}")
        self.version = str(hello["result"].get("protocolVersion") or PROTOCOL)
        self.notify("notifications/initialized")

    def call(self, method: str, params: dict | None = None) -> dict:
        """A request on the session, re-initializing once if the gateway forgot the session (HTTP 404)."""
        if self.version is None:
            self.open()
        try:
            return self.request(method, params)
        except _SessionGone:
            self.open()
            return self.request(method, params)


class _SessionGone(TransportError):
    pass


def _parse(text: str) -> list[dict]:
    try:
        parsed = json.loads(text)
    except ValueError:
        return []
    return [m for m in (parsed if isinstance(parsed, list) else [parsed]) if isinstance(m, dict)]


def _read_jwt() -> str:
    path = os.environ.get("OFFICE_SEAT_JWT_FILE") or DEFAULT_JWT_FILE
    try:
        with open(path, encoding="utf-8") as f:
            token = f.read(65536).strip()
    except OSError as exc:
        raise TransportError(f"cannot read the seat JWT file {path} ({exc.strerror or exc})") from None
    if not token or any(c.isspace() for c in token):
        raise TransportError(f"the seat JWT file {path} is empty or malformed")
    return token


# ---- command line ------------------------------------------------------------------------------------------------- #
class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:            # argparse's own exit 2 would read as "denied"
        self.print_usage(sys.stderr)
        _err(f"office: {message}")
        sys.exit(EXIT_USAGE)


def _seconds(text: str) -> float:
    try:
        v = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number of seconds: {text!r}") from None
    if not (0 <= v <= 86400):
        raise argparse.ArgumentTypeError("must be between 0 and 86400 seconds")
    return v


def main(argv: list[str] | None = None) -> int:
    ap = _Parser(prog="office", description="Reach the Office gateway from a seat.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("tools", help="list the tools this seat can see")
    t.add_argument("--json", action="store_true", help="print the full tool list as JSON")
    c = sub.add_parser("call", help="call a tool; waits for an approval when --wait is set")
    c.add_argument("tool")
    c.add_argument("--args", default="{}", help="the tool arguments as a JSON object")
    c.add_argument("--wait", type=_seconds, default=0.0, help="seconds to wait for a pending approval (default 0)")
    c.add_argument("--poll", type=_seconds, default=5.0, help="seconds between re-submissions (default 5)")
    x = sub.add_parser("context", help="see and manage this session's context (local; applied after your turn)")
    xs = x.add_subparsers(dest="ctx", required=True)
    xl = xs.add_parser("list", help="this session's turns, safe cut points and context fill")
    xl.add_argument("--json", action="store_true")
    xl.add_argument("--limit", type=int, default=60, help="newest N turns (default 60, 0 for all)")
    xc = xs.add_parser("cut", help="after this turn, continue from a fork of the session cut at a safe message")
    xc.add_argument("--at", required=True, help="message id from `office context list` (a safe one, marked *)")
    for name, hlp in (("reset", "after this turn, restart fresh from handover.md"),
                      ("compact", "after this turn, continue from a compacted copy of the session")):
        xs.add_parser(name, help=hlp)
    for p in (xc, xs.choices["reset"], xs.choices["compact"]):
        p.add_argument("--note", default="", help="a note to yourself, shown after the change (context, not a task)")
        p.add_argument("--seat-root", default=None, help=argparse.SUPPRESS)
    xl.add_argument("--seat-root", default=None, help=argparse.SUPPRESS)
    sub.add_parser("warrants", help="your live warrants (standing approvals)")
    sub.add_parser("cases", help="your cases before the court")
    sub.add_parser("docket", help="cases you sit on as a justice or clerk")
    pt = sub.add_parser("petition", help="petition the court against a deny entry (appealable, or absolute where a higher court may lift it)")
    pt.add_argument("call_id", type=int)
    pt.add_argument("--text", required=True, help="the reason (required, stored as data)")
    apl = sub.add_parser("appeal", help="appeal a court's refusal to the next court up (once per court)")
    apl.add_argument("case_id")
    apl.add_argument("--text", required=True)
    rl = sub.add_parser("rule", help="rule or give an advisory opinion on a case on your docket")
    rl.add_argument("case_id")
    rl.add_argument("verb", choices=("deny", "leave", "precedent", "refer"))
    rl.add_argument("--outcome", choices=("allow", "deny"))
    rl.add_argument("--vary", default="")
    rl.add_argument("--hash", default=None, help="the case's request_hash (required to vote to lift an absolute deny)")
    rl.add_argument("--reason", default="")
    sub.add_parser("amendments", help="open amendments to the constitution you sit on")
    av = sub.add_parser("amend_vote", help="vote on an amendment (agents only where the constitution allows it)")
    av.add_argument("amendment_id")
    av.add_argument("side", choices=("aye", "nay"))
    av.add_argument("--hash", required=True, help="the target generation's manifest hash (office amendments)")
    av.add_argument("--reason", default="")
    a = ap.parse_args(argv)
    if a.cmd == "context":
        return _context(a)
    if a.cmd in COURT_CMDS:
        return _court(a)

    arguments: dict = {}
    if a.cmd == "call":
        try:
            arguments = json.loads(a.args)
        except ValueError as exc:
            ap.error(f"--args is not valid JSON ({exc})")
        if not isinstance(arguments, dict):
            ap.error("--args must be a JSON object")
        if a.poll <= 0:
            ap.error("--poll must be more than 0")
    wait = a.wait if a.cmd == "call" else 0.0
    try:
        gw = Gateway(os.environ.get("OFFICE_GATEWAY_URL") or DEFAULT_URL, _read_jwt(),
                     time.monotonic() + wait + GRACE_S)
    except TransportError as exc:
        _err(f"office: {exc}")
        return EXIT_TRANSPORT

    if a.cmd == "call":
        send = lambda tool, args: gw.call("tools/call", {"name": tool, "arguments": args})  # noqa: E731
        return call_until_settled(send, a.tool, arguments, wait_s=wait, poll_s=a.poll)
    try:
        return _list_tools(gw, a.json)
    except Exception as exc:  # noqa: BLE001 - a crash must read as exit 4 (bad response), never 1 (tool error)
        _err(f"office: {type(exc).__name__}: {exc}")
        return EXIT_TRANSPORT


COURT_CMDS = ("warrants", "cases", "docket", "petition", "appeal", "rule", "amendments", "amend_vote")


def court_args(a) -> dict:
    if a.cmd == "petition":
        return {"call_id": a.call_id, "text": a.text}
    if a.cmd == "appeal":
        return {"case_id": a.case_id, "text": a.text}
    if a.cmd == "amend_vote":
        return {"amendment_id": a.amendment_id, "side": a.side, "to_hash": a.hash, "reason": a.reason}
    if a.cmd == "rule":
        out = {"case_id": a.case_id, "verb": a.verb, "reason": a.reason}
        if a.outcome:
            out["outcome"] = a.outcome
        vary = [x.strip() for x in a.vary.split(",") if x.strip()]
        if vary:
            out["vary"] = vary
        if getattr(a, "hash", None):
            out["request_hash"] = a.hash
        return out
    return {}


def court_reply(reply) -> int:
    """Read the gate's answer on the office channel: error.data = {status: "office", ok, result | error}."""
    err = reply.get("error") if isinstance(reply, dict) else None
    data = err.get("data") if isinstance(err, dict) and isinstance(err.get("data"), dict) else None
    if data is None or data.get("status") != "office":
        if isinstance(err, dict):
            _err(f"office: refused: {err.get('message')}")
            return EXIT_DENIED
        _err("office: the gateway answered without the gate (is the office target configured?)")
        return EXIT_TRANSPORT
    if not data.get("ok"):
        _err(f"office: refused: {data.get('error')}")
        return EXIT_DENIED
    print(json.dumps(data.get("result"), ensure_ascii=False, indent=1))
    return EXIT_OK


def _court(a) -> int:
    try:
        gw = Gateway(os.environ.get("OFFICE_GATEWAY_URL") or DEFAULT_URL, _read_jwt(), time.monotonic() + GRACE_S)
        reply = gw.call("tools/call", {"name": f"office_{a.cmd}", "arguments": court_args(a)})
    except TransportError as exc:
        _err(f"office: {exc}")
        return EXIT_TRANSPORT
    except Exception as exc:  # noqa: BLE001
        _err(f"office: {type(exc).__name__}: {exc}")
        return EXIT_TRANSPORT
    return court_reply(reply)


def _context(a) -> int:
    from runner import context as X
    seat = a.seat_root or os.environ.get("OFFICE_SEAT_ROOT") or "/seat"
    if a.ctx in ("cut", "reset", "compact"):
        if a.ctx == "cut" and X.is_uuid(a.at):
            ok, why = _check_cut(X, seat, a.at)
            if not ok:
                _err(f"office: not recorded: {why}")
                return EXIT_TOOL_ERROR
        try:
            X.write_request(seat, a.ctx, a.at if a.ctx == "cut" else None, a.note)
        except (X.RequestError, OSError) as exc:
            _err(f"office: not recorded: {exc}")
            return EXIT_TOOL_ERROR
        print(f"recorded: context {a.ctx}. It is applied when this turn ends, so end your turn now (a final short "
              f"message); the job then continues{' on the cut session' if a.ctx == 'cut' else ''}. A later request "
              f"replaces this one.")
        return EXIT_OK
    try:
        info, entries = _session_entries(X, seat)
        # context_window comes from the engine config via session.json; seat-writable, but advisory only.
        rows, fill = X.turns(entries), X.context_fill(entries, window=info.get("context_window"))
    except X.Unavailable as exc:
        print(f"not available: {exc}. Use `office context reset` (restart from handover.md) instead.")
        return EXIT_TOOL_ERROR
    shown = rows[-a.limit:] if a.limit > 0 else rows
    if a.json:
        print(json.dumps({"session_id": info.get("session_id"), "harness": "claude", "fill": fill,
                          "turns": [t.__dict__ for t in shown], "omitted": len(rows) - len(shown)}, indent=1))
        return EXIT_OK
    used = fill["used_tokens"]
    print(f"session {info.get('session_id')} (claude): ~{used if used is not None else '?'} tokens in context of a "
          f"{fill['window_tokens']} window; claude compacts itself near {fill['compaction_point']}"
          + (" -- consider `office context cut` or `compact` now" if used and used >= fill["advise_at"] else ""))
    print("* = safe cut point (no tool call open there). `office context cut --at ID --note TEXT` keeps up to ID.")
    if len(rows) > len(shown):
        print(f"... {len(rows) - len(shown)} older turns not shown (--limit 0 for all)")
    for t in shown:
        print(f"{t.id} {'*' if t.safe else ' '} {t.role:<9} ~{t.approx_tokens:>7} tok  {t.preview}")
    return EXIT_OK


def _session_entries(X, seat: str):
    info = X.read_session(seat)
    harness = info.get("harness")
    if harness != "claude":
        raise X.Unavailable(f"turn listing and cut are claude-only; this seat runs {str(harness)[:20]!r}")
    sid = info.get("session_id")
    if not X.is_uuid(sid):
        raise X.Unavailable("the runner has not recorded a session id yet")
    cfg = info.get("config_dir") if isinstance(info.get("config_dir"), str) else None
    cfg = cfg or os.environ.get("CLAUDE_CONFIG_DIR") or os.path.join(os.environ.get("HOME", "/nonexistent"), ".claude")
    path = X.find_transcript(cfg, sid)
    if path is None:
        raise X.Unavailable(f"no transcript found for session {sid}")
    return info, X.read_transcript(path, live=True)


def _check_cut(X, seat: str, at: str) -> tuple[bool, str]:
    """Early feedback only; the runner checks again against its own session."""
    try:
        _, entries = _session_entries(X, seat)
        safe = X.safe_cut_points(entries)
    except X.Unavailable as exc:
        return False, f"cannot check the cut point ({exc}); use `office context reset` instead"
    if at not in safe:
        return False, f"{at} is not a safe cut point (unknown id, or a tool call is open there); see `office context list`"
    return True, ""


def _list_tools(gw: "Gateway", as_json: bool) -> int:
    tools: list[dict] = []
    cursor = None
    try:
        for _ in range(50):
            reply = gw.call("tools/list", {"cursor": cursor} if cursor else None)
            if "error" in reply:
                err = reply["error"] if isinstance(reply["error"], dict) else {}
                _err(f"office: tools/list refused: {err.get('message')}")
                return EXIT_DENIED
            page = reply.get("result")
            if not isinstance(page, dict) or not isinstance(page.get("tools", []), list):
                raise TransportError("malformed tools/list reply")
            tools += [x for x in page.get("tools", []) if isinstance(x, dict) and isinstance(x.get("name"), str)]
            cursor = page.get("nextCursor")
            if not cursor:
                break
        else:
            raise TransportError("tools/list ran past 50 pages")
    except TransportError as exc:
        _err(f"office: {exc}")
        return EXIT_TRANSPORT
    if as_json:
        print(json.dumps(tools, ensure_ascii=False, indent=1))
    else:
        for x in tools:
            desc = str(x.get("description") or "").strip().splitlines()
            print(f"{x['name']}\t{desc[0] if desc else ''}")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
