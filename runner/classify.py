"""Outcome classifier: TABLES, not if-chains. DESIGN.md section 9.

A row is (harness, conditions, class, extras). `harness` "*" matches any. Conditions map a dotted path in the
event (or "stderr" / "exit") to an expected value: a literal is compared with ==, a compiled regex is searched in
str(value), an AtLeast compares a number with the quota threshold. The first row that matches an event wins.

Event shapes ([A] = not observed live; see tests/fixtures/runner/README.md):
- claude -p --output-format stream-json --verbose: {"type":"result","subtype":"success"|"error_*","is_error",
  "result"}; {"type":"assistant","error":"rate_limit"|"authentication_failed"|"billing_error"|"server_error"}
  (the `error` values were seen in transcripts); {"type":"rate_limit_event","rate_limit_info":{"status":
  "allowed"|"allowed_warning"|"rejected","utilization":0..1,"resetsAt":unix_s}} (field names from the 2.1.353
  binary; the wrapper key [A]).
- codex exec --json: thread.started, turn.started, item.*, turn.completed, turn.failed{error:{message}},
  error{message} (names in the 0.172.0 binary). rate_limits{primary,secondary:{used_percent 0..100, resets_at}} is
  the rollout shape in ~/.codex/sessions; whether exec --json carries it, and where, is [A], so both the top level
  and payload.* are matched.
- opencode: no event schema is assumed [A]; exit code only.
- agy -p --output-format stream-json (Antigravity CLI 1.6.1, observed 21 Dec 2026): one JSON object per line keyed by
  "event": init{conversation_id, init{model, tools, permission_mode}}, step_update{...}, and last
  result{status "SUCCESS"|"ERROR", response, error, finished_reason, usage}. Observed: SUCCESS; ERROR with
  error "invalid model selection ..." (exit 1); "Error: not signed in; run 'agy login'" on stderr (exit 1). Quota,
  auth-expiry, transient and refusal shapes are [A] (matched on result.error text).

Classes: ok, retry, quota, auth, config, task (hung and timeout are decided by the runner's clocks, not here).
A "soft" quota row is the proactive threshold: the job may still finish ok; the engine cools afterwards.
"""
from __future__ import annotations

import dataclasses
import datetime as _dt
import re
from dataclasses import dataclass

OK, RETRY, QUOTA, AUTH, CONFIG, TASK, HUNG, CRASH = "ok", "retry", "quota", "auth", "config", "task", "hung", "crash"
REFUSAL = "refusal"          # the model declined the task: stop; never retry, never fail over (no policy-shopping)
TIMEOUT = "timeout"                                   # decided by the runner: --attempt-max-s / --job-max-s
# crash: the harness died by a signal (OOM kill, SIGSEGV, SIGABRT); fail over at once, no cooldown.
CRASH_EXITS = {128 + 6, 128 + 9, 128 + 11}           # SIGABRT, SIGKILL, SIGSEGV relayed by a shell
PRIORITY = (REFUSAL, CONFIG, AUTH, QUOTA, CRASH, RETRY, TASK)        # when several hard signals fire, the first listed decides
DEFAULT = TASK                                       # unexplained failure: stop and report; never retry blindly


@dataclass(frozen=True)
class AtLeast:
    """value >= quota_used_pct * scale (claude utilization is 0..1, codex used_percent is 0..100)."""
    scale: float


def R(pattern: str) -> re.Pattern:
    return re.compile(pattern, re.I)


USAGE = R(r"usage limit|limit reached|hit your (usage )?limit|quota exceeded|usage_limit_exceeded")
AGY_QUOTA = R(r"quota|resource.?exhausted|rate.?limit|\b429\b|limit reached|out of credits")       # [A]
AGY_CONFIG = R(r"invalid model selection|unknown flag|flag provided but not defined")
AUTHN = R(r"invalid api key|invalid x-api-key|/login|not logged in|log ?in again|oauth|unauthori[sz]ed"
          r"|authentication|\b401\b|token (has )?expired|refresh token")
TRANSIENT = R(r"overloaded|\b5\d\d\b|internal server error|service unavailable|bad gateway|timed? ?out"
              r"|ECONNRESET|ECONNREFUSED|ETIMEDOUT|EAI_AGAIN|network|connection|fetch failed|stream disconnected")
# stderr is shared: the harness writes its own errors there, but so do the MCP servers it spawns (and whatever they
# log about the tools they call). Only unambiguous login phrases count anywhere; the broad AUTHN words (401, oauth,
# authentication...) count only on a line shaped like the harness's own error output ("Error: ...", "ERROR ...",
# "fatal: ...") [A: no harness stderr was recorded live; the shape follows the config-error lines BADFLAGS matches].
AUTHN_STRONG = R(r"invalid api key|invalid x-api-key|not logged in|please run /login|not signed in; run 'agy login'")
HARNESS_ERROR_LINE = (r"^\s*(?:\S*\d\d:\d\d:\d\d\S*\s+)?"          # optional log timestamp (codex tracing) [A]
                      r"(?:error|fatal)\b\s*[:\[]?\s")
AUTHN_ON_ERROR_LINE = R(HARNESS_ERROR_LINE + r".*(?:" + AUTHN.pattern + r")")
# Model refusal / provider content filter. Deliberately narrow: "connection refused" is a network error, not this.
REFUSAL_TEXT = R(r"content[_ ]?filter|content[_ ]policy|violates? (?:our |the )?usage polic|\brefusal\b")
BADFLAGS = R(r"unknown option|unexpected argument|unrecognized (option|argument)|invalid value for"
             r"|^office-launch: |requires --verbose")
EPOCH_IN_TEXT = R(r"\|(\d{10,13})\b")                # "Claude AI usage limit reached|1767225600" [A]
# Error text goes to runner-state.json and the announce channel: mask anything shaped like a credential first.
SECRET = re.compile(r"\b(?:sk|rk|pk)-[A-Za-z0-9_-]{8,}|\bey[A-Za-z0-9_-]{8,}\.[A-Za-z0-9._-]+"
                    r"|\b(?:bearer|token|key|password|secret)[\"']?\s*[:=]?\s*[\"']?[A-Za-z0-9._~+/=-]{16,}"
                    r"|[A-Za-z0-9_+/=-]{32,}", re.I)


def redact(text: str) -> str:
    return SECRET.sub("[redacted]", text)


# (harness, {path: expected}, class, extras)
EVENT_RULES = [
    # --- refusals first: they outrank everything, including a later "success" result ---------------------
    # claude: stop_reason "refusal" is a Messages API stop reason; its place in stream-json is [A].
    ("claude", {"type": "assistant", "message.stop_reason": "refusal"}, REFUSAL, {}),
    ("claude", {"type": "result", "stop_reason": "refusal"}, REFUSAL, {}),                    # [A]
    ("claude", {"type": "result", "subtype": R(r"refusal")}, REFUSAL, {}),                    # [A]
    ("claude", {"type": "assistant", "error": "refusal"}, REFUSAL, {}),                       # [A]
    ("claude", {"type": "result", "is_error": True, "result": REFUSAL_TEXT}, REFUSAL, {}),    # [A] wording
    # codex / OpenAI: content filter or a refusal item; all [A] (none observed)
    ("codex", {"type": "item.completed", "item.type": "refusal"}, REFUSAL, {}),
    # turn.failed only: a non-final `error` with similar text may be recovered from, and a false refusal is a hard
    # stop with no failover.
    ("codex", {"type": "turn.failed", "error.message": REFUSAL_TEXT}, REFUSAL, {}),
    ("agy", {"event": "result", "result.error": REFUSAL_TEXT}, REFUSAL, {}),                     # [A]
    ("agy", {"event": "result", "result.finished_reason": R(r"safety|refus|blocklist|prohibited")}, REFUSAL, {}),  # [A]
    # --- claude stream-json -----------------------------------------------------------------------------
    ("claude", {"type": "result", "subtype": "success", "is_error": False}, OK, {}),
    ("claude", {"type": "rate_limit_event", "rate_limit_info.status": "rejected"}, QUOTA,
     {"reset": "rate_limit_info.resetsAt"}),
    ("claude", {"type": "rate_limit_event", "rate_limit_info.utilization": AtLeast(0.01)}, QUOTA,
     {"reset": "rate_limit_info.resetsAt", "soft": True}),
    ("claude", {"type": "assistant", "error": "rate_limit"}, QUOTA, {}),
    ("claude", {"type": "assistant", "error": "authentication_failed"}, AUTH, {}),
    ("claude", {"type": "assistant", "error": "billing_error"}, AUTH, {}),
    ("claude", {"type": "assistant", "error": "server_error"}, RETRY, {}),
    ("claude", {"type": "result", "is_error": True, "result": USAGE}, QUOTA, {"reset_text": "result"}),
    ("claude", {"type": "result", "is_error": True, "result": AUTHN}, AUTH, {}),
    ("claude", {"type": "result", "is_error": True, "result": TRANSIENT}, RETRY, {}),
    ("claude", {"type": "result", "subtype": R(r"^error")}, TASK, {}),
    ("claude", {"type": "result", "is_error": True}, TASK, {}),
    # --- agy -p --output-format stream-json ------------------------------------------------------------------
    ("agy", {"event": "result", "result.status": "SUCCESS"}, OK, {}),
    ("agy", {"event": "result", "result.error": AGY_CONFIG}, CONFIG, {}),
    ("agy", {"event": "result", "result.error": AGY_QUOTA}, QUOTA, {}),                          # [A]
    ("agy", {"event": "result", "result.error": AUTHN}, AUTH, {}),                               # [A]
    ("agy", {"event": "result", "result.error": TRANSIENT}, RETRY, {}),                          # [A]
    ("agy", {"event": "result"}, TASK, {}),
    # --- codex exec --json --------------------------------------------------------------------------------
    ("codex", {"type": "turn.completed"}, OK, {}),
    *[("codex", {"type": t, p: rx}, cls, {})
      for t, p in (("turn.failed", "error.message"), ("error", "message"))
      for rx, cls in ((USAGE, QUOTA), (AUTHN, AUTH), (TRANSIENT, RETRY))],
    ("codex", {"type": "turn.failed"}, TASK, {}),
    *[("codex", {f"{base}rate_limits.{w}.used_percent": AtLeast(1)}, QUOTA,
       {"reset": f"{base}rate_limits.{w}.resets_at", "soft": True})
      for base in ("", "payload.", "msg.") for w in ("primary", "secondary")],
]

STDERR_RULES = [
    ("*", {"stderr": BADFLAGS}, CONFIG, {}),
    ("*", {"stderr": USAGE}, QUOTA, {"reset_text": "stderr"}),
    ("*", {"stderr": AUTHN_STRONG}, AUTH, {}),
    ("*", {"stderr": AUTHN_ON_ERROR_LINE}, AUTH, {}),
]

# Events that end a turn. A transient signal (retry) seen before the last of these was recovered from: the harness
# carried on and the turn ended some other way, so it must not outrank that final outcome.
FINAL_EVENTS = {"claude": frozenset({"result"}), "codex": frozenset({"turn.completed", "turn.failed"}),
                "agy": frozenset({"result"})}
EVENT_KEY = {"agy": "event"}          # the key that names an event's type (default "type")

EXIT_RULES = [
    ("*", {"exit": 126}, CONFIG, {}),                # launcher/harness not executable
    ("*", {"exit": 127}, CONFIG, {}),                # binary missing
    ("codex", {"exit": 2}, CONFIG, {}),              # clap usage error
    ("opencode", {"exit": 0}, OK, {}),               # no event schema assumed [A]
]


@dataclass(frozen=True)
class Signal:
    cls: str
    soft: bool = False
    reset_at: float | None = None
    detail: str = ""
    final: bool = False          # from an event that ends a turn (FINAL_EVENTS)


def _get(obj, path: str):
    for part in path.split("."):
        if not isinstance(obj, dict) or part not in obj:
            return _MISSING
        obj = obj[part]
    return obj


_MISSING = object()


def _matches(expected, value, pct: float) -> bool:
    if value is _MISSING:
        return False
    if isinstance(expected, re.Pattern):
        return isinstance(value, (str, int, float)) and not isinstance(value, bool) and bool(expected.search(str(value)))
    if isinstance(expected, AtLeast):
        return isinstance(value, (int, float)) and not isinstance(value, bool) and value >= pct * expected.scale
    return type(value) is type(expected) and value == expected


def parse_reset(value) -> float | None:
    """Unix seconds (or ms), or an ISO-8601 string -> unix seconds; anything else -> None."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value) / 1000 if value > 1e12 else float(value)
    if isinstance(value, str):
        m = EPOCH_IN_TEXT.search(value)
        if m:
            return parse_reset(int(m[1]))
        try:
            return _dt.datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None
    return None


def _first(rules, harness: str, obj, pct: float) -> Signal | None:
    for h, cond, cls, extra in rules:
        if h not in ("*", harness):
            continue
        if all(_matches(want, _get(obj, path), pct) for path, want in cond.items()):
            reset = None
            if "reset" in extra:
                reset = parse_reset(_get(obj, extra["reset"]))
            elif "reset_text" in extra:
                v = _get(obj, extra["reset_text"])
                m = EPOCH_IN_TEXT.search(v) if isinstance(v, str) else None
                reset = parse_reset(int(m[1])) if m else None
            text = next((str(_get(obj, p)) for p in cond if isinstance(cond[p], re.Pattern)), "")
            return Signal(cls, bool(extra.get("soft")), reset, f"{cls}: {redact(text)[:200]}" if text else cls)
    return None


def classify_event(harness: str, event: dict, quota_used_pct: float) -> Signal | None:
    if not isinstance(event, dict):
        return None
    s = _first(EVENT_RULES, harness, event, quota_used_pct)
    if s is not None and event.get(EVENT_KEY.get(harness, "type")) in FINAL_EVENTS.get(harness, ()):
        s = dataclasses.replace(s, final=True)
    return s


def final_text(harness: str, event: dict) -> str | None:
    """The model's reply text, if this event carries one (the last one seen is the job's reply). claude: the
    result event's `result`; codex: item.completed with item.type agent_message [A: field names from 0.179.0's
    --json]; agy: the result event's `response`. Never classified, never trusted: it is the model's output."""
    if not isinstance(event, dict):
        return None
    if harness == "claude" and event.get("type") == "result":
        v = event.get("result")
    elif harness == "codex" and event.get("type") == "item.completed":
        item = event.get("item") if isinstance(event.get("item"), dict) else {}
        v = item.get("text") if item.get("type") == "agent_message" else None
    elif harness == "agy" and event.get("event") == "result":
        v = (event.get("result") or {}).get("response") if isinstance(event.get("result"), dict) else None
    else:
        v = None
    return v if isinstance(v, str) and v.strip() else None


def decide(harness: str, signals: list[Signal], exit_code: int | None, stderr: str,
           quota_used_pct: float) -> Signal:
    """Final class of one finished (not hung) attempt. Soft quota signals are returned by the caller separately."""
    sigs = [s for s in signals if not s.soft]
    refused = next((s for s in sigs if s.cls == REFUSAL), None)
    if refused:                                   # even if the turn then "succeeded": the model declined the task
        return refused
    if exit_code == 0 and any(s.cls == OK for s in sigs):
        return next(s for s in sigs if s.cls == OK)
    last_final = max((i for i, s in enumerate(sigs) if s.final), default=-1)
    sigs = [s for i, s in enumerate(sigs) if not (s.cls == RETRY and i < last_final)]   # recovered transients
    for line in stderr.splitlines()[-200:]:
        s = _first(STDERR_RULES, harness, {"stderr": line}, quota_used_pct)
        if s:
            sigs.append(s)
    if exit_code is not None and (exit_code < 0 or exit_code in CRASH_EXITS):
        sigs.append(Signal(CRASH, detail=f"harness died by signal (exit {exit_code})"))
    s = _first(EXIT_RULES, harness, {"exit": exit_code}, quota_used_pct)
    if s:
        if s.cls == OK and not any(x.cls != OK for x in sigs):
            return s
        sigs.append(s)
    for cls in PRIORITY:
        hit = [s for s in sigs if s.cls == cls]
        if hit:
            return max(hit, key=lambda s: s.reset_at or 0)
    why = "exit 0 without a result event" if exit_code == 0 else f"exit {exit_code}, no recognised error"
    return Signal(DEFAULT, detail=why)
