"""Webhook payloads -> one Event. The shape is chosen by the URL path, never sniffed from the body.

    /hook/jira     Jira system webhook (jira:issue_updated with a labels changelog) or an Automation custom body
    /hook/github   GitHub Issues "labeled" event
    /hook/linear   Linear Issue webhook (thin) [A]
    /hook/generic  {"key", "summary", "labels", "added_labels"?, "removed_labels"?, "actor": {"id", "groups"?},
                    "reporter"?}

Anything not in the expected shape raises BadPayload (HTTP 400, nothing runs). An event that adds no label still
yields an Event with added=() so the dispatcher can prune its label provenance; None means "not for us". `added` is the labels THIS event added, when the payload says so (a changelog
diff, GitHub's `label`, `added_labels`); None when it cannot tell, and the dispatcher then ignores the event unless
allow_unattributed is set. Field names marked [A] are from the vendors' docs as remembered, not checked live.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass

from tickets.config import GROUP, PRINCIPAL

JIRA_KEY = re.compile(r"^[A-Z][A-Z0-9_]{0,19}-[1-9][0-9]{0,9}$")
LINEAR_KEY = re.compile(r"^[A-Z][A-Z0-9]{0,9}-[1-9][0-9]{0,9}$")
GH_REPO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}/[A-Za-z0-9._-]{1,100}$")
GENERIC_KEY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._#/-]{0,127}$")
DELIVERY = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
MAX_LABELS = 200
MAX_LABEL_LEN = 255
MAX_SUMMARY_IN = 64 << 10
SHAPES = ("jira", "github", "linear", "generic")


class BadPayload(ValueError):
    pass


@dataclass(frozen=True)
class Event:
    source: str
    key: str
    summary: str
    labels: tuple | None      # the ticket's current labels (raw strings; validated later); None: not in payload
    added: tuple | None       # labels this event added, or None if the payload doesn't say
    actor: str | None         # who added them (account id / login), validated or None
    groups: tuple | None      # the actor's groups, only if the payload carries them
    reporter: str | None
    delivery: str | None = None
    removed: tuple = ()       # labels this event removed, when the payload says so


def strict_json(raw: bytes):
    """Duplicate keys, NaN/Infinity and non-UTF-8 are refused; deep nesting raises BadPayload, not RecursionError."""
    def pairs(items):
        keys = [k for k, _ in items]
        if len(keys) != len(set(keys)):
            raise ValueError("duplicate key")
        return dict(items)

    def no_const(name):
        raise ValueError(f"{name} is not allowed")

    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=no_const)
    except (ValueError, UnicodeDecodeError, RecursionError) as e:
        raise BadPayload(f"not strict JSON ({type(e).__name__})") from None


def _obj(v, what: str) -> dict:
    if not isinstance(v, dict):
        raise BadPayload(f"{what} must be an object")
    return v


def _s(v, what: str, rx: re.Pattern | None = None, max_len: int = 4096) -> str:
    if not isinstance(v, str) or len(v) > max_len or (rx is not None and not rx.match(v)):
        raise BadPayload(f"{what} is missing or malformed")
    return v


def _labels_or_none(v, what: str) -> tuple | None:
    """A missing field is "unknown", never "no labels": an absent list must not prune provenance."""
    return None if v is None else _labels(v, what)


def _labels(v, what: str) -> tuple:
    if not isinstance(v, list) or len(v) > MAX_LABELS:
        raise BadPayload(f"{what} must be a list of at most {MAX_LABELS}")
    out = []
    for x in v:
        if isinstance(x, dict):                        # GitHub / Linear label objects
            x = x.get("name")
        if not isinstance(x, str) or len(x) > MAX_LABEL_LEN:
            raise BadPayload(f"{what}: every label must be a string")
        out.append(x)
    return tuple(out)


def _principal(v) -> str | None:
    return v if isinstance(v, str) and PRINCIPAL.match(v) else None


def _groups(v) -> tuple | None:
    if v is None:
        return None
    if not isinstance(v, list) or len(v) > 500:
        raise BadPayload("actor groups must be a list")
    if isinstance(v, list) and all(isinstance(g, dict) for g in v):
        v = [g.get("name") for g in v]
    return tuple(g for g in v if isinstance(g, str) and GROUP.match(g))


def _summary(v) -> str:
    return _s(v, "summary", max_len=MAX_SUMMARY_IN)


def parse(shape: str, raw: bytes, delivery: str | None = None) -> Event | None:
    if shape not in SHAPES:
        raise BadPayload("unknown shape")
    d = _obj(strict_json(raw), "body")
    delivery = delivery if isinstance(delivery, str) and DELIVERY.match(delivery) else None
    ev = {"jira": _jira, "github": _github, "linear": _linear, "generic": _generic}[shape](d)
    if ev is None:
        return None
    return Event(**{**ev.__dict__, "delivery": delivery})


def _jira(d: dict) -> Event | None:
    issue = _obj(d.get("issue"), "issue")
    fields = _obj(issue.get("fields"), "issue.fields")
    key = _s(issue.get("key"), "issue.key", JIRA_KEY)
    labels = _labels_or_none(fields.get("labels"), "issue.fields.labels")
    actor_obj = d.get("user") or d.get("actor") or d.get("initiator") or {}
    actor_obj = _obj(actor_obj, "user")
    reporter = fields.get("reporter")
    reporter = _principal(reporter.get("accountId")) if isinstance(reporter, dict) else None
    added: tuple | None = None
    removed: list = []
    if "changelog" in d:                               # system webhook: the labels item's from/to diff [A]
        items = _obj(d["changelog"], "changelog").get("items", [])
        if not isinstance(items, list):
            raise BadPayload("changelog.items must be a list")
        diff: list = []
        for it in items:
            if isinstance(it, dict) and it.get("field") == "labels":
                before, after = it.get("fromString") or "", it.get("toString") or ""
                if not isinstance(before, str) or not isinstance(after, str) or len(after) > 64 << 10:
                    raise BadPayload("changelog fromString/toString must be strings")
                old, new = set(before.split()), set(after.split())
                diff += [x for x in after.split() if x not in old]
                removed += [x for x in before.split() if x not in new]
        added = tuple(dict.fromkeys(diff))             # () for an update that did not add labels: it still
                                                       # tells the dispatcher which labels are on the ticket now
    elif "added_labels" in d:                          # Automation custom body, e.g. from {{fieldChange}} [A]
        added = _labels(d["added_labels"], "added_labels")
    if "removed_labels" in d:
        removed = list(_labels(d["removed_labels"], "removed_labels"))
    return Event("jira", key, _summary(fields.get("summary", "")), labels, added,
                 _principal(actor_obj.get("accountId")), _groups(actor_obj.get("groups")), reporter,
                 removed=tuple(dict.fromkeys(removed)))


def _github(d: dict) -> Event | None:
    if not isinstance(d.get("action"), str) or not isinstance(d.get("issue"), dict):
        raise BadPayload("not a GitHub issues event")
    issue = _obj(d.get("issue"), "issue")
    repo = _s(_obj(d.get("repository"), "repository").get("full_name"), "repository.full_name", GH_REPO)
    n = issue.get("number")
    if isinstance(n, bool) or not isinstance(n, int) or not 0 < n < 10 ** 10:
        raise BadPayload("issue.number")
    removed: tuple = ()
    if d["action"] == "labeled":
        added = (_s(_obj(d.get("label"), "label").get("name"), "label.name", max_len=MAX_LABEL_LEN),)
    elif d["action"] == "unlabeled":
        added = ()
        removed = (_s(_obj(d.get("label"), "label").get("name"), "label.name", max_len=MAX_LABEL_LEN),)
    else:                                              # unlabeled, edited, ...: no additions, but the current
        added = ()                                     # labels still prune what was vouched for
    sender = _obj(d.get("sender"), "sender")
    user = issue.get("user")
    return Event("github", f"{repo}#{n}", _summary(issue.get("title", "")),
                 _labels_or_none(issue.get("labels"), "issue.labels"), added, _principal(sender.get("login")), None,
                 _principal(user.get("login")) if isinstance(user, dict) else None, removed=removed)


def _linear(d: dict) -> Event | None:
    if d.get("type") != "Issue":
        if isinstance(d.get("type"), str):
            return None
        raise BadPayload("not a Linear webhook")
    data = _obj(d.get("data"), "data")
    key = _s(data.get("identifier"), "data.identifier", LINEAR_KEY)
    objs = data.get("labels")
    labels = _labels_or_none(objs, "data.labels")
    added = None
    prev = d.get("updatedFrom")
    if isinstance(prev, dict) and isinstance(prev.get("labelIds"), list) and isinstance(objs, list):
        before = {x for x in prev["labelIds"] if isinstance(x, str)}
        added = tuple(o["name"] for o in objs if isinstance(o, dict) and isinstance(o.get("name"), str)
                      and o.get("id") not in before)
    actor = d.get("actor")
    return Event("linear", key, _summary(data.get("title", "")), labels, added,
                 _principal(actor.get("id")) if isinstance(actor, dict) else None, None,
                 _principal(data.get("creatorId")))


def _generic(d: dict) -> Event | None:
    extra = set(d) - {"key", "summary", "labels", "added_labels", "removed_labels", "actor", "reporter"}
    if extra:
        raise BadPayload("unknown keys")
    actor = _obj(d.get("actor"), "actor")
    if set(actor) - {"id", "groups"}:
        raise BadPayload("unknown actor keys")
    added = _labels(d["added_labels"], "added_labels") if "added_labels" in d else None
    removed = _labels(d["removed_labels"], "removed_labels") if "removed_labels" in d else ()
    return Event("generic", _s(d.get("key"), "key", GENERIC_KEY), _summary(d.get("summary", "")),
                 _labels(d.get("labels"), "labels"), added, _principal(actor.get("id")), _groups(actor.get("groups")),
                 _principal(d.get("reporter")), removed=removed)
