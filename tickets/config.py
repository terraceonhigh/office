"""Ticket adapter config (TOML), checked at load and refused on any doubt (ConfigError).

    listen = "127.0.0.1:9090"
    secret_file = "/etc/office/tickets/webhook.secret"   # owner-only regular file; HMAC-SHA256 key
    state_dir = "/var/lib/office/tickets"                # dedupe state + audit log; never inside a seat folder
    # max_body_bytes = 262144    request_timeout_s = 10    job_timeout_s = 21600    max_busy_retries = 5
    default_data_class = "confidential"                  # used when a ticket carries no (attributed) data: label
    # trigger_label = "agent:go"   # if set, only adding this label starts routing; else adding any needs: label
    # allow_unattributed = false   # payloads that don't say which labels this event added: ignore (default)

    [labels]                                             # optional; these are the defaults
    needs = "needs:"
    data = "data:"
    done = "agent-done:"                                 # + seat name
    human = "agent-needs-human"

    [dispatchers]                                        # only their label additions count; <shape>:<id>, so a
    users = ["jira:5b10a2844c20165700ede21g"]            # GitHub login can't pass for a Jira account id
    groups = ["jira:agent-dispatchers"]                  # only when the payload carries the actor's groups [A]

    [data_classes]                                       # class -> every engine must carry at least one of these
    public = []
    confidential = ["zdr", "onprem"]

    [gateway]
    office = ["office"]                                  # argv of the office CLI
    url = "http://office-gateway:3000/mcp"
    jwt_file = "/etc/office/seats/tickets.jwt"           # the adapter's own identity (comments when nothing matches)

    [tools]                                              # outbound actions, all through `office call`
    ticket = "jira_get_issue"                            # named in the prompt; the seat fetches details with it
    comment = "jira_add_comment"
    transition = "jira_transition"                       # optional ("" = none)
    labels = "jira_edit_labels"
    [tools.args]                                         # argument names of those tools (these are the defaults)
    key = "issue"
    text = "body"
    transition = "transition"
    add = "add"
    remove = "remove"
    [tools.values]
    in_progress = "In Progress"                          # transition value when a job starts

    [[seats]]
    name = "researcher"
    attrs = ["python", "docs"]
    engines = "/etc/office/engines/researcher.toml"      # the seat's runner config (host path), read for data classes
    seat_dir = "/srv/office/seats/researcher"            # host path; .runner.lock is probed here
    jwt_file = "/etc/office/seats/researcher.jwt"        # outbound actions for this seat's jobs (actor = the seat)
    runner = ["podman", "exec", "seat-researcher", "office-runner"]   # required: argv, no shell
    # runner_config = "/run/office/engines.toml"         # the paths as the runner sees them (default: as above)
    # runner_seat_dir = "/seat"
    state_dir = "/srv/office/runner-state/researcher"    # the runner's state dir (host path; .runner.lock is probed
    runner_state_dir = "/run/office-runner"              # here instead), and as the runner sees it (--state-dir;
    #                                                    # default: state_dir). Unset: the seat folder (back-compat).
    #                                                    # With deploy/quadlet/seat@.container both must be set as here.
    # env = { OFFICE_SEAT = "researcher" }               # extra env (podman exec does not pass env through [A])
"""
from __future__ import annotations

import os
import re
import stat
import tomllib
from dataclasses import dataclass
from pathlib import Path

NAME = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
ATTR = re.compile(r"^[a-z0-9][a-z0-9:._-]{0,63}$")
LABEL = re.compile(r"^[a-z0-9][a-z0-9:._-]{0,127}$")
PREFIX = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}:$")
TOOL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
ARG = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
PRINCIPAL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:._@+-]{0,127}$")
GROUP = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 :._@+-]{0,127}$")
SOURCES = ("jira", "github", "linear", "generic")
DISPATCH_USER = re.compile(rf"^(?:{'|'.join(SOURCES)}):[A-Za-z0-9][A-Za-z0-9:._@+-]{{0,127}}$")
DISPATCH_GROUP = re.compile(rf"^(?:{'|'.join(SOURCES)}):[A-Za-z0-9][A-Za-z0-9 :._@+-]{{0,127}}$")
ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
LISTEN = re.compile(r"^(?P<host>[A-Za-z0-9.:\[\]-]{1,255}):(?P<port>[0-9]{1,5})$")
VALUE = re.compile(r"^[^\x00-\x1f\x7f]{1,128}$")

TOP = {"listen", "secret_file", "state_dir", "max_body_bytes", "request_timeout_s", "job_timeout_s",
       "max_busy_retries", "default_data_class", "trigger_label", "allow_unattributed", "labels", "dispatchers",
       "data_classes", "gateway", "tools", "seats"}
SEAT_KEYS = {"name", "attrs", "engines", "seat_dir", "jwt_file", "runner", "runner_config", "runner_seat_dir", "env",
             "state_dir", "runner_state_dir"}
SECRET_MIN, SECRET_MAX = 16, 4096


class ConfigError(ValueError):
    """The adapter config is invalid; it does not load."""


@dataclass(frozen=True)
class Seat:
    name: str
    attrs: frozenset
    engines: str
    seat_dir: str
    jwt_file: str
    runner: tuple
    runner_config: str
    runner_seat_dir: str
    env: tuple = ()
    state_dir: str = ""              # runner state dir, host path ("" = the seat folder): the lock is probed here
    runner_state_dir: str = ""       # the same dir as the runner sees it: passed as --state-dir ("" = not passed)


@dataclass(frozen=True)
class Config:
    listen: tuple
    secret_file: str
    state_dir: str
    seats: tuple
    dispatcher_users: frozenset
    dispatcher_groups: frozenset
    data_classes: dict
    default_data_class: str
    office: tuple
    gateway_url: str
    adapter_jwt: str
    tools: dict
    args: dict
    values: dict
    needs_prefix: str = "needs:"
    data_prefix: str = "data:"
    done_prefix: str = "agent-done:"
    human_label: str = "agent-needs-human"
    trigger_label: str = ""
    allow_unattributed: bool = False
    max_body_bytes: int = 256 << 10
    request_timeout_s: float = 10.0
    job_timeout_s: float = 6 * 3600.0
    max_busy_retries: int = 5

    def seat(self, name: str) -> Seat:
        return next(s for s in self.seats if s.name == name)


def _inside(path: str, root: str) -> bool:
    p, r = os.path.realpath(path), os.path.realpath(root)
    return p == r or p.startswith(r.rstrip(os.sep) + os.sep)


def _abs(d: dict, key: str, where: str, required: bool = True) -> str:
    v = d.get(key)
    if v is None and not required:
        return ""
    if not isinstance(v, str) or not v.startswith("/") or "\x00" in v or len(v) > 4096:
        raise ConfigError(f"{where}.{key}: must be an absolute path")
    return v


def _str_list(v, rx: re.Pattern, where: str) -> list:
    if not isinstance(v, list) or not all(isinstance(x, str) and rx.match(x) for x in v):
        raise ConfigError(f"{where}: must be a list of strings matching {rx.pattern}")
    if len(v) > 1000:
        raise ConfigError(f"{where}: too many entries")
    return list(v)


def _argv(v, where: str) -> tuple:
    if not isinstance(v, list) or not v or len(v) > 32 or not all(
            isinstance(x, str) and x and "\x00" not in x and len(x) <= 4096 for x in v):
        raise ConfigError(f"{where}: must be a non-empty list of argv strings (no shell)")
    return tuple(v)


def _num(d: dict, key: str, default, lo, hi, kind=float):
    v = d.get(key, default)
    if isinstance(v, bool) or not isinstance(v, (int, float)) or (kind is int and not isinstance(v, int)):
        raise ConfigError(f"{key}: must be a number")
    if not lo <= v <= hi:
        raise ConfigError(f"{key}: must be between {lo} and {hi}")
    return kind(v)


def _seat(i: int, d) -> Seat:
    where = f"seats[{i}]"
    if not isinstance(d, dict):
        raise ConfigError(f"{where}: must be a table")
    unknown = set(d) - SEAT_KEYS
    if unknown:
        raise ConfigError(f"{where}: unknown keys {sorted(unknown)}")
    name = d.get("name")
    if not isinstance(name, str) or not NAME.match(name):
        raise ConfigError(f"{where}.name: must match {NAME.pattern}")
    attrs = frozenset(_str_list(d.get("attrs", []), ATTR, f"{where}.attrs"))
    engines, seat_dir, jwt = (_abs(d, k, where) for k in ("engines", "seat_dir", "jwt_file"))
    if "runner" not in d:            # no default: a local `python -m runner` gives the model a shell on this host,
        raise ConfigError(f"{where}.runner: required (e.g. podman exec seat-<name> office-runner); a local "
                          f"runner has no container wall and could read the adapter's secret and every seat's JWT")
    runner = _argv(d["runner"], f"{where}.runner")
    env = d.get("env", {})
    if not isinstance(env, dict) or not all(isinstance(k, str) and ENV_NAME.match(k) and isinstance(v, str)
                                            and "\x00" not in v and len(v) <= 4096 for k, v in env.items()):
        raise ConfigError(f"{where}.env: must be a table of NAME = \"string\"")
    state_dir = _abs(d, "state_dir", where, False)
    runner_state_dir = _abs(d, "runner_state_dir", where, False)
    if runner_state_dir and not state_dir:
        raise ConfigError(f"{where}.runner_state_dir: needs state_dir too (the host path where the lock is probed)")
    return Seat(name, attrs, engines, seat_dir, jwt, runner,
                _abs(d, "runner_config", where, False) or engines,
                _abs(d, "runner_seat_dir", where, False) or seat_dir, tuple(sorted(env.items())),
                state_dir, runner_state_dir or state_dir)


def from_dict(d) -> Config:
    if not isinstance(d, dict):
        raise ConfigError("config must be a table")
    unknown = set(d) - TOP
    if unknown:
        raise ConfigError(f"unknown keys {sorted(unknown)}")
    m = LISTEN.match(d.get("listen", "127.0.0.1:9090")) if isinstance(d.get("listen", ""), str) else None
    if not m or not 0 <= int(m["port"]) < 65536:
        raise ConfigError("listen: must be host:port")
    listen = (m["host"].strip("[]"), int(m["port"]))
    secret_file, state_dir = _abs(d, "secret_file", "config"), _abs(d, "state_dir", "config")

    raw = d.get("seats")
    if not isinstance(raw, list) or not raw:
        raise ConfigError("seats: must be a non-empty array of tables")
    seats = tuple(_seat(i, s) for i, s in enumerate(raw))
    if len({s.name for s in seats}) != len(seats):
        raise ConfigError("seats: duplicate name")

    labels = d.get("labels", {})
    if not isinstance(labels, dict) or set(labels) - {"needs", "data", "done", "human"}:
        raise ConfigError("labels: only needs, data, done and human")
    needs, data, done = (labels.get(k, dflt) for k, dflt in (("needs", "needs:"), ("data", "data:"),
                                                              ("done", "agent-done:")))
    for k, v in (("needs", needs), ("data", data), ("done", done)):
        if not isinstance(v, str) or not PREFIX.match(v):
            raise ConfigError(f"labels.{k}: must be a prefix like 'needs:'")
    if len({needs, data, done}) != 3:
        raise ConfigError("labels: the prefixes must differ")
    human = labels.get("human", "agent-needs-human")
    if not isinstance(human, str) or not LABEL.match(human) or human.startswith((needs, data)):
        raise ConfigError("labels.human: must be a label outside the needs/data prefixes")

    disp = d.get("dispatchers", {})
    if not isinstance(disp, dict) or set(disp) - {"users", "groups"}:
        raise ConfigError("dispatchers: only users and groups")
    users = frozenset(_str_list(disp.get("users", []), DISPATCH_USER, "dispatchers.users (<shape>:<id>)"))
    groups = frozenset(_str_list(disp.get("groups", []), DISPATCH_GROUP, "dispatchers.groups (<shape>:<group>)"))
    if not users and not groups:
        raise ConfigError("dispatchers: empty; nobody could dispatch (fail closed, but surely a mistake)")

    dc = d.get("data_classes")
    if not isinstance(dc, dict) or not dc:
        raise ConfigError("data_classes: must be a non-empty table")
    classes = {}
    for k, v in dc.items():
        if not ATTR.match(k):
            raise ConfigError(f"data_classes.{k}: bad class name")
        classes[k] = tuple(_str_list(v, re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$"), f"data_classes.{k}"))
    default = d.get("default_data_class")
    if default not in classes:
        raise ConfigError("default_data_class: required, and must be one of data_classes")

    trigger = d.get("trigger_label", "")
    if not isinstance(trigger, str) or (trigger and (not LABEL.match(trigger) or trigger.startswith(
            (needs, data, done)) or trigger == human)):
        raise ConfigError("trigger_label: must be a plain label outside the routing/result prefixes")
    if not isinstance(d.get("allow_unattributed", False), bool):
        raise ConfigError("allow_unattributed: must be true or false")

    gw = d.get("gateway", {})
    if not isinstance(gw, dict) or set(gw) - {"office", "url", "jwt_file"}:
        raise ConfigError("gateway: only office, url and jwt_file")
    office = _argv(gw.get("office", ["office"]), "gateway.office")
    url = gw.get("url", "http://office-gateway:3000/mcp")
    if not isinstance(url, str) or not re.match(r"^https?://[^\s\x00]{1,2000}$", url):
        raise ConfigError("gateway.url: must be an http(s) URL")
    adapter_jwt = _abs(gw, "jwt_file", "gateway")

    tl = d.get("tools", {})
    if not isinstance(tl, dict) or set(tl) - {"ticket", "comment", "transition", "labels", "args", "values"}:
        raise ConfigError("tools: only ticket, comment, transition, labels, args, values")
    tools = {}
    for k in ("ticket", "comment", "transition", "labels"):
        v = tl.get(k, "")
        if not isinstance(v, str) or (v and not TOOL.match(v)) or (not v and k != "transition"):
            raise ConfigError(f"tools.{k}: must be a tool name" + (" (or empty)" if k == "transition" else ""))
        tools[k] = v
    targs = {"key": "issue", "text": "body", "transition": "transition", "add": "add", "remove": "remove"}
    a = tl.get("args", {})
    if not isinstance(a, dict) or set(a) - set(targs):
        raise ConfigError(f"tools.args: only {sorted(targs)}")
    targs.update(a)
    if not all(isinstance(v, str) and ARG.match(v) for v in targs.values()):
        raise ConfigError("tools.args: argument names must be identifiers")
    vals = tl.get("values", {})
    if not isinstance(vals, dict) or set(vals) - {"in_progress"}:
        raise ConfigError("tools.values: only in_progress")
    in_progress = vals.get("in_progress", "In Progress")
    if not isinstance(in_progress, str) or not VALUE.match(in_progress):
        raise ConfigError("tools.values.in_progress: a short printable string")

    cfg = Config(listen=listen, secret_file=secret_file, state_dir=state_dir, seats=seats,
                 dispatcher_users=users, dispatcher_groups=groups, data_classes=classes, default_data_class=default,
                 office=office, gateway_url=url, adapter_jwt=adapter_jwt, tools=tools, args=targs,
                 values={"in_progress": in_progress}, needs_prefix=needs, data_prefix=data, done_prefix=done,
                 human_label=human, trigger_label=trigger, allow_unattributed=d.get("allow_unattributed", False),
                 max_body_bytes=_num(d, "max_body_bytes", 256 << 10, 1024, 4 << 20, int),
                 request_timeout_s=_num(d, "request_timeout_s", 10.0, 0.1, 120),
                 job_timeout_s=_num(d, "job_timeout_s", 6 * 3600.0, 1, 7 * 86400),
                 max_busy_retries=_num(d, "max_busy_retries", 5, 0, 100, int))
    _check_paths(cfg)
    return cfg


def _check_paths(cfg: Config) -> None:
    """Nothing the adapter trusts may live where a seat can write: not its engines file, the secret, the state,
    any JWT. Paths are compared after realpath, so a symlink into a seat folder is caught too."""
    dirs = [s.seat_dir for s in cfg.seats]
    for i, a in enumerate(dirs):
        for b in dirs[i + 1:]:
            if _inside(a, b) or _inside(b, a):
                raise ConfigError(f"seat folders overlap: {a} and {b}")
    trusted = [("secret_file", cfg.secret_file), ("state_dir", cfg.state_dir), ("gateway.jwt_file", cfg.adapter_jwt)]
    for s in cfg.seats:
        trusted += [(f"seats.{s.name}.engines", s.engines), (f"seats.{s.name}.jwt_file", s.jwt_file)]
        if s.state_dir:                  # opted in to a runner-owned state dir: it must really be outside the seats
            trusted.append((f"seats.{s.name}.state_dir", s.state_dir))
    for what, p in trusted:
        for sd in dirs:
            if _inside(p, sd):
                raise ConfigError(f"{what} ({p}) is inside the seat folder {sd}, which the seat can write; refusing")
        if any(_inside(sd, p) for sd in dirs) and what == "state_dir":
            raise ConfigError(f"state_dir ({p}) contains a seat folder; refusing")


def load(path: Path | str) -> Config:
    try:
        with open(path, "rb") as f:
            d = tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError) as e:
        raise ConfigError(f"cannot load {path}: {e}") from e
    return from_dict(d)


def read_secret(path: str) -> bytes:
    """The HMAC key: a regular file (no symlink, no FIFO) owned by us, mode 0600 or stricter, 16..4096 bytes after
    stripping a trailing newline."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError as e:
        raise ConfigError(f"secret_file: cannot open ({e.strerror or e})") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ConfigError("secret_file: not a regular file")
        if st.st_mode & 0o077:
            raise ConfigError("secret_file: must be mode 0600 or stricter")
        if st.st_uid != os.geteuid():
            raise ConfigError("secret_file: must be owned by the adapter's user")
        data = os.read(fd, SECRET_MAX + 2).rstrip(b"\r\n")
    finally:
        os.close(fd)
    if not SECRET_MIN <= len(data) <= SECRET_MAX:
        raise ConfigError(f"secret_file: the secret must be {SECRET_MIN}..{SECRET_MAX} bytes")
    return data
