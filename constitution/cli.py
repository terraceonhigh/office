"""office-gen: the constitution's CLI on the gate host (the registry's tool; never in a seat). Stdlib only.

"office gen <cmd>" in the docs is this program: it is deliberately not a subcommand of the seat's `office` CLI.

  office-gen check OFFICE_TOML                         render and check, write nothing; prints the files and hashes
  office-gen import --policies DIR [--bench F] [--gateway F] [--engines DIR] [--tickets F] [--briefs DIR]
                                                       start an office.toml from hand-written configs (stdout)
  office-gen build OFFICE_TOML                         render into the next generations/<n>/, signed
  office-gen list                                      generations, which one is current, switch history
  office-gen verify N                                  re-hash generation N against its signed manifest
  office-gen diff A B                                  semantic diff; ordinary or entrenched
  office-gen genesis-statement                         the bytes the root key signs for generation 0 (stdout)
  office-gen attach-root SIGFILE                       add the offline root signature to generation 0
  office-gen propose N --as ID [--text T]              file an amendment: switch to generation N
  office-gen propose --rollback --as ID [--text T]     file an amendment back to the previous generation
  office-gen amendments [--status S] | show ID
  office-gen vote ID aye|nay --as ID --hash TO_HASH [--reason T]
  office-gen switch N (--amendment ID | --genesis | --break-glass STATEMENT --root-sig SIG) [--as WHO] [--no-reload]
  office-gen rollback (--amendment ID | --break-glass STATEMENT --root-sig SIG) [--as WHO] [--no-reload]
  office-gen break-glass-statement N [--expires-in S]  the statement for the root key to sign (stdout)
  office-gen root-sign --key PRIVATE_PEM FILE          sign FILE with an Ed25519 key (offline helper; or openssl
                                                       pkeyutl -sign -rawin), signature as hex on stdout
  office-gen keygen --out PRIVATE_PEM                  a new Ed25519 key pair (offline helper; prints the public key)

Environment: OFFICE_GENERATIONS_DIR, OFFICE_CONSTITUTION_KEY_FILE (manifest MAC key), OFFICE_ROOT_PUB_FILE (the
pinned root public key, outside Office's state), OFFICE_GATE_DB, OFFICE_GATE_KEY_FILE (signs rulings),
OFFICE_APPROVAL_WEBHOOK. Output is JSON. Exit 0 ok, 2 refused, 1 error.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
import tomllib
from pathlib import Path

from . import ed25519
from .amend import AmendError, Constitution
from .diff import classify
from .gens import Generations, GenError, constitution_key, genesis_statement, root_public
from .model import ModelError, from_pieces, load_toml, render, sha256
from .tomlw import dumps


def _parser() -> argparse.ArgumentParser:
    env = os.environ.get
    p = argparse.ArgumentParser(prog="office-gen", description="Office constitution and generations.")
    p.add_argument("--generations", default=env("OFFICE_GENERATIONS_DIR"))
    p.add_argument("--constitution-key", default=env("OFFICE_CONSTITUTION_KEY_FILE"))
    p.add_argument("--root-pub", default=env("OFFICE_ROOT_PUB_FILE"))
    p.add_argument("--db", default=env("OFFICE_GATE_DB"))
    p.add_argument("--key", default=env("OFFICE_GATE_KEY_FILE"), help="the gate key (signs amendment rulings)")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check").add_argument("office_toml")
    im = sub.add_parser("import")
    im.add_argument("--policies", required=True)
    for k in ("bench", "gateway", "engines", "tickets", "briefs"):
        im.add_argument(f"--{k}")
    sub.add_parser("build").add_argument("office_toml")
    sub.add_parser("list")
    sub.add_parser("verify").add_argument("n", type=int)
    d = sub.add_parser("diff")
    d.add_argument("a", type=int)
    d.add_argument("b", type=int)
    sub.add_parser("genesis-statement")
    sub.add_parser("attach-root").add_argument("sigfile")
    pr = sub.add_parser("propose")
    pr.add_argument("n", type=int, nargs="?")
    pr.add_argument("--rollback", action="store_true")
    pr.add_argument("--as", dest="who", required=True)
    pr.add_argument("--text", default="")
    am = sub.add_parser("amendments")
    am.add_argument("--status")
    sub.add_parser("show").add_argument("amendment_id")
    v = sub.add_parser("vote")
    v.add_argument("amendment_id")
    v.add_argument("side", choices=("aye", "nay"))
    v.add_argument("--as", dest="who", required=True)
    v.add_argument("--hash", required=True, help="the target generation's manifest hash (office-gen show ID)")
    v.add_argument("--reason", default="")
    for name in ("switch", "rollback"):
        s = sub.add_parser(name)
        if name == "switch":
            s.add_argument("n", type=int)
            s.add_argument("--genesis", action="store_true")
        s.add_argument("--amendment")
        s.add_argument("--break-glass", dest="statement")
        s.add_argument("--root-sig")
        s.add_argument("--as", dest="who")
        s.add_argument("--no-reload", action="store_true")
    bg = sub.add_parser("break-glass-statement")
    bg.add_argument("n", type=int)
    bg.add_argument("--expires-in", type=float, default=3600.0)
    rs = sub.add_parser("root-sign")
    rs.add_argument("--key", dest="private", required=True)
    rs.add_argument("file")
    kg = sub.add_parser("keygen")
    kg.add_argument("--out", required=True)
    return p


def _gens(a) -> Generations:
    if not a.generations or not a.constitution_key:
        raise GenError("--generations / OFFICE_GENERATIONS_DIR and --constitution-key / OFFICE_CONSTITUTION_KEY_FILE "
                       "are required")
    return Generations(a.generations, constitution_key(a.constitution_key),
                       root_public(a.root_pub) if a.root_pub else None)


def _constitution(a) -> Constitution:
    from gate.bench import read_key
    from gate.notify import webhook_notifier
    from gate.store import Store
    import hmac
    if not a.db or not a.key:
        raise GenError("--db / OFFICE_GATE_DB and --key / OFFICE_GATE_KEY_FILE are required")
    gens = _gens(a)
    if hmac.compare_digest(gens.key, read_key(a.key)):
        raise GenError("the constitution key must not be the gate key: the gate holds its key, and must not be able "
                       "to mint a generation")
    return Constitution(Store(Path(a.db)), gens, lambda: read_key(a.key), notify=webhook_notifier())


def _read_toml(path):
    return tomllib.loads(Path(path).read_text(encoding="utf-8")) if path else None


def run(a) -> object:
    if a.cmd == "check":
        doc, _ = load_toml(a.office_toml)
        files = render(doc, base_dir=Path(a.office_toml).resolve().parent)
        return {"ok": True, "files": {k: sha256(v) for k, v in sorted(files.items())}}
    if a.cmd == "import":
        pols = {p.stem: tomllib.loads(p.read_text(encoding="utf-8")) for p in sorted(Path(a.policies).glob("*.toml"))}
        eng = {p.stem: tomllib.loads(p.read_text(encoding="utf-8"))
               for p in sorted(Path(a.engines).glob("*.toml"))} if a.engines else None
        briefs = {p.stem: str(p) for p in sorted(Path(a.briefs).glob("*.md"))} if a.briefs else None
        doc = from_pieces(policies=pols, bench=_read_toml(a.bench), engines=eng, tickets=_read_toml(a.tickets),
                          gateway=json.loads(Path(a.gateway).read_text(encoding="utf-8")) if a.gateway else None,
                          briefs=briefs)
        sys.stdout.write(dumps(doc))
        return None
    if a.cmd == "root-sign":
        sk = ed25519.parse_private(Path(a.private).read_bytes())
        return {"signature": ed25519.sign(sk, Path(a.file).read_bytes()).hex(),
                "key_id": ed25519.key_id(ed25519.public_key(sk))}
    if a.cmd == "keygen":
        sk = secrets.token_bytes(32)
        fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(ed25519.private_pem(sk))
        pk = ed25519.public_key(sk)
        return {"key_id": ed25519.key_id(pk), "public_pem": ed25519.public_pem(pk)}
    g = _gens(a)
    if a.cmd == "build":
        return g.build(a.office_toml).summary()
    if a.cmd == "verify":
        return g.load(a.n).summary()
    if a.cmd == "list":
        out = {"current": g.current(), "generations": []}
        for n in g.numbers():
            try:
                out["generations"].append(g.verify(n).summary())
            except GenError as e:
                out["generations"].append({"generation": n, "error": str(e)})
        if a.db:
            from gate.store import Store
            out["history"] = Store(Path(a.db)).rows("generation_switches", order="switch_id")
        return out
    if a.cmd == "diff":
        ga, gb = g.load(a.a), g.load(a.b)
        changes, cls = classify(ga.doc, gb.doc, ga.briefs, gb.briefs)
        return {"from": ga.summary(), "to": gb.summary(), **cls.to_dict(), "changes": [c.to_dict() for c in changes]}
    if a.cmd == "genesis-statement":
        sys.stdout.buffer.write(genesis_statement(g.verify(0, require_root=False).hash))
        return None
    if a.cmd == "attach-root":
        return g.attach_root(0, Path(a.sigfile).read_bytes()).summary()
    c = _constitution(a)
    if a.cmd == "propose":
        if a.rollback == (a.n is not None):
            raise AmendError("give a generation number or --rollback")
        return c.propose(c.previous() if a.rollback else a.n, a.who, a.text)
    if a.cmd == "amendments":
        return c.amendments(a.status)
    if a.cmd == "show":
        return c.show(a.amendment_id)
    if a.cmd == "vote":
        return c.vote(a.amendment_id, a.who, a.side, a.hash, a.reason)
    if a.cmd == "break-glass-statement":
        sys.stdout.buffer.write(c.break_glass_statement(a.n, a.expires_in))
        return None
    if a.cmd in ("switch", "rollback"):
        n = a.n if a.cmd == "switch" else c.previous()
        st = Path(a.statement).read_bytes() if a.statement else None
        sig = Path(a.root_sig).read_bytes() if a.root_sig else None
        return c.switch(n, amendment_id=a.amendment, genesis=getattr(a, "genesis", False), statement=st,
                        root_sig=sig, by=a.who, reload=not a.no_reload)
    raise AmendError(f"unknown command {a.cmd}")


def main(argv=None) -> int:
    a = _parser().parse_args(argv)
    try:
        out = run(a)
    except (AmendError, GenError, ModelError, ed25519.Ed25519Error) as e:
        print(f"office-gen: refused: {e}", file=sys.stderr)
        return 2
    except Exception as e:  # noqa: BLE001
        print(f"office-gen: error: {type(e).__name__}: {e}", file=sys.stderr)
        return 1
    if out is not None:
        print(json.dumps(out, indent=2, ensure_ascii=False, default=str))
    return 0
