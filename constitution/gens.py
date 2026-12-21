"""Generations: numbered, immutable directories rendered from office.toml, each with a signed manifest. Stdlib only.

    <generations>/
      0/  office.toml  policies/<seat>.toml  bench.toml  agentgateway.json  engines/<seat>.toml  tickets.toml
          briefs/<seat>.md  manifest.json  manifest.sig  root.sig (generation 0 only)
      1/  ...
      current -> 1        a relative symlink to a bare generation number, flipped atomically (os.replace)
      .lock               flock for build and switch

The manifest is canonical JSON: {v, generation, created_at, source_sha256, files: {path: sha256}}. It lists the exact
file set (office.toml included; manifest.json, manifest.sig and root.sig excluded), so an added file (a stray
policies/<seat>.toml that the gate's directory glob would load) is tampering just like a changed one. Its hash, the
sha256 of manifest.json's bytes, is what an amendment ruling binds to. manifest.sig is HMAC-SHA256 under the
constitution key (a separate owner-only file, not the gate's key: the gate process never needs to mint a generation).
Generation 0 also needs root.sig: an Ed25519 signature by the offline root key over the genesis statement.

verify() re-reads everything without following symlinks (component by component, from a directory fd): a symlink
anywhere in a generation, a FIFO, a nested or unknown directory, a file the manifest does not list or a missing one,
a wrong hash, a bad MAC, or a directory name that is not the manifest's generation number: GenError.
"""
from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import os
import re
import stat
import time
import tomllib
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from gate.bench import Bench, BenchError, read_key

from . import ed25519
from .model import ModelError, bench_dict, check_constitution, load_toml, render

NAME_RE = re.compile(r"(0|[1-9][0-9]{0,8})")
MANIFEST, MSIG, RSIG, SOURCE, CURRENT, LOCK = "manifest.json", "manifest.sig", "root.sig", "office.toml", "current", \
    ".lock"
SUBDIRS = {"policies", "engines", "briefs"}
FILE_MAX, TOTAL_MAX = 4 << 20, 64 << 20


class GenError(ValueError):
    """A generation is missing, malformed or tampered with, or an operation on generations is refused."""


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def constitution_key(path) -> bytes:
    """The manifest MAC key: same rules as the gate key (regular file, not a link, ours, 0600, >= 32 bytes)."""
    try:
        return read_key(path)
    except BenchError as e:
        raise GenError(str(e).replace("gate key", "constitution key")) from None


def root_public(path) -> bytes:
    """The pinned root public key: a file outside Office's own state (PEM or ed25519:<hex>)."""
    try:
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as e:
        raise GenError(f"root public key {path}: {e.strerror or e}") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise GenError(f"root public key {path}: not a regular file")
        data = os.read(fd, 8192)
    finally:
        os.close(fd)
    try:
        return ed25519.parse_public(data)
    except ed25519.Ed25519Error as e:
        raise GenError(f"root public key {path}: {e}") from None


def genesis_statement(manifest_hash: str) -> bytes:
    """What the root key signs for generation 0 (canonical JSON bytes, no newline)."""
    return canonical({"v": 1, "action": "genesis", "generation": 0, "manifest": manifest_hash})


@dataclass
class Generation:
    n: int
    path: Path
    manifest: dict
    hash: str                       # sha256 of manifest.json's bytes: what rulings bind
    doc: dict                       # office.toml, parsed
    file_hashes: dict = field(default_factory=dict)

    @property
    def briefs(self) -> dict:
        return {k[len("briefs/"):-3]: v for k, v in self.file_hashes.items() if k.startswith("briefs/")}

    def summary(self) -> dict:
        return {"generation": self.n, "manifest_hash": self.hash, "created_at": self.manifest["created_at"],
                "source_sha256": self.manifest["source_sha256"], "files": len(self.file_hashes)}


class Generations:
    """One generations directory. key: the constitution MAC key; root_pub: the pinned root public key (raw bytes),
    needed to verify generation 0.

    key=None is the gate's read-only view (an agent's amendment vote arrives through the gate, which must not hold
    the constitution key, or a compromised gate could mint generations): structure and file hashes are checked
    against the manifest, but not its MAC or the root signature. The gate already trusts the files under `current/`
    on every decision; a vote cast through this view still only yields a ruling bound to both manifest hashes, and
    the switch, on the host with the key, verifies everything again. build, attach_root and flip need the key."""

    def __init__(self, directory, key: bytes | None, root_pub: bytes | None = None, *, clock=time.time):
        self.dir = Path(directory)
        self.key = key
        self.root_pub = root_pub
        self.clock = clock

    def _need_key(self) -> None:
        if self.key is None:
            raise GenError("this needs the constitution key (OFFICE_CONSTITUTION_KEY_FILE): the registry's CLI, "
                           "not the gate")

    # -- layout -------------------------------------------------------------------------------------------------- #
    def _dir_fd(self) -> int:
        try:
            fd = os.open(str(self.dir), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except OSError as e:
            raise GenError(f"generations directory {self.dir}: {e.strerror or e}") from None
        return fd

    @contextmanager
    def lock(self, timeout_s: float = 10.0):
        dfd = self._dir_fd()
        try:
            fd = os.open(LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600, dir_fd=dfd)
        finally:
            os.close(dfd)
        try:
            deadline = time.monotonic() + timeout_s
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() > deadline:
                        raise GenError("generations are locked by another build or switch") from None
                    time.sleep(0.05)
            yield
        finally:
            os.close(fd)

    def numbers(self) -> list[int]:
        dfd = self._dir_fd()
        try:
            out = []
            for name in os.listdir(dfd):
                if NAME_RE.fullmatch(name) and stat.S_ISDIR(os.stat(name, dir_fd=dfd, follow_symlinks=False).st_mode):
                    out.append(int(name))
            return sorted(out)
        finally:
            os.close(dfd)

    def current(self) -> int | None:
        """The generation in force: `current` must be a symlink to a bare generation number, or absent."""
        dfd = self._dir_fd()
        try:
            try:
                st = os.stat(CURRENT, dir_fd=dfd, follow_symlinks=False)
            except FileNotFoundError:
                return None
            if not stat.S_ISLNK(st.st_mode):
                raise GenError("generations/current is not a symlink")
            target = os.readlink(CURRENT, dir_fd=dfd)
            if not NAME_RE.fullmatch(target):
                raise GenError(f"generations/current points at {target!r}, not a bare generation number")
            if not stat.S_ISDIR(os.stat(target, dir_fd=dfd, follow_symlinks=False).st_mode):
                raise GenError(f"generations/current points at {target}, which is not a generation directory")
            return int(target)
        finally:
            os.close(dfd)

    # -- read and verify ----------------------------------------------------------------------------------------- #
    @staticmethod
    def _read_at(dfd: int, name: str) -> bytes:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise GenError(f"{name}: not a regular file")
            if st.st_size > FILE_MAX:
                raise GenError(f"{name}: larger than {FILE_MAX} bytes")
            data, n = [], 0
            while True:
                b = os.read(fd, 65536)
                if not b:
                    break
                n += len(b)
                if n > FILE_MAX:
                    raise GenError(f"{name}: larger than {FILE_MAX} bytes")
                data.append(b)
            return b"".join(data)
        finally:
            os.close(fd)

    def _tree(self, n: int) -> dict[str, bytes]:
        """Every file of generation n, read without following any symlink. Anything but regular files at the top and
        in the known subdirectories is tampering."""
        if not NAME_RE.fullmatch(str(n)):
            raise GenError(f"bad generation number {n!r}")
        root = self._dir_fd()
        try:
            try:
                gfd = os.open(str(n), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root)
            except OSError as e:
                raise GenError(f"generation {n}: {e.strerror or e}") from None
        finally:
            os.close(root)
        out: dict[str, bytes] = {}
        total = 0
        try:
            for name in sorted(os.listdir(gfd)):
                st = os.stat(name, dir_fd=gfd, follow_symlinks=False)
                if stat.S_ISDIR(st.st_mode):
                    if name not in SUBDIRS:
                        raise GenError(f"generation {n}: unexpected directory {name!r}")
                    sfd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=gfd)
                    try:
                        for sub in sorted(os.listdir(sfd)):
                            st2 = os.stat(sub, dir_fd=sfd, follow_symlinks=False)
                            if not stat.S_ISREG(st2.st_mode):
                                raise GenError(f"generation {n}: {name}/{sub} is not a regular file")
                            out[f"{name}/{sub}"] = self._read_at(sfd, sub)
                            total += len(out[f"{name}/{sub}"])
                    finally:
                        os.close(sfd)
                elif stat.S_ISREG(st.st_mode):
                    out[name] = self._read_at(gfd, name)
                    total += len(out[name])
                else:
                    raise GenError(f"generation {n}: {name} is not a regular file or directory (symlink?)")
                if total > TOTAL_MAX:
                    raise GenError(f"generation {n}: larger than {TOTAL_MAX} bytes")
        except OSError as e:
            raise GenError(f"generation {n}: {e.strerror or e}") from None
        finally:
            os.close(gfd)
        return out

    def verify(self, n: int, *, require_root: bool = True) -> Generation:
        """require_root=False only right after building generation 0, before its offline signature exists."""
        tree = self._tree(n)
        mbytes, msig = tree.pop(MANIFEST, None), tree.pop(MSIG, None)
        rsig = tree.pop(RSIG, None)
        if mbytes is None or msig is None:
            raise GenError(f"generation {n}: no manifest or no manifest signature")
        if self.key is not None:
            want = hmac.new(self.key, mbytes, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(want.encode(), msig.strip()):
                raise GenError(f"generation {n}: manifest signature does not verify (tampered, or another key)")
        try:
            m = json.loads(mbytes)
        except ValueError:
            raise GenError(f"generation {n}: manifest is not JSON") from None
        if not isinstance(m, dict) or canonical(m) != mbytes or m.get("v") != 1 or m.get("generation") != n:
            raise GenError(f"generation {n}: manifest is not this generation's (or not canonical)")
        files = m.get("files")
        if not isinstance(files, dict) or set(files) != set(tree):
            extra, missing = sorted(set(tree) - set(files or {})), sorted(set(files or {}) - set(tree))
            raise GenError(f"generation {n}: file set differs from the manifest (extra {extra}, missing {missing})")
        for rel, h in files.items():
            if sha256(tree[rel]) != h:
                raise GenError(f"generation {n}: {rel} does not match the manifest")
        if SOURCE not in tree or m.get("source_sha256") != files[SOURCE]:
            raise GenError(f"generation {n}: no office.toml in the manifest")
        try:
            doc = tomllib.loads(tree[SOURCE].decode("utf-8"))
        except (UnicodeDecodeError, tomllib.TOMLDecodeError) as e:
            raise GenError(f"generation {n}: office.toml: {e}") from None
        h = sha256(mbytes)
        if rsig is not None and n != 0:
            raise GenError(f"generation {n}: only generation 0 carries a root signature")
        if n == 0 and self.key is not None and (require_root or rsig is not None):
            self._check_genesis(doc, h, rsig)
        return Generation(n, self.dir / str(n), m, h, doc, dict(files))

    def _check_genesis(self, doc, h, rsig) -> None:
        if self.root_pub is None:
            raise GenError("generation 0 is verified against the pinned root public key (OFFICE_ROOT_PUB_FILE)")
        if rsig is None:
            raise GenError("generation 0 has no root signature yet (sign the genesis statement offline, then "
                           "office-gen attach-root)")
        try:
            sig = ed25519.parse_signature(rsig)
        except ed25519.Ed25519Error as e:
            raise GenError(f"generation 0: root.sig: {e}") from None
        if not ed25519.verify(self.root_pub, genesis_statement(h), sig):
            raise GenError("generation 0: the root signature does not verify against the pinned root key")
        rk = (doc.get("constitution") or {}).get("root_key")
        if rk != ed25519.key_id(self.root_pub):
            raise GenError("generation 0: its constitution.root_key is not the pinned root key")

    def load(self, n: int) -> Generation:
        """verify() plus the constitution check against the generation's own bench."""
        g = self.verify(n)
        try:
            check_constitution(g.doc.get("constitution"), Bench(bench_dict(g.doc) or {}))
        except (ModelError, BenchError) as e:
            raise GenError(f"generation {n}: {e}") from None
        return g

    # -- build --------------------------------------------------------------------------------------------------- #
    def build(self, office_toml) -> Generation:
        """Render office.toml into the next generation. Nothing appears until the whole directory is written and
        signed (it is built under a dot-name and renamed into place)."""
        self._need_key()
        src = Path(office_toml)
        doc, raw = load_toml(src)
        if "constitution" not in doc:
            raise ModelError("a generation needs a [constitution] section")
        files = render(doc, base_dir=src.resolve().parent)
        files[SOURCE] = raw
        with self.lock():
            nums = self.numbers()
            n = nums[-1] + 1 if nums else 0
            if n == 0 and self.root_pub is not None and \
                    doc["constitution"].get("root_key") != ed25519.key_id(self.root_pub):
                raise GenError("generation 0: constitution.root_key must be the pinned root key")
            tmp = f".build-{n}-{uuid.uuid4().hex}"
            dfd = self._dir_fd()
            try:
                os.mkdir(tmp, 0o700, dir_fd=dfd)
                tfd = os.open(tmp, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dfd)
                try:
                    for sub in sorted({r.split("/")[0] for r in files if "/" in r}):
                        os.mkdir(sub, 0o700, dir_fd=tfd)
                    manifest = {"v": 1, "generation": n, "created_at": float(self.clock()),
                                "source_sha256": sha256(raw), "files": {r: sha256(b) for r, b in sorted(files.items())}}
                    mbytes = canonical(manifest)
                    files[MANIFEST] = mbytes
                    files[MSIG] = hmac.new(self.key, mbytes, hashlib.sha256).hexdigest().encode()
                    for rel, data in sorted(files.items()):
                        self._write_new(tfd, rel, data)
                    for sub in sorted({r.split("/")[0] for r in files if "/" in r}):
                        os.chmod(sub, 0o555, dir_fd=tfd, follow_symlinks=False)
                    os.fsync(tfd)
                finally:
                    os.close(tfd)
                os.chmod(tmp, 0o555, dir_fd=dfd, follow_symlinks=False)
                try:
                    os.stat(str(n), dir_fd=dfd, follow_symlinks=False)
                    raise GenError(f"generation {n} already exists")
                except FileNotFoundError:
                    pass
                os.rename(tmp, str(n), src_dir_fd=dfd, dst_dir_fd=dfd)
                os.fsync(dfd)
            finally:
                os.close(dfd)
        return self.verify(n, require_root=False)

    @staticmethod
    def _write_new(dfd: int, rel: str, data: bytes) -> None:
        parts = rel.split("/")
        pfd = dfd
        if len(parts) == 2:
            pfd = os.open(parts[0], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dfd)
        try:
            fd = os.open(parts[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o444, dir_fd=pfd)
            try:
                view = memoryview(data)
                while view:
                    view = view[os.write(fd, view):]
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            if pfd != dfd:
                os.close(pfd)

    def attach_root(self, n: int, sig_bytes: bytes) -> Generation:
        """Add the offline root signature to generation 0 (the only write into a built generation)."""
        self._need_key()
        if n != 0:
            raise GenError("only generation 0 takes a root signature (later switches are amendments or break-glass)")
        if self.root_pub is None:
            raise GenError("the pinned root public key is needed (OFFICE_ROOT_PUB_FILE)")
        with self.lock():
            if RSIG in self._tree(n):
                raise GenError("generation 0 already has a root signature")
            g = self.verify(n, require_root=False)
            try:
                sig = ed25519.parse_signature(sig_bytes)
            except ed25519.Ed25519Error as e:
                raise GenError(str(e)) from None
            if not ed25519.verify(self.root_pub, genesis_statement(g.hash), sig):
                raise GenError("the signature does not verify: sign exactly the genesis statement with the root key")
            dfd = self._dir_fd()
            try:
                os.chmod("0", 0o755, dir_fd=dfd, follow_symlinks=False)
                gfd = os.open("0", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dfd)
                try:
                    self._write_new(gfd, RSIG, sig.hex().encode())
                finally:
                    os.close(gfd)
                    os.chmod("0", 0o555, dir_fd=dfd, follow_symlinks=False)
            finally:
                os.close(dfd)
        return self.verify(0)

    def clear_current(self) -> None:
        """Remove `current` (only to undo a genesis flip whose transaction failed)."""
        self._need_key()
        dfd = self._dir_fd()
        try:
            try:
                st = os.stat(CURRENT, dir_fd=dfd, follow_symlinks=False)
            except FileNotFoundError:
                return
            if stat.S_ISLNK(st.st_mode):
                os.unlink(CURRENT, dir_fd=dfd)
                os.fsync(dfd)
        finally:
            os.close(dfd)

    # -- switch -------------------------------------------------------------------------------------------------- #
    def flip(self, n: int) -> None:
        """Point `current` at generation n in one rename. Call under lock(), after verify()."""
        self._need_key()
        if not NAME_RE.fullmatch(str(n)):
            raise GenError(f"bad generation number {n!r}")
        dfd = self._dir_fd()
        try:
            tmp = f".current-{uuid.uuid4().hex}"
            os.symlink(str(n), tmp, dir_fd=dfd)
            try:
                os.rename(tmp, CURRENT, src_dir_fd=dfd, dst_dir_fd=dfd)    # atomic replace of the old link
            except OSError:
                os.unlink(tmp, dir_fd=dfd)
                raise
            os.fsync(dfd)
        finally:
            os.close(dfd)
