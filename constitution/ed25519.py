"""Ed25519 (RFC 8032), stdlib only: the root of trust's signature check.

`cryptography` is not a dependency of Office, and the root key's check must not need one, so this is the RFC 8032
section 6 reference algorithm. It is checked against the RFC's test vectors and, when the `openssl` CLI is present,
against OpenSSL in both directions (tests/test_constitution.py).

- verify() handles only public data, so its timing does not matter. It rejects non-canonical encodings: S >= L, and
  a point whose y is >= p or whose x cannot be recovered.
- sign() is NOT constant-time. It exists for tests and for an offline machine that has no OpenSSL. The intended path
  is `openssl pkeyutl -sign -rawin` on an offline machine; Ed25519 is deterministic, so both give the same bytes.

Key and signature files: a public key is PEM (SubjectPublicKeyInfo, as `openssl pkey -pubout` writes), or text
`ed25519:<64 hex>`. A private key is PEM PKCS#8 (`openssl genpkey -algorithm ed25519`). A signature is 64 raw bytes
(what `openssl pkeyutl -sign` writes) or 128 hex characters.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import re

p = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
d = -121665 * pow(121666, p - 2, p) % p
_I = pow(2, (p - 1) // 4, p)
_SPKI = bytes.fromhex("302a300506032b6570032100")            # Ed25519 SubjectPublicKeyInfo prefix
_PKCS8 = bytes.fromhex("302e020100300506032b657004220420")   # Ed25519 PKCS#8 v1 prefix


class Ed25519Error(ValueError):
    pass


def _h(m: bytes) -> int:
    return int.from_bytes(hashlib.sha512(m).digest(), "little")


def _add(P, Q):
    A = (P[1] - P[0]) * (Q[1] - Q[0]) % p
    B = (P[1] + P[0]) * (Q[1] + Q[0]) % p
    C = 2 * P[3] * Q[3] * d % p
    D = 2 * P[2] * Q[2] % p
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % p, G * H % p, F * G % p, E * H % p)


def _mul(s: int, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            Q = _add(Q, P)
        P = _add(P, P)
        s >>= 1
    return Q


def _eq(P, Q) -> bool:
    return (P[0] * Q[2] - Q[0] * P[2]) % p == 0 and (P[1] * Q[2] - Q[1] * P[2]) % p == 0


def _recover_x(y: int, sign: int):
    if y >= p:
        return None
    x2 = (y * y - 1) * pow(d * y * y + 1, p - 2, p)
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (p + 3) // 8, p)
    if (x * x - x2) % p:
        x = x * _I % p
    if (x * x - x2) % p:
        return None
    if (x & 1) != sign:
        x = p - x
    return x


_gy = 4 * pow(5, p - 2, p) % p
_gx = _recover_x(_gy, 0)
_G = (_gx, _gy, 1, _gx * _gy % p)


def _compress(P) -> bytes:
    zi = pow(P[2], p - 2, p)
    x, y = P[0] * zi % p, P[1] * zi % p
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _decompress(s: bytes):
    if len(s) != 32:
        return None
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % p)


def _expand(secret: bytes):
    if len(secret) != 32:
        raise Ed25519Error("an Ed25519 private key is 32 bytes")
    h = hashlib.sha512(secret).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def public_key(secret: bytes) -> bytes:
    a, _ = _expand(secret)
    return _compress(_mul(a, _G))


def sign(secret: bytes, msg: bytes) -> bytes:
    a, prefix = _expand(secret)
    A = _compress(_mul(a, _G))
    r = _h(prefix + msg) % L
    Rs = _compress(_mul(r, _G))
    k = _h(Rs + A + msg) % L
    return Rs + int.to_bytes((r + k * a) % L, 32, "little")


def verify(public: bytes, msg: bytes, signature: bytes) -> bool:
    if not isinstance(public, bytes) or not isinstance(signature, bytes) or len(public) != 32 or len(signature) != 64:
        return False
    A = _decompress(public)
    R = _decompress(signature[:32])
    if A is None or R is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= L:
        return False
    k = _h(signature[:32] + public + msg) % L
    return _eq(_mul(s, _G), _add(R, _mul(k, A)))


# ---- files ---------------------------------------------------------------------------------------------------- #
def _pem(text: str, label: str) -> bytes | None:
    m = re.search(rf"-----BEGIN {label}-----(.*?)-----END {label}-----", text, re.S)
    if not m:
        return None
    try:
        return base64.b64decode("".join(m.group(1).split()), validate=True)
    except (binascii.Error, ValueError):
        raise Ed25519Error(f"bad base64 in the {label} block") from None


def parse_public(data: bytes | str) -> bytes:
    text = data.decode("ascii", "replace") if isinstance(data, bytes) else data
    der = _pem(text, "PUBLIC KEY")
    if der is not None:
        if len(der) != 44 or not der.startswith(_SPKI):
            raise Ed25519Error("not an Ed25519 public key (SubjectPublicKeyInfo)")
        return der[12:]
    t = text.strip()
    if re.fullmatch(r"ed25519:[0-9a-f]{64}", t):
        return bytes.fromhex(t[8:])
    raise Ed25519Error("a public key is PEM (openssl pkey -pubout) or ed25519:<64 lowercase hex>")


def parse_private(data: bytes | str) -> bytes:
    text = data.decode("ascii", "replace") if isinstance(data, bytes) else data
    der = _pem(text, "PRIVATE KEY")
    if der is None or len(der) != 48 or not der.startswith(_PKCS8):
        raise Ed25519Error("not an Ed25519 private key (PEM PKCS#8, as openssl genpkey -algorithm ed25519 writes)")
    return der[16:]


def private_pem(secret: bytes) -> str:
    b = base64.b64encode(_PKCS8 + secret).decode()
    return f"-----BEGIN PRIVATE KEY-----\n{b}\n-----END PRIVATE KEY-----\n"


def public_pem(public: bytes) -> str:
    b = base64.b64encode(_SPKI + public).decode()
    return f"-----BEGIN PUBLIC KEY-----\n{b}\n-----END PUBLIC KEY-----\n"


def key_id(public: bytes) -> str:
    return "ed25519:" + public.hex()


def parse_signature(data: bytes) -> bytes:
    if len(data) == 64:
        return data
    t = data.strip()
    if re.fullmatch(rb"[0-9a-fA-F]{128}", t):
        return bytes.fromhex(t.decode())
    raise Ed25519Error("a signature is 64 raw bytes or 128 hex characters")
