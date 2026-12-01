"""ECDSA over secp256k1, with RFC 6979 deterministic nonces, low-S and DER.

Sign (private key d, message hash z as an integer, nonce k):
    R = kG,  r = x(R) mod n,  s = k^-1 (z + r d) mod n,  then low-S: if s > n/2, s = n - s.
Verify (public key Q):
    w = s^-1,  R' = (z w) G + (r w) Q,  accept iff x(R') mod n == r.

The nonce must be secret, unpredictable and never reused: two signatures with
one k reveal d (see tests/test_ec_ecdsa.py). When ``k`` is not given, it is
derived from d and z with RFC 6979 (HMAC-SHA256), so the same key and message
always give the same signature and no RNG is needed. The implementation is
cross-checked against the python-ecdsa package in the tests.

Learning code only. Not constant-time.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Iterator

from cipherlab.modmath.arith import modinv

from .curve import SECP256K1, Curve, Point, add, jacobian_scalar_mult, neg
from .keys import lift_x


def _int2octets(x: int, n: int) -> bytes:
    return x.to_bytes((n.bit_length() + 7) // 8, "big")


def rfc6979_nonces(d: int, z: int, curve: Curve = SECP256K1) -> Iterator[int]:
    """RFC 6979 section 3.2 candidate nonces k (HMAC-SHA256), in order.

    The hash input is taken as bits2octets(z) = int2octets(z mod n); for a
    256-bit hash and the 256-bit secp256k1 order, bits2int is the identity.
    """
    n = curve.n
    qlen = n.bit_length()
    if z.bit_length() > qlen:
        z >>= z.bit_length() - qlen
    x = _int2octets(d, n)
    h1 = _int2octets(z % n, n)
    V = b"\x01" * 32
    K = b"\x00" * 32
    K = hmac.new(K, V + b"\x00" + x + h1, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    K = hmac.new(K, V + b"\x01" + x + h1, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    while True:
        T = b""
        while len(T) * 8 < qlen:
            V = hmac.new(K, V, hashlib.sha256).digest()
            T += V
        k = int.from_bytes(T, "big") >> (len(T) * 8 - qlen)
        if 1 <= k < n:
            yield k
        K = hmac.new(K, V + b"\x00", hashlib.sha256).digest()
        V = hmac.new(K, V, hashlib.sha256).digest()


def sign(d: int, z: int, k: int | None = None, curve: Curve = SECP256K1, *, low_s: bool = True) -> tuple[int, int]:
    """Sign hash integer ``z`` with private key ``d``. Returns ``(r, s)`` with low-S by default.

    With ``k`` given, use it as the nonce (for lessons only); otherwise RFC 6979.
    """
    n = curve.n
    if not 1 <= d < n:
        raise ValueError("private key out of range")
    nonces = iter([k]) if k is not None else rfc6979_nonces(d, z, curve)
    for kk in nonces:
        R = jacobian_scalar_mult(kk, curve.generator)
        r = R.x % n
        if r == 0:
            continue
        s = modinv(kk, n) * (z + r * d) % n
        if s == 0:
            continue
        if low_s and s > n // 2:
            s = n - s
        return r, s
    raise ValueError("the given nonce gives r = 0 or s = 0")


def verify(Q: Point, z: int, sig: tuple[int, int], *, require_low_s: bool = False) -> bool:
    """Plain ECDSA verification. With ``require_low_s=True`` also reject s > n/2 (Bitcoin's rule)."""
    curve = Q.curve
    n = curve.n
    r, s = sig
    if not (1 <= r < n and 1 <= s < n):
        return False
    if require_low_s and s > n // 2:
        return False
    if Q.is_infinity:
        return False
    w = modinv(s, n)
    R = add(jacobian_scalar_mult(z * w % n, curve.generator), jacobian_scalar_mult(r * w % n, Q))
    return not R.is_infinity and R.x % n == r


# ---------- DER ----------


def _der_int(x: int) -> bytes:
    body = x.to_bytes(max(1, (x.bit_length() + 7) // 8), "big")
    if body[0] & 0x80:
        body = b"\x00" + body
    return b"\x02" + bytes([len(body)]) + body


def encode_der(sig: tuple[int, int]) -> bytes:
    """DER: 0x30 len 0x02 len(r) r 0x02 len(s) s, each integer minimal and non-negative."""
    r, s = sig
    if r < 1 or s < 1:
        raise ValueError("r and s must be positive")
    body = _der_int(r) + _der_int(s)
    return b"\x30" + bytes([len(body)]) + body


def _parse_der_int(data: bytes, i: int) -> tuple[int, int]:
    if i + 2 > len(data) or data[i] != 0x02:
        raise ValueError("expected INTEGER")
    ln = data[i + 1]
    body = data[i + 2 : i + 2 + ln]
    if ln == 0 or len(body) != ln:
        raise ValueError("bad INTEGER length")
    if body[0] & 0x80:
        raise ValueError("negative INTEGER")
    if ln > 1 and body[0] == 0 and not body[1] & 0x80:
        raise ValueError("non-minimal INTEGER")
    return int.from_bytes(body, "big"), i + 2 + ln


def decode_der(data: bytes) -> tuple[int, int]:
    """Strict DER decoding of (r, s): rejects bad tags, lengths, padding and trailing bytes."""
    if len(data) < 8 or data[0] != 0x30 or data[1] != len(data) - 2:
        raise ValueError("bad SEQUENCE header")
    r, i = _parse_der_int(data, 2)
    s, i = _parse_der_int(data, i)
    if i != len(data):
        raise ValueError("trailing bytes")
    return r, s


# ---------- public-key recovery ----------


def recover_public_keys(z: int, sig: tuple[int, int], curve: Curve = SECP256K1) -> list[Point]:
    """Every public key Q for which (r, s) is a valid signature on z (at most 4 on secp256k1).

    R had x-coordinate r + j*n for some j with r + j*n < p, and either y parity.
    From s R = z G + r Q:  Q = r^-1 (s R - z G).
    """
    r, s = sig
    n = curve.n
    if not (1 <= r < n and 1 <= s < n):
        return []
    out: list[Point] = []
    rinv = modinv(r, n)
    j = 0
    while r + j * n < curve.p:
        for odd in (False, True):
            try:
                R = lift_x(r + j * n, curve, odd=odd)
            except ValueError:
                continue
            Q = jacobian_scalar_mult(rinv, add(jacobian_scalar_mult(s, R), neg(jacobian_scalar_mult(z, curve.generator))))
            if not Q.is_infinity and Q not in out and verify(Q, z, sig):
                out.append(Q)
        j += 1
    return out
