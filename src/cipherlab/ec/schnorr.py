"""Schnorr signatures for secp256k1, as specified in BIP-340.

https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki

- Tagged hashes: hash_tag(x) = SHA256(SHA256(tag) || SHA256(tag) || x). The
  tag separates uses of SHA-256 so a hash from one protocol can't be replayed
  in another; the same idea as the length-prefixed tag in Lab 1's commitments.
- x-only public keys: 32 bytes, the x-coordinate of the point with even y.
- Signature: 64 bytes, bytes(R) || bytes(s), with s G = R + e P and
  e = hash_BIP0340/challenge(bytes(R) || bytes(P) || m).

Checked against the official BIP-340 test vectors in tests/test_ec_schnorr.py.

Learning code only. Not constant-time.
"""

from __future__ import annotations

import hashlib

from .curve import SECP256K1, Point, add, jacobian_scalar_mult, neg
from .keys import lift_x

C = SECP256K1
P_FIELD, N = C.p, C.n


def tagged_hash(tag: str, msg: bytes) -> bytes:
    t = hashlib.sha256(tag.encode("utf-8")).digest()
    return hashlib.sha256(t + t + msg).digest()


def _bytes(x: int) -> bytes:
    return x.to_bytes(32, "big")


def _int(b: bytes) -> int:
    return int.from_bytes(b, "big")


def _has_even_y(P: Point) -> bool:
    return P.y % 2 == 0


def _lift_x(x: int) -> Point | None:
    """BIP-340 lift_x: the point with this x and even y, or None."""
    if x >= P_FIELD:
        return None
    try:
        return lift_x(x, C, odd=False)
    except ValueError:
        return None


def _secret_int(sk) -> int:
    d = _int(sk) if isinstance(sk, (bytes, bytearray)) else int(sk)
    if not 1 <= d < N:
        raise ValueError("secret key must be in [1, n-1]")
    return d


def pubkey(sk) -> bytes:
    """32-byte x-only public key for secret key ``sk`` (32 bytes or an int)."""
    return _bytes(jacobian_scalar_mult(_secret_int(sk), C.generator).x)


def sign(d, msg: bytes, aux_rand: bytes) -> bytes:
    """BIP-340 default signing. ``d`` is the secret key (32 bytes or int), ``aux_rand`` 32 bytes."""
    if len(aux_rand) != 32:
        raise ValueError("aux_rand must be 32 bytes")
    d0 = _secret_int(d)
    P = jacobian_scalar_mult(d0, C.generator)
    d = d0 if _has_even_y(P) else N - d0
    t = bytes(a ^ b for a, b in zip(_bytes(d), tagged_hash("BIP0340/aux", aux_rand)))
    k0 = _int(tagged_hash("BIP0340/nonce", t + _bytes(P.x) + msg)) % N
    if k0 == 0:
        raise ValueError("nonce is zero")
    R = jacobian_scalar_mult(k0, C.generator)
    k = k0 if _has_even_y(R) else N - k0
    e = _int(tagged_hash("BIP0340/challenge", _bytes(R.x) + _bytes(P.x) + msg)) % N
    sig = _bytes(R.x) + _bytes((k + e * d) % N)
    if not verify(_bytes(P.x), msg, sig):
        raise RuntimeError("produced an invalid signature")
    return sig


def verify(pubkey_x: bytes, msg: bytes, sig: bytes) -> bool:
    """BIP-340 verification."""
    if len(pubkey_x) != 32 or len(sig) != 64:
        return False
    P = _lift_x(_int(pubkey_x))
    if P is None:
        return False
    r, s = _int(sig[:32]), _int(sig[32:])
    if r >= P_FIELD or s >= N:
        return False
    e = _int(tagged_hash("BIP0340/challenge", sig[:32] + _bytes(P.x) + msg)) % N
    R = add(jacobian_scalar_mult(s, C.generator), neg(jacobian_scalar_mult(e, P)))
    if R.is_infinity or not _has_even_y(R) or R.x != r:
        return False
    return True
