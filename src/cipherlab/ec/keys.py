"""Key generation and SEC1 point encoding for secp256k1.

SEC1 encodings:
- uncompressed: 0x04 || x (32 bytes) || y (32 bytes)   65 bytes
- compressed:   0x02 or 0x03 (y even / odd) || x       33 bytes

Decompression needs y = sqrt(x^3 + a x + b) mod p. For p = 3 mod 4 (true for
secp256k1) a square root of c is c^((p+1)/4) when c is a square.

Learning code only. ``keygen`` defaults to ``secrets``, but nothing here is
reviewed for real keys.
"""

from __future__ import annotations

import secrets

from .curve import SECP256K1, Curve, Point, jacobian_scalar_mult


def keygen(rng=None, curve: Curve = SECP256K1) -> tuple[int, Point]:
    """Private key d uniform in [1, n-1] and public key Q = dG.

    ``rng`` needs ``randrange``; default ``secrets.SystemRandom()``.
    """
    rng = rng or secrets.SystemRandom()
    d = rng.randrange(1, curve.n)
    return d, jacobian_scalar_mult(d, curve.generator)


def sqrt_mod_p(c: int, p: int) -> int:
    """A square root of c mod an odd prime p. Raises ValueError if c is not a square.

    For p = 3 mod 4 (secp256k1) it is c^((p+1)/4); otherwise Tonelli-Shanks
    (modmath.sqrt_mod, added in Lab 4 for toy curves).
    """
    if p % 4 != 3:
        from cipherlab.modmath.arith import sqrt_mod

        return sqrt_mod(c, p)
    y = pow(c, (p + 1) // 4, p)
    if y * y % p != c % p:
        raise ValueError("not a square mod p")
    return y


def lift_x(x: int, curve: Curve = SECP256K1, odd: bool = False) -> Point:
    """The point with this x and the requested y parity. Raises ValueError if x is not on the curve."""
    if not 0 <= x < curve.p:
        raise ValueError("x out of range")
    y = sqrt_mod_p((x**3 + curve.a * x + curve.b) % curve.p, curve.p)
    if (y % 2 == 1) != odd:
        y = curve.p - y
    return Point(curve, x, y)


def encode_point(P: Point, compressed: bool = True) -> bytes:
    if P.is_infinity:
        raise ValueError("cannot encode the point at infinity")
    size = (P.curve.p.bit_length() + 7) // 8
    x = P.x.to_bytes(size, "big")
    if compressed:
        return bytes([2 + (P.y & 1)]) + x
    return b"\x04" + x + P.y.to_bytes(size, "big")


def decode_point(data: bytes, curve: Curve = SECP256K1) -> Point:
    """Parse a SEC1 point. Rejects bad prefixes, wrong lengths and points not on the curve."""
    size = (curve.p.bit_length() + 7) // 8
    if len(data) == 1 + size and data[0] in (2, 3):
        return lift_x(int.from_bytes(data[1:], "big"), curve, odd=data[0] == 3)
    if len(data) == 1 + 2 * size and data[0] == 4:
        x = int.from_bytes(data[1 : 1 + size], "big")
        y = int.from_bytes(data[1 + size :], "big")
        return Point(curve, x, y)  # the constructor rejects off-curve points
    raise ValueError("not a SEC1 point encoding")
