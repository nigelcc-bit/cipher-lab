"""Elliptic-curve arithmetic over F_p, short Weierstrass form y^2 = x^3 + a*x + b.

Two implementations of the group law:

- affine (x, y): each addition or doubling needs one modular inverse;
- Jacobian (X, Y, Z) with x = X/Z^2, y = Y/Z^3: no inverse until the end.

Both are checked to give identical results in tests/test_ec_curve.py.

Learning code only. Not constant-time: double-and-add does an extra addition
for every 1 bit of the scalar, so its timing leaks the secret.
"""

from __future__ import annotations

from dataclasses import dataclass

from cipherlab.modmath.arith import modinv


@dataclass(frozen=True)
class Curve:
    """y^2 = x^3 + a x + b over F_p, base point G = (Gx, Gy) of prime order n, cofactor h."""

    p: int
    a: int
    b: int
    n: int
    h: int
    G: tuple[int, int]
    name: str = ""

    def contains(self, x: int, y: int) -> bool:
        return 0 <= x < self.p and 0 <= y < self.p and (y * y - (x * x * x + self.a * x + self.b)) % self.p == 0

    @property
    def generator(self) -> Point:
        return Point(self, *self.G)

    @property
    def infinity(self) -> Point:
        return Point(self, None, None)

    def is_nonsingular(self) -> bool:
        return (4 * self.a**3 + 27 * self.b**2) % self.p != 0


class Point:
    """A point on ``curve``; ``Point(curve, None, None)`` is the point at infinity O.

    The constructor rejects coordinates that are not on the curve, so an
    invalid point can never enter the arithmetic (the first step of an
    invalid-curve attack).
    """

    __slots__ = ("curve", "x", "y")

    def __init__(self, curve: Curve, x: int | None, y: int | None):
        if (x is None) != (y is None):
            raise ValueError("both coordinates must be None for the point at infinity")
        if x is not None and not curve.contains(x, y):
            raise ValueError(f"point ({x}, {y}) is not on the curve {curve.name or ''}".rstrip())
        self.curve, self.x, self.y = curve, x, y

    @property
    def is_infinity(self) -> bool:
        return self.x is None

    def __eq__(self, other) -> bool:
        return isinstance(other, Point) and self.curve == other.curve and (self.x, self.y) == (other.x, other.y)

    def __hash__(self) -> int:
        return hash((self.x, self.y))

    def __repr__(self) -> str:
        return "Point(O)" if self.is_infinity else f"Point({self.x:#x}, {self.y:#x})"

    def __neg__(self) -> Point:
        return neg(self)

    def __add__(self, other: Point) -> Point:
        return add(self, other)

    def __sub__(self, other: Point) -> Point:
        return add(self, neg(other))

    def __rmul__(self, k: int) -> Point:
        return jacobian_scalar_mult(k, self)


# ---------- affine group law ----------


def neg(P: Point) -> Point:
    if P.is_infinity:
        return P
    return Point(P.curve, P.x, (-P.y) % P.curve.p)


def double(P: Point) -> Point:
    """2P. The tangent at P meets the curve once more; reflect that point in the x-axis."""
    if P.is_infinity or P.y == 0:
        return P.curve.infinity
    c = P.curve
    lam = (3 * P.x * P.x + c.a) * modinv(2 * P.y, c.p) % c.p
    x3 = (lam * lam - 2 * P.x) % c.p
    return Point(c, x3, (lam * (P.x - x3) - P.y) % c.p)


def add(P: Point, Q: Point) -> Point:
    """P + Q. The line through P and Q meets the curve once more; reflect that point."""
    if P.curve != Q.curve:
        raise ValueError("points are on different curves")
    if P.is_infinity:
        return Q
    if Q.is_infinity:
        return P
    c = P.curve
    if P.x == Q.x:
        if (P.y + Q.y) % c.p == 0:
            return c.infinity  # P + (-P) = O
        return double(P)
    lam = (Q.y - P.y) * modinv(Q.x - P.x, c.p) % c.p
    x3 = (lam * lam - P.x - Q.x) % c.p
    return Point(c, x3, (lam * (P.x - x3) - P.y) % c.p)


def scalar_mult(k: int, P: Point, *, count: bool = False):
    """kP by left-to-right double-and-add (affine).

    For each bit of k after the top one: double, then add P if the bit is 1.
    A k of L bits and Hamming weight w costs L-1 doublings and w-1 additions.
    With ``count=True`` return ``(kP, doublings, additions)``. Negative k uses -P.
    """
    if k < 0:
        k, P = -k, neg(P)
    doublings = additions = 0
    if k == 0 or P.is_infinity:
        R = P.curve.infinity
    else:
        R = P
        for bit in bin(k)[3:]:
            R = double(R)
            doublings += 1
            if bit == "1":
                R = add(R, P)
                additions += 1
    return (R, doublings, additions) if count else R


# ---------- Jacobian coordinates ----------
# (X, Y, Z) represents the affine point (X/Z^2, Y/Z^3); Z = 0 is the point at infinity.


def _jac_double(c: Curve, X: int, Y: int, Z: int) -> tuple[int, int, int]:
    p = c.p
    if Z == 0 or Y == 0:
        return 1, 1, 0
    Y2 = Y * Y % p
    S = 4 * X * Y2 % p
    M = (3 * X * X + c.a * pow(Z, 4, p)) % p
    X3 = (M * M - 2 * S) % p
    Y3 = (M * (S - X3) - 8 * Y2 * Y2) % p
    Z3 = 2 * Y * Z % p
    return X3, Y3, Z3


def _jac_add(c: Curve, X1: int, Y1: int, Z1: int, X2: int, Y2: int, Z2: int) -> tuple[int, int, int]:
    p = c.p
    if Z1 == 0:
        return X2, Y2, Z2
    if Z2 == 0:
        return X1, Y1, Z1
    Z1s, Z2s = Z1 * Z1 % p, Z2 * Z2 % p
    U1, U2 = X1 * Z2s % p, X2 * Z1s % p
    S1, S2 = Y1 * Z2s * Z2 % p, Y2 * Z1s * Z1 % p
    if U1 == U2:
        if S1 != S2:
            return 1, 1, 0
        return _jac_double(c, X1, Y1, Z1)
    H = (U2 - U1) % p
    R = (S2 - S1) % p
    H2 = H * H % p
    H3 = H2 * H % p
    U1H2 = U1 * H2 % p
    X3 = (R * R - H3 - 2 * U1H2) % p
    Y3 = (R * (U1H2 - X3) - S1 * H3) % p
    Z3 = H * Z1 * Z2 % p
    return X3, Y3, Z3


def _to_affine(c: Curve, X: int, Y: int, Z: int) -> Point:
    if Z == 0:
        return c.infinity
    zi = modinv(Z, c.p)
    zi2 = zi * zi % c.p
    return Point(c, X * zi2 % c.p, Y * zi2 * zi % c.p)


def jacobian_scalar_mult(k: int, P: Point, *, count: bool = False):
    """kP by the same double-and-add, in Jacobian coordinates (one inverse at the end)."""
    if k < 0:
        k, P = -k, neg(P)
    c = P.curve
    doublings = additions = 0
    if k == 0 or P.is_infinity:
        R = c.infinity
    else:
        X, Y, Z = P.x, P.y, 1
        for bit in bin(k)[3:]:
            X, Y, Z = _jac_double(c, X, Y, Z)
            doublings += 1
            if bit == "1":
                X, Y, Z = _jac_add(c, X, Y, Z, P.x, P.y, 1)
                additions += 1
        R = _to_affine(c, X, Y, Z)
    return (R, doublings, additions) if count else R


def double_scalar_mult(u1: int, P: Point, u2: int, Q: Point) -> Point:
    """u1*P + u2*Q (Jacobian), as used by signature verification."""
    return add(jacobian_scalar_mult(u1, P), jacobian_scalar_mult(u2, Q))


# ---------- secp256k1 ----------
# SEC 2: Recommended Elliptic Curve Domain Parameters, version 2.0 (Certicom
# Research, 2010), section 2.4.1. The SEC 2 PDF could not be fetched from the
# session that built this lab; the hex values below were copied from BIP-340
# (https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki, "Specification"),
# which states them "as defined for secp256k1" in SEC 2. a = 0 and b = 7 are the
# curve equation y^2 = x^3 + 7 given there. Typo guards in tests/test_ec_curve.py:
# p == 2^256 - 2^32 - 977 and prime, n prime, G on the curve, n*G = O, the Hasse
# bound, and agreement with the python-ecdsa package's constants.
SECP256K1 = Curve(
    p=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
    a=0,
    b=7,
    n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
    h=1,
    G=(
        0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
        0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
    ),
    name="secp256k1",
)
