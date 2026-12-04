"""Pedersen commitments: C = m*G + r*H.

- Hiding is PERFECT: for any C and any message m', some r' gives the same C,
  so C says nothing about m, even to an unbounded attacker.
- Binding is COMPUTATIONAL: opening C to two messages means knowing
  t = log_G(H). Nobody may know t, so H is made by hashing ("nothing up my
  sleeve"): x = int(tagged_hash(HASH_TAG, b"")) mod p, then x + 1, x + 2, ...
  until x is the x-coordinate of a curve point (even y). Shor's algorithm
  would find t, so binding does not survive a large quantum computer.

This is the reverse of Lab 1's hash commitment, whose binding rests on hash
collisions (which survive quantum attack) and whose hiding is computational.

Learning code only. Not constant-time.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass

from cipherlab.ec.curve import SECP256K1, Curve, Point, jacobian_scalar_mult
from cipherlab.ec.keys import lift_x
from cipherlab.ec.schnorr import tagged_hash

HASH_TAG = "cipherlab/pedersen/H/v1"


def nothing_up_my_sleeve_generator(curve: Curve = SECP256K1, tag: str = HASH_TAG) -> Point:
    """H with no known discrete log: hash the tag to an x, step x up until it lies on the curve."""
    x = int.from_bytes(tagged_hash(tag, b""), "big") % curve.p
    while True:
        try:
            H = lift_x(x, curve, odd=False)
        except ValueError:
            x = (x + 1) % curve.p
            continue
        # On a curve with a cofactor, push H into the prime-order subgroup.
        if curve.h != 1:
            H = jacobian_scalar_mult(curve.h, H)
        if not H.is_infinity and H != curve.generator:
            return H
        x = (x + 1) % curve.p


@dataclass(frozen=True)
class PedersenParams:
    curve: Curve
    G: Point
    H: Point

    @classmethod
    def for_curve(cls, curve: Curve = SECP256K1, tag: str = HASH_TAG) -> PedersenParams:
        return cls(curve, curve.generator, nothing_up_my_sleeve_generator(curve, tag))


SECP256K1_PARAMS = PedersenParams.for_curve(SECP256K1)


def commit(m: int, r: int | None = None, params: PedersenParams = SECP256K1_PARAMS, rng=None) -> tuple[Point, int]:
    """C = m*G + r*H; a fresh uniform r (from ``rng`` or ``secrets``) if none is given. Returns (C, r)."""
    n = params.curve.n
    if r is None:
        r = (rng or secrets.SystemRandom()).randrange(n)
    C = jacobian_scalar_mult(m % n, params.G) + jacobian_scalar_mult(r % n, params.H)
    return C, r


def open_commitment(C: Point, m: int, r: int, params: PedersenParams = SECP256K1_PARAMS) -> bool:
    """True if (m, r) opens C."""
    return commit(m, r, params)[0] == C


open = open_commitment  # noqa: A001  (the task's name; ``open_commitment`` avoids shadowing the builtin)


def add(c1: Point, c2: Point) -> Point:
    """Homomorphism: commit(m1, r1) + commit(m2, r2) = commit(m1 + m2, r1 + r2)."""
    return c1 + c2


def trapdoor_open(m: int, r: int, m_new: int, t: int, n: int) -> int:
    """With t = log_G(H), the r' that opens commit(m, r) to m_new: r' = r + (m - m_new) / t mod n."""
    return (r + (m - m_new) * pow(t, -1, n)) % n
