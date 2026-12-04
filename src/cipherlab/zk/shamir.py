"""Shamir secret sharing over a prime field: t points fix a polynomial of degree t - 1.

split: pick a random polynomial f of degree t - 1 with f(0) = secret, and give
share i the point (i, f(i)) for i = 1..n. combine: Lagrange interpolation at
0 from any t shares. Fewer than t shares are consistent with every possible
secret, each equally likely (perfect secrecy).

This is the idea behind threshold custody: no single key holder can move funds
alone, like an m-of-n multisig.

Learning code only.
"""

from __future__ import annotations

import secrets
from collections.abc import Sequence

from cipherlab.modmath.arith import modinv
from cipherlab.modmath.primes import is_probable_prime


def split(secret: int, t: int, n: int, p: int, rng=None) -> list[tuple[int, int]]:
    """n shares (x, f(x)) for x = 1..n of a random degree-(t-1) polynomial with f(0) = secret."""
    if not 1 <= t <= n < p:
        raise ValueError("need 1 <= t <= n < p")
    if not is_probable_prime(p):
        raise ValueError("p must be prime")
    if not 0 <= secret < p:
        raise ValueError("secret must be in [0, p)")
    rnd = rng or secrets.SystemRandom()
    coeffs = [secret] + [rnd.randrange(p) for _ in range(t - 1)]
    shares = []
    for x in range(1, n + 1):
        y = 0
        for a in reversed(coeffs):  # Horner
            y = (y * x + a) % p
        shares.append((x, y))
    return shares


def combine(shares: Sequence[tuple[int, int]], p: int) -> int:
    """f(0) by Lagrange interpolation: sum y_i * prod_{j != i} x_j / (x_j - x_i) mod p."""
    xs = [x % p for x, _ in shares]
    if len(set(xs)) != len(xs):
        raise ValueError("share x-coordinates must be distinct")
    secret = 0
    for i, (xi, yi) in enumerate(shares):
        num = den = 1
        for j, (xj, _) in enumerate(shares):
            if i != j:
                num = num * xj % p
                den = den * (xj - xi) % p
        secret = (secret + yi * num * modinv(den, p)) % p
    return secret
