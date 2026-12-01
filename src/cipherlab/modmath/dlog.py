"""Toy discrete logarithms: brute force and baby-step giant-step (BSGS).

Find x with g^x = h (mod p). ``order`` is the order of g (default p - 1).

Warning: these are generic attacks. Finite-field Diffie-Hellman is attacked
with the number field sieve, which is sub-exponential and far faster at large
sizes, so costs measured here must not be used to estimate real key strength.
(For elliptic curves, Lab 3/4, generic attacks like BSGS and rho are the best
known.)

Learning code only.
"""

from __future__ import annotations

import math

from .arith import modinv


def dlog_brute(g: int, h: int, p: int, *, count: bool = True, order: int | None = None):
    """Try x = 0, 1, 2, ... until g^x = h. Work = multiplications. Returns ``(x, work)``."""
    n = order or (p - 1)
    h %= p
    cur, work = 1, 0
    for x in range(n):
        if cur == h:
            return (x, work) if count else x
        cur = cur * g % p
        work += 1
    raise ValueError("h is not a power of g")


def dlog_bsgs(g: int, h: int, p: int, *, count: bool = True, order: int | None = None):
    """Baby-step giant-step.

    Let m = ceil(sqrt(order)). Baby steps: store g^j for j in [0, m) in a
    table. Giant steps: compare h * g^(-m*i) against the table for
    i = 0, 1, ...; a match at j gives x = i*m + j. Time and memory are both
    about sqrt(order). Work = multiplications (baby plus giant).

    Returns ``(x, work, table_entries)`` (or just x with ``count=False``).
    """
    n = order or (p - 1)
    m = math.isqrt(n - 1) + 1 if n > 1 else 1
    table: dict[int, int] = {}
    cur, work = 1, 0
    for j in range(m):
        table.setdefault(cur, j)
        cur = cur * g % p
        work += 1
    factor = modinv(pow(g, m, p), p)  # g^(-m)
    gamma = h % p
    for i in range(m + 1):
        j = table.get(gamma)
        if j is not None:
            x = (i * m + j) % n
            return (x, work, len(table)) if count else x
        gamma = gamma * factor % p
        work += 1
    raise ValueError("h is not a power of g")
