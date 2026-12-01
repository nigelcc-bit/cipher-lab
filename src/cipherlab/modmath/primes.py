"""Primes: sieve, Miller-Rabin, strong liars, random prime search.

Learning code only. Default randomness is ``secrets.SystemRandom``; pass a
seeded ``random.Random`` only for reproducible experiments, never for keys.

Miller-Rabin with the default fixed bases (the first 12 primes, 2 to 37) is
**probabilistic, fixed bases**: it never calls a prime composite, but some
composites pass. ``tests/test_modmath_primes.py`` shows one, the 79-bit
318665857834031151167461 = 399165290221 x 798330580441, which passes all 12
bases. Below 10**6 the default test agrees with the sieve everywhere (tested).
For adversarial inputs, add random bases with ``rounds``.
"""

from __future__ import annotations

import math
import secrets
from typing import Protocol

FIXED_BASES: tuple[int, ...] = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)


class RandomBits(Protocol):
    """Anything with ``getrandbits`` and ``randrange``: random.Random or secrets.SystemRandom."""

    def getrandbits(self, k: int) -> int: ...
    def randrange(self, start: int, stop: int) -> int: ...


def sieve(n: int) -> list[int]:
    """All primes ``p <= n`` (sieve of Eratosthenes)."""
    if n < 2:
        return []
    is_p = bytearray([1]) * (n + 1)
    is_p[0] = is_p[1] = 0
    for i in range(2, math.isqrt(n) + 1):
        if is_p[i]:
            is_p[i * i :: i] = bytes(len(range(i * i, n + 1, i)))
    return [i for i in range(n + 1) if is_p[i]]


def miller_rabin_round(n: int, a: int) -> bool:
    """One Miller-Rabin round: True if odd ``n > 2`` passes for base ``a``.

    Write n - 1 = d * 2^s with d odd. n passes if a^d = 1, or a^(d*2^r) = -1
    for some 0 <= r < s (mod n). A prime always passes. A base where an odd
    composite passes is a "strong liar". Bases that are 0 mod n give no
    information and are treated as a pass.
    """
    if n < 3 or n % 2 == 0:
        raise ValueError("n must be odd and > 2")
    a %= n
    if a == 0:
        return True
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    x = pow(a, d, n)
    if x == 1 or x == n - 1:
        return True
    for _ in range(s - 1):
        x = x * x % n
        if x == n - 1:
            return True
    return False


def is_probable_prime(n: int, bases=None, rounds: int | None = None, rng: RandomBits | None = None) -> bool:
    """Miller-Rabin.

    - ``bases`` given: one round per base.
    - ``rounds`` given (and no ``bases``): that many random bases in [2, n-2],
      drawn from ``rng`` (default ``secrets.SystemRandom()``). An odd
      composite passes one random round with probability at most 1/4.
    - neither: the fixed bases 2..37 (probabilistic, fixed bases; see module doc).
    """
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0:
        return False
    if bases is None:
        if rounds is None:
            bases = FIXED_BASES
        else:
            rng = rng or secrets.SystemRandom()
            bases = [rng.randrange(2, n - 1) for _ in range(rounds)]
    return all(miller_rabin_round(n, a) for a in bases)


def strong_liars(n: int) -> list[int]:
    """Bases ``a`` in [1, n-1] for which odd composite ``n`` passes one Miller-Rabin round."""
    # Enumerating every base only makes sense for small n, so exact trial division is fine here.
    if n < 9 or n % 2 == 0 or _is_prime_small(n):
        raise ValueError("n must be an odd composite")
    return [a for a in range(1, n) if miller_rabin_round(n, a)]


def _is_prime_small(n: int) -> bool:
    return n >= 2 and all(n % p for p in range(2, math.isqrt(n) + 1))


_SMALL_PRIMES = sieve(1000)[1:]  # odd primes below 1000
_SMALL_PRODUCT = math.prod(_SMALL_PRIMES)


def random_prime(bits: int, rng: RandomBits | None = None) -> tuple[int, int]:
    """Random ``bits``-bit probable prime. Returns ``(prime, candidates_tried)``.

    Draw odd candidates with the top bit set until one passes Miller-Rabin
    (fixed bases). Every draw counts, including ones rejected cheaply by a
    gcd with the product of the odd primes below 1000 (a speed-up only).
    """
    if bits < 2:
        raise ValueError("bits must be >= 2")
    rng = rng or secrets.SystemRandom()
    tried = 0
    while True:
        c = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        tried += 1
        if c in _SMALL_PRIMES or c == 3:
            return c, tried
        if math.gcd(c, _SMALL_PRODUCT) != 1:
            continue
        if is_probable_prime(c):
            return c, tried
