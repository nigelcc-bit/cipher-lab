"""Toy factoring: trial division, Fermat's method, Pollard's rho (Floyd).

Each function returns a factor and the work done, for the cost experiment.

Warning: these are generic or special-purpose attacks. Real RSA moduli are
attacked with the number field sieve, which is sub-exponential and far faster
at large sizes. Costs measured here must not be used to estimate real RSA
key strength.

Learning code only.
"""

from __future__ import annotations

import math
import random

from .primes import is_probable_prime


def trial_division(n: int, *, count: bool = True):
    """Smallest prime factor of ``n`` by trial division (2, then odd d up to sqrt(n)).

    Work = number of divisions tried. Returns ``(factor, work)`` (or just the
    factor with ``count=False``). For a prime ``n`` the factor is ``n`` itself.
    """
    if n < 2:
        raise ValueError("n must be >= 2")
    work = 1
    if n % 2 == 0:
        factor = 2
    else:
        factor = n
        limit = math.isqrt(n)
        d = 3
        while d <= limit:
            work += 1
            if n % d == 0:
                factor = d
                break
            d += 2
    return (factor, work) if count else factor


def fermat(n: int, max_iter: int = 1_000_000):
    """Fermat's method: find a, b with n = a^2 - b^2 = (a - b)(a + b).

    Start at a = ceil(sqrt(n)) and step a up until a^2 - n is a square. Fast
    when the two factors are close (|p - q| small). Returns ``(factor, iterations)``,
    or ``(None, max_iter)`` if no factor was found. ``n`` must be odd.
    """
    if n < 3 or n % 2 == 0:
        raise ValueError("n must be odd and > 2")
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for i in range(1, max_iter + 1):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            return a - b, i
        a += 1
    return None, max_iter


def pollard_rho(n: int, rng: random.Random, *, count: bool = True, max_work: int | None = None):
    """Pollard's rho with Floyd's cycle finding (tortoise and hare).

    Iterate f(x) = x^2 + c mod n. Modulo an unknown prime factor p the
    sequence cycles after about sqrt(p) steps; the tortoise x (one step) and
    hare y (two steps) meet modulo p, so gcd(|x - y|, n) reveals p. If the gcd
    is n itself, restart with a new c. Work = number of f evaluations
    (3 per iteration). Returns ``(factor, work)``; ``n`` must be composite.
    With ``max_work``, give up once that many f evaluations are spent and
    return ``(None, work)`` (or None), so large hard composites can be skipped.
    """
    if n < 4 or is_probable_prime(n):
        raise ValueError("n must be composite")
    if n % 2 == 0:
        return (2, 0) if count else 2
    work = 0
    while True:
        c = rng.randrange(1, n - 1)
        x = y = rng.randrange(2, n)
        d = 1
        while d == 1:
            if max_work is not None and work >= max_work:
                return (None, work) if count else None
            x = (x * x + c) % n
            y = (y * y + c) % n
            y = (y * y + c) % n
            work += 3
            d = math.gcd(abs(x - y), n)
        if d != n:
            return (d, work) if count else d


def factorize(n: int, rng: random.Random, *, trial_bound: int = 1 << 16, rho_max_work: int | None = None):
    """Factor ``n`` by trial division up to ``trial_bound``, then Pollard rho on what is left.

    Returns ``(factors, unfactored)``: ``factors`` maps each prime found to its
    exponent, and ``unfactored`` lists composite cofactors that rho could not
    split within ``rho_max_work`` f evaluations each (empty when fully factored).
    Primality of large cofactors uses Miller-Rabin with fixed bases (probable primes).
    """
    if n < 1:
        raise ValueError("n must be positive")
    factors: dict[int, int] = {}
    unfactored: list[int] = []
    d = 2
    while d <= trial_bound and d * d <= n:
        while n % d == 0:
            factors[d] = factors.get(d, 0) + 1
            n //= d
        d += 1 if d == 2 else 2
    stack = [n] if n > 1 else []
    while stack:
        m = stack.pop()
        if is_probable_prime(m):
            factors[m] = factors.get(m, 0) + 1
            continue
        f, _ = pollard_rho(m, rng, max_work=rho_max_work)
        if f is None:
            unfactored.append(m)
        else:
            stack += [f, m // f]
    return dict(sorted(factors.items())), sorted(unfactored)
