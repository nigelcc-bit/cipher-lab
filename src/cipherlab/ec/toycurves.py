"""Toy curves with secp256k1's shape: y^2 = x^3 + b (a = 0, j-invariant 0).

For a prime p = 1 (mod 3) the group orders of all these curves are known
without point counting. Write 4p = t^2 + 3v^2 (Cornacchia's algorithm). The
curves y^2 = x^3 + b fall into six classes (the sextic twists), with orders
p + 1 - T for T in {t, -t, (t+3v)/2, -(t+3v)/2, (t-3v)/2, -(t-3v)/2}.
tests/test_ec_toycurves.py checks this against brute-force point counts.

``order_of_curve`` tells which of the six orders a given b has by testing
N * P == O on random points. secp256k1 itself (b = 7) is one of these curves,
and the tests check that this method returns secp256k1's n.

Learning code only.
"""

from __future__ import annotations

import math
import random

from cipherlab.modmath.arith import sqrt_mod
from cipherlab.modmath.factor import factorize
from cipherlab.modmath.primes import is_probable_prime, random_prime

from .curve import Curve, Point, jacobian_scalar_mult


def cornacchia_j0(p: int) -> tuple[int, int]:
    """Solve 4p = t^2 + 3 v^2 with t, v > 0, for a prime p = 1 (mod 3).

    Cornacchia's algorithm for x^2 + 3 y^2 = 4p: take x0 = sqrt(-3) mod p with
    x0 odd, run Euclid on (2p, x0) until the remainder drops below 2 sqrt(p),
    and check that (4p - t^2) / 3 is a square.
    """
    if p % 3 != 1 or not is_probable_prime(p):
        raise ValueError("p must be a prime with p = 1 (mod 3)")
    x0 = sqrt_mod(-3 % p, p)
    if x0 % 2 == 0:
        x0 = p - x0
    a, b = 2 * p, x0
    limit = math.isqrt(4 * p)
    while b > limit:
        a, b = b, a % b
    rest = 4 * p - b * b
    if rest % 3:
        raise ArithmeticError("Cornacchia failed")
    v = math.isqrt(rest // 3)
    if 3 * v * v != rest:
        raise ArithmeticError("Cornacchia failed")
    return b, v


def j0_orders(p: int) -> list[int]:
    """The (up to six) distinct group orders of y^2 = x^3 + b over F_p, b != 0, p = 1 (mod 3)."""
    t, v = cornacchia_j0(p)
    traces = {t, -t, (t + 3 * v) // 2, -(t + 3 * v) // 2, (t - 3 * v) // 2, -(t - 3 * v) // 2}
    return sorted(p + 1 - T for T in traces)


def random_point(p: int, b: int, rng: random.Random, a: int = 0) -> tuple[int, int]:
    """A random affine point on y^2 = x^3 + a x + b over F_p (with y != 0)."""
    while True:
        x = rng.randrange(p)
        rhs = (x * x * x + a * x + b) % p
        if rhs == 0:
            continue
        try:
            y = sqrt_mod(rhs, p)
        except ValueError:
            continue
        return x, y if rng.random() < 0.5 else p - y


def _probe_curve(p: int, b: int, point: tuple[int, int]) -> Curve:
    """A Curve object used only to do arithmetic (n and h are placeholders)."""
    return Curve(p=p, a=0, b=b, n=1, h=1, G=point, name="probe")


def order_of_curve(p: int, b: int, rng: random.Random, *, max_points: int = 64) -> int:
    """Which of the j=0 orders y^2 = x^3 + b has: keep candidates N with N * P = O for random P."""
    candidates = j0_orders(p)
    curve = _probe_curve(p, b, random_point(p, b, rng))
    for _ in range(max_points):
        P = Point(curve, *random_point(p, b, rng))
        candidates = [N for N in candidates if jacobian_scalar_mult(N, P).is_infinity]
        if len(candidates) == 1:
            return candidates[0]
        if not candidates:
            raise ArithmeticError("no candidate order fits; is p = 1 mod 3 and b != 0?")
    raise ArithmeticError(f"could not single out the order among {candidates}")


def _random_j0_prime(bits: int, rng: random.Random) -> int:
    while True:
        p, _ = random_prime(bits, rng)
        if p % 3 == 1:
            return p


def make_prime_order_curve(bits: int, rng: random.Random) -> Curve:
    """A random curve y^2 = x^3 + b over a ``bits``-bit prime p = 1 (mod 3) with prime order n != p.

    Search p until one of its six j=0 orders is prime, then search b until the
    curve has that order, and take a random point as the generator (every
    point but O generates a group of prime order).
    """
    while True:
        p = _random_j0_prime(bits, rng)
        good = {N for N in j0_orders(p) if N != p and is_probable_prime(N)}
        if not good:
            continue
        for _ in range(200):
            b = rng.randrange(1, p)
            N = order_of_curve(p, b, rng)
            if N in good:
                G = random_point(p, b, rng)
                return Curve(p=p, a=0, b=b, n=N, h=1, G=G, name=f"toy-j0-{bits}")


def point_order(P: Point, N: int, factors: dict[int, int]) -> int:
    """Order of P given that N * P = O and N's factorization."""
    order = N
    for q, e in factors.items():
        for _ in range(e):
            if jacobian_scalar_mult(order // q, P).is_infinity:
                order //= q
            else:
                break
    return order


def curve_with_order(p: int, N: int, factors: dict[int, int], rng: random.Random, *, name: str = "toy-j0"):
    """A j=0 curve over F_p with group order N (one of ``j0_orders(p)``) and a generator of
    the largest order found among random points. Returns ``(curve, factors of curve.n)``."""
    for _ in range(500):
        b = rng.randrange(1, p)
        if order_of_curve(p, b, rng) == N:
            break
    else:
        raise ArithmeticError(f"no b found with order {N}")
    probe = _probe_curve(p, b, random_point(p, b, rng))
    best, best_pt = 0, None
    for _ in range(20):
        P = Point(probe, *random_point(p, b, rng))
        o = point_order(P, N, factors)
        if o > best:
            best, best_pt = o, P
        if best == N:
            break
    n_factors = {}
    rest = best
    for q in factors:
        while rest % q == 0:
            n_factors[q] = n_factors.get(q, 0) + 1
            rest //= q
    curve = Curve(p=p, a=0, b=b, n=best, h=N // best, G=(best_pt.x, best_pt.y), name=name)
    return curve, n_factors


def make_smooth_order_curve(bits: int, max_prime_factor: int, rng: random.Random, *, tries: int = 100_000):
    """A random j=0 curve whose generator's order has every prime factor <= ``max_prime_factor``.

    Returns ``(curve, factors)`` where ``curve.n`` is the order of ``curve.G``
    (with cofactor ``curve.h``) and ``factors`` is the factorization of ``curve.n``.
    This is what Pohlig-Hellman needs.
    """
    for _ in range(tries):
        p = _random_j0_prime(bits, rng)
        for N in sorted(set(j0_orders(p))):
            f, rest = factorize(N, rng, trial_bound=min(max_prime_factor, 1 << 20), rho_max_work=1 << 16)
            if not rest and max(f) <= max_prime_factor:
                return curve_with_order(p, N, f, rng, name=f"toy-j0-smooth-{bits}")
    raise ArithmeticError("no smooth-order curve found")
