import random

import numpy as np
import pytest

from cipherlab.ec.curve import SECP256K1, Point, jacobian_scalar_mult
from cipherlab.ec.toycurves import (
    cornacchia_j0,
    j0_orders,
    make_prime_order_curve,
    make_smooth_order_curve,
    order_of_curve,
    point_order,
)
from cipherlab.modmath.primes import is_probable_prime


def brute_force_counts(p: int) -> list[int]:
    """#E for y^2 = x^3 + b over F_p for every b in [1, p-1], by counting y for every x."""
    sq = np.zeros(p, dtype=np.int64)
    for y in range(p):
        sq[y * y % p] += 1  # number of y with y^2 = v
    x3 = (np.arange(p, dtype=np.int64) ** 3) % p
    return [1 + int(sq[(x3 + b) % p].sum()) for b in range(1, p)]


@pytest.mark.parametrize("p", [7, 13, 103, 1009, 10009, 19993])
def test_j0_orders_match_brute_force(p):
    assert p % 3 == 1 and is_probable_prime(p)
    t, v = cornacchia_j0(p)
    assert t * t + 3 * v * v == 4 * p
    assert set(j0_orders(p)) == set(brute_force_counts(p))


def test_order_of_curve_matches_brute_force():
    rng = random.Random(1)
    p = 1009
    counts = brute_force_counts(p)
    for b in rng.sample(range(1, p), 30):
        assert order_of_curve(p, b, rng) == counts[b - 1]


def test_secp256k1_cross_check():
    """Typo-free cross-check against Lab 3: b = 7 over secp256k1's p gives secp256k1's n."""
    rng = random.Random(2)
    assert SECP256K1.p % 3 == 1
    assert SECP256K1.n in j0_orders(SECP256K1.p)
    assert order_of_curve(SECP256K1.p, 7, rng) == SECP256K1.n


@pytest.mark.parametrize("bits", [16, 24, 32])
def test_prime_order_curve(bits):
    rng = random.Random(bits)
    c = make_prime_order_curve(bits, rng)
    assert c.p.bit_length() == bits and c.p % 3 == 1 and c.a == 0
    assert is_probable_prime(c.n) and c.n != c.p
    assert jacobian_scalar_mult(c.n, c.generator).is_infinity
    assert not jacobian_scalar_mult(1, c.generator).is_infinity


def test_smooth_order_curve():
    rng = random.Random(5)
    c, f = make_smooth_order_curve(32, 1 << 10, rng)
    assert max(f) <= 1 << 10
    n = 1
    for q, e in f.items():
        n *= q**e
    assert n == c.n and c.n * c.h in j0_orders(c.p)
    G = c.generator
    assert jacobian_scalar_mult(c.n, G).is_infinity
    assert point_order(G, c.n, f) == c.n
