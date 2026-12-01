import math
import random

import ecdsa as ref  # python-ecdsa: independent reference, tests only
import pytest

from cipherlab.ec.curve import (
    SECP256K1,
    Curve,
    Point,
    add,
    double,
    jacobian_scalar_mult,
    neg,
    scalar_mult,
)
from cipherlab.modmath.primes import is_probable_prime

C = SECP256K1
G = C.generator
O = C.infinity


# ---- typo guards ----

def test_secp256k1_typo_guards():
    assert C.p == 2**256 - 2**32 - 977 and is_probable_prime(C.p)
    assert is_probable_prime(C.n)
    assert C.contains(*C.G)
    assert scalar_mult(C.n, G).is_infinity
    assert jacobian_scalar_mult(C.n, G).is_infinity
    assert C.h == 1
    assert abs(C.n - (C.p + 1)) <= 2 * math.isqrt(C.p)  # Hasse bound
    assert C.p % 4 == 3


def test_secp256k1_matches_python_ecdsa():
    rc = ref.SECP256k1
    assert (rc.curve.p(), rc.curve.a(), rc.curve.b()) == (C.p, C.a, C.b)
    assert rc.order == C.n
    assert (rc.generator.x(), rc.generator.y()) == C.G


def test_known_multiples():
    assert f"{(2 * G).x:064x}" == "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
    assert f"{(3 * G).x:064x}" == "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
    assert double(G) == scalar_mult(2, G) == add(G, G)


# ---- group laws ----

def random_points(rng, k=20):
    return [jacobian_scalar_mult(rng.randrange(1, C.n), G) for _ in range(k)]


def test_group_laws():
    rng = random.Random(3)
    pts = random_points(rng, 12)
    for P, Q, R in zip(pts, pts[1:], pts[2:]):
        assert add(add(P, Q), R) == add(P, add(Q, R))
        assert add(P, Q) == add(Q, P)
        assert add(P, neg(P)) == O
        assert add(P, O) == P == add(O, P)
    for _ in range(10):
        a, b = rng.randrange(C.n), rng.randrange(C.n)
        assert (a + b) * G == add(a * G, b * G)
        assert (a * b) * G == a * (b * G)


def test_affine_and_jacobian_agree():
    rng = random.Random(4)
    for _ in range(25):
        k = rng.randrange(-C.n, 2 * C.n)
        P = jacobian_scalar_mult(rng.randrange(1, C.n), G)
        assert scalar_mult(k, P) == jacobian_scalar_mult(k, P)
    for k in (0, 1, 2, 3, C.n - 1, C.n, C.n + 1):
        assert scalar_mult(k, G) == jacobian_scalar_mult(k, G)


def test_scalar_mult_counts():
    k = 0b1011001
    R, d, a = scalar_mult(k, G, count=True)
    assert R == k * G and (d, a) == (6, 3)
    assert jacobian_scalar_mult(k, G, count=True)[1:] == (6, 3)


def test_point_rejects_off_curve():
    with pytest.raises(ValueError):
        Point(C, C.G[0], C.G[1] + 1)
    with pytest.raises(ValueError):
        Point(C, C.p, 0)
    with pytest.raises(ValueError):
        Point(C, 1, None)


# ---- toy curve, brute force ----

TOY = Curve(p=17, a=2, b=2, n=19, h=1, G=(5, 1), name="toy")


def test_toy_curve_brute_force():
    pts = [Point(TOY, x, y) for x in range(17) for y in range(17) if TOY.contains(x, y)]
    assert len(pts) + 1 == 19  # all points plus O; 19 is prime, so every point generates
    g = TOY.generator
    multiples = [scalar_mult(k, g) for k in range(19)]
    assert multiples[0].is_infinity and scalar_mult(19, g).is_infinity
    assert set(multiples[1:]) == set(pts)
    # Brute-force addition table: P + Q from the discrete logs matches the group law.
    for i in range(19):
        for j in range(19):
            assert add(multiples[i], multiples[j]) == multiples[(i + j) % 19]
            assert jacobian_scalar_mult(i, g) == multiples[i]
    assert abs(19 - (17 + 1)) <= 2 * math.isqrt(17)
