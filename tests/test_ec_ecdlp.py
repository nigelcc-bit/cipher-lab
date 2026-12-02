import math
import random

import pytest

from cipherlab.ec import ecdlp
from cipherlab.ec.curve import Point, add, jacobian_scalar_mult, neg
from cipherlab.ec.toycurves import make_prime_order_curve, make_smooth_order_curve


@pytest.fixture(scope="module")
def curves():
    rng = random.Random(400)
    return {bits: make_prime_order_curve(bits, rng) for bits in (16, 20, 24)}


def test_lean_group_law_matches_ec_curve(curves):
    rng = random.Random(1)
    for c in curves.values():
        lean_add, lean_neg = ecdlp._ops(c)
        G = c.generator
        pts = [jacobian_scalar_mult(rng.randrange(c.n), G) for _ in range(30)] + [c.infinity]
        for P in pts:
            assert lean_neg(ecdlp._raw(P)) == ecdlp._raw(neg(P))
            for Q in pts[:10] + [P, neg(P)]:
                assert lean_add(ecdlp._raw(P), ecdlp._raw(Q)) == ecdlp._raw(add(P, Q))


@pytest.mark.parametrize("bits", [16, 20, 24])
def test_all_attacks_agree(curves, bits):
    c = curves[bits]
    G, n = c.generator, c.n
    rng = random.Random(bits)
    for _ in range(4):
        d = rng.randrange(n)
        Q = jacobian_scalar_mult(d, G)
        results = {
            "bsgs": ecdlp.bsgs(G, Q, n),
            "rho": ecdlp.pollard_rho(G, Q, n, rng),
            "rho_negation": ecdlp.pollard_rho_negation(G, Q, n, rng),
            "pohlig_hellman": ecdlp.pohlig_hellman(G, Q, {n: 1}),
        }
        if bits <= 20:
            results["brute"] = ecdlp.brute_force(G, Q, n)
        for name, (got, work, _) in results.items():
            assert got == d, name
            assert work >= 0
    for d in (0, 1, n - 1):
        Q = jacobian_scalar_mult(d, G)
        assert ecdlp.bsgs(G, Q, n)[0] == d
        assert ecdlp.pollard_rho(G, Q, n, rng)[0] == d
        assert ecdlp.pollard_rho_negation(G, Q, n, rng)[0] == d


def test_bsgs_table_size_and_brute_work(curves):
    c = curves[16]
    G, n = c.generator, c.n
    d = 1234 % n
    Q = jacobian_scalar_mult(d, G)
    _, _, table = ecdlp.bsgs(G, Q, n)
    assert table == math.isqrt(n - 1) + 1
    assert ecdlp.brute_force(G, Q, n)[1] == d


def test_rho_stats(curves):
    c = curves[24]
    G, n = c.generator, c.n
    rng = random.Random(7)
    Q = jacobian_scalar_mult(rng.randrange(n), G)
    st = {}
    _, work, restarts = ecdlp.pollard_rho(G, Q, n, rng, stats=st, measure_rho_length=True)
    assert restarts > 0 or st["brent_steps"] == work
    assert 0 < st["rho_length"] <= st["brent_steps"] and st["cycle_length"] >= 1
    st2 = {}
    ecdlp.pollard_rho_negation(G, Q, n, rng, stats=st2)
    assert st2["fruitless_2"] >= 0 and st2["steps"] > 0


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_pohlig_hellman_smooth(seed):
    rng = random.Random(seed)
    c, f = make_smooth_order_curve(40, 1 << 12, rng)
    G = c.generator
    for _ in range(5):
        d = rng.randrange(c.n)
        Q = jacobian_scalar_mult(d, G)
        got, work, parts = ecdlp.pohlig_hellman(G, Q, f)
        assert got == d
        assert [(q, e) for q, e, _, _ in parts] == sorted(f.items())


def test_scalar_mult_unchecked_matches_on_valid_points(curves):
    c = curves[20]
    rng = random.Random(9)
    for _ in range(10):
        k = rng.randrange(c.n)
        assert ecdlp.scalar_mult_unchecked(k, c.G, c) == ecdlp._raw(jacobian_scalar_mult(k, c.generator))


def test_point_constructor_still_rejects(curves):
    c = curves[16]
    with pytest.raises(ValueError):
        Point(c, c.G[0], (c.G[1] + 1) % c.p)
