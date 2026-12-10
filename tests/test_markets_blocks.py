import random

from cipherlab.markets.blocks import Tx, build_greedy, build_optimal


def random_mempool(rng, n, lo=100, hi=400):
    return [Tx(f"t{i}", rng.randint(lo, hi), rng.randint(100, 20_000)) for i in range(n)]


def test_greedy_at_most_optimal_and_within_limit():
    rng = random.Random(1)
    for _ in range(50):
        mp = random_mempool(rng, 25, 100, 1500)
        cap = 4000
        g, o = build_greedy(mp, cap), build_optimal(mp, cap)
        assert g.vsize <= cap and o.vsize <= cap
        assert g.fee <= o.fee


def test_optimal_matches_brute_force_small():
    rng = random.Random(2)
    from itertools import combinations
    for _ in range(20):
        mp = random_mempool(rng, 9, 100, 900)
        cap = 1500
        brute = max(sum(t.fee for t in c) for r in range(10) for c in combinations(mp, r)
                    if sum(t.vsize for t in c) <= cap)
        assert build_optimal(mp, cap).fee == brute


def test_cpfp_package_included_in_order():
    parent = Tx("parent", 200, 200)  # 1 sat/vB: would never make it alone
    child = Tx("child", 200, 20_000, parent="parent")  # 100 sat/vB
    others = [Tx(f"o{i}", 200, 2_000) for i in range(5)]  # 10 sat/vB
    mp = others + [child, parent]
    block = build_greedy(mp, 1000)
    ids = [t.id for t in block.txs]
    assert ids[:2] == ["parent", "child"]  # package rate 50.5 sat/vB beats 10
    assert block.vsize <= 1000
    # Without package scoring the child is skipped (its parent is not in the block) and so is the parent.
    plain = [t.id for t in build_greedy(mp, 1000, packages=False).txs]
    assert "child" not in plain and "parent" not in plain


def test_children_never_precede_parents():
    rng = random.Random(3)
    for _ in range(30):
        mp = random_mempool(rng, 12, 100, 600)
        mp = [Tx(t.id, t.vsize, t.fee, parent=(f"t{i - 1}" if i % 3 == 2 else None)) for i, t in enumerate(mp)]
        for b in (build_greedy(mp, 2000), build_optimal(mp, 2000)):
            pos = {t.id: k for k, t in enumerate(b.txs)}
            assert b.vsize <= 2000
            for t in b.txs:
                if t.parent is not None:
                    assert t.parent in pos and pos[t.parent] < pos[t.id]
        assert build_greedy(mp, 2000).fee <= build_optimal(mp, 2000).fee
