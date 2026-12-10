import itertools

import numpy as np
import pytest

from cipherlab.markets.amm import (
    Order,
    Pool,
    SealedOrder,
    _run,
    amm_out,
    attacker_plan,
    batch_clear,
    sandwich,
)


def test_amm_checks():
    assert amm_out(1000, 1000, 100, 0) == pytest.approx(90.909, abs=5e-4)
    assert amm_out(1000, 1000, 100, 0.003) == pytest.approx(90.661, abs=5e-4)


def test_sandwich_respects_limit_and_beats_grid():
    pool = Pool(1000, 1000, 0.003)
    alone = amm_out(1000, 1000, 20, 0.003)
    r = sandwich(pool, 20, alone * 0.98, 10_000)
    assert r.victim_out >= alone * 0.98 - 1e-9 and r.profit > 0
    grid = [a for a in np.linspace(0, 1000, 20001) if _run(pool, a, 20)[1] >= alone * 0.98]
    assert r.profit >= max(_run(pool, a, 20)[0] for a in grid) - 1e-9
    assert pool.x == 1000  # the search does not touch the real pool


def test_lesson_sandwich_profit_falls_with_tighter_slippage():
    """Stopped by setting a tight slippage limit (and, fully, by batch clearing or private submission)."""
    pool = Pool(1000, 1000, 0.003)
    alone = amm_out(1000, 1000, 20, 0.003)
    profits = [sandwich(pool, 20, alone * (1 - s), 10_000).profit for s in (0.05, 0.02, 0.01, 0.005)]
    assert profits == sorted(profits, reverse=True) and profits[0] > 0
    assert sandwich(pool, 20, alone, 10_000).profit == 0  # zero tolerance: nothing to take


def test_lesson_batch_clearing_removes_the_sandwich():
    """Stopped by uniform-price batch clearing: order inside the batch no longer matters."""
    orders = [Order("victim", "x", 20), Order("attacker", "x", 50), Order("attacker", "y", 45), Order("other", "y", 7)]
    results = set()
    for perm in itertools.permutations(orders):
        p, out = batch_clear(Pool(1000, 1000, 0.0), list(perm))
        results.add((round(p, 12), tuple(sorted((k, round(a, 9), round(b, 9)) for k, (a, b) in out.items()))))
    assert len(results) == 1
    # At one price, a round trip earns nothing: valued at p, what the attacker gets equals what they paid (f = 0).
    p, out = batch_clear(Pool(1000, 1000, 0.0), orders)
    got_x, got_y = out["attacker"]
    assert got_x + got_y / p == pytest.approx(50 + 45 / p, rel=1e-12)
    # The same orders in sequence (attacker first) let the attacker profit.
    seq = Pool(1000, 1000, 0.0)
    y_got = seq.swap_x(50)
    seq.swap_x(20)
    assert seq.swap_y(y_got) > 50


def test_batch_single_order_matches_amm():
    pool = Pool(1000, 1000, 0.003)
    _p, out = batch_clear(pool, [Order("v", "x", 100)])
    assert out["v"][1] == pytest.approx(amm_out(1000, 1000, 100, 0.003))
    assert pool.x * pool.y >= 1000 * 1000 - 1e-6


def test_lesson_private_submission_hides_the_target():
    """Stopped by private (sealed, commit-reveal) submission: there is nothing in the mempool to sandwich."""
    pool = Pool(1000, 1000, 0.003)
    victim = Order("victim", "x", 20)
    assert attacker_plan(pool, [victim], 0.02, 10_000).attacked
    sealed, _salt = SealedOrder.seal(victim)
    assert attacker_plan(pool, [sealed], 0.02, 10_000) is None
