import random

import pytest

from cipherlab.markets import costs
from cipherlab.markets.blocks import Tx


def test_formulas():
    assert costs.backlog_slope(2000) == pytest.approx(2000 - 1_000_000 / 600)
    assert costs.eip1559_next(8_000, 30_000_000, 15_000_000) == 9_000
    assert costs.amm_out(1000, 1000, 100, 0) == pytest.approx(90.909, abs=5e-4)
    assert [round(costs.auction_revenue(n), 4) for n in (2, 5, 10)] == [0.3333, 0.6667, 0.8182]
    assert costs.sandwich_profit(1000, 1000, 20, 0.0) == 0
    assert costs.sandwich_profit(1000, 1000, 20, 0.02) > 0
    assert 0 < costs.fee_war_expected_profit(525, 30, 0.5) < costs.fee_war_expected_profit(525, 30, 0.0)


def test_greedy_efficiency_bounds():
    rng = random.Random(1)
    mp = [Tx(str(i), rng.randint(100, 400), rng.randint(100, 9000)) for i in range(40)]
    assert 0.9 < costs.greedy_efficiency(mp, 5000) <= 1.0
