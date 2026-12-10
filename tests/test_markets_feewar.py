import numpy as np
import pytest

from cipherlab.btc.timing import on_spend_success
from cipherlab.markets.feewar import (
    expected_miner_share,
    expected_profit_share,
    fee_war,
    fee_war_batch,
)


def test_single_war_outcomes():
    rng = np.random.default_rng(1)
    outcomes = {fee_war(1.0, 525, 10, 1.0, rng).winner for _ in range(2000)}
    assert outcomes == {"victim", "attacker", "miner"}
    w = fee_war(1.0, 1e9, 10, 1.0, rng)  # attacker never ready
    assert w.winner == "victim" and w.attacker_profit == 0


def test_offline_victim_reduces_to_on_spend_success():
    T = 525
    assert expected_profit_share(T, 30, 0.0) == pytest.approx(on_spend_success(T, 600) * 0.999)


def test_batch_matches_closed_form():
    rng = np.random.default_rng(2)
    for T, r, p in [(525, 30, 0.9), (675, 120, 0.5), (525, 5, 1.0)]:
        out = fee_war_batch(rng, 400_000, T, r, p)
        assert out["profit"].mean() == pytest.approx(expected_profit_share(T, r, p), abs=0.004)
        assert out["miner"].mean() == pytest.approx(expected_miner_share(T, r, p), abs=0.004)
        assert (out["victim"] ^ out["attacker"] ^ out["miner"]).all()


def test_watching_victim_collapses_profit():
    offline = expected_profit_share(525, 10, 0.0)
    watching = expected_profit_share(525, 10, 1.0)
    assert watching < 0.02 * offline
    assert expected_miner_share(525, 10, 1.0) > 0.4
