import numpy as np

from cipherlab.markets.eip1559 import next_base_fee, simulate_demand

T = 15_000_000
B = 1_000_000_000  # 1 gwei, a multiple of 8


def test_full_block_raises_exactly_12_5_percent():
    assert next_base_fee(B, 2 * T, T) == B * 9 // 8 == 1_125_000_000


def test_empty_block_lowers_exactly_12_5_percent():
    assert next_base_fee(B, 0, T) == B * 7 // 8 == 875_000_000


def test_at_target_unchanged():
    assert next_base_fee(B, T, T) == B


def test_integer_rounding_matches_spec():
    # Floor division, in the spec's order: base * delta // target // 8.
    assert next_base_fee(1000, T + 1, T) == 1001  # delta rounds to 0, the spec's max(..., 1) makes it 1
    assert next_base_fee(1000, T - 1, T) == 1000  # rounds to 0 going down: no minimum
    assert next_base_fee(999, 0, T) == 999 - 999 // 8 == 875
    assert next_base_fee(7, 0, T) == 7  # 7 * T // T // 8 = 0
    assert next_base_fee(10**9 + 3, 2 * T, T) == 10**9 + 3 + (10**9 + 3) // 8


def test_change_never_exceeds_one_eighth():
    rng = np.random.default_rng(1)
    fees, used = simulate_demand(rng, [400] * 50 + [800] * 50 + [400] * 50, 19_600_000_000)
    ratios = fees[1:] / fees[:-1]
    assert ratios.max() <= 1.125 and ratios.min() >= 0.875
    assert used.max() <= 2 * T
