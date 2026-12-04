"""Bitcoin's supply schedule, exactly as Bitcoin Core computes it.

GetBlockSubsidy (src/validation.cpp, commit 2f3f6397bb92beccaccce16742f0574d1617fb3e):

    halvings = nHeight / nSubsidyHalvingInterval      (210,000 on mainnet)
    if halvings >= 64: return 0
    nSubsidy = 50 * COIN;  nSubsidy >>= halvings

The right shift rounds down at every halving, so the cap is a little under
21 million BTC: 2,099,999,997,690,000 satoshis. The subsidy reaches zero at
the 33rd halving (50 BTC = 5e9 satoshis is below 2^33).

Learning code only.
"""

from __future__ import annotations

COIN = 100_000_000
HALVING_INTERVAL = 210_000


def subsidy(height: int) -> int:
    """Block subsidy in satoshis at ``height`` (Core's integer right shift)."""
    if height < 0:
        raise ValueError("height must be non-negative")
    halvings = height // HALVING_INTERVAL
    if halvings >= 64:
        return 0
    return (50 * COIN) >> halvings


def issued_supply(height: int) -> int:
    """Total subsidy for blocks 0..height inclusive, in satoshis (genesis included).

    This is the schedule, not the spendable supply: the genesis output and two
    duplicate coinbases can never be spent, and some miners claimed less than
    the full subsidy.
    """
    if height < 0:
        return 0
    total = 0
    blocks_left = height + 1
    era = 0
    while blocks_left > 0 and era < 64:
        n = min(blocks_left, HALVING_INTERVAL)
        total += n * ((50 * COIN) >> era)
        blocks_left -= n
        era += 1
    return total


def max_supply() -> int:
    """The sum of every subsidy ever: issued_supply at a height past the last non-zero subsidy."""
    return issued_supply(64 * HALVING_INTERVAL)
