"""Reusable market-layer formulas (for later studies), each checked in labs/09-markets/experiments.py.

Simulations and models only; not trading advice.
"""

from __future__ import annotations

from .amm import Pool, amm_out, sandwich
from .blocks import Tx, build_greedy, build_optimal
from .eip1559 import next_base_fee
from .feewar import expected_profit_share

__all__ = [
    "amm_out",
    "auction_revenue",
    "backlog_slope",
    "eip1559_next",
    "fee_war_expected_profit",
    "greedy_efficiency",
    "sandwich_profit",
]


def greedy_efficiency(mempool: list[Tx], block_vbytes: int) -> float:
    """Greedy block fee / optimal block fee (experiment 1: at least 0.99 when transactions are small
    next to the block; lower when they are large)."""
    opt = build_optimal(mempool, block_vbytes).fee
    return build_greedy(mempool, block_vbytes).fee / opt if opt else 1.0


def backlog_slope(arrival_vbps: float, block_vbytes: int = 1_000_000, mean_block_s: float = 600) -> float:
    """Backlog growth in vB/s under overload: arrivals minus capacity (experiment 3). Zero or less means no growth."""
    return arrival_vbps - block_vbytes / mean_block_s


def eip1559_next(base_fee: int, gas_used: int, target: int) -> int:
    """EIP-1559 base-fee update (experiment 4; at most +/-12.5% per block)."""
    return next_base_fee(base_fee, gas_used, target)


def sandwich_profit(x: float, y: float, victim_dx: float, slippage: float, f: float = 0.003,
                    budget: float = float("inf")) -> float:
    """Best sandwich profit (in x) against a victim with the given slippage tolerance (experiment 5)."""
    alone = amm_out(x, y, victim_dx, f)
    cap = budget if budget != float("inf") else 100 * x
    return sandwich(Pool(x, y, f), victim_dx, alone * (1 - slippage), cap).profit


def auction_revenue(n: int) -> float:
    """Expected revenue with n bidders, uniform [0, 1] values: (n - 1)/(n + 1) (experiment 6)."""
    return (n - 1) / (n + 1)


def fee_war_expected_profit(attacker_delay: float, victim_response_time: float, victim_online_prob: float,
                            mean_block: float = 600, attacker_fee: float = 0.001) -> float:
    """Attacker's expected share of V in the on-spend fee war model (experiment 7)."""
    return expected_profit_share(attacker_delay, victim_response_time, victim_online_prob, mean_block, attacker_fee)
