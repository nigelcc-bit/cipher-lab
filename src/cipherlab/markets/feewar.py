"""The on-spend fee war: a quantum thief against a watching victim. A model.

Setting (Labs 5 and 6): the victim broadcasts a spend of a UTXO worth V,
exposing its public key. A quantum attacker needs ``attacker_delay`` seconds
(Lab 6: about 8.75 or 11.25 minutes primed) to derive the private key, then
broadcasts a conflicting spend to themselves with a higher fee, replacing the
victim's transaction (replace-by-fee). Blocks arrive as a Poisson process with
mean 600 s (Lab 5).

- If a block arrives before the attacker is ready, the victim's transaction
  confirms: the victim keeps V (minus their small fee). Probability
  exp(-T / 600), Lab 5's ``on_spend_success`` with k = 1, is the chance the
  attacker gets to try at all.
- If the victim is offline (probability 1 - ``victim_online_prob``) or the
  next block arrives within ``victim_response_time`` of the attack, the
  attacker's transaction confirms: they keep V minus their fee.
- Otherwise the victim responds by replacing again with a transaction that
  pays the whole of V as fee: better the miner than the thief. The attacker
  could only outbid that by paying more than V, so they stop, and the miner
  takes V. The victim jumps straight to V, its best response; step-by-step
  escalation, and the attacker's own reaction time, are not modelled.

Expected attacker profit as a share of V (``expected_profit_share``):

    exp(-T/m) x (1 - attacker_fee) x [(1 - p) + p (1 - exp(-r/m))]

Fees: the victim's first transaction pays ``victim_fee`` x V and the
attacker's ``attacker_fee`` x V; both are assumptions. Network propagation is
ignored.

Learning code and simulations only.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

import numpy as np

from cipherlab.btc.timing import TARGET_SPACING, on_spend_success

VICTIM_FEE = 0.0001
ATTACKER_FEE = 0.001


@dataclass
class FeeWar:
    winner: str  # "victim", "attacker" or "miner"
    fees: float  # paid to the miner
    attacker_profit: float


def fee_war(V: float, attacker_delay: float, victim_response_time: float, victim_online_prob: float,
            rng: np.random.Generator, mean_block: float = TARGET_SPACING,
            victim_fee: float = VICTIM_FEE, attacker_fee: float = ATTACKER_FEE) -> FeeWar:
    t_block = rng.exponential(mean_block)
    if t_block < attacker_delay:
        return FeeWar("victim", victim_fee * V, 0.0)
    online = rng.random() < victim_online_prob
    if not online or t_block - attacker_delay < victim_response_time:
        return FeeWar("attacker", attacker_fee * V, V * (1 - attacker_fee))
    return FeeWar("miner", V, 0.0)


def fee_war_batch(rng: np.random.Generator, trials: int, attacker_delay: float, victim_response_time: float,
                  victim_online_prob: float, mean_block: float = TARGET_SPACING,
                  attacker_fee: float = ATTACKER_FEE) -> dict[str, np.ndarray]:
    """Vectorised ``fee_war`` with V = 1: per-trial outcome masks and attacker profit."""
    t = rng.exponential(mean_block, trials)
    online = rng.random(trials) < victim_online_prob
    victim = t < attacker_delay
    attacker = ~victim & (~online | (t - attacker_delay < victim_response_time))
    miner = ~victim & ~attacker
    return {"victim": victim, "attacker": attacker, "miner": miner,
            "profit": np.where(attacker, 1 - attacker_fee, 0.0)}


def expected_profit_share(attacker_delay: float, victim_response_time: float, victim_online_prob: float,
                          mean_block: float = TARGET_SPACING, attacker_fee: float = ATTACKER_FEE) -> float:
    chance = on_spend_success(attacker_delay, mean_block)
    p = victim_online_prob
    return chance * (1 - attacker_fee) * ((1 - p) + p * (1 - math.exp(-victim_response_time / mean_block)))


def expected_miner_share(attacker_delay: float, victim_response_time: float, victim_online_prob: float,
                         mean_block: float = TARGET_SPACING) -> float:
    return on_spend_success(attacker_delay, mean_block) * victim_online_prob * math.exp(-victim_response_time / mean_block)
