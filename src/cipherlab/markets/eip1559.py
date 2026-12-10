"""EIP-1559 base fee: a thermostat for block space.

From the EIP-1559 specification (ethereum/EIPs, EIPS/eip-1559.md, status
Final), constants ``ELASTICITY_MULTIPLIER = 2`` and
``BASE_FEE_MAX_CHANGE_DENOMINATOR = 8``; the gas target is
``gas_limit // ELASTICITY_MULTIPLIER``. The update, in integers:

- gas used == target: unchanged
- gas used > target: base_fee + max(base_fee * (used - target) // target // 8, 1)
- gas used < target: base_fee - base_fee * (target - used) // target // 8

so a full block (2x target) raises the fee by 1/8 = 12.5% and an empty block
lowers it by 12.5% (exactly, when base_fee is a multiple of 8). The spec's
fork-block special case (target = parent gas limit on the first block) is
left out.

``simulate_demand`` is a toy market: each block, a Poisson number of users
each wants ``tx_gas`` and pays if their value (exponential, mean ``value_mean``)
is at least the base fee; blocks hold at most 2x target. Users priced out
leave. Tips and miner ordering are ignored.

Learning code and simulations only.
"""

from __future__ import annotations

import numpy as np

ELASTICITY_MULTIPLIER = 2
BASE_FEE_MAX_CHANGE_DENOMINATOR = 8


def next_base_fee(base_fee: int, gas_used: int, gas_target: int) -> int:
    """The spec's base-fee rule for the child of a block with ``gas_used`` (all integers)."""
    if gas_used == gas_target:
        return base_fee
    if gas_used > gas_target:
        delta = base_fee * (gas_used - gas_target) // gas_target // BASE_FEE_MAX_CHANGE_DENOMINATOR
        return base_fee + max(delta, 1)
    delta = base_fee * (gas_target - gas_used) // gas_target // BASE_FEE_MAX_CHANGE_DENOMINATOR
    return base_fee - delta


def simulate_demand(rng: np.random.Generator, users_per_block: list[float], base_fee0: int,
                    gas_target: int = 15_000_000, tx_gas: int = 100_000, value_mean: float = 20e9):
    """Run one block per entry of ``users_per_block`` (mean users). Returns base fees and gas used per block."""
    limit = gas_target * ELASTICITY_MULTIPLIER
    max_txs = limit // tx_gas
    fees, used = [], []
    base = base_fee0
    for mean_users in users_per_block:
        n = rng.poisson(mean_users)
        values = rng.exponential(value_mean, n)
        willing = int((values >= base).sum())
        g = min(willing, max_txs) * tx_gas
        fees.append(base)
        used.append(g)
        base = next_base_fee(base, g, gas_target)
    return np.array(fees, dtype=np.int64), np.array(used, dtype=np.int64)
