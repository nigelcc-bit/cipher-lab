"""Lab 9: the market layer.

Submodules: ``blocks`` (greedy and optimal block building, CPFP packages),
``mempool`` (fee-auction simulator, simplified replace-by-fee), ``eip1559``
(base-fee rule), ``amm`` (constant-product pool, sandwiches, batch clearing),
``auctions`` (commit-reveal sealed bids, sniping), ``feewar`` (the on-spend
fee war model) and ``costs``.

Learning code and simulations only. Nothing here touches a real chain,
wallet or exchange, and nothing here is trading advice.
"""

from . import amm, auctions, blocks, costs, eip1559, feewar, mempool

__all__ = ["amm", "auctions", "blocks", "costs", "eip1559", "feewar", "mempool"]
