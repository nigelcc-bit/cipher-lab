"""Lab 8: post-quantum signatures.

Submodules: ``ots`` (Lamport and WOTS+-style one-time signatures, with hash
counting), ``merkle_sig`` (XMSS-style stateful Merkle signatures), ``lwe``
(toy Regev-style bit encryption), ``migration`` (Bitcoin block-space model)
and ``costs`` (reusable size and cost formulas, ``PQ_SIZES``).

Learning code only. Hash-based one-time keys break if reused; never use any
of this to protect real funds.
"""

from . import costs, lwe, merkle_sig, migration, ots

__all__ = ["costs", "lwe", "merkle_sig", "migration", "ots"]
