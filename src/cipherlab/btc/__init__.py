"""Lab 5: Bitcoin mechanics.

Submodules: ``encoding`` (RIPEMD-160, hash160, hash256, Base58Check,
Bech32/Bech32m, SegWit addresses), ``address`` (P2PKH, P2SH, P2WPKH, P2WSH,
P2TR), ``scripts`` (Bitcoin Core's output types and the quantum-exposure
rules), ``block`` (headers, proof of work, the genesis block), ``supply``
(subsidy schedule) and ``timing`` (on-spend race and retarget model).

Learning code only. Never use it for real funds or keys.
"""

from . import address, block, encoding, scripts, supply, timing
from .scripts import classify, exposure, structural_exposure
from .supply import issued_supply, subsidy
from .timing import mean_block_time, on_spend_success

__all__ = [
    "address", "block", "encoding", "scripts", "supply", "timing",
    "classify", "exposure", "structural_exposure", "issued_supply", "subsidy",
    "mean_block_time", "on_spend_success",
]
