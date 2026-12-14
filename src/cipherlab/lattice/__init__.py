"""Lab 10: biased-nonce lattice recovery (the hidden number problem).

Submodules: ``lll`` (exact LLL, Fraction and integer versions), ``hnp``
(the HNP lattice and key recovery, checked against a held-out signature),
``oracle`` (biased and RFC 6979 toy signers) and ``costs``.

TOY KEYS ONLY: every key, nonce and signature is generated inside the lab;
nothing here reads a real key, signature, address or blockchain data. The
point is defensive: it shows why RFC 6979 deterministic nonces are mandatory.
Learning code only, not constant-time.
"""

from . import costs, hnp, lll, oracle

__all__ = ["costs", "hnp", "lll", "oracle"]
