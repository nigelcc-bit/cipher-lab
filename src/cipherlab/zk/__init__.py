"""Lab 7: commitments and zero-knowledge.

Submodules: ``pedersen`` (C = mG + rH with a hashed H), ``schnorr_id``
(interactive proof, extractor, simulator), ``fiat_shamir`` (strong and weak
challenges, SHAKE256 test selection), ``shamir`` (secret sharing),
``reserves`` (Merkle sum tree for proof of liabilities) and ``costs``.

Learning code only. Not constant-time; never use with real secrets or funds.
"""

from . import costs, fiat_shamir, pedersen, reserves, schnorr_id, shamir

__all__ = ["costs", "fiat_shamir", "pedersen", "reserves", "schnorr_id", "shamir"]
