"""Reusable size and cost formulas for Lab 8 (for later studies).

Every standard size in ``PQ_SIZES`` carries the source it comes from. Sizes
are bytes. Figures that could not be verified are left as ``None``.
"""

from __future__ import annotations

from math import ceil, floor, log2

from .migration import migration_days, migration_tx_vbytes, migration_tx_weight

__all__ = [
    "PQ_SIZES",
    "lamport_forge_prob",
    "migration_days",
    "migration_tx_vbytes",
    "migration_tx_weight",
    "wots_len",
    "wots_sig_bytes",
    "xmss_sig_bytes",
]


def wots_len(n: int = 32, w: int = 16) -> int:
    """Number of WOTS chains: len1 = ceil(8n / log2 w), len2 = floor(log2(len1 (w-1)) / log2 w) + 1."""
    len1 = ceil(8 * n / log2(w))
    len2 = floor(log2(len1 * (w - 1)) / log2(w)) + 1
    return len1 + len2


def wots_sig_bytes(n: int = 32, w: int = 16) -> int:
    return wots_len(n, w) * n


def xmss_sig_bytes(h: int, n: int = 32, w: int = 16) -> int:
    """index (4) + randomness r (n) + WOTS signature + authentication path (h x n)."""
    return 4 + n + wots_sig_bytes(n, w) + h * n


def lamport_forge_prob(q: int, bits: int = 256) -> float:
    """Chance a fresh random digest is fully covered after q signatures with one Lamport key:
    each bit position's needed secret was revealed unless all q digests had the other bit."""
    return (1 - 2.0**-q) ** bits


PQ_SIZES = {
    "ML-DSA-44": {"pk": 1312, "sig": 2420, "source": "FIPS 204"},
    "ML-DSA-65": {"pk": 1952, "sig": 3309, "source": "FIPS 204"},
    "ML-DSA-87": {"pk": 2592, "sig": 4627, "source": "FIPS 204"},
    "SLH-DSA-SHA2-128s": {"pk": 32, "sig": 7856, "source": "FIPS 205"},
    "SLH-DSA-SHA2-128f": {"pk": 32, "sig": 17088, "source": "FIPS 205"},
    "Falcon (Algorand)": {"pk": None, "sig": 1280,
                          "source": "whitepaper text, about 1280 bytes; public key not verified, left out"},
    "ECDSA (Bitcoin)": {"pk": 33, "sig": (64, 73),
                        "source": "whitepaper; Lab 3 measured 70-71 byte DER without sighash"},
    "Schnorr (BIP-340)": {"pk": 32, "sig": 64, "source": "BIP-340, Lab 3"},
    "XMSS-SHA2_10_256": {"pk": None, "sig": 2500,
                         "source": "RFC 8391 layout 4 + 32 + 2144 + 320 (this lab's scheme matches the size)"},
}
