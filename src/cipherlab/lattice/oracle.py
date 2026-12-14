"""Signature oracles that generate this lab's own test data. Toy keys only.

Every private key, nonce and signature here is made inside the lab with a
fixed seed; nothing reads or processes a real key, signature, address or any
blockchain data. The biased signer exists only so the lab can show why a
biased nonce breaks ECDSA; the clean signer is Lab 3's RFC 6979 path, which
the attack cannot touch.

Biased modes (n is the group order, B = floor(n / 2^L), which is 2^(256 - L)
to within a factor 1 - 2^-127 on secp256k1; on toy curves, whose order is not
close to a power of two, measuring the bias against n keeps it exactly L bits):

- ``msb-zero``: k uniform in [1, B): the top L bits (of a number below n) are zero.
- ``lsb-zero``: k = 2^L x uniform: the bottom L bits are zero.
- ``small-range``: k uniform in [lo, lo + B) for a known lo = window x B:
  the top L bits equal a known pattern ``window`` (the "fixed-window" variant).

The biased signer uses ``low_s=False``. Bitcoin-style low-S normalisation
replaces s by n - s, which flips the implied nonce to n - k and hides the bias
in half the signatures; handling that is left out (a simplification).

Learning code only. Not constant-time.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from cipherlab.ec.curve import SECP256K1, Curve
from cipherlab.ec.ecdsa import sign


@dataclass(frozen=True)
class Sig:
    r: int
    s: int
    h: int  # message hash as an integer (the z of Lab 3)


def message_hash(i: int, tag: str = "cipherlab/lab10/toy-message") -> int:
    return int.from_bytes(hashlib.sha256(f"{tag}/{i}".encode()).digest(), "big")


def biased_nonce(n: int, leak_bits: int, rng, mode: str, window: int = 0) -> int:
    B = n >> leak_bits
    if mode == "msb-zero":
        return rng.randrange(1, B)
    if mode == "lsb-zero":
        return (1 << leak_bits) * rng.randrange(1, (n - 1) >> leak_bits)
    if mode == "small-range":
        lo = window * B
        if lo + B >= n:
            raise ValueError("window too large for this n")
        return lo + rng.randrange(1, B)
    raise ValueError(f"unknown mode {mode!r}")


def biased_signatures(d: int, count: int, leak_bits: int, rng, mode: str = "msb-zero", *,
                      curve: Curve = SECP256K1, window: int = 0, start: int = 0) -> list[Sig]:
    """``count`` signatures by toy key ``d`` whose nonces leak ``leak_bits`` bits (for study only)."""
    out = []
    for i in range(start, start + count):
        h = message_hash(i)
        while True:  # on tiny toy curves a nonce can give r = 0 or s = 0: draw again
            k = biased_nonce(curve.n, leak_bits, rng, mode, window)
            try:
                r, s = sign(d, h, k, curve, low_s=False)
                break
            except ValueError:
                continue
        out.append(Sig(r, s, h))
    return out


def clean_signatures(d: int, count: int, *, curve: Curve = SECP256K1, start: int = 0) -> list[Sig]:
    """Lab 3's default signer: RFC 6979 deterministic nonces (and low-S)."""
    out = []
    for i in range(start, start + count):
        h = message_hash(i)
        r, s = sign(d, h, None, curve)
        out.append(Sig(r, s, h))
    return out
