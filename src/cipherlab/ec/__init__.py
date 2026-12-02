"""Lab 3: elliptic curves and signatures over secp256k1.

Submodules: ``curve`` (affine and Jacobian group law, secp256k1), ``keys``
(keygen, SEC1 encodings), ``ecdsa`` (RFC 6979, low-S, DER, key recovery),
``schnorr`` (BIP-340) and ``costs`` (operation counts, generic ECDLP work,
DER lengths, NFS key-size heuristic).

Learning code only. Not constant-time. Never use it for real keys.
"""

from . import costs, curve, ecdlp, ecdsa, keys, schnorr, toycurves
from .curve import SECP256K1, Curve, Point
from .keys import decode_point, encode_point, keygen

__all__ = [
    "costs", "curve", "ecdlp", "ecdsa", "keys", "schnorr", "toycurves",
    "SECP256K1", "Curve", "Point", "decode_point", "encode_point", "keygen",
]
