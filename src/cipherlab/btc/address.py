"""Bitcoin addresses and scriptPubKeys: P2PKH, P2SH, P2WPKH, P2WSH and P2TR (Taproot).

key -> public key -> hash -> address:
- P2PKH:  Base58Check(0x00 || HASH160(pubkey)),   script DUP HASH160 <20> EQUALVERIFY CHECKSIG
- P2SH:   Base58Check(0x05 || HASH160(script)),   script HASH160 <20> EQUAL
- P2WPKH: Bech32 v0, program HASH160(pubkey),     script OP_0 <20>
- P2WSH:  Bech32 v0, program SHA256(script),      script OP_0 <32>
- P2TR:   Bech32m v1, program = x-only output key Q, script OP_1 <32>.
  BIP-341: t = hash_TapTweak(P || merkle_root) (no merkle root for key-path
  only), Q = P + tG with P the even-y point for the internal key x.

Only P2TR (and the bare P2PK/multisig scripts in ``scripts``) put a public key
in the output itself; the others commit to a hash until the coins are spent.

Learning code only. Mainnet prefixes; never derive addresses for real funds.
"""

from __future__ import annotations

import hashlib

from cipherlab.ec.curve import SECP256K1, jacobian_scalar_mult
from cipherlab.ec.keys import lift_x
from cipherlab.ec.schnorr import tagged_hash

from .encoding import b58check_encode, hash160, segwit_encode, witness_script

P2PKH_VERSION = b"\x00"
P2SH_VERSION = b"\x05"


# ---------- scriptPubKeys ----------


def script_p2pkh(h: bytes) -> bytes:
    return b"\x76\xa9\x14" + h + b"\x88\xac"


def script_p2sh(h: bytes) -> bytes:
    return b"\xa9\x14" + h + b"\x87"


def script_p2pk(pubkey: bytes) -> bytes:
    return bytes([len(pubkey)]) + pubkey + b"\xac"


# ---------- addresses ----------


def p2pkh(pubkey: bytes) -> str:
    return b58check_encode(P2PKH_VERSION + hash160(pubkey))


def p2sh(redeem_script: bytes) -> str:
    return b58check_encode(P2SH_VERSION + hash160(redeem_script))


def p2wpkh(pubkey: bytes, hrp: str = "bc") -> str:
    if len(pubkey) != 33:
        raise ValueError("P2WPKH needs a 33-byte compressed public key")
    return segwit_encode(hrp, 0, hash160(pubkey))


def p2wsh(witness_script_bytes: bytes, hrp: str = "bc") -> str:
    return segwit_encode(hrp, 0, hashlib.sha256(witness_script_bytes).digest())


# ---------- Taproot (BIP-341) ----------


def _compact_size(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def tapleaf_hash(script: bytes, leaf_version: int = 0xC0) -> bytes:
    return tagged_hash("TapLeaf", bytes([leaf_version]) + _compact_size(len(script)) + script)


def tapbranch_hash(a: bytes, b: bytes) -> bytes:
    return tagged_hash("TapBranch", min(a, b) + max(a, b))


def taproot_tree_root(tree) -> bytes | None:
    """Merkle root of a script tree given as BIP-341 test-vector JSON: None, a leaf
    ``{"script": hex, "leafVersion": int}``, or a list of two subtrees."""
    if tree is None:
        return None
    if isinstance(tree, dict):
        return tapleaf_hash(bytes.fromhex(tree["script"]), tree["leafVersion"])
    left, right = tree
    return tapbranch_hash(taproot_tree_root(left), taproot_tree_root(right))


def taproot_tweak(internal_key_x: bytes, merkle_root: bytes | None = None) -> int:
    """t = int(hash_TapTweak(P || merkle_root)), with no merkle root for a key-path-only output."""
    t = int.from_bytes(tagged_hash("TapTweak", internal_key_x + (merkle_root or b"")), "big")
    if t >= SECP256K1.n:
        raise ValueError("tweak out of range")
    return t


def taproot_output_key(internal_key_x: bytes, merkle_root: bytes | None = None) -> tuple[bytes, int]:
    """Output key Q = P + tG; returns (x-only Q as 32 bytes, parity of Q's y)."""
    P = lift_x(int.from_bytes(internal_key_x, "big"), SECP256K1, odd=False)
    Q = P + jacobian_scalar_mult(taproot_tweak(internal_key_x, merkle_root), SECP256K1.generator)
    return Q.x.to_bytes(32, "big"), Q.y & 1


def p2tr_script(internal_key_x: bytes, merkle_root: bytes | None = None) -> bytes:
    return witness_script(1, taproot_output_key(internal_key_x, merkle_root)[0])


def p2tr(internal_key_x: bytes, merkle_root: bytes | None = None, hrp: str = "bc") -> str:
    """Taproot address for an x-only internal key and an optional script-tree merkle root."""
    return segwit_encode(hrp, 1, taproot_output_key(internal_key_x, merkle_root)[0])
