"""Verify real, public Bitcoin main-chain data with the lab's own code.

Everything here is public, immutable chain data: three block headers, one real
transaction and the output it spends. No private keys, no funds, no wallets,
no network access: all values are baked in as constants and every one is
self-checked (hashes, txids and merkle roots are recomputed from bytes and
compared with the published values, so a mistyped byte fails loudly).

What is verified, all with code from earlier labs:

- Block headers 0, 1 and 170: rebuilt with Lab 5's ``BlockHeader``, hashed,
  compared with the published block hash, and checked with Lab 5's
  ``check_pow``.
- Block 170's merkle root from its two txids, with Lab 5's ``merkle_root``
  (Lab 1's Bitcoin rule applied to txids: double SHA-256 of concatenated
  pairs). Lab 1's ``bitcoin_style_root`` hashes each leaf first, as for raw
  transactions, and only the spend's raw bytes are baked in here, so it is
  used to cross-check the spend's txid instead.
- The first person-to-person bitcoin payment (block 170): its txid, the
  legacy SIGHASH_ALL digest, and its ECDSA signature, verified with Lab 3's
  ``ec.ecdsa.verify`` (written from scratch).
- Both outputs of that payment classified with Lab 5's ``classify`` and
  ``structural_exposure``: pay-to-public-key, structurally exposed.

Learning code only.
"""

from __future__ import annotations

from typing import NamedTuple

from cipherlab.ec.ecdsa import decode_der, verify
from cipherlab.ec.keys import decode_point
from cipherlab.hashing.merkle import bitcoin_style_root

from .address import _compact_size
from .block import BlockHeader, check_pow, merkle_root, txid
from .encoding import hash256
from .scripts import classify, structural_exposure


class RealHeader(NamedTuple):
    version: int
    prev_hash: str  # display (byte-reversed) hex, as block explorers show it
    merkle_root: str  # display hex
    time: int
    bits: int
    nonce: int
    block_hash: str  # display hex


# Public Bitcoin main chain. Values as given in the task (verified there) and re-confirmed by
# tests/test_realchain.py, which recomputes each block hash from the 80 header bytes.
BLOCK_HEADERS: dict[int, RealHeader] = {
    # Bitcoin main chain, height 0 (genesis), mined 2009-01-03.
    0: RealHeader(1, "00" * 32,
                  "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b",
                  1231006505, 0x1D00FFFF, 2083236893,
                  "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"),
    # Bitcoin main chain, height 1; prev = block 0's hash.
    1: RealHeader(1, "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
                  "0e3e2357e806b6cdb1f70b54c3a3a17b6714ee1f0e68bebb44a74b1efd512098",
                  1231469665, 0x1D00FFFF, 2573394689,
                  "00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048"),
    # Bitcoin main chain, height 170: the block with the first person-to-person payment.
    170: RealHeader(1, "000000002a22cfee1f2c846adbd12b3e183d4f97683f85dad08a79780a84bd55",
                    "7dac2c5666815c17a3b36427de37bb9d2e2c5ccec3f8633eb91a4205cb4c10ff",
                    1231731025, 0x1D00FFFF, 1889418792,
                    "00000000d1145790a8694403d4063f323d499e655c83426834d4ce2f8dd4a2ee"),
}

# Block 170's two transactions (display hex), in block order: the coinbase, then the spend.
BLOCK170_COINBASE_TXID = "b1fea52486ce0c62bb442b530a3f0132b826c74e473d1f2c220bfa78111c5082"
BLOCK170_SPEND_TXID = "f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16"

# Bitcoin main chain, block 170, transaction f4184fc5...9e16: Satoshi Nakamoto -> Hal Finney,
# 10 BTC, the first bitcoin sent between two people. Legacy serialization.
BLOCK170_SPEND_TX = bytes.fromhex(
    "0100000001c997a5e56e104102fa209c6a852dd90660a20b2d9c352423edce25857fcd370400000000484730440"
    "2204e45e16932b8af514961a1d3a1a25fdf3f4f7732e9d624c6c61548ab5fb8cd410220181522ec8eca07de4860a4"
    "acdd12909d831cc56cbbac4622082221a8768d1d0901ffffffff0200ca9a3b00000000434104ae1a62fe09c5f51b1"
    "3905f07f06b99a2f7159b2225f374cd378d71302fa28414e7aab37397f554a7df5f142c21c1b7303b8a0626f1bade"
    "d5c72a704f7e6cd84cac00286bee0000000043410411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad"
    "7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3ac00000000"
)

# Bitcoin main chain, block 9: the scriptPubKey of its coinbase output (P2PK), which the
# block 170 spend consumes.
BLOCK9_COINBASE_SPK = bytes.fromhex(
    "410411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82"
    "e160bfa9b8b64f9d4c03f999b8643f656b412a3ac"
)

SIGHASH_ALL = 0x01


def _internal(display_hex: str) -> bytes:
    return bytes.fromhex(display_hex)[::-1]


def header(height: int) -> BlockHeader:
    h = BLOCK_HEADERS[height]
    return BlockHeader(h.version, _internal(h.prev_hash), _internal(h.merkle_root), h.time, h.bits, h.nonce)


def verify_header(height: int) -> bool:
    """Rebuild the 80-byte header with Lab 5's serializer; its hash must equal the published
    block hash and pass Lab 5's proof-of-work check."""
    hd = header(height)
    return hd.hash_hex() == BLOCK_HEADERS[height].block_hash and check_pow(hd)


def verify_chain_links() -> bool:
    """Block 1's prev_hash is block 0's hash."""
    return BLOCK_HEADERS[1].prev_hash == BLOCK_HEADERS[0].block_hash


def block170_merkle_root(order=(BLOCK170_COINBASE_TXID, BLOCK170_SPEND_TXID)) -> str:
    return merkle_root([_internal(t) for t in order])[::-1].hex()


def verify_block170_merkle() -> bool:
    """Block 170's merkle root from its two txids equals the header's merkle_root."""
    return block170_merkle_root() == BLOCK_HEADERS[170].merkle_root


def verify_block170_txid() -> bool:
    """hash256 of the raw spend, byte-reversed, equals the published txid (checked two ways:
    Lab 5's ``txid`` and Lab 1's ``bitcoin_style_root`` of a one-leaf tree)."""
    a = txid(BLOCK170_SPEND_TX)[::-1].hex()
    b = bitcoin_style_root([BLOCK170_SPEND_TX])[::-1].hex()
    return a == b == BLOCK170_SPEND_TXID


# ---------- a minimal legacy transaction parser (enough for these fixtures) ----------


def _read_compact(b: bytes, i: int) -> tuple[int, int]:
    first = b[i]
    if first < 0xFD:
        return first, i + 1
    size = {0xFD: 2, 0xFE: 4, 0xFF: 8}[first]
    return int.from_bytes(b[i + 1 : i + 1 + size], "little"), i + 1 + size


def parse_tx(raw: bytes) -> dict:
    """Legacy (non-witness) transaction: version, inputs, outputs, locktime. Re-serializing
    the parsed fields must give the same bytes (checked by the tests)."""
    i = 4
    version = int.from_bytes(raw[:4], "little", signed=True)
    n_in, i = _read_compact(raw, i)
    inputs = []
    for _ in range(n_in):
        prev, index = raw[i : i + 32], int.from_bytes(raw[i + 32 : i + 36], "little")
        ln, i = _read_compact(raw, i + 36)
        script_sig = raw[i : i + ln]
        i += ln
        seq = int.from_bytes(raw[i : i + 4], "little")
        i += 4
        inputs.append((prev, index, script_sig, seq))
    n_out, i = _read_compact(raw, i)
    outputs = []
    for _ in range(n_out):
        value = int.from_bytes(raw[i : i + 8], "little")
        ln, i = _read_compact(raw, i + 8)
        outputs.append((value, raw[i : i + ln]))
        i += ln
    locktime = int.from_bytes(raw[i : i + 4], "little")
    if i + 4 != len(raw):
        raise ValueError("trailing bytes after locktime")
    return {"version": version, "inputs": inputs, "outputs": outputs, "locktime": locktime}


def _serialize(tx: dict) -> bytes:
    out = tx["version"].to_bytes(4, "little", signed=True) + _compact_size(len(tx["inputs"]))
    for prev, index, script_sig, seq in tx["inputs"]:
        out += prev + index.to_bytes(4, "little") + _compact_size(len(script_sig)) + script_sig + seq.to_bytes(4, "little")
    out += _compact_size(len(tx["outputs"]))
    for value, spk in tx["outputs"]:
        out += value.to_bytes(8, "little") + _compact_size(len(spk)) + spk
    return out + tx["locktime"].to_bytes(4, "little")


def legacy_sighash_all(raw_tx: bytes, input_index: int, prevout_spk: bytes) -> bytes:
    """Legacy (pre-segwit) SIGHASH_ALL digest.

    1. Parse the transaction.
    2. Empty every input's scriptSig, then set input ``input_index``'s scriptSig to the
       scriptPubKey of the output it spends (``prevout_spk``; for scripts without
       OP_CODESEPARATOR this is the whole script).
    3. Serialize, append the hash type as 4 bytes little-endian (SIGHASH_ALL = 1).
    4. hash256 (double SHA-256). The ECDSA message hash z is this digest read as a
       big-endian integer.
    """
    tx = parse_tx(raw_tx)
    tx["inputs"] = [(p, ix, prevout_spk if k == input_index else b"", sq)
                    for k, (p, ix, _s, sq) in enumerate(tx["inputs"])]
    return hash256(_serialize(tx) + SIGHASH_ALL.to_bytes(4, "little"))


def _p2pk_pubkey(spk: bytes) -> bytes:
    if classify(spk) != "pubkey":
        raise ValueError("not a pay-to-public-key script")
    return spk[1:-1]


def _signature_push(script_sig: bytes) -> tuple[bytes, int]:
    """The scriptSig of a P2PK spend is one push: <DER signature || hash type>."""
    ln = script_sig[0]
    if ln >= 0x4C or ln + 1 != len(script_sig):
        raise ValueError("expected a single direct push")
    push = script_sig[1:]
    return push[:-1], push[-1]


def block170_signature_parts(raw_tx: bytes = BLOCK170_SPEND_TX, prevout_spk: bytes = BLOCK9_COINBASE_SPK):
    tx = parse_tx(raw_tx)
    der, hashtype = _signature_push(tx["inputs"][0][2])
    return der, hashtype, _p2pk_pubkey(prevout_spk)


def verify_block170_signature(raw_tx: bytes = BLOCK170_SPEND_TX,
                              prevout_spk: bytes = BLOCK9_COINBASE_SPK) -> bool:
    """Verify the input's signature with Lab 3's ECDSA (not the ``ecdsa`` package).
    Returns False on any malformed input rather than raising."""
    try:
        der, hashtype, pubkey = block170_signature_parts(raw_tx, prevout_spk)
        if hashtype != SIGHASH_ALL:
            return False
        z = int.from_bytes(legacy_sighash_all(raw_tx, 0, prevout_spk), "big")
        return verify(decode_point(pubkey), z, decode_der(der))
    except ValueError:
        return False


def block170_output_exposure() -> list[dict]:
    """Both outputs of the block 170 spend, classified with Lab 5's code."""
    out = []
    for value, spk in parse_tx(BLOCK170_SPEND_TX)["outputs"]:
        kind = classify(spk)
        out.append({"value_sats": value, "type": kind, "structurally_exposed": structural_exposure(kind)})
    return out
