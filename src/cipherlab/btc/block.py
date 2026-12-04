"""Block headers, proof of work and the genesis block.

- An 80-byte header: version (4, little-endian), previous block hash (32),
  merkle root (32), time (4), bits (4), nonce (4). Its hash is
  hash256(header); block explorers show it byte-reversed.
- Proof of work: the header hash, read as a little-endian 256-bit number,
  must be at most the target encoded in ``bits`` (compact form: the top byte
  is a base-256 exponent, the low 3 bytes a mantissa).
- The genesis block, rebuilt from Bitcoin Core's own source values. Its one
  transaction pays 50 BTC to a bare public key (P2PK); that output cannot be
  spent, since it never entered the UTXO database (the comment above
  CreateGenesisBlock in chainparams.cpp says so).

Learning code only.
"""

from __future__ import annotations

from dataclasses import dataclass

from cipherlab.hashing.merkle import bitcoin_style_root

from .address import _compact_size, script_p2pk
from .encoding import hash256

# Copied by script (not by hand) from Bitcoin Core src/kernel/chainparams.cpp at commit
# 2f3f6397bb92beccaccce16742f0574d1617fb3e: CreateGenesisBlock(...) and the main-chain call
# CreateGenesisBlock(1231006505, 2083236893, 0x1d00ffff, 1, 50 * COIN).
GENESIS_TIMESTAMP = 'The Times 03/Jan/2009 Chancellor on brink of second bailout for banks'
GENESIS_PUBKEY_HEX = "04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f"
GENESIS_TIME = 1231006505
GENESIS_NONCE = 2083236893
GENESIS_BITS = 0x1d00ffff
GENESIS_VERSION = 1
GENESIS_REWARD = 50 * 100_000_000  # satoshis (COIN = 10^8)


@dataclass(frozen=True)
class BlockHeader:
    version: int
    prev_hash: bytes  # 32 bytes, internal (little-endian) byte order
    merkle_root: bytes  # 32 bytes, internal byte order
    time: int
    bits: int
    nonce: int

    def serialize(self) -> bytes:
        return (
            self.version.to_bytes(4, "little", signed=True)
            + self.prev_hash
            + self.merkle_root
            + self.time.to_bytes(4, "little")
            + self.bits.to_bytes(4, "little")
            + self.nonce.to_bytes(4, "little")
        )

    def hash(self) -> bytes:
        """hash256 of the 80-byte header, internal byte order."""
        return hash256(self.serialize())

    def hash_hex(self) -> str:
        """The usual display form: byte-reversed hex."""
        return self.hash()[::-1].hex()


def bits_to_target(bits: int) -> int:
    """Decode the compact target: mantissa * 256^(exponent - 3). Negative or overflowing forms are rejected."""
    exponent, mantissa = bits >> 24, bits & 0x007FFFFF
    if bits & 0x00800000:
        raise ValueError("negative compact target")
    if exponent <= 3:
        target = mantissa >> (8 * (3 - exponent))
    else:
        target = mantissa << (8 * (exponent - 3))
    if target >= 1 << 256:
        raise ValueError("compact target overflows 256 bits")
    return target


def check_pow(header: BlockHeader) -> bool:
    """True if the header's hash (as a little-endian number) is at most its target."""
    return int.from_bytes(header.hash(), "little") <= bits_to_target(header.bits)


# ---------- transactions (legacy serialization, enough for the genesis coinbase) ----------


def _push(data: bytes) -> bytes:
    if len(data) < 0x4C:
        return bytes([len(data)]) + data
    if len(data) <= 0xFF:
        return b"\x4c" + bytes([len(data)]) + data
    raise ValueError("push too long for this helper")


def serialize_tx(version: int, inputs: list[tuple[bytes, int, bytes, int]], outputs: list[tuple[int, bytes]],
                 locktime: int = 0) -> bytes:
    """Legacy (non-witness) serialization. inputs: (prev txid, index, scriptSig, sequence); outputs: (value, scriptPubKey)."""
    out = version.to_bytes(4, "little", signed=True) + _compact_size(len(inputs))
    for prev, index, script_sig, seq in inputs:
        out += prev + index.to_bytes(4, "little") + _compact_size(len(script_sig)) + script_sig + seq.to_bytes(4, "little")
    out += _compact_size(len(outputs))
    for value, spk in outputs:
        out += value.to_bytes(8, "little") + _compact_size(len(spk)) + spk
    return out + locktime.to_bytes(4, "little")


def genesis_output_script() -> bytes:
    return script_p2pk(bytes.fromhex(GENESIS_PUBKEY_HEX))


def genesis_coinbase() -> bytes:
    """The genesis coinbase, as CreateGenesisBlock builds it.

    scriptSig = CScript() << 486604799 << CScriptNum(4) << timestamp: a 4-byte
    push of 486604799 (0x1d00ffff, little-endian), a 1-byte push of 4, and a
    push of the newspaper headline.
    """
    script_sig = _push((486604799).to_bytes(4, "little")) + _push(b"\x04") + _push(GENESIS_TIMESTAMP.encode())
    return serialize_tx(1, [(bytes(32), 0xFFFFFFFF, script_sig, 0xFFFFFFFF)],
                        [(GENESIS_REWARD, genesis_output_script())])


def txid(raw_tx: bytes) -> bytes:
    """hash256 of the serialized transaction, internal byte order (display is reversed)."""
    return hash256(raw_tx)


def merkle_root(txids: list[bytes]) -> bytes:
    """Bitcoin's merkle root over txids in internal byte order (Lab 1's Bitcoin-style rule:
    double SHA-256 of concatenated pairs, the odd one out paired with itself).

    Lab 1's ``bitcoin_style_root`` double-hashes each leaf first, as for raw
    transactions; here the leaves are already txids, so the levels above them are built directly.
    """
    level = list(txids)
    if not level:
        raise ValueError("no transactions")
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [hash256(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def merkle_root_from_raw(raw_txs: list[bytes]) -> bytes:
    """Same root computed with Lab 1's ``bitcoin_style_root`` on the raw transactions."""
    return bitcoin_style_root(raw_txs)


def genesis_header() -> BlockHeader:
    return BlockHeader(GENESIS_VERSION, bytes(32), merkle_root([txid(genesis_coinbase())]),
                       GENESIS_TIME, GENESIS_BITS, GENESIS_NONCE)
