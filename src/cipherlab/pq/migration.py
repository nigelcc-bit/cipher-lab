"""Block-space model for migrating Bitcoin UTXOs to post-quantum keys.

One migration = a 1-input, 1-output segwit transaction that spends a UTXO
with a (hypothetical) post-quantum signature and public key in the witness and
pays a Taproot-style 34-byte output script. Sizes follow Bitcoin's serialization
rules (BIP-141 weight: non-witness bytes count 4 weight units, witness bytes 1;
vbytes = weight / 4) and Lab 5's compact-size encoding.

Non-witness bytes (94):
  version 4 | input count 1 | input: outpoint 36 + scriptSig length 1 (empty)
  + sequence 4 | output count 1 | output: value 8 + script length 1 + script 34
  | locktime 4
Witness bytes: marker + flag 2 | item count 1 | each item: compact-size length
  prefix (1 byte below 253, else 3) + the item.

The model ignores fees, the mempool, batching, signature aggregation and any
proposal that changes block size or witness rules. UTXO counts are inputs
(scenarios), not measurements.
"""

from __future__ import annotations

from cipherlab.btc.address import _compact_size

OUTPUT_SCRIPT_BYTES = 34  # OP_1 <32-byte key>, the Taproot output form from Lab 5
NON_WITNESS_BYTES = 4 + 1 + (36 + 1 + 4) + 1 + (8 + 1 + OUTPUT_SCRIPT_BYTES) + 4


def migration_witness_bytes(sig_bytes: int, pk_bytes: int = 0) -> int:
    items = [sig_bytes] + ([pk_bytes] if pk_bytes else [])
    return 2 + len(_compact_size(len(items))) + sum(len(_compact_size(n)) + n for n in items)


def migration_tx_weight(sig_bytes: int, pk_bytes: int = 0) -> int:
    return 4 * NON_WITNESS_BYTES + migration_witness_bytes(sig_bytes, pk_bytes)


def migration_tx_vbytes(sig_bytes: int, pk_bytes: int = 0) -> float:
    """Exact weight / 4 (Bitcoin Core's vsize rounds this up to a whole vbyte)."""
    return migration_tx_weight(sig_bytes, pk_bytes) / 4


def migration_days(n_utxos: float, vbytes_per_tx: float, block_vbytes: int = 1_000_000,
                   blocks_per_day: int = 144, block_share: float = 1.0) -> float:
    """Days to fit n_utxos migration transactions into the given share of block space."""
    return n_utxos * vbytes_per_tx / (block_vbytes * block_share * blocks_per_day)


# One real, cited data point (as of the date below, NOT live): Blockchain.com's public chart
# "Number of Unspent Transaction Outputs" (it excludes OP_RETURN outputs, so it is close to,
# but not the same as, Bitcoin Core's gettxoutsetinfo "txouts"). Latest point in the series
# when retrieved; retrieved 2026-12-15 via the chart's JSON endpoint.
UTXO_SET_SNAPSHOT = {
    "utxos": 162_652_733,
    "as_of": "2026-12-09T06:14:23Z",
    "retrieved": "2026-12-15",
    "source": "Blockchain.com chart 'Number of Unspent Transaction Outputs'",
    "url": "https://www.blockchain.com/explorer/charts/utxo-count",
    "data_url": "https://api.blockchain.info/charts/utxo-count?timespan=2weeks&format=json&sampled=false",
    "note": "as of 2026-12-09, not live",
}
