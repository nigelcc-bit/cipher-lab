# Lab 5: Bitcoin mechanics

Code: `src/cipherlab/btc/` (`encoding`, `address`, `scripts`, `block`,
`supply`, `timing`), built on Lab 3's `ec` and Lab 1's `hashing`. Tests:
`tests/test_btc_*.py`, with official vectors in `tests/vectors/`. Experiments:
`experiments.py`, outputs in `out/`.

> **Learning code only.** No real chain data, no real keys. Never use this to
> derive addresses for real funds.

## What security problem this solves

- **Ownership through scripts.** Every Bitcoin output carries a small script
  (the scriptPubKey) saying what it takes to spend it: usually a signature
  from the key behind a public key or a hash of one.
- **Proof of work as costly ordering.** Blocks are ordered by the work spent
  finding a header hash below a target. Rewriting history means redoing that
  work, and the difficulty retarget keeps blocks coming about every 10
  minutes whatever the hashrate.
- **Hashed addresses as a temporary quantum shield.** Most outputs commit to a
  hash of a public key, not the key itself, so a quantum attacker has nothing
  to work on until the owner spends and the key appears. Some output types put
  the key on-chain from the start (structural exposure), and reusing an
  address leaves its key public for later outputs (operational exposure).

## How it works

- **Key to address.** Private key d -> public key dG (Lab 3) -> SEC1 encoding
  -> HASH160 = RIPEMD160(SHA256(key)) -> an address. P2PKH puts that hash in a
  Base58Check address (`1...`); P2WPKH puts it in a Bech32 address
  (`bc1q...`). Private key 1 gives `1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm`
  (uncompressed P2PKH), `1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH` (compressed
  P2PKH) and `bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4` (P2WPKH), all
  checked in the tests. RIPEMD-160 is written out from its specification.
- **Taproot (P2TR).** The output is a tweaked key Q = P + tG, with
  t = hash_TapTweak(P || merkle root of the script tree) using Lab 3's tagged
  hashes (BIP-341), encoded with Bech32m (`bc1p...`). Q is in the output, so
  Taproot is exposed even if never spent.
- **Script types and which reveal a key.** `classify` follows Bitcoin Core's
  `Solver` and names:

  | Type | What the output holds | Key exposed before spending? |
  |---|---|---|
  | `pubkey` (P2PK) | a public key and OP_CHECKSIG | **yes** |
  | `multisig` (bare) | m-of-n public keys | **yes** |
  | `witness_v1_taproot` (P2TR) | the tweaked output key | **yes** |
  | `pubkeyhash`, `witness_v0_keyhash` | HASH160 of a key | no (until spent or reused) |
  | `scripthash`, `witness_v0_scripthash` | a hash of a script | no (until spent or reused) |
  | `nulldata` (OP_RETURN) | data only; unspendable | never |
  | `anchor`, `witness_unknown`, `nonstandard` | other | no |

  Bitcoin Core also has `anchor` (pay-to-anchor), which the task's list did
  not name; it holds no key.
- **Exposure** copies useless-data's quantum-exposed-supply study
  (`crypto-archives/studies/11-2026-quantum-exposed-supply/PREREG.md`,
  "Measurement definitions"): structural = `pubkey`, `multisig`,
  `witness_v1_taproot`; operational = any other unspent output whose address
  had appeared as a spent input at or before the as-of time; outputs with no
  address cannot be operational.
- **Blocks, headers and proof of work.** A header is 80 bytes (version,
  previous hash, merkle root, time, bits, nonce); its hash256, read as a
  number, must be at most the target encoded in `bits`. The merkle root is
  Lab 1's Bitcoin-style tree over the transaction ids; with one transaction
  it is that transaction's id.
- **Retargeting.** Every 2,016 blocks, Bitcoin Core compares the time those
  blocks took with two weeks (1,209,600 s) and scales the difficulty, clamped
  to a factor of 4 either way. `GetNextWorkRequired` in `src/pow.cpp` (commit
  2f3f6397bb92beccaccce16742f0574d1617fb3e) measures from block
  `nHeight - (DifficultyAdjustmentInterval() - 1)` to the last block of the
  period: **2,015 intervals**, not 2,016. This is the known off-by-one.

### Reference checks

| Check | Result |
|---|---|
| BIP-173 Bech32 checksum vectors | 7 of 7 valid decode, 12 of 12 invalid rejected |
| BIP-173 SegWit addresses | 6 of 6 valid decode to the stated scriptPubKey; 10 of 10 invalid rejected. The 3 v1+ addresses use Bech32 and are rejected under BIP-350, which "amends BIP173 to use Bech32m" for version 1 and later |
| BIP-350 Bech32m checksum vectors | 7 of 7 valid, 14 of 14 invalid rejected |
| BIP-350 SegWit addresses | 8 of 8 valid, 15 of 15 invalid rejected |
| BIP-341 wallet vectors (`scriptPubKey` cases) | 7 of 7: leaf hashes, merkle root, tweak, tweaked key, scriptPubKey and address all match |
| RIPEMD-160 | 9 of 9 vectors from Bitcoin Core's `crypto_tests.cpp`, plus 330 random inputs against hashlib |
| Genesis block | coinbase txid = merkle root `4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b`; header hash `000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f`; proof of work passes |
| Supply cap | 2,099,999,997,690,000 satoshis, from Core's `GetBlockSubsidy` right shifts; issued supply to height 974,043 = 20,106,387.50 BTC, matching the useless-data study |

The genesis timestamp and public key were copied by script from Bitcoin
Core's `src/kernel/chainparams.cpp` (commit
2f3f6397bb92beccaccce16742f0574d1617fb3e, `CreateGenesisBlock`); the merkle
root check guards against any copying error.

### Lesson: the genesis coins are P2PK

`classify` returns `pubkey` for the genesis coinbase output, so it is
structurally exposed: its public key has been on-chain since 3 January 2009.
These are the "Satoshi coins" the whitepaper counts among the coins in P2PK.
(The genesis output itself can never be spent: it was never added to the UTXO
database, as Bitcoin Core's own comment above `CreateGenesisBlock` says.)

## Verified against the real chain

Added in v0.11.0: Lab 5's own code, run on real, public Bitcoin main-chain
data (`cipherlab.btc.realchain`, tests in `tests/test_realchain.py`). No
private keys, no funds, no network access: every value is a constant in the
module and is recomputed from its bytes in the tests.

| Check | Real data | Result |
|---|---|---|
| Block 0 (genesis) header | hash `000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f` | **rebuilt, hash matches, proof of work passes**; Lab 5's genesis rebuild gives the same 80 bytes |
| Block 1 header | hash `00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048` | **rebuilt, hash matches, proof of work passes**; its previous-block field is block 0's hash |
| Block 170 header | hash `00000000d1145790a8694403d4063f323d499e655c83426834d4ce2f8dd4a2ee` | **rebuilt, hash matches, proof of work passes** |
| Block 170 merkle root | 2 transactions: coinbase `b1fea524...5082`, spend `f4184fc5...9e16` | **root `7dac2c5666815c17a3b36427de37bb9d2e2c5ccec3f8633eb91a4205cb4c10ff` reproduced**; swapping the two txids breaks it |
| Block 170 spend | raw transaction, 275 bytes | **txid `f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16` reproduced** |
| Its signature | the first person-to-person bitcoin payment (Satoshi Nakamoto to Hal Finney, 10 BTC, 2009) | **verified with Lab 3's own ECDSA** (legacy SIGHASH_ALL digest); also verified by the `python-ecdsa` package; flipping one byte of the signature, public key or transaction makes it fail |
| Its two outputs | 10 BTC and 40 BTC | **both `pubkey` (P2PK), both structurally exposed** |

A one-bit change to any header field changes the block hash, and flipping the
nonce's lowest bit also fails proof of work, for all three blocks.

The two P2PK outputs are real examples of the structurally exposed coins the
whitepaper counts in its "about 1.7M BTC in P2PK" (the useless-data study's
1,714,619 BTC figure is quoted under the Quantum note below): anyone can read
their public keys straight from the chain.

## Results

Run `python3 labs/05-bitcoin/experiments.py` (seed `20261204`, about 4 s).
Predictions are written to `out/predictions.json` before anything runs;
numbers are in `out/results.json`.

**1. On-spend race.** An attacker who needs T = 9 minutes after seeing a
public key wins if the next block takes longer than that. 1,000,000 simulated
exponential block times per chain; 95% Wilson CIs.

| Chain | Mean block time | Predicted success | Observed (95% CI) |
|---|---|---|---|
| Bitcoin | 10 min | 0.4066 | **0.407** [0.406, 0.4079] |
| Litecoin | 2.5 min | 0.0273 | **0.0274** [0.02708, 0.02772] |
| Zcash | 1.25 min | 0.000747 | **0.000735** [0.0006838, 0.0007901] |
| Dogecoin | 1 min | 0.000123 | **0.000109** [9.037e-05, 0.0001315] |

The curve for T = 1 to 30 minutes is in `out/race_curve.png` and
`out/race_curve.csv`.

![race](out/race_curve.png)

**2. Congestion.** If the victim's transaction only confirms after k blocks,
the attacker has k block times, not one. Bitcoin, T = 9 minutes, 1,000,000
draws each:

| k blocks | Predicted (Erlang) | Observed (95% CI) |
|---|---|---|
| 1 | 0.4066 | **0.4067** [0.4058, 0.4077] |
| 2 | 0.7725 | **0.7729** [0.7721, 0.7737] |
| 3 | 0.9371 | **0.9367** [0.9362, 0.9372] |
| 4 | 0.9865 | **0.9864** [0.9861, 0.9866] |
| 5 | 0.9977 | **0.9977** [0.9976, 0.9978] |
| 6 | 0.9997 | **0.9997** [0.9996, 0.9997] |

With two blocks of congestion the success chance on Bitcoin goes from 0.4066
to 0.7725.

**3. Difficulty adjustment.** 100,000 retarget periods per growth rate
(201,398,400 blocks after a 100-period burn-in), Bitcoin Core's rule including the 2,015-interval
window and the 4x clamp. CIs from batch means of 1,000 periods.

| Hashrate growth per period | Prompt's prediction | Exact prediction | Observed mean block time (95% CI) |
|---|---|---|---|
| 0% | 599.70 s | 600.596 s | **600.596 s** [600.592, 600.601] |
| 2% | 587.94 s | 588.819 s | **588.82 s** [588.815, 588.825] |
| 5% | 571.15 s | 571.996 s | **571.997 s** [571.993, 572.002] |
| 10% | 545.18 s | 545.996 s | **545.995 s** [545.99, 546.0] |

A 5x hashrate jump at period 200: that period averaged **117.1 s** per block,
the clamped retarget left the next at **468.3 s**, and the one after was back
at 607.9 s.

![clamp](out/difficulty_clamp.png)

**4. Exposure on a synthetic ledger.** 200,000 outputs with planted script
types (5% P2PK, 0.5% bare multisig, 10% Taproot, the rest hash-based,
nulldata or nonstandard), real scriptPubKeys run through `classify`, a 30%
chance an address was already spent by the as-of time and 10% that it was
spent only later. Of the 187,682 outputs unspent at the as-of time,
`exposure()` recovered the planted shares exactly: structural 0.156032,
operational 0.245813, not exposed 0.598156 (by value). This checks the code;
the real measurement is the useless-data study's.

## What did not match exactly

- **The off-by-one makes blocks slower, not faster.** The task predicted
  600 * 2015/2016 = 599.70 s. Reading `pow.cpp`: at 600 s per block the
  window measures 2,015 * 600 = 1,209,000 s, less than the 1,209,600 s target,
  so Core raises the difficulty. The first-order effect is 600 * 2016/2015 =
  600.30 s; the measured window is also random, and since the next period's
  mean is 1,209,600 / G with G a sum of 2,015 unit exponentials,
  E[1/G] = 1/2014 gives 1,209,600 / 2014 = 600.596 s. The simulation gives
  600.596 s [600.592, 600.601]: the exact value is inside the CI, and both
  599.70 and 600.30 are outside it. All three predictions were written down
  before the run. The same correction applies with growth: about
  600.596 / (1 + r).
- **The clamp leaves 468.3 s, not exactly 480 s**: the jump period itself
  averaged 117.1 s rather than 120 s, by chance, and the clamped period
  scales from that.
- **BIP-173's three v1+ SegWit examples are no longer valid** under BIP-350;
  they are tested against both rules.
- **One RIPEMD-160 vector in Bitcoin Core's file was not used**: it hashes
  `LongTestString()`, which the parser does not rebuild (9 of 10 used).

## What it cannot do

- **No real chain data.** Exposure is tested on a synthetic ledger; the real
  measurement needs BigQuery and is the useless-data study's job.
- **No transaction signing or validation of real transactions.** The only
  transaction built is the genesis coinbase.
- **The race model ignores fee bidding and network propagation.** It assumes
  the victim's transaction is in the next block (or the k-th), and that blocks
  arrive as a Poisson process.
- **Learning-only.** Mainnet address formats only; never use it for real funds.

## Quantum note

- **Structural vs operational.** Structural exposure (P2PK, bare multisig,
  Taproot) is a property of the output type and cannot be undone except by
  moving the coins. Operational exposure comes from behaviour: once an
  address has been spent from, its public key is public, and any coins left
  at that address are exposed too.
- **Congestion helps the attacker.** The whitepaper's on-spend figure assumes
  the victim's transaction is in the very next block. With even two blocks of
  congestion the success chance on Bitcoin at T = 9 minutes rises from 0.4066
  to 0.7725 (experiment 2).
- **How much is exposed.** The useless-data study measured `pubkey` (P2PK)
  outputs at **1,714,619 BTC** on 2026-10-31 and total structural exposure at
  1.921M BTC on 2026-05-31 (`outputs/validation.md` in
  `crypto-archives/studies/11-2026-quantum-exposed-supply`), consistent with
  the whitepaper's "about 1.7M BTC in P2PK". The whitepaper's larger total
  (6.7-6.9M BTC exposed, including operational exposure) is not quoted from
  source here: it is not in this repo's whitepaper notes, and the study's own
  total is still blocked (its validation gate V1 waits on a BigQuery decision).

## Used by

- **useless-data quantum-exposed-supply study**: `classify`,
  `structural_exposure` and `exposure` implement its definitions, and
  `issued_supply` matches its subsidy schedule.
- **Lab 6** (quantum cost calculator): `on_spend_success` and
  `mean_block_time` for attack timing.
- **Lab 8** (post-quantum): block space and signature sizes for migration.
