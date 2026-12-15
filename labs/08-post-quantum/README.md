# Lab 8: Post-quantum signatures

Code: `src/cipherlab/pq/` (`ots`, `merkle_sig`, `lwe`, `migration`, `costs`),
reusing Lab 1's Merkle tree, Lab 2's `modinv`, and Lab 5's compact-size
encoding and Taproot output form. Tests: `tests/test_pq_*.py`. Experiments:
`experiments.py`, outputs in `out/`.

> **Learning code only.** Hash-based one-time keys break if reused; never use
> any of this to protect real funds.

## What security problem this solves

Every signature in Bitcoin today (ECDSA and BIP-340 Schnorr, Lab 3) rests on
discrete logs, which Shor's algorithm breaks (Lab 6). Post-quantum signatures
rest on problems no known quantum algorithm solves fast: inverting a hash
function (hash-based signatures) or solving noisy linear equations (lattices,
"learning with errors"). The price is size: they are tens to hundreds of times
bigger than a 64-byte Schnorr signature, and in Bitcoin size is block space.
This lab builds the hash-based schemes, shows the lattice problem in its
simplest form, and models how long moving coins to post-quantum keys would
take.

## How it works

- **Lamport one-time signature.** The secret key is 256 pairs of random
  32-byte values; the public key is their hashes. To sign, hash the message
  and reveal one secret of each pair, picked by the digest bit. Signature
  8,192 bytes, public key 16,384 bytes. Each signature gives away half of the
  secrets, so a key must sign only once.
- **Winternitz (WOTS+-style).** Split the 32-byte digest into base-w digits.
  Each digit d gets a hash chain: the signature is the secret hashed d times,
  and the verifier hashes w - 1 - d more times to reach the public value.
  Chains: len1 = ceil(8n / log2 w) message digits plus len2 =
  floor(log2(len1 (w - 1)) / log2 w) + 1 checksum digits. For n = 32: w = 4
  gives 133 chains (4,256 bytes), w = 16 gives 67 (2,144), w = 256 gives 34
  (1,088). A bigger w means a smaller signature but longer chains.
- **The checksum.** A forger who sees a signature can hash any chain forward,
  so they can raise a message digit. The checksum is the sum of (w - 1 - d)
  over the message digits, also signed: raising a message digit lowers the
  checksum, which would need a chain hashed backwards, which nobody can do.
- **This is WOTS+-style, not RFC 8391 byte-compatible.** Each chain step is
  SHA256("wots" || chain index || step || x) rather than RFC 8391's keyed
  masks, and the checksum is not left-shifted as in the RFC. The sizes and
  hash counts are the same; the bytes are not.
- **XMSS-style Merkle signatures.** 2^h WOTS key pairs are the leaves of Lab
  1's Merkle tree; the public key is the 32-byte root. A signature is the leaf
  index, 32 random bytes r, a WOTS signature of SHA256(r || root || index ||
  message), and the authentication path. For h = 10 and w = 16: 4 + 32 +
  2,144 + 320 = **2,500 bytes**, the size of RFC 8391's XMSS-SHA2_10_256. The
  signer is **stateful**: it refuses to sign once all 2^h leaves are used and
  refuses to reuse an index.
- **Toy LWE (Regev-style) encryption of one bit.** Secret s in Z_q^n; public
  (A, b = A s + e mod q) with small random errors e. To encrypt, add up a
  random subset of the public rows and add floor(q/2) for a 1; decryption
  subtracts <u, s> and asks whether the result is nearer 0 or q/2. Parameters
  here: **n = 16, q = 257, m = 64 samples, noise uniform on [-B, B]**.
  Without the errors, Gaussian elimination mod q gives s; the errors are the
  security. This is **not ML-DSA**: ML-DSA (FIPS 204) uses Module-LWE and
  rejection sampling ("Fiat-Shamir with aborts", the Fiat-Shamir idea of Lab
  7 with the response thrown away and retried whenever it would leak the key).
  This lab quotes ML-DSA sizes only.
- **Migration model.** One migration is a 1-input, 1-output segwit
  transaction paying a 34-byte Taproot-style output. Non-witness bytes (94)
  count 4 weight units each, witness bytes count 1; vbytes = weight / 4. The
  witness holds the signature and, for schemes whose key is not in the output,
  the public key, each with a compact-size length prefix (1 byte below 253,
  else 3). Days = UTXOs x vbytes / (1,000,000 x share of block space x 144).

### Lesson tests

| Test | What it shows | Real defence |
|---|---|---|
| `test_lesson_lamport_key_reuse` | After 10 signatures with one key, a new message whose digest is covered by revealed secrets is found and the forgery verifies | Use each key once; track spent keys (a stateful scheme) |
| `test_lesson_wots_without_checksum` | Without the checksum, one signature lets a forger raise a digit and sign a new message; with the checksum the same forgery is impossible | The WOTS checksum |
| `test_lesson_state_loss_reuses_a_leaf` | Restoring the signer from an old backup signs again with leaf 0; restored 8 times, the reused leaf yields a forged Merkle signature that verifies | Careful state handling (never restore stale state), or stateless hash-based signatures such as SLH-DSA |
| `test_lesson_noise_is_the_security` | With zero noise, Gaussian elimination mod q (Lab 2's `modinv`) recovers the secret every time; with noise B = 4 it returns a wrong secret in 10 of 10 keys | The errors in LWE |

## Results

Run `python3 labs/08-post-quantum/experiments.py` (seed `20261206`, about
70 s). Predictions are written to `out/predictions.json` before anything runs;
numbers are in `out/results.json`.

**1. Sizes (bytes).** Built and measured, all exactly as predicted.

| Object | Predicted | Measured |
|---|---|---|
| Lamport signature / public key | 8,192 / 16,384 | **8,192 / 16,384** |
| WOTS w = 4 | 133 chains, 4,256 | **133, 4,256** |
| WOTS w = 16 | 67 chains, 2,144 | **67, 2,144** |
| WOTS w = 256 | 34 chains, 1,088 | **34, 1,088** |
| XMSS-style, h = 10, w = 16 | 2,500 | **2,500** (key generation: 1,029,120 hashes) |

Standard sizes used below, quoted and not implemented:

| Scheme | Public key | Signature | Source |
|---|---|---|---|
| ML-DSA-44 | 1312 | 2420 | FIPS 204 |
| ML-DSA-65 | 1952 | 3309 | FIPS 204 |
| ML-DSA-87 | 2592 | 4627 | FIPS 204 |
| SLH-DSA-SHA2-128s | 32 | 7856 | FIPS 205 |
| SLH-DSA-SHA2-128f | 32 | 17088 | FIPS 205 |
| Falcon (as used on Algorand) | not verified, left out | about 1280 | whitepaper text |
| ECDSA in Bitcoin | 33 | 64 to 73 (Lab 3 measured 70 to 71 DER without sighash) | whitepaper; Lab 3 |
| Schnorr (BIP-340) | 32 | 64 | Lab 3 |

**2. The Winternitz trade-off.** 20 keys and 200 signatures per w, counting
chain hashes (message hashing not counted).

| w | Signature | Key generation (predicted len (w - 1)) | Sign + verify | Sign alone, mean |
|---|---|---|---|---|
| 4 | 4,256 | **399** (399) | **399** every time | 198.8 (share 0.4982) |
| 16 | 2,144 | **1,005** (1,005) | **1,005** every time | 505.1 (share 0.5026) |
| 256 | 1,088 | **8,670** (8,670) | **8,670** every time | 4211.0 (share 0.4857) |

Lamport for comparison: 512 hashes to make a key, 256 to verify, none to sign.
Going from w = 4 to w = 256 shrinks the signature about 4x and multiplies
the hashing about 22x.

![Winternitz](out/winternitz_tradeoff.png)

**3. LWE decryption failure.** 200,000 encryptions per noise width, a fresh
key for each; predicted exactly by convolving the noise distribution.

| Noise B | Predicted | Failures | Observed (95% CI) |
|---|---|---|---|
| 4 | 1.211e-05 | 2 | **1e-05** [2.742e-06, 3.646e-05] |
| 8 | 0.02055 | 4210 | **0.02105** [0.02043, 0.02169] |
| 16 | 0.2323 | 46588 | **0.2329** [0.2311, 0.2348] |

All three intervals cover the prediction. More noise means more security
(the solving lesson) and more decryption failures: B = 16 fails almost one
time in four. Real schemes choose parameters where failures are negligible.

**4. Lamport key reuse.** After q signatures with one key, the chance that a
fresh random message can be forged is (1 - 2^-q)^256. In plain English: for
each of the 256 bit positions, the forger needs the secret for the bit their
message has there; it is missing only if all q signed digests had the other
bit, which happens with probability 2^-q, and all 256 positions must be
covered. 100,000 trials per q, using real SHA-256 digests.

| Signatures q | Predicted | Observed (95% CI) |
|---|---|---|
| 4 | 6.678e-08 | computed only |
| 6 | 0.01775 | **0.01737** [0.01658, 0.0182] |
| 8 | 0.3672 | **0.3685** [0.3655, 0.3715] |
| 10 | 0.7787 | **0.7787** [0.7761, 0.7812] |

End to end with a real key and 8 signatures, the 8th candidate message was
forgeable and the forged signature verifies. A forger who can try many
messages needs only about 1 / probability tries: after 6 signatures, about 56.

**5. WOTS key reuse (w = 16, checksum on).** Forgeable means every digit of
a random target, checksum included, is at least the smallest digit any signed
message revealed there. 20,000,000 trials for q = 2 and 4; 200,000 for 8 and
16 as context.

| Signatures q | With checksum (95% CI) | Without checksum | Predicted without checksum |
|---|---|---|---|
| 2 | **0** of 20,000,000 [0, 1.921e-07] | 0 | 9.495e-11 |
| 4 | **93** of 20,000,000: 4.65e-06 [3.796e-06, 5.696e-06] | 6.1e-06 | 6.596e-06 |
| 8 (context) | 0.00377 [0.003511, 0.004048] | 0.004215 | 0.004056 |
| 16 (context) | 0.1133 [0.1119, 0.1147] | 0.1187 | 0.119 |

End to end with a real key at q = 8: after 203 attempts a forgeable target
appeared, and the forged signature verifies. **The checksum stops forgery
from one signature, not from reuse:** after 4 signatures it removes only
about a quarter of the forgeable targets (93 against 122).

**6. Migration model.** Computed, not simulated. Transaction size:

| Scheme | Witness signature + key (bytes) | Weight | vbytes (weight / 4) |
|---|---|---|---|
| Schnorr (Taproot key path) | 64 + none | 444 | **111** |
| Falcon, signature only | 1280 + not counted | 1662 | 415.5 |
| ML-DSA-44 | 2420 + 1312 | 4117 | **1029.25** |
| ML-DSA-65 | 3309 + 1952 | 5646 | 1411.5 |
| SLH-DSA-SHA2-128s | 7856 + 32 | 8271 | **2067.75** |

Days to migrate, by UTXO scenario (50M, 100M, 200M are scenarios, not a
measured UTXO count) and share of block space:

| Scheme | 50M, 100% | 50M, 50% | 50M, 25% | 100M, 100% | 100M, 50% | 100M, 25% | 200M, 100% | 200M, 50% | 200M, 25% |
|---|---|---|---|---|---|---|---|---|---|
| Schnorr (Taproot key path) | 38.5 | 77.1 | 154.2 | **77.1** | 154.2 | 308.3 | 154.2 | 308.3 | 616.7 |
| Falcon, signature only | 144.3 | 288.5 | 577.1 | 288.5 | 577.1 | 1,154.2 | 577.1 | 1,154.2 | 2,308.3 |
| ML-DSA-44 | 357.4 | 714.8 | 1,429.5 | **714.8** | 1,429.5 | 2,859.0 | 1,429.5 | 2,859.0 | 5,718.1 |
| ML-DSA-65 | 490.1 | 980.2 | 1,960.4 | 980.2 | 1,960.4 | 3,920.8 | 1,960.4 | 3,920.8 | 7,841.7 |
| SLH-DSA-SHA2-128s | 718.0 | 1,435.9 | 2,871.9 | **1,435.9** | 2,871.9 | 5,743.8 | 2,871.9 | 5,743.8 | 11,487.5 |

**One real data point (added in v0.11.0, as of 2026-12-09, not live).**
Blockchain.com's public chart "Number of Unspent Transaction Outputs"
(https://www.blockchain.com/explorer/charts/utxo-count) gave **162,652,733**
UTXOs at 2026-12-09 06:14 UTC, the latest point when retrieved on
2026-12-15. The chart excludes OP_RETURN outputs, so it is close to, but not
the same as, Bitcoin Core's `gettxoutsetinfo` count. Stored as
`pq.migration.UTXO_SET_SNAPSHOT`. The same model at that count:

| Scheme | 162.65M (real), 100% | 162.65M, 50% | 162.65M, 25% |
|---|---|---|---|
| Schnorr (Taproot key path) | **125.4** | 250.8 | 501.5 |
| Falcon, signature only | 469.3 | 938.6 | 1,877.3 |
| ML-DSA-44 | **1,162.6** | 2,325.1 | 4,650.3 |
| ML-DSA-65 | 1,594.3 | 3,188.7 | 6,377.3 |
| SLH-DSA-SHA2-128s | **2,335.6** | 4,671.2 | 9,342.4 |

The real count sits between the 100M and 200M scenarios: about 4 months of
full blocks with Schnorr-sized spends, and about 3.2 years with ML-DSA-44.

The whitepaper says that "at the current transaction rate, the migration
would take several months even if the network processed only asset
migrations". In this model, Schnorr-sized transactions at 100M UTXOs and 100%
of block space take 77.1 days, about 2.5 months; post-quantum signatures
take years: ML-DSA-44 714.8 days, SLH-DSA-SHA2-128s 1,435.9 days. The model
does not reproduce the whitepaper's calculation, whose inputs are not
known here.

![migration](out/migration_days.png)

## What did not match exactly

- **The prompt's "about 1029" and "about 2068" vbytes**: the exact weight /
  4 is 1029.25 and 2067.75. Bitcoin Core's vsize rounds up, giving 1030 and
  2068. The days above use the unrounded figures.
- **Signing is not exactly half the chain work.** The message digits average
  (w - 1)/2 as predicted (485.3 against 480 for w = 16), but the checksum
  digits are not uniform: the top checksum digit is always small, so signing
  costs less than half for w = 256 (share 0.4857).
- **The WOTS reuse pilot ran lower.** A development pilot measured 5 of
  2,000,000 at q = 4; this run measured 93 of 20,000,000, 4.65e-06. The pilot's
  five events are too few to call this a disagreement. No closed form for the
  checksum case was derived, so experiment 5 has no exact prediction.
- **The checksum prediction was wrong.** `out/predictions.json` expected
  reuse forgeries with the checksum to be far below the no-checksum figures;
  they were not (93 against 122 at q = 4). Once several signatures have
  revealed low digits, the checksum chains are just as exposed as the message
  chains.
- **Falcon rows are underestimates**: the public key size could not be
  verified, so it is left out of the witness.
- **LWE B = 4** saw 2 failures in 200,000 (1e-05 against 1.211e-05); the
  interval covers the prediction, but two events say little.

## What it cannot do

- **No ML-DSA, SLH-DSA or Falcon implementation.** Their sizes are quoted
  from the standards; nothing here is compatible with them.
- **WOTS+-style only, not RFC 8391**: same sizes and hash counts, different
  bytes. The Merkle signature is XMSS-style, not XMSS.
- **The toy LWE is insecure**: n = 16 and q = 257 are tiny, and it encrypts
  one bit; it shows the hard problem, not a usable scheme.
- **The migration model ignores fees, the mempool, batching, signature
  aggregation and proposals that change block size or witness rules**, and
  the UTXO counts are scenarios.
- **Stateful risks are real**: a Merkle signer that loses or rolls back its
  state reuses one-time keys, as the state-loss lesson shows.

## Quantum note

Labs 3 and 6 showed why ECDSA and Schnorr fall to Shor's algorithm; this lab
shows what replaces them and what it costs. Hash-based signatures lose only a
square root to Grover, so 32-byte hashes keep a wide margin; lattice schemes
rest on LWE, for which no fast quantum algorithm is known. The cost is size:
Falcon's signature (about 1280 bytes) is roughly 18 to 20 times an ECDSA
signature (64 to 73 bytes), and ML-DSA-44's signature and key together
(3,732 bytes) make a migration transaction about 9 times a Taproot spend.
Lab 6 put a fast, primed quantum attack at about 9 to 12 minutes per key, a
race against each spend; the migration in this model takes months even with
Schnorr-sized transactions and years with post-quantum ones. Migration has to
start well before such a machine exists, not after.

## Used by

- A useless-data study on migration timelines and block space
  (`pq.costs.migration_tx_vbytes`, `pq.costs.migration_days`, `pq.costs.PQ_SIZES`).
