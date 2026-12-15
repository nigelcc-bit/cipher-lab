# Lab 1: Hashing and commitments

Code: `src/cipherlab/hashing/` (`sha256`, `commit`, `merkle`, `costs`) and
`src/cipherlab/prereg.py`. Tests: `tests/test_sha256.py`, `test_commit.py`,
`test_merkle.py`, `test_prereg.py`, `test_costs.py`. Experiments:
`experiments.py`, outputs in `out/`.

## What security problem this solves

- **Integrity.** A hash is a short fingerprint of any amount of data. If the
  fingerprint matches, the data has not changed (anyone can recompute it).
- **Commitment.** Fix a value now, reveal it later, and prove you did not
  change your mind in between, without giving the value away early.
- **Membership proofs.** A Merkle root commits to a whole list; a short proof
  (about log2(n) hashes) shows one item is in it without sending the list.

## How each tool works

- **SHA-256** (`sha256.py`, FIPS 180-4). Pad the message to a multiple of 64
  bytes (a 1 bit, zeros, then the 64-bit length). For each 64-byte block,
  expand 16 words into a 64-word schedule, then run 64 rounds that mix eight
  32-bit state words with rotations, XORs, additions and the constants K.
  Add the result back into the state. The final state is the digest. It is
  checked against the four NIST vectors and 2,000 random inputs against
  `hashlib`. Everything else uses `hashlib`.
- **Commit-reveal** (`commit.py`). `SHA256(len(tag) || tag || salt || message)`
  with a 2-byte length prefix and a fresh 32-byte salt from `secrets`. Reveal
  the salt and message; the verifier recomputes and compares in constant time.
  The salt makes it hiding; the hash's collision resistance makes it binding.
- **Merkle trees** (`merkle.py`). `MerkleTree` follows RFC 6962: leaves are
  hashed with a `0x00` prefix, internal nodes with `0x01`, and the tree splits
  at the largest power of two below n, so no leaf is ever duplicated.
  `bitcoin_style_root` copies Bitcoin's rules (double SHA-256, no prefixes,
  duplicate the last node on odd levels) to show what goes wrong:
  `[a, b, c]` and `[a, b, c, c]` share a root (the issue behind
  CVE-2012-2459), and a 64-byte internal node can pose as a leaf.
- **Pre-registration** (`prereg.py`). Canonicalise the spec
  (`lf+rstrip+eol/v2`: CRLF and CR become LF, trailing whitespace is stripped
  from each line, and any run of newlines at the end of the file becomes
  exactly one LF, while a file with no content stays empty), hash it, and
  write `SPEC.md.lock`. So `a`, `a\n` and `a\n\n\n` lock to the same hash, but
  any change to the content does not. `verify`
  recomputes the hash. `seeded_rng(spec, label)` derives a numpy seed from
  `SHA256("cipherlab/seed/v1" || spec_hash || label)`, so random choices
  (train/test splits, bootstrap draws) are fixed by the spec itself and the
  analyst cannot shop for a convenient seed. This is the Fiat-Shamir idea.
- **Cost model** (`costs.py`). `collision_work(bits) = sqrt(pi/2) * 2^(bits/2)`,
  `preimage_work(bits) = 2^bits`, both confirmed below on truncated SHA-256.

## Results

Run `python3 labs/01-hashing-commitments/experiments.py` (seed `20261130`,
about 80 s on one core). Predictions are written to `out/predictions.json`
before each experiment runs; full numbers are in `out/results.json`.

**Trials chosen.** Birthday: 200 trials for k = 16, 20 and 24; 100 for k = 28
and 32. Preimage: 200 for k = 8, 12 and 16; 100 for k = 20. Total runtime 79 s.

| Experiment | Prediction | Observed | Verdict |
|---|---|---|---|
| Avalanche: bits changed (n = 10,000) | mean 128, sd 8 | mean **128.11**, sd **8.10** | matches |
| Avalanche: chi-square GOF vs Binomial(256, 0.5) | not rejected at 5% | chi2 = **55.62**, df = 48, critical (Wilson-Hilferty) = **65.17** | not rejected |
| Birthday: slope of log2(mean tries) on k | 0.5 | **0.4993**, 95% CI [0.4900, 0.5086] (OLS, t with 3 df); bootstrap [0.4892, 0.5084] | matches |
| Birthday: intercept | log2(1.2533) = 0.326 | 0.283 | a little low (see below) |
| Preimage: slope of log2(mean tries) on k | 1.0 | **0.9889**, 95% CI [0.9287, 1.0491] (OLS, t with 2 df); bootstrap [0.9640, 1.0157] | matches |

Per-k mean tries (observed / predicted):

| k | Birthday | ratio | k | Preimage | ratio |
|---|---|---|---|---|---|
| 16 | 316.2 / 320.8 | 0.986 | 8 | 264.5 / 256 | 1.033 |
| 20 | 1,198.2 / 1,283.4 | 0.934 | 12 | 4,835.6 / 4,096 | 1.181 |
| 24 | 4,949.9 / 5,133.6 | 0.964 | 16 | 67,663.7 / 65,536 | 1.032 |
| 28 | 19,329.1 / 20,534.3 | 0.941 | 20 | 1,022,235 / 1,048,576 | 0.975 |
| 32 | 79,804.2 / 82,137.2 | 0.972 | | | |

**What did not match exactly.** All five birthday means came in below the
prediction (ratios 0.93 to 0.99; combined z about -2.1), which pulls the
intercept down to 0.283. A follow-up check with 20,000 trials gave 80.92
(theory 80.88) at k = 12 and 321.47 (theory 321.52) at k = 16, so the code
is right and the shortfall is sampling noise. The preimage mean at k = 12 is
2.2 standard errors high; the rest are within 1 SE. The slopes, which are
what the cost model relies on, match.

**Full SHA-256.** Collision about 2^128.3 = 4.3e38 hashes; preimage 2^256 =
1.2e77 hashes. At an **assumed** 1e21 hashes per second (an illustrative round
number of the order of the Bitcoin network's hashrate, not a live figure),
that is about **1.4e10 years** for a collision (about the age of the
universe) and **3.7e48 years** for a preimage. Bitcoin miners compute double
SHA-256 of block headers, not a generic collision search, so this is an
order-of-magnitude illustration only.

![avalanche](out/avalanche.png)
![birthday](out/birthday.png)
![preimage](out/preimage.png)

### On real data

Added in v0.11.0: Lab 1's Bitcoin-style merkle rule (double SHA-256 of
concatenated pairs, the odd node duplicated) reproduces the real merkle root
of Bitcoin block 170, `7dac2c5666815c17a3b36427de37bb9d2e2c5ccec3f8633eb91a4205cb4c10ff`,
from its two txids, and swapping their order breaks it (the order lesson behind
CVE-2012-2459). It runs through Lab 5's `merkle_root`, which applies the rule
to txids; `bitcoin_style_root` itself, which hashes raw leaves first,
reproduces the block 170 spend's txid from its raw bytes. See
`cipherlab.btc.realchain` and `tests/test_realchain.py`.

## What it cannot do

- **A hash does not hide a low-entropy input.** `SHA256(b"killed")` is
  broken by hashing the four possible outcomes and comparing. Only the salt
  makes a commitment hiding (`test_unsalted_commitment_is_not_hiding`).
- **A Merkle proof shows membership, not completeness.** It proves an item is
  in the committed list. It says nothing about what else is in the list, or
  what was left out, unless the verifier also trusts how the list was built.
- **The honest limits of prereg.** The lock proves the spec's *content*, not
  *when* it was written. Someone can edit a spec, recommit and rewrite git
  history; git commit dates can be set to anything. Stronger "it existed by
  then" evidence needs a third party:
  - pushing the lock to GitHub (the push is recorded by GitHub, which is
    harder to fake than a local commit date, though it relies on trusting
    GitHub);
  - a timestamp service such as **OpenTimestamps**, which anchors the hash
    in the Bitcoin blockchain.
  These are named as options only; neither is implemented yet.
- **SHA-256 here is not constant-time and is slow.** It is for learning.

## Quantum note

Grover's algorithm searches an unstructured space of size N in about sqrt(N)
quantum steps, so a preimage of a 256-bit hash drops from about 2^256 to about
2^128 evaluations. That is still far out of reach, and the real speedup is
smaller still: Grover's steps must run in sequence (it parallelises poorly),
and each step of a fault-tolerant quantum computer carries a large
error-correction overhead. Hashes are not what Shor's algorithm attacks; Shor
breaks the discrete-log and factoring problems behind ECDSA and RSA (Labs 3
and 6). For collisions, the quantum gain over the classical 2^128 birthday
bound is generally considered small in practice; I have not quantified it here.

## Used by

- [useless-data](https://github.com/nigelcc-bit/useless-data) studies, starting
  with **crypto-archives**: `prereg.commit` locks each study spec before data
  is touched, and `prereg.seeded_split` / `seeded_rng` fix the out-of-sample
  split and bootstrap draws from the spec.

### In use: useless-data pre-registration locks (checked 30 Nov 2026)

useless-data PR #33 (merged 30 Nov 2026) pins `cipherlab` v0.1.0 and wraps
`prereg` in `scripts/prereg.py`, which has four commands:

- `lock` freezes a study's PREREG.md (or SPEC.md) and starts a
  `prereg_history.jsonl`; `--retro` marks a study that already had results.
- `amend` accepts a change only if the old locked text is an unchanged prefix
  of the new text and the addition sits under a dated `## Revision` or
  `## Deviation` heading, then re-locks.
- `verify --all` recomputes every lock and fails CI on any mismatch.
- `order-check --all` uses git history to fail CI if a results file was
  committed before its study's lock.

State of useless-data `main` at commit 4c2ffff:

| Check | Result |
|---|---|
| Studies scanned | 7 |
| Locked | 1 of 7, as a retro-lock (crypto-archives quantum-exposed-supply) |
| Legacy, unlocked (warning only) | 6 of 7 |
| `verify --all` | exit 0 |
| `order-check --all` | exit 0; all 7 skipped (6 unlocked, 1 retro-lock) |
| Wrapper tests | 11 passed |
| CI `prereg-check` job | success |

So far, the ordering rule protects no study: the only lock is a retro-lock,
which proves the text from the day it was locked, not that it came before the
results. Study 6 (retail-vs-funds) started before the lock system merged and
was finished unlocked. The first study locked before any results will be the
first one `order-check` actually checks.
