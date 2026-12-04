# Lab 7: Commitments and zero-knowledge

Code: `src/cipherlab/zk/` (`pedersen`, `schnorr_id`, `fiat_shamir`, `shamir`,
`reserves`, `costs`), reusing Lab 1's Merkle rules, Lab 3's curve arithmetic
and tagged hashes, Lab 4's toy curves and attacks, and Lab 2's `modinv`.
Tests: `tests/test_zk_*.py`. Experiments: `experiments.py`, outputs in `out/`.

> **Learning code only.** Not constant-time; never use it with real secrets or funds.

## What security problem this solves

- **Proving without revealing.** Show you know a secret key, or that a
  circuit works, without handing over the key or the circuit. This is how
  the whitepaper proved its quantum circuits exist without publishing them,
  and how exchanges prove what they owe customers.
- **Commitments that hide or bind.** Fix a value now and reveal it later. A
  commitment can be perfectly hiding (Pedersen) or perfectly binding in
  practice (Lab 1's hash commitment), but not both.
- **Splitting trust.** Shamir secret sharing lets t of n people rebuild a
  key, while any t - 1 of them learn nothing.
- **Proving solvency.** A Merkle sum tree commits to every customer balance
  and the total, so each customer can check they are counted.

## How it works

- **Pedersen commitment.** C = m*G + r*H. H is a "nothing up my sleeve"
  point: the tagged hash of `cipherlab/pedersen/H/v1` as an x-coordinate,
  stepped up until it lies on secp256k1, so nobody knows t with H = t*G.
  Commitments add: C1 + C2 commits to m1 + m2.
- **Commit, challenge, respond** (Schnorr identification). To show they know
  x with X = x*G, the prover sends R = k*G, the verifier sends a random
  challenge c, the prover answers s = k + c*x, and the verifier checks
  s*G = R + c*X.
- **Why two answers mean "the prover knows it".** Two accepting answers to
  one R give x = (s1 - s2)/(c1 - c2). This is special soundness, and it is the
  same algebra as Lab 3's ECDSA nonce-reuse attack: one nonce answered twice
  gives up the key.
- **Why a simulator means "you learn nothing".** Anyone can make an
  accepting transcript without x: pick c and s first, then set R = s*G - c*X.
  If real and simulated transcripts look the same, a real one teaches nothing
  the verifier could not have made alone (honest-verifier zero-knowledge).
- **Fiat-Shamir: the hash plays the verifier.** Set c = H(G, X, R, message),
  with Lab 3's tagged hash, and the proof needs no interaction. This is the
  same structure as a BIP-340 Schnorr signature, whose challenge
  e = hash_BIP0340/challenge(R || P || m) also commits to the public key.
  Leave X out of the hash ("weak" Fiat-Shamir) and proofs can be forged.
- **Shamir: t points fix a polynomial.** The secret is f(0) of a random
  polynomial of degree t - 1; share i is (i, f(i)). Any t shares rebuild f
  by Lagrange interpolation; t - 1 shares fit every possible secret equally
  well. Like an m-of-n multisig, no single key holder can move funds alone.
- **Merkle sum trees.** Each node is (hash, sum), with the parent hash
  covering both children's hashes and sums, using Lab 1's leaf/node prefixes
  and split. A customer checks their leaf against the root with the sibling
  (hash, sum) at each level.

### Lesson tests

| Test | What it shows | Real defence |
|---|---|---|
| `test_lesson_trapdoor_opens_to_anything` | A committer who knows t = log_G(H) opens one commitment to any value: r' = r + (m - m')/t | Make H by hashing, so nobody knows t |
| `test_lesson_quantum_flip_side` | On a 24-bit toy curve, Lab 4's BSGS finds t = log_G(H), then the trapdoor opening works; on a 10-bit curve every message has exactly one opening r (perfect hiding). At full size, Shor's algorithm would do the BSGS step | Hash-based binding (Lab 1) or post-quantum commitments for long-lived binding |
| `test_lesson_weak_fiat_shamir_forgery` | With c = H(R) only, choosing r and s and then X = (s*G - R)/c gives a valid "proof" for a key whose secret nobody knows; strong Fiat-Shamir rejects it | Hash the statement X (and G, and the message) |
| `test_lesson_negative_balance` | A fake account with a balance of -10,000 cuts reported liabilities by 10,000 and every real customer's naive check still passes; with strict checks 3 of 7 customers catch it | Reject negative values at every node; customers check every sum on their path is non-negative and no smaller than its child |

The weak Fiat-Shamir mistake is not only a textbook one: Dao, Miller, Wright
and Grubbs, "Weak Fiat-Shamir Attacks on Modern Proof Systems", IEEE S&P 2023
(https://eprint.iacr.org/2023/691), found 36 weak Fiat-Shamir implementations
affecting 12 proof systems.

## Results

Run `python3 labs/07-zero-knowledge/experiments.py` (seed `20261206`, about
85 s). Predictions are written to `out/predictions.json` before anything runs;
numbers are in `out/results.json`. Small-group experiments use a Lab 4
prime-order toy curve with order n = 3583.

**1. Soundness of Schnorr identification.** A prover without x guesses the
challenge in advance.

| Challenge space | Trials | Predicted success | Observed (95% CI) |
|---|---|---|---|
| 1 bit | 100,000 | 0.5 | **0.4997** [0.4966, 0.5028] |
| 4 bits | 200,000 | 0.0625 | **0.06229** [0.06123, 0.06335] |
| 8 bits | 400,000 | 0.003906 | **0.003853** [0.003665, 0.004049] |

Repeating t rounds of 1-bit challenges (100,000 trials each): t = 2 gave
0.2481 (predicted 0.25), t = 4 gave 0.06062 (0.0625), t = 8 gave 0.00404
(0.003906); 7 of 8 CIs cover 2^(-t).

**2. Zero-knowledge: real vs simulated transcripts.** 200,000 real and
200,000 simulated transcripts for one X, 8-bit challenges, chi-square tests
over all 3583 values of s and all 3583 group elements R (df 3582, 5% critical
value 3722.3 by Wilson-Hilferty).

| Test | First run: chi2 (p) | Replication, seed + 1: chi2 (p) |
|---|---|---|
| s, real vs simulated | **3768.6 (0.0137): rejected** | 3610.1 (0.3699): not rejected |
| R, real vs simulated | 3634.1 (0.2691): not rejected | 3557.8 (0.6125): not rejected |
| s real vs uniform | 3710.6 (0.0643): not rejected | 3561.5 (0.5956): not rejected |
| s simulated vs uniform | 3681.3 (0.1204): not rejected | 3582.0 (0.4999): not rejected |
| R real vs uniform | 3618.0 (0.3352): not rejected | 3587.5 (0.474): not rejected |
| R simulated vs uniform | 3526.4 (0.7444): not rejected | 3593.4 (0.4466): not rejected |
| Control: k in [0, n/4), R vs simulated | **24573.3: rejected** | **24490.4: rejected** |
| Control: k reused, R vs simulated | **39988.0: rejected** (1 distinct R in 20,000) | **39960.0: rejected** |

p-values use the normal approximation (chi2 - df)/sqrt(2 df). The test has
power: both leaky provers are rejected by an enormous margin. The biased-k
prover's s still looks uniform (chi2 3516.9, not rejected), because c*x
spreads it; the leak shows up in R.

**3. Shamir perfect secrecy** (p = 257, t = 3). Fixing 2 shares and trying
all 257 values of the third gave every secret **exactly once**, for each of
200 random share sets (chi2 0.0). With 100,000 random completions, chi2 =
246.0 against a critical value of 294.3 (df 256): not rejected.

**4. The whitepaper's fuzz-testing bound.** A "circuit" wrong on a fraction f
of inputs, with test inputs drawn from SHAKE256 of the circuit
(`fs_test_selection`), 10,000 circuits per case: **15 of 15** cases (f = 1%,
5%, 10%; N = 10 to 300) have CIs covering (1 - f)^N, for example f = 1%,
N = 100: 0.3664 [0.357, 0.3759] against 0.366.

Computed, not simulated: f = 0.01 and N = 9024 give
log2(0.99^9024) = **-130.84**, and the smallest N reaching 2^-128 at f = 0.01
is **8,828**. The task quotes the whitepaper as saying "about 2^-130"; the
whitepaper text itself could not be checked from this session.

**5. Proof-of-reserves audit power.** An exchange leaves out m accounts and
each customer checks with probability p; 200,000 simulated audits per case.

| p | m | Predicted 1 - (1 - p)^m | Observed (95% CI) |
|---|---|---|---|
| 0.01 | 10 | 0.0956 | **0.09595** [0.09467, 0.09725] |
| 0.05 | 10 | 0.4013 | **0.4003** [0.3981, 0.4024] |
| 0.01 | 100 | 0.634 | **0.6331** [0.631, 0.6352] |

With a real tree (200 customers, 10 left out, p = 0.05, 1,000 audits),
detection was 0.408 [0.3779, 0.4388] against 0.4013.

![reserves](out/reserves_detection.png)

## What did not match exactly

- **One zero-knowledge test rejected in the first run**: s, real vs
  simulated, chi2 3768.6 against 3722.3 (p about 0.0137). Both sides are
  uniform by construction, and each passed its own uniformity test; with six
  tests per run, one false rejection at 5% is not unusual, and with a
  Bonferroni correction (0.05/6) it would not reject. An independent
  replication with seed + 1, added after the first run and declared as such
  in `out/predictions.json`, rejected none of the six (smallest p 0.3699).
- **One of eight multi-round soundness CIs missed**: t = 4 gave 0.06062
  [0.05916, 0.06212] against 0.0625. With eight 95% intervals, one miss is
  within chance.
- **The negative-balance fix is only as strong as the customers who check**:
  in the lesson tree, 3 of 7 strict checks catch the fake account; the other
  4 see non-negative sums on their paths.

## What it cannot do

- **No range proofs or zkSNARKs.** Real systems hide each balance in a
  Pedersen commitment and prove it is non-negative with a range proof; that is
  how they stop negative values privately. Named here, not built.
- **Proof of reserves shows liabilities, not that assets are controlled**,
  and says nothing about off-book debts.
- **Honest-verifier zero-knowledge only**: the simulator works when the
  verifier picks challenges at random.
- **Not constant-time.**

## Quantum note

Pedersen binding and Schnorr soundness both rest on discrete logs, so Shor's
algorithm (Lab 6) breaks them: the quantum flip-side lesson does exactly this
on a toy curve with BSGS standing in for Shor. Pedersen hiding is perfect and
holds against any attacker, and hash-based Fiat-Shamir and Lab 1's hash
commitments rest on hashes, which lose only a square root to Grover. The
project's whitepaper notes do not cover which proof system the whitepaper
used for its own zero-knowledge proof, so that is not discussed here.

## Used by

- A useless-data study on proof of reserves (`zk.reserves`, `zk.costs.reserves_detection`).
- **Lab 8** (post-quantum): hash-based signatures reuse Merkle trees.
