# Lab 10: Biased-nonce lattice recovery (advanced extension)

> **Toy keys and simulated signatures only.** Every private key, nonce and
> signature in this lab is generated inside the lab with a fixed seed. Nothing
> here takes, reads or processes a real key, a real signature, a real address
> or any blockchain data. The lab is a defence demonstration: it shows why a
> biased nonce breaks ECDSA and why RFC 6979 deterministic nonces fix it.

Code: `src/cipherlab/lattice/` (`lll`, `hnp`, `oracle`, `costs`), reusing
Lab 3's ECDSA (`ec.ecdsa.sign`, its RFC 6979 path, `ec.curve`), Lab 4's
prime-order toy curves (`ec.toycurves.make_prime_order_curve`) and Lab 2's
`modinv`. Tests: `tests/test_lattice_*.py`. Experiments: `experiments.py`,
outputs in `out/`. Learning code only, not constant-time.

## What security problem this is about

An ECDSA signature s = k^-1 (h + r d) mod n hides the private key d behind
the nonce k. The nonce must be uniform, secret and never reused. Lab 3
showed the bluntest failure: one nonce used twice gives d with two lines of
algebra. This lab is scarier: **no reuse is needed**. If every nonce merely
has a few predictable bits (top bits zero, bottom bits zero, or a known
window), each signature becomes a near-equation for d, and enough of them
pin d down. A signer that looks fine signature by signature can still give
its key away in aggregate.

## How it works

- **Each signature is a near-equation.** Rearranged, every signature says
  k = t d + u (mod n) with public t = r/s and u = h/s. If k is known to be
  small (below n / 2^L when L bits leak), then t d + u is close to a multiple
  of n: a "hidden number problem" (Boneh and Venkatesan; Nguyen and
  Shparlinski for DSA/ECDSA).
- **Stack them into a lattice.** One relation eliminates d; the rest become
  rows of a lattice in which the vector made of the (centred) nonces is
  unusually short. The basis (dimension equal to the number of signatures)
  has n on the diagonal, the ratios t_i/t_0 in one row, the offsets in
  another, and an embedding entry so the answer appears as a lattice vector.
- **Centering halves the bound.** Writing each nonce as k = c + B/2 with
  |c| <= B/2 halves every entry of the hidden vector. That is worth about
  one leaked bit per signature (experiment 4).
- **LLL finds short vectors.** The Lenstra-Lenstra-Lovasz algorithm turns
  any basis into one of short, nearly orthogonal vectors. When enough bits
  have leaked, the hidden vector is the shortest one, LLL returns it, and d
  is read off one coordinate.
- **Check before claiming.** A candidate d is kept only if it reproduces a
  held-out signature that was not used in the lattice: k = s^-1 (h + r d)
  must give x(kG) mod n = r.
- **How many signatures?** Information alone needs m x L > log2(n). The
  Gaussian heuristic (the expected length of a lattice's shortest vector)
  gives this lab's lattice the rule m (L - 0.2547) > log2(n) + 1.25
  (`costs.gh_min_signatures`), or m (L - 1.2547) without centering. It also
  caps the gap between the hidden vector and other lattice vectors at
  2^(L - 0.2547) however many signatures are added, which is why 1-bit leaks
  stay out of reach of plain LLL.
- **Variants.** `recover(..., variant="msb")` (top bits zero), `"lsb"` (bottom
  bits zero: multiply through by 2^-L) and `"fixed-window"` (top bits equal a
  known pattern: subtract it).
- **Two exact LLLs.** `lll` keeps Gram-Schmidt data as `fractions.Fraction`;
  `lll_int` is the all-integer version of the same algorithm (Cohen,
  Algorithm 2.6.7) and returns identical bases (tested); the attacks use it
  because it is faster.
- **Low-S is switched off in the biased signer.** Lab 3's default signer
  replaces s by n - s when s > n/2, which turns the nonce into n - k and hides
  the bias in half the signatures. The lab's biased oracle signs with
  `low_s=False`; handling low-S is left out.

### Lesson tests

| Test | What it shows | The defence |
|---|---|---|
| `test_lesson_a_few_bits_is_enough` | On a 64-bit toy curve, 4 leaked bits per nonce and 31 signatures recover 3 of 3 toy keys | RFC 6979: deterministic, unbiased nonces leak no bits |
| `test_lesson_rfc6979_resists` | The same attack on 31 clean signatures from Lab 3's RFC 6979 signer, assuming 4 or 8 leaked bits, finds nothing | RFC 6979 |
| `test_lesson_one_bit_known_answer` | On a 16-bit toy curve, brute force over every key finds exactly one key consistent with 40 one-bit-biased signatures; of 10 lattice attempts with 60 signatures each, 1 recovers a key and it is that key | RFC 6979 |

A slow test also recovers a toy key on full-size secp256k1 from 41
signatures with 8 leaked bits each.

## Results

Run `python3 labs/10-hnp-lattice/experiments.py` (seed `20261214`, about
330 s). Predictions are written to `out/predictions.json` before anything
runs; numbers are in `out/results.json`.

Pure-Python LLL on secp256k1-size lattices takes about a minute per attack at
40 signatures, so the sweeps use a prime-order toy curve from Lab 4 with
log2(n) = 31.3 (n = 2636524159) and compare thresholds through the ratio
signatures x leaked bits / log2(n). Full-size secp256k1 runs are limited to
the 8-bit leak.

**1. The threshold** (toy curve, centred, msb-zero nonces; 40 toy keys per
cell, 20 for 1 bit). Signatures include the held-out one.

| Leaked bits | Predicted: rule x1.3 | Predicted: Gaussian heuristic | Observed 50% point | 10% to 90% | Example cells, recovered (95% CI) |
|---|---|---|---|---|---|
| 8 | 6 | 6 | **4.645** | 4.129 to 5.556 | 5 signatures: 0.775 [0.625, 0.8768]; 6: 1.0 [0.9124, 1.0] |
| 4 | 11 | 10 | **8.533** | 8.0 to 9.333 | 9: 0.85 [0.7093, 0.9294]; 10: 1.0 [0.9124, 1.0] |
| 3 | 14 | 13 | **11.31** | 10.21 to 13.71 | 12: 0.75 [0.5981, 0.8581]; 16: 1.0 [0.9124, 1.0] |
| 2 | 21 | 20 | **19.56** | never reaches 90% | 24: 0.725 [0.5717, 0.8389]; 64: 0.55 [0.3983, 0.6929] |
| 1 | 41 | 45 | **none** | | 0 of 80 attacks (30 to 90 signatures) |

- For 3 to 8 bits the transition is sharp: from 10% to 90% recovery the
  signature count grows by a factor of only 1.167 to 1.345, and every cell
  from 1.534 times log2(n) bits of leakage upward recovered 40 of 40 keys.
- The observed 50% points sit below both predictions, by 0.4 to 2.7
  signatures.
- 2-bit leaks stall: recovery peaks at 0.725 and stays near 0.55 to 0.7 out
  to 64 signatures. 1-bit leaks never succeed, as the Gaussian heuristic
  predicted.

On secp256k1 (one toy key per run, 8 leaked bits): 37 signatures **failed**
(gap 0.5832 bits by the heuristic, 41.2 s); 41 signatures **recovered** the
key (gap 1.282 bits, 61.0 s). The predictions were 35 (heuristic) and 42
(rule x1.3).

![threshold](out/threshold.png)

**2. Margin above threshold** (pooled from experiment 1). Predicted: a sharp
rise near ratio 1 to 1.3, near-certain by about 1.5.

| Ratio m L / log2(n) | 2-8 bits: recovered (95% CI) | 1-8 bits: recovered (95% CI) |
|---|---|---|
| 0.8 to 1.0 | 0.0125 [0.00221, 0.06746] | 0.01 [0.001767, 0.05449] |
| 1.0 to 1.15 | 0.06667 [0.03417, 0.1261] | 0.06667 [0.03417, 0.1261] |
| 1.15 to 1.3 | **0.785** [0.723, 0.8363] | 0.785 [0.723, 0.8363] |
| 1.3 to 1.5 | **0.9625** [0.8955, 0.9872] | 0.77 [0.6785, 0.8416] |
| 1.5 to 2.0 | 0.9361 [0.906, 0.9571] | 0.8868 [0.851, 0.9149] |
| 2.0 to 3.0 | 0.8938 [0.8552, 0.923] | 0.8412 [0.7985, 0.8762] |
| 3.0 and above | 0.7083 [0.6216, 0.7822] | 0.7083 [0.6216, 0.7822] |

The sharp rise between ratio 1.0 and 1.3 is there. "Near-certain by 1.5"
holds for 3 to 8 bits (40 of 40 in every such cell) but not pooled: above
ratio 1.5 the only cells that still fail are 2-bit ones, and two of the three
cells above 3.0 are 2-bit ones.

![margin](out/margin.png)

**3. LLL cost** (one run per dimension, this machine; a measurement, no
sharp prediction):

| Lattice | Dimensions | Fitted log-log slope |
|---|---|---|
| integer LLL, 32-bit order | 10 to 120 | **2.807** |
| integer LLL, secp256k1 order | 8 to 28 | **4.442** |
| Fraction LLL, 32-bit order | 8 to 20 | 2.561 |

The secp256k1 lattices took 15.48 s at dimension 28 and the full attacks
41.2 s and 61.0 s at 37 and 41. At dimension 20 the Fraction version was
2.813 times slower than the integer one. The slope depends on entry size: 2.8
with 32-bit entries, 4.4 with 256-bit ones, against the "roughly cubic to
quartic" expectation.

![lll cost](out/lll_cost.png)

**4. Centering helps.** Predicted: centering saves about one bit.

| Leaked bits L | Centred 50% point | Not centred 50% point | Centred 50% point at L - 1 bits |
|---|---|---|---|
| 8 | 4.645 | 5.355 | not tested |
| 4 | 8.533 | **11.43** | **11.31** |
| 3 | 11.31 | **19.33** | **19.56** |
| 2 | 19.56 | none (0 of 80) | none (0 of 80 at 1 bit) |

An uncentred attack with L bits behaves like a centred one with L - 1 bits:
11.43 against 11.31 signatures, and 19.33 against 19.56. The prediction
holds.

![centering](out/centering.png)

**5. RFC 6979 control.** The same attack, at every signature count and leak
size of experiment 1, on clean signatures from Lab 3's RFC 6979 signer:
**0 of 36** recoveries on the toy curve (95% CI 0 to 0.09642), and 0 of 1
on secp256k1 with 41 signatures (the count that broke the biased signer).
Predicted 0.

**6. Why 2-bit attacks stall** (a diagnostic added after the first run,
declared in `out/predictions.json`; 15 attacks per row, 2 leaked bits):

| Signatures | Recovered | Failures where the key's vector was shorter than everything LLL returned |
|---|---|---|
| 24 | 12 | 3 of 3 |
| 40 | 11 | 4 of 4 |
| 64 | 7 | 8 of 8 |

In every failure the answer was in the lattice and shorter than anything LLL
found: the limit is LLL's reduction quality, not the lattice. More signatures
raise the gap towards its ceiling of 2^(2 - 0.2547), but LLL's output gets
worse as the dimension grows, so adding signatures stops helping. Stronger
reduction (BKZ) is the standard fix and is not built here.

## What did not match exactly

- **"Near-certain by ratio 1.5" fails for 2-bit leaks**, and so pooled:
  2-bit attacks stall near 0.55 to 0.7 because of LLL's limited reduction
  quality (experiment 6), not missing information.
- **Thresholds came in 0.4 to 2.7 signatures below both predictions** on the
  toy curve (for example 4.645 against 6 for 8 bits). The Gaussian heuristic
  describes an average lattice and is loose in small dimensions; the held-out
  check rules out false positives.
- **secp256k1 needed more than the heuristic's 35 signatures**: 37 failed and
  41 succeeded, one toy key each, close to the rule's 42.
- **The LLL slope was 4.442 on 256-bit lattices**, above the expected
  quartic, and 2.807 on 32-bit ones, below cubic. The fitted model,
  extrapolated to dimension 41, predicts about 99 s against the 61.0 s
  measured.
- **The prompt asked for a test that every LLL output vector is at least as
  short as the input's shortest.** LLL does not promise that: in the tests,
  seed 1 gives a first reduced vector of squared length 1845 against an
  input vector of 1673. The tests check the provable bound
  |b_1|^2 <= 2^(n-1) lambda_1^2 instead.
- **The 1-bit known-answer test succeeded in only 1 of 10 lattice attempts**;
  brute force is what pins the key down there.

## What it cannot do

- **Toy keys only**: every key and signature is generated inside the lab.
- **Pure-Python LLL limits dimension**: about a minute per attack at 40
  signatures on secp256k1, so small leaks (needing 70 to 350 signatures at
  full size) were only run on a 32-bit toy curve.
- **No BKZ** or other stronger reduction, so 2-bit leaks stall and 1-bit
  leaks fail; real attacks on small leaks use stronger tools.
- **Single-bit cases need many signatures** and, with LLL alone, did not
  succeed above a 16-bit toy curve.
- **Low-S normalisation is switched off** in the biased signer; real
  signatures would need the sign ambiguity handled.

## The defence

**Use RFC 6979 deterministic nonces (Lab 3's default signer).** The nonce
is HMAC-derived from the private key and the message hash, so it is
unpredictable to anyone without the key, never repeats for different
messages, and does not depend on the quality of a random number generator.
Experiment 5 and the lesson tests ran exactly the attack that breaks the
biased signer against Lab 3's RFC 6979 signer: 0 recoveries.

Real-world context: Breitner and Heninger, "Biased Nonce Sense: Lattice
Attacks against Weak ECDSA Signatures in Cryptocurrencies", IACR ePrint
2019/023, applied this family of attacks to signatures found in practice. No
figures from that paper are quoted here. Two widely reported nonce failures
are often cited as motivation for deterministic nonces: a game console
signing key exposed by a constant nonce, and Android wallets that leaked
keys through a faulty random number generator in 2013. I could not verify
from this session which hardware wallets and libraries adopted RFC 6979, or
when, so no adoption history is given; check primary sources before relying
on one.

## Quantum note

This is a **classical** break of weak randomness, orthogonal to Shor's
algorithm (Lab 6). Both end at "the key is gone", by different routes: Shor
needs only the public key and a large quantum computer; this attack needs no
quantum computer, just signatures with a few predictable nonce bits. Good
nonces do not protect against a quantum attacker, and a quantum attacker is
not needed when nonces are biased. Post-quantum signatures (Lab 8) remove the
discrete-log target but bring their own randomness and state requirements:
Lab 8's state-loss lesson is the same lesson about secret-dependent material
used twice.

## Used by

- A possible useless-data study on signature-quality auditing, on simulated
  data only (`lattice.costs.gh_min_signatures`, `hnp_min_signatures`,
  `lll_time_estimate`).
