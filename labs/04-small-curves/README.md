# Lab 4: Breaking small curves

Code: `src/cipherlab/ec/toycurves.py` (secp256k1-shaped toy curves),
`src/cipherlab/ec/ecdlp.py` (the attacks), and the Lab 4 part of
`src/cipherlab/ec/costs.py`. Tests: `tests/test_ec_toycurves.py`,
`tests/test_ec_ecdlp.py`, `tests/test_ec_lessons_lab04.py`. Experiments:
`experiments.py`, outputs in `out/`.

> **Learning code only.** These attacks run on toy curves of 12 to 48 bits.
> Nothing here was run against secp256k1 or any real key.

## What security problem this solves

Lab 3 assumed that the best classical attack on a well-chosen 256-bit curve
costs about 2^128 group operations. This lab measures the generic attacks on
small curves with the same shape as secp256k1 (y^2 = x^3 + b) and checks
three things a curve and its implementation need:

- **About 128-bit classical security from a 256-bit order.** Generic attacks
  cost about sqrt(n), not n, so a 256-bit order gives about 2^128 work.
- **A prime group order.** If n has only small prime factors, Pohlig-Hellman
  splits the problem into small ones and the curve is weak whatever its size.
  secp256k1's n is prime.
- **Point validation.** If an implementation multiplies a received point
  without checking that it is on the curve, an attacker can send points from
  other curves with small subgroups and learn the private key piece by piece.

## How each attack works

- **Toy curves** (`toycurves`). For a prime p = 1 (mod 3), every curve
  y^2 = x^3 + b has one of six group orders, p + 1 - T with T built from the
  solution of 4p = t^2 + 3v^2 (Cornacchia's algorithm). So prime-order and
  smooth-order curves can be made without counting points. The tests check
  the six orders against brute-force counts at p = 7, 13, 103, 1009, 10009 and
  19993, and that b = 7 over secp256k1's p gives secp256k1's n exactly.
- **Brute force.** Add G to itself until reaching Q. About n/2 operations.
- **Baby-step giant-step.** Store sqrt(n) "baby steps" jG in a table, then
  take "giant steps" Q - i*m*G until one lands in the table. About 1.5 sqrt(n)
  operations, but it needs sqrt(n) memory.
- **Pollard rho as a birthday search.** Walk pseudo-randomly through points
  of the form aG + bQ (an r-adding walk with r = 20: add one of 20 fixed
  random points, chosen by the current x-coordinate). After about
  sqrt(pi n / 2) steps the walk repeats a point: the same square-root law as
  the birthday collisions in Lab 1, where truncated SHA-256 needed about
  1.2533 * 2^(k/2) tries for a k-bit collision. Two ways to reach one point give aG + bQ = a'G + b'Q, so
  d = (a - a')/(b' - b) mod n. The repeat is found with **Brent's cycle
  detection**, which needs almost no memory.
- **The negation map.** P and -P share an x-coordinate, so the walk can treat
  them as one class and run on n/2 classes: about sqrt(2) fewer steps. The
  catch is "fruitless cycles", where the walk bounces between two points
  forever without learning anything. They are detected (a 2-cycle check every
  step, a checkpoint every 48 steps for longer ones, and Brent's detector for
  the rest) and escaped by doubling the cycle's point with the smallest x.
- **Pohlig-Hellman.** Factor n = q1^e1 * q2^e2 * ...; solve d mod each q^e in
  a small subgroup with BSGS; glue the pieces together with the Chinese
  remainder theorem (Lab 2's `crt`). The cost follows sqrt(largest q), not
  sqrt(n).

Speed note: the attack loops use a lean affine group law on `(x, y)` tuples
with the same formulas as Lab 3's `ec.curve.add` (checked against it in the
tests), because Lab 3's validated `Point` objects are about ten times slower.

### Lesson tests

| Test | What it shows | Real defence |
|---|---|---|
| `test_lesson_prime_order_matters` | On a 64-bit curve whose order has only prime factors up to 2^16, Pohlig-Hellman recovers d in 1,689 group operations; on a prime-order 64-bit curve it is one BSGS on the whole order, about 2^32, no faster than rho | A prime group order (secp256k1's n is prime) |
| `test_lesson_invalid_curve_attack` | A victim that computes d * P without checking P is on the curve leaks d modulo the small factors of the other five j=0 orders; on a 48-bit toy curve the leak covers all of d | Point validation (Lab 3, lesson 4) |

## Results

Run `python3 labs/04-small-curves/experiments.py` (seed `20261203`, 4 worker
processes, every trial seeded on its own; **213 s** total). Predictions are
written to `out/predictions.json` before anything runs; numbers are in
`out/results.json`, per-trial data in `out/*.csv`.

**Sizes chosen.** Every trial uses its own random prime-order j=0 curve.
Brute force: orders of 12 to 24 bits in steps of 2, 12 trials each. BSGS:
16 to 40 bits in steps of 4, 20 trials each. Rho and negation-map rho: 16 to
40 bits in steps of 4, 60 trials each, both run on the same curve and target.
Pohlig-Hellman: 48 curves of about 40 bits, 8 in each bucket of largest prime
factor 12, 16, 20, 24, 28 and 32 bits, found by factoring the six orders of
1,500 random 40-bit primes.

| Experiment | Prediction | Observed (95% CI) | Verdict |
|---|---|---|---|
| 1. Brute force slope, log2(work) on log2(n) | 1.0 | **0.9788** [0.9411, 1.0166] | matches |
| 2. BSGS time slope | 0.5 | **0.497** [0.4924, 0.5016] | matches |
| 2. BSGS memory (table) slope | 0.5 | **0.4998** [0.4996, 0.5] | matches |
| 2. BSGS work / sqrt(n) | about 1.5 | **1.5361** [1.4856, 1.5867] | matches |
| 3. Rho slope (steps to the first repeated point) | 0.5 | **0.5007** [0.4936, 0.5079] | matches |
| 3. Rho steps / sqrt(n), pooled over 420 runs | 1.2533 (ideal walk) | **1.2435** [1.1831, 1.304] | matches (0.8% under ideal) |
| 3. Rho work with Brent detection / sqrt(n) | measured only | **1.9686** [1.8547, 2.0824] | measurement |
| 4. Negation-map speedup | 1.414 | **1.335** [1.221, 1.463] | matches, point estimate low |
| 4. Fruitless cycles | measured only | **23.41** 2-cycles per 1000 steps; 0.598 longer ones per 1000 steps; 0 restarts | measurement |
| 5. Pohlig-Hellman slope, BSGS on the largest factor, on log2(q) | 0.5 | **0.4871** [0.4765, 0.4978] | close, CI just below 0.5 |
| 5. Pohlig-Hellman slope, total work | 0.5 | **0.3435** [0.3205, 0.3664] | lower (overhead, see below) |
| 6. Invalid-curve leak, 48-bit toy curve | all of d | **39.8** bits from 8 queries; the last 7.84 bits in 26 operations with the public key; d recovered | matches |

Slope CIs use t quantiles on log2(mean work) per size (5 df for every
size-based fit; 46 df for Pohlig-Hellman, fitted per curve). The negation-map
CI is a bootstrap over the 420 paired runs.

![generic attacks](out/generic_attacks.png)
![Pohlig-Hellman](out/pohlig_hellman.png)

### The invalid-curve attack on secp256k1's twists (factored, not attacked)

y^2 = x^3 + b for the other five classes of b over secp256k1's real p has
orders of 256 or 257 bits. Factored with trial division to 2^20 and Pollard
rho (2^23 steps per cofactor):

| Twist order | Prime factors found (bit sizes) | Unfactored composite |
|---|---|---|
| 256 bits | 2, 2, 35 | 219 bits |
| 256 bits | 17, 24, 29, 188 | none |
| 257 bits | 2, 8, 15 | 233 bits |
| 257 bits | 2, 4, 12, 15, 220 | none |
| 257 bits | 2, 3, 14, 23, 34 | 180 bits |

Across all five, **14 distinct odd primes up to 2^35** appear (3, 7 and 13 as
squares). Counting only the primes themselves, they cover **228.3 bits** of d
(236.4 bits if the squares can also be used). The largest is 35 bits, so each
piece is one BSGS of at most about 2^18 operations, and the remaining
27.7 bits are a search of about 2^14 operations given the public key. So an
implementation that multiplied unchecked points on secp256k1 would leak its
whole private key to a handful of crafted points. This is a model computed
from the factorizations above; no attack was run on secp256k1. The three
unfactored composites resisted 2^23 rho steps, so they probably have no
factors below about 2^40, but that is not proven.

### Extrapolation to secp256k1 (model output, not measured)

Using the measured constants (`ec.costs.secp256k1_rho_extrapolation()`):

| | Group operations |
|---|---|
| Plain rho, 1.2435 sqrt(n) | **2^128.31** |
| With the negation map (/1.335) | **2^127.9** |
| Also with the GLV endomorphism (/sqrt(3), prior-only) | **2^127.11** |
| Time at an ASSUMED 10^12 group operations per second, negation map | about **1e+19 years** |

The 10^12 per second rate is an illustrative assumption, not a benchmark of
any real hardware. For scale, this lab's pure Python managed well under 10^6
per second on one core.

**The GLV endomorphism** (prior-only). secp256k1 has a fast map
lambda * (x, y) = (beta * x, y), where lambda and beta are cube roots of unity
(libsecp256k1, `src/scalar_impl.h`; the test `test_secp256k1_endomorphism`
checks lambda against a locally computed beta). Combined with negation, each
point has up to 6 equivalent points, so a walk on those classes would need
about sqrt(6) fewer steps than plain rho, an extra sqrt(3) over negation.
This lab neither implements nor measures that; the factor is an expectation.

## What did not match exactly

- **The negation-map speedup came in under sqrt(2)**: 1.335 against 1.414,
  though the CI [1.221, 1.463] covers 1.414. Fruitless 2-cycles appeared 23.41
  times per 1000 steps, and each costs 2 to 3 wasted steps (the bounce plus
  the escape), about 5 to 7% overhead; 1.414 / 1.06 is about 1.33.
- **Pohlig-Hellman's slope is below 0.5.** BSGS on the largest factor alone
  gives 0.4871 [0.4765, 0.4978], just under 0.5. All BSGS work together gives
  0.437 and total work 0.3435, because at small q the smaller factors and the
  O(log n) scalar multiplications are a large share of the work. At a 12-bit
  largest factor the overhead is most of the cost; by 32 bits it is not.
- **On the experiment's 48-bit toy curve, prime factors up to 2^20 leaked
  only 39.8 of the 48 bits.** The last 7.84 bits took 26 operations using the
  public key. The lesson test's curve leaked all of d without that step.
- **The r-adding walk was not measurably worse than an ideal random walk**:
  1.2435 against 1.2533, 0.8% under, inside the CI. The expectation that such
  walks are "a little worse" is not visible at this precision.
- **Rho with Brent's cycle detection spends 1.9686 sqrt(n)**, about 1.6 times
  the steps to the first collision, because Brent only notices the cycle some
  time after entering it. Distinguished-point methods avoid most of this.
- **Three of secp256k1's five twist orders are not fully factored** (219-,
  233- and 180-bit composites remain).

## What it cannot do

- **Small curves only; the 256-bit figures are extrapolations.** The largest
  measured order is 40 bits (48 bits for the invalid-curve lesson). Everything
  about secp256k1 is a model built on those measurements.
- **Single-core pure Python.** Real attacks use parallel collision search with
  distinguished points across many machines, and optimised arithmetic. No
  reference for parallel collision search could be fetched from this session,
  so none is cited.
- **The GLV factor is not measured**, only the endomorphism behind it is checked.

## Quantum note

Classical rho on secp256k1 needs about 2^127.9 group operations even with the
negation map, about 1e+19 years at an assumed 10^12 operations per second.
Shor's algorithm needs no such search: the whitepaper cited in Lab 3's quantum
note estimates 18 to 23 minutes on its hypothetical machine, or about 9 or 12
minutes from a precomputed "primed" state once a public key appears. That gap,
from billions of billions of years to minutes, is the whole reason for the
whitepaper, and it is the classical vs quantum security margin the ladder
promised for Labs 3 and 4.

## Used by

- **Lab 6** (quantum cost calculator): `ecdlp_rho_work` and
  `secp256k1_rho_extrapolation` are the classical side of the comparison.
- A future useless-data study on classical vs quantum security margins.
