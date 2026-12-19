# Lab 3: Elliptic curves and signatures

Code: `src/cipherlab/ec/` (`curve`, `keys`, `ecdsa`, `schnorr`, `costs`), built
on Lab 2's `modmath`. Tests: `tests/test_ec_*.py`, with the official BIP-340
vectors in `tests/vectors/`. Experiments: `experiments.py`, outputs in `out/`.

> **Learning code only.** Not constant-time, no side-channel protection. Never
> generate, store or sign with real keys using it.

## New here? Start with this

**The one idea:** multiplying a point by a number is fast. Going backwards,
from the point to the number, is so slow that nobody can do it on a 256-bit
curve. Bitcoin uses that one-way door: your private key is the number, your
public key is the point, and a signature proves you know the number without
showing it.

| Word | Plain meaning |
|---|---|
| Point | An (x, y) pair that fits the curve equation |
| Scalar | An ordinary whole number, like k in k·G |
| G (base point) | One fixed point that everyone agrees on |
| Private key d | A secret random number |
| Public key Q = d·G | The point you get by adding G to itself d times. Safe to share |
| Nonce k | A one-time secret number used inside each signature. Must never repeat |
| mod n | Wrap around at n, like a clock wraps at 12 |

The figures below were made by `diagrams.py` (seed `20261219`); their
predictions and results are in `out/diagrams/`. Smooth curves are drawn on an
illustration curve over the real numbers, not on secp256k1.

## What security problem this solves

- **Ownership through signatures.** A Bitcoin or Ethereum coin is "owned" by
  whoever can produce a signature that verifies under a public key. The
  private key d never leaves its owner; the public key Q = dG and every
  signature are public. Forging a signature, or recovering d from Q, is the
  elliptic-curve discrete-log problem (ECDLP).
- **Short keys for the same security.** The best known classical attack on a
  well-chosen curve is generic, about sqrt(n) group operations, so a 256-bit
  curve gives about 128-bit security. RSA is attacked by the number field
  sieve, which is much faster than generic, so RSA needs far bigger moduli for
  the same work. The widely quoted equivalence for 128-bit security is a
  3072-bit RSA modulus against a 256-bit curve (12 times longer); this lab's
  own heuristic model lands at about 2,538 bits (about 10 times longer; see
  Results). The NIST SP 800-57 table that the 3072 figure usually comes from
  could not be fetched from this session, so it is not cited here.

## How each tool works

- **Point addition, as a picture.** Draw the line through P and Q. It meets
  the curve y^2 = x^3 + ax + b at exactly one more point; reflect that point
  in the x-axis to get P + Q. Doubling uses the tangent at P. The point at
  infinity O is the identity, and P + (-P) = O. `Point` refuses coordinates
  that are not on the curve.

  <img src="out/diagrams/t1_point_addition.png" width="560" alt="Point addition: a blue line through P and Q meets the curve at a third point, which a green arrow flips to P plus Q; doubling uses the tangent at P">

  *In plain words:* two points on the curve combine into a third point on the curve, using a line and a flip. That is the only operation everything else is built from.

- **Double-and-add** (`scalar_mult`). The same shape as Lab 2's
  square-and-multiply: for each bit of k after the top one, double, and add P
  if the bit is 1. A 256-bit k costs 255 doublings and about 127 additions.
  The **Jacobian** version stores (X, Y, Z) and avoids a modular inverse at
  every step; it gives identical results (tested) and is about 9 to 10 times
  faster here.

  <img src="out/diagrams/t2_double_and_add.png" width="560" alt="Doubling chain G, 2G, 4G, 8G drawn as tangent and flip arrows, next to a step table computing 13 times G with 3 doublings and 2 additions">

  *In plain words:* instead of adding G to itself a huge number of times, keep doubling and add only when the binary digit is 1. The work grows with the number of digits in the key, not with the key's size: 13·G takes 3 doublings and 2 additions instead of 12 additions, and a 256-bit key takes a few hundred steps.

- **secp256k1.** y^2 = x^3 + 7 over a 256-bit prime field, cofactor 1. The
  constants come from SEC 2 version 2 (Certicom, 2010), section 2.4.1; the SEC 2
  PDF could not be fetched from this session, so the digits were copied from
  [BIP-340](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki),
  which restates them, and are guarded by tests: p = 2^256 - 2^32 - 977 is
  prime, n is prime, G is on the curve, nG = O, the Hasse bound holds, the
  x-coordinates of 2G and 3G match, and they equal the python-ecdsa package's.

  <img src="out/diagrams/t3_secp256k1.png" width="560" alt="Left: the smooth curve y squared equals x cubed plus 7 over the reals. Right: the same equation modulo 17 as 17 scattered dots">

  *In plain words:* this is the exact curve and starting point Bitcoin chose. Everyone must use the same one, so the constants are fixed and checked by tests. Over a prime field the curve is a scatter of points, not a line.

- **Keys and SEC1 encodings.** d is uniform in [1, n-1]; Q = dG. Compressed
  keys are 0x02/0x03 (y even/odd) plus x; decompression takes
  y = (x^3 + 7)^((p+1)/4) mod p, which works because p = 3 mod 4, and rejects
  any x with no y.

  <img src="out/diagrams/t4_keys.png" width="560" alt="Toy group modulo 17 with each multiple of G labelled by k, beside a box saying d to Q is easy and Q to d is hard, and the 33-byte and 65-byte key layouts">

  *In plain words:* your public key is a point; a compressed key stores only x plus one byte saying whether y is even or odd, because y can be rebuilt from x. That makes it 33 bytes instead of 65.

- **ECDSA** (`ecdsa`). Pick a nonce k, R = kG, r = x(R) mod n,
  s = k^-1 (z + r d) mod n. Nonces come from **RFC 6979** (HMAC-SHA256 of the
  key and message), so no RNG is needed at signing time and the same key and
  message always give the same signature. **Low-S**: if s > n/2, use n - s.
  DER is 0x30 len 0x02 len r 0x02 len s. `recover_public_keys` solves
  Q = r^-1 (sR - zG) for each candidate R.

  <img src="out/diagrams/t5_ecdsa.png" width="560" alt="ECDSA flow: nonce k from RFC 6979, R equals k times G and r is its x-coordinate, s equals k inverse times z plus r d, signature r s with low-S">

  *In plain words:* a signature mixes a one-time secret (the nonce), your key and the message hash. Anyone can check it with your public key; nobody can make one without your private key.

- **Schnorr, BIP-340** (`schnorr`). s G = R + e P with
  e = hash(R || P || m). Linear in the key, which is what makes key and
  signature aggregation possible (and the rogue-key attack below). Public keys
  are **x-only** (32 bytes, the point with even y), signatures are always
  64 bytes.

  <img src="out/diagrams/t6_schnorr.png" width="560" alt="Schnorr flow: P equals d times G, R equals k times G, e is a tagged hash of R, P and m, s equals k plus e d, giving a 64-byte signature">

  *In plain words:* a cleaner signature whose check is one simple equation. Because it is linear, several signers can combine into one key and one signature, but only with a safe protocol (see Lesson 5).

- **Tagged hashes.** SHA256(SHA256(tag) || SHA256(tag) || msg), with tags like
  "BIP0340/challenge". Like the length-prefixed tag in Lab 1's commitments
  (`cipherlab/commit/v1`), the tag stops a hash made for one purpose from being
  reused in another.

  <img src="out/diagrams/t7_tagged_hashes.png" width="560" alt="Tagged hash flow, then a table showing the same message hashed plainly and with the BIP0340/challenge and BIP0340/nonce tags, each giving different hex">

  *In plain words:* a label is baked into the hash so a hash made for one job cannot be mistaken for another. Like stamping "nonce" or "challenge" on a form.

### Reference checks

| Check | Result |
|---|---|
| BIP-340 official test vectors (`tests/vectors/bip340_test_vectors.csv`) | **19 of 19** rows pass: all 8 signing rows reproduce the signature exactly, and all 19 verification results match (9 valid, 10 expected failures) |
| python-ecdsa 0.19.2 cross-check, 200 random keys and messages | 200 of 200: ours verify there, theirs verify here, and our RFC 6979 signatures equal its deterministic ones after low-S |

### Lesson tests

| Test | What breaks | Real defence |
|---|---|---|
| `test_lesson_nonce_reuse_leaks_private_key` | Two signatures with the same k: k = (z1 - z2)/(s1 - s2), d = (s1 k - z1)/r mod n recovers the private key exactly | RFC 6979 deterministic nonces or a good RNG |
| `test_lesson_signature_malleability` | (r, n - s) also verifies under plain ECDSA, so anyone can make a second valid signature | Low-S enforcement: BIP-62 and BIP-146 (LOW_S) accept only s <= n/2 |
| `test_lesson_signature_reveals_public_key` | From a message hash and a signature alone, `recover_public_keys` returns the signer's real key among at most 4 candidates | None once a signature is public: a hashed address hides the key only until the first spend |
| `test_lesson_invalid_points_rejected` | An x with no y, or a point off the curve, raises an error on decoding or construction | Validate every received point; unchecked points are how invalid-curve attacks start |
| `test_lesson_rogue_key_attack_on_naive_aggregation` | With naive aggregation (add the public keys), an attacker who announces xG - P_victim signs alone for the "joint" key, and the forgery verifies | MuSig-style aggregation (MuSig2, BIP-327), not implemented here |

The 2010 PlayStation 3 signing-key failure is the usual real-world example of
nonce reuse; no source for it could be fetched from this session, so it is not
cited.

### The lessons, in plain words

#### Lesson 1: nonce reuse leaks the key

<img src="out/diagrams/l1_nonce_reuse.png" width="560" alt="Two signatures share the same r; subtracting them gives the nonce k, and solving gives the private key d; the seeded run prints True">

**What happens.** Two signatures with the same nonce give two equations with
the same unknowns, so simple algebra solves for the key: no search, no
supercomputer. In the seeded toy run behind the figure the recovered key
equals the original: **True**.

**Why it matters.** The maths of ECDSA is fine, but one process mistake (a
bad random number generator) gives the key away.

**Real defence.** RFC 6979 deterministic nonces or a good RNG.

#### Lesson 2: malleability

<img src="out/diagrams/l2_malleability.png" width="560" alt="A number line from 0 to n with n over 2 marked; s and n minus s sit as mirror images; plain ECDSA accepts both and the low-S check keeps only s">

**What happens.** Flipping s to n - s gives a second valid signature without
the key. In the seeded run both versions verify under plain ECDSA, and the
low-S check accepts only one: **True**.

**Why it matters.** If a system identifies transactions by a hash that
includes the signature, someone can change that ID without changing what the
transaction pays. BIP-62's Motivation section (bitcoin/bips repository) puts
it this way: "a (valid) transaction can be modified in-flight, without
invalidating it, but without access to the relevant private keys", and "The
sender may not recognize his own transaction after being modified."

**Real defence.** Low-S enforcement: BIP-62 and BIP-146 (LOW_S) accept only
s <= n/2.

#### Lesson 3: a signature reveals the public key

<img src="out/diagrams/l3_pubkey_recovery.png" width="560" alt="From r, s and z, candidate R points lead to candidate public keys; the real key is highlighted among 2 candidates in the seeded run">

**What happens.** From one signature and the message, anyone can rebuild at
most 4 candidate public keys, and the real one is among them. The seeded run
found **2** candidates, with the real key among them: **True**.

**Why it matters.** A hashed address hides your key only until you spend;
after that the key is public, which is the exposure Lab 6's quantum section is
about.

**Real defence.** None once a signature is public.

#### Lesson 4: invalid points are rejected

<img src="out/diagrams/l4_invalid_points.png" width="560" alt="On the illustration curve, a point above the curve is marked rejected and a vertical line at an x with no y is marked rejected, next to an accepted point on the curve">

**What happens.** The code refuses any point that is not on the curve, and
any x with no matching y.

**Why it matters.** A point on the wrong curve can sit in a much weaker
group, and accepting it is how invalid-curve attacks start (Lab 4 runs that
attack).

**Real defence.** Validate every received point.

#### Lesson 5: rogue-key attack

<img src="out/diagrams/l5_rogue_key.png" width="560" alt="The victim announces P_v, the attacker announces x G minus P_v, the naive joint key sums to x G which only the attacker knows; a box names MuSig2 as the fix">

**What happens.** If a joint key is just the sum of everyone's keys, the last
person to announce can pick a key that cancels the others and control the
"joint" key alone. In the seeded run the forged joint signature verifies under
naive aggregation: **True**. Plain analogy: a joint account where one signer
can quietly fake the other's consent.

**Why it matters.** Real multi-signature schemes weight each key by a hash of
all keys (MuSig2, BIP-327), so nobody can cancel anyone out.

**Real defence.** MuSig-style aggregation (MuSig2, BIP-327), not implemented
here.

## Results

Run `python3 labs/03-elliptic-curves/experiments.py` (seed `20261202`, one
core, about 65 s). Predictions are written to `out/predictions.json` before
anything runs; numbers are in `out/results.json`, per-trial data in `out/*.csv`.

**Sizes chosen.** 1,000 random 256-bit scalars for operation counts and 200 for
timing; 40 random primes between 1,000 and 20,000 with 250 random nonsingular
curves each (10,000 curves), counted by summing Legendre symbols over every x
(cross-checked against a literal count of every (x, y) on 3 curves); 20,000
low-S ECDSA signatures, each with a fresh random key.

| Experiment | Prediction | Observed | Verdict |
|---|---|---|---|
| 1. Group operations per bit, 256-bit scalars | about 1.5 (1.4941 exactly) | **1.4941**, 95% CI [1.4923, 1.496] | matches |
| 1. Affine / Jacobian wall time | measured only | **9.82** times (14.28 ms vs 1.45 ms) | measurement |
| 2. Hasse: every curve has \|x\| <= 1 | 0 violations | **0** violations in 10,000 curves; max \|x\| 0.9971 | matches |
| 2. Sato-Tate: mean of x | 0 | **-0.0038**, 95% CI [-0.0136, 0.006] | matches |
| 2. Sato-Tate: mean of x^2 | 1/4 | **0.2515**, 95% CI [0.2466, 0.2564] | matches |
| 3. DER length 71 / 70 / 69 or less (share) | 0.498 / 0.498 / 0.0039 | **0.4948 / 0.5009 / 0.0044** (20,000 signatures) | matches |
| 3. DER length chi-square | not rejected at 5% | chi2 = **1.747**, df = 2, critical (Wilson-Hilferty) = 5.937 | not rejected |
| 3. Mean DER length | 70.4941 bytes | **70.4904** bytes | matches |
| 3. BIP-340 Schnorr signature | 64 bytes | 64 bytes, always | by construction |
| 4. RSA modulus for 2^128 (NFS heuristic, model output) | n/a | **2,538** bits; heuristic work at 3072 bits is 2^138.7 | model only |

**Reading the results**

1. **Operations per bit (1.4941):** each key bit costs one doubling plus an
   addition about half the time, which is why the measured value is close to
   1.5.
2. **Hasse and Sato-Tate (0 violations in 10,000 curves; mean of x -0.0038,
   mean of x^2 0.2515):** the number of points on a random curve is always
   close to p + 1, and the small deviations follow a predictable shape. Curve
   designers rely on this to find curves of prime size.
3. **DER length (0.4948 / 0.5009, mean 70.4904 bytes):** ECDSA signatures
   change length by a byte because numbers sometimes need a leading zero byte;
   Schnorr is always 64 bytes. In Bitcoin, bytes are block space and block
   space is fees, so fixed-size signatures make fees easier to predict.
4. **RSA equivalent (2,538 bits):** to match the security of a 256-bit curve,
   RSA needs keys thousands of bits long. That size gap is why curves won.
   This is model output, as the table says.

**How the DER prediction was derived.** DER length = 6 + len(r) + len(s), and a
positive integer of bit length b takes b // 8 + 1 bytes (a 0x00 is added when
the top bit is set). r is close to uniform on [1, n), so it needs 33 bytes half
the time; low-S makes s uniform on [1, n/2], so it needs 32 bytes almost
always (31 with probability about 1/256). That gives 49.8% at 71 bytes, 49.8%
at 70, 0.39% at 69 and a mean of 70.494. Bitcoin appends a 1-byte sighash type,
making these 72 / 71 / 70 with mean 71.494, which is exactly the average that
BIP-62 states ("on average 71.494 bytes"). `ec.costs.der_length_distribution()`
returns this distribution for Lab 8.

![Sato-Tate](out/sato_tate.png)

### On real data

Added in v0.11.0: Lab 3's ECDSA verifier, written from scratch, confirms the
real signature on the first person-to-person bitcoin payment (Bitcoin block
170, 2009, transaction `f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16`),
against the public key in the block 9 coinbase output it spends. The message
hash is the legacy SIGHASH_ALL digest. The `python-ecdsa` package agrees, and
flipping one byte of the signature, the key or the transaction makes it fail.
See `cipherlab.btc.realchain` and `tests/test_realchain.py`.

## What did not match exactly

- **DER lengths are one byte shorter than "half 71, half 72".** That
  expectation counts Bitcoin's sighash byte. The DER encoding of (r, s) alone
  is half 70 and half 71 bytes (observed 0.5009 and 0.4948); add the sighash
  byte and it is 71 and 72, matching BIP-62's 71.494-byte average.

  *In plain words:* the familiar "71 or 72 bytes" counts Bitcoin's extra sighash byte; the signature alone is one byte shorter.

- **The key-size heuristic does not land on 3072 bits.** Dropping the o(1)
  term, the number field sieve heuristic reaches 2^128 at about 2,538 bits and
  gives 2^138.7 at 3072. The usual 3072-bit figure includes margins this raw
  formula leaves out, and the NIST table could not be checked from this
  session, so treat both numbers as model output.

  *In plain words:* the simple formula is rough and ignores safety margins, so it lands below the usual published figure.

- **The affine/Jacobian ratio is a wall-clock measurement** and moves between
  runs: 9.35 in a first run, 9.82 in the run recorded here.

  *In plain words:* timing depends on the machine and the moment, so the speed-up moves a little between runs.

- **Sources not fetched:** the SEC 2 PDF (constants copied from BIP-340 instead,
  with typo guards), NIST SP 800-57 and any PS3 source. BIP-62, BIP-146,
  BIP-327 and BIP-340 were read from the bitcoin/bips repository.

  *In plain words:* some original documents could not be downloaded here, so the lab used other public copies and says so.


## What it cannot do

- **Not constant-time**, so it would leak through timing: double-and-add does
  an extra addition for every 1 bit of the scalar, and Python big-integer
  arithmetic takes data-dependent time.

  *In plain words:* like a safe whose dial clicks differently on the right numbers; timing can leak the key. Fine for learning, never for real keys.

- **No side-channel protection** of any kind (power, cache, fault).

  *In plain words:* power use, cache behaviour and induced faults can also leak secrets, and nothing here defends against them.

- **Naive key aggregation is insecure.** Adding public keys lets a rogue key
  sign alone; real multi-signatures need MuSig-style aggregation (MuSig2,
  BIP-327).

  *In plain words:* see Lesson 5.

- **Learning-only randomness.** `keygen` defaults to `secrets` and ECDSA uses
  RFC 6979, but nothing here is reviewed for real keys; the experiments use a
  seeded `random.Random`.

  *In plain words:* the randomness is fine for experiments but has not been reviewed for protecting real money.

- **The key-size model is a heuristic.** `equal_security_rsa_bits` drops the
  o(1) term and all constants, and is not a key-length recommendation.

  *In plain words:* it is a rough formula for comparison, not advice on what key size to use.


## Quantum note

- Shor's algorithm solves the elliptic-curve discrete-log problem in
  polynomial time, so a large fault-tolerant quantum computer would recover d
  from Q and break both ECDSA and Schnorr on secp256k1. The current resource
  estimate is Babbush, Zalcman, Gidney et al., "Securing Elliptic Curve
  Cryptocurrencies against Quantum Vulnerabilities: Resource Estimates and
  Mitigations" (Google Quantum AI with the Ethereum Foundation, UC Berkeley and
  Stanford; dated March 30, 2026). For 256-bit ECDLP on secp256k1 it gives two
  circuits: at most 1200 logical qubits and 90 million Toffoli gates, or at
  most 1450 logical qubits and 70 million Toffoli gates. Assuming 10^-3
  physical error rates and planar connectivity, they run on fewer than half a
  million physical qubits in 18 or 23 minutes, or about 9 or 12 minutes from a
  precomputed "primed" state once a public key appears (10 microsecond
  reaction time). These are the paper's estimates, not measured by this lab;
  the attack circuits were withheld and checked with a zero-knowledge proof.

  *In plain words:* a large enough quantum computer could run the one-way door backwards and find the private key from the public key; see Labs 6 and 8.

- Elliptic curves need fewer qubits to break than RSA-2048 because the keys
  are much smaller: 256-bit numbers instead of 2048-bit ones.

  *In plain words:* smaller keys mean a smaller quantum circuit is enough to break them.

- Lesson 3 is the link to the whitepaper's exposure argument: a hashed address
  hides the public key only until the coins are first spent, because every
  ECDSA signature reveals the key.

  *In plain words:* your public key stays hidden only until you first spend; after that it is on the chain for anyone, including a future quantum attacker.


## Used by

- **Lab 4** (small-curve breaking): generic ECDLP attacks on small curves will
  measure `ecdlp_generic_work`.
- **Lab 5** (Bitcoin mechanics): script types and public-key exposure build on
  the key recovery lesson and SEC1 encodings.
- **Lab 6** (quantum cost calculator): secp256k1 parameters and key sizes.
- **Lab 8** (post-quantum): `der_length_distribution()` and the 64-byte
  Schnorr size as the baseline for signature sizes.
