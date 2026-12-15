# Lab 3: Elliptic curves and signatures

Code: `src/cipherlab/ec/` (`curve`, `keys`, `ecdsa`, `schnorr`, `costs`), built
on Lab 2's `modmath`. Tests: `tests/test_ec_*.py`, with the official BIP-340
vectors in `tests/vectors/`. Experiments: `experiments.py`, outputs in `out/`.

> **Learning code only.** Not constant-time, no side-channel protection. Never
> generate, store or sign with real keys using it.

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
- **Double-and-add** (`scalar_mult`). The same shape as Lab 2's
  square-and-multiply: for each bit of k after the top one, double, and add P
  if the bit is 1. A 256-bit k costs 255 doublings and about 127 additions.
  The **Jacobian** version stores (X, Y, Z) and avoids a modular inverse at
  every step; it gives identical results (tested) and is about 9 to 10 times
  faster here.
- **secp256k1.** y^2 = x^3 + 7 over a 256-bit prime field, cofactor 1. The
  constants come from SEC 2 version 2 (Certicom, 2010), section 2.4.1; the SEC 2
  PDF could not be fetched from this session, so the digits were copied from
  [BIP-340](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki),
  which restates them, and are guarded by tests: p = 2^256 - 2^32 - 977 is
  prime, n is prime, G is on the curve, nG = O, the Hasse bound holds, the
  x-coordinates of 2G and 3G match, and they equal the python-ecdsa package's.
- **Keys and SEC1 encodings.** d is uniform in [1, n-1]; Q = dG. Compressed
  keys are 0x02/0x03 (y even/odd) plus x; decompression takes
  y = (x^3 + 7)^((p+1)/4) mod p, which works because p = 3 mod 4, and rejects
  any x with no y.
- **ECDSA** (`ecdsa`). Pick a nonce k, R = kG, r = x(R) mod n,
  s = k^-1 (z + r d) mod n. Nonces come from **RFC 6979** (HMAC-SHA256 of the
  key and message), so no RNG is needed at signing time and the same key and
  message always give the same signature. **Low-S**: if s > n/2, use n - s.
  DER is 0x30 len 0x02 len r 0x02 len s. `recover_public_keys` solves
  Q = r^-1 (sR - zG) for each candidate R.
- **Schnorr, BIP-340** (`schnorr`). s G = R + e P with
  e = hash(R || P || m). Linear in the key, which is what makes key and
  signature aggregation possible (and the rogue-key attack below). Public keys
  are **x-only** (32 bytes, the point with even y), signatures are always
  64 bytes.
- **Tagged hashes.** SHA256(SHA256(tag) || SHA256(tag) || msg), with tags like
  "BIP0340/challenge". Like the length-prefixed tag in Lab 1's commitments
  (`cipherlab/commit/v1`), the tag stops a hash made for one purpose from being
  reused in another.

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
- **The key-size heuristic does not land on 3072 bits.** Dropping the o(1)
  term, the number field sieve heuristic reaches 2^128 at about 2,538 bits and
  gives 2^138.7 at 3072. The usual 3072-bit figure includes margins this raw
  formula leaves out, and the NIST table could not be checked from this
  session, so treat both numbers as model output.
- **The affine/Jacobian ratio is a wall-clock measurement** and moves between
  runs: 9.35 in a first run, 9.82 in the run recorded here.
- **Sources not fetched:** the SEC 2 PDF (constants copied from BIP-340 instead,
  with typo guards), NIST SP 800-57 and any PS3 source. BIP-62, BIP-146,
  BIP-327 and BIP-340 were read from the bitcoin/bips repository.

## What it cannot do

- **Not constant-time**, so it would leak through timing: double-and-add does
  an extra addition for every 1 bit of the scalar, and Python big-integer
  arithmetic takes data-dependent time.
- **No side-channel protection** of any kind (power, cache, fault).
- **Naive key aggregation is insecure.** Adding public keys lets a rogue key
  sign alone; real multi-signatures need MuSig-style aggregation (MuSig2,
  BIP-327).
- **Learning-only randomness.** `keygen` defaults to `secrets` and ECDSA uses
  RFC 6979, but nothing here is reviewed for real keys; the experiments use a
  seeded `random.Random`.
- **The key-size model is a heuristic.** `equal_security_rsa_bits` drops the
  o(1) term and all constants, and is not a key-length recommendation.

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
- Elliptic curves need fewer qubits to break than RSA-2048 because the keys
  are much smaller: 256-bit numbers instead of 2048-bit ones.
- Lesson 3 is the link to the whitepaper's exposure argument: a hashed address
  hides the public key only until the coins are first spent, because every
  ECDSA signature reveals the key.

## Used by

- **Lab 4** (small-curve breaking): generic ECDLP attacks on small curves will
  measure `ecdlp_generic_work`.
- **Lab 5** (Bitcoin mechanics): script types and public-key exposure build on
  the key recovery lesson and SEC1 encodings.
- **Lab 6** (quantum cost calculator): secp256k1 parameters and key sizes.
- **Lab 8** (post-quantum): `der_length_distribution()` and the 64-byte
  Schnorr size as the baseline for signature sizes.
