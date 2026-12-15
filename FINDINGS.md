# Findings: cipher-lab

Last updated: 2026-12-15

Nothing here is a trading recommendation. Learning code only; not audited.

One section per finished lab; re-running a lab replaces its section, never adds
a second one. Every finding uses the schema in [README.md](README.md#findings),
which is the useless-data schema plus one optional `caveat`. `hypothesis` is
the statement that was tested and `verdict` refers to it; `finding` and
`key_stats` are the plain-English result. Every string under `numbers` is
copied verbatim from `source_file`, every number spoken in `finding`,
`key_stats` or `caveat` appears in `numbers`, and `scripts/check_findings.py`
enforces both.

## labs/01-hashing-commitments

Status: complete | Run: 2026-11-30 | Source: labs/01-hashing-commitments/README.md

```yaml
- id: cl-lab01-avalanche
  study: labs/01-hashing-commitments
  type: quant
  region: global
  topic: hashing
  hypothesis: Flipping one input bit changes each SHA-256 output bit with probability one half, so the count of changed bits follows a Binomial distribution.
  verdict: supported
  finding: Flipping one input bit changed 128.11 of the 256 output bits on average, matching the predicted 128, and a goodness-of-fit test did not reject.
  key_stats:
    - "average bits changed 128.11, predicted 128"
    - "standard deviation 8.10, predicted 8"
    - "chi-square 55.62 against a 5% critical value of 65.17"
  confidence: null
  numbers:
    - "Binomial(256, 0.5)"
    - "mean 128, sd 8"
    - "128.11"
    - "8.10"
    - "not rejected at 5%"
    - "chi2 = **55.62**"
    - "**65.17**"
  source_file: labs/01-hashing-commitments/README.md
  run_date: 2026-11-30
  valid_until: null
  owner: fx-117
  links_to: []
  people: []

- id: cl-lab01-birthday-slope
  study: labs/01-hashing-commitments
  type: quant
  region: global
  topic: hashing
  hypothesis: Finding a collision in a truncated hash takes about 2 to the power k/2 tries, so log2 of the work rises 0.5 per extra bit.
  verdict: supported
  finding: Collision search on truncated SHA-256 grew by 0.4993 doublings per extra bit, matching the birthday-bound prediction of 0.5.
  key_stats:
    - "slope 0.4993, predicted 0.5"
    - "95% confidence interval 0.4900 to 0.5086"
  confidence: null
  numbers:
    - "SHA-256"
    - "slope of log2(mean tries) on k | 0.5 |"
    - "**0.4993**, 95% CI [0.4900, 0.5086]"
    - "intercept down to 0.283"
  source_file: labs/01-hashing-commitments/README.md
  run_date: 2026-11-30
  valid_until: null
  owner: fx-117
  links_to: [cl-lab01-full-sha256-cost]
  people: []
  caveat: "All five birthday means came in below prediction, pulling the intercept to 0.283; a follow-up check showed sampling noise."

- id: cl-lab01-preimage-slope
  study: labs/01-hashing-commitments
  type: quant
  region: global
  topic: hashing
  hypothesis: Finding an input whose truncated hash matches a given target takes about 2 to the power k tries, so log2 of the work rises 1 per extra bit.
  verdict: supported
  finding: Searching for an input that hits a given truncated hash grew by 0.9889 doublings per extra bit, matching the predicted 1.0.
  key_stats:
    - "slope 0.9889, predicted 1.0"
    - "95% confidence interval 0.9287 to 1.0491"
  confidence: null
  numbers:
    - "slope of log2(mean tries) on k | 1.0 |"
    - "**0.9889**, 95% CI [0.9287, 1.0491]"
    - "k = 12 is"
    - "2.2 standard errors high; the rest are within 1 SE"
  source_file: labs/01-hashing-commitments/README.md
  run_date: 2026-11-30
  valid_until: null
  owner: fx-117
  links_to: [cl-lab01-full-sha256-cost]
  people: []
  caveat: "The preimage mean at k = 12 was 2.2 standard errors high; the rest were within 1 SE."

- id: cl-lab01-full-sha256-cost
  study: labs/01-hashing-commitments
  type: quant
  region: global
  topic: hashing
  hypothesis: Brute-force collision and preimage attacks on full SHA-256 are out of reach at a hashing speed of the order of the Bitcoin network's.
  verdict: prior-only
  finding: At an assumed 1e21 hashes per second, a SHA-256 collision would take about 1.4e10 years and a preimage about 3.7e48 years.
  key_stats:
    - "collision work about 2^128.3 = 4.3e38 hashes"
    - "preimage work about 1.2e77 hashes"
  confidence: null
  numbers:
    - "SHA-256"
    - "1e21 hashes per second"
    - "1.4e10 years"
    - "3.7e48 years"
    - "2^128.3 = 4.3e38 hashes"
    - "1.2e77 hashes"
  source_file: labs/01-hashing-commitments/README.md
  run_date: 2026-11-30
  valid_until: null
  owner: fx-117
  links_to: [cl-lab01-birthday-slope, cl-lab01-preimage-slope]
  people: []
  caveat: "An order-of-magnitude illustration only; the hashrate is an assumed round number, not a live figure."

- id: cl-lab01-merkle-duplicate-root
  study: labs/01-hashing-commitments
  type: quant
  region: global
  topic: merkle
  hypothesis: A Bitcoin-style Merkle tree gives the same root for a list and for that list with its last item repeated.
  verdict: supported
  finding: Bitcoin-style Merkle trees gave one root for a three-item list and for the same list with its last item repeated; the RFC 6962 design did not.
  key_stats:
    - "known flaw CVE-2012-2459"
    - "fixed design RFC 6962"
  confidence: null
  numbers:
    - "CVE-2012-2459"
    - "RFC 6962"
  source_file: labs/01-hashing-commitments/README.md
  run_date: 2026-11-30
  valid_until: null
  owner: fx-117
  links_to: []
  people: []
  caveat: "A Merkle proof shows membership, not completeness; it says nothing about items left out of the list."

- id: cl-lab01-unsalted-commit
  study: labs/01-hashing-commitments
  type: quant
  region: global
  topic: commitments
  hypothesis: A commitment made by hashing a message without a salt fails to hide it when there are only a few possible messages.
  verdict: supported
  finding: Unsalted hash commitments to one of four study outcomes were broken by hashing all four and comparing; a fresh 32-byte random salt prevents this.
  key_stats:
    - "outcomes needed to break it: four"
    - "salt size 32 bytes"
  confidence: null
  numbers:
    - "32-byte salt"
  source_file: labs/01-hashing-commitments/README.md
  run_date: 2026-11-30
  valid_until: null
  owner: fx-117
  links_to: []
  people: []
  caveat: "A hash does not hide a low-entropy input; only the salt makes a commitment hiding."

- id: cl-lab01-grover-preimage
  study: labs/01-hashing-commitments
  type: quant
  region: global
  topic: quantum
  hypothesis: Grover's algorithm cuts preimage search on a 256-bit hash to about the square root of the classical work, which is still out of reach.
  verdict: prior-only
  finding: Grover's algorithm only cuts preimage search on a 256-bit hash from about 2^256 to 2^128 steps, still far out of reach; not tested here.
  key_stats:
    - "classical preimage work 2^256"
    - "Grover preimage work about 2^128"
  confidence: null
  numbers:
    - "256-bit hash"
    - "2^256"
    - "2^128"
  source_file: labs/01-hashing-commitments/README.md
  run_date: 2026-11-30
  valid_until: null
  owner: fx-117
  links_to: [cl-lab01-full-sha256-cost]
  people: []
  caveat: "The real speedup is smaller still: Grover runs in sequence and error correction adds a large overhead."

- id: cl-lab01-prereg-in-use
  study: labs/01-hashing-commitments
  type: quant
  region: global
  topic: commitments
  hypothesis: The prereg hash lock can enforce useless-data's freeze-before-results rule automatically in CI.
  verdict: supported
  finding: useless-data now locks pre-registrations with cipherlab v0.1.0, and CI fails on any edited lock or on results committed before the lock.
  key_stats:
    - "wrapper tests passed: 11"
    - "prereg-check CI job: success"
  confidence: null
  numbers:
    - "v0.1.0"
    - "| Wrapper tests | 11 passed |"
    - "| CI `prereg-check` job | success |"
  source_file: labs/01-hashing-commitments/README.md
  run_date: 2026-11-30
  valid_until: null
  owner: fx-117
  links_to: [cl-lab01-prereg-coverage, cl-lab01-unsalted-commit]
  people: []
  caveat: "The lock proves the spec's content; git commit dates can be rewritten, so its timing proof is weaker."

- id: cl-lab01-prereg-coverage
  study: labs/01-hashing-commitments
  type: quant
  region: global
  topic: commitments
  hypothesis: Pre-registration locks already protect useless-data's studies from changes made after results.
  verdict: killed
  finding: Only 1 of 7 useless-data studies is locked, and only as a retro-lock, so the freeze-before-results check protects no study yet.
  key_stats:
    - "studies locked: 1 of 7, retro-lock only"
    - "legacy unlocked studies: 6 of 7"
  confidence: null
  numbers:
    - "1 of 7, as a retro-lock"
    - "6 of 7"
  source_file: labs/01-hashing-commitments/README.md
  run_date: 2026-11-30
  valid_until: null
  owner: fx-117
  links_to: [cl-lab01-prereg-in-use]
  people: []
  caveat: "A retro-lock proves the text from the day it was locked, not that it came before the results."
```

## labs/02-number-theory

Status: complete | Run: 2026-12-01 | Source: labs/02-number-theory/README.md

```yaml
- id: cl-lab02-modexp-cost
  study: labs/02-number-theory
  type: quant
  region: global
  topic: number-theory
  hypothesis: Left-to-right square-and-multiply needs about one squaring per exponent bit plus a multiply for half the bits, so about 1.5 operations per bit.
  verdict: supported
  finding: Square-and-multiply needed 1.4979 operations per exponent bit on average over 1,000 random exponents, matching the predicted 1.5.
  key_stats:
    - "operations per bit 1.4979, predicted 1.5"
    - "standard deviation 0.0213"
  confidence: null
  numbers:
    - "about 1.5"
    - "mean **1.4979**, sd **0.0213** (1,000 exponents)"
  source_file: labs/02-number-theory/README.md
  run_date: 2026-12-01
  valid_until: null
  owner: fx-117
  links_to: []
  people: []
  caveat: "The code is not constant-time; its run time depends on the secret exponent, a timing side channel."

- id: cl-lab02-prime-search
  study: labs/02-number-theory
  type: quant
  region: global
  topic: number-theory
  hypothesis: By the prime number theorem, a random search needs about ln(2^bits)/2 odd candidates to find a prime of that size.
  verdict: supported
  finding: Finding a random 1024-bit prime took 348.3 odd candidates on average, matching the prime number theorem's 354.9; all four sizes tested matched.
  key_stats:
    - "1024-bit primes: 348.3 candidates, predicted 354.9"
    - "95% confidence interval 322.8 to 373.9"
    - "2048-bit primes: 694.3 candidates, predicted 709.8"
  confidence: null
  numbers:
    - "| 2. Prime search at 1024 bits | 354.9 candidates | **348.3**, 95% CI [322.8, 373.9] | matches |"
    - "| 2. Prime search at 2048 bits | 709.8 candidates | **694.3**, 95% CI [601.6, 787.0] | matches |"
    - "0.978 to 0.995"
  source_file: labs/02-number-theory/README.md
  run_date: 2026-12-01
  valid_until: null
  owner: fx-117
  links_to: []
  people: []
  caveat: "Every size ran slightly under the prediction, ratios 0.978 to 0.995, though each 95% CI covered it."

- id: cl-lab02-mr-liars
  study: labs/02-number-theory
  type: quant
  region: global
  topic: number-theory
  hypothesis: At most a quarter of bases are strong liars for any odd composite (the Rabin bound), and for typical composites far fewer.
  verdict: supported
  finding: Across 2,000 random 16-bit composites the median strong-liar share was 4.98e-05 and the worst 0.0927, far below the 1/4 Rabin bound.
  key_stats:
    - "median liar share 4.98e-05"
    - "worst random composite 0.0927"
    - "worst Carmichael number 0.2, for 8911"
  confidence: null
  numbers:
    - "2,000 random odd 16-bit composites"
    - "median **4.98e-05**, worst **0.0927**"
    - "| 3. Liar share, random 16-bit composites | at most 1/4 |"
    - "worst **0.2** (8911)"
    - "it has 1,782"
    - "phi(8911)/4"
  source_file: labs/02-number-theory/README.md
  run_date: 2026-12-01
  valid_until: null
  owner: fx-117
  links_to: []
  people: []
  caveat: "The Carmichael number 8911 meets the Rabin bound exactly, with 1,782 liars, which is phi(8911)/4."

- id: cl-lab02-factoring-slopes
  study: labs/02-number-theory
  type: quant
  region: global
  topic: number-theory
  hypothesis: Trial-division work grows like the square root of n and Pollard rho work like the fourth root, so log2 of work rises 0.5 and 0.25 per bit of n.
  verdict: supported
  finding: Trial-division work grew 0.5006 doublings per bit of n and Pollard rho 0.2522, matching the predicted 0.5 and 0.25.
  key_stats:
    - "trial division slope 0.5006, 95% CI 0.4957 to 0.5056"
    - "Pollard rho slope 0.2522, 95% CI 0.2458 to 0.2586"
  confidence: null
  numbers:
    - "| 4. Trial division slope, log2(work) on bits of n | 0.5 | **0.5006**, 95% CI [0.4957, 0.5056] | matches |"
    - "| 4. Pollard rho slope | 0.25 | **0.2522**, 95% CI [0.2458, 0.2586] | matches |"
  source_file: labs/02-number-theory/README.md
  run_date: 2026-12-01
  valid_until: null
  owner: fx-117
  links_to: [cl-lab02-shared-prime, cl-lab02-close-primes]
  people: []
  caveat: "Generic attacks only; the number field sieve breaks real RSA far faster, so these costs overstate its security."

- id: cl-lab02-dlog-slopes
  study: labs/02-number-theory
  type: quant
  region: global
  topic: number-theory
  hypothesis: Brute-force discrete-log work grows like the group order and baby-step giant-step like its square root, so log2 of work rises 1.0 and 0.5 per bit.
  verdict: supported
  finding: Brute-force discrete-log work grew 1.0005 doublings per bit and baby-step giant-step 0.4976, matching the predicted 1.0 and 0.5.
  key_stats:
    - "brute force slope 1.0005, 95% CI 0.9322 to 1.0688"
    - "BSGS slope 0.4976, 95% CI 0.4885 to 0.5068"
    - "BSGS memory slope 0.4973, 606686 table entries at 40 bits"
  confidence: null
  numbers:
    - "| 5. Brute-force discrete log slope, log2(work) on bits of p | 1.0 | **1.0005**, 95% CI [0.9322, 1.0688] | matches |"
    - "| 5. BSGS slope (time) | 0.5 | **0.4976**, 95% CI [0.4885, 0.5068] | matches |"
    - "**0.4973**, 95% CI [0.492, 0.5026]; 606686 entries at 40 bits"
    - "(12 trials each)"
  source_file: labs/02-number-theory/README.md
  run_date: 2026-12-01
  valid_until: null
  owner: fx-117
  links_to: []
  people: []
  caveat: "The brute-force CI is wide, 0.9322 to 1.0688, because each size had only 12 trials."

- id: cl-lab02-rsa-malleability
  study: labs/02-number-theory
  type: quant
  region: global
  topic: number-theory
  hypothesis: Textbook RSA without padding lets an attacker combine ciphertexts into a valid ciphertext of a related message without the private key.
  verdict: supported
  finding: Multiplying two textbook RSA ciphertexts gave a valid encryption of the product of the messages, made without the private key.
  key_stats:
    - "private key needed by the attacker: none"
    - "defence: OAEP for encryption, PSS for signatures"
  confidence: null
  numbers: []
  source_file: labs/02-number-theory/README.md
  run_date: 2026-12-01
  valid_until: null
  owner: fx-117
  links_to: [cl-lab02-cube-root]
  people: []
  caveat: "Textbook RSA is malleable and must be padded; real RSA uses OAEP and PSS."

- id: cl-lab02-cube-root
  study: labs/02-number-theory
  type: quant
  region: global
  topic: number-theory
  hypothesis: With a public exponent of 3 and no padding, a short RSA message can be recovered from its ciphertext by an ordinary integer cube root.
  verdict: supported
  finding: With e = 3 and no padding, an exact integer cube root recovered a 247-bit message from its RSA ciphertext without the key.
  key_stats:
    - "public exponent 3"
    - "message size 247 bits"
  confidence: null
  numbers:
    - "With e = 3, no padding and m^3 < n, an exact integer cube root of the ciphertext returns a 247-bit message, no key needed"
  source_file: labs/02-number-theory/README.md
  run_date: 2026-12-01
  valid_until: null
  owner: fx-117
  links_to: [cl-lab02-rsa-malleability]
  people: []

- id: cl-lab02-shared-prime
  study: labs/02-number-theory
  type: quant
  region: global
  topic: number-theory
  hypothesis: Two RSA moduli that share a prime factor are both broken by one greatest-common-divisor computation.
  verdict: supported
  finding: Two RSA moduli of about 512 bits that shared one prime were both factored by a single gcd computation.
  key_stats:
    - "gcd computations needed: one"
    - "modulus size about 512 bits"
  confidence: null
  numbers:
    - "Two moduli of about 512 bits that share one prime are both factored by a single gcd"
  source_file: labs/02-number-theory/README.md
  run_date: 2026-12-01
  valid_until: null
  owner: fx-117
  links_to: [cl-lab02-factoring-slopes]
  people: []

- id: cl-lab02-close-primes
  study: labs/02-number-theory
  type: quant
  region: global
  topic: number-theory
  hypothesis: When the two RSA primes are close together, Fermat's method factors the modulus in a handful of steps.
  verdict: supported
  finding: A 1023-bit RSA modulus whose primes were neighbours, 508 apart, fell to Fermat's method in 1 iteration.
  key_stats:
    - "modulus size 1023 bits"
    - "gap between the primes 508"
    - "Fermat iterations needed: 1"
  confidence: null
  numbers:
    - "A 1023-bit n whose primes are neighbours (gap 508): Fermat's method factors it in 1 iteration"
  source_file: labs/02-number-theory/README.md
  run_date: 2026-12-01
  valid_until: null
  owner: fx-117
  links_to: [cl-lab02-factoring-slopes]
  people: []

- id: cl-lab02-shor
  study: labs/02-number-theory
  type: quant
  region: global
  topic: quantum
  hypothesis: Shor's algorithm solves factoring and discrete logarithms in polynomial time, so RSA and Diffie-Hellman fall together on a large quantum computer.
  verdict: prior-only
  finding: Shor's algorithm would solve both factoring and discrete logs in polynomial time on a large fault-tolerant quantum computer; not tested here.
  key_stats:
    - "breaks RSA and Diffie-Hellman together"
    - "also breaks elliptic-curve cryptography"
  confidence: null
  numbers: []
  source_file: labs/02-number-theory/README.md
  run_date: 2026-12-01
  valid_until: null
  owner: fx-117
  links_to: [cl-lab01-grover-preimage, cl-lab02-factoring-slopes, cl-lab02-dlog-slopes]
  people: []
```

## labs/03-elliptic-curves

Status: complete | Run: 2026-12-01 | Source: labs/03-elliptic-curves/README.md

```yaml
- id: cl-lab03-scalar-mult-cost
  study: labs/03-elliptic-curves
  type: quant
  region: global
  topic: elliptic-curves
  hypothesis: Double-and-add needs one doubling per scalar bit plus an addition for about half the bits, so about 1.5 group operations per bit.
  verdict: supported
  finding: Double-and-add on 256-bit scalars needed 1.4941 group operations per bit, exactly the predicted 1.4941; Jacobian coordinates ran 9.82 times faster than affine.
  key_stats:
    - "operations per bit 1.4941, 95% CI 1.4923 to 1.496"
    - "affine 14.28 ms vs Jacobian 1.45 ms per multiplication"
  confidence: null
  numbers:
    - "| 1. Group operations per bit, 256-bit scalars | about 1.5 (1.4941 exactly) | **1.4941**, 95% CI [1.4923, 1.496] | matches |"
    - "**9.82** times (14.28 ms vs 1.45 ms)"
    - "9.35 in a first run, 9.82 in the run recorded here"
  source_file: labs/03-elliptic-curves/README.md
  run_date: 2026-12-01
  valid_until: null
  owner: fx-117
  links_to: [cl-lab02-modexp-cost]
  people: []
  caveat: "The affine/Jacobian ratio is a wall-clock measurement and moved between runs, 9.35 then 9.82."

- id: cl-lab03-hasse-sato-tate
  study: labs/03-elliptic-curves
  type: quant
  region: global
  topic: elliptic-curves
  hypothesis: Every curve's point count obeys the Hasse bound, and across random curves the normalised trace follows the Sato-Tate semicircle with mean 0 and mean square 1/4.
  verdict: supported
  finding: All 10,000 random curves obeyed the Hasse bound, and their normalised traces averaged -0.0038 with mean square 0.2515, matching Sato-Tate's 0 and 1/4.
  key_stats:
    - "Hasse violations: 0 of 10,000 curves"
    - "mean x -0.0038, 95% CI -0.0136 to 0.006"
    - "mean x squared 0.2515, 95% CI 0.2466 to 0.2564"
  confidence: null
  numbers:
    - "violations in 10,000 curves"
    - "| 2. Sato-Tate: mean of x | 0 | **-0.0038**, 95% CI [-0.0136, 0.006] | matches |"
    - "| 2. Sato-Tate: mean of x^2 | 1/4 | **0.2515**, 95% CI [0.2466, 0.2564] | matches |"
  source_file: labs/03-elliptic-curves/README.md
  run_date: 2026-12-01
  valid_until: null
  owner: fx-117
  links_to: []
  people: []

- id: cl-lab03-der-length
  study: labs/03-elliptic-curves
  type: quant
  region: global
  topic: elliptic-curves
  hypothesis: With low-S, a DER-encoded secp256k1 ECDSA signature is 71 or 70 bytes about half the time each, with a small share shorter, as derived from how often r and s need a leading zero byte.
  verdict: supported
  finding: Across 20,000 low-S ECDSA signatures the DER length averaged 70.4904 bytes against a predicted 70.4941, and a chi-square test did not reject the predicted distribution.
  key_stats:
    - "mean length 70.4904 bytes, predicted 70.4941"
    - "chi-square 1.747 against a 5% critical value of 5.937"
    - "Schnorr signatures: always 64 bytes"
  confidence: null
  numbers:
    - "| 3. Mean DER length | 70.4941 bytes | **70.4904** bytes | matches |"
    - "**0.4948 / 0.5009 / 0.0044** (20,000 signatures)"
    - "| 3. DER length chi-square | not rejected at 5% |"
    - "chi2 = **1.747**, df = 2, critical (Wilson-Hilferty) = 5.937"
    - "| 3. BIP-340 Schnorr signature | 64 bytes | 64 bytes, always | by construction |"
    - "Bitcoin appends a 1-byte sighash type"
    - "byte and it is 71 and 72, matching BIP-62's 71.494-byte average"
  source_file: labs/03-elliptic-curves/README.md
  run_date: 2026-12-01
  valid_until: null
  owner: fx-117
  links_to: []
  people: []
  caveat: "Bitcoin adds a 1-byte sighash, so on-chain lengths are 71 and 72 bytes, averaging 71.494 as BIP-62 states."

- id: cl-lab03-equal-security
  study: labs/03-elliptic-curves
  type: quant
  region: global
  topic: elliptic-curves
  hypothesis: A 256-bit curve and an RSA modulus of a few thousand bits give about the same classical security, 2^128 work.
  verdict: prior-only
  finding: Model only, the raw number field sieve heuristic needs a 2,538-bit RSA modulus to match the 2^128 generic work of a 256-bit curve.
  key_stats:
    - "RSA bits for 2^128 under the heuristic: 2,538"
    - "heuristic work at 3072 bits: 2^138.7"
  confidence: null
  numbers:
    - "| 4. RSA modulus for 2^128 (NFS heuristic, model output) | n/a | **2,538** bits; heuristic work at 3072 bits is 2^138.7 | model only |"
    - "3072-bit RSA modulus against a 256-bit curve (12 times longer)"
    - "o(1) term and all constants"
  source_file: labs/03-elliptic-curves/README.md
  run_date: 2026-12-01
  valid_until: null
  owner: fx-117
  links_to: [cl-lab02-factoring-slopes]
  people: []
  caveat: "A heuristic with the o(1) term dropped; not a key-length recommendation."

- id: cl-lab03-nonce-reuse
  study: labs/03-elliptic-curves
  type: quant
  region: global
  topic: elliptic-curves
  hypothesis: Two ECDSA signatures made with the same nonce on different messages reveal the private key.
  verdict: supported
  finding: Two ECDSA signatures that reused one nonce gave up the private key exactly, through two modular divisions and no search.
  key_stats:
    - "signatures needed: two"
    - "defence: RFC 6979 deterministic nonces or a good RNG"
  confidence: null
  numbers:
    - "RFC 6979 deterministic nonces or a good RNG"
  source_file: labs/03-elliptic-curves/README.md
  run_date: 2026-12-01
  valid_until: null
  owner: fx-117
  links_to: []
  people: []

- id: cl-lab03-malleability
  study: labs/03-elliptic-curves
  type: quant
  region: global
  topic: elliptic-curves
  hypothesis: Anyone can turn a valid ECDSA signature (r, s) into a second valid one, (r, n - s), without the key.
  verdict: supported
  finding: Replacing s with n minus s gave a second valid ECDSA signature without the key; enforcing low-S rejected it.
  key_stats:
    - "key needed to make the second signature: none"
    - "defence: low-S, BIP-62 and BIP-146"
  confidence: null
  numbers:
    - "Low-S enforcement: BIP-62 and BIP-146 (LOW_S) accept only s <= n/2"
  source_file: labs/03-elliptic-curves/README.md
  run_date: 2026-12-01
  valid_until: null
  owner: fx-117
  links_to: []
  people: []

- id: cl-lab03-pubkey-recovery
  study: labs/03-elliptic-curves
  type: quant
  region: global
  topic: elliptic-curves
  hypothesis: An ECDSA signature and the message hash are enough to recover the signer's public key.
  verdict: supported
  finding: From a message hash and signature alone, key recovery returned the signer's real public key among at most 4 candidates.
  key_stats:
    - "candidate keys: at most 4"
    - "a hashed address hides the key only until the first spend"
  confidence: null
  numbers:
    - "returns the signer's real key among at most 4 candidates"
  source_file: labs/03-elliptic-curves/README.md
  run_date: 2026-12-01
  valid_until: null
  owner: fx-117
  links_to: [cl-lab03-shor]
  people: []

- id: cl-lab03-invalid-points
  study: labs/03-elliptic-curves
  type: quant
  region: global
  topic: elliptic-curves
  hypothesis: Point decoding and construction reject coordinates that are not on the curve.
  verdict: supported
  finding: Decoding an x-coordinate with no matching y, or building a point off the curve, raised an error every time it was tried.
  key_stats:
    - "off-curve points accepted: none"
    - "defence: validate every received point"
  confidence: null
  numbers: []
  source_file: labs/03-elliptic-curves/README.md
  run_date: 2026-12-01
  valid_until: null
  owner: fx-117
  links_to: []
  people: []

- id: cl-lab03-rogue-key
  study: labs/03-elliptic-curves
  type: quant
  region: global
  topic: elliptic-curves
  hypothesis: With naive Schnorr key aggregation (adding public keys), an attacker can choose a key that lets them sign alone for the joint key.
  verdict: supported
  finding: With naive key aggregation, an attacker announcing xG minus the victim's key signed alone, and the forged Schnorr signature verified for the joint key.
  key_stats:
    - "victim participation needed: none"
    - "defence: MuSig2, BIP-327"
  confidence: null
  numbers:
    - "MuSig-style aggregation (MuSig2, BIP-327), not implemented here"
  source_file: labs/03-elliptic-curves/README.md
  run_date: 2026-12-01
  valid_until: null
  owner: fx-117
  links_to: []
  people: []
  caveat: "Naive key aggregation is insecure; real multi-signatures need MuSig-style aggregation."

- id: cl-lab03-bip340-vectors
  study: labs/03-elliptic-curves
  type: quant
  region: global
  topic: elliptic-curves
  hypothesis: The Schnorr implementation reproduces every official BIP-340 test vector, including every expected failure.
  verdict: supported
  finding: All 19 official BIP-340 test vectors passed; the 8 signing rows reproduced their signatures and all 19 verification results matched.
  key_stats:
    - "vectors passed: 19 of 19"
    - "signing rows reproduced: 8 of 8"
    - "expected failures rejected: 10 of 10"
  confidence: null
  numbers:
    - "BIP-340 official test vectors"
    - "**19 of 19** rows pass: all 8 signing rows reproduce the signature exactly, and all 19 verification results match (9 valid, 10 expected failures)"
  source_file: labs/03-elliptic-curves/README.md
  run_date: 2026-12-01
  valid_until: null
  owner: fx-117
  links_to: []
  people: []

- id: cl-lab03-shor
  study: labs/03-elliptic-curves
  type: quant
  region: global
  topic: quantum
  hypothesis: Shor's algorithm solves the elliptic-curve discrete-log problem in polynomial time, so a large quantum computer would break ECDSA and Schnorr.
  verdict: prior-only
  finding: Shor's algorithm would solve the elliptic-curve discrete log in polynomial time, breaking ECDSA and Schnorr on secp256k1; not tested here.
  key_stats:
    - "breaks both ECDSA and Schnorr"
    - "a hashed address protects the key only until the first spend"
  confidence: null
  numbers:
    - "secp256k1"
  source_file: labs/03-elliptic-curves/README.md
  run_date: 2026-12-01
  valid_until: null
  owner: fx-117
  links_to: [cl-lab02-shor, cl-lab03-pubkey-recovery]
  people: []
```

## labs/04-small-curves

Status: complete | Run: 2026-12-02 | Source: labs/04-small-curves/README.md

```yaml
- id: cl-lab04-brute-force
  study: labs/04-small-curves
  type: quant
  region: global
  topic: elliptic-curves
  hypothesis: Brute-force discrete-log search on an elliptic curve costs about n/2 group operations, so log2 of the work rises 1.0 per bit of the group order.
  verdict: supported
  finding: Brute-force discrete-log work on toy curves grew with slope 0.9788 against log2 of the group order, matching the predicted 1.0.
  key_stats:
    - "slope 0.9788, 95% CI 0.9411 to 1.0166"
  confidence: null
  numbers:
    - "| 1. Brute force slope, log2(work) on log2(n) | 1.0 | **0.9788** [0.9411, 1.0166] | matches |"
    - "Observed (95% CI)"
  source_file: labs/04-small-curves/README.md
  run_date: 2026-12-02
  valid_until: null
  owner: fx-117
  links_to: []
  people: []

- id: cl-lab04-bsgs
  study: labs/04-small-curves
  type: quant
  region: global
  topic: elliptic-curves
  hypothesis: Baby-step giant-step needs about sqrt(n) time and sqrt(n) memory, so both grow with slope 0.5 against log2 of the order.
  verdict: supported
  finding: Baby-step giant-step time grew with slope 0.497 and its table with slope 0.4998, matching the predicted 0.5 square-root law for both.
  key_stats:
    - "time slope 0.497, 95% CI 0.4924 to 0.5016"
    - "memory slope 0.4998, 95% CI 0.4996 to 0.5"
    - "work 1.5361 times sqrt(n), predicted about 1.5"
  confidence: null
  numbers:
    - "| 2. BSGS time slope | 0.5 | **0.497** [0.4924, 0.5016] | matches |"
    - "| 2. BSGS memory (table) slope | 0.5 | **0.4998** [0.4996, 0.5] | matches |"
    - "| 2. BSGS work / sqrt(n) | about 1.5 | **1.5361** [1.4856, 1.5867] | matches |"
    - "Observed (95% CI)"
  source_file: labs/04-small-curves/README.md
  run_date: 2026-12-02
  valid_until: null
  owner: fx-117
  links_to: []
  people: []

- id: cl-lab04-rho
  study: labs/04-small-curves
  type: quant
  region: global
  topic: elliptic-curves
  hypothesis: Pollard rho finds its first collision after about sqrt(pi n / 2) = 1.2533 sqrt(n) steps, the birthday bound, so log2 of the work rises 0.5 per bit.
  verdict: supported
  finding: Pollard rho needed 1.2435 times sqrt(n) steps to its first collision over 420 runs, matching the ideal 1.2533, with slope 0.5007.
  key_stats:
    - "steps 1.2435 times sqrt(n), 95% CI 1.1831 to 1.304"
    - "slope 0.5007, 95% CI 0.4936 to 0.5079"
    - "with Brent cycle detection 1.9686 times sqrt(n)"
  confidence: null
  numbers:
    - "| 3. Rho steps / sqrt(n), pooled over 420 runs | 1.2533 (ideal walk) | **1.2435** [1.1831, 1.304] | matches (0.8% under ideal) |"
    - "| 3. Rho slope (steps to the first repeated point) | 0.5 | **0.5007** [0.4936, 0.5079] | matches |"
    - "| 3. Rho work with Brent detection / sqrt(n) | measured only | **1.9686** [1.8547, 2.0824] | measurement |"
    - "Observed (95% CI)"
  source_file: labs/04-small-curves/README.md
  run_date: 2026-12-02
  valid_until: null
  owner: fx-117
  links_to: [cl-lab01-birthday-slope, cl-lab04-negation]
  people: []
  caveat: "The r-adding walk was not measurably worse than ideal, 0.8% under it and inside the CI."

- id: cl-lab04-negation
  study: labs/04-small-curves
  type: quant
  region: global
  topic: elliptic-curves
  hypothesis: Running rho on classes of P and -P halves the search space, so it needs about sqrt(2) = 1.414 times fewer steps.
  verdict: supported
  finding: Rho on classes of P and -P ran 1.335 times faster than plain rho, below the ideal 1.414 but with a CI that covers it.
  key_stats:
    - "speedup 1.335, 95% CI 1.221 to 1.463"
    - "fruitless 2-cycles: 23.41 per 1000 steps"
  confidence: null
  numbers:
    - "| 4. Negation-map speedup | 1.414 | **1.335** [1.221, 1.463] | matches, point estimate low |"
    - "**23.41** 2-cycles per 1000 steps"
    - "Observed (95% CI)"
    - "each costs 2 to 3 wasted steps"
    - "about 5 to 7% overhead"
  source_file: labs/04-small-curves/README.md
  run_date: 2026-12-02
  valid_until: null
  owner: fx-117
  links_to: [cl-lab04-rho]
  people: []
  caveat: "Fruitless 2-cycles cost 2 to 3 wasted steps each, about 5 to 7% overhead."

- id: cl-lab04-pohlig-hellman
  study: labs/04-small-curves
  type: quant
  region: global
  topic: elliptic-curves
  hypothesis: Pohlig-Hellman work scales with the square root of the largest prime factor of the group order, so log2 of the work rises 0.5 per bit of that factor.
  verdict: supported
  finding: Pohlig-Hellman work on the largest prime factor grew with slope 0.4871 against log2 of that factor, close to the predicted 0.5; total work grew more slowly.
  key_stats:
    - "largest-factor slope 0.4871, 95% CI 0.4765 to 0.4978"
    - "total-work slope 0.3435"
  confidence: null
  numbers:
    - "| 5. Pohlig-Hellman slope, BSGS on the largest factor, on log2(q) | 0.5 | **0.4871** [0.4765, 0.4978] | close, CI just below 0.5 |"
    - "| 5. Pohlig-Hellman slope, total work | 0.5 | **0.3435** [0.3205, 0.3664] | lower (overhead, see below) |"
    - "Observed (95% CI)"
  source_file: labs/04-small-curves/README.md
  run_date: 2026-12-02
  valid_until: null
  owner: fx-117
  links_to: [cl-lab04-prime-order]
  people: []
  caveat: "At small factors the smaller subgroups and scalar multiplications dominate, pulling the total-work slope down."

- id: cl-lab04-prime-order
  study: labs/04-small-curves
  type: quant
  region: global
  topic: elliptic-curves
  hypothesis: A curve whose group order has only small prime factors is weak whatever its size, because Pohlig-Hellman splits the discrete log into small ones.
  verdict: supported
  finding: On a 64-bit curve with only small prime factors, Pohlig-Hellman recovered the key in 1,689 group operations; a prime order would need about 2^32.
  key_stats:
    - "work on the smooth 64-bit curve: 1,689 operations"
    - "work on a prime-order curve: about 2^32"
  confidence: null
  numbers:
    - "Pohlig-Hellman recovers d in 1,689 group operations; on a prime-order 64-bit curve"
    - "it is one BSGS on the whole order, about 2^32, no faster than rho"
  source_file: labs/04-small-curves/README.md
  run_date: 2026-12-02
  valid_until: null
  owner: fx-117
  links_to: [cl-lab04-pohlig-hellman]
  people: []

- id: cl-lab04-invalid-curve
  study: labs/04-small-curves
  type: quant
  region: global
  topic: elliptic-curves
  hypothesis: An implementation that multiplies received points without checking they are on the curve leaks its private key through points on other curves with small subgroups.
  verdict: supported
  finding: Without point validation, 8 crafted queries leaked 39.8 bits of a 48-bit key, and the public key gave the last 7.84 bits in 26 operations.
  key_stats:
    - "bits leaked by 8 queries: 39.8"
    - "secp256k1 twists: 228.3 bits from 14 odd primes up to 2^35"
  confidence: null
  numbers:
    - "| 6. Invalid-curve leak, 48-bit toy curve | all of d | **39.8** bits from 8 queries; the last 7.84 bits in 26 operations with the public key; d recovered | matches |"
    - "**14 distinct odd primes up to 2^35**"
    - "they cover **228.3 bits** of d"
    - "secp256k1"
  source_file: labs/04-small-curves/README.md
  run_date: 2026-12-02
  valid_until: null
  owner: fx-117
  links_to: [cl-lab03-invalid-points]
  people: []
  caveat: "The secp256k1 figures come from factoring its twist orders; no attack was run on secp256k1."

- id: cl-lab04-secp256k1-extrapolation
  study: labs/04-small-curves
  type: quant
  region: global
  topic: elliptic-curves
  hypothesis: Extrapolating the measured rho constants, a classical generic attack on secp256k1 needs about 2^128 group operations, out of reach, while Shor's algorithm would take minutes.
  verdict: prior-only
  finding: Model only, classical rho on secp256k1 would need about 2^127.9 group operations with the negation map, about 1e+19 years at an assumed 10^12 per second.
  key_stats:
    - "plain rho: 2^128.31 group operations"
    - "with the negation map: 2^127.9"
    - "quantum estimate cited in Lab 3: about 9 or 12 minutes from a primed state"
  confidence: null
  numbers:
    - "| Plain rho, 1.2435 sqrt(n) | **2^128.31** |"
    - "| With the negation map (/1.335) | **2^127.9** |"
    - "| Time at an ASSUMED 10^12 group operations per second, negation map | about **1e+19 years** |"
    - "or about 9 or 12"
    - "secp256k1"
    - "Labs 3 and 4"
  source_file: labs/04-small-curves/README.md
  run_date: 2026-12-02
  valid_until: null
  owner: fx-117
  links_to: [cl-lab03-shor, cl-lab04-rho, cl-lab04-negation]
  people: []
  caveat: "The 10^12 per second rate is an illustrative assumption, not a benchmark; 256-bit figures are extrapolations."

- id: cl-lab04-glv
  study: labs/04-small-curves
  type: quant
  region: global
  topic: elliptic-curves
  hypothesis: secp256k1's order-3 endomorphism lets rho work on classes of up to 6 points, a further sqrt(3) speedup beyond the negation map.
  verdict: prior-only
  finding: Model only, secp256k1's endomorphism could cut rho by a further sqrt(3) beyond negation, sqrt(6) in total; the endomorphism was checked, the speedup was not measured.
  key_stats:
    - "extra factor over negation: sqrt(3)"
    - "with the endomorphism too: 2^127.11 group operations"
  confidence: null
  numbers:
    - "| Also with the GLV endomorphism (/sqrt(3), prior-only) | **2^127.11** |"
    - "about sqrt(6) fewer steps than plain rho, an extra sqrt(3) over negation"
    - "secp256k1"
  source_file: labs/04-small-curves/README.md
  run_date: 2026-12-02
  valid_until: null
  owner: fx-117
  links_to: [cl-lab04-secp256k1-extrapolation]
  people: []
  caveat: "The GLV factor is not measured, only the endomorphism behind it is checked."
```

## labs/05-bitcoin

Status: complete | Run: 2026-12-04 | Source: labs/05-bitcoin/README.md

```yaml
- id: cl-lab05-race
  study: labs/05-bitcoin
  type: quant
  region: global
  topic: bitcoin
  hypothesis: An on-spend attacker who needs T minutes beats the victim's next block with probability exp(-T / mean block time).
  verdict: supported
  finding: Over 1,000,000 simulated Bitcoin blocks a 9-minute on-spend attack beat the next block 0.407 of the time, matching the predicted 0.4066.
  key_stats:
    - "Bitcoin: 0.407 observed, 0.4066 predicted"
    - "Litecoin: 0.0274 observed, 0.0273 predicted"
    - "Dogecoin: 0.000109 observed, 0.000123 predicted"
  confidence: null
  numbers:
    - "| Bitcoin | 10 min | 0.4066 | **0.407** [0.406, 0.4079] |"
    - "| Litecoin | 2.5 min | 0.0273 | **0.0274** [0.02708, 0.02772] |"
    - "| Dogecoin | 1 min | 0.000123 | **0.000109** [9.037e-05, 0.0001315] |"
    - "1,000,000 simulated"
    - "T = 9 minutes"
  source_file: labs/05-bitcoin/README.md
  run_date: 2026-12-04
  valid_until: null
  owner: fx-117
  links_to: [cl-lab05-congestion]
  people: []
  caveat: "The race model ignores fee bidding and network propagation."

- id: cl-lab05-congestion
  study: labs/05-bitcoin
  type: quant
  region: global
  topic: bitcoin
  hypothesis: If the victim's transaction confirms only after k blocks, the attacker wins when k block times exceed T, given by the Erlang survival function.
  verdict: supported
  finding: With two blocks of congestion a 9-minute on-spend attack on Bitcoin succeeded 0.7729 of the time, matching the Erlang 0.7725 and up from 0.4066.
  key_stats:
    - "k = 2: 0.7729, 95% CI 0.7721 to 0.7737"
    - "k = 6: 0.9997"
  confidence: null
  numbers:
    - "| 2 | 0.7725 | **0.7729** [0.7721, 0.7737] |"
    - "| 6 | 0.9997 | **0.9997** [0.9996, 0.9997] |"
    - "| k blocks | Predicted (Erlang) | Observed (95% CI) |"
    - "With two blocks of congestion the success chance on Bitcoin goes from 0.4066"
    - "T = 9 minutes"
  source_file: labs/05-bitcoin/README.md
  run_date: 2026-12-04
  valid_until: null
  owner: fx-117
  links_to: [cl-lab05-race]
  people: []
  caveat: "The race model ignores fee bidding and network propagation."

- id: cl-lab05-difficulty
  study: labs/05-bitcoin
  type: quant
  region: global
  topic: bitcoin
  hypothesis: Because Bitcoin Core's retarget measures only 2,015 intervals, the mean block time settles at 600 x 2015/2016 = 599.70 seconds with constant hashrate.
  verdict: killed
  finding: Simulated retargets settled at 600.596 seconds, not 599.70; the off-by-one makes blocks slower, exactly as 1,209,600 / 2014 predicts.
  key_stats:
    - "mean block time 600.596 s, 95% CI 600.592 to 600.601"
    - "599.70 and 600.30 both fall outside the CI"
    - "10% growth: 545.995 s observed, 545.996 s predicted"
  confidence: null
  numbers:
    - "| 0% | 599.70 s | 600.596 s | **600.596 s** [600.592, 600.601] |"
    - "1,209,600 / 2014 = 600.596 s"
    - "599.70 and 600.30 are outside it"
    - "| 10% | 545.18 s | 545.996 s | **545.995 s** [545.99, 546.0] |"
    - "Observed mean block time (95% CI)"
  source_file: labs/05-bitcoin/README.md
  run_date: 2026-12-04
  valid_until: null
  owner: fx-117
  links_to: []
  people: []
  caveat: "All three predictions were written down before the run; only the exact 600.596 s lies inside the CI."

- id: cl-lab05-synthetic-exposure
  study: labs/05-bitcoin
  type: quant
  region: global
  topic: bitcoin
  hypothesis: The exposure rules copied from the useless-data study recover planted structural and operational shares exactly on a ledger where the truth is known.
  verdict: supported
  finding: On a synthetic ledger of 200,000 outputs, the exposure rules recovered the planted structural share 0.156032 and operational share 0.245813 exactly.
  key_stats:
    - "structural share 0.156032"
    - "operational share 0.245813, not exposed 0.598156"
  confidence: null
  numbers:
    - "200,000 outputs"
    - "structural 0.156032"
    - "operational 0.245813, not exposed 0.598156"
  source_file: labs/05-bitcoin/README.md
  run_date: 2026-12-04
  valid_until: null
  owner: fx-117
  links_to: [cl-lab05-p2pk-supply]
  people: []
  caveat: "No real chain data; the real measurement needs BigQuery and is the useless-data study's job."

- id: cl-lab05-vectors
  study: labs/05-bitcoin
  type: quant
  region: global
  topic: bitcoin
  hypothesis: The address code reproduces every official BIP-173, BIP-350 and BIP-341 test vector, including every expected failure.
  verdict: supported
  finding: All official vectors passed, including 7 of 7 BIP-341 Taproot cases and every valid and invalid BIP-173 and BIP-350 checksum and address vector.
  key_stats:
    - "BIP-341 Taproot cases: 7 of 7"
    - "BIP-350 addresses: 8 of 8 valid, 15 of 15 invalid rejected"
    - "RIPEMD-160: 9 of 9 Bitcoin Core vectors"
  confidence: null
  numbers:
    - "| BIP-341 wallet vectors (`scriptPubKey` cases) | 7 of 7: leaf hashes"
    - "| BIP-350 SegWit addresses | 8 of 8 valid, 15 of 15 invalid rejected |"
    - "| BIP-173 Bech32 checksum vectors | 7 of 7 valid decode, 12 of 12 invalid rejected |"
    - "| RIPEMD-160 | 9 of 9 vectors"
    - "The 3 v1+ addresses use Bech32 and are rejected under BIP-350"
  source_file: labs/05-bitcoin/README.md
  run_date: 2026-12-04
  valid_until: null
  owner: fx-117
  links_to: [cl-lab03-bip340-vectors]
  people: []
  caveat: "BIP-173's 3 v1+ examples are rejected under BIP-350, which moved them to Bech32m."

- id: cl-lab05-genesis-p2pk
  study: labs/05-bitcoin
  type: quant
  region: global
  topic: bitcoin
  hypothesis: The genesis block, rebuilt from Bitcoin Core's source, hashes to the known block hash, and its coinbase output is P2PK, so its public key is exposed by design.
  verdict: supported
  finding: Rebuilt from Bitcoin Core's source, the genesis block hashes correctly and its coinbase output is P2PK, so its public key has been exposed since 2009.
  key_stats:
    - "output type: pubkey (P2PK)"
    - "header hash 000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
  confidence: null
  numbers:
    - "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
    - "since 3 January 2009"
  source_file: labs/05-bitcoin/README.md
  run_date: 2026-12-04
  valid_until: null
  owner: fx-117
  links_to: [cl-lab05-p2pk-supply, cl-lab03-pubkey-recovery]
  people: []

- id: cl-lab05-supply-cap
  study: labs/05-bitcoin
  type: quant
  region: global
  topic: bitcoin
  hypothesis: Bitcoin Core's subsidy rule, 50 BTC halved by integer right shift every 210,000 blocks, sums to 2,099,999,997,690,000 satoshis.
  verdict: supported
  finding: Core's subsidy rule sums to exactly 2,099,999,997,690,000 satoshis, and the supply issued to height 974,043 matches the useless-data study.
  key_stats:
    - "cap 2,099,999,997,690,000 satoshis"
    - "issued to height 974,043: 20,106,387.50 BTC"
  confidence: null
  numbers:
    - "| Supply cap | 2,099,999,997,690,000 satoshis, from Core's `GetBlockSubsidy` right shifts; issued supply to height 974,043 = 20,106,387.50 BTC, matching the useless-data study |"
  source_file: labs/05-bitcoin/README.md
  run_date: 2026-12-04
  valid_until: null
  owner: fx-117
  links_to: []
  people: []

- id: cl-lab05-p2pk-supply
  study: labs/05-bitcoin
  type: quant
  region: global
  topic: bitcoin
  hypothesis: About 1.7M BTC sits in P2PK outputs, whose public keys are on-chain by design.
  verdict: prior-only
  finding: The useless-data study measured 1,714,619 BTC in P2PK outputs on 2026-10-31, consistent with the whitepaper's about 1.7M BTC; quoted here, not measured by this lab.
  key_stats:
    - "P2PK on 2026-10-31: 1,714,619 BTC"
    - "whitepaper figure: about 1.7M BTC"
  confidence: null
  numbers:
    - "**1,714,619 BTC** on 2026-10-31"
    - "about 1.7M BTC in P2PK"
  source_file: labs/05-bitcoin/README.md
  run_date: 2026-12-04
  valid_until: null
  owner: fx-117
  links_to: [cl-lab05-genesis-p2pk]
  people: []
  caveat: "No real chain data here; the figure is the useless-data study's measurement."

- id: cl-lab05-realchain-pow
  study: labs/05-bitcoin
  type: quant
  region: global
  topic: bitcoin
  hypothesis: Lab 5's header serializer and proof-of-work check reproduce real Bitcoin main-chain block hashes.
  verdict: supported
  finding: Real Bitcoin blocks 0, 1 and 170 were rebuilt from their header fields with Lab 5's own code; all three hashes matched and passed proof of work.
  key_stats:
    - "blocks 0, 1 and 170: hash matches, proof of work passes"
    - "a one-bit change to any header field changes the block hash"
  confidence: null
  numbers:
    - "| Block 0 (genesis) header | hash `000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f` | **rebuilt, hash matches, proof of work passes**; Lab 5's genesis rebuild gives the same 80 bytes |"
    - "| Block 1 header | hash `00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048` | **rebuilt, hash matches, proof of work passes**; its previous-block field is block 0's hash |"
    - "| Block 170 header | hash `00000000d1145790a8694403d4063f323d499e655c83426834d4ce2f8dd4a2ee` | **rebuilt, hash matches, proof of work passes** |"
    - "A one-bit change to any header field changes the block hash"
  source_file: labs/05-bitcoin/README.md
  run_date: 2026-12-15
  valid_until: null
  owner: fx-117
  links_to: [cl-lab05-genesis-p2pk]
  people: []

- id: cl-lab05-realchain-merkle
  study: labs/05-bitcoin
  type: quant
  region: global
  topic: bitcoin
  hypothesis: The lab's Bitcoin-style merkle rule reproduces a real multi-transaction merkle root.
  verdict: supported
  finding: Block 170's real merkle root was reproduced from its 2 txids with the lab's code, and swapping the two txids broke it.
  key_stats:
    - "block 170: 2 transactions, merkle root reproduced"
    - "swapped order: root no longer matches"
  confidence: null
  numbers:
    - "| Block 170 merkle root | 2 transactions: coinbase `b1fea524...5082`, spend `f4184fc5...9e16` | **root `7dac2c5666815c17a3b36427de37bb9d2e2c5ccec3f8633eb91a4205cb4c10ff` reproduced**; swapping the two txids breaks it |"
  source_file: labs/05-bitcoin/README.md
  run_date: 2026-12-15
  valid_until: null
  owner: fx-117
  links_to: [cl-lab01-merkle-duplicate-root]
  people: []

- id: cl-lab05-realchain-signature
  study: labs/05-bitcoin
  type: quant
  region: global
  topic: bitcoin
  hypothesis: Lab 3's from-scratch ECDSA verifier accepts the real signature on the first person-to-person bitcoin payment.
  verdict: supported
  finding: Lab 3's own ECDSA verified the signature on the first person-to-person bitcoin payment in block 170; python-ecdsa agreed, and one flipped byte made it fail.
  key_stats:
    - "block 170 spend: signature verified with the lab's own code"
    - "independent check: python-ecdsa agrees"
  confidence: null
  numbers:
    - "| Its signature | the first person-to-person bitcoin payment (Satoshi Nakamoto to Hal Finney, 10 BTC, 2009) | **verified with Lab 3's own ECDSA** (legacy SIGHASH_ALL digest); also verified by the `python-ecdsa` package; flipping one byte of the signature, public key or transaction makes it fail |"
    - "| Block 170 spend | raw transaction, 275 bytes | **txid `f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16` reproduced** |"
  source_file: labs/05-bitcoin/README.md
  run_date: 2026-12-15
  valid_until: null
  owner: fx-117
  links_to: [cl-lab03-bip340-vectors]
  people: []

- id: cl-lab05-realchain-exposure
  study: labs/05-bitcoin
  type: quant
  region: global
  topic: bitcoin
  hypothesis: Both outputs of the first person-to-person bitcoin payment are pay-to-public-key, so their keys sit on-chain.
  verdict: supported
  finding: Both outputs of the block 170 payment, 10 BTC and 40 BTC, classify as P2PK with Lab 5's code and are structurally exposed.
  key_stats:
    - "10 BTC and 40 BTC outputs: both P2PK"
    - "both structurally exposed"
  confidence: null
  numbers:
    - "| Its two outputs | 10 BTC and 40 BTC | **both `pubkey` (P2PK), both structurally exposed** |"
    - "| Block 170 header | hash `00000000d1145790a8694403d4063f323d499e655c83426834d4ce2f8dd4a2ee` | **rebuilt, hash matches, proof of work passes** |"
    - "Lab 5's own code, run on real, public Bitcoin main-chain"
  source_file: labs/05-bitcoin/README.md
  run_date: 2026-12-15
  valid_until: null
  owner: fx-117
  links_to: [cl-lab05-genesis-p2pk, cl-lab05-p2pk-supply]
  people: []
```

## labs/06-quantum-costs

Status: complete | Run: 2026-12-04 | Source: labs/06-quantum-costs/README.md

```yaml
- id: cl-lab06-rebuild
  study: labs/06-quantum-costs
  type: quant
  region: global
  topic: quantum
  hypothesis: The whitepaper's formulas A1 and A2, fed its zero-knowledge-proven point-addition costs, reproduce its headline bounds for breaking secp256k1.
  verdict: supported
  finding: Rebuilding the whitepaper's formulas gives 64,305,024 Toffoli and 1441 logical qubits for the low-gate circuit, inside its 70M and 1450 bounds; the low-qubit circuit fits too.
  key_stats:
    - "low-gate: 64,305,024 Toffoli, 1441 qubits"
    - "low-qubit: 81,105,024 Toffoli, 1191 qubits"
  confidence: null
  numbers:
    - "| Low-gate circuit, Toffoli (A1) | at most 70,000,000 | **64,305,024** | yes |"
    - "| Low-gate circuit, logical qubits (A2) | at most 1450 | **1441** | yes |"
    - "| Low-qubit circuit, Toffoli (A1) | at most 90,000,000 | **81,105,024** | yes |"
    - "| Low-qubit circuit, logical qubits (A2) | at most 1200 | **1191** | yes |"
    - "| Run time, 70M / 90M Toffoli (10 us, 50% overhead) |"
  source_file: labs/06-quantum-costs/README.md
  run_date: 2026-12-04
  valid_until: null
  owner: fx-117
  links_to: [cl-lab03-shor]
  people: []
  caveat: "No circuit construction; A1 and A2 rest on the paper's zero-knowledge-proven point-addition costs."

- id: cl-lab06-timing
  study: labs/06-quantum-costs
  type: quant
  region: global
  topic: quantum
  hypothesis: At a 10 microsecond reaction time and 50% overhead per Toffoli the attack takes 18 or 23 minutes, and a primed state halves that to about 9 or 12.
  verdict: supported
  finding: At the paper's assumed 10 microsecond reaction time and 50% overhead, 70M and 90M Toffoli take 17.5 and 22.5 minutes, or 8.75 and 11.25 primed.
  key_stats:
    - "70M / 90M Toffoli: 17.5 / 22.5 minutes"
    - "primed: 8.75 / 11.25 minutes"
    - "paper: 18 or 23 minutes, primed about 9 or 12"
  confidence: null
  numbers:
    - "| Run time, 70M / 90M Toffoli (10 us, 50% overhead) | 18 or 23 min | **17.5 / 22.5 min** | yes (rounding) |"
    - "| Primed run time | about 9 or 12 min | **8.75 / 11.25 min** | yes (see below) |"
    - "11.25 minutes, which rounds to 11"
    - "its rounded 23 minutes halved (11.5)"
  source_file: labs/06-quantum-costs/README.md
  run_date: 2026-12-04
  valid_until: null
  owner: fx-117
  links_to: [cl-lab06-rebuild, cl-lab06-quantum-race]
  people: []
  caveat: "11.25 minutes rounds to 11; the paper's about 12 appears to be its rounded 23 halved."

- id: cl-lab06-magic-states
  study: labs/06-quantum-costs
  type: quant
  region: global
  topic: quantum
  hypothesis: Feeding about half a million T states per second needs about 25,000 physical qubits on a fast clock and about 2.5 million on a slow one.
  verdict: supported
  finding: Making magic states for 70M Toffoli in 9 minutes takes about 25,000 physical qubits with 1 microsecond rounds but 2,500,000 with 100 microsecond rounds.
  key_stats:
    - "fast clock, 1 us rounds: 25,000 qubits"
    - "slow clock, 100 us rounds: 2,500,000 qubits"
    - "T states per second: 518,519"
  confidence: null
  numbers:
    - "| Magic-state qubits, 1 us rounds | about 25,000 | **25,000** from 0.5M T/s; 25,926 from 70M in 9 min | yes |"
    - "| Magic-state qubits, 100 us rounds | about 2.5 million | **2,500,000** from 0.5M T/s; 2,592,593 from 70M in 9 min | yes |"
    - "| T states per second, 70M Toffoli in 9 min | about half a million | **518,519** (4 T per Toffoli) | yes |"
    - "2,592,593 qubits, 3.7% higher"
  source_file: labs/06-quantum-costs/README.md
  run_date: 2026-12-04
  valid_until: null
  owner: fx-117
  links_to: [cl-lab06-timing]
  people: []
  caveat: "From 70M Toffoli in 9 minutes exactly, with 4 T per Toffoli, the figures are 3.7% higher."

- id: cl-lab06-shor-n15
  study: labs/06-quantum-costs
  type: quant
  region: global
  topic: quantum
  hypothesis: Shor's order finding for N = 15, a = 7 measures phases k/4 with equal probability, so one run recovers the period with probability exactly 0.5.
  verdict: supported
  finding: Simulated Shor on 15 recovered the period in 0.5068 of 20,000 runs, matching the exact 0.5, and factored it as 3 and 5.
  key_stats:
    - "success 0.5068, 95% CI 0.49987 to 0.51373"
    - "N = 21: 0.3254, statevector 0.3223"
  confidence: null
  numbers:
    - "| Shor N = 15, success per run | exactly 0.5 | **0.5068** [0.49987, 0.51373]; statevector 0.5 exactly |"
    - "| Shor N = 15, factors | 3 and 5 | **3 and 5** |"
    - "0.2487, 0.2497, 0.2445, 0.2571 (20,000 shots)"
    - "| Shor N = 21, a = 2 (10 counting + 5 work qubits), success per run | no point prediction | **0.3254** [0.31894, 0.33193]; statevector 0.3223; factors 7 and 3 |"
    - "| Simulation | Prediction | Observed (95% CI) |"
    - "12 and 15 qubits for Shor"
  source_file: labs/06-quantum-costs/README.md
  run_date: 2026-12-04
  valid_until: null
  owner: fx-117
  links_to: [cl-lab02-shor]
  people: []
  caveat: "The simulations are tiny: 12 and 15 qubits for Shor, at exponential cost."

- id: cl-lab06-grover
  study: labs/06-quantum-costs
  type: quant
  region: global
  topic: quantum
  hypothesis: Grover search over 2^10 items succeeds with probability 0.99946 after floor(pi/4 sqrt(N)) = 25 iterations and overshoots if run longer.
  verdict: supported
  finding: Grover search over 2^10 items peaked at 25 iterations with success 0.999461, matching the formula, and fell to 0.00023 at 50 iterations.
  key_stats:
    - "optimal iterations: 25"
    - "success 0.999461, formula 0.99946"
    - "after 50 iterations: 0.00023"
  confidence: null
  numbers:
    - "| Grover N = 2^10, optimal iterations | 25 | **25** |"
    - "| Grover success at 25 iterations | 0.99946 | statevector **0.999461**; 0.9994 [0.99923, 0.99953] over 100,000 shots |"
    - "| Grover success at 50 iterations (overshoot) | near 0 | **0.00023** |"
  source_file: labs/06-quantum-costs/README.md
  run_date: 2026-12-04
  valid_until: null
  owner: fx-117
  links_to: [cl-lab01-grover-preimage]
  people: []

- id: cl-lab06-quantum-race
  study: labs/06-quantum-costs
  type: quant
  region: global
  topic: quantum
  hypothesis: A fast-clock quantum computer can win on-spend races on Bitcoin a large share of the time, while a slow-clock one effectively cannot and can only attack coins at rest.
  verdict: supported
  finding: A fast-clock machine primed to 8.75 minutes wins a Bitcoin on-spend race 0.4169 of the time; a 100x slower machine wins with odds of about 1e-38.
  key_stats:
    - "Bitcoin at 8.75 min: 0.4169; at 11.25 min: 0.3247"
    - "with 2 blocks of congestion at 8.75 min: 0.7816"
    - "paper's rounded 12 min: 0.3012"
  confidence: null
  numbers:
    - "| fast, primed, 70M: 8.75 min | **0.4169** |"
    - "| fast, primed, 90M: 11.25 min | **0.3247** |"
    - "| 0.0001585 | 0.7816 | 0.9412 |"
    - "| paper's rounded 12 min | **0.3012** |"
    - "**100x slower**"
    - "about 1e-38 or less"
    - "| Bitcoin, k = 2 |"
  source_file: labs/06-quantum-costs/README.md
  run_date: 2026-12-04
  valid_until: null
  owner: fx-117
  links_to: [cl-lab05-race, cl-lab05-congestion, cl-lab06-timing]
  people: []
  caveat: "The hardware is hypothetical; reaction time and clock speed are the paper's assumptions."

- id: cl-lab06-margins
  study: labs/06-quantum-costs
  type: quant
  region: global
  topic: quantum
  hypothesis: A quantum computer collapses the security margin of secp256k1 and RSA-2048 but leaves SHA-256 preimages far out of reach.
  verdict: prior-only
  finding: Classical attacks need about 2^127.9 group operations on secp256k1 and 2^256 hashes for a SHA-256 preimage; Shor breaks secp256k1 in minutes, Grover only square-roots preimages.
  key_stats:
    - "secp256k1: 2^127.9 classical vs at most 70M Toffoli quantum"
    - "RSA-2048: 2^116.9 heuristic vs under a week, cited"
    - "SHA-256 preimage: 2^256 vs about 2^128 Grover iterations"
  confidence: null
  numbers:
    - "| Pollard rho with the negation map | 2^127.9 group operations |"
    - "at most 70M Toffoli and 1450 logical qubits"
    - "| RSA-2048 | number field sieve (heuristic, no o(1)) | 2^116.9 |"
    - "| SHA-256 preimage | brute force | 2^256 hash evaluations |"
    - "about 2^128 iterations, run in sequence"
    - "secp256k1"
  source_file: labs/06-quantum-costs/README.md
  run_date: 2026-12-04
  valid_until: null
  owner: fx-117
  links_to: [cl-lab04-secp256k1-extrapolation, cl-lab03-equal-security, cl-lab01-grover-preimage]
  people: []
  caveat: "The hardware is hypothetical; the quantum costs are model or cited, not measured."

- id: cl-lab06-grover-mining
  study: labs/06-quantum-costs
  type: quant
  region: global
  topic: quantum
  hypothesis: Grover's algorithm gives no useful advantage in Bitcoin mining against today's ASICs.
  verdict: prior-only
  finding: Quoted from the whitepaper, even at one SHA-256 per 1 microsecond cycle a quantum miner reaches about 0.25 TH/s against about 110 TH/s for an S19 Pro ASIC.
  key_stats:
    - "quantum miner: about 0.25 TH/s"
    - "S19 Pro ASIC: about 110 TH/s"
  confidence: null
  numbers:
    - "one SHA-256 per 1 microsecond cycle"
    - "miner reaches about 0.25 TH/s, against about 110 TH/s for an S19 Pro ASIC"
  source_file: labs/06-quantum-costs/README.md
  run_date: 2026-12-04
  valid_until: null
  owner: fx-117
  links_to: [cl-lab06-margins]
  people: []
```

## labs/07-zero-knowledge

Status: complete | Run: 2026-12-04 | Source: labs/07-zero-knowledge/README.md

```yaml
- id: cl-lab07-soundness
  study: labs/07-zero-knowledge
  type: quant
  region: global
  topic: zero-knowledge
  hypothesis: A prover without the secret passes Schnorr identification only by guessing the challenge, with probability 2^-c_bits per round.
  verdict: supported
  finding: A cheating prover passed 0.06229 of 4-bit challenges and 0.003853 of 8-bit ones, matching the predicted 0.0625 and 0.003906.
  key_stats:
    - "1 bit: 0.4997, 95% CI 0.4966 to 0.5028"
    - "8 bits: 0.003853, 95% CI 0.003665 to 0.004049"
    - "repeated 1-bit rounds: 7 of 8 CIs cover 2^(-t)"
  confidence: null
  numbers:
    - "| 1 bit | 100,000 | 0.5 | **0.4997** [0.4966, 0.5028] |"
    - "| 4 bits | 200,000 | 0.0625 | **0.06229** [0.06123, 0.06335] |"
    - "| 8 bits | 400,000 | 0.003906 | **0.003853** [0.003665, 0.004049] |"
    - "7 of 8 CIs cover 2^(-t)"
    - "| Challenge space | Trials | Predicted success | Observed (95% CI) |"
    - "t = 4 gave 0.06062 (0.0625)"
  source_file: labs/07-zero-knowledge/README.md
  run_date: 2026-12-04
  valid_until: null
  owner: fx-117
  links_to: []
  people: []
  caveat: "One of eight multi-round CIs missed, t = 4 at 0.06062 against 0.0625, within chance."

- id: cl-lab07-simulator
  study: labs/07-zero-knowledge
  type: quant
  region: global
  topic: zero-knowledge
  hypothesis: Simulated Schnorr transcripts, made without the secret, have the same distribution as real ones, so a transcript reveals nothing.
  verdict: supported
  finding: Over 200,000 real and 200,000 simulated transcripts the replication rejected none of six tests, while both leaky provers were rejected by a wide margin.
  key_stats:
    - "replication: s real vs simulated chi2 3610.1, p 0.3699"
    - "biased-k control: chi2 24573.3 against 3722.3"
    - "reused-k control: chi2 39988.0, 1 distinct R"
  confidence: null
  numbers:
    - "200,000 real and"
    - "| s, real vs simulated | **3768.6 (0.0137): rejected** | 3610.1 (0.3699): not rejected |"
    - "| Control: k in [0, n/4), R vs simulated | **24573.3: rejected** | **24490.4: rejected** |"
    - "| Control: k reused, R vs simulated | **39988.0: rejected** (1 distinct R in 20,000) | **39960.0: rejected** |"
    - "5% critical\nvalue 3722.3"
    - "rejected none of the six (smallest p 0.3699)"
    - "| Test | First run: chi2 (p) | Replication, seed + 1: chi2 (p) |"
  source_file: labs/07-zero-knowledge/README.md
  run_date: 2026-12-04
  valid_until: null
  owner: fx-117
  links_to: [cl-lab07-soundness]
  people: []
  caveat: "The first run rejected one of six tests, s at p 0.0137; the replication was added after it."

- id: cl-lab07-shamir
  study: labs/07-zero-knowledge
  type: quant
  region: global
  topic: zero-knowledge
  hypothesis: In Shamir secret sharing, t - 1 shares are consistent with every possible secret equally, so they reveal nothing.
  verdict: supported
  finding: With 2 of 3 shares fixed over GF(257), the 257 possible third shares gave every secret exactly once, in each of 200 random share sets.
  key_stats:
    - "every secret exactly once over 257 completions"
    - "random completions: chi2 246.0 against 294.3"
  confidence: null
  numbers:
    - "(p = 257, t = 3)"
    - "Fixing 2 shares and trying\nall 257 values"
    - "200 random share sets (chi2 0.0)"
    - "246.0 against a critical value of 294.3 (df 256)"
  source_file: labs/07-zero-knowledge/README.md
  run_date: 2026-12-04
  valid_until: null
  owner: fx-117
  links_to: []
  people: []

- id: cl-lab07-fuzz-bound
  study: labs/07-zero-knowledge
  type: quant
  region: global
  topic: zero-knowledge
  hypothesis: A circuit wrong on 1% of inputs passes 9024 independent random tests with probability about 2^-130, as the whitepaper states.
  verdict: prior-only
  finding: Computed, f = 0.01 and N = 9024 give a pass probability of 2^-130.84, and 8,828 tests reach 2^-128; simulations matched (1 - f)^N in 15 of 15 cases.
  key_stats:
    - "log2 pass probability -130.84"
    - "tests needed for 2^-128: 8,828"
    - "simulated cases covered: 15 of 15"
  confidence: null
  numbers:
    - "log2(0.99^9024) = **-130.84**"
    - "is **8,828**"
    - "**15 of 15** cases"
    - "f = 0.01 and N = 9024 give"
    - "reaching 2^-128 at f = 0.01"
    - "have CIs covering (1 - f)^N"
  source_file: labs/07-zero-knowledge/README.md
  run_date: 2026-12-04
  valid_until: null
  owner: fx-117
  links_to: []
  people: []

- id: cl-lab07-reserves-audit
  study: labs/07-zero-knowledge
  type: quant
  region: global
  topic: zero-knowledge
  hypothesis: If an exchange leaves out m accounts and each customer checks with probability p, the omission is caught with probability 1 - (1 - p)^m.
  verdict: supported
  finding: With 10 accounts left out and each customer checking with probability 0.05, the omission was caught 0.4003 of the time, matching the predicted 0.4013.
  key_stats:
    - "p 0.01, m 10: 0.09595, predicted 0.0956"
    - "p 0.01, m 100: 0.6331, predicted 0.634"
    - "real tree: 0.408, predicted 0.4013"
  confidence: null
  numbers:
    - "| 0.05 | 10 | 0.4013 | **0.4003** [0.3981, 0.4024] |"
    - "| 0.01 | 10 | 0.0956 | **0.09595** [0.09467, 0.09725] |"
    - "| 0.01 | 100 | 0.634 | **0.6331** [0.631, 0.6352] |"
    - "detection was 0.408 [0.3779, 0.4388] against 0.4013"
    - "p = 0.05"
  source_file: labs/07-zero-knowledge/README.md
  run_date: 2026-12-04
  valid_until: null
  owner: fx-117
  links_to: [cl-lab07-negative-balance]
  people: []
  caveat: "Proof of reserves shows liabilities, not that assets are controlled, and says nothing about off-book debts."

- id: cl-lab07-pedersen-trapdoor
  study: labs/07-zero-knowledge
  type: quant
  region: global
  topic: commitments
  hypothesis: Whoever knows log_G(H) can open one Pedersen commitment to any value, so H must be generated with no known discrete log.
  verdict: supported
  finding: Knowing the trapdoor t with H = tG, the committer opened one commitment to a different value; hashing to H removes the trapdoor.
  key_stats:
    - "openings per commitment with the trapdoor: any value"
    - "defence: H made by hashing a fixed tag"
  confidence: null
  numbers: []
  source_file: labs/07-zero-knowledge/README.md
  run_date: 2026-12-04
  valid_until: null
  owner: fx-117
  links_to: [cl-lab07-quantum-flip]
  people: []

- id: cl-lab07-quantum-flip
  study: labs/07-zero-knowledge
  type: quant
  region: global
  topic: commitments
  hypothesis: Pedersen commitments are perfectly hiding but only computationally binding, so a discrete-log solver breaks binding; Lab 1's hash commitments are the reverse.
  verdict: supported
  finding: On a 24-bit toy curve, solving log_G(H) with baby-step giant-step let one commitment open to two values; Shor would do this at full size.
  key_stats:
    - "openings per message on a 10-bit curve: exactly one"
    - "discrete-log solver: BSGS standing in for Shor"
  confidence: null
  numbers:
    - "On a 24-bit toy curve, Lab 4's BSGS finds t = log_G(H)"
    - "on a 10-bit curve every message has exactly one opening r"
  source_file: labs/07-zero-knowledge/README.md
  run_date: 2026-12-04
  valid_until: null
  owner: fx-117
  links_to: [cl-lab07-pedersen-trapdoor, cl-lab01-unsalted-commit, cl-lab06-margins]
  people: []

- id: cl-lab07-weak-fiat-shamir
  study: labs/07-zero-knowledge
  type: quant
  region: global
  topic: zero-knowledge
  hypothesis: If the Fiat-Shamir challenge hashes only R and not the statement X, a forger can prove knowledge of a secret nobody knows.
  verdict: supported
  finding: With the challenge hashing only R, a forged proof verified for a key whose secret nobody knows; hashing the statement made the verifier reject it.
  key_stats:
    - "weak Fiat-Shamir: forgery accepted"
    - "strong Fiat-Shamir: forgery rejected"
    - "real-world survey: 36 weak implementations across 12 proof systems"
  confidence: null
  numbers:
    - "found 36 weak Fiat-Shamir implementations\naffecting 12 proof systems"
  source_file: labs/07-zero-knowledge/README.md
  run_date: 2026-12-04
  valid_until: null
  owner: fx-117
  links_to: [cl-lab03-bip340-vectors]
  people: []

- id: cl-lab07-negative-balance
  study: labs/07-zero-knowledge
  type: quant
  region: global
  topic: zero-knowledge
  hypothesis: A Merkle sum tree that accepts negative leaves lets an exchange cut its reported liabilities while every real customer's inclusion proof still verifies.
  verdict: supported
  finding: A fake account at -10,000 cut reported liabilities by 10,000 and passed every naive check; strict path checks caught it for 3 of 7 customers.
  key_stats:
    - "liabilities hidden: 10,000"
    - "strict checks that caught it: 3 of 7"
  confidence: null
  numbers:
    - "A fake account with a balance of -10,000 cuts reported liabilities by 10,000"
    - "with strict checks 3 of 7 customers catch it"
  source_file: labs/07-zero-knowledge/README.md
  run_date: 2026-12-04
  valid_until: null
  owner: fx-117
  links_to: [cl-lab07-reserves-audit, cl-lab01-merkle-duplicate-root]
  people: []
  caveat: "No range proofs here; real systems prove non-negative balances privately with Pedersen commitments plus range proofs."
```

## labs/08-post-quantum

Status: complete | Run: 2026-12-06 | Source: labs/08-post-quantum/README.md

```yaml
- id: cl-lab08-sizes
  study: labs/08-post-quantum
  type: quant
  region: global
  topic: post-quantum
  hypothesis: The built hash-based signatures have exactly the sizes the formulas predict, including the XMSS-style signature at h = 10 and w = 16.
  verdict: supported
  finding: Every built signature matched its formula exactly; Lamport is 8,192 bytes, WOTS with w = 16 is 2,144, and the XMSS-style signature is 2,500.
  key_stats:
    - "Lamport signature 8,192 bytes, public key 16,384"
    - "WOTS: 4,256 bytes at w = 4, 2,144 at w = 16, 1,088 at w = 256"
    - "XMSS-style, h = 10: 2,500 bytes"
  confidence: null
  numbers:
    - "| Lamport signature / public key | 8,192 / 16,384 | **8,192 / 16,384** |"
    - "| WOTS w = 4 | 133 chains, 4,256 | **133, 4,256** |"
    - "| WOTS w = 16 | 67 chains, 2,144 | **67, 2,144** |"
    - "| WOTS w = 256 | 34 chains, 1,088 | **34, 1,088** |"
    - "| XMSS-style, h = 10, w = 16 | 2,500 | **2,500** (key generation: 1,029,120 hashes) |"
    - "not RFC 8391 byte-compatible"
  source_file: labs/08-post-quantum/README.md
  run_date: 2026-12-06
  valid_until: null
  owner: fx-117
  links_to: [cl-lab01-merkle-duplicate-root]
  people: []
  caveat: "WOTS+-style only, not RFC 8391 byte-compatible; same sizes, different bytes."

- id: cl-lab08-standard-sizes
  study: labs/08-post-quantum
  type: quant
  region: global
  topic: post-quantum
  hypothesis: Standardised post-quantum signatures are far larger than Bitcoin's 64-byte Schnorr signatures.
  verdict: prior-only
  finding: Quoted from the standards, not implemented; ML-DSA-44 signs with 2420 bytes and SLH-DSA-SHA2-128s with 7856, against 64 for BIP-340 Schnorr.
  key_stats:
    - "ML-DSA-44: public key 1312, signature 2420 (FIPS 204)"
    - "SLH-DSA-SHA2-128s: public key 32, signature 7856 (FIPS 205)"
    - "Schnorr BIP-340: public key 32, signature 64"
  confidence: null
  numbers:
    - "| ML-DSA-44 | 1312 | 2420 | FIPS 204 |"
    - "| SLH-DSA-SHA2-128s | 32 | 7856 | FIPS 205 |"
    - "| Schnorr (BIP-340) | 32 | 64 | Lab 3 |"
  source_file: labs/08-post-quantum/README.md
  run_date: 2026-12-06
  valid_until: null
  owner: fx-117
  links_to: [cl-lab03-bip340-vectors]
  people: []
  caveat: "No ML-DSA, SLH-DSA or Falcon implementation; sizes are quoted only."

- id: cl-lab08-winternitz
  study: labs/08-post-quantum
  type: quant
  region: global
  topic: post-quantum
  hypothesis: A WOTS key costs len times (w - 1) hashes to make, sign plus verify costs the same, and signing alone costs about half.
  verdict: supported
  finding: Key generation and sign plus verify matched the formula exactly for every w; raising w from 4 to 256 shrank signatures about 4x and multiplied hashing about 22x.
  key_stats:
    - "w = 16: 1,005 hashes for key generation and for sign plus verify"
    - "w = 256: 8,670 hashes, signature 1,088 bytes"
    - "signing alone: share 0.5026 of chain work at w = 16"
  confidence: null
  numbers:
    - "| 4 | 4,256 | **399** (399) | **399** every time | 198.8 (share 0.4982) |"
    - "| 16 | 2,144 | **1,005** (1,005) | **1,005** every time | 505.1 (share 0.5026) |"
    - "| 256 | 1,088 | **8,670** (8,670) | **8,670** every time | 4211.0 (share 0.4857) |"
    - "Going from w = 4 to w = 256 shrinks the signature about 4x and multiplies\nthe hashing about 22x."
  source_file: labs/08-post-quantum/README.md
  run_date: 2026-12-06
  valid_until: null
  owner: fx-117
  links_to: []
  people: []
  caveat: "Signing is below half at w = 256, share 0.4857, because checksum digits are not uniform."

- id: cl-lab08-lwe-failure
  study: labs/08-post-quantum
  type: quant
  region: global
  topic: post-quantum
  hypothesis: The toy LWE decryption-failure rate equals the exact rate from convolving the noise distribution.
  verdict: supported
  finding: All three noise widths matched the exact prediction; at B = 16 decryption failed 0.2329 of the time against a predicted 0.2323.
  key_stats:
    - "B = 8: 0.02105, 95% CI 0.02043 to 0.02169, predicted 0.02055"
    - "B = 16: 0.2329, 95% CI 0.2311 to 0.2348, predicted 0.2323"
    - "B = 4: 2 failures in 200,000"
  confidence: null
  numbers:
    - "| 4 | 1.211e-05 | 2 | **1e-05** [2.742e-06, 3.646e-05] |"
    - "| 8 | 0.02055 | 4210 | **0.02105** [0.02043, 0.02169] |"
    - "| 16 | 0.2323 | 46588 | **0.2329** [0.2311, 0.2348] |"
    - "200,000 encryptions per noise width"
    - "| Noise B | Predicted | Failures | Observed (95% CI) |"
    - "n = 16, q = 257, m = 64 samples"
  source_file: labs/08-post-quantum/README.md
  run_date: 2026-12-06
  valid_until: null
  owner: fx-117
  links_to: []
  people: []
  caveat: "Toy parameters, n = 16 and q = 257; insecure and not ML-DSA."

- id: cl-lab08-lamport-reuse
  study: labs/08-post-quantum
  type: quant
  region: global
  topic: post-quantum
  hypothesis: After q signatures with one Lamport key, a fresh random message is forgeable with probability (1 - 2^-q)^256.
  verdict: supported
  finding: Forgeable messages appeared at the predicted rates; after 8 signatures 0.3685 of random messages could be forged, against 0.3672 predicted.
  key_stats:
    - "6 signatures: 0.01737, predicted 0.01775"
    - "8 signatures: 0.3685, predicted 0.3672"
    - "10 signatures: 0.7787, predicted 0.7787"
  confidence: null
  numbers:
    - "(1 - 2^-q)^256"
    - "| 6 | 0.01775 | **0.01737** [0.01658, 0.0182] |"
    - "| 8 | 0.3672 | **0.3685** [0.3655, 0.3715] |"
    - "| 10 | 0.7787 | **0.7787** [0.7761, 0.7812] |"
  source_file: labs/08-post-quantum/README.md
  run_date: 2026-12-06
  valid_until: null
  owner: fx-117
  links_to: []
  people: []

- id: cl-lab08-wots-reuse
  study: labs/08-post-quantum
  type: quant
  region: global
  topic: post-quantum
  hypothesis: After a WOTS key with w = 16 signs several messages, the checksum keeps forgery far rarer than it would be without a checksum.
  verdict: killed
  finding: The checksum barely helped; after 4 signatures 93 of 20,000,000 random targets were forgeable with it, against 122 without, and none after 2.
  key_stats:
    - "2 signatures: 0 of 20,000,000"
    - "4 signatures: 4.65e-06, 95% CI 3.796e-06 to 5.696e-06"
    - "16 signatures: 0.1133"
  confidence: null
  numbers:
    - "| 2 | **0** of 20,000,000 [0, 1.921e-07] | 0 | 9.495e-11 |"
    - "| 4 | **93** of 20,000,000: 4.65e-06 [3.796e-06, 5.696e-06] | 6.1e-06 | 6.596e-06 |"
    - "| 16 (context) | 0.1133 [0.1119, 0.1147] | 0.1187 | 0.119 |"
    - "(93 against 122)"
    - "| Signatures q | With checksum (95% CI) | Without checksum | Predicted without checksum |"
  source_file: labs/08-post-quantum/README.md
  run_date: 2026-12-06
  valid_until: null
  owner: fx-117
  links_to: [cl-lab08-wots-checksum]
  people: []
  caveat: "No closed form for the checksum case, so no exact prediction was made."

- id: cl-lab08-migration
  study: labs/08-post-quantum
  type: quant
  region: global
  topic: post-quantum
  hypothesis: Migrating Bitcoin UTXOs to post-quantum keys takes far longer than with Schnorr-sized spends, because the signatures use far more block space.
  verdict: prior-only
  finding: In the model, 100M UTXOs at full block space take 77.1 days with Schnorr, 714.8 with ML-DSA-44 and 1,435.9 with SLH-DSA-SHA2-128s.
  key_stats:
    - "migration transaction: 111 vbytes Schnorr, 1029.25 ML-DSA-44, 2067.75 SLH-DSA-SHA2-128s"
    - "100M UTXOs at 25% of block space: 2,859.0 days with ML-DSA-44"
  confidence: null
  numbers:
    - "| Schnorr (Taproot key path) | 64 + none | 444 | **111** |"
    - "| ML-DSA-44 | 2420 + 1312 | 4117 | **1029.25** |"
    - "| SLH-DSA-SHA2-128s | 7856 + 32 | 8271 | **2067.75** |"
    - "| ML-DSA-44 | 357.4 | 714.8 | 1,429.5 | **714.8** | 1,429.5 | 2,859.0 | 1,429.5 | 2,859.0 | 5,718.1 |"
    - "Schnorr-sized transactions at 100M UTXOs and 100%\nof block space take 77.1 days"
    - "SLH-DSA-SHA2-128s 1,435.9 days"
    - "| 100M, 100% | 100M, 50% | 100M, 25% |"
  source_file: labs/08-post-quantum/README.md
  run_date: 2026-12-06
  valid_until: null
  owner: fx-117
  links_to: [cl-lab06-quantum-race]
  people: []
  caveat: "Model ignores fees, mempool, batching and aggregation; UTXO counts are scenarios."

- id: cl-lab08-lamport-lesson
  study: labs/08-post-quantum
  type: quant
  region: global
  topic: post-quantum
  hypothesis: A Lamport key that signs several messages lets a forger sign a new message from the revealed secrets.
  verdict: supported
  finding: After 10 signatures with one key, a covered new message was found and its forged signature verified; with a real key and 8 signatures it worked too.
  key_stats:
    - "lesson test: forgery after 10 signatures"
    - "end to end: 8 signatures, the 8th candidate message was forgeable"
  confidence: null
  numbers:
    - "After 10 signatures with one key"
    - "End to end with a real key and 8 signatures, the 8th candidate message was\nforgeable"
  source_file: labs/08-post-quantum/README.md
  run_date: 2026-12-06
  valid_until: null
  owner: fx-117
  links_to: [cl-lab08-lamport-reuse]
  people: []

- id: cl-lab08-wots-checksum
  study: labs/08-post-quantum
  type: quant
  region: global
  topic: post-quantum
  hypothesis: Without the WOTS checksum one signature lets a forger raise a digit and sign a new message; the checksum blocks it.
  verdict: supported
  finding: Without the checksum, one signature was enough to forge a new message; with the checksum the same forgery was impossible.
  key_stats:
    - "no checksum: forgery from one signature verifies"
    - "with checksum: no forgery"
  confidence: null
  numbers:
    - "Without the checksum, one signature lets a forger raise a digit and sign a new message"
  source_file: labs/08-post-quantum/README.md
  run_date: 2026-12-06
  valid_until: null
  owner: fx-117
  links_to: [cl-lab08-wots-reuse]
  people: []

- id: cl-lab08-state-loss
  study: labs/08-post-quantum
  type: quant
  region: global
  topic: post-quantum
  hypothesis: A stateful Merkle signer restored from an old backup reuses one-time leaves, which can lead to forgery.
  verdict: supported
  finding: The restored signer signed again with leaf 0; restored 8 times, the reused leaf gave a forged Merkle signature that verified.
  key_stats:
    - "one restore: leaf 0 used twice"
    - "8 restores: forged signature verifies"
  confidence: null
  numbers:
    - "Restoring the signer from an old backup signs again with leaf 0; restored 8 times"
  source_file: labs/08-post-quantum/README.md
  run_date: 2026-12-06
  valid_until: null
  owner: fx-117
  links_to: [cl-lab08-wots-reuse]
  people: []
  caveat: "Stateful risks are real; the defence is careful state handling or stateless SLH-DSA."

- id: cl-lab08-lwe-noise
  study: labs/08-post-quantum
  type: quant
  region: global
  topic: post-quantum
  hypothesis: Without noise, Gaussian elimination mod q recovers the LWE secret; with noise it does not.
  verdict: supported
  finding: With zero noise, elimination recovered the secret every time; with noise B = 4 it returned a wrong secret for 10 of 10 keys.
  key_stats:
    - "zero noise: secret recovered"
    - "noise B = 4: wrong secret in 10 of 10 keys"
  confidence: null
  numbers:
    - "with noise B = 4 it returns a wrong secret in 10 of 10 keys"
    - "n = 16, q = 257, m = 64 samples"
  source_file: labs/08-post-quantum/README.md
  run_date: 2026-12-06
  valid_until: null
  owner: fx-117
  links_to: [cl-lab08-lwe-failure]
  people: []
  caveat: "Toy parameters, n = 16 and q = 257; insecure."

- id: cl-lab08-utxo-snapshot
  study: labs/08-post-quantum
  type: quant
  region: global
  topic: post-quantum
  hypothesis: At the real UTXO count, migrating every output to post-quantum keys would take years of full blocks.
  verdict: prior-only
  finding: At Blockchain.com's count of 162,652,733 UTXOs, the model gives 125.4 days of full blocks with Schnorr-sized spends and 1,162.6 days with ML-DSA-44.
  key_stats:
    - "real count: 162,652,733 UTXOs, as of 2026-12-09"
    - "SLH-DSA-SHA2-128s at 100% of block space: 2,335.6 days"
  confidence: null
  numbers:
    - "(https://www.blockchain.com/explorer/charts/utxo-count) gave **162,652,733**"
    - "UTXOs at 2026-12-09 06:14 UTC, the latest point when retrieved on"
    - "| Schnorr (Taproot key path) | **125.4** | 250.8 | 501.5 |"
    - "| ML-DSA-44 | **1,162.6** | 2,325.1 | 4,650.3 |"
    - "| SLH-DSA-SHA2-128s | **2,335.6** | 4,671.2 | 9,342.4 |"
    - "| Scheme | 162.65M (real), 100% | 162.65M, 50% | 162.65M, 25% |"
  source_file: labs/08-post-quantum/README.md
  run_date: 2026-12-15
  valid_until: null
  owner: fx-117
  links_to: [cl-lab08-migration]
  people: []
  caveat: "A dated snapshot, not live; the chart excludes OP_RETURN outputs."
```

## labs/09-markets

Status: complete | Run: 2026-12-10 | Source: labs/09-markets/README.md

```yaml
- id: cl-lab09-greedy-packing
  study: labs/09-markets
  type: quant
  region: global
  topic: markets
  hypothesis: Greedy fee-rate packing reaches at least 0.99 of the optimal block fee when transactions are small next to the block.
  verdict: supported
  finding: Greedy packing averaged 0.9993 of the optimal fee with small transactions, every mempool above 0.99; with large transactions the worst block fell to 0.814.
  key_stats:
    - "small transactions: mean 0.9993, minimum 0.9953"
    - "large transactions: mean 0.9901, 5th percentile 0.9314, minimum 0.814"
  confidence: null
  numbers:
    - "| small, 60 of 100-400 vB | **0.9993** | 0.9976 | 0.9953 | **1.0** | 0.326 |"
    - "| large, 12 of 1,000-5,000 vB | **0.9901** | 0.9314 | **0.814** | 0.814 | 0.732 |"
    - "every one of 500 mempools\nreached at least 0.99"
    - "(5th percentile 0.9314)"
  source_file: labs/09-markets/README.md
  run_date: 2026-12-10
  valid_until: null
  owner: fx-117
  links_to: []
  people: []
  caveat: "Simulated demand, not real mempool data."

- id: cl-lab09-waiting-paradox
  study: labs/09-markets
  type: quant
  region: global
  topic: markets
  hypothesis: A top-fee transaction arriving at a random moment waits a full mean block interval, 600 seconds, not half of it.
  verdict: supported
  finding: A top-fee transaction arriving at a random moment waited 600.6 seconds on average, not 300, because the gap it lands in averages 1203.0 seconds.
  key_stats:
    - "random moments: 600.6 s, 95% CI 599.4 to 601.8"
    - "simulator top fee bucket: 607.4 s, 95% CI 600.1 to 614.6"
  confidence: null
  numbers:
    - "| random moments in a pure block process | 1,000,000 | **600.6 s** [599.4, 601.8] |"
    - "| top fee bucket (100+ sat/vB) in the simulator, load 0.8 | 28,382 | **607.4 s** [600.1, 614.6] |"
    - "| Measurement | n | Mean wait (95% CI) |"
    - "averaged **1203.0 s**"
    - "**600 s**, not 300"
  source_file: labs/09-markets/README.md
  run_date: 2026-12-10
  valid_until: null
  owner: fx-117
  links_to: [cl-lab05-race]
  people: []

- id: cl-lab09-overload
  study: labs/09-markets
  type: quant
  region: global
  topic: markets
  hypothesis: When arrivals exceed 1,666.7 vB per second the backlog grows linearly at arrivals minus capacity.
  verdict: supported
  finding: Over 10 runs per level the backlog grew 328.9 and 810.8 vB/s against predicted 333.3 and 833.3; at load 1.2 only 0.03072 of the cheapest bids got in.
  key_stats:
    - "load 1.2: 328.9 vB/s, 95% CI 280.3 to 377.4, predicted 333.3"
    - "load 1.5: 810.8 vB/s, 95% CI 775.6 to 845.9, predicted 833.3"
    - "load 1.2: 0.03072 of the 0-1 sat/vB bucket ever mined"
  confidence: null
  numbers:
    - "| 1.2 | 2,000 | **333.3** | 336.6 | 1009 | **328.9** [280.3, 377.4] |"
    - "| 1.5 | 2,500 | **833.3** | **922.9** | 958 | **810.8** [775.6, 845.9] |"
    - "capacity 1,000,000 / 600 = 1,666.7 vB/s"
    - "| Load | Arrivals (vB/s) | Predicted slope | Fitted slope, first run | Blocks in run | 10 more runs: mean (95% CI) |"
    - "| 0-1 | 0.9837 | 11460 s | **0.03072** | 3637 s |"
    - "pins the slope only to about plus or minus 50 to 70 vB/s"
    - "One run of 1,000"
  source_file: labs/09-markets/README.md
  run_date: 2026-12-10
  valid_until: null
  owner: fx-117
  links_to: []
  people: []
  caveat: "One 1,000-block run pins the slope only to about 50 to 70 vB/s; replications were added after."

- id: cl-lab09-eip1559
  study: labs/09-markets
  type: quant
  region: global
  topic: markets
  hypothesis: Under a demand shock the EIP-1559 base fee rises by at most 12.5% per block and gas used returns to the target once the fee catches up.
  verdict: supported
  finding: Doubled demand lifted the base fee from 19.62 to a peak of 35.14 gwei; no block moved it more than 12.5%, and gas used settled at target within 20 blocks.
  key_stats:
    - "largest rise 0.125, largest fall 0.07"
    - "mean base fee in the last 25 shock blocks 33.57 gwei, equilibrium 33.48"
  confidence: null
  numbers:
    - "| largest per-block rise | at most 12.5% | **0.125** (12.4999999996%) |"
    - "| largest per-block fall | at most 12.5% | 0.07 |"
    - "| base fee before the shock | about 19.62 gwei (equilibrium) | 19.62 at the start |"
    - "| base fee during the shock | about 33.48 gwei (equilibrium) | mean of the last 25 shock blocks **33.57**; peak **35.14** at block 138 |"
    - "| blocks to climb | at least 5 | 20 blocks until the 10-block mean of gas used is within 5% of target |"
    - "EIP-1559"
  source_file: labs/09-markets/README.md
  run_date: 2026-12-10
  valid_until: null
  owner: fx-117
  links_to: []
  people: []
  caveat: "Toy demand; the fee overshot to 35.14 gwei against a 33.48 equilibrium."

- id: cl-lab09-sandwich
  study: labs/09-markets
  type: quant
  region: global
  topic: markets
  hypothesis: Sandwich profit grows with the victim's trade size and slippage tolerance, and is zero beyond fees under batch clearing.
  verdict: supported
  finding: A sandwich took 4.895% of a 5% trade at 5% slippage, the victim losing exactly their tolerance; under batch clearing the best attacker profit was 0.0.
  key_stats:
    - "1% trade, 1% slippage: profit 0.7016% of the trade"
    - "0.1% trade: no profitable sandwich at any tolerance"
    - "20 profitable cells, victim loss equal to tolerance in each"
  confidence: null
  numbers:
    - "| 5% | 0.09821 | 0.4909 | 0.9815 | 1.962 | **4.895** |"
    - "| 1% | 0.07024 | 0.351 | 0.7016 | 1.402 | 3.491 |"
    - "| 0.1% | 0 | 0 | 0 | 0 | 0 |"
    - "| Victim trade (share of pool) | 0.1% slippage | 0.5% | 1% | 2% | 5% |"
    - "In all 20 profitable cells the victim's loss equals their slippage"
    - "batch gave a best attacker profit of **0.0** at both f = 0 and f = 0.3%"
  source_file: labs/09-markets/README.md
  run_date: 2026-12-10
  valid_until: null
  owner: fx-117
  links_to: [cl-lab09-batch-lesson]
  people: []
  caveat: "One constant-product pool only: no routing, concentrated liquidity or gas costs."

- id: cl-lab09-auction-revenue
  study: labs/09-markets
  type: quant
  region: global
  topic: markets
  hypothesis: With independent uniform values, sealed first-price and second-price auctions both earn (n - 1)/(n + 1).
  verdict: supported
  finding: Both sealed rules matched (n - 1)/(n + 1); with 5 bidders first-price earned 0.6666 and second-price 0.6669 against 0.6667.
  key_stats:
    - "n = 2: 0.3341 and 0.333 against 0.3333"
    - "n = 10: 0.8181 and 0.8181 against 0.8182"
  confidence: null
  numbers:
    - "| 2 | 0.3333 | **0.3341** [0.3335, 0.3346] | 0.333 [0.3319, 0.334] | 0.3332 [0.3327, 0.3337] / 0.3331 [0.332, 0.3341] |"
    - "| 5 | 0.6667 | 0.6666 [0.6661, 0.6671] | 0.6669 [0.6661, 0.6677] | 0.6665 [0.666, 0.667] / 0.6666 [0.6658, 0.6674] |"
    - "| 10 | 0.8182 | 0.8181 [0.8178, 0.8185] | 0.8181 [0.8176, 0.8186] | 0.8182 [0.8178, 0.8185] / 0.8186 [0.8181, 0.8191] |"
    - "Predicted (n - 1)/(n + 1)"
  source_file: labs/09-markets/README.md
  run_date: 2026-12-10
  valid_until: null
  owner: fx-117
  links_to: [cl-lab09-sniping-lesson]
  people: []
  caveat: "First run: the 2-bidder first-price CI missed 0.3333; the declared replication covered it."

- id: cl-lab09-fee-war
  study: labs/09-markets
  type: quant
  region: global
  topic: markets
  hypothesis: A victim who watches the mempool and pays the whole coin as fee leaves an on-spend quantum attacker almost no expected profit.
  verdict: prior-only
  finding: In the model, an 8.75-minute attacker expects 0.4164 of V from a victim who never responds, but 0.003586 when the victim is online and responds in 5 s.
  key_stats:
    - "miner takes 0.4118 of V when the victim responds in 5 s"
    - "simulation matches the model in 31 of 32 cells"
  confidence: null
  numbers:
    - "| 8.75 min | 5 s | **0.4176** | 0.2101 | 0.04494 | **0.003586** |"
    - "which predicts 0.4164 and 0.3243 for a\nvictim who never responds"
    - "and the miner takes **0.4118** of V instead (0.3226 at 11.25 minutes)"
    - "31 of 32 cells' CIs cover the model"
  source_file: labs/09-markets/README.md
  run_date: 2026-12-10
  valid_until: null
  owner: fx-117
  links_to: [cl-lab06-quantum-race, cl-lab05-race]
  people: []
  caveat: "Model ignores network propagation; fees and response times are assumptions."

- id: cl-lab09-slippage-lesson
  study: labs/09-markets
  type: quant
  region: global
  topic: markets
  hypothesis: A tighter slippage limit leaves a sandwich attacker less to take, and none at zero tolerance.
  verdict: supported
  finding: Sandwich profit fell as the victim's slippage limit tightened from 5% to 0.5% and was exactly zero at zero tolerance.
  key_stats:
    - "profit falls at each step from 5% to 0.5% tolerance"
    - "zero tolerance: profit 0.0"
  confidence: null
  numbers:
    - "Profit falls as the victim's slippage limit tightens (5% to 0.5%)"
    - "Zero tolerance: profit 0.0."
  source_file: labs/09-markets/README.md
  run_date: 2026-12-10
  valid_until: null
  owner: fx-117
  links_to: [cl-lab09-sandwich]
  people: []

- id: cl-lab09-batch-lesson
  study: labs/09-markets
  type: quant
  region: global
  topic: markets
  hypothesis: Clearing a block's orders at one uniform price makes their order irrelevant, so front-running earns nothing.
  verdict: supported
  finding: Every ordering of the same four orders gave the same price and fills, and the attacker's round trip was worth exactly what it paid; in sequence it profited.
  key_stats:
    - "same price and fills for every ordering of four orders"
    - "attacker round trip worth exactly what it paid at f = 0"
  confidence: null
  numbers:
    - "Every ordering of the same four orders gives the same price and fills"
    - "the attacker's round trip is worth exactly what it paid (f = 0)"
  source_file: labs/09-markets/README.md
  run_date: 2026-12-10
  valid_until: null
  owner: fx-117
  links_to: [cl-lab09-sandwich]
  people: []

- id: cl-lab09-private-lesson
  study: labs/09-markets
  type: quant
  region: global
  topic: markets
  hypothesis: A mempool watcher cannot build a sandwich against an order it sees only as a commitment.
  verdict: supported
  finding: The watcher planned a sandwich against a visible order and found nothing to attack when the same order was sealed as a commitment.
  key_stats:
    - "visible order: sandwich planned"
    - "sealed order: nothing to attack"
  confidence: null
  numbers:
    - "finds nothing to attack when it sees only a commitment"
  source_file: labs/09-markets/README.md
  run_date: 2026-12-10
  valid_until: null
  owner: fx-117
  links_to: [cl-lab01-unsalted-commit]
  people: []
  caveat: "No real MEV infrastructure: no builders, relays or private order flow."

- id: cl-lab09-sniping-lesson
  study: labs/09-markets
  type: quant
  region: global
  topic: markets
  hypothesis: In an open auction the last mover wins whenever their value beats the highest visible bid, paying that bid plus epsilon; sealed bids leave nothing to snipe.
  verdict: supported
  finding: The last mover beat visible bids by epsilon and had nothing to beat given commitments; in simulation it won 0.7503 of 2-bidder auctions, cutting revenue to 0.2499.
  key_stats:
    - "sniper win rate 0.7503 against a fair 0.5 with 2 bidders"
    - "10 bidders: 0.1887 against 0.1"
  confidence: null
  numbers:
    - "| 2 | **0.2499** [0.2493, 0.2505] | **0.7503** [0.7484, 0.7522] | 0.5 |"
    - "| 10 | 0.8103 [0.81, 0.8107] | 0.1887 [0.187, 0.1904] | 0.1 |"
    - "The last mover beats visible bids by epsilon; given commitments it has nothing to beat"
    - "(n - 1)/n x value, an assumption"
  source_file: labs/09-markets/README.md
  run_date: 2026-12-10
  valid_until: null
  owner: fx-117
  links_to: [cl-lab09-auction-revenue, cl-lab01-unsalted-commit]
  people: []
  caveat: "Other bidders follow an assumed rule, (n - 1)/n x value, not an equilibrium of the open game."
```

## labs/10-hnp-lattice

Status: complete | Run: 2026-12-14 | Source: labs/10-hnp-lattice/README.md

```yaml
- id: cl-lab10-threshold
  study: labs/10-hnp-lattice
  type: quant
  region: global
  topic: lattice
  hypothesis: Recovering a toy ECDSA key from biased nonces needs roughly log2(n) / leaked bits signatures times a small margin, so more leaked bits means fewer signatures.
  verdict: supported
  finding: Half of toy keys fell at 4.645 signatures with 8 leaked bits, 8.533 with 4 and 11.31 with 3; 1-bit leaks never succeeded.
  key_stats:
    - "8 bits: 50% point 4.645 signatures, predicted 6"
    - "1 bit: 0 of 80 attacks"
    - "secp256k1, 8 bits: 37 signatures failed, 41 recovered"
  confidence: null
  numbers:
    - "| 8 | 6 | 6 | **4.645** | 4.129 to 5.556 | 5 signatures: 0.775 [0.625, 0.8768]; 6: 1.0 [0.9124, 1.0] |"
    - "| 4 | 11 | 10 | **8.533** | 8.0 to 9.333 | 9: 0.85 [0.7093, 0.9294]; 10: 1.0 [0.9124, 1.0] |"
    - "| 3 | 14 | 13 | **11.31** | 10.21 to 13.71 | 12: 0.75 [0.5981, 0.8581]; 16: 1.0 [0.9124, 1.0] |"
    - "| 1 | 41 | 45 | **none** | | 0 of 80 attacks (30 to 90 signatures) |"
    - "On secp256k1 (one toy key per run, 8 leaked bits): 37 signatures **failed**"
    - "41 signatures **recovered** the"
    - "0.4 to 2.7 signatures below both predictions"
    - "| Leaked bits | Predicted: rule x1.3 | Predicted: Gaussian heuristic | Observed 50% point | 10% to 90% | Example cells, recovered (95% CI) |"
  source_file: labs/10-hnp-lattice/README.md
  run_date: 2026-12-14
  valid_until: null
  owner: fx-117
  links_to: [cl-lab03-nonce-reuse]
  people: []
  caveat: "Thresholds came in 0.4 to 2.7 signatures below both predictions on the toy curve."

- id: cl-lab10-margin
  study: labs/10-hnp-lattice
  type: quant
  region: global
  topic: lattice
  hypothesis: Recovery rises sharply as signatures times leaked bits over log2(n) passes 1 to 1.3 and is near-certain by about 1.5.
  verdict: weak
  finding: Recovery jumped from 0.06667 to 0.785 between ratios 1.0 and 1.3 and reached 0.9625 by 1.5 for 2-8 bits, but 2-bit leaks kept it short of certain.
  key_stats:
    - "ratio 1.0 to 1.15: 0.06667"
    - "ratio 1.3 to 1.5, 2-8 bits: 0.9625, 95% CI 0.8955 to 0.9872"
    - "ratio 3.0 and above: 0.7083"
  confidence: null
  numbers:
    - "| 1.0 to 1.15 | 0.06667 [0.03417, 0.1261] | 0.06667 [0.03417, 0.1261] |"
    - "| 1.15 to 1.3 | **0.785** [0.723, 0.8363] | 0.785 [0.723, 0.8363] |"
    - "| 1.3 to 1.5 | **0.9625** [0.8955, 0.9872] | 0.77 [0.6785, 0.8416] |"
    - "| 3.0 and above | 0.7083 [0.6216, 0.7822] | 0.7083 [0.6216, 0.7822] |"
    - "| Ratio m L / log2(n) | 2-8 bits: recovered (95% CI) | 1-8 bits: recovered (95% CI) |"
    - "near-certain by about 1.5"
  source_file: labs/10-hnp-lattice/README.md
  run_date: 2026-12-14
  valid_until: null
  owner: fx-117
  links_to: [cl-lab10-lll-quality]
  people: []
  caveat: "Near-certain by ratio 1.5 fails for 2-bit leaks because of LLL's limited reduction quality."

- id: cl-lab10-lll-cost
  study: labs/10-hnp-lattice
  type: quant
  region: global
  topic: lattice
  hypothesis: Pure-Python LLL time grows roughly as the cube to the fourth power of the lattice dimension.
  verdict: weak
  finding: Integer LLL time grew with log-log slope 2.807 on 32-bit lattices and 4.442 on secp256k1-size ones; a 41-signature secp256k1 attack took 61.0 seconds.
  key_stats:
    - "32-bit order: slope 2.807"
    - "secp256k1 order: slope 4.442"
    - "Fraction LLL 2.813 times slower at dimension 20"
  confidence: null
  numbers:
    - "| integer LLL, 32-bit order | 10 to 120 | **2.807** |"
    - "| integer LLL, secp256k1 order | 8 to 28 | **4.442** |"
    - "41.2 s and 61.0 s at 37 and 41"
    - "At dimension 20 the Fraction version was"
    - "2.813 times slower than the integer one"
    - "extrapolated to dimension 41, predicts about 99 s against the 61.0 s"
  source_file: labs/10-hnp-lattice/README.md
  run_date: 2026-12-14
  valid_until: null
  owner: fx-117
  links_to: []
  people: []
  caveat: "The fitted model, extrapolated to dimension 41, predicts about 99 s against 61.0 s measured."

- id: cl-lab10-centering
  study: labs/10-hnp-lattice
  type: quant
  region: global
  topic: lattice
  hypothesis: Centering the nonce range saves about one leaked bit per signature.
  verdict: supported
  finding: Uncentred attacks with L bits matched centred ones with L - 1 bits; 11.43 against 11.31 signatures at 4 bits, and 19.33 against 19.56 at 3.
  key_stats:
    - "4 bits uncentred: 11.43 signatures; 3 bits centred: 11.31"
    - "3 bits uncentred: 19.33 signatures; 2 bits centred: 19.56"
  confidence: null
  numbers:
    - "| 4 | 8.533 | **11.43** | **11.31** |"
    - "| 3 | 11.31 | **19.33** | **19.56** |"
    - "| 2 | 19.56 | none (0 of 80) | none (0 of 80 at 1 bit) |"
    - "| Leaked bits L | Centred 50% point | Not centred 50% point | Centred 50% point at L - 1 bits |"
  source_file: labs/10-hnp-lattice/README.md
  run_date: 2026-12-14
  valid_until: null
  owner: fx-117
  links_to: [cl-lab10-threshold]
  people: []

- id: cl-lab10-rfc6979-control
  study: labs/10-hnp-lattice
  type: quant
  region: global
  topic: lattice
  hypothesis: The biased-nonce attack recovers nothing from Lab 3's RFC 6979 signer.
  verdict: supported
  finding: Against Lab 3's RFC 6979 signer the same attack recovered 0 of 36 toy keys and 0 of 1 secp256k1 key at 41 signatures.
  key_stats:
    - "toy curve: 0 of 36, 95% CI 0 to 0.09642"
    - "secp256k1: 0 of 1 at 41 signatures"
  confidence: null
  numbers:
    - "**0 of 36** recoveries on the toy curve (95% CI 0 to 0.09642), and 0 of 1\non secp256k1 with 41 signatures"
    - "on clean signatures from Lab 3's RFC 6979 signer:"
  source_file: labs/10-hnp-lattice/README.md
  run_date: 2026-12-14
  valid_until: null
  owner: fx-117
  links_to: [cl-lab10-rfc6979-lesson]
  people: []

- id: cl-lab10-lll-quality
  study: labs/10-hnp-lattice
  type: quant
  region: global
  topic: lattice
  hypothesis: Failed 2-bit attacks fail because LLL misses a key vector that is in the lattice and shortest, not because the information is missing.
  verdict: supported
  finding: In all 15 failed 2-bit attacks the key's vector was shorter than everything LLL returned; recovery fell from 12 of 15 at 24 signatures to 7 of 15 at 64.
  key_stats:
    - "24 signatures: 12 of 15 recovered"
    - "64 signatures: 7 of 15 recovered, 8 of 8 failures with the key vector shorter"
  confidence: null
  numbers:
    - "| 24 | 12 | 3 of 3 |"
    - "| 40 | 11 | 4 of 4 |"
    - "| 64 | 7 | 8 of 8 |"
    - "15 attacks per row, 2 leaked bits"
  source_file: labs/10-hnp-lattice/README.md
  run_date: 2026-12-14
  valid_until: null
  owner: fx-117
  links_to: [cl-lab10-margin]
  people: []
  caveat: "Diagnostic added after the first run; no BKZ or other stronger reduction is built here."

- id: cl-lab10-few-bits-lesson
  study: labs/10-hnp-lattice
  type: quant
  region: global
  topic: lattice
  hypothesis: A few leaked nonce bits per signature, spread over enough signatures, reveal a toy ECDSA key without any nonce reuse.
  verdict: supported
  finding: On a 64-bit toy curve, 4 leaked bits per nonce and 31 signatures recovered 3 of 3 toy keys; no nonce was ever reused.
  key_stats:
    - "4 leaked bits, 31 signatures: 3 of 3 keys"
  confidence: null
  numbers:
    - "On a 64-bit toy curve, 4 leaked bits per nonce and 31 signatures recover 3 of 3 toy keys"
  source_file: labs/10-hnp-lattice/README.md
  run_date: 2026-12-14
  valid_until: null
  owner: fx-117
  links_to: [cl-lab03-nonce-reuse]
  people: []

- id: cl-lab10-rfc6979-lesson
  study: labs/10-hnp-lattice
  type: quant
  region: global
  topic: lattice
  hypothesis: RFC 6979 deterministic nonces give the lattice attack nothing to work with.
  verdict: supported
  finding: The attack on 31 clean signatures from Lab 3's RFC 6979 signer, assuming 4 or 8 leaked bits, found nothing.
  key_stats:
    - "31 clean signatures: no key recovered"
  confidence: null
  numbers:
    - "The same attack on 31 clean signatures from Lab 3's RFC 6979 signer, assuming 4 or 8 leaked bits, finds nothing"
  source_file: labs/10-hnp-lattice/README.md
  run_date: 2026-12-14
  valid_until: null
  owner: fx-117
  links_to: [cl-lab10-rfc6979-control]
  people: []

- id: cl-lab10-one-bit-lesson
  study: labs/10-hnp-lattice
  type: quant
  region: global
  topic: lattice
  hypothesis: With one leaked bit per signature the key is still determined, and a lattice answer that passes the held-out check matches brute force.
  verdict: supported
  finding: On a 16-bit toy curve brute force found exactly one key fitting 40 one-bit-biased signatures; 1 of 10 lattice attempts recovered a key, and it matched.
  key_stats:
    - "brute force: exactly one consistent key from 40 signatures"
    - "lattice: 1 of 10 attempts, agreeing with brute force"
  confidence: null
  numbers:
    - "On a 16-bit toy curve, brute force over every key finds exactly one key consistent with 40 one-bit-biased signatures; of 10 lattice attempts with 60 signatures each, 1 recovers a key and it is that key"
  source_file: labs/10-hnp-lattice/README.md
  run_date: 2026-12-14
  valid_until: null
  owner: fx-117
  links_to: [cl-lab10-lll-quality]
  people: []
  caveat: "The 1-bit known-answer test succeeded in only 1 of 10 lattice attempts."
```
