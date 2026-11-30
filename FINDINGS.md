# Findings: cipher-lab

Last updated: 2026-11-30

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
