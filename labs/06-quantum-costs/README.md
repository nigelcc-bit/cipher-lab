# Lab 6: Quantum cost models

Code: `src/cipherlab/quantum/` (`shor_cost`, `sim`), reusing the cost models of
Labs 1-5 (`hashing.costs`, `ec.costs`, `btc.timing`). Tests:
`tests/test_quantum_*.py`. Experiments: `experiments.py`, outputs in `out/`.

Source for every whitepaper figure: Babbush, Zalcman, Gidney et al., "Securing
Elliptic Curve Cryptocurrencies against Quantum Vulnerabilities: Resource
Estimates and Mitigations", dated March 30, 2026 (cited as in Lab 3's README).

> **Every hardware figure here is an assumption from the paper, not a
> measurement.** No such machine exists yet. Learning code only.

## What security problem this is about

A cryptographically relevant quantum computer would break the problems behind
**signatures and key exchange**: Shor's algorithm finds discrete logs
(secp256k1's ECDSA and Schnorr, Diffie-Hellman) and factors (RSA) in
polynomial time. It barely touches **hashes and mining**: Grover's algorithm
only square-roots a search, so SHA-256 preimages stay far out of reach and a
quantum miner would be far slower than today's ASICs.

## How it works

- **Phase estimation and the period.** Shor prepares a superposition over
  exponents x, computes a^x mod N into a second register, and applies an
  inverse quantum Fourier transform to the first. The result is a phase close
  to k/r, where r is the period of a^x mod N. Knowing r factors N (from
  gcd(a^(r/2) +/- 1, N)); the same idea on an elliptic curve recovers a
  discrete log, and so a private key from a public key.
- **Grover's square-root speedup.** Each Grover step flips the sign of the
  marked item and reflects about the average, rotating the state a little
  towards the answer. After about (pi/4) sqrt(N) steps it is almost certainly
  there; keep going and it rotates past it.
- **Logical vs physical qubits.** The whitepaper's 1200-1450 qubits are
  logical, error-corrected qubits; each needs many physical qubits, so the
  machine has fewer than half a million physical qubits in total.
- **Toffoli gates and T states.** The circuit cost is counted in Toffoli
  gates; fault-tolerant hardware builds them from "magic" T states, which are
  made in dedicated factories, the main cost in physical qubits besides the data.
- **Reaction time.** Toffolis run one after another, each waiting for error
  correction to react; at 10 microseconds plus 50% overhead per Toffoli, 70M
  Toffoli take 17.5 minutes.
- **Priming.** Half the work can be done before the target public key is
  known, so the attack only has to finish the second half once a key appears.

## Results

Run `python3 labs/06-quantum-costs/experiments.py` (seed `20261205`, under a
second). Predictions are written to `out/predictions.json` before anything
runs; numbers are in `out/results.json`.

### 1. The whitepaper rebuilt from its formulas

A1: Toffoli = (PA_Toff + 3 * 2^w) * (2n/w - 4); A2: qubits = PA_Qubits + w;
A3: w = 16 gives 28 windowed point additions at n = 256. The point-addition
costs are the paper's zero-knowledge-proven bounds.

| Quantity | Paper | Rebuilt | Consistent |
|---|---|---|---|
| Low-qubit circuit, Toffoli (A1) | at most 90,000,000 | **81,105,024** | yes |
| Low-qubit circuit, logical qubits (A2) | at most 1200 | **1191** | yes |
| Low-gate circuit, Toffoli (A1) | at most 70,000,000 | **64,305,024** | yes |
| Low-gate circuit, logical qubits (A2) | at most 1450 | **1441** | yes |
| Run time, 70M / 90M Toffoli (10 us, 50% overhead) | 18 or 23 min | **17.5 / 22.5 min** | yes (rounding) |
| Primed run time | about 9 or 12 min | **8.75 / 11.25 min** | yes (see below) |
| T states per second, 70M Toffoli in 9 min | about half a million | **518,519** (4 T per Toffoli) | yes |
| Magic-state qubits, 1 us rounds | about 25,000 | **25,000** from 0.5M T/s; 25,926 from 70M in 9 min | yes |
| Magic-state qubits, 100 us rounds | about 2.5 million | **2,500,000** from 0.5M T/s; 2,592,593 from 70M in 9 min | yes |
| Logical qubits at n = 1024 (4.5n) | almost five thousand | **4,608** | yes |
| Toffoli (run time) ratio, n = 1024 vs 256 | roughly 64x | **64x** | yes |

### 2. Tiny simulations (NumPy statevector)

| Simulation | Prediction | Observed (95% CI) |
|---|---|---|
| Shor N = 15, a = 7 (8 counting + 4 work qubits), phases | k/4, each 1/4 | 0.2487, 0.2497, 0.2445, 0.2571 (20,000 shots) |
| Shor N = 15, success per run | exactly 0.5 | **0.5068** [0.49987, 0.51373]; statevector 0.5 exactly |
| Shor N = 15, factors | 3 and 5 | **3 and 5** |
| Shor N = 21, a = 2 (10 counting + 5 work qubits), success per run | no point prediction | **0.3254** [0.31894, 0.33193]; statevector 0.3223; factors 7 and 3 |
| Grover N = 2^10, optimal iterations | 25 | **25** |
| Grover success at 25 iterations | 0.99946 | statevector **0.999461**; 0.9994 [0.99923, 0.99953] over 100,000 shots |
| Grover success at 50 iterations (overshoot) | near 0 | **0.00023** |

Simulated probabilities match the formulas to within 1e-14 for every Grover
iteration count from 0 to 75 (tests require 1e-9).

![Grover](out/grover_curve.png)

### 3. Quantum on-spend race

The run times above fed into Lab 5's `on_spend_success`. Slow-clock machines
are taken as **100x slower** (the low end of the paper's "two to three orders
of magnitude").

| Attack time | Bitcoin | Litecoin | Zcash | Dogecoin | Bitcoin, k = 2 | Bitcoin, k = 3 |
|---|---|---|---|---|---|---|
| fast, primed, 70M: 8.75 min | **0.4169** | 0.0302 | 0.0009119 | 0.0001585 | 0.7816 | 0.9412 |
| fast, primed, 90M: 11.25 min | **0.3247** | 0.01111 | 0.0001234 | 1.301e-05 | 0.6899 | 0.8953 |
| paper's rounded 9 min | **0.4066** | 0.02732 | 0.0007466 | 0.0001234 | 0.7725 | 0.9371 |
| paper's rounded 12 min | **0.3012** | 0.00823 | 6.773e-05 | 6.144e-06 | 0.6626 | 0.8795 |
| slow clock 100x, primed, 70M: 875 min | 9.982e-39 | 9.93e-153 | 9.86e-305 | 0 | 8.834e-37 | 3.91e-35 |
| slow clock 100x, primed, 90M: 1125 min | 1.386e-49 | 3.694e-196 | 0 | 0 | 1.573e-47 | 8.93e-46 |

The predicted checks hold: Bitcoin at 9 minutes is 0.4066 (Lab 5) and at 12
minutes exp(-1.2) = 0.3012. A slow-clock machine wins an on-spend race with
probability about 1e-38 or less even on Bitcoin, so it can only attack coins
at rest (exposed keys that are not being spent), as the paper argues.

### 4. Sensitivity (scenario grid, not a prediction)

Primed time-to-break for reaction times of 1 to 100 microseconds and Toffoli
overhead of 0% to 100% is in `out/sensitivity.csv` and below. The primed
attack beats Bitcoin's 10-minute mean block time when reaction time (us) x
(1 + overhead) is below **17.14** for 70M Toffoli, or **13.33** for 90M. At the
paper's 10 us and 50% (15 us) the 70M circuit is under 10 minutes and the 90M
one is not.

![sensitivity](out/sensitivity.png)

### 5. Classical vs quantum security margins

| Target | Best classical attack | Classical cost | Kind | Best quantum attack | Quantum cost | Kind |
|---|---|---|---|---|---|---|
| secp256k1 (ECDSA, Schnorr) | Pollard rho with the negation map | 2^127.9 group operations | model (constants measured on 16- to 40-bit curves, Lab 4) | Shor | at most 70M Toffoli and 1450 logical qubits (or 90M and 1200); about 9 to 12 min primed on the paper's hardware | model rebuilt from cited formulas; hardware cited (assumption) |
| RSA-2048 | number field sieve (heuristic, no o(1)) | 2^116.9 | model, heuristic (Lab 3) | Shor (Gidney 2025) | under a week with fewer than one million noisy qubits | cited (Lab 2 README) |
| SHA-256 preimage | brute force | 2^256 hash evaluations | model (slope measured on truncated hashes, Lab 1) | Grover | about 2^128 iterations, run in sequence | prior-only (Lab 1) |

**Grover mining (quoted, not modelled).** Even under the paper's
"fantastical" assumption of one SHA-256 per 1 microsecond cycle, a quantum
miner reaches about 0.25 TH/s, against about 110 TH/s for an S19 Pro ASIC.

## What did not match exactly

- **"About 12 minutes" primed is 11.25 minutes, which rounds to 11.** The
  paper's 12 appears to be its rounded 23 minutes halved (11.5); 8.75 rounds
  to 9 as stated.
- **The magic-state figures depend on rounding.** From the paper's "about half
  a million T states per second" the calculator gives exactly 25,000 and
  2,500,000; from 70M Toffoli in 9 minutes with 4 T states per Toffoli (this
  calculator's assumption) it gives 518,519 T states per second and 25,926 or
  2,592,593 qubits, 3.7% higher.
- **The 4.5n scaling does not hit the n = 256 circuits exactly**: 4.5 x 256 =
  1,152 logical qubits, against 1191 and 1441 for the two circuits. It is the
  paper's stated rule of thumb.
- **The Shor N = 15 success rate in 20,000 shots was 0.5068**, inside its CI
  around 0.5; the statevector gives 0.5 exactly.

## What it cannot do

- **No circuit construction.** The paper's circuits are withheld; A1 and A2
  rest on its zero-knowledge-proven point-addition costs, which this lab takes
  as given.
- **The hardware is hypothetical.** Reaction time, Toffoli overhead, clock
  speed, error rates and qubit counts are the paper's assumptions.
- **The scaling is the paper's stated scaling, not derived** (about 4.5n
  qubits and n^3 Toffoli).
- **The simulations are tiny**: 12 and 15 qubits for Shor, 10 for Grover,
  with exponential cost in the number of qubits.

## Used by

- **Lab 8** (post-quantum): the migration deadline set against block space.
- A future useless-data study on security margins and quantum timelines.
