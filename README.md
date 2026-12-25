# cipher-lab

> **Part of Nigel's research stack.** Map of every repo: [ATLAS.md](https://github.com/nigelcc-bit/octopus-brain/blob/main/ATLAS.md). AI agents: read [AGENTS.md](AGENTS.md) first.

A cryptography learning lab. Each lab builds one cryptographic tool from
scratch, tests it against published test vectors, and measures how it
behaves. The tools that survive testing go into the `cipherlab` Python
package, which research studies in
[useless-data](https://github.com/nigelcc-bit/useless-data) and
[fed-watchers](https://github.com/nigelcc-bit/fed-watchers) can import.

The question running through every lab: **what security problem does this
tool solve, what does it assume, and what does it cost to break?**

> **Learning code only.** Nothing here is audited. Never use it to generate,
> store or sign with real keys, or to secure real funds or data. Real systems
> should use audited libraries (for example Python's `hashlib` and `secrets`).

## Where this fits

Public. Never put licensed, private or raw vendor data here. The full map is in [ATLAS.md](https://github.com/nigelcc-bit/octopus-brain/blob/main/ATLAS.md). This repo is the highlighted box.

```mermaid
flowchart LR
    subgraph M["Methods"]
        SK["llm-skills<br/>methods as skills"]
        EV["octopus-evolve<br/>gates for edits"]
    end
    subgraph R["Research repos (public, frozen claims)"]
        UD["useless-data<br/>studies and lookups"]
        FW["fed-watchers<br/>Fed and macro"]
        CL["cipher-lab<br/>cryptography labs"]
    end
    subgraph P["Private"]
        VA["octopus-vault<br/>private reports"]
        FD["octopus-fd-cache<br/>private raw data"]
        TR["octopus-trades<br/>advisory agents"]
    end
    subgraph B["Readers"]
        OB["octopus-brain<br/>daily monitor and site"]
        DB["weird-discord-bots<br/>Discord bots"]
        GB["Grok bots<br/>Iris and roster"]
    end
    SK --> UD & FW & CL
    UD & FW & CL -- "exports and FINDINGS.md, read only" --> OB
    UD & FW & CL -- "FINDINGS.md raw URLs" --> DB & GB
    OB -- "api JSON" --> DB & GB
    OB --> VA
    FD -- "derived results only" --> VA
    VA -- "archive lookups, read only" --> TR
    EV -. "gates edits" .-> DB & TR & GB
    classDef here fill:#1f6feb,color:#ffffff,stroke:#0b3d91,stroke-width:3px
    class CL here
    WYC401(["WYC-401<br/>attack tests"]) --> CL
    CRN402(["CRN-402<br/>test vectors"]) --> CL
    LMQ201(["LMQ-201<br/>local AI models"]) -.-> CL
    MAG202(["MAG-202<br/>local AI models"]) -.-> CL
    classDef cat fill:#fff3cd,color:#000000,stroke:#d39e00,stroke-width:2px
    class WYC401,CRN402,LMQ201,MAG202 cat
```

Solid arrows are data flowing one way. Dotted arrows are checks. Grok bots are a separate bot team in the Grok app; their roster is drafted in `octopus-evolve/bots/` and they only read.

Yellow pills are outside open-source tools saved in an offline archive for this repo. A solid line is the main fit, a dotted line is an idea or support. None is wired in yet. What each codename is: [ATLAS toolbox](https://github.com/nigelcc-bit/octopus-brain/blob/main/ATLAS.md#toolbox).

### Who uses this repo

| Who | How |
|---|---|
| Claude Code | Builds one lab at a time on a branch, opens a PR. |
| Nigel | Reviews and merges with a merge commit. |
| useless-data, fed-watchers | Import the `cipherlab` package in studies. |
| Octopus Brain | Reads `FINDINGS.md`. Read only. |

### Start here

The lab ladder below, then `FINDINGS.md`.

## The ladder

Labs build on each other. Each one ships a reusable model and, where it
fits, opens up a study.

| # | Lab | Builds | Reusable model | Study it opens up | Status |
|---|---|---|---|---|---|
| 0 | Setup | package, tests, CI | test harness | none | **done** |
| 1 | Hashing and commitments | SHA-256 from scratch, commit-reveal, Merkle trees, avalanche and birthday experiments | `prereg` (commit and verify a study spec), hash-seeded RNG, collision-cost model | pre-registration for every study | **done** |
| 2 | Number theory | modular inverse, fast exponentiation, Miller-Rabin, Diffie-Hellman, toy RSA | `modmath` | none (foundation) | **done** |
| 3 | Elliptic curves and signatures | point addition, scalar multiplication, secp256k1, ECDSA, Schnorr, nonce-reuse attack | `ec` | classical vs quantum security margins | **done** |
| 4 | Small-curve breaking | baby-step giant-step and Pollard rho on 20-50 bit curves | classical attack-cost model | security-margin study | **done** |
| 5 | Bitcoin mechanics | script types, public-key exposure, block-time and difficulty simulators | script classifier, block-time model | quantum-exposed BTC supply | **done** |
| 6 | Quantum cost models | Shor resource calculator, Grover vs ASIC hashrate, tiny period-finding sim | attack-cost and timing calculator | time-to-break scenarios by chain | **done** |
| 7 | Commitments and zero-knowledge | Pedersen, Schnorr identification, Fiat-Shamir, Shamir secret sharing | Fiat-Shamir seeded RNG | proof of reserves | **done** |
| 8 | Post-quantum | Lamport, Merkle signatures, toy LWE | signature size and throughput model | block-space cost of migrating Bitcoin | **done** |
| 9 | Market layer | mempool fee auction, front-running and MEV, commit-reveal auctions | agent-based auction simulator | on-spend fee wars, MEV vs HFT | **done** |
| 10 | Biased-nonce lattice recovery (advanced extension, beyond the core path) | exact LLL, the hidden number problem, biased and RFC 6979 toy signers | `lattice.costs`: signature threshold and LLL-time model | signature-quality auditing (simulated data) | **done** |

If time is short, the core path is 1, 3, 5, 6, 8.

The core path (Labs 1, 3, 5, 6, 8) is complete, and every lab in the ladder is now done. Lab 10 is an advanced extension beyond the core path.

**v0.11.0 adds real-chain verification** to Labs 1, 3, 5 and 8, with no new lab and no new primitives. The existing code checks real, public Bitcoin main-chain data: the headers and proof of work of blocks 0, 1 and 170, block 170's two-transaction merkle root, and the signature on the first person-to-person bitcoin payment (verified with Lab 3's own ECDSA). It also classifies that payment's two P2PK outputs, and Lab 8's migration model gains one cited UTXO count (as of 2026-12-09). Everything is offline and self-checking (`cipherlab.btc.realchain`, `tests/test_realchain.py`); no private keys, funds or wallets are involved. See Lab 5's "Verified against the real chain" section.

**v0.11.1 adds a visual guide to Lab 3**: twelve small diagrams (one per tool and one per lesson), a glossary and plain-language explanations, made by `labs/03-elliptic-curves/diagrams.py`. Docs and figures only; no number changed.

## Layout

```
src/cipherlab/      importable package (one subpackage per lab)
labs/NN-<name>/     one folder per lab: README (notes), experiments, out/
tests/              unit tests and published test vectors, per lab
scripts/            repo tooling (check_findings.py)
FINDINGS.md         machine-readable summary of every finished lab
pyproject.toml
```

## Install

```bash
python3 -m pip install -e ".[dev]"
pytest
```

## Using it from a study

Pin a tagged version so old study results stay reproducible:

```bash
python3 -m pip install "cipherlab @ git+https://github.com/nigelcc-bit/cipher-lab@v0.1.0"
```

```python
from cipherlab import prereg
prereg.commit("SPEC.md")   # writes SPEC.md.lock with its SHA-256
prereg.verify("SPEC.md")   # fails if SPEC.md changed after the commit
```

## Conventions

- **Test vectors first.** Every primitive is checked against a published
  standard (NIST, RFC, BIP) and against a reference library before anything
  is built on it.
- **Each lab README** says what the tool does, what it assumes, what it cannot
  do, and which studies use it.
- **Experiments write to `labs/NN-<name>/out/`** and are reproducible from a
  fixed seed.
- **Tag a release** (`v0.N.0`) when a lab's reusable model is finished, and
  pin that tag in any study that uses it.

## Findings

[`FINDINGS.md`](FINDINGS.md) summarises every finished lab in one
machine-readable file, using the same schema and checker as
[useless-data](https://github.com/nigelcc-bit/useless-data#findings):

- one `## labs/<NN-name>` section per finished lab, a
  `Status: complete | interim | Run: YYYY-MM-DD | Source: <file>` line, and one
  `yaml` block listing that lab's findings;
- ids start with `cl-` and stay stable across re-runs; a re-run replaces the
  section, never adds a second one;
- every finding has `owner: fx-117`, `region: global`, and a `topic` of
  `hashing`, `commitments`, `merkle`, `quantum`, `number-theory`,
  `elliptic-curves`, `bitcoin`, `zero-knowledge`, `post-quantum`, `markets` or `lattice`;
- `finding` is at most 30 words, `key_stats` holds 1-3 speakable stats, and
  every string in `numbers` is copied verbatim from the lab README or
  `out/results.json`, with every number spoken elsewhere present in `numbers`;
- one optional `caveat` (at most 20 words) comes from the lab's
  "What it cannot do" or "What did not match exactly".

`python scripts/check_findings.py` enforces all of this, and CI runs it on
every push. A lab counts as finished once it has `out/results.json` or a
README `## Results` section.

## Licence

[MIT](LICENSE). Learning code with no warranty; see the note at the top.
