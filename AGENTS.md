# AGENTS.md: cipher-lab

A cryptography learning lab. Each lab builds one tool from scratch, tests it against published vectors and measures it. Tools that survive go into the `cipherlab` Python package. **Learning code only, not audited: never use it for real keys or funds.**

## Where this repo sits

Part of Nigel's research stack. **Map of every repo and how they connect: [ATLAS.md](https://github.com/nigelcc-bit/octopus-brain/blob/main/ATLAS.md).**

- **Read by:** studies in [useless-data](https://github.com/nigelcc-bit/useless-data) (`crypto-archives/`) and [fed-watchers](https://github.com/nigelcc-bit/fed-watchers) import `cipherlab`; Nigel's bots read `FINDINGS.md` (owner `fx-117`).

## Start here

1. `README.md`: the lab ladder (Labs 0 to 10) and status.
2. `FINDINGS.md`: one section per finished lab (ids `cl-labNN-...`), useless-data schema plus an optional `caveat`.

## Layout

| Path | What |
|---|---|
| `labs/NN-<slug>/` | One folder per lab: README, predictions written before runs, results |
| `src/cipherlab/` | The importable package, one subpackage per lab |
| `tests/` | Test vectors and property tests (CI: `tests.yml`) |
| `scripts/` | `check_findings.py` |


## Rules for agents

- Work on a branch and open a PR. Never push to `main`. Merge with a merge commit, not squash.
- This repo is **public**: no secrets, API keys, licensed raw data (Financial Datasets, FactSet, Bloomberg) or private-repo contents.
- Never invent numbers. Every number in a finding is copied from its source file.
- Style: verdict first, numbers in bold, no em dashes, no emojis.
- Predictions are written before runs; report mismatches honestly. Releases and tags are created by Nigel in the GitHub UI (sessions cannot push tags).
