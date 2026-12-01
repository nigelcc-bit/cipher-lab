# Test vectors

| File | Source | Fetched | SHA-256 of the file |
|---|---|---|---|
| `bip340_test_vectors.csv` | https://raw.githubusercontent.com/bitcoin/bips/master/bip-0340/test-vectors.csv | 2026-12-01 | `34c9d1d9c3a88d524bc80778540dc43f8306ec249a7485293063c376db851c2d` |

Files are stored byte-for-byte as downloaded; nothing was typed by hand.
`tests/test_ec_schnorr.py` checks the hash above before using the file.
