# Test vectors

| File | Source | Fetched | SHA-256 of the file |
|---|---|---|---|
| `bip340_test_vectors.csv` | https://raw.githubusercontent.com/bitcoin/bips/master/bip-0340/test-vectors.csv | 2026-12-01 | `34c9d1d9c3a88d524bc80778540dc43f8306ec249a7485293063c376db851c2d` |
| `bip173.mediawiki` | https://raw.githubusercontent.com/bitcoin/bips/1c7f8c0385d6984efd52e6e05f9cc087f9608b54/bip-0173.mediawiki | 2026-12-04 | `b19eab06b264bbd15ad7f7d640fa34de8f4a8809fba8a6ecc3e165545b27a543` |
| `bip350.mediawiki` | https://raw.githubusercontent.com/bitcoin/bips/1c7f8c0385d6984efd52e6e05f9cc087f9608b54/bip-0350.mediawiki | 2026-12-04 | `63634b06aa8bae88b31929674736e74964c4598684269ac2b0b140c43a7a0dec` |
| `bip341_wallet_test_vectors.json` | https://raw.githubusercontent.com/bitcoin/bips/1c7f8c0385d6984efd52e6e05f9cc087f9608b54/bip-0341/wallet-test-vectors.json | 2026-12-04 | `403e19fb81dd1f31e745699216308f61fb403774b2aafa87b631b8f7c042d37f` |
| `bitcoin_core_crypto_tests.cpp` | https://raw.githubusercontent.com/bitcoin/bitcoin/2f3f6397bb92beccaccce16742f0574d1617fb3e/src/test/crypto_tests.cpp (RIPEMD-160 vectors) | 2026-12-04 | `6eefd34081d99a0ca68ce357a7eeef15864439a566b8563031c0df1fc2ffaa40` |

Files are stored byte-for-byte as downloaded; nothing was typed by hand.
Each test checks the file's hash above before using it. The BIP-173 and BIP-350
vectors are parsed out of the BIP text itself (`tests/test_btc_encoding.py`).
