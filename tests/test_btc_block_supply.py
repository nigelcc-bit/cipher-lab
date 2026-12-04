import pytest

from cipherlab.btc import block as B
from cipherlab.btc.scripts import classify, structural_exposure
from cipherlab.btc.supply import COIN, issued_supply, max_supply, subsidy


def test_genesis_coinbase_txid_is_merkle_root():
    """Typo guard: the copied timestamp and public key must reproduce the known merkle root."""
    cb = B.genesis_coinbase()
    assert B.txid(cb)[::-1].hex() == "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"
    # A one-transaction block's merkle root is its only txid; Lab 1's Bitcoin-style root agrees.
    assert B.merkle_root([B.txid(cb)]) == B.txid(cb) == B.merkle_root_from_raw([cb])


def test_genesis_header_hash_and_pow():
    h = B.BlockHeader(1, bytes(32), bytes.fromhex("4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b")[::-1],
                      1231006505, 0x1D00FFFF, 2083236893)
    assert len(h.serialize()) == 80
    assert h.hash_hex() == "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
    assert B.check_pow(h)
    assert h == B.genesis_header()
    assert not B.check_pow(B.BlockHeader(1, bytes(32), h.merkle_root, h.time, h.bits, h.nonce + 1))


def test_bits_to_target():
    assert B.bits_to_target(0x1D00FFFF) == 0xFFFF * 256 ** (0x1D - 3)
    assert B.bits_to_target(0x03123456) == 0x123456
    assert B.bits_to_target(0x02123456) == 0x1234
    with pytest.raises(ValueError):
        B.bits_to_target(0x04923456)


def test_lesson_genesis_output_is_p2pk():
    """Defence: none for coins already in P2PK; their public keys are on-chain from the start."""
    spk = B.genesis_output_script()
    assert classify(spk) == "pubkey"
    assert structural_exposure(classify(spk))


def test_subsidy_schedule():
    assert subsidy(0) == 50 * COIN
    assert subsidy(209_999) == 50 * COIN and subsidy(210_000) == 25 * COIN
    assert subsidy(840_000) == 3_1250_0000  # 3.125 BTC after the fourth halving
    assert subsidy(33 * 210_000 - 1) == 1 and subsidy(33 * 210_000) == 0
    assert subsidy(64 * 210_000) == 0


def test_max_supply():
    brute = sum(subsidy(h) for h in range(0, 64 * 210_000, 210_000)) * 210_000
    assert max_supply() == brute == 2_099_999_997_690_000


def test_issued_supply_matches_useless_data_study():
    """useless-data quantum-exposed-supply outputs/validation.md: issued to height 974,043 = 20,106,387.50 BTC."""
    assert issued_supply(974_043) == 2_010_638_750_000_000  # 20,106,387.50 BTC in satoshis
    assert issued_supply(0) == 50 * COIN and issued_supply(209_999) == 210_000 * 50 * COIN
