"""Real, public Bitcoin main-chain data checked with the lab's own code. Offline: all fixtures are constants."""

import dataclasses

import ecdsa as ref  # python-ecdsa: independent reference, tests only
import pytest
from ecdsa.util import sigdecode_der

from cipherlab.btc import realchain as rc
from cipherlab.btc.block import check_pow, genesis_header


@pytest.mark.parametrize("height", [0, 1, 170])
def test_headers_hash_and_pass_pow(height):
    assert rc.verify_header(height)
    assert check_pow(rc.header(height))


def test_chain_links_and_genesis_rebuild():
    assert rc.verify_chain_links()
    # Lab 5 rebuilt the genesis header from Bitcoin Core's source values; it matches the real block 0.
    assert genesis_header().hash_hex() == rc.BLOCK_HEADERS[0].block_hash
    assert genesis_header().serialize() == rc.header(0).serialize()


@pytest.mark.parametrize("height", [0, 1, 170])
@pytest.mark.parametrize("field", ["version", "time", "bits", "nonce"])
def test_one_bit_change_breaks_the_hash(height, field):
    hd = rc.header(height)
    bad = dataclasses.replace(hd, **{field: getattr(hd, field) ^ 1})
    assert bad.hash_hex() != rc.BLOCK_HEADERS[height].block_hash


@pytest.mark.parametrize("height", [0, 1, 170])
@pytest.mark.parametrize("field", ["prev_hash", "merkle_root"])
def test_one_bit_change_in_hash_fields_breaks_the_hash(height, field):
    hd = rc.header(height)
    b = bytearray(getattr(hd, field))
    b[0] ^= 1
    assert dataclasses.replace(hd, **{field: bytes(b)}).hash_hex() != rc.BLOCK_HEADERS[height].block_hash


@pytest.mark.parametrize("height", [0, 1, 170])
def test_nonce_flip_fails_pow(height):
    hd = rc.header(height)
    assert not check_pow(dataclasses.replace(hd, nonce=hd.nonce ^ 1))


def test_block170_merkle_and_order_matters():
    assert rc.verify_block170_merkle()
    swapped = rc.block170_merkle_root((rc.BLOCK170_SPEND_TXID, rc.BLOCK170_COINBASE_TXID))
    assert swapped != rc.BLOCK_HEADERS[170].merkle_root  # order matters (Lab 1's CVE-2012-2459 lesson)


def test_block170_txid_and_parser_round_trip():
    assert rc.verify_block170_txid()
    assert rc._serialize(rc.parse_tx(rc.BLOCK170_SPEND_TX)) == rc.BLOCK170_SPEND_TX
    tx = rc.parse_tx(rc.BLOCK170_SPEND_TX)
    assert len(tx["inputs"]) == 1 and len(tx["outputs"]) == 2
    assert tx["inputs"][0][1] == 0  # spends output 0 of block 9's coinbase


def test_real_signature_verifies_with_cipherlab():
    assert rc.verify_block170_signature()


def _flip(b: bytes, i: int) -> bytes:
    x = bytearray(b)
    x[i] ^= 1
    return bytes(x)


def test_flipping_one_byte_breaks_the_signature():
    raw, spk = rc.BLOCK170_SPEND_TX, rc.BLOCK9_COINBASE_SPK
    der, _ht, _pk = rc.block170_signature_parts()
    sig_at = raw.index(der)
    # in the signature (r and s), in the public key, and in the signed transaction body
    assert not rc.verify_block170_signature(_flip(raw, sig_at + 10), spk)
    assert not rc.verify_block170_signature(_flip(raw, sig_at + len(der) - 3), spk)
    assert not rc.verify_block170_signature(raw, _flip(spk, 20))
    assert not rc.verify_block170_signature(_flip(raw, len(raw) - 10), spk)  # an output value or script byte
    assert not rc.verify_block170_signature(_flip(raw, 0), spk)  # the version


def test_cross_check_with_python_ecdsa():
    der, _ht, pubkey = rc.block170_signature_parts()
    digest = rc.legacy_sighash_all(rc.BLOCK170_SPEND_TX, 0, rc.BLOCK9_COINBASE_SPK)
    vk = ref.VerifyingKey.from_string(pubkey, curve=ref.SECP256k1)
    assert vk.verify_digest(der, digest, sigdecode=sigdecode_der)


def test_both_outputs_are_exposed_p2pk():
    outs = rc.block170_output_exposure()
    assert [o["type"] for o in outs] == ["pubkey", "pubkey"]
    assert all(o["structurally_exposed"] for o in outs)
    assert [o["value_sats"] for o in outs] == [1_000_000_000, 4_000_000_000]  # 10 BTC to Hal, 40 BTC back
