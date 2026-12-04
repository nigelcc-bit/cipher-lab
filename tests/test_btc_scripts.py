import pytest

from cipherlab.btc.address import script_p2pk, script_p2pkh, script_p2sh
from cipherlab.btc.encoding import hash160, witness_script
from cipherlab.btc.scripts import (
    STRUCTURAL_TYPES,
    TYPES,
    classify,
    exposure,
    exposure_totals,
    structural_exposure,
    unspent_at,
)
from cipherlab.ec.curve import SECP256K1
from cipherlab.ec.keys import encode_point

G = SECP256K1.generator
K33 = encode_point(G)
K65 = encode_point(G, compressed=False)
K33b = encode_point(2 * G)


def multisig(m, keys):
    return bytes([0x50 + m]) + b"".join(bytes([len(k)]) + k for k in keys) + bytes([0x50 + len(keys), 0xAE])


EXAMPLES = {
    "pubkey": [script_p2pk(K33), script_p2pk(K65)],
    "pubkeyhash": [script_p2pkh(hash160(K33))],
    "scripthash": [script_p2sh(hash160(b"\x51"))],
    "multisig": [multisig(1, [K33, K33b]), multisig(2, [K65, K33, K33b])],
    "nulldata": [b"\x6a", b"\x6a\x04abcd", b"\x6a\x4c\x05hello"],
    "witness_v0_keyhash": [witness_script(0, bytes(20))],
    "witness_v0_scripthash": [witness_script(0, bytes(32))],
    "witness_v1_taproot": [witness_script(1, bytes(32))],
    "anchor": [bytes([0x51, 0x02, 0x4E, 0x73])],
    "witness_unknown": [witness_script(2, bytes(32)), witness_script(1, bytes(20)), witness_script(16, b"\x01\x02")],
    "nonstandard": [
        b"", b"\x51",
        witness_script(0, bytes(25)),  # v0 with a program that is neither 20 nor 32 bytes
        bytes([33]) + b"\x05" + bytes(32) + b"\xac",  # P2PK-shaped, invalid key header
        b"\x6a\x4c",  # OP_RETURN with a truncated push
        b"\x6a\x76",  # OP_RETURN then a non-push opcode
        multisig(3, [K33, K33b]),  # m > n
        multisig(1, [K33]) + b"\x00",  # trailing byte
    ],
}


@pytest.mark.parametrize("kind", list(EXAMPLES))
def test_classify_each_type(kind):
    for script in EXAMPLES[kind]:
        assert classify(script) == kind, script.hex()


def test_type_names_and_structural_set():
    assert set(EXAMPLES) == set(TYPES)
    assert STRUCTURAL_TYPES == {"pubkey", "multisig", "witness_v1_taproot"}
    assert [t for t in TYPES if structural_exposure(t)] == ["pubkey", "multisig", "witness_v1_taproot"]


def test_multisig_count_pushed_as_minimal_number():
    # 17-of-17 needs a one-byte push of 0x11 for the counts (OP_1..OP_16 stop at 16).
    keys = [encode_point(k * G) for k in range(1, 18)]
    s = b"\x01\x11" + b"".join(b"\x21" + k for k in keys) + b"\x01\x11\xae"
    assert classify(s) == "multisig"
    bad = b"\x01\x01" + b"\x21" + keys[0] + b"\x51\xae"  # 1 pushed as data, not OP_1: not minimal
    assert classify(bad) == "nonstandard"


# ---------- exposure ----------

AS_OF = 1_000


def utxo(kind, address, value=1.0, created=0, spent=None):
    return {"type": kind, "address": address, "value": value, "created": created, "spent": spent}


def test_nulldata_never_exposed():
    u = [utxo("nulldata", None), utxo("nulldata", "")]
    assert exposure(u, {None: 0, "": 0}, AS_OF) == ["not_exposed", "not_exposed"]


def test_as_of_logic():
    first = {"A": 999, "B": 1_000, "C": 1_001}
    u = [utxo("pubkeyhash", a) for a in "ABCD"]
    assert exposure(u, first, AS_OF) == ["operational", "operational", "not_exposed", "not_exposed"]
    assert exposure(u, first, 2_000) == ["operational", "operational", "operational", "not_exposed"]


def test_address_reuse_makes_p2pkh_operational():
    first_spend = {"1Reused": 500}  # an earlier output to this address was spent at t = 500
    fresh = utxo("pubkeyhash", "1Reused", created=800)
    assert exposure([fresh], first_spend, AS_OF) == ["operational"]
    assert exposure([fresh], first_spend, 400) == ["not_exposed"]


def test_taproot_structural_even_if_never_spent():
    u = [utxo("witness_v1_taproot", "bc1pnever"), utxo("pubkey", None), utxo("multisig", None)]
    assert exposure(u, {}, AS_OF) == ["structural"] * 3


def test_no_address_cannot_be_operational():
    assert exposure([utxo("nonstandard", None)], {None: 0}, AS_OF) == ["not_exposed"]


def test_unspent_at_and_totals():
    outs = [
        utxo("pubkey", None, 50, created=0),
        utxo("pubkeyhash", "A", 10, created=10, spent=900),  # spent before as-of: gone
        utxo("pubkeyhash", "A", 5, created=20),  # A reused, first spend 900 <= as-of
        utxo("witness_v0_keyhash", "B", 35, created=30, spent=1_500),  # spent after as-of: still unspent
        utxo("pubkeyhash", "C", 1, created=1_200),  # created after as-of: not counted
    ]
    live = unspent_at(outs, AS_OF)
    assert [o["value"] for o in live] == [50, 5, 35]
    tot = exposure_totals(live, {"A": 900, "B": 1_500}, AS_OF)
    assert tot == {"structural": 50, "operational": 5, "not_exposed": 35, "total": 90,
                   "exposed_share": 55 / 90}
