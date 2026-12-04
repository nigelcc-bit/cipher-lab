import hashlib
import json
from pathlib import Path

import pytest

from cipherlab.btc.address import (
    p2sh,
    p2tr,
    p2tr_script,
    p2wsh,
    tapleaf_hash,
    taproot_output_key,
    taproot_tree_root,
    taproot_tweak,
)
from cipherlab.btc.encoding import b58check_decode, segwit_decode

VECTORS = Path(__file__).resolve().parent / "vectors" / "bip341_wallet_test_vectors.json"
SHA = "403e19fb81dd1f31e745699216308f61fb403774b2aafa87b631b8f7c042d37f"  # see vectors/README.md


def load():
    raw = VECTORS.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == SHA
    return json.loads(raw)


CASES = load()["scriptPubKey"]


def leaves(tree):
    if tree is None:
        return []
    if isinstance(tree, dict):
        return [tree]
    return leaves(tree[0]) + leaves(tree[1])


def test_case_count():
    assert len(CASES) == 7


@pytest.mark.parametrize("case", CASES, ids=[str(i) for i in range(len(CASES))])
def test_bip341_scriptpubkey_vector(case):
    given, inter, expected = case["given"], case["intermediary"], case["expected"]
    P = bytes.fromhex(given["internalPubkey"])
    tree = given["scriptTree"]
    root = taproot_tree_root(tree)
    if inter.get("leafHashes") is not None:
        assert [tapleaf_hash(bytes.fromhex(l["script"]), l["leafVersion"]).hex() for l in leaves(tree)] == inter["leafHashes"]
    assert (root.hex() if root else None) == inter["merkleRoot"]
    assert f"{taproot_tweak(P, root):064x}" == inter["tweak"]
    assert taproot_output_key(P, root)[0].hex() == inter["tweakedPubkey"]
    assert p2tr_script(P, root).hex() == expected["scriptPubKey"]
    assert p2tr(P, root) == expected["bip350Address"]


def test_p2sh_and_p2wsh_shapes():
    script = bytes.fromhex("51")  # OP_TRUE, an example script only
    a = p2sh(script)
    assert a.startswith("3") and b58check_decode(a)[0] == 5
    v, prog = segwit_decode("bc", p2wsh(script))
    assert v == 0 and prog == hashlib.sha256(script).digest()
