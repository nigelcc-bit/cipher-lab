import hashlib

import pytest

from cipherlab.hashing.merkle import MerkleTree, bitcoin_style_root


def H(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def naive_mth(data: list[bytes]) -> bytes:
    """Independent reference: RFC 6962 MTH written directly from the definition."""
    n = len(data)
    if n == 0:
        return H(b"")
    if n == 1:
        return H(b"\x00" + data[0])
    k = 1
    while k * 2 < n:
        k *= 2
    return H(b"\x01" + naive_mth(data[:k]) + naive_mth(data[k:]))


def leaves(n: int) -> list[bytes]:
    return [f"leaf-{i}".encode() for i in range(n)]


@pytest.mark.parametrize("n", range(0, 34))
def test_root_matches_naive(n):
    assert MerkleTree(leaves(n)).root() == naive_mth(leaves(n))


@pytest.mark.parametrize("n", range(1, 34))
def test_every_proof_verifies_and_tampering_fails(n):
    data = leaves(n)
    tree = MerkleTree(data)
    root = tree.root()
    for i in range(n):
        proof = tree.proof(i)
        assert MerkleTree.verify(data[i], i, n, proof, root)
        # Tampered leaf.
        assert not MerkleTree.verify(data[i] + b"!", i, n, proof, root)
        # Tampered proof: flip a bit in each element in turn, drop or add an element.
        for j in range(len(proof)):
            bad = list(proof)
            bad[j] = bytes([bad[j][0] ^ 1]) + bad[j][1:]
            assert not MerkleTree.verify(data[i], i, n, bad, root)
        if proof:
            assert not MerkleTree.verify(data[i], i, n, proof[:-1], root)
        assert not MerkleTree.verify(data[i], i, n, proof + [b"\x00" * 32], root)
        # Wrong index (including out of range).
        for j in {i - 1, i + 1, n}:
            if j != i:
                assert not MerkleTree.verify(data[i], j, n, proof, root)
        # Wrong root.
        assert not MerkleTree.verify(data[i], i, n, proof, H(root))


def test_proof_index_out_of_range():
    with pytest.raises(IndexError):
        MerkleTree(leaves(3)).proof(3)


def test_duplicate_leaf_mutation_cve_2012_2459():
    """Lesson: Bitcoin's odd-node duplication gives two different lists one root."""
    a, b, c = b"a", b"b", b"c"
    assert bitcoin_style_root([a, b, c]) == bitcoin_style_root([a, b, c, c])
    assert MerkleTree([a, b, c]).root() != MerkleTree([a, b, c, c]).root()


def test_domain_separation_blocks_node_as_leaf():
    """Lesson: without 0x00/0x01 prefixes, an internal node's 64 bytes can pose as a leaf."""
    a, b, c, d = b"a", b"b", b"c", b"d"

    def unprefixed_root(data: list[bytes]) -> bytes:
        level = [H(x) for x in data]
        while len(level) > 1:
            level = [H(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
        return level[0]

    real = unprefixed_root([a, b, c, d])
    # The two "leaves" are the 64-byte preimages of the real tree's internal nodes.
    fake_left = H(a) + H(b)
    fake_right = H(c) + H(d)
    assert unprefixed_root([fake_left, fake_right]) == real  # forgery succeeds

    # With prefixes the same trick fails: the fake leaf is hashed with 0x00, not 0x01.
    tree = MerkleTree([a, b, c, d])
    pl = hashlib.sha256(b"\x00" + a).digest() + hashlib.sha256(b"\x00" + b).digest()
    pr = hashlib.sha256(b"\x00" + c).digest() + hashlib.sha256(b"\x00" + d).digest()
    assert MerkleTree([pl, pr]).root() != tree.root()
    # And a proof claiming the 64 bytes are leaf 0 of a 2-leaf tree is rejected.
    sibling = hashlib.sha256(b"\x01" + pr).digest()
    assert not MerkleTree.verify(pl, 0, 2, [sibling], tree.root())
