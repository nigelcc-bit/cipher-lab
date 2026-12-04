import random

import pytest

from cipherlab.zk.reserves import build, verify_inclusion


def customers(n, rng):
    return [(f"customer-{i}".encode(), rng.randrange(1, 10_000)) for i in range(n)]


@pytest.mark.parametrize("n", [1, 2, 3, 7, 8, 13])
def test_inclusion_proofs(n):
    rng = random.Random(n)
    leaves = customers(n, rng)
    tree = build(leaves)
    root = tree.root()
    assert root[1] == sum(b for _, b in leaves)
    for i, leaf in enumerate(leaves):
        proof = tree.inclusion_proof(i)
        assert verify_inclusion(leaf, proof, root)
        assert not verify_inclusion((leaf[0], leaf[1] - 1), proof, root)  # under-reported balance
        assert not verify_inclusion((b"someone-else", leaf[1]), proof, root)
        if proof:
            sh, ss, side = proof[0]
            assert not verify_inclusion(leaf, [(sh, ss - 1, side)] + proof[1:], root)


def test_root_commits_to_total():
    rng = random.Random(1)
    leaves = customers(10, rng)
    a, b = build(leaves).root(), build(leaves[:-1] + [(leaves[-1][0], leaves[-1][1] + 1)]).root()
    assert a != b and b[1] == a[1] + 1


def test_lesson_negative_balance():
    """Stopped by rejecting negative values at every node, and by customers checking that every
    sum on their path is non-negative and no smaller than its child. Real systems hide balances
    and prove non-negativity with Pedersen commitments plus range proofs."""
    rng = random.Random(2)
    real = customers(7, rng)
    true_total = sum(b for _, b in real)
    with pytest.raises(ValueError):
        build(real + [(b"fake", -10_000)])  # the honest builder refuses
    cheat = build(real + [(b"fake", -10_000)], allow_negative=True)
    root = cheat.root()
    assert root[1] == true_total - 10_000  # reported liabilities cut by 10,000
    # Every real customer's naive check passes ...
    assert all(verify_inclusion(leaf, cheat.inclusion_proof(i), root, strict=False) for i, leaf in enumerate(real))
    # ... but strict checks catch it: the fake leaf's neighbour sees a negative sibling sum.
    strict = [verify_inclusion(leaf, cheat.inclusion_proof(i), root, strict=True) for i, leaf in enumerate(real)]
    assert not all(strict)
    assert not strict[6]  # customer-6 is paired with the fake leaf (index 7)
