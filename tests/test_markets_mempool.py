import numpy as np

from cipherlab.markets.blocks import Tx
from cipherlab.markets.mempool import CAPACITY_VBPS, Mempool, rbf_allowed, simulate


def test_rbf_rules():
    orig = Tx("a", 200, 1000)  # 5 sat/vB
    assert rbf_allowed([orig], Tx("b", 200, 1100))[0] is False  # +100 sat < 200 vB x 1 sat/vB (rule 4)
    assert rbf_allowed([orig], Tx("b", 200, 1200))[0] is True
    assert rbf_allowed([orig], Tx("b", 100, 900))[0] is False  # rule 3: lower absolute fee
    big = Tx("b", 400, 1400)  # pays more in total but 3.5 sat/vB < 5
    assert rbf_allowed([orig], big) == (False, "fee rate not higher than every original (simplified rule 6)")


def test_mempool_replacement():
    mp = Mempool()
    assert mp.add(Tx("a", 200, 1000), {"utxo:0"}) == (True, "added")
    assert mp.add(Tx("b", 200, 1050), {"utxo:0"})[0] is False
    assert mp.add(Tx("c", 200, 1500), {"utxo:0", "utxo:1"}) == (True, "replaced")
    assert set(mp.txs) == {"c"}


def test_simulation_respects_block_limit_and_priority():
    rng = np.random.default_rng(1)
    r = simulate(rng, 600 * 200, tx_rate=1.2 * CAPACITY_VBPS / 300)
    assert (r.mined_vbytes <= 1_000_000).all()
    mined = ~np.isnan(r.wait)
    # Under overload the top bucket is always served, the bottom bucket mostly is not.
    top, bottom = r.bucket.max(), r.bucket.min()
    assert mined[r.bucket == top].mean() > 0.99
    assert mined[r.bucket == bottom].mean() < 0.5
    assert (r.wait[mined] >= 0).all()
    assert np.diff(r.backlog[50:]).mean() > 0  # backlog grows
