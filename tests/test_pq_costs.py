import pytest

from cipherlab.pq import costs
from cipherlab.pq.ots import wots_lengths


@pytest.mark.parametrize("w,chains", [(4, 133), (16, 67), (256, 34)])
def test_wots_len_matches_ots(w, chains):
    assert costs.wots_len(32, w) == chains == wots_lengths(w)[2]
    assert costs.wots_sig_bytes(32, w) == chains * 32


def test_xmss_size():
    assert costs.xmss_sig_bytes(10) == 4 + 32 + 2144 + 320 == 2500


def test_lamport_forge_prob():
    expected = {4: 6.678e-08, 6: 0.01775, 8: 0.3672, 10: 0.7787}
    for q, p in expected.items():
        assert costs.lamport_forge_prob(q) == pytest.approx(p, rel=1e-3)


def test_migration_vbytes():
    assert costs.migration_tx_vbytes(64) == 111  # Taproot key path: signature only
    assert costs.migration_tx_vbytes(2420, 1312) == 1029.25  # ML-DSA-44
    assert costs.migration_tx_vbytes(7856, 32) == 2067.75  # SLH-DSA-SHA2-128s
    assert costs.migration_tx_weight(64) == 444


def test_migration_days():
    # 1,000,000 vbytes x 144 blocks per day: 144 million vbytes a day.
    assert costs.migration_days(144_000_000, 1000) == pytest.approx(1000)
    assert costs.migration_days(144_000_000, 1000, block_share=0.25) == pytest.approx(4000)


def test_sizes_have_sources():
    assert all(v["source"] for v in costs.PQ_SIZES.values())
    assert costs.PQ_SIZES["ML-DSA-44"]["sig"] == 2420


def test_utxo_snapshot_is_dated_and_cited():
    from cipherlab.pq.migration import UTXO_SET_SNAPSHOT as U

    assert U["utxos"] == 162_652_733 and U["as_of"].startswith("2026-12-09") and "not live" in U["note"]
    assert U["url"].startswith("https://")
    assert costs.migration_days(U["utxos"], costs.migration_tx_vbytes(64)) == pytest.approx(125.4, abs=0.05)
    assert costs.migration_days(U["utxos"], costs.migration_tx_vbytes(2420, 1312)) == pytest.approx(1162.6, abs=0.05)
