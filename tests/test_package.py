import cipherlab


def test_version():
    assert cipherlab.__version__ == "0.10.0"


def test_modmath_import():
    from cipherlab import modmath

    assert modmath.modpow(3, 200, 1009) == pow(3, 200, 1009)
    assert modmath.rsa.from_primes(61, 53, e=17).d == 2753


def test_ec_import():
    from cipherlab import ec

    G = ec.SECP256K1.generator
    assert ec.decode_point(ec.encode_point(G)) == G
    assert ec.schnorr.verify(ec.schnorr.pubkey(3), b"", ec.schnorr.sign(3, b"", bytes(32)))


def test_btc_import():
    from cipherlab import btc

    assert btc.classify(bytes.fromhex("0014" + "00" * 20)) == "witness_v0_keyhash"
    assert btc.subsidy(0) == 50 * 100_000_000


def test_quantum_import():
    from cipherlab import quantum

    assert quantum.ecdlp_toffoli(256, 2_100_000, 16) == 64_305_024
    assert quantum.sim.grover_optimal_iterations(1024) == 25


def test_zk_import():
    from cipherlab import zk

    assert zk.shamir.combine(zk.shamir.split(7, 2, 3, 257), 257) == 7
    assert zk.costs.tests_needed(0.01, 128) == 8828


def test_pq_import():
    from cipherlab import pq

    assert pq.costs.xmss_sig_bytes(10) == 2500
    assert pq.costs.migration_tx_vbytes(64) == 111


def test_markets_import():
    from cipherlab import markets

    assert markets.costs.eip1559_next(8_000, 30_000_000, 15_000_000) == 9_000
    assert round(markets.costs.auction_revenue(10), 4) == 0.8182


def test_lattice_import():
    from cipherlab import lattice

    assert lattice.lll.lll([[1, 0], [0, 1]]) == [[1, 0], [0, 1]]
    assert lattice.costs.hnp_min_signatures(8) == 42


def test_lattice_costs():
    from cipherlab.lattice import costs

    assert costs.gh_min_signatures(8) == 35 and costs.gh_min_signatures(1, centred=True) == 347
    assert costs.gh_min_signatures(1, centred=False) is None
    assert 10 < costs.lll_time_estimate(28) < 25
