import cipherlab


def test_version():
    assert cipherlab.__version__ == "0.6.0"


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
