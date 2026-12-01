import cipherlab


def test_version():
    assert cipherlab.__version__ == "0.2.0"


def test_modmath_import():
    from cipherlab import modmath

    assert modmath.modpow(3, 200, 1009) == pow(3, 200, 1009)
    assert modmath.rsa.from_primes(61, 53, e=17).d == 2753
