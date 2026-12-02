import math

import pytest

from cipherlab.ec import costs


def test_scalar_mult_and_generic_work():
    assert costs.scalar_mult_ops(256) == 1.5 * 255
    assert costs.ecdlp_generic_work(256) == 2.0**128


def test_der_distribution():
    d = costs.der_length_distribution()
    assert math.isclose(sum(d.values()), 1.0)
    assert max(d) == 71 and math.isclose(d[71], d[70], rel_tol=1e-9)
    assert 0.497 < d[71] < 0.499 and 0.003 < d[69] < 0.0045
    mean = sum(k * p for k, p in d.items())
    assert math.isclose(mean, 70.494, abs_tol=0.001)
    mean_bitcoin = sum(k * p for k, p in costs.der_length_distribution(sighash_byte=True).items())
    assert math.isclose(mean_bitcoin, 71.494, abs_tol=0.001)  # the average BIP-62 states


def test_equal_security_rsa_bits():
    b = costs.equal_security_rsa_bits(128)
    assert math.isclose(costs.nfs_log2_work(b), 128, abs_tol=1e-6)
    assert 2500 < b < 2600
    assert costs.equal_security_rsa_bits(64) < b < costs.equal_security_rsa_bits(256)
    with pytest.raises(ValueError):
        costs.equal_security_rsa_bits(300)


def test_lab04_rho_model_matches_results():
    import json
    from pathlib import Path

    r = json.loads((Path(__file__).resolve().parents[1] / "labs/04-small-curves/out/results.json").read_text())
    rho = r["rho"]
    assert costs.RHO_COLLISION_CONSTANT == rho["rho_length"]["per_sqrt_n"]["mean"]
    assert costs.NEGATION_SPEEDUP == rho["negation"]["speedup"]
    assert costs.RHO_VALID_BITS == (min(rho["bits"]), max(rho["bits"]))
    ext = costs.secp256k1_rho_extrapolation()
    assert round(ext["log2_ops_plain"], 2) == r["extrapolation"]["log2_ops_plain"]
    assert round(ext["log2_ops_negation"], 2) == r["extrapolation"]["log2_ops_negation"]
    assert round(ext["log2_ops_negation_glv_prior"], 2) == r["extrapolation"]["log2_ops_negation_glv_prior"]


def test_lab04_rho_model_shape():
    assert math.isclose(costs.ecdlp_rho_work(40) / costs.ecdlp_rho_work(38), 2.0)
    assert costs.ecdlp_rho_work(32, negation=True) < costs.ecdlp_rho_work(32)
    assert math.isclose(costs.ecdlp_glv_factor() ** 2, 3)
    assert 127 < costs.secp256k1_rho_extrapolation()["log2_ops_negation"] < 129
    assert costs.pohlig_hellman_work_model({101: 1, 7: 2}) == math.sqrt(101) + 2 * math.sqrt(7)
