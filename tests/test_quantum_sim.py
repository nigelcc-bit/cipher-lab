import math

import numpy as np
import pytest

from cipherlab.quantum import sim


def test_inverse_qft_is_unitary_and_matches_fft():
    F = sim.inverse_qft_matrix(5)
    assert np.allclose(F @ F.conj().T, np.eye(32), atol=1e-12)
    v = np.random.default_rng(1).normal(size=32) + 0j
    assert np.allclose(F @ v, np.fft.fft(v) / math.sqrt(32), atol=1e-12)


def test_modexp_oracle_is_a_permutation():
    perm = sim.modexp_permutation(7, 15, 8, 4)
    assert sorted(perm.tolist()) == list(range(2**12))


def test_shor_n15_phases_exact():
    state = sim.order_finding_state(7, 15, 8, 4)
    assert math.isclose(float((np.abs(state) ** 2).sum()), 1.0, abs_tol=1e-9)
    p = sim.counting_distribution(state)
    for y in range(256):
        expected = 0.25 if y in (0, 64, 128, 192) else 0.0  # phases k/4, k = 0..3
        assert abs(p[y] - expected) < 1e-9
    assert abs(sim.shor_success_probability(7, 15, 8, 4) - 0.5) < 1e-9


def test_shor_n15_factors():
    for y, r in ((64, 4), (192, 4)):
        assert sim.order_from_measurement(y, 8, 7, 15) == r
    assert sim.order_from_measurement(128, 8, 7, 15) is None  # phase 1/2 gives r = 2, wrong
    assert sim.order_from_measurement(0, 8, 7, 15) is None
    assert sim.factors_from_order(7, 4, 15) == (3, 5)


def test_shor_n21_normalised_and_order():
    state = sim.order_finding_state(2, 21, 10, 5)
    assert math.isclose(float((np.abs(state) ** 2).sum()), 1.0, abs_tol=1e-9)
    assert pow(2, 6, 21) == 1
    p = sim.shor_success_probability(2, 21, 10, 5)
    assert 0 < p < 1
    assert sim.factors_from_order(2, 6, 21) == (7, 3)


@pytest.mark.parametrize("k", [0, 1, 5, 12, 25, 26, 40, 50])
def test_grover_matches_formula(k):
    psi = sim.grover_state(10, 123, k)
    assert math.isclose(float(np.sum(psi**2)), 1.0, abs_tol=1e-9)
    assert abs(psi[123] ** 2 - sim.grover_success_formula(1024, k)) < 1e-9


def test_grover_optimum():
    assert sim.grover_optimal_iterations(1024) == 25
    assert round(sim.grover_success_formula(1024, 25), 5) == 0.99946
    assert sim.grover_success_formula(1024, 50) < 0.01  # overshoot
