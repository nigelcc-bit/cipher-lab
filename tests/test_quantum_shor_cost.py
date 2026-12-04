import math

import pytest

from cipherlab.quantum.shor_cost import (
    WHITEPAPER_VARIANTS,
    ecdlp_qubits,
    ecdlp_toffoli,
    magic_state_qubits,
    magic_state_qubits_from_rate,
    runtime_minutes,
    scale_to_n,
    t_states_per_second,
    windowed_additions,
)


def test_a3_window_count():
    assert windowed_additions(256, 16) == 28
    with pytest.raises(ValueError):
        windowed_additions(256, 15)


def test_low_qubit_variant():
    v = WHITEPAPER_VARIANTS["low_qubit"]
    t, q = ecdlp_toffoli(256, v["pa_toffoli"], 16), ecdlp_qubits(v["pa_qubits"], 16)
    assert (t, q) == (81_105_024, 1191)
    assert t <= v["headline_toffoli"] and q <= v["headline_qubits"]


def test_low_gate_variant():
    v = WHITEPAPER_VARIANTS["low_gate"]
    t, q = ecdlp_toffoli(256, v["pa_toffoli"], 16), ecdlp_qubits(v["pa_qubits"], 16)
    assert (t, q) == (64_305_024, 1441)
    assert t <= v["headline_toffoli"] and q <= v["headline_qubits"]


def test_runtime():
    assert math.isclose(runtime_minutes(70e6), 17.5)
    assert math.isclose(runtime_minutes(90e6), 22.5)
    assert math.isclose(runtime_minutes(70e6, primed=True), 8.75)
    assert math.isclose(runtime_minutes(90e6, primed=True), 11.25)
    half_up = lambda x: math.floor(x + 0.5)  # noqa: E731  (the paper rounds 17.5 to 18 and 22.5 to 23)
    assert (half_up(runtime_minutes(70e6)), half_up(runtime_minutes(90e6))) == (18, 23)
    assert (half_up(runtime_minutes(70e6, primed=True)), half_up(runtime_minutes(90e6, primed=True))) == (9, 11)


def test_magic_state_qubits():
    # From the paper's rounded rate of half a million T states per second: exact.
    assert math.isclose(magic_state_qubits_from_rate(5e5, 50_000, 1e-6), 25_000)
    assert math.isclose(magic_state_qubits_from_rate(5e5, 50_000, 100e-6), 2_500_000)
    # From 70M Toffoli in 9 minutes with 4 T per Toffoli: within the paper's rounding.
    assert round(t_states_per_second(70e6, 9)) == 518_519
    fast, slow = magic_state_qubits(70e6, 9, round_s=1e-6), magic_state_qubits(70e6, 9, round_s=100e-6)
    assert round(fast) == 25_926 and round(slow) == 2_592_593
    assert abs(fast / 25_000 - 1) < 0.04 and abs(slow / 2_500_000 - 1) < 0.04


def test_scale_to_n():
    s = scale_to_n(1024)
    assert s["qubits"] == 4608 and s["toffoli_ratio"] == 64
    assert scale_to_n(256, anchor_toffoli=70e6)["toffoli"] == 70e6
