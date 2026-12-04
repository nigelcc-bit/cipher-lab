"""Shor ECDLP resource calculator, rebuilt from the whitepaper's published formulas.

Source: Babbush, Zalcman, Gidney et al., "Securing Elliptic Curve
Cryptocurrencies against Quantum Vulnerabilities: Resource Estimates and
Mitigations", dated March 30, 2026 (cited in Lab 3's README).

- A1 (Toffoli count):  ECDLP_Toff   = (PA_Toff + 3 * 2^w) * (2n/w - 4)
- A2 (logical qubits): ECDLP_Qubits = PA_Qubits + w
- A3: with w = 16 and n = 256 there are 2*256/16 - 4 = 28 windowed point additions.

PA_Toff and PA_Qubits are the point-addition costs the paper proves with
zero-knowledge statements; its circuits themselves are withheld, so nothing
here constructs a circuit. Every hardware figure (reaction time, Toffoli
overhead, clock speed, error rate) is an ASSUMPTION FROM THE PAPER, not a
measurement.

Learning code only.
"""

from __future__ import annotations

WINDOW = 16

WHITEPAPER_VARIANTS = {
    "low_qubit": {
        "pa_toffoli": 2_700_000,
        "pa_qubits": 1175,
        "headline_toffoli": 90_000_000,
        "headline_qubits": 1200,
        "source": "whitepaper: point addition proven (zero-knowledge) at most 2,700,000 Toffoli and "
                  "1175 logical qubits; headline at most 1200 qubits and 90 million Toffoli",
    },
    "low_gate": {
        "pa_toffoli": 2_100_000,
        "pa_qubits": 1425,
        "headline_toffoli": 70_000_000,
        "headline_qubits": 1450,
        "source": "whitepaper: point addition proven (zero-knowledge) at most 2,100,000 Toffoli and "
                  "1425 logical qubits; headline at most 1450 qubits and 70 million Toffoli",
    },
}


def windowed_additions(n: int = 256, w: int = WINDOW) -> int:
    """A3: number of windowed point additions, 2n/w - 4 (28 for n = 256, w = 16)."""
    if (2 * n) % w:
        raise ValueError("2n must be a multiple of w")
    return 2 * n // w - 4


def ecdlp_toffoli(n: int, pa_toff: int, w: int = WINDOW) -> int:
    """A1: (PA_Toff + 3 * 2^w) * (2n/w - 4) Toffoli gates for an n-bit ECDLP."""
    return (pa_toff + 3 * 2**w) * windowed_additions(n, w)


def ecdlp_qubits(pa_qubits: int, w: int = WINDOW) -> int:
    """A2: PA_Qubits + w logical qubits."""
    return pa_qubits + w


def runtime_minutes(toffoli: float, reaction_s: float = 10e-6, overhead: float = 0.5, primed: bool = False) -> float:
    """Run time if Toffolis are applied one reaction time apart, with an extra ``overhead`` per Toffoli.

    Paper's assumptions: 10 microsecond reaction time, 50% overhead per
    Toffoli. ``primed=True`` halves the time, for the paper's precomputed
    "primed" state that only has to finish once a public key appears.
    """
    minutes = toffoli * reaction_s * (1.0 + overhead) / 60.0
    return minutes / 2 if primed else minutes


def t_states_per_second(toffoli: float, minutes: float, t_per_toffoli: int = 4) -> float:
    """T states consumed per second to run ``toffoli`` Toffolis in ``minutes``.

    ``t_per_toffoli`` = 4 is an assumption of this calculator (a Toffoli built
    from 4 T gates); it reproduces the paper's "about half a million T states
    per second" for 70M Toffoli in 9 minutes (it gives 518,519 per second).
    """
    return toffoli * t_per_toffoli / (minutes * 60.0)


def magic_state_qubits_from_rate(t_per_second: float, qubit_rounds_per_T: int = 50_000, round_s: float = 1e-6) -> float:
    """Physical qubits busy making magic states: rate * qubit-rounds per T state * seconds per round."""
    return t_per_second * qubit_rounds_per_T * round_s


def magic_state_qubits(toffoli: float, minutes: float, qubit_rounds_per_T: int = 50_000, round_s: float = 1e-6,
                       t_per_toffoli: int = 4) -> float:
    """Physical qubits for magic-state production to run ``toffoli`` Toffolis in ``minutes``.

    The paper's figures (50,000 qubit-rounds per T state; 1 microsecond
    rounds for a fast clock, 100 microseconds for a slow one) are
    assumptions from the paper. From its rounded "half a million T states per
    second" this gives 25,000 (fast) and 2,500,000 (slow); from 70M Toffoli in
    9 minutes exactly, 25,926 and 2,592,593.
    """
    return magic_state_qubits_from_rate(t_states_per_second(toffoli, minutes, t_per_toffoli), qubit_rounds_per_T, round_s)


def scale_to_n(n: int, anchor_n: int = 256, anchor_toffoli: float | None = None, qubits_per_bit: float = 4.5) -> dict:
    """The paper's STATED scaling, not a circuit construction: about 4.5n logical qubits,
    and Toffoli count (and run time) growing as about n^3, anchored at ``anchor_n``.

    For n = 1024 this gives 4,608 qubits ("almost five thousand logical qubits"
    in the paper) and a 64x Toffoli ratio ("roughly 64x" the run time).
    """
    ratio = (n / anchor_n) ** 3
    out = {"n": n, "qubits": qubits_per_bit * n, "toffoli_ratio": ratio}
    if anchor_toffoli is not None:
        out["toffoli"] = anchor_toffoli * ratio
    return out
