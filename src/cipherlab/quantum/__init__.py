"""Lab 6: quantum cost models.

``shor_cost``: the whitepaper's ECDLP resource formulas (A1, A2, A3), run-time,
magic-state and scaling calculators; every hardware figure is an assumption
from the paper. ``sim``: tiny NumPy statevector simulations of Shor's order
finding and Grover's search (exponential cost; tiny inputs only).

Learning code only.
"""

from . import shor_cost, sim
from .shor_cost import (
    WHITEPAPER_VARIANTS,
    ecdlp_qubits,
    ecdlp_toffoli,
    magic_state_qubits,
    runtime_minutes,
    scale_to_n,
)

__all__ = [
    "shor_cost", "sim", "WHITEPAPER_VARIANTS", "ecdlp_qubits", "ecdlp_toffoli",
    "magic_state_qubits", "runtime_minutes", "scale_to_n",
]
