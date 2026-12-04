import json
import math
from pathlib import Path

from cipherlab.zk.costs import (
    cheat_success,
    fuzz_pass_probability,
    log2_fuzz_pass_probability,
    reserves_detection,
    tests_needed as n_tests_needed,
)

RESULTS = Path(__file__).resolve().parents[1] / "labs" / "07-zero-knowledge" / "out" / "results.json"


def test_values():
    assert (cheat_success(1), cheat_success(4), cheat_success(8)) == (0.5, 0.0625, 1 / 256)
    assert cheat_success(1, 8) == 2**-8
    assert round(log2_fuzz_pass_probability(0.01, 9024), 2) == -130.84
    assert n_tests_needed(0.01, 128) == 8828
    assert (0.99**8828) <= 2**-128 < 0.99**8827
    assert math.isclose(fuzz_pass_probability(0.1, 10), 0.9**10)
    assert [round(reserves_detection(p, m), 4) for p, m in ((0.01, 10), (0.05, 10), (0.01, 100))] == [0.0956, 0.4013, 0.634]


def test_models_inside_simulated_cis():
    r = json.loads(RESULTS.read_text())
    for row in r["soundness"].values():
        if "ci" in row:
            assert row["covered"]
    assert r["fuzz"]["covered"] == r["fuzz"]["cases"]
    for key in ("p=0.01, m=10", "p=0.05, m=10", "p=0.01, m=100"):
        assert r["reserves"][key]["covered"]
