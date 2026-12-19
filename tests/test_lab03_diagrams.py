"""Pure helpers behind labs/03-elliptic-curves/diagrams.py (no matplotlib needed)."""

import importlib.util
from pathlib import Path

import pytest

PATH = Path(__file__).resolve().parents[1] / "labs" / "03-elliptic-curves" / "diagrams.py"


@pytest.fixture(scope="module")
def d():
    spec = importlib.util.spec_from_file_location("lab03_diagrams", PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_illustration_points_on_curve_and_in_frame(d):
    pts = d.illustration_points()
    for x, y in d.all_illustration_points(pts):
        assert d.residual((x, y)) < 1e-9
        assert d.XLIM[0] <= x <= d.XLIM[1] and abs(y) < d.YLIM[1]
    assert pts["P"][1] > 0 and pts["Q"][1] < 0 and pts["D"][1] > 0
    third, s = pts["third"], pts["P+Q"]
    assert s == (third[0], -third[1])  # reflect in the x-axis


def test_toy_group_p17(d):
    assert len(d.toy_points()) == 17
    mults = d.toy_multiples()
    assert max(mults) == 9 and mults[9] is None  # 9 multiples including the point at infinity
    assert all(v is not None for k, v in mults.items() if k < 9)
    assert len({v for v in mults.values() if v}) == 8


def test_double_and_add_13(d):
    assert d.double_and_add_count(13) == (3, 2)
    assert [m for _, _, m in d.double_and_add_steps(13)] == [1, 3, 6, 13]


def test_hash_prefixes_are_16_hex_and_differ(d):
    p = d.hash_prefixes()
    assert all(len(v) == 16 for v in p.values()) and len(set(p.values())) == 3


def test_naive_count_and_key_sizes(d):
    assert d.repeated_addition_count(13) == 12
    assert d.key_encoding_sizes() == {"compressed": 33, "uncompressed": 65}
