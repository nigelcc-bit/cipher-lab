import math

from cipherlab.hashing.costs import SECONDS_PER_YEAR, collision_work, preimage_work, years_at


def test_collision_work():
    assert math.isclose(collision_work(16), math.sqrt(math.pi / 2) * 256)
    assert math.isclose(math.log2(collision_work(256)), 128 + math.log2(math.sqrt(math.pi / 2)))


def test_preimage_work():
    assert preimage_work(20) == 2**20
    assert preimage_work(256) == 2.0**256


def test_years_at():
    assert math.isclose(years_at(SECONDS_PER_YEAR * 10, 10), 1.0)
