import numpy as np
import pytest

from cipherlab.markets.auctions import (
    SealedBidAuction,
    first_price_revenue,
    open_sniping,
    second_price_revenue,
    seal_bid,
    snipe,
)


def run(rule, bids, skip=()):
    a = SealedBidAuction(rule=rule)
    salts = {}
    for who, bid in bids.items():
        c, salts[who] = seal_bid(bid)
        a.commit(who, c)
    a.start_reveal()
    for who, bid in bids.items():
        if who not in skip:
            assert a.reveal(who, bid, salts[who])
    return a.close()


def test_first_and_second_price():
    bids = {"ann": 0.7, "bob": 0.9, "cat": 0.4}
    assert run("first", bids) == ("bob", 0.9, [])
    assert run("second", bids) == ("bob", 0.7, [])


def test_no_reveal_forfeits_and_wrong_reveal_fails():
    assert run("second", {"ann": 0.7, "bob": 0.9}, skip={"bob"}) == ("ann", 0.0, ["bob"])
    a = SealedBidAuction()
    c, salt = seal_bid(0.5)
    a.commit("ann", c)
    with pytest.raises(RuntimeError):
        a.reveal("ann", 0.5, salt)  # still in the commit phase
    a.start_reveal()
    assert not a.reveal("ann", 0.6, salt)  # binding: cannot change the bid
    with pytest.raises(RuntimeError):
        a.commit("bob", c)


def test_revenue_simulators_close_to_theory():
    rng = np.random.default_rng(1)
    for n in (2, 5):
        assert first_price_revenue(rng, n, 100_000).mean() == pytest.approx((n - 1) / (n + 1), abs=0.005)
        assert second_price_revenue(rng, n, 100_000).mean() == pytest.approx((n - 1) / (n + 1), abs=0.005)


def test_lesson_sniping_needs_visible_bids():
    """Stopped by sealed bids (commit-reveal): the last mover has nothing to read, so nothing to snipe."""
    visible = [0.3, 0.55, 0.42]
    assert snipe(visible, value=0.8) == pytest.approx(0.55 + 1e-6)  # wins, paying the visible top + eps
    assert snipe(visible, value=0.5) is None  # value below the top: cannot win profitably
    sealed = [seal_bid(b)[0] for b in visible]
    assert snipe(sealed, value=0.8) is None
    rev, won = open_sniping(np.random.default_rng(2), 5, 10_000)
    assert won.any() and (rev <= 1 + 1e-6).all()
