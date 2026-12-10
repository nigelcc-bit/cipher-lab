"""Sealed-bid auctions from commitments, and the open auction that a public mempool creates.

Commit-reveal (Lab 1's ``commit``: salted SHA-256): in phase 1 each bidder
posts commit(bid) and a deposit; in phase 2 they reveal (bid, salt). A
reveal that does not match its commitment, or no reveal at all, forfeits the
deposit, so a bidder cannot wait to see others' bids and then decide whether
to reveal for free. Rules: first-price (winner pays their bid) and
second-price / Vickrey (winner pays the second-highest bid).

Open first-price auction: bids sit in a transparent mempool. The last bidder
sees every other bid and bids the highest visible bid plus epsilon whenever
their value is higher (sniping). The other bidders are assumed to bid as in
the sealed first-price equilibrium, (n - 1)/n x value; that is a modelling
assumption, not an equilibrium of the open game.

Vectorised simulators use independent uniform [0, 1] values; revenue
equivalence predicts expected revenue (n - 1)/(n + 1) for sealed first-price
with equilibrium bids and for second-price with truthful bids.

Learning code and simulations only.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np

from cipherlab.hashing.commit import commit, verify

TAG = b"cipherlab/auction/v1"


def _encode(bid: float) -> bytes:
    return f"{bid:.12f}".encode()


def seal_bid(bid: float) -> tuple[bytes, bytes]:
    """Return (commitment, salt). Publish the commitment; keep bid and salt until the reveal."""
    return commit(_encode(bid), TAG)


@dataclass
class SealedBidAuction:
    rule: str = "second"  # "first" or "second"
    deposit: float = 1.0
    commitments: dict[str, bytes] = field(default_factory=dict)
    bids: dict[str, float] = field(default_factory=dict)
    phase: str = "commit"

    def commit(self, bidder: str, commitment: bytes) -> None:
        if self.phase != "commit":
            raise RuntimeError("commit phase is over")
        self.commitments[bidder] = commitment

    def start_reveal(self) -> None:
        self.phase = "reveal"

    def reveal(self, bidder: str, bid: float, salt: bytes) -> bool:
        if self.phase != "reveal":
            raise RuntimeError("not in the reveal phase")
        ok = bidder in self.commitments and verify(self.commitments[bidder], salt, _encode(bid), TAG)
        if ok:
            self.bids[bidder] = bid
        return ok

    def close(self) -> tuple[str | None, float, list[str]]:
        """Return (winner, price, bidders who forfeit their deposit)."""
        forfeited = sorted(b for b in self.commitments if b not in self.bids)
        if not self.bids:
            return None, 0.0, forfeited
        ranked = sorted(self.bids.items(), key=lambda kv: (-kv[1], kv[0]))
        winner, top = ranked[0]
        price = top if self.rule == "first" else (ranked[1][1] if len(ranked) > 1 else 0.0)
        return winner, price, forfeited


def snipe(visible_bids: list, value: float, eps: float = 1e-6) -> float | None:
    """The last mover's bid in an open auction: highest visible bid + eps if that is below their value.

    Works only on bids it can read (numbers). Commitments (bytes) give it nothing to beat."""
    readable = [b for b in visible_bids if isinstance(b, (int, float))]
    if not readable:
        return None
    top = max(readable)
    return top + eps if value > top + eps else None


def first_price_revenue(rng: np.random.Generator, n: int, trials: int) -> np.ndarray:
    v = rng.random((trials, n))
    return (n - 1) / n * v.max(axis=1)


def second_price_revenue(rng: np.random.Generator, n: int, trials: int) -> np.ndarray:
    v = np.sort(rng.random((trials, n)), axis=1)
    return v[:, -2]


def open_sniping(rng: np.random.Generator, n: int, trials: int, eps: float = 1e-6):
    """Revenue and whether the last mover (the sniper) won, per auction."""
    v = rng.random((trials, n))
    visible = (n - 1) / n * v[:, :-1].max(axis=1)
    sniper_wins = v[:, -1] > visible + eps
    revenue = np.where(sniper_wins, visible + eps, visible)
    return revenue, sniper_wins
