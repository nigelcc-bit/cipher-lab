"""Constant-product AMM, sandwich attacks, and uniform-price batch clearing.

Pool x * y = k with fee f taken from the input: a swap of dx returns
dy = y dx (1 - f) / (x + dx (1 - f)). With x = y = 1000 and dx = 100 that is
90.909 at f = 0 and 90.661 at f = 0.003.

Sandwich: the attacker sees the victim's x -> y swap in the public mempool,
buys y first (front-run, ``a`` of x), lets the victim trade at the worse
price, then sells the y back (back-run). The victim's slippage limit
``victim_min_out`` caps how far the price can be pushed. ``sandwich`` finds
the largest front-run that respects the limit by **bisection** (the victim's
output falls as the front-run grows), then maximises the attacker's profit on
[0, that bound] by **ternary search** (profit is unimodal there; the tests
check it against a grid).

Batch clearing: every order in a batch executes at one price. Inputs are
netted, the pool trades only the imbalance, and the uniform price p (y per x)
must equal the pool's average price for that net trade,
p = y / (x + X - Y/p), which solves to the closed form

    p = (y + Y) / (x + X)

where X and Y are the batch's total x and y inputs after fees. The price
depends only on the totals, so ordering inside the batch cannot matter. This
follows the idea of frequent batch auctions (the reference could not be
verified from this session, so none is cited).

Learning code and simulations only; not trading advice.
"""

from __future__ import annotations

from dataclasses import dataclass

from cipherlab.hashing.commit import commit


def amm_out(x: float, y: float, dx: float, f: float = 0.0) -> float:
    dxe = dx * (1 - f)
    return y * dxe / (x + dxe)


@dataclass
class Pool:
    x: float
    y: float
    f: float = 0.003

    def swap_x(self, dx: float) -> float:
        """Sell dx of x for y; the whole input (fee included) stays in the pool."""
        dy = amm_out(self.x, self.y, dx, self.f)
        self.x += dx
        self.y -= dy
        return dy

    def swap_y(self, dy: float) -> float:
        dx = amm_out(self.y, self.x, dy, self.f)
        self.y += dy
        self.x -= dx
        return dx

    def copy(self) -> Pool:
        return Pool(self.x, self.y, self.f)


@dataclass
class SandwichResult:
    front_dx: float
    profit: float  # in x
    victim_out: float  # y
    victim_alone: float  # y the victim gets trading alone
    victim_loss: float  # y

    @property
    def attacked(self) -> bool:
        return self.front_dx > 0


def _run(pool: Pool, a: float, victim_dx: float) -> tuple[float, float]:
    p = pool.copy()
    got = p.swap_x(a) if a > 0 else 0.0
    v = p.swap_x(victim_dx)
    back = p.swap_y(got) if got > 0 else 0.0
    return back - a, v


def sandwich(pool: Pool, victim_dx: float, victim_min_out: float, attacker_budget: float,
             iters: int = 200) -> SandwichResult:
    alone = amm_out(pool.x, pool.y, victim_dx, pool.f)
    if alone < victim_min_out:
        raise ValueError("the victim's own trade already misses their limit")
    lo, hi = 0.0, attacker_budget
    if _run(pool, hi, victim_dx)[1] < victim_min_out:
        for _ in range(iters):  # bisection: largest a with victim output >= min_out
            mid = (lo + hi) / 2
            if _run(pool, mid, victim_dx)[1] >= victim_min_out:
                lo = mid
            else:
                hi = mid
        bound = lo
    else:
        bound = hi
    if bound <= 1e-9 * victim_dx:  # no room inside the limit (beyond float rounding)
        return SandwichResult(0.0, 0.0, alone, alone, 0.0)
    a, b = 0.0, bound
    for _ in range(iters):  # ternary search for the profit peak on [0, bound]
        m1, m2 = a + (b - a) / 3, b - (b - a) / 3
        if _run(pool, m1, victim_dx)[0] < _run(pool, m2, victim_dx)[0]:
            a = m1
        else:
            b = m2
    best = max([0.0, (a + b) / 2, bound], key=lambda s: _run(pool, s, victim_dx)[0])
    profit, v = _run(pool, best, victim_dx)
    if profit <= 0:
        return SandwichResult(0.0, 0.0, alone, alone, 0.0)
    return SandwichResult(best, profit, v, alone, alone - v)


@dataclass(frozen=True)
class Order:
    owner: str
    side: str  # "x": pays x for y; "y": pays y for x
    amount: float


@dataclass(frozen=True)
class SealedOrder:
    """What a mempool observer sees of a privately submitted (committed) order: a hash, nothing else."""

    owner: str
    commitment: bytes

    @staticmethod
    def seal(order: Order) -> tuple["SealedOrder", bytes]:
        c, salt = commit(f"{order.side}:{order.amount!r}".encode())
        return SealedOrder(order.owner, c), salt


def batch_clear(pool: Pool, orders: list[Order]) -> tuple[float, dict[str, tuple[float, float]]]:
    """Clear all orders at one price. Returns (price in y per x, {owner: (x received, y received)}).
    Updates the pool."""
    X = sum(o.amount for o in orders if o.side == "x") * (1 - pool.f)
    Y = sum(o.amount for o in orders if o.side == "y") * (1 - pool.f)
    if X == 0 and Y == 0:
        return pool.y / pool.x, {}
    p = (pool.y + Y) / (pool.x + X)
    out: dict[str, tuple[float, float]] = {}
    for o in orders:
        eff = o.amount * (1 - pool.f)
        gx, gy = out.get(o.owner, (0.0, 0.0))
        out[o.owner] = (gx + eff / p, gy) if o.side == "y" else (gx, gy + eff * p)
    gross_x = sum(o.amount for o in orders if o.side == "x")
    gross_y = sum(o.amount for o in orders if o.side == "y")
    pool.x += gross_x - Y / p
    pool.y += gross_y - X * p
    return p, out


def attacker_plan(pool: Pool, pending: list, slippage: float, budget: float) -> SandwichResult | None:
    """A mempool watcher sandwiches the first visible x -> y order; sealed orders show nothing to attack."""
    for item in pending:
        if isinstance(item, Order) and item.side == "x":
            alone = amm_out(pool.x, pool.y, item.amount, pool.f)
            return sandwich(pool, item.amount, alone * (1 - slippage), budget)
    return None
