# Lab 9: The market layer

Code: `src/cipherlab/markets/` (`blocks`, `mempool`, `eip1559`, `amm`,
`auctions`, `feewar`, `costs`), reusing Lab 1's `commit`, Lab 5's block
timing (`TARGET_SPACING`, `on_spend_success`) and Lab 6's attack times.
Tests: `tests/test_markets_*.py`. Experiments: `experiments.py`, outputs in
`out/`.

> **Learning code and simulations only.** Nothing here touches a real chain,
> wallet or exchange, and nothing here is trading advice.

## What problem this is about

Between broadcasting a transaction and its confirmation there is a market.
Block space is scarce, so it is sold by auction: users bid a fee rate, and
whoever builds the block chooses what goes in and in what order. The mempool
is a public order book: every pending bid is visible before it executes.

That makes **ordering power worth money**. Whoever sees a pending trade
first, or decides where it lands in a block, can trade ahead of it. This is
maximal extractable value (MEV). The traditional-market analogues are
latency arbitrage in high-frequency trading (being microseconds faster to a
stale quote) and front-running client order flow (trading ahead of an order
you know is coming). The defences are similar too: remove the advantage of
speed and sequence (batch auctions), or hide orders until they are committed
(sealed bids, private submission).

The same machinery decides what happens in the whitepaper's on-spend attack:
a quantum thief and a victim bidding for the same coin in the same mempool.

## How it works

- **Fee-rate auctions and greedy packing.** A miner wants the most fees that
  fit in 1,000,000 vB: a 0/1 knapsack. The greedy rule (highest sat/vB first)
  is near-optimal when transactions are small next to the block; with large
  ones, a big transaction that does not fit can leave a hole that a cleverer
  choice would fill. `build_optimal` solves the knapsack exactly by dynamic
  programming for small cases.
- **Parents first (CPFP).** A child spending an unconfirmed parent can only
  follow it into a block, so the builder scores each transaction by the fee
  rate of its ancestor package. A high-fee child then pulls in a low-fee
  parent (child pays for parent). Simplified: no descendant limits.
- **Replace-by-fee.** A replacement must pay at least the originals' total fee
  (BIP-125 rule 3), plus its own size at the incremental relay fee rate
  (BIP-125 rule 4), and a strictly higher fee rate than each original, a
  simplified stand-in for Bitcoin Core's current rule 6 ("the feerate diagram
  of the mempool must be strictly improved", `doc/policy/mempool-replacements.md`).
  BIP-125 rules 1 (signalling, no longer required by Core), 2 and 5 are left
  out.
- **Why waiting averages one full block.** Blocks arrive as a Poisson process
  with mean 600 s, which is memoryless: however long since the last block, the
  next one is still 600 s away on average. A random moment also tends to fall
  in a long gap (long gaps cover more of the clock), so the gap you land in
  averages about 1,200 s, and you wait half of it: 600 s, not 300.
- **EIP-1559 as a thermostat.** From the EIP-1559 specification (status
  Final): the gas target is half the gas limit (`ELASTICITY_MULTIPLIER = 2`),
  and each block moves the base fee by
  `base_fee * (gas_used - target) // target // 8`
  (`BASE_FEE_MAX_CHANGE_DENOMINATOR = 8`), with a minimum rise of 1 when above
  target. Full blocks raise the fee by at most 12.5%, empty ones lower it by
  at most 12.5%, and the fee settles where demand fills the target.
- **Constant-product pricing and sandwiches.** A pool holding x and y keeps
  x * y fixed (after a fee f), so every trade moves the price against the
  trader. A sandwich buys just before a visible victim trade, lets the victim
  buy at the worse price, then sells into the price the victim pushed up. The
  victim's slippage limit caps how far the price can be pushed: `sandwich`
  finds the largest front-run that respects it by bisection, then the
  profit-maximising size by ternary search.
- **Batch auctions.** Collect a block's orders and clear them all at one
  price. For a constant-product pool the price has a closed form,
  p = (y + Y) / (x + X), where X and Y are the batch's total inputs after
  fees. It depends only on the totals, so the order inside the batch does not
  matter and there is nothing to gain from going first. The idea follows
  frequent batch auctions; the reference could not be verified from this
  session, so none is cited.
- **Commit-reveal.** Sealed bids use Lab 1's salted hash commitment: post
  commit(bid) and a deposit, then reveal. A missing or wrong reveal forfeits
  the deposit. In an open auction in a transparent mempool, the last bidder
  sees every bid and wins by bidding the top bid plus epsilon whenever their
  value is higher (sniping). Sealed bids give them nothing to read.
- **The scorched-earth fee war.** A quantum attacker who derives the victim's
  key replaces the victim's spend with one paying themselves. A victim who is
  watching replaces it again, paying the whole coin as fee: better the miner
  than the thief. The attacker could only outbid that by paying more than the
  coin is worth, so the thief gets nothing and the miner gets V. The
  "scorched earth" name is descriptive here; no source for it in Bitcoin
  discussions was verified.

### Lesson tests

| Test | What it shows | Real defence |
|---|---|---|
| `test_lesson_sandwich_profit_falls_with_tighter_slippage` | Profit falls as the victim's slippage limit tightens (5% to 0.5%) and is exactly zero at zero tolerance | Tight slippage limits; fully, batch clearing or private submission |
| `test_lesson_batch_clearing_removes_the_sandwich` | Every ordering of the same four orders gives the same price and fills; the attacker's round trip is worth exactly what it paid (f = 0), while the same orders in sequence give the attacker a profit | Uniform-price batch clearing |
| `test_lesson_private_submission_hides_the_target` | A mempool watcher plans a sandwich against a visible order and finds nothing to attack when it sees only a commitment | Private (sealed, commit-reveal) submission |
| `test_lesson_sniping_needs_visible_bids` | The last mover beats visible bids by epsilon; given commitments it has nothing to beat | Sealed bids (commit-reveal) |

## Results

Run `python3 labs/09-markets/experiments.py` (seed `20261210`, about 15 s).
Predictions are written to `out/predictions.json` before anything runs;
numbers are in `out/results.json`. Two replications (experiments 3 and 6)
were added after the first run and are declared as such in
`out/predictions.json`.

**1. Greedy vs optimal blocks.** 500 random mempools per case, 10,000 vB
block, fee rates lognormal (median 10 sat/vB).

| Transactions | Mean greedy / optimal | 5th percentile | Minimum | Share at least 0.99 | Exactly optimal |
|---|---|---|---|---|---|
| small, 60 of 100-400 vB | **0.9993** | 0.9976 | 0.9953 | **1.0** | 0.326 |
| large, 12 of 1,000-5,000 vB | **0.9901** | 0.9314 | **0.814** | 0.814 | 0.732 |

The prediction holds for small transactions: every one of 500 mempools
reached at least 0.99. With large transactions the gap opens: the worst
greedy block earned 0.814 of the optimum, and one mempool in twenty lost more
than 6.8% (5th percentile 0.9314).

![packing](out/packing.png)

**2. The waiting-time paradox.** Predicted mean wait for a top-fee
transaction: **600 s**, not 300.

| Measurement | n | Mean wait (95% CI) |
|---|---|---|
| random moments in a pure block process | 1,000,000 | **600.6 s** [599.4, 601.8] |
| top fee bucket (100+ sat/vB) in the simulator, load 0.8 | 28,382 | **607.4 s** [600.1, 614.6] |

The mean block interval was 600.1 s, but the interval containing a random
moment averaged **1203.0 s**: the gap you land in is twice the average gap.

**3. Overload.** 1,000 expected blocks (600,000 s) per load; sizes 150-450
vB; capacity 1,000,000 / 600 = 1,666.7 vB/s. Predicted slope = arrival rate
minus capacity.

| Load | Arrivals (vB/s) | Predicted slope | Fitted slope, first run | Blocks in run | 10 more runs: mean (95% CI) |
|---|---|---|---|---|---|
| 0.8 | 1,333 | 0 (no growth) | 1.882 | 1004 | not run |
| 1.2 | 2,000 | **333.3** | 336.6 | 1009 | **328.9** [280.3, 377.4] |
| 1.5 | 2,500 | **833.3** | **922.9** | 958 | **810.8** [775.6, 845.9] |

The first run at load 1.5 sat 90 vB/s high because it drew only 958 blocks
instead of about 1,000; arrivals minus what those blocks actually mined
gives 903.7. Ten more runs per level (seeds SEED + 100 to + 109, 95% t
interval) cover the prediction at both overload levels.

Waiting by fee bucket (sat/vB): share of transactions ever mined, and mean
wait of those mined.

| Bucket | Load 0.8: mined | Load 0.8: mean wait | Load 1.2: mined | Load 1.2: mean wait |
|---|---|---|---|---|
| 0-1 | 0.9837 | 11460 s | **0.03072** | 3637 s |
| 1-2 | 0.9835 | 9458 s | 0.0309 | 3463 s |
| 2-5 | 0.9904 | 4229 s | 0.4538 | 69210 s |
| 5-10 | 0.9979 | 1370 s | 0.9839 | 6808 s |
| 10-20 | 0.9979 | 738.2 s | 0.9995 | 1089 s |
| 20-50 | 0.998 | 611.5 s | 0.9995 | 618.6 s |
| 50-100 | 0.998 | 607.3 s | 0.9995 | 592.7 s |
| 100+ | 0.9977 | 607.4 s | 0.9996 | 591.9 s |

Under overload the auction becomes a cliff: bids above 10 sat/vB still wait
about one block, while bids below 2 sat/vB almost never get in (about 3%; in
this run 99% of those that did had arrived within the first 5.2 hours, before
the backlog built up, which is why their mean wait looks short). At load 1.5 only 0.0008114 of the lowest bucket was
ever mined.

![backlog](out/backlog.png)

**4. EIP-1559 under a demand shock.** 300 blocks: 100 normal, 50 at double
demand, 150 normal. Toy demand: Poisson users (mean 400 per block), values
exponential with mean 20 gwei, 100,000 gas each, target 15,000,000 gas.

| Measure | Predicted | Observed |
|---|---|---|
| largest per-block rise | at most 12.5% | **0.125** (12.4999999996%) |
| largest per-block fall | at most 12.5% | 0.07 |
| base fee before the shock | about 19.62 gwei (equilibrium) | 19.62 at the start |
| base fee during the shock | about 33.48 gwei (equilibrium) | mean of the last 25 shock blocks **33.57**; peak **35.14** at block 138 |
| blocks to climb | at least 5 | 20 blocks until the 10-block mean of gas used is within 5% of target |
| after the shock | back to target | 22 blocks until gas used is back within 5% of target |

Gas used ran at 1.629x target for the first 5 shock blocks, then back at
0.9968x for the last 25; after the shock it fell to 0.6067x for 5 blocks
while the fee came down, then 1.003x for the last 50.

![eip1559](out/eip1559.png)

**5. Sandwich economics.** Pool x = y = 1,000,000, fee 0.3%; the victim
sells x for y. Profit as a % of the victim's trade:

| Victim trade (share of pool) | 0.1% slippage | 0.5% | 1% | 2% | 5% |
|---|---|---|---|---|---|
| 0.1% | 0 | 0 | 0 | 0 | 0 |
| 0.5% | 0.03973 | 0.1984 | 0.3959 | 0.7888 | 1.948 |
| 1% | 0.07024 | 0.351 | 0.7016 | 1.402 | 3.491 |
| 2% | 0.08623 | 0.4311 | 0.8618 | 1.723 | 4.298 |
| 5% | 0.09821 | 0.4909 | 0.9815 | 1.962 | **4.895** |

- In all 20 profitable cells the victim's loss equals their slippage
  tolerance exactly: the attacker pushes the price to the limit.
- At a 0.1% trade no sandwich pays, at any tolerance up to 5%. The two legs
  of the attack pay the 0.3% fee on a front-run large enough to move the
  victim to their limit, which costs more than the victim loses when the
  trade is small next to the pool.
- Zero tolerance: profit 0.0.
- **Batch clearing:** the same victim and the same attacker orders in one
  batch gave a best attacker profit of **0.0** at both f = 0 and f = 0.3%.
  With fees the attacker loses exactly the fees it paid (largest loss
  -161.4; profit plus fees within 9.351e-12 of zero). The prediction of 0
  beyond fees holds.

![sandwich](out/sandwich_heatmap.png)

**6. Auction revenue.** Values uniform on [0, 1], 200,000 auctions per cell.
Predicted (n - 1)/(n + 1).

| n | Predicted | Sealed first-price (95% CI) | Sealed second-price (95% CI) | Replication, seed + 1: first / second |
|---|---|---|---|---|
| 2 | 0.3333 | **0.3341** [0.3335, 0.3346] | 0.333 [0.3319, 0.334] | 0.3332 [0.3327, 0.3337] / 0.3331 [0.332, 0.3341] |
| 5 | 0.6667 | 0.6666 [0.6661, 0.6671] | 0.6669 [0.6661, 0.6677] | 0.6665 [0.666, 0.667] / 0.6666 [0.6658, 0.6674] |
| 10 | 0.8182 | 0.8181 [0.8178, 0.8185] | 0.8181 [0.8176, 0.8186] | 0.8182 [0.8178, 0.8185] / 0.8186 [0.8181, 0.8191] |

Through the commit-reveal protocol itself (2,000 second-price auctions, n = 5,
real salted SHA-256 commitments), revenue was 0.6651 [0.6572, 0.6731] and
identical, auction by auction, to the direct calculation.

Open auction with sniping (no point prediction; the other bidders bid
(n - 1)/n x value, an assumption):

| n | Revenue (95% CI) | Sniper win rate (95% CI) | Fair share 1/n |
|---|---|---|---|
| 2 | **0.2499** [0.2493, 0.2505] | **0.7503** [0.7484, 0.7522] | 0.5 |
| 5 | 0.6399 [0.6393, 0.6404] | 0.3596 [0.3575, 0.3617] | 0.2 |
| 10 | 0.8103 [0.81, 0.8107] | 0.1887 [0.187, 0.1904] | 0.1 |

Seeing the other bids raises the last mover's chance of winning well above a
fair 1/n, and at n = 2 it costs the seller a quarter of the sealed-bid
revenue (0.2499 against 0.3333).

![auctions](out/auctions.png)

**7. The fee war (model).** Attack times from Lab 6 (8.75 and 11.25 minutes
primed); Lab 5's `on_spend_success` gives the chance the attacker is ready
before the victim's transaction confirms. Assumed fees: victim 0.0001 V,
attacker 0.001 V. 200,000 trials per cell; attacker's expected profit as a
share of V:

| Attack time | Victim response | Online 0 | Online 0.5 | Online 0.9 | Online 1 |
|---|---|---|---|---|---|
| 8.75 min | 5 s | **0.4176** | 0.2101 | 0.04494 | **0.003586** |
| 8.75 min | 30 s | 0.4169 | 0.2184 | 0.0592 | 0.02011 |
| 8.75 min | 120 s | 0.4171 | 0.2462 | 0.11 | 0.07464 |
| 8.75 min | 600 s | 0.4166 | 0.3402 | 0.2788 | 0.2619 |
| 11.25 min | 5 s | **0.3233** | 0.1641 | 0.03493 | **0.002812** |
| 11.25 min | 30 s | 0.3266 | 0.1701 | 0.04716 | 0.01611 |
| 11.25 min | 120 s | 0.3251 | 0.1916 | 0.08442 | 0.05918 |
| 11.25 min | 600 s | 0.3238 | 0.2644 | 0.2168 | 0.2036 |

31 of 32 cells' CIs cover the model, which predicts 0.4164 and 0.3243 for a
victim who never responds. Given a chance to steal, that attacker keeps
0.999 of V; the chance itself is 0.4169 or 0.3247. A victim online and
responding within 5 s cuts the attacker to **0.003586** of V at 8.75 minutes,
and the miner takes **0.4118** of V instead (0.3226 at 11.25 minutes). In
every cell the victim keeps the coin whenever a block beats the attacker:
about 0.58 of the time at 8.75 minutes and 0.68 at 11.25.

![feewar](out/feewar.png)

## What did not match exactly

- **One auction CI missed in the first run**: n = 2, sealed first-price,
  0.3341 [0.3335, 0.3346] against 0.3333. Eighteen intervals were reported,
  so one miss at 95% is not surprising. A replication with seed + 1, added
  after the first run and declared in `out/predictions.json`, covered the
  prediction in all six cells.
- **The first overload run at load 1.5 overshot**: 922.9 vB/s fitted against
  833.3, because the run drew 958 blocks instead of about 1,000. Ten more runs
  per level, also added after the first run, average 810.8 [775.6, 845.9]
  and 328.9 [280.3, 377.4], both covering the prediction. One run of 1,000
  blocks pins the slope only to about plus or minus 50 to 70 vB/s (the
  run-to-run standard deviation was 49.14 at load 1.5 and 67.85 at 1.2).
- **One fee-war cell missed**: 11.25 minutes, 30 s, offline victim,
  0.3266 [0.3246, 0.3287] against 0.3243; 31 of 32 covered.
- **EIP-1559's largest rise was 12.4999999996%, not exactly 12.5%**, because
  the base fee was not a multiple of 8 and the spec rounds down. The 12.5%
  tests use a base fee that is a multiple of 8.
- **The base fee overshot**: it peaked at 35.14 gwei against a doubled-demand
  equilibrium of 33.48. Each block reacts to the last block's demand, and
  random demand keeps pushing it around the equilibrium.
- **Mean waits of rarely mined buckets are survivors only**: under overload
  the low buckets' short mean waits come from the few transactions mined
  before the backlog built up.
- **The simulator stops each block at the first transaction that does not
  fit**, wasting up to 450 vB per block; mean fill was 998,000 vB at load 1.5.

## What it cannot do

- **Simulated demand, not real mempool data.**
- **Simplified RBF and package rules**: BIP-125 rules 3 and 4 plus a
  fee-rate check, no cluster mempool, no descendant limits.
- **No real MEV infrastructure**: no builders, relays or private order flow.
- **No strategic miners beyond fee maximisation**: no censorship,
  self-dealing or reordering for their own trades.
- **The fee-war model ignores network propagation**, assumes the victim
  jumps straight to paying V, and its fees and response times are
  assumptions.
- **Bidders in the open auction follow an assumed rule**, (n - 1)/n x value,
  not an equilibrium of the open game.
- **The AMM is one constant-product pool**: no routing, no concentrated
  liquidity, no gas costs.

## Quantum note

Lab 6 put a fast, primed quantum attack at 8.75 or 11.25 minutes per key.
In the on-spend attack that time is a race against the next block (Lab 5):
the attacker gets a chance only if no block arrives first, 0.4169 or 0.3247
of the time. This lab adds the market that follows. If the victim is offline,
the attacker keeps nearly all of V. If the victim is watching and can respond
within seconds, scorched earth turns the theft into a donation to the miner,
and the attacker's expected profit falls below 0.4% of V. So monitoring plus
scorched earth limits on-spend theft.

It does nothing for **coins at rest**: outputs whose public keys are already
exposed (Lab 5) can be attacked by a slow machine with no race at all. The
thief broadcasts the first spend, and there is no pending victim transaction
to replace and no owner watching for a conflict. Only migrating those coins
to post-quantum keys (Lab 8) protects them.

## Used by

- Useless-data studies on fee markets and MEV (`markets.costs.greedy_efficiency`,
  `backlog_slope`, `eip1559_next`, `amm_out`, `sandwich_profit`,
  `auction_revenue`).
- A useless-data study on on-spend fee wars (`markets.costs.fee_war_expected_profit`).
