"""Exact finite checks for the paper. Python 3.10+ standard library, no data files."""
from bisect import bisect_left
from collections import Counter
from decimal import Decimal, localcontext
from fractions import Fraction as F
from itertools import combinations
from math import comb


def inputs(horizon, m):
    return [x for j in range(m + 1) for x in combinations(range(horizon), j)]


def blocks(horizon, m, delay):
    return [range(a, min(a + m + delay, horizon))
            for a in range(0, horizon, m + delay)]


def baseline(horizon, m, delay):
    return tuple(t for b in blocks(horizon, m, delay) for t in b[-m:])


def fifo(y, x, delay):
    """y is sorted and inside the horizon. Return service slots or None."""
    i, starts = 0, []
    for a in x:
        i = bisect_left(y, a, i)
        if i == len(y) or y[i] > a + delay:
            return None
        starts.append(y[i])
        i += 1
    return tuple(starts)


def total_wait(x, starts):
    return sum(s - a for a, s in zip(x, starts, strict=True))


def mask(slots):
    return sum(1 << t for t in slots)


def search_three():
    H, m, D, B = 16, 3, 4, 8
    xs = inputs(H, m)
    # Hall check: test each subset once. Immediate proper subsets propagate
    # every smaller subset test, since inputs are in increasing size order.
    idx = {x: i for i, x in enumerate(xs)}
    tests = []
    for x in xs:
        neighbours = {t for a in x for t in range(a, min(a + D + 1, H))}
        parents = tuple(idx[x[:i] + x[i+1:]] for i in range(len(x)))
        tests.append((x, mask(neighbours), parents))

    print("[m=3] H=16 D=4 B=8")
    print("input counts (0..3):", [comb(H, j) for j in range(m + 1)])
    feasible = []
    checks = 0
    for y in combinations(range(H), B):
        bits = mask(y)
        covered = []
        for x, neighbours, parents in tests:
            hall = ((bits & neighbours).bit_count() >= len(x)
                    and all(covered[p] for p in parents))
            if hall != (fifo(y, x, D) is not None):
                raise AssertionError((y, x, hall))
            covered.append(hall)
        checks += len(covered)
        if all(covered):
            feasible.append(y)
    assert checks == comb(H, B) * len(xs)
    print(f"calendars={comb(H, B)} inputs={len(xs)} checks={checks} "
          f"FIFO/Hall differences=0 universal={len(feasible)}")
    assert all(y[-m:] == (13, 14, 15) and
               [len(set(y).intersection(b)) for b in blocks(H, m, D)] == [3, 3, 2]
               for y in feasible)

    # Only now assign workload weights. With equal probability a triple is
    # uniform on the whole horizon or uniform on the first half.
    triples = [x for x in xs if len(x) == m]
    early = [x for x in triples if x[-1] < H // 2]
    print(f"uniform triples={len(triples)} first-half triples={len(early)} "
          f"zero-weight active inputs={len(xs)-1-len(triples)}")
    costs = {}
    totals = {}
    assignments = 0
    for y in feasible:
        waits = {x: total_wait(x, fifo(y, x, D)) for x in triples}
        # Independent check of the costs. For each triple, minimize over
        # every ordered 3-subset of y. Uncrossing preserves the total.
        options = list(combinations(y, 3))
        for (u, v, w), wait in waits.items():
            cheapest = min(i + j + k for i, j, k in options
                           if u <= i <= u+D and v <= j <= v+D and w <= k <= w+D)
            assert wait == cheapest - u - v - w
            assignments += len(options)
        a, b = sum(waits.values()), sum(waits[x] for x in early)
        totals[y] = a, b
        uniform, first_half = F(a, m * len(triples)), F(b, m * len(early))
        costs[y] = ((uniform + first_half) / 2, uniform)

    print(f"ordered assignments tested={assignments} cost differences=0")
    chosen = []
    for col, name in enumerate(("mixture", "uniform triples")):
        values = sorted(set(row[col] for row in costs.values()))
        best = [y for y in feasible if costs[y][col] == values[0]]
        print(f"{name}: min={values[0]} minimizers={len(best)} "
              f"second distinct={values[1]} gap={values[1]-values[0]}")
        print(*best, sep="\n")
        chosen.extend(best)
    # Period two has two phases. Both miss some admissible inputs.
    for phase in (0, 1):
        y = tuple(range(phase, H, 2))
        failed = Counter(len(x) for x in xs if fifo(y, x, D) is None)
        assert failed and fifo(y, (13, 14, 15), D) is None
        print(f"period-2 phase={phase} misses (0..3)={[failed[j] for j in range(m+1)]}")
    # Equally space the first B-m+1 ticks through H-m, rounding up from -1.
    k = B - m + 1
    grid = tuple((i * (H-m+1) + k-1) // k - 1 for i in range(1, k+1)) + (14, 15)
    U = baseline(H, m, D)
    print(f"rounded grid={grid} U={U}")
    print("y | sum(all triples) sum(first half) | W_pi W_uniform | "
          "0.9*W_pi 0.9*W_uniform")
    for y in dict.fromkeys(chosen + [grid, U]):
        assert y in feasible
        print(y, "|", *totals[y], "|", *costs[y], "|",
              *(F(9, 10) * c for c in costs[y]))
    optimum = chosen[0]
    tv, w, tj, worst = audit(H, m, D, B, range(10),
                             lambda label, x: optimum if label < 9 else x)
    assert set(tv.values()) == {F(1, 10)}
    assert tj == [F(9*B + j, 10) for j in range(m+1)]
    mixed_wait = sum(F(sum(w[x] for x in group), 20*m*len(group))
                     for group in (triples, early))
    assert mixed_wait == costs[optimum][0] * F(9, 10)
    print(f"minimum idle: active TV=1/10 on {len(tv)} inputs, "
          f"max wait={worst}, W_pi={mixed_wait}")
    print("T_0..T_3:", *tj)
    print()


def tv_counts(idle, active):
    """Integer counts, same number of equiprobable labels under both inputs."""
    assert idle.total() == active.total()
    return F(sum(abs(idle[y] - active[y]) for y in idle.keys() | active.keys()),
             2 * idle.total())


def audit(H, m, D, B, labels, output, causal=True, exact_cap=False):
    """Audit the final calendars, each served by FIFO, for every input and label."""
    xs = inputs(H, m)
    records, distances, waits = {}, {}, {}
    sends, worst_wait = Counter(), 0
    for x in xs:
        rows, waits[x] = [], 0
        for i, label in enumerate(labels):
            y = output(label, x)
            assert tuple(sorted(set(y))) == y and all(0 <= t < H for t in y)
            assert len(y) <= B and (not exact_cap or len(y) == B)
            if causal and x:
                # Delete the last arrival. Iterating this comparison gives
                # every common input prefix, with the random label fixed.
                old = records[x[:-1]][i]
                assert y[:bisect_left(y, x[-1])] == old[:bisect_left(old, x[-1])]
            starts = fifo(y, x, D)
            assert starts is not None, (label, x, y)
            worst_wait = max(worst_wait, max((s-a for a, s in zip(x, starts)), default=0))
            waits[x] += total_wait(x, starts)
            sends[len(x)] += len(y)
            rows.append(y)
        records[x] = rows
        if not x:
            idle = Counter(rows)
        else:
            distances[x] = tv_counts(idle, Counter(rows))
    tj = [F(sends[j], len(labels) * comb(H, j)) for j in range(m + 1)]
    return distances, waits, tj, worst_wait


def deadline_switch(y, x, H, D):
    """Theorem 1. Start work-conserving FIFO at the first missed tick deadline."""
    used = []
    switched, head = False, 0
    for t in range(H):
        pending = head < len(x) and x[head] <= t
        if pending and t == min(H - 1, x[head] + D) and t not in y:
            switched = True
        if (pending if switched else t in y):
            used.append(t)
            head += int(pending)
    assert head == len(x)
    return tuple(used)


def threshold_examples():
    print("[one tick below B0] all inputs, service, cap, causal prefixes, exact TV")
    for H, m, D in [(32, 2, 8), (18, 3, 4), (10, 3, 4)]:
        n, h = divmod(H, m + D)
        U = baseline(H, m, D)
        B = len(U) - 1
        assert n >= 1 and h >= m and B == (n+1)*m-1
        for causal in (False, True):
            candidates = U[:-m] if causal else U
            draws = [tuple(s for s in U if s != t) for t in candidates]

            def output(y, x):
                if causal:
                    return deadline_switch(y, x, H, D)
                return y if fifo(y, x, D) is not None else x

            tv, _, _, _ = audit(H, m, D, B, draws, output, causal)
            target = F(1, n if causal else n + 1)
            for x, v in tv.items():
                failures = sum(fifo(y, x, D) is None for y in draws)
                assert v == F(failures, len(draws))
            bursts = [tuple(b[:m]) for b in blocks(H, m, D)]
            assert max(tv.values()) == target
            assert all(tv[x] == target for x in bursts[:target.denominator])
            print(f"H={H} m={m} D={D} n={n} h={h} B={B} "
                  f"{'causal' if causal else 'offline'} inputs={1+len(tv)} "
                  f"deletions={len(draws)} maxTV={max(tv.values())} "
                  f"accuracy={(1+max(tv.values()))/2}")
    print()


# paper.tex, timer in the introduction. supplement.tex, Section I (LSB first).
T = (4, 8, 12, 17, 21, 25, 30, 31)
WORDS = tuple(tuple(t for t in range(32) if (int(w, 16) >> t) & 1)
              for w in ("C2211084", "C1084448", "C2210888", "C2222108", "C2221110",
                        "C2222110", "C4222110", "C4422110", "C4442110", "C4444420"))
FIRST = tuple(map(int, "9990359105" "5124811078" "1168811285"))


def fill(x, previous=(), begin=0):
    """Use arrivals, then fill every remaining slot once the quota binds."""
    ticks = list(previous)
    for t in range(begin, 32):
        # A switched word can already have used six ticks before two arrivals.
        assert 0 <= 8 - len(ticks) <= 32 - t
        if t in x or 32 - t == 8 - len(ticks):
            ticks.append(t)
    assert len(ticks) == 8 and set(x) <= set(ticks)
    return tuple(ticks)


def supplementary(label, x):
    y = WORDS[label]
    if not x:
        return y
    a = x[0]
    if a < 30 and label == FIRST[a]:
        return fill(x, y[:bisect_left(y, a)], a)
    if len(x) == 2 and a in (5, 9, 10):
        b = x[1]
        if ((label == 8 and b <= 17 and (a != 5 or b >= 14))
                or (label == 7 and 18 <= b <= 21)
                or (label == 6 and 22 <= b <= 25)):
            assert y[:bisect_left(y, b)] == WORDS[5][:bisect_left(WORDS[5], b)]
            return WORDS[5]
    return y


def comparison():
    print("[H=32 m=2 D=8 B=8] 529 inputs x 10 labels per policy, "
          "including silence. FIFO service, cap and prefixes checked.")
    assert T == WORDS[4] and len(FIRST) == 30
    policies = [
        ("minimum idle", lambda label, x: T if label < 9 else x, 32),
        ("padded control", lambda label, x: T if label < 9 else fill(x), 24),
        ("Supplement I", supplementary, 30),
    ]
    pair_totals = []
    for name, rule, cutoff in policies:
        tv, w, tj, worst = audit(32, 2, 8, 8, range(10), rule, exact_cap=(cutoff < 32))
        assert all(v == (F(1, 10) if x[0] < cutoff else 0) for x, v in tv.items())
        pairs = {x: c for x, c in w.items() if len(x) == 2}
        pair_totals.append(pairs)
        denominator = 10 * 2 * len(pairs)
        numerator = sum(pairs.values())
        print(name, "| T_0..T_2:", *tj, "| max wait:", worst)
        print("  active TV counts:", " ".join(f"{d}={n}" for d, n in sorted(Counter(tv.values()).items())),
              f"| maxTV={max(tv.values())} accuracy={(1+max(tv.values()))/2}")
        print(f"  W={numerator}/{denominator}={F(numerator,denominator)}")
    simple, padded, adaptive = pair_totals
    assert simple == padded
    assert sum(simple.values()) == 9 * 1872 and sum(adaptive.values()) == 15882
    assert denominator == 9920
    diff = [padded[x] - adaptive[x] for x in padded]
    delta = F(sum(diff), denominator)
    print(f"control minus Supplement I: {delta} slots/report, "
          f"{100 * delta} ms/report at 100 ms/slot")
    print("Supplement I vs control (expected pair waits):",
          f"better={sum(d > 0 for d in diff)} worse={sum(d < 0 for d in diff)} "
          f"unchanged={diff.count(0)}")
    print()


def composition():
    print("[independent minimum-idle windows] preselected nonempty sequence "
          "vs all idle, equal priors")
    with localcontext() as ctx:
        ctx.prec = 40
        for k in (1, 5, 10, 20):
            tv = 1 - F(9, 10)**k
            accuracy = (1 + tv)/2
            percent = Decimal(100 * accuracy.numerator) / accuracy.denominator
            print(f"k={k} TV={tv} accuracy={accuracy} ({percent:.6f}%)")
        # Show decimal approximations only here. Certify the root by rationals.
        common = Decimal("0.9") ** Decimal("0.1")
        print(f"k=10 accuracy<=55%: delta<=1-(9/10)^(1/10) ~ {1-common:.12f}, "
              f"min T_0=8*(9/10)^(1/10) ~ {8*common:.12f}")
        lo = int(common * 10**15)
        assert F(lo, 10**15)**10 < F(9, 10) < F(lo+1, 10**15)**10
        print(f"common mass at equality in ({lo}/10^15, {lo+1}/10^15)")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run without -O so all checks are active.")
    threshold_examples()
    search_three()
    comparison()
    composition()
    print("All checks passed.")
