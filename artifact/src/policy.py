"""Slot execution of Supplement I with an independent FIFO check on final words."""
from collections import Counter
import itertools as it
from fractions import Fraction as Q
from common import CASES, CONFIG, compare, printed, write

WORDS = [int(s, 16) for s in CONFIG["words"]]
FIRST = list(map(int, CONFIG["first"]))


def timer(n):
    return [4 + (i * (5*n - 2)) // n for i in range(2*n + 1)] + [10*n + 1]


T = timer(3)
U = [8, 9, 18, 19, 28, 29, 30, 31]
ORDERS = [[s - 1 for s in it.accumulate(4 + (i in pos) for i in range(7))] + [31]
          for pos in it.combinations(range(7), 3)]


def fifo(ticks, x):
    stream = iter(ticks)
    return tuple(next(t for t in stream if t >= a) for a in x)


def wait(ticks, x):
    return sum(fifo(ticks, x)) - sum(x)


def full(x, label):
    plan = WORDS[label if label < 10 else 4]
    arrived, served = [], []
    y = 0
    immediate = switched = False
    for t in range(32):
        here = t in x
        if here:
            arrived.append(t)
            if len(arrived) == 1:
                immediate = t < 30 and label == FIRST[t]
            elif arrived[0] in (5, 9, 10):
                a = arrived[0]
                if ((label == 8 and t <= 17 and (a != 5 or t >= 14))
                        or (label == 7 and 18 <= t <= 21)
                        or (label == 6 and 22 <= t <= 25)):
                    assert not immediate and (y ^ WORDS[5]) & ((1 << t) - 1) == 0
                    plan = WORDS[5]
                    switched = True
        if immediate:
            send = here or 32 - t == 8 - y.bit_count()
        else:
            send = (plan >> t) & 1
        if send:
            y |= 1 << t
            if len(served) < len(arrived):
                served.append(t)
    ticks = [t for t in range(32) if (y >> t) & 1]
    assert len(ticks) == 8 and len(served) == len(x)
    assert tuple(served) == fifo(ticks, x)
    assert all(a <= s <= min(a+8, 31) for a, s in zip(x, served))
    if immediate:
        assert tuple(served) == x
        # The immediate branch keeps the idle prefix and puts any spare
        # dummies in the last unoccupied slots. Check this offline as well.
        prefix = WORDS[label] & ((1 << x[0]) - 1)
        expected = prefix | sum(1 << a for a in x)
        for t in range(31, x[0]-1, -1):
            if expected.bit_count() == 8:
                break
            expected |= 1 << t
        assert y == expected
    else:
        assert y == plan
    return y, tuple(served), switched


def distance(z, y):
    p, q = Counter(z), Counter(y)
    assert len(z) == len(y)
    l1 = sum(abs(p[w] - q[w]) for w in p.keys() | q.keys())
    assert l1 == 2 * sum((p - q).values())
    return Q(l1, 2 * len(y))


def padded(out):
    """Nine copies of T and one immediate branch filled from the right."""
    law, rows, counts = {}, [], Counter()
    common = sum(1 << t for t in T)
    for i, x in enumerate(CASES):
        y = sum(1 << a for a in x)
        for t in reversed(range(32)):
            if y.bit_count() == 8:
                break
            y |= 1 << t
        assert y.bit_count() == 8
        if x:
            assert (law[x[:-1]][-1] ^ y) & ((1 << x[-1])-1) == 0
        ticks = [t for t in range(32) if y >> t & 1]
        assert fifo(ticks, x) == x
        law[x] = [common]*9 + [y]
        tv = distance(law[()], law[x])
        assert tv == Q(bool(x and x[0] < 24), 10)
        if x:
            counts[tv] += 1
        rows.append([i, f"{y:08X}", tv, 9*wait(T, x)+wait(ticks, x)])
    assert counts == {0: 36, Q(1, 10): 492}
    write(out, "padded", "case filled_word TV wait_sum", rows)
    w = Q(sum(r[-1] for r in rows[33:]), 10*992)
    return ["padded10", 50*(1+max(counts)), 8, 8, 8, w]


def check(out):
    assert T == [4, 8, 12, 17, 21, 25, 30, 31] and len(ORDERS) == 35 and T in ORDERS
    assert len(FIRST) == 30 and len(set(WORDS)) == len(WORDS) == 10
    assert len(set(CASES)) == 529
    assert full((9, 10), 8) == (WORDS[5], (13, 17), True)
    assert full((9, 10), 5) == (0xF0000710, (9, 10), False)
    costs = []
    for i, x in enumerate(CASES):
        for ticks in [T, U, *ORDERS]:
            assert len(set(ticks)) == 8 and ticks == sorted(ticks)
            assert all(a <= t <= min(a+8, 31) for a, t in zip(x, fifo(ticks, x)))
        costs.append([i, wait(T, x), wait(U, x), sum(wait(c, x) for c in ORDERS)])
    assert sum(t > u for _, t, u, _ in costs[33:]) == 112
    wt = Q(sum(r[1] for r in costs[33:]), 992)
    assert wt == Q(117, 62) and Q(sum(r[2] for r in costs[33:]), 992) == Q(108, 31)
    table = [["timer", 50, 8, 8, 8, wt]]
    detail, runs, changes, minimum, adaptive = [], [], [], [], []
    summary = []
    for n in (10, 20):
        laws = {}
        peak = count = pair_sum = 0
        tvs = []
        for i, x in enumerate(CASES):
            ys, total = [], 0
            for label in range(n):
                y, served, switched = full(x, label)
                if x:
                    before = laws[x[:-1]][label]
                    assert (before ^ y) & ((1 << x[-1]) - 1) == 0
                    if switched:
                        assert before != y
                        changes.append([n, *x, label, f"{before:08X}", f"{y:08X}"])
                if label >= 10:
                    assert y == WORDS[4]
                peak = max([peak] + [t-a for t, a in zip(served, x)])
                count += switched
                total += sum(served) - sum(x)
                ys.append(y)
                runs.append([n, i, label, f"{y:08X}", *served, *([""] * (2-len(x)))])
            laws[x] = ys
            tv = distance(laws[()], ys)
            assert tv == Q(int(any(a < 30 for a in x)), n)
            tvs.append(tv)
            t = costs[i][1]
            min_wait = (n-1)*t
            costs[i] += [total, min_wait]
            if len(x) == 2:
                pair_sum += total
            detail.append([n, i, *x, *([""] * (2-len(x))), tv, total, min_wait])
            common = sum(1 << s for s in T)
            assert distance([common]*(n-1)+[0], [common]*(n-1)+[sum(1 << s for s in x)]) == Q(bool(x), n)
        assert count == 43 and peak == 7 and tvs.count(0) == 4
        assert pair_sum == {10: 15882, 20: 34602}[n]
        if n == 10:
            assert not set.intersection(*(set(laws[(a,)]) for a in range(32)))
            changed = [j for j in range(10) if laws[()][j] != laws[9, 10][j]]
            assert changed == [5, 8]
            joint = distance(list(zip(laws[()], laws[()])), list(zip(laws[()], laws[9, 10])))
            assert joint == Q(1, 5)
        summary.append([n, len(laws), sum(map(len, laws.values())), count, peak, tvs.count(0),
                        sum(v > 0 for v in tvs), max(tvs), pair_sum, 992*n])
        accuracy = 50 * (1 + max(tvs))
        w = Q(pair_sum, 992*n)
        adaptive.append([f"full{n}", accuracy, 8, 8, 8, w])
        minimum.append([f"min{n}", accuracy, *(Q(8*(n-1)+j, n) for j in range(3)), wt*(n-1)/n])
        print(f"Full {n}: {529*n} runs, {count} switches at b, max wait {peak}, "
              f"max TV {max(tvs)}, pair sum {pair_sum}, W {w} = {float(w):.10f}")
    split = Counter((r[4] > r[5]) - (r[4] < r[5]) for r in costs[33:])
    assert (split[-1], split[1], split[0]) == (235, 213, 48)
    for x, expected in [((4, 8), (0, 20)), ((5, 9), (54, 46))]:
        r = costs[CASES.index(x)]
        assert (r[5], r[4]) == expected
    compare(out, "full_cap", summary)
    compare(out, "pair_changes", [[split[-1], split[1], split[0], joint]])
    compare(out, "policy_by", costs)
    write(out, "realizations", "N case label word start1 start2", runs)
    write(out, "full_inputs", "N case a b TV full_wait_sum min_wait_sum", detail)
    write(out, "switches", "N a b label prior_word new_word", changes)
    control = padded(out)
    assert control[-1] == minimum[0][-1] and control[-1]-adaptive[0][-1] == Q(483, 4960)
    table += minimum[::-1] + [control] + adaptive[::-1]
    printed(out, "table_I", table)
    print("Table I: six rows including the padded control, all 529 cases checked")
    return costs, table
