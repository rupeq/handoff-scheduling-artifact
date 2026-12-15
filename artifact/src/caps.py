"""Section IV. Exact lower bounds, finite witnesses and early-repair costs."""
from bisect import bisect_left, bisect_right
from collections import Counter
from fractions import Fraction as Q
from itertools import combinations
from math import comb

from common import compare, printed, write
from policy import timer


def block(n, d):
    m = d // 2
    c = Q(2*n - 1 - m, n - 1)
    t = min(m, d / (1 + c))
    return max(d - t, c*t) / Q(n)


def forced(n, d):
    p = 2*n
    assert p - 16 >= max(2, d)
    return min(d / (p - f + Q(f*(f-1), 2*f-1-d)) for f in range(p-16, p+1))


def deletion(n, d):
    return 1 - Q(comb(2*n-d, 2), comb(2*n, 2))


def timer_optimum(n):
    """Minimize the finite gap cost for H=10n+2 and the last two starts fixed."""
    h, length = 10*n+2, 2*n+1
    states = {(g, g): 0 for g in range(1, 10)}
    for i in range(1, length):
        updated = {}
        left = length-i-1
        for (used, g), value in states.items():
            for nxt in range(1, 11-g):
                position = used+nxt
                # Remaining gaps are positive and adjacent sums are at most ten.
                if not left <= h-1-position <= 10*(left//2) + (10-nxt)*(left%2):
                    continue
                new = value + comb(g, 2)*(h-1+nxt)
                key = position, nxt
                if key not in updated or updated[key] > new:
                    updated[key] = new
        states = updated
    return min(cost + comb(g, 2)*h for (used, g), cost in states.items() if used == h-1)


def calendars(n, d):
    t = timer(n)
    if d == 1:
        return [t[:i]+t[i+1:] for i in range(2*n)]
    assert (n, d) in ((20, 3), (40, 3), (40, 6))
    k = 3*n // d
    schedules = []
    for j in range(k):
        c = 8 if (n-1) % k == j else 9
        ticks = []
        for i in range(n):
            v = 8 - i//6 if n == 20 else 9 - i//8
            if i % k == j:
                c = v - 1
            elif (i - 1) % k == j:
                ticks.append(10*i + c)
            else:
                ticks.extend((10*i + max(0, v-5), 10*i + min(v, c)))
        schedules.append(ticks + [10*n, 10*n+1])
    return schedules


def audit(n, d, schedules):
    """Test greedy service, coverage and actual repair on each input and phase."""
    h, cap = 10*n+2, 2*n+2-d
    deadline = [min(a+8, h-1) for a in range(h)]
    misses = [0] * comb(h, 2)
    singles = [0] * h
    total = 0
    for ticks in schedules:
        assert len(ticks) == cap and ticks == sorted(set(ticks))
        assert ticks[0] >= 0 and ticks[-2:] == [h-2, h-1]
        l = [bisect_left(ticks, a) for a in range(h)]
        r = [bisect_right(ticks, end) for end in deadline]
        for a in range(h):
            if ticks[l[a]] > deadline[a]:
                singles[a] += 1
                assert l[a]+1 <= cap and a < h-2
        for i, (a, b) in enumerate(combinations(range(h), 2)):
            s = ticks[l[a]]
            t = ticks[max(l[b], l[a]+1)]
            ok = r[a] > l[a] and r[b] > l[b] and r[b] - l[a] >= 2
            assert ok == (s <= deadline[a] and t <= deadline[b])
            if not ok:
                misses[i] += 1
                if s > deadline[a]:  # no more padding from a
                    assert l[a]+2 <= cap and a < h-2
                    s, t = a, b
                elif s < b:  # one pending
                    assert l[b]+1 <= cap and b < h-2
                    t = b
                else:  # two pending
                    assert l[b]+2 <= cap and b < h-2
                    s, t = b, b+1
            assert a <= s <= deadline[a] and b <= t <= deadline[b] and s < t
            total += s-a + t-b
    k = len(schedules)
    worst = Q(max(max(singles), max(misses)), k)
    return worst, max(singles), Counter(misses), total, Q(total, k*h*(h-1))


def check(out):
    optima = []
    for n in range(3, 41):
        optimum = timer_optimum(n)
        assert optimum == 200*n*n + 60*n - 116 + 8*(n == 3)
        ticks = timer(n)
        gaps = [b-a for a, b in zip([-1]+ticks, ticks)]
        assert gaps[-1] == 1 and sum(gaps) == 10*n+2
        assert all(g > 0 and g+k <= 10 for g, k in zip(gaps, gaps[1:]))
        assert sum(comb(g, 2)*(10*n+1+k) for g, k in zip(gaps, gaps[1:])) == optimum
        optima.append([n, 10*n+2, optimum])
    write(out, "timer_optima", "n H pair_wait_sum", optima)
    print("Timer optimum confirmed by gap dynamic programming for 3 <= n <= 40")
    grid, bounds, hist, audit_rows, figure = [], [], [], [], []
    for n in (3, 6, 10, 12, 20, 40):
        h, b0 = 10*n+2, 2*n+2
        t = timer(n)
        assert [x for x in t if x < 10] == [4, t[1]] and len(t[:-2]) == 2*n
        zero, _, _, numerator, w0 = audit(n, 0, [t])
        assert zero == 0 and numerator == 200*n*n + 60*n - 116 + 8*(n == 3)
        for delta in (Q(0), Q(1, 20), Q(1, 10)):
            # Excluding the next smaller cap also excludes all smaller caps.
            df = next(d for d in range(1, 2*n+1) if deletion(n, d) > delta) - 1
            dv = next(d for d in range(1, 2*n+1) if block(n, d) > delta) - 1
            assert 0 <= df <= dv
            lb = block(n, dv+1)
            fixed_lb = lb if df == dv else forced(n, df+1)
            assert fixed_lb > delta and lb > delta and deletion(n, df) <= delta
            if dv:
                schedules = calendars(n, dv)
                tv, smax, counts, total, w = audit(n, dv, schedules)
                k = len(schedules)
                assert tv <= delta and sum(counts.values()) == comb(h, 2)
                if dv == 1:
                    assert tv == deletion(n, 1)
                else:
                    assert smax <= 1 and max(counts) == 2 and tv == Q(2, k)
                    hist.append([h, b0-dv, k, counts[0], counts[1], counts[2]])
                audit_rows.append([h, b0-dv, k, smax, max(counts), total, k*h*(h-1), w, float(100*w)])
            else:
                tv, w = zero, w0 * (1-delta)
            grid.append([h, delta, b0-df, b0-dv])
            bounds.append([h, delta, b0-df, fixed_lb, deletion(n, df), b0-dv, lb, tv])
            if delta == Q(1, 10):
                base = b0*(1-delta)
                figure.append([h, b0, b0-dv, base, b0-dv if dv else base, 90*w0, 100*w])
    assert [r[6] for r in bounds if r[5] < 2*(r[0]//10)+2] == [
        Q(2, 15), Q(1, 9), Q(1, 15), Q(37, 280), Q(77, 1160), Q(133, 1150)]
    assert [r[3] for r in bounds if r[2] != r[5]] == [Q(33, 314), Q(93, 1504), Q(305, 2992)]
    compare(out, "table_II", grid)
    write(out, "table_II_grid", "H TV_0 TV_0.05 TV_0.10",
          [[grid[i][0], *(f"{fixed} / {flex}" for _, _, fixed, flex in grid[i:i+3])]
           for i in range(0, len(grid), 3)])
    compare(out, "flexible", hist)
    printed(out, "figure_1", figure)
    write(out, "cap_bounds", "H delta fixed LB_at_fixed_minus_1 deletion_TV flexible LB_at_flex_minus_1 witness_TV", bounds)
    write(out, "repair", "H B K max_single max_pair sum_wait reports W ms", audit_rows)
    print("Table II: 18 cap pairs, 3 phase histograms and 6 Figure 1 rows checked")
