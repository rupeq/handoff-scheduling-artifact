"""Finite integer path counts for Table III, evaluated at the published rates."""
from collections import defaultdict
from fractions import Fraction as Q
from math import comb, lcm

from common import CASES, CONFIG, compare, write


def rates(kind, mode):
    if mode == "refit" and kind == "dps":
        gamma = Q(CONFIG["dps_refit_gamma"])
        p = Q(37, 10) / (15 + gamma)
        return [p, gamma*p]
    key = kind + "_" + ("tv" if mode in ("stop", "free") else mode)
    return [Q(v, 10**12) for v in CONFIG[key]]


class Weights:
    def __init__(self, probs, stop):
        # All probabilities at depth t have a common denominator d**t.
        d = lcm(*(p.denominator for p in probs))
        self.mass = [d**t for t in range(33)]
        self.stop = stop
        self.word = []
        for p in list(probs) + [Q(0)] * (3-len(probs)):
            u = int(p*d)
            self.word.append([[u**s*(d-u)**(t-s) for s in range(t+1)] for t in range(33)])
        self.tail = {}
        for left in range(33):
            pmf = [comb(left, i)*w for i, w in enumerate(self.word[0][left])]
            for k in range(min(32-left, 8 if stop else 32) + 1):
                sends = [min(8, k+i) if stop else k+i for i in range(left+1)]
                mean = sum(s*w for s, w in zip(sends, pmf))
                over = sum(w for s, w in zip(sends, pmf) if s > 8)
                self.tail[left, k] = mean, over

    def evaluate(self, paths):
        w0, w1, w2 = self.word
        pos = mean = miss = over = either = mass = idle = 0
        for (t, k, fail, n1, k1, n2, k2), count in paths.items():
            # Counts determine the two word probabilities on every prefix in a group.
            p = count * w0[t-n1-n2][k-k1-k2] * w1[n1][k1] * w2[n2][k2]
            q = count * w0[t][k]
            left = 32 - t
            end = self.mass[left]
            mass += p * end
            idle += q * end
            pos += max(p-q, 0) * end
            sends, excess = self.tail[left, k]
            mean += p*sends
            miss += p*end if fail else 0
            over += p*excess
            either += p*(end if fail else excess)
        assert mass == idle == self.mass[-1]
        assert max(miss, over) <= either <= mass
        assert not self.stop or (over == 0 and either == miss)
        return tuple(v/mass for v in (pos, mean, miss, over, either))


def groups(x, queue, stop):
    # State before the next slot. A stopped path or a fully served input has
    # identical conditional suffix laws under both hypotheses, integrated above.
    # No early exclusion of paths with a late or lost report.
    paths = defaultdict(int)
    states = {(0, 0, False, 0, 0, 0, 0): 1}
    m, arrived = len(x), 0
    for t in range(33):
        here = int(t in x)
        arrived += here
        nxt = defaultdict(int)
        for (served, k, late, n1, k1, n2, k2), count in states.items():
            if t == 32 or served == m or (stop and k == 8):
                paths[t, k, late or served < m, n1, k1, n2, k2] += count
                continue
            pending = arrived - served
            col = pending if queue else here
            one, two = int(col == 1), int(col == 2)
            n1 += one
            n2 += two
            nxt[served, k, late, n1, k1, n2, k2] += count
            late = late or (pending > 0 and t > x[served]+8)
            nxt[served + int(pending > 0), k+1, late, n1, k1+one, n2, k2+two] += count
        states = nxt
        if not states:
            break
    return paths


def cdf(n, p, k):
    return sum(comb(n, i)*p**i*(1-p)**(n-i) for i in range(k+1))


def check(out):
    by_rule = {}
    misc = []
    order = [(kind, mode) for mode in ("stop", "free", "refit", "idle") for kind in ("queue", "dps")]
    for kind in ("queue", "dps"):
        for stop, modes in ((True, ("stop", "idle")), (False, ("free", "refit"))):
            models = [Weights(rates(kind, m), stop) for m in modes]
            samples = [[], []]
            for i, x in enumerate(CASES):
                paths = groups(x, kind == "queue", stop)
                for model, rows in zip(models, samples):
                    rows.append([i, *model.evaluate(paths)])
            for mode, rows in zip(modes, samples):
                idx = order.index((kind, mode))
                compare(out, f"binary{idx}_bt", rows, approx=("tv","mean_sends","miss","over","either"), tol=1e-11)
                tv = max(row[1] for row in rows[1:])
                t0 = rows[0][2]
                t2, miss, over, either = [sum(row[j] for row in rows[33:])/496 for j in range(2, 6)]
                if mode != "free":
                    assert abs(t2-7.4) < 1e-10
                if mode == "idle":
                    assert abs(t0-7.2) < 1e-10
                else:
                    assert abs(tv-0.0999999) < 1e-10
                name = kind + "_" + mode
                by_rule[kind, mode] = [name, tv, t0, t2, miss, over, either, "-"]
                if stop:
                    p0, p1 = rates(kind, mode)[:2]
                    fail = 1 - p1**2*cdf(30, p0, 6)
                    assert abs(float(fail) - rows[-1][3]) < 1e-12
                    # Disjoint intervals [0,8], [9,17]. If the first contains
                    # eight successes the stop precludes a tick in the second.
                    bad = (1-p0)**9 + (1-(1-p0)**9)*(1-p0)**9 + (1-cdf(9,p0,7))*(1-(1-p0)**9)
                    if mode == "stop":
                        assert bad > Q(1,10)
                        assert f"{100*float(bad):.2f}" == ("11.45" if kind == "queue" else "10.93")
                    misc.append([name, float(fail), float(bad)])
    write(out, "binary_checks", "rule miss_30_31 idle_infeasible_0_9", misc)
    print("Binary rules: all 8 x 529 rows verified at the supplied probabilities")
    return [by_rule[key] for key in order]
