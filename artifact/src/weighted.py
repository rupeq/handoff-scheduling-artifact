"""Fixed paired-report weights and cluster resampling for Supplement IV-C."""
from fractions import Fraction as Q
import numpy as np
from common import CASES


def resample(array):
    n = len(array)
    rng = np.random.Generator(np.random.PCG64(12122026))
    index = rng.integers(n, size=(10000, n))
    return array[index].sum(axis=1).T


def interval(values):
    return np.quantile(values, [0.025, 0.975], method="linear")


def weighted(tag, h, starts, diff):
    # Split the difference into isolated waits and contention solely to
    # preserve the original lexicographic cluster order in the bootstrap.
    isolated = np.array([sum(diff[a] for a in x) for x in CASES[1:]], dtype="i8")
    assert np.array_equal(isolated[:32], diff[:32])
    channels = np.column_stack((2*h[:, 32:].sum(1), h[:, :32].sum(1),
                                h[:, 32:] @ isolated[32:], h[:, 32:] @ (diff-isolated)[32:],
                                h[:, :32] @ diff[:32]))
    # Keep channels with zero pair weight for sorting. Drop only clusters
    # without any paired reports after the sort.
    groups = sorted(sorted(map(tuple, g.tolist())) for g in np.split(channels, starts[1:]))

    def totals(group):
        p = sum(r[0] for r in group)
        paired = sum(j+q for _, _, j, q, _ in group)
        combined = sum(Q(u*(j+q+v), u+s) for u, s, j, q, v in group if u)
        return p, paired, combined

    signs, rows = [], []
    for unit, gs in (("cluster", groups), ("channel", [[v] for g in groups for v in g])):
        values = [totals(g) for g in gs if any(r[0] for r in g)]
        signs.append([tag, unit, len(values), sum(a > 0 > b for _, a, b in values),
                      sum(a < 0 < b for _, a, b in values)])
        if unit == "cluster":
            n, j, v = map(sum, zip(*values))
            rr, jj, vv = resample(np.array(values, dtype=float))
            for term, num, draw in (("P", j, jj), ("Vp", v, vv), ("within", v-j, vv-jj)):
                lo, hi = interval(100*draw/(35*rr))
                rows.append([tag, term, len(values), float(100*num/(35*n)), lo, hi])
    return signs, rows
