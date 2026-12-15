"""Optional local scan. Keep identifying information and fine counts in memory."""
from collections import Counter
import numpy as np

from common import CASES, compare
from check_windows import test
from policy import ORDERS, T, U, fifo, wait
from project import features, project
from readers import clusters
from replay import matrix, evaluate, DATASETS, OFFSETS
from weighted import resample, interval, weighted
from windows import channel, reduce_bins, OFFSETS_MS


def scan(tag, path, coeff):
    stats = Counter()
    dimensions = (len(OFFSETS), 528)
    by_cluster, baseline, starts = [], [], []
    signs = (np.sign(coeff[:, 4])+1).astype("i1")
    totals = np.zeros((len(OFFSETS), 7), dtype="i8")
    shifts = np.zeros((len(OFFSETS), 2, 3, 3), dtype="i8")
    bare = np.zeros(dimensions, dtype="i8")
    for group in clusters(path, tag, stats):
        starts.append(len(baseline))
        hist = np.zeros(dimensions, dtype="i8")
        while group:
            data, _ = channel(group.popitem()[1], stats, signs, shifts, bare)
            totals += data[:, :7]
            bins = reduce_bins(data[:, 9:])
            hist += bins
            baseline.append(bins[0])
        by_cluster.append(hist)
    assert np.all(totals[:, 0] == stats["accepted"])
    assert np.all(bare <= np.sum(by_cluster, axis=0))
    assert (stats["rows"], stats["accepted"], stats["whole_accepted"]) == {
        "winter": (1055584, 1055584, 0), "casas": (189307925, 94443189, 10820)
    }[tag]
    return np.array(by_cluster), np.array(baseline), np.array(starts), totals, shifts, bare


def direct(h, coeff, scope, bare, stored):
    # Check every statistic again before coarsening. Draw whole clusters.
    counts, mean, extra, pct, losses, idle = stored
    keep = (coeff[:, 0] == 2) if scope == "P" else np.ones(528, dtype=bool)
    freq = h * keep
    size, tick, _, full, d = coeff[:, :5].T
    triples = freq @ coeff[:, [0, 1, 3]]
    order = np.array(sorted(row for row in map(tuple, triples) if row[0]))
    r, j, a = resample(order)
    lo, hi = interval(10*(9*j-a)/r)
    f = freq.sum(0)
    w, reports = f.sum(), f@size
    gain = 10*(f@d)
    harm = f[d < 0].sum()
    assert counts == [w, reports, f@tick, f@full, 8*w-reports, harm, gain]
    loss = -10*d//size
    hist = np.bincount(loss[loss > 0], weights=f[loss > 0]).astype("i8")
    assert hist.sum() == harm
    assert losses == [int(hist.cumsum().searchsorted((q*harm+99)//100))
                      for q in (50, 95, 99, 100)]
    clean = f - bare*keep
    assert np.all(clean >= 0)
    assert abs(float(mean)-10*(clean@d)/(clean@size)) < 0.0005
    return len(order), lo, hi, int(np.count_nonzero(freq@d < 0))


def check(path):
    assert OFFSETS == OFFSETS_MS
    coeff = features()
    test(coeff)
    f35 = np.array([sum(wait(c, x) for c in ORDERS) for x in CASES[1:]])
    limits, weights, coverage, clock = [], [], [], []
    for tag in DATASETS:
        data = matrix(tag)
        groups, channels, starts, totals, shifts, bare = scan(tag, path, coeff)
        coverage.append([tag, len(groups), len(channels), *totals[0]])
        assert np.array_equal(groups[:, 0], np.add.reduceat(channels, starts, axis=0))
        clock.append([tag] + [sum(n*sum(s-t >= 8 for s, t in zip(fifo(c, x), x))
                                  for n, x in zip(channels[:, 32:].sum(0), CASES[33:]))
                              for c in (U, T)])
        for i, o in enumerate(OFFSETS):
            h = groups[:, i, :]
            for size in (1, 2):
                assert project(h, coeff, size) == data[o, size], (tag, o, size)
            for scope in ("P", "V"):
                stored = evaluate(data, o, scope)
                k, lo, hi, neg = direct(h, coeff, scope, bare[i], stored)
                limits.append([tag, o, scope, k, lo, hi])
                if o == 0 and scope == "P":
                    assert neg == (9 if tag == "winter" else 0)
                    assert tag != "casas" or np.all(h[:, 32:] @ coeff[32:, 4] > 0)
        pairs = shifts[OFFSETS.index(100), 1]
        assert (pairs[0, 2]+pairs[2, 0], pairs.sum()) == {
            "winter": (1676, 3838), "casas": (7559958, 16474959)
        }[tag]
        signs, effects = weighted(tag, channels, starts, 35*coeff[:, 1]-f35)
        if tag == "casas":
            assert signs[1][2:] == [706, 351, 37]
        weights.extend(effects)
        print(tag, "six grids reconstructed, exact losses, event matching and clock sensitivity OK",
              flush=True)
    compare(None, "coverage_by", coverage)
    compare(None, "clock_by", clock)
    compare(None, "intervals", limits, approx=("lo", "hi"))
    compare(None, "weights_by", weights, approx=("D", "D_lo", "D_hi"))
    print("PASS local inputs, all projected matrices, 24 paired intervals and 35-order contrasts.")
