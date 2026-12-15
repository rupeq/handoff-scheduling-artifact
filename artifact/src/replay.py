"""Reconstruct IV and V from report-delay matrices and bounded loss tails."""
import csv
from fractions import Fraction as Q

from common import DATA, compare, printed, write

OFFSETS = (0, 50, 100, 800, 1600, 2400)
DATASETS = ("winter", "casas")
DELAYS = range(8)
THRESHOLDS = range(5, 106, 5)
WIDTH = 16
HEADER = ["offset_ms", "size"] + [
    f"{policy}_{d}" for policy in ("T", "A10") for d in DELAYS
] + ["worse"] + [f"blocks_ge_{v}" for v in THRESHOLDS]


def matrix(tag):
    with (DATA / (tag + ".csv")).open(encoding="utf-8", newline="") as stream:
        header, *rows = csv.reader(stream)
    assert header == HEADER and len(rows) == 12
    data = {}
    for row in rows:
        assert len(row) == len(header) and all(v.isdecimal() for v in row)
        offset, size, *x = map(int, row)
        assert (offset, size) not in data
        data[offset, size] = x
    assert list(data) == [(o, m) for o in OFFSETS for m in (1, 2)]
    return data


def part(values, size):
    timer, full, worse, blocks = values[:8], values[8:16], values[16], values[17:]
    reports = sum(timer)
    assert reports % size == 0 and sum(full) == 10 * reports
    windows = reports // size
    assert 0 < worse <= windows and blocks[0] == (worse + WIDTH - 1) // WIDTH
    assert blocks == sorted(blocks, reverse=True)
    lo = [max(0, b*WIDTH - WIDTH + 1) for b in blocks]
    hi = [min(worse, b*WIDTH) for b in blocks]
    lo[0] = hi[0] = worse
    total = lambda h: sum(d * count for d, count in enumerate(h))
    return (windows, reports, total(timer), total(full), windows*(8-size), worse), lo, hi


def evaluate(data, offset, scope):
    pieces = [part(data[offset, m], m) for m in ((2,) if scope == "P" else (1, 2))]
    totals, lower, upper = zip(*pieces)
    w, r, j, a, extra, harmed = map(sum, zip(*totals))
    assert extra == 8*w - r
    gain = 10*(9*j-a)
    assert gain > 0
    lo, hi = ([sum(z) for z in zip(*bounds)] for bounds in (lower, upper))
    losses = []
    for p in (50, 95, 99, 100):
        # The ascending order statistic at ceil(p*harmed/100) has this
        # descending rank. A tail must reach that rank to include the loss.
        rank = harmed - (p*harmed+99)//100 + 1
        left, right = [max(d for d, freq in zip(THRESHOLDS, v) if freq >= rank)
                       for v in (lo, hi)]
        if left != right:
            raise ValueError(f"Unresolved quantile at {offset} ms, {scope}, p={p}")
        losses.append(left)
    return ([w, r, j, a, extra, harmed, gain], Q(gain, r), Q(10*gain, extra),
            Q(100*harmed, w), losses, Q(10*gain, extra+8*w))


def check(out):
    zero, summary, offsets, detail = [], [], [], []
    for tag in DATASETS:
        data = matrix(tag)
        for o in OFFSETS:
            for scope in ("P", "V"):
                counts, mean, extra, pct, losses, idle = evaluate(data, o, scope)
                offsets.append([tag, o, scope, *counts])
                detail.append([tag, o, scope, *map(float, (mean, extra, pct, idle)), *losses])
        for scope in ("P", "V"):
            rows = [evaluate(data, o, scope) for o in OFFSETS]
            zero.append([tag, scope, *rows[0][1:4]])
            worse = [x[3] for x in rows]
            assert all(x[4] == rows[0][4] for x in rows)
            summary.append([tag, scope, *(x[1] for x in rows), min(worse), max(worse), *rows[0][4]])
            print(f"{tag} {scope} at 0 ms: {float(rows[0][1]):.6f} ms/report, "
                  f"{float(rows[0][2]):.6f} ms/extra start, {float(rows[0][3]):.4f}% worse")
    compare(out, "offsets", offsets)
    printed(out, "table_IV", zero)
    printed(out, "table_V", summary)
    write(out, "replay", "dataset offset_ms scope ms_report ms_extra pct_worse "
          "ms_extra_one_idle_per_window p50 p95 p99 max", detail)
    print("IV-V: 24 comparisons and 96 conditional order statistics checked.")
