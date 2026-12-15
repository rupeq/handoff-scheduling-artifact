"""Section V. Calendar rules, six-draw adaptation and binary rows of Table III."""
from collections import defaultdict
from fractions import Fraction as Q
import itertools as it
from math import comb

import binary
from common import CASES, PAIRS, compare, printed, write
from policy import T, U, ORDERS, fifo, wait


def fails(ticks, x):
    stream = iter(ticks)
    return any(next((t for t in stream if t >= a), 32) > min(a+8, 31) for a in x)


def timing(out, table):
    tokens = []
    used = [set() for _ in CASES]
    for slot in range(32):
        for i, x in enumerate(CASES):
            if slot in x:
                choice = next((t for t in tokens if slot <= t <= slot+8 and t not in used[i]), None)
                if choice is None:
                    choice = slot+8
                    tokens.append(choice)
                used[i].add(choice)
    assert tokens == U[:-2] + [38, 39]
    assert [sum(fails(tokens, x) for x in CASES if len(x) == j) for j in (1, 2)] == [2, 61]
    assert tokens[:-2] + [30, 31] == U
    total = lambda ticks: sum(wait(ticks, x) for x in PAIRS)
    rotations = [[s-1 for s in it.accumulate([5] + 2*rot + [1])]
                 for rot in ([4,4,5], [4,5,4], [5,4,4])]
    assert min(rotations, key=total) == T
    values = []
    for c in ORDERS:
        shared = [(a, b) for a, b in PAIRS if fifo(c, (a,))[0] < b]
        assert len(PAIRS)-len(shared) == 54
        both = Q(sum(wait(c, x) for x in shared), 2*len(shared))
        assert both == Q(57, 34)
        values.append([":".join(map(str, c)), Q(total(c), 992), both])
    write(out, "orders", "ticks W W_shared", values)
    assert sum(r[1] == Q(117, 62) for r in values) == 3
    fixed = list(range(3, 32, 4))
    bad = [x for x in CASES if fails(fixed, x)]
    assert bad == list(it.combinations(range(28, 32), 2))
    good = [x for x in PAIRS if x not in bad]
    assert [Q(sum(wait(c, x) for x in good), 2*len(good)) for c in (fixed, T)] == [Q(117,70), Q(93,49)]
    fail = Q(len(bad), len(PAIRS))
    selected = [[name, Q(acc, 50)-1, t0, t2, 0, 0, 0, w]
                for name, acc, t0, _, t2, w in table
                if name in ("min10", "padded10", "full10")]
    assert len(selected) == 3
    return [["tokens", 0, 8, 8, 0, 0, 0, Q(total(U), 992)],
            ["cyclic", 0, 8, 8, 0, 0, 0, Q(total(T), 992)],
            ["updates", 0, 8, 8, 0, 0, 0, sum(r[1] for r in values)/35],
            *selected,
            ["fixed_rate", 0, 8, 8, fail, 0, fail, "-"]]


def ned(x):
    # Multiplicity and total waiting on a prefix. Keep drawing nominal
    # calendar bits after repair so every six-subset has weight one.
    dp = {(0, 0, 0, False): (1, 0)}
    for t in range(32):
        nxt = defaultdict(lambda: (0, 0))
        for (used, sent, served, repair), (count, cost) in dp.items():
            ready = served < len(x) and x[served] <= t
            for tick in ((0, 1) if t < 30 else (1,)):
                chosen = used + (tick if t < 30 else 0)
                if chosen > 6 or chosen + max(29-t, 0) < 6:
                    continue
                switch = repair or (ready and not tick and t == x[served]+8)
                send = ready if switch else tick
                real = send and ready
                delay = t-x[served] if real else 0
                assert 0 <= delay <= 8 and sent+send <= 8
                key = chosen, sent+send, served+real, switch
                a, b = nxt[key]
                nxt[key] = a+count, b+cost+count*delay
        dp = nxt
    draws = misses = tx = waits = 0
    for (used, sent, served, repair), (count, cost) in dp.items():
        assert used == 6 and served == len(x)
        draws += count
        misses += count * repair
        tx += count*sent
        waits += cost
    assert draws == comb(30, 6)
    # Independent coverage computation by two-interval matching.
    intervals = [set(range(a, min(a+9, 32))) for a in x]
    empty = lambda c: 0 if c & {30,31} else comb(30-len(c), 6)
    unmatched = sum(map(empty, intervals))
    if len(x) == 2:
        i, j = intervals
        union = i | j
        unmatched -= empty(union)
        # One shared opportunity is the only other obstruction.
        if not union & {30,31}:
            unmatched += len(i & j) * comb(30-len(union), 5)
    assert misses == unmatched
    return [len(x), *x, *([""]*(2-len(x))), draws, misses, unmatched, Q(misses, draws), tx, waits]


def check(out, table):
    rows = timing(out, table)
    results = [ned(x) for x in CASES]
    compare(out, "ned_bi", results)
    tv = max(row[6] for row in results)
    assert tv == Q(193800, comb(30,6))
    t2 = Q(sum(row[7] for row in results[33:]), 496*comb(30,6))
    rows += binary.check(out)
    rows.append(["ned", tv, 8, t2, 0, 0, 0, "-"])
    printed(out, "table_III", rows)
    print(f"Table III: {len(rows)} rules checked, NED max TV {tv}, T2 {float(t2):.9f}")
