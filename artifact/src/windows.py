"""Sorted channel to anonymous counts. All boundaries are integer microseconds."""
import numpy as np

OFFSETS_MS = (0, 50, 100, 800, 1600, 2400)
WIDTH, SLOT = 3200000, 100000
COUNT_NAMES = ('events', 'windows', 'singles', 'same', 'pairs', 'overload',
               'overload_events', 'single_us', 'pair_us')
CHUNK = 150000


def reduce_bins(row):
    """Collapse within-slot flags, preserving 32 singles then 496 distinct pairs."""
    return np.concatenate([row[..., :64].reshape(*row.shape[:-1], 32, 2).sum(-1),
                           row[..., 64:].reshape(*row.shape[:-1], 496, 4).sum(-1)], axis=-1)


def channel(buf, stats, signs, matrices, bare_hist, chunk=CHUNK):
    """Compare equal event sets by their first sorted index and cardinality.

    matrices[phase,size-1,i,j] holds the transition from sign i to sign j,
    with sign codes 0,1,2 for worse, tie, better. No membership keys are saved.
    """
    raw = np.frombuffer(buf, dtype=np.int64)
    stats['back_channel'] += int(np.sum(raw[:-1]//2 > raw[1:]//2))
    raw.sort()
    bare = (raw & 1).astype(bool)
    raw //= 2
    t = raw
    stats['repeat_time'] += int(np.sum(t[:-1] == t[1:]))
    stats['integer_time'] += int(np.sum(t % 1000000 == 0))
    stats['bare_found'] += int(bare.sum())
    tags = np.full(len(t), -1, dtype='i1')
    counts = np.zeros((len(OFFSETS_MS), 9 + 2048), dtype='i8')
    spans = np.zeros(len(OFFSETS_MS), dtype='i8')
    for g, offset in enumerate(OFFSETS_MS):
        origin = offset * 1000
        spans[g] = (t[-1]-origin)//WIDTH - (t[0]-origin)//WIDTH + 1
        head = 0
        row = counts[g]
        while head < len(t):
            tail = min(head + chunk, len(t))
            if tail < len(t):
                # Include the last touched window in full, even through ties.
                edge = ((t[tail-1] - origin) // WIDTH + 1)*WIDTH + origin
                tail = int(t.searchsorted(edge))
            z = t[head:tail] - origin
            win, fine = np.divmod(z, WIDTH)
            slot, sub = np.divmod(fine, SLOT)
            bounds = np.r_[0, np.flatnonzero(win[1:] != win[:-1]) + 1, len(z)]
            n = np.diff(bounds)
            i = bounds[:-1][n == 1]
            j = bounds[:-1][n == 2]
            k = j[slot[j] != slot[j+1]]
            a, b = slot[k], slot[k+1]
            assert np.all(a < b)
            pair = a*(63-a)//2 + b-a-1
            single = slot[i]
            row[:9] += (len(z), len(n), len(i), len(j)-len(k), len(k),
                        np.count_nonzero(n > 2), n[n > 2].sum(),
                        sub[i].sum(), sub[k].sum()+sub[k+1].sum())
            row[9:73] += np.bincount(2*single + (sub[i] != 0), minlength=64)
            row[73:] += np.bincount(4*pair + 2*(sub[k] != 0) + (sub[k+1] != 0), minlength=1984)
            for s, (start, pattern) in enumerate(((i, single), (k, 32+pair))):
                idx = head + start
                current = signs[pattern]
                if g == 0:
                    tags[idx] = 3*s + current
                prev = tags[idx] - 3*s
                matched = (prev >= 0) & (prev < 3)
                code = prev[matched]*3 + current[matched]
                matrices[g, s] += np.bincount(code, minlength=9).reshape(3, 3)
                touched = bare[idx] | bare[idx+s]
                bare_hist[g] += np.bincount(pattern[touched], minlength=528)
            head = tail
    ev, nw, ones, same, pairs, other, oe = counts[:, :7].T
    assert np.all(ev == len(t)) and np.all(ev == ones + 2*(pairs+same) + oe)
    assert np.all(nw == ones + same + pairs + other) and np.all(oe >= 3*other)
    assert np.all(ones == counts[:, 9:73].sum(1)) and np.all(pairs == counts[:, 73:].sum(1))
    assert np.all(spans >= nw)
    return counts, spans
