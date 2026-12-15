"""Boundary, repeat, overload, carry, matching and precision tests on synthetic data."""
from collections import Counter, defaultdict
import numpy as np
from common import CASES
PATTERNS = CASES[1:]
from windows import WIDTH, SLOT, OFFSETS_MS, channel, reduce_bins


def test(mat):
    stamps = [0, 0, 1, 49999, 50000, 99999, 100000, 199999, WIDTH-1, WIDTH,
              WIDTH+1, 2*WIDTH, 2*WIDTH+SLOT, 3*WIDTH+SLOT, 5*WIDTH, 5*WIDTH]
    rng = np.random.default_rng(433)
    stamps += list(map(int, rng.integers(6*WIDTH, 4000*WIDTH, size=5300)))
    stamps.sort()
    bare = [i % 7 == 0 for i in range(len(stamps))]
    data = np.array([2*(t+100*WIDTH) + b for t, b in zip(stamps, bare)][::-1], dtype='i8')
    signs = (np.sign(mat[:, 4]) + 1).astype('i1')
    n = len(OFFSETS_MS)
    test_mat = np.zeros((n, 2, 3, 3), dtype='i8')
    touched = np.zeros((n, 528), dtype='i8')
    rows, spans = channel(data, Counter(), signs, test_mat, touched, chunk=41)
    mapping = {x:i for i, x in enumerate(PATTERNS)}
    for g, offset in enumerate(OFFSETS_MS):
        groups = defaultdict(list)
        for i, t in enumerate(stamps):
            w, delta = divmod(t-1000*offset, WIDTH)
            groups[w].append((i, delta//SLOT))
        ref = {}
        h = np.zeros(528, dtype='i8')
        b = np.zeros_like(h)
        for group in groups.values():
            ids, x = zip(*group)
            if x in mapping:
                k = mapping[x]
                h[k] += 1
                b[k] += any(bare[i] for i in ids)
                ref[ids] = signs[k]
        if not g:
            base = ref
        matrix = np.zeros((2, 3, 3), dtype='i8')
        for ids in ref.keys() & base.keys():
            matrix[len(ids)-1, base[ids], ref[ids]] += 1
        assert np.array_equal(matrix, test_mat[g])
        assert np.array_equal(h, reduce_bins(rows[g, 9:])) and np.array_equal(b, touched[g])
        assert len(groups) == rows[g, 1] and spans[g] == max(groups)-min(groups)+1
    print('Synthetic boundary, matching, chunk and multiplicity tests passed.', flush=True)
