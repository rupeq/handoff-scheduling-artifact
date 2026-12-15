"""Transform cluster frequencies in memory. Emit only pooled dataset summaries."""
import numpy as np

from common import CASES
from policy import T, U, fifo, full
from replay import DELAYS, THRESHOLDS, WIDTH


def features():
    table = []
    for x in CASES[1:]:
        def waits(starts):
            return [s - t for s, t in zip(starts, x, strict=True)]
        timer = waits(fifo(T, x))
        delay = [v for i in range(10) for v in waits(full(x, i)[1])]
        assert all(v in DELAYS for v in timer + delay)
        j, a = sum(timer), sum(delay)
        loss = 10*(a-9*j)//len(x)
        assert loss <= max(THRESHOLDS) and loss % 5 == 0
        table.append([len(x), j, sum(waits(fifo(U, x))), a, 9*j-a,
                      *(timer.count(d) for d in DELAYS), *(delay.count(d) for d in DELAYS),
                      int(loss > 0), *(int(loss >= v) for v in THRESHOLDS)])
    return np.array(table, dtype="i8")


def project(h, coeff, size):
    """For each size the first 17 output cells are exact, the rest are bounds."""
    valid = coeff[:, 0] == size
    by_cluster = h[:, valid] @ coeff[valid, 5:]
    pooled = by_cluster.sum(0)
    # This empirical check covers positive exact cells and is not a privacy guarantee.
    support = np.count_nonzero(by_cluster, axis=0)
    assert np.all(support[:17][pooled[:17] > 0] >= 15)
    assert pooled[16] == pooled[17]
    pooled[17:] = (pooled[17:] + WIDTH - 1) // WIDTH
    return pooled.tolist()
