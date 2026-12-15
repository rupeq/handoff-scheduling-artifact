"""Reconstruct Supplement III's releases and padding from the specified seeds."""
import hashlib
from math import erf, sqrt
import numpy as np

if __name__ == "__main__":
    import sys
    from pathlib import Path
    if not __debug__:
        raise SystemExit("Enable assertions by removing -O or -OO")
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import CASES, PAIRS, REFERENCE, compare


def check(out):
    incoming = np.array([[128.0*(t in x) for x in CASES] for t in range(32)])
    late = np.array([b >= 30 for a, b in PAIRS])
    assert 128*late.sum() == 7808
    stream = hashlib.sha256()
    batches, totals = [], []
    for k, sigma in enumerate((32, 64, 128)):
        counts = np.zeros(7, dtype="i8")
        for j in range(8):
            seed = 1212000 + 100*k + j
            rng = np.random.RandomState(seed)
            q = np.zeros((16, 529))
            both = np.empty((2, 16, 529, 32), dtype="<f8")
            for t, inc in enumerate(incoming):
                q += inc
                y = np.clip(q + rng.normal(0, sigma, q.shape), 0, 128)
                both[0, :, :, t] = y
                both[1, :, :, t] = np.maximum(0, y-q)
                q = np.maximum(0, q-y)
            raw = both.tobytes()
            stream.update(raw)
            y, pad = both[:, :, 33:, :]
            useful = y - pad
            assert np.max(np.abs(256-useful.sum(-1)-q[:, 33:])) < 1e-8
            clear = useful.sum(-1) >= 256-1e-8
            positive = (y > 0).cumsum(-1)
            w = clear & (positive[:, :, -1] > 8) & (y.sum(-1) <= 1024)
            one = w & ((y >= 1).sum(-1) > 8)
            ninth = (positive >= 9).argmax(-1)
            complete = (useful.cumsum(-1) >= 256-1e-8).argmax(-1)
            after = w & (ninth > complete)
            row = [w.size, clear.sum(), w.sum(), one.sum(), after.sum(),
                   (~clear & late).sum(), (~clear & ~late).sum()]
            batches.append([sigma, j, seed, hashlib.sha256(raw).hexdigest(), *row])
            counts += row
        lower = 0.5*erf(128/sigma/sqrt(2))
        assert lower > 0.34 and counts[0] == 63488
        assert counts[0] == counts[1]+counts[5]+counts[6]
        totals.append([sigma, *counts, lower])
    compare(out, "batches_by", batches)
    compare(out, "direct_by", totals, approx=("tv_event",), tol=1e-14)
    digest = stream.hexdigest() + "  replay.bin\n"
    assert digest == (REFERENCE / "stream.sha256").read_text(encoding="ascii")
    print("NetShaper model stream SHA-256", stream.hexdigest())
    print("Release + padding: 24 seed blocks match SHA-256, incomplete at slot 31",
          [int(r[1]-r[2]) for r in totals])


if __name__ == "__main__":
    check(Path(sys.argv[1]) if len(sys.argv) > 1 else None)
