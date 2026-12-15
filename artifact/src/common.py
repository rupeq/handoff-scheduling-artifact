"""Small CSV checks and input ordering shared by all reconstructions."""
import csv
from fractions import Fraction as Q
import itertools as it
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = ROOT / "reference"
DATA = ROOT / "data"
CONFIG = json.loads((DATA / "policies.json").read_text(encoding="utf-8"))
PAIRS = list(it.combinations(range(32), 2))
CASES = [()] + [(i,) for i in range(32)] + PAIRS


def load(name):
    with (REFERENCE / (name + ".csv")).open(encoding="utf-8", newline="") as stream:
        return list(csv.reader(stream))


def write(out, name, columns, rows):
    if out is None:
        return
    with (out / (name + ".csv")).open("x", encoding="utf-8", newline="") as stream:
        w = csv.writer(stream, lineterminator="\n")
        w.writerow(columns.split())
        w.writerows(rows)


def compare(out, name, rows, *, approx=(), tol=1e-10):
    head, *ref = load(name)
    assert len(rows) == len(ref), (name, len(rows), len(ref))
    for i, (row, old) in enumerate(zip(rows, ref), 1):
        assert len(row) == len(old) == len(head)
        for key, a, b in zip(head, row, old):
            same = abs(float(a) - float(b)) <= tol if key in approx else str(a) == b
            assert same, (name, i, key, a, b)
    write(out, name, " ".join(head), rows)


def printed(out, name, rows):
    """Apply the reference precision or bound and check every reported cell."""
    head, *ref = load(name)
    assert len(rows) == len(ref)
    display = []
    for i, (row, old) in enumerate(zip(rows, ref), 1):
        assert len(row) == len(old) == len(head)
        line = []
        for key, a, b in zip(head, row, old):
            if isinstance(a, str):
                value = a
            elif b.startswith("<"):
                assert 0 <= a < Q(b[1:]), (name, i, key, a, b)
                value = b
            elif "." in b:
                scale = 100 if b.endswith("%") else 1
                val = b.rstrip("%")
                value = f"{float(a * scale):.{len(val.split('.')[1])}f}" + ("%" if scale == 100 else "")
            elif "/" in b:
                den = int(b.split("/")[1])
                assert a == Q(b), (name, i, key, a, b)
                value = f"{int(a*den)}/{den}"
            else:
                assert a == Q(b), (name, i, key, a, b)
                value = str(int(a))
            assert value == b, (name, i, key, a, b)
            line.append(value)
        display.append(line)
    write(out, name, " ".join(head), display)
    write(out, name+"_values", " ".join(head), rows)
