"""Frozen HW01/HW02 pilots and one-tick sender. No I/O on import."""
from collections import deque
import csv
from hashlib import sha256
from itertools import combinations
from pathlib import Path

MS = 1_000_000
SEC = 1000 * MS
STEP = 34 * MS
SHIFT = 400_000
RESERVE = 200_000
H = 32
PILOT_SHA = '689151b12898f49893321739629aeeca80cc6ebd32eca8762097e6868a93c314'
MF_SHA = 'd5ea0067464bf0bfcb1cbdbde1ed16d31d0f22d4d629e114cd93c5b88946c9a6'
MF20_SHA = '25ffdf6c5152a94d1cca1d6fb39febfc4f50cb2dfc947aeb2f90a85bf5e4dda4'
PLAN = Path(__file__).with_name('pilot.csv')
MF = PLAN.with_name('mf.csv')
MF20 = PLAN.with_name('mf20.csv')
SLOTS = {
    'U': tuple(10*i + j for i in range(3) for j in (8, 9)) + (30, 31),
    'T': tuple(4 + 13*i//3 for i in range(7)) + (31,),
}
INPUTS = ((),) + tuple((a,) for a in range(H)) + tuple(combinations(range(H), 2))
# BJ supplement I, bit t at offset t, ten distinct label identities.
MASKS = (0xC2211084, 0xC1084448, 0xC2210888, 0xC2222108, 0xC2221110,
         0xC2222110, 0xC4222110, 0xC4422110, 0xC4442110, 0xC4444420)
FIRST = tuple(map(int, '999035910551248110781168811285'))


class Stop(RuntimeError):
    """Refuse an unsafe operation or reject a corrupt data set."""


def need(test, message):
    if not test:
        raise Stop(message)


def specification(mode):
    """Validate the exact bytes that will be logged. Never load a user-supplied plan."""
    need(mode in ('pilot', 'quiet', 'mf', 'mf20'), 'unknown experiment')
    mf = mode in ('mf','mf20')
    labels = 20 if mode=='mf20' else 10
    path, h = {'mf':(MF,MF_SHA),'mf20':(MF20,MF20_SHA)}.get(mode,(PLAN,PILOT_SHA))
    raw = path.read_bytes()
    need(sha256(raw).hexdigest() == h, 'wrong fixed plan hash')
    rows = []
    for pos, r in enumerate(csv.DictReader(raw.decode('ascii').splitlines())):
        case = int(r['probe'])
        need(0 <= case < len(INPUTS) and int(r['position']) == pos and
             int(r['active']) == int(case > 0), 'pilot schema')
        if mf:
            label = int(r['label'])
            # HW02 absolute synthetic origin is a fixture, only the spacing is reused.
            need(0 <= label < labels and r['policy'] in ('M','F') and
                 int(r['start_ns']) == 100*SEC+pos*STEP, 'HW02 plan')
        else:
            label = None
            need(int(r['offset_ns']) == pos*STEP and r['block'] == '0' and
                 r['fold'] == 'pilot' and r['policy'] in SLOTS, 'HW01 plan')
        rows.append((r['policy'], case, label))
    if mf:
        need(len(rows) == 16 and rows[0] == ('M', 0, labels-1), 'missing silent control')
    else:
        need(sorted(rows) == sorted((p, x, None) for p in SLOTS for x in (0,33,528)),
             'pilot balance')
    return path.name, raw, h, (() if mode == 'quiet' else tuple(rows)), {
        'pilot':48, 'quiet':0, 'mf':94, 'mf20':94}[mode]


class Fifo:
    """No case, future arrival, finished word or feedback supplied to the sender."""
    def __init__(self, policy, label=None, labels=10):
        need(labels in (10, 20) and type(labels) is int, 'label count')
        need((policy in SLOTS and label is None) or
             (policy in ('M','F') and type(label) is int and 0 <= label < labels),
             'policy/label')
        self.p, self.label = policy, label
        self.branch = policy
        if policy == 'M':
            self.branch = 'real' if label == labels-1 else 'T'
        elif policy == 'F':
            self.branch = label if label < 10 else 4
        self.pending = deque()
        self.t = self.n = self.used = 0
        self.first = None
        self.offered = False

    def admit(self, slot, current):
        need(not self.offered and slot == self.t < H, 'slot order')
        self.offered = True
        self.t += 1
        if current is None:
            return
        self.n += 1
        need(self.n <= 2 and len(current) == 90, 'arrival contract')
        self.pending.append((slot, current))
        if self.p != 'F' or self.label >= 10:
            return
        if self.n == 1:
            self.first = slot
            if slot < 30 and self.label == FIRST[slot]:
                self.branch = 'real+tail'
        elif self.first in (5,9,10):
            # The change takes effect BEFORE deciding b. Label 5 stays immediate.
            if ((self.label == 8 and (self.first != 5 or slot >= 14) and slot <= 17)
                or (self.label == 7 and 18 <= slot <= 21)
                or (self.label == 6 and 22 <= slot <= 25)):
                self.branch = 5

    def decide(self, slot):
        need(self.offered and self.t == slot+1, 'arrival gate')
        self.offered = False
        if self.branch == 'real':
            tick = bool(self.pending)
        elif self.branch == 'real+tail':
            tick = bool(self.pending) or 8-self.used == H-slot
        elif type(self.branch) is int:
            tick = bool(MASKS[self.branch] & (1 << slot))
        else:
            tick = slot in SLOTS[self.branch]
        if self.pending:
            deadline = min(self.pending[0][0]+8, H-1)
            need(deadline >= slot and (deadline != slot or tick), 'unserved deadline')
        if not tick:
            return None
        self.used += 1
        need(self.used <= 8, 'frame cap')
        return self.pending.popleft() if self.pending else (-1, None)

    def finish(self):
        need(self.t == H and not self.offered and not self.pending and
             self.used == (self.n if self.branch == 'real' else 8), 'incomplete word')


def source_stream(arrivals, random_bytes):
    """In-process synthetic source. Caller advances only after the actual slot edge."""
    for slot in range(H):
        yield random_bytes(90) if slot in arrivals else None
