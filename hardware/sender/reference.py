"""Review-only specification. No import of the sender or of live I/O."""
# Inputs and labels in the frozen pilots. Independent of CSV parsing or case generation.
PROBES = {0: (), 1: (0,), 32: (31,), 33: (0,1), 123: (3,4), 276: (9,10), 528: (30,31)}
UT = (('U',0,None),('T',528,None),('U',33,None),('T',0,None),('U',528,None),('T',33,None))
MF10 = (('M',0,9),('M',33,0),('F',276,8),('F',0,5),('M',33,9),('F',0,8),
        ('F',276,5),('M',0,0),('M',528,9),('F',33,9),('M',528,0),('F',528,7),
        ('M',32,9),('F',0,9),('M',123,0),('M',1,9))
MF20 = (('M',0,19),('M',33,9),('F',276,8),('F',0,10),('M',33,19),('F',0,8),
        ('F',276,5),('M',0,9),('M',528,19),('F',33,9),('M',528,9),('F',528,10),
        ('M',32,19),('F',33,19),('F',0,19),('M',1,19))
U = (8,9,18,19,28,29,30,31)
T = (4,8,12,17,21,25,30,31)
IDLE = ((2,7,12,16,21,25,30,31), (3,6,10,14,19,24,30,31),
        (3,7,11,16,21,25,30,31), (3,8,13,17,21,25,30,31), T,
        (4,8,13,17,21,25,30,31), (4,8,13,17,21,26,30,31),
        (4,8,13,17,22,26,30,31), (4,8,13,18,22,26,30,31),
        (5,10,14,18,22,26,30,31))
# Inverted first-arrival table, indexed by label, from supplement I.
START = ((3,8,17), (7,11,15,16,20,21,25,26), (12,27), (4,), (13,),
         (5,9,10,29), (22,), (18,), (14,19,23,24,28), (0,1,2,6))
RESTORE = {(a,b): (8 if b <= 17 else 7 if b <= 21 else 6)
           for a, first_b in ((5,14),(9,10),(10,11)) for b in range(first_b,26)}


def reference(p, x, label, n=10):
    """Reconstruct from the complete input AFTER the run. Return slots and branch history."""
    if p in ('U','T'):
        if label is not None:
            raise ValueError('unexpected label on deterministic policy')
        return (U if p == 'U' else T), (p,)*32
    if type(n) is not int or n not in (10,20) or type(label) is not int or not 0<=label<n:
        raise ValueError('invalid label or policy size')
    if p == 'M':
        return (x, ('real',)*32) if label == n-1 else (T, ('T',)*32)
    if p != 'F':
        raise ValueError('unknown policy')
    initial = label if label < 10 else 4
    word = IDLE[initial]
    if label < 10 and x and x[0] in START[label]:
        a = x[0]
        # Fixed past, all reports and as many latest free slots as still needed.
        occupied = {t for t in word if t < a} | set(x)
        latest = sorted(set(range(a,32))-occupied, reverse=True)[:8-len(occupied)]
        return tuple(sorted(occupied.union(latest))), (initial,)*a+('real+tail',)*(32-a)
    if RESTORE.get(x) == label:
        # The original prefixes agree. Arrival b already uses word 5.
        return IDLE[5], (initial,)*x[1]+(5,)*(32-x[1])
    return word, (initial,)*32


def expected(p, case, label, n=10):
    return reference(p, CASES[case], label, n)


def word(slots):
    return f'{sum(1 << t for t in slots):08X}'


def inputs():
    # Build all pairs independently of itertools.combinations in the source.
    out = [()] + [(i,) for i in range(32)]
    for i in range(31):
        out.extend((i,j) for j in range(i+1,32))
    assert all(out[i] == x for i,x in PROBES.items())
    return tuple(out)


CASES = inputs()


def read_block(raw, family, block):
    """Independent CSV, coverage and quota audit. Does not use generator rows or random draws."""
    import csv
    from plan import need
    need(family in ('UT','MF10','MF20') and type(block) is int and block in range(32), 'block metadata')
    rows = csv.reader(raw.decode('ascii').splitlines(), strict=True)
    need(next(rows) == 'block position fold policy challenge probe active label offset_ns'.split(),
         'block header')
    n=20 if family=='MF20' else 10
    allowed={str(i) for i in range(n)}
    pending = {(p,x,a) for x in range(1,529) for p in family[:2] for a in (0,1)}
    plan, challenges = [], []
    count = 0
    for i,(b,pos,fold,p,x,probe,a,label,offset) in enumerate(rows):
        need((b,pos,fold,offset) == (str(block),str(i),'test' if block >= 16 else 'train',
                                    str(i*34_000_000)), 'block position/fold/time')
        need(a in ('0','1') and x == str(int(x)) and probe == ('0' if a=='0' else x),
             'control/active mismatch')
        item = p,int(x),int(a)
        need(item in pending,'reused or unknown pair member')
        pending.remove(item)
        if p in ('M','F'):
            need(label in allowed,'label outside '+family+' law')
            label = int(label)
        else:
            need(label=='','label in UT')
            label = None
        plan.append((p,int(probe),label))
        challenges.append(int(x))
        count += len(reference(p,CASES[int(probe)],label,n)[0])
    need(not pending and len(plan)==2112,'incomplete challenge set')
    return tuple(plan),tuple(challenges),count
