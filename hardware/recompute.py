"""Reconstruct Supplement Tables SI and SII from the timestamp export. No device access."""
import csv, gzip, json, statistics, struct, sys
from pathlib import Path
from collections import defaultdict

if not __debug__:
    raise RuntimeError('Assertions required')
base = Path(__file__).resolve().parent
sys.path.insert(0,str(base/'sender'))
import full
full.dry()
raw = base/'raw'
plan = full.plan()
assert json.loads((raw/'plan.json').read_text()) == json.loads(json.dumps(plan))
def ns(text):
    sec,nano = struct.unpack('<qq',bytes.fromhex(text))
    assert sec>0 and 0<=nano<10**9
    return sec*10**9+nano

data = defaultdict(list)
pairs = defaultdict(list)
offsets, bodies = [],set()
last_tx = last_rx = 0
with gzip.open(raw/'events.jsonl.gz','rt') as events, gzip.open(raw/'stamps.csv.gz','rt') as fh:
    marks = csv.DictReader(fh)
    for w,(pair,label,policy) in enumerate(plan):
        q = full.fifo(label,policy)
        admitted = {}
        served = []
        count = 0
        for t in range(32):
            row = json.loads(next(events))
            assert (row['window'],row['label'],row['policy'],row['slot'])==(w,label,policy,t)
            e = row['edge']
            if w==t==0:
                start=e
            assert e==start+(34*w+t)*100000000
            a = row['arrival']
            assert (a is not None)==(t in pair)
            if a:
                assert e+500<=a['release']<=a['written']<=a['r']<=a['a']<=e+199500
                admitted[t]=(e,a['r'],a['a'])
            q.admit(t,b'a'*90 if a else None)
            choice=q.decide(t)
            assert ('index' in row)==(choice is not None)
            if choice is None:
                continue
            mark=next(marks)
            assert len(bodies)==row['index']==int(mark['index'])
            bodies.add(mark['body_sha256'])
            tx,rx=ns(mark['tx_raw']),ns(mark['rx_raw'])
            assert row['tx']==tx and row['rx']==rx and last_tx<tx and last_rx<rx
            assert e+400000<=row['begin']<=tx<e+2000000
            assert tx<=row['rx_by']<e+100000000-500
            last_tx,last_rx=tx,rx
            offsets.append(tx-e-400000)
            count+=1
            src=row['src']
            assert src==choice[0]
            if src<0:
                continue
            served.append(src)
            opening,r,after=admitted[src]
            assert src<=t<=min(src+8,31)
            model=(t-src)*100000000
            data[policy].append((model,tx-opening,tx-after,tx-after-500,tx-r+500))
            pairs[pair,policy].append((model,tx-after))
        q.finish()
        assert count==8 and tuple(served)==pair
    assert next(marks,None) is None and next(events,None) is None
assert len(bodies)==len(offsets)==79360 and len(data['P'])==len(data['F'])==9920
print('9920 windows, 79360 starts, 19840 reports, 59520 fillers, all slots checked')
print('TX offsets ns (median, p95, max)',statistics.median(offsets),sorted(offsets)[75391],max(offsets))

def means(rows):
    return [statistics.mean(col)/1e6 for col in zip(*rows)]
p,f = [means(data[k]) for k in 'PF']
print('Table SI (ms)               Padded     Full     P-F')
for i,name in enumerate(['Slot model','Arrival slot opening','After admission']):
    print(f'{name:24s} {p[i]:9.3f} {f[i]:8.3f} {p[i]-f[i]:7.3f}')
print('Saving (%)',100*(p[2]-f[2])/p[2])
print('Sensitivity (ms)',p[3]-f[4],p[4]-f[3])
groups=defaultdict(list)
errors=[]
for pair in sorted({x for x,k in pairs}):
    assert all(len(pairs[pair,k])==20 for k in 'PF')
    (pm,pa),(fm,fa)=[means(pairs[pair,k]) for k in 'PF']
    groups[(pm>fm)-(pm<fm)].append(pa-fa)
    errors.append(abs((pm-fm)-(pa-fa))*1000)
print('Table SII (predicted sign, pairs, min and max in ms)')
for sign in [1,0,-1]:
    v=groups[sign]
    print(sign,len(v),f'{min(v):.4f}',f'{max(v):.4f}')
print('Absolute pair error in us (median, max)',statistics.median(errors),max(errors))
