"""HW14. Pure device evidence checks. No devices, shell commands or live imports on use."""
import hashlib
import json
import re
from guard import COUNTERS, clean_mq, tagged
from plan import need, Stop

LIVE = 'HW14-IGB'
MOCK = 'HW14-FIXTURE'
FILES = ('start_device','stop_device')
HW = [[0,1,0],[0,0,1]]
MAX = 2**64-1
DIRECTIONS = ('tx','rx')
QUEUES = range(4)
TOTALS = {r+'_'+k for r in DIRECTIONS for k in ('packets','bytes')}
RINGS = {f'{r}_queue_{q}_{k}' for r in DIRECTIONS for q in QUEUES for k in ('packets','bytes')}
ERRORS = {'rx_errors','tx_errors','rx_missed_errors','tx_timeout_count'}
# These are ancillary observations only. Every other unknown change is rejected.
AUX = {'rx_csum_offload_good', 'rx_csum_offload_good_packets'}
KEYS = set(COUNTERS) | {'carrier_changes'}
WIDTH = 190


def digest(obj):
    """Same bytes as Store.save, so sha256sum of the retained file matches."""
    raw = json.dumps(obj, sort_keys=True, indent=2, allow_nan=False)+'\n'
    return hashlib.sha256(raw.encode()).hexdigest()


def recorded(raw,decode):
    need(type(raw) is bytes and 0<len(raw)<=2**21,'snapshot size')
    obj=decode(raw)
    need(hashlib.sha256(raw).hexdigest()==digest(obj),'noncanonical device snapshot')
    return obj


def required(s):
    if s['origin']=='OPERATOR':
        need(s.get('device_log')==LIVE, 'HW14 device evidence required')
        return True
    if 'device_log' in s:
        need(s['origin']=='SYNTHETIC' and s['device_log']==MOCK, 'wrong device evidence origin')
        return True
    return False


def number(n):
    return type(n) is int and 0 <= n <= MAX


def counters(text):
    """Numeric ethtool -S rows. A spelling alias must not silently overwrite an index."""
    need(type(text) is str and text.isascii() and len(text)<=262144, 'driver text')
    lines = text.strip().splitlines()
    need(lines and lines[0].strip()=='NIC statistics:', 'driver header')
    values = {}
    for line in lines[1:]:
        found = re.fullmatch(r'\s*([A-Za-z0-9_.-]+)\s*:\s*([0-9]{1,20})\s*',line)
        need(found, 'malformed driver row')
        name, raw = found.groups()
        need(name not in values, 'duplicate driver row '+name)
        if re.fullmatch(r'(?:tx|rx)_queue_[0-9]+_(?:packets|bytes)',name):
            need(name in RINGS, 'unsupported queue '+name)
        v=int(raw)
        need(number(v), 'driver uint64 '+name)
        values[name]=v
    missing=(TOTALS|RINGS|ERRORS)-values.keys()
    need(not missing, 'missing driver fields '+','.join(sorted(missing)))
    return values


def delta(a,b,tx,rx):
    need(a.keys()==b.keys(),'driver counter names changed')
    changes={k:b[k]-v for k,v in a.items()}
    for k,d in changes.items():
        need(d>=0,'driver reset '+k)
        if k in AUX:
            need(d<=rx, 'unexpected checksum count '+k)
        elif k not in TOTALS and k not in RINGS:
            need(d==0, 'unexplained driver increase '+k+' +'+str(d))
    counts={}
    for role,expected in zip(DIRECTIONS,(tx,rx)):
        n=changes[role+'_packets']
        need(n==expected, f'driver {role} packets {n} expected {expected}')
        need(changes[role+'_bytes']==WIDTH*n, 'driver bytes '+role)
        qs=[changes[f'{role}_queue_{i}_packets'] for i in QUEUES]
        need(sum(qs)==n and (role!='tx' or qs[0]==n), 'driver queue distribution '+role)
        for i,k in enumerate(qs):
            need(changes[f'{role}_queue_{i}_bytes']==WIDTH*k, f'driver bytes {role} queue {i}')
        counts[role]=qs
    return counts


SENT = re.compile(r'Sent ([0-9]+) bytes ([0-9]+) pkt \(dropped ([0-9]+), overlimits ([0-9]+) requeues ([0-9]+)\)')
BACK = re.compile(r'backlog ([0-9]+)b ([0-9]+)p requeues ([0-9]+)')
LEAF = r'(?:fq_codel|pfifo_fast|fq)'
MAP = ['0','1']+['2']*14


def normalized(line):
    return ' '.join(line.split())


def topology(text,tx,*,pre_etf=False):
    """Match the exact set of four leaves, including unused priority bands."""
    need(type(text) is str and text.isascii() and 0<len(text)<=131072, 'qdisc input')
    rows=[normalized(line) for line in text.splitlines() if line.strip()]
    headers=[r for r in rows if r.startswith('qdisc ')]
    need(len(headers)==5 and rows[0]==headers[0], 'qdisc shape')
    if tx:
        need((pre_etf and not any(h.startswith('qdisc etf ') for h in headers)) or
             (not pre_etf and tagged('\n'.join(headers))), 'ETF settings')
        root=' '.join(rows[:rows.index(headers[1])])
        maps=re.findall(r'\bmap ((?:[0-9]+ ){15}[0-9]+)(?! [0-9])(?= |$)',root)
        need(re.findall(r'\btc ([0-9]+)\b',root)==['3'] and len(maps)==1 and
             maps[0].split()==MAP and root.count('map ')==1 and
             root.count('queues:')==1 and
             re.search(r'\bqueues: ?\(0:0\) \(1:1\) \(2:3\)(?! ?\()',root),
             'mqprio mapping')
    else:
        need(clean_mq('\n'.join(headers)), 'RX mq settings')
    result={'root':headers[0]}
    for r in headers[1:]:
        m=re.fullmatch(r'qdisc (\S+) ([a-f0-9]+:) parent '+('100' if tx else '')+
                       r':([1-4])(?: .*)?',r)
        need(m and r.count('parent ')==1,'qdisc parent')
        kind,handle,n=m.groups()
        need(n not in result and ((kind=='etf' and handle!='0:') if tx and n=='1' and not pre_etf else
                 (re.fullmatch(LEAF,kind) and handle=='0:')), 'qdisc kind or duplicate parent')
        result[n]=r
    return result


def qstats(raw,config,tx):
    """Parse LC_ALL=C tc -s -d. Ignore no Sent or backlog line. Preserve other text."""
    need(type(raw) is str and raw.isascii() and len(raw)<=131072,'queue statistics text')
    groups=[]
    for line in raw.splitlines():
        row=normalized(line)
        if not row:
            continue
        if row.startswith('qdisc '):
            groups.append([])
        need(groups,'text before first qdisc')
        groups[-1].append(row)
    heads=topology(config,tx)
    tree={}
    layout=[]
    for group in groups:
        sent=[i for i,r in enumerate(group) if r.startswith('Sent')]
        back=[i for i,r in enumerate(group) if r.startswith('backlog')]
        need(len(sent)==len(back)==1 and 0<sent[0]<back[0], 'qdisc missing or duplicate totals')
        start,end=sent[0],back[0]
        u,v=SENT.fullmatch(group[start]),BACK.fullmatch(group[end])
        need(u and v, 'malformed qdisc totals')
        vals=list(map(int,u.groups()+v.groups()))
        need(all(number(z) for z in vals) and vals[4]==vals[-1], 'qdisc integers or requeues')
        n=next((k for k,h in heads.items() if h==group[0]),None)
        need(n is not None and n not in tree, 'unknown or duplicate qdisc')
        need(vals[5:7]==[0,0], 'nonempty qdisc '+n)
        # Exact pre/post equality is also enforced for any extended classifier statistics.
        tree[n]=(vals[:5],group[start+1:end]+group[end+1:])
        layout.extend(group[:start])
    need(set(tree)==set(heads) and layout==[normalized(r) for r in config.splitlines() if r.strip()],
         'qdisc tree differs from configuration')
    if tx:
        for key,(totals,_) in tree.items():
            need(not any(totals[2:]), f'TX qdisc {key} drops/overlimits/requeues {totals[2:]}')
    return tree


def qdelta(first,last,tx):
    for k,(a,x) in first.items():
        b,y=last[k]
        goal=tx if k in ('root','1') else 0
        diff=[u-v for u,v in zip(b,a,strict=True)]
        need(diff==[WIDTH*goal,goal,0,0,0],f'qdisc {k} deltas {diff} expected {goal} packets')
        need(x==y,'qdisc extended statistics changed '+k)
    return last['1'][0][1]-first['1'][0][1]


def net(row):
    need(type(row) is dict and set(row)==KEYS and all(map(number,row.values())),
         'netdev counter schema')
    return row


def idle(pair):
    """Unconfigured ports only. No ETF or capture needed to test the driver schema."""
    need(len(pair)==2,'two idle ports')
    for p in pair:
        need('idle_stats' in p and 'idle_queues' in p, 'missing idle device counters')
        counters(p['idle_stats'])
        qstats(p['idle_queues'],p['qdisc'],False)
        net(p['counters'])


def stable_setup(pair,first):
    """Neither direction may gain packets or errors while installing the new qdiscs."""
    idle(pair)
    for i,p in enumerate(pair):
        delta(counters(p['idle_stats']),first[i][0],0,0)
    # RX egress is not reconfigured. TX qdiscs are replaced, so no difference there.
    qdelta(qstats(pair[1]['idle_queues'],pair[1]['qdisc'],False),first[1][1],0)


def decode(pair,applied,snap,first):
    need(type(snap) is list and len(snap)==len(pair)==2,'two device snapshots')
    out=[]
    prev=0
    for i,(p,d) in enumerate(zip(pair,snap,strict=True)):
        need(type(d) is dict and set(d)=={'name','pci','lo','by','hw','driver','device_stats',
                                         'queue_stats','netdev'}, 'device snapshot schema')
        need(d['name']==p['name'] and d['pci']==p['pci'] and d['driver']==p['driver_info'],
             'device snapshot identity')
        need(re.findall(r'(?m)^driver:\s*(\S+)\s*$',d['driver'])==['igb'] and
             re.findall(r'(?m)^bus-info:\s*(\S+)\s*$',d['driver'])==[p['pci']],
             'driver or PCI identity')
        need(number(d['lo']) and number(d['by']) and prev<d['lo']<d['by'], 'snapshot chronology')
        prev=d['by']
        need(d['hw']==HW[i] and all(number(h) for h in d['hw']), 'device hwtstamp readback')
        ns=net(d['netdev'])
        if first:
            # ETF setup may cycle the link. Never accept a counter reset or traffic.
            initial=net(p['counters'])
            need(all(v==initial[k] if k!='carrier_changes' else v>=initial[k]
                     for k,v in ns.items()), 'netdev changed during setup')
        drv=counters(d['device_stats'])
        q=qstats(d['queue_stats'],applied if i==0 else p['qdisc'],i==0)
        if first and i==0:
            need(all(not any(z) for z,_ in q.values()), 'traffic on fresh TX qdiscs')
        out.append((drv,q))
    return out


def evaluate(data,nt,nr):
    """nt,nr are the observed counts. The ordinary review preserves plan deficits."""
    s=data['session']
    a,b=(data[k] for k in FILES)
    pair=data['before']
    cfg=data['configured']['qdisc']
    first=decode(pair,cfg,a,True)
    stable_setup(pair,first)
    last=decode(pair,cfg,b,False)
    head,tail=data['clocks'][0],data['clocks'][-1]
    lo=(head['wide'] or [head['raw']])[0][0]
    hi=tail['raw'][6]
    need(a[1]['by']<lo<hi<b[0]['lo'], 'snapshots do not bracket all clock readings')
    results=[]
    for i,(tx,rx) in enumerate(((nt,0),(0,nr))):
        need(net(s['before'][i])==a[i]['netdev'] and net(data['end']['after'][i])==b[i]['netdev'],
             'activity outside recorded interval on '+str(i))
        drv,q=first[i]
        drv2,q2=last[i]
        dist=delta(drv,drv2,tx,rx)
        count=qdelta(q,q2,tx)
        results.append(dict(tx=dist['tx'],rx=dist['rx'],egress=count,fields=len(drv)))
    return dict(format=s['device_log'],ok=True,independent_witness=False,tx=nt,rx=nr,
                bytes_no_fcs=[nt*WIDTH,nr*WIDTH],ports=results,
                snapshots=[digest(x) for x in (a,b)],bracket=[a[1]['by'],b[0]['lo']])


def audit(data):
    s=data['session']
    if not required(s):
        need(not any(k in data for k in FILES),'unmarked device evidence')
        return None
    need(all(k in data for k in FILES),'missing device snapshots')
    try:
        return evaluate(data,len(data['tx']),len(data['rx']))
    except (Stop,ValueError,TypeError,KeyError,IndexError) as exc:
        # Keep the entire receipt and denominator audit even for incompatible formats.
        return dict(format=s['device_log'],ok=False,independent_witness=False,reason=str(exc)[:240])


def certified(report):
    x=report.get('device')
    need(report['origin'] in ('OPERATOR','SYNTHETIC'),'device report origin')
    live=report['origin']=='OPERATOR'
    need(type(x) is dict and x.get('format')==(LIVE if live else MOCK) and x.get('ok') is True
         and x.get('independent_witness') is False, 'unverified device report')
    nt,nr=(report['raw'][k] for k in DIRECTIONS)
    need(all(map(number,(nt,nr,x['tx'],x['rx'],*x['bytes_no_fcs']))) and
         [x['tx'],x['rx']]==[nt,nr] and x['bytes_no_fcs']==[nt*WIDTH,nr*WIDTH],
         'device report totals')
    need(len(x['ports'])==len(x['snapshots'])==len(x['bracket'])==2 and
         all(map(number,x['bracket'])) and 0<x['bracket'][0]<x['bracket'][1] and
         all(re.fullmatch('[a-f0-9]{64}',h) for h in x['snapshots']) and
         x['snapshots'][0]!=x['snapshots'][1], 'device report evidence')
    for i,p in enumerate(x['ports']):
        out=nt if i==0 else 0
        need(number(p['fields']) and p['fields']>=len(TOTALS|RINGS|ERRORS) and
             number(p['egress']) and p['egress']==out and
             len(p['tx'])==len(p['rx'])==4 and all(map(number,p['tx']+p['rx'])) and
             p['tx']==[out,0,0,0] and sum(p['rx'])==(nr if i else 0),
             'device report queue totals')
    return x
