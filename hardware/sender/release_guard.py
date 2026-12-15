"""HW33. In-memory counter checks. No system calls, packet content or changes to devices."""
from guard import ScopeLost,COUNTERS
from plan import need

LIVE='HW33-IGB'
MOCK='HW33-FIXTURE'
ORDER=('armed','ready1','start','ready2','open','end','stop','ready3','release')
KEYS=set(COUNTERS)|{'carrier_changes'}
FORWARD=('tx_packets','rx_packets')
PULSE=('tx_packets','rx_packets','tx_errors','rx_errors','tx_dropped','rx_dropped')


def headers(ports):
    return [p['counters'] for p in ports]


class Gate:
    """No callback can re-authorize a rejected snapshot, even after an I/O failure."""
    def __init__(self,tag):
        need(tag in (LIVE,MOCK),'counter profile')
        self.tag=tag
        self.samples=[]
        self.pulses=0
        self.accepted=0
        self.in_call=False
        self.fault=None
        self.reading=None
        self.final=None

    def stop(self,phase,why,**extra):
        if self.fault is None:
            self.fault=dict(phase=phase,reason=why,**extra)
        raise ScopeLost('HW33 '+str(self.fault)[:240])

    def snapshot(self,phase,counts):
        # Copy scalar values, never retain a reference to mutable driver state.
        if self.fault or self.reading or (phase!='release' and
                (len(self.samples)>=len(ORDER) or phase!=ORDER[len(self.samples)])):
            self.stop(phase,'unresolved previous check or incorrect order')
        self.reading=phase
        if not (type(counts) is list and len(counts)==2 and all(
                type(p) is dict and set(p)==KEYS and
                all(type(n) is int and 0<=n<2**64 for n in p.values()) for p in counts)):
            self.stop(phase,'counter schema')
        now=[p.copy() for p in counts]
        self.samples.append(dict(phase=phase,accepted=self.accepted,counters=now))
        if self.in_call:
            self.stop(phase,'unresolved sendmsg')
        if phase=='armed':
            self.base=now
            self.last=[p[k] for p in now for k in PULSE]
        else:
            for i,(base,values) in enumerate(zip(self.base,now,strict=True)):
                for k,initial in base.items():
                    delta=values[k]-initial
                    slot=k==FORWARD[i]
                    if not (0<=delta<=(self.accepted if slot else 0)):
                        self.stop(phase,'unexplained change',side=i,field=k,delta=delta)
                if values[FORWARD[i]]<self.last[7*i]:
                    self.stop(phase,'counter decreased after polling',side=i)
            if phase in ('end','release') and now[0]['tx_packets']-self.base[0]['tx_packets']!=self.accepted:
                self.stop(phase,'TX count does not settle to accepted count')
            if self.final is not None and now!=self.final:
                self.stop(phase,'changed after last collection snapshot')
            if phase=='end':
                self.final=now
        self.reading=None

    def pulse(self,values,submitted):
        # Same order as Linux.counters. Record a conflict before the logger can fail.
        self.reading='pulse'
        if (self.fault or self.in_call or len(self.samples)!=5 or self.accepted!=submitted
                or type(values) is not list or len(values)!=12):
            self.stop('pulse','counter context',seq=self.pulses)
        for j,v in enumerate(values):
            lim=self.base[0]['tx_packets']+submitted if j==0 else (
                self.base[1]['rx_packets']+submitted if j==7 else self.last[j])
            if not (type(v) is int and self.last[j]<=v<=lim and v<2**64):
                self.stop('pulse','unexplained count',seq=self.pulses,index=j,previous=self.last[j],
                          observed=v,maximum=lim)
        self.last=values
        self.pulses+=1
        self.reading=None

    def returned(self,size,total):
        if (not self.in_call or self.fault or type(size) is not int or
                size not in (0,190) or total!=self.accepted+(size==190) or total>16896):
            self.stop('return','ambiguous sendmsg result')
        self.accepted=total
        self.in_call=False

    def evidence(self):
        return dict(format=self.tag,samples=self.samples,pulses=self.pulses,
                    accepted=self.accepted,in_call=self.in_call,reading=self.reading,fault=self.fault)


def audit(data,*,metadata_only=False):
    """Audit the stored brackets against the original cross-device observations."""
    import device_check
    s,e,r=data['session'],data['end'],data['recovery']
    live=s['origin']=='OPERATOR'
    profile=LIVE if live else MOCK
    g=r['counter_guard']
    a=g['samples']
    n=e['accepted']
    need(s['origin'] in ('SYNTHETIC','OPERATOR') and g['format']==s.get('counter_guard')==profile
         and set(g)=={'format','samples','pulses','accepted','in_call','reading','fault'}
         and g['in_call'] is False and g['reading'] is g['fault'] is None
         and type(g['accepted']) is int and type(n) is int and g['accepted']==n
         and 0<=n<=s['count']<=16896 and type(a) is list and len(a)==len(ORDER)
         and type(g['pulses']) is int and 0<g['pulses']<=35917,'HW33 incomplete counter evidence')
    old=headers(r['steps'][4]['ports'])
    new=headers(r['steps'][5]['ports'])
    for j,item in enumerate(a):
        want=new if j>=5 else old
        need(set(item)=={'phase','counters','accepted'} and item['phase']==ORDER[j] and
             type(item['accepted']) is int and item['accepted']==(n if j>=5 else 0)
             and device_check.digest(item['counters'])==device_check.digest(want),
             'HW33 snapshot '+ORDER[j])
    for seen,want in [(s['before'],old),(e['after'],new),
             ([p['netdev'] for p in data['start_device']],old),
             ([p['netdev'] for p in data['stop_device']],new)]:
        need(device_check.digest(seen)==device_check.digest(want),'HW33 inconsistent start or end')
    deltas=[new[i][k]-old[i][k] for i,k in enumerate(FORWARD)]
    need(deltas[0]==n and 0<=deltas[1]<=n,'HW33 unexplained release counts')
    expected={'pilot':115,'mf':285,'mf20':285,'UT':35917,'MF10':35917,'MF20':35917,'quiet':35917}
    need(g['pulses']==expected[s['mode']],'HW33 heartbeat count')
    if not metadata_only:
        need(len(data['heartbeat'])==g['pulses'],'HW33 missing heartbeat')
        replay=Gate(profile)
        for item in a[:5]:
            replay.snapshot(item['phase'],item['counters'])
        times=[r['returned'] for r in data['actions'] if r.get('accepted')==190]
        need(len(times)==n and times==sorted(times) and all(type(t) is int for t in times),
             'HW33 return list')
        calls=0
        for seq,row in enumerate(data['heartbeat']):
            need(row['seq']==seq,'HW33 pulse order')
            while calls<n and times[calls]<=row['lo']:
                calls+=1
            replay.accepted=calls
            replay.pulse(row['stats'],calls)
        replay.accepted=n
        for item in a[5:]:
            replay.snapshot(item['phase'],item['counters'])
        need(device_check.digest(replay.evidence())==device_check.digest(g),'HW33 inconsistent replay')
    return dict(format=profile,observations=len(a),pulses=g['pulses'],accepted=n,
                tx=deltas[0],rx=deltas[1],sha256=device_check.digest(g))


def certified(report):
    import re
    x=report['recovery'].get('counter_guard')
    live=report['origin']=='OPERATOR'
    if not live and x is None:
        return
    need(type(x) is dict and set(x)=={'format','observations','pulses','accepted','tx','rx','sha256'}
         and x['format']==(LIVE if live else MOCK) and all(type(x[k]) is int for k in
            ('observations','pulses','accepted','tx','rx')) and x['observations']==len(ORDER)
         and x['pulses']==report['clock']['samples'] and
         x['accepted']==report['receipts']['accepted']==x['tx']==report['device']['tx']
         and 0<=x['rx']==report['device']['rx']<=x['accepted']<=report['planned']<=16896
         and type(x['sha256']) is str and re.fullmatch('[a-f0-9]{64}',x['sha256']),
         'unverified recovery counter guard')
    return x
