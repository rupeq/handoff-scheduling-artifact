"""HW34. Check the original in-memory mirror before returning the ports.

No writes to sockets or devices. No substitutes for the raw receipt audit.
"""
from hashlib import sha256
from struct import Struct
import re
from plan import need
from guard import ScopeLost
import rxring

LIVE='HW34-IGB'
MOCK='HW34-FIXTURE'
HEADER=b'HW34\x00'
ITEM=Struct('>IQ')


class Gate:
    """One-use latch. Any unwinding before VERIFIED withholds all automatic undo."""
    def __init__(self,tag):
        need(tag in (LIVE,MOCK),'HW34 profile')
        self.tag=tag
        self.packet=None
        self.row=dict(format=tag,state='PENDING',reason='',complete=None,submitted=None,
                      primary=None,matched=0,image=None,transcript=None,final_image=None,final_stats=None)

    def fail(self,reason):
        if self.row['state']!='BLOCKED':
            self.row.update(state='BLOCKED',reason=str(reason)[:180])
        raise ScopeLost('HW34 mirror '+self.row['reason'])

    def scan(self,raw,meta,primary,port):
        """On an interrupted attempt require the exact validated prefix as well."""
        r=self.row
        try:
            need(r['state']=='PENDING','duplicate or unarmed snapshot')
            r.update(state='CHECKING',complete=meta['complete'],image=meta['sha256'],
                     submitted=len(primary.requests),primary=len(primary.observed))
            need(type(meta['complete']) is bool and primary.fault is None and
                 len(primary.used)==len(primary.observed)<=len(primary.requests)<=rxring.LIMIT,
                 'primary not reconciled')
            need(meta['identity']==[port[k] for k in ('name','index','mac')],'mirror identity')
            need(len(raw)==rxring.TOTAL and meta['reread']==r['image'],'unstable image')
            need(meta['stats']==[r['primary'],0] and meta['tail']==[0,0],'ring statistics or drops')
            if meta['complete'] or self.packet is not None:
                if self.packet!=[r['primary'],0] or not all(type(v) is int for v in self.packet):
                    self.fail('unexpected primary statistics '+str(self.packet))
            h=sha256(HEADER)
            for i,(wanted,stamp) in enumerate(primary.observed):
                frame,t=rxring.decode_cell(raw,i,port['index'])
                entry=primary.requests.get(bytes(frame))
                need(entry is not None,'unsubmitted frame at '+str(i))
                need(entry[0]==wanted,'different frame at '+str(i))
                need(t==stamp,'different hardware stamp at '+str(i))
                h.update(ITEM.pack(wanted,t))
                h.update(frame)
                r['matched']+=1
            # Status zero belongs to the kernel. Do not interpret stale bytes there.
            need(all(raw[p:p+4]==bytes(4) for p in range(r['primary']*512,len(raw),512)),
                 'occupied cell after prefix')
            r.update(state='CHECKED',transcript=h.hexdigest())
        except Exception as exc:
            self.fail(str(exc) or type(exc).__name__)

    def stored(self):
        if self.row['state']!='CHECKED':
            self.fail('unexpected persistence state')
        self.row['state']='STORED'

    def close_check(self,ring):
        """After persistence and handle logging, immediately before resource cleanup."""
        r=self.row
        if r['state']=='BLOCKED':
            return
        try:
            need(r['state']=='STORED','snapshot incomplete at '+r['state'])
            r['final_image']=rxring.digest(ring.view)
            r['final_stats']=rxring.stats(ring.s)
            need(r['final_stats']==[0,0] and r['final_image']==r['image'],
                 'changed after snapshot')
            r['state']='VERIFIED'
        except Exception as exc:
            self.fail(str(exc) or type(exc).__name__)

    def check_release(self,accepted):
        if self.row['state']!='VERIFIED' or self.row['submitted']!=accepted:
            self.fail('unfinished or unmatched acquisition, '+self.row['state'])

    def check_count(self,net_rx):
        # The release snapshot follows even the interrupted captures with no end.json.
        if self.row['state']!='VERIFIED' or net_rx!=self.row['matched']:
            self.fail('RX port count '+str(net_rx)+' disagrees with both queues')

    def evidence(self):
        return dict(self.row)


def checksum(x):
    return type(x) is str and re.fullmatch('[a-f0-9]{64}',x) is not None


def valid(r,profile,n,nrx):
    need(type(r) is dict and set(r)==set(Gate(profile).row) and r['format']==profile and
         r['state']=='VERIFIED' and r['reason']=='' and r['complete'] is True and
         r['submitted']==n and r['matched']==r['primary']==nrx and 0<=nrx<=n<=rxring.LIMIT
         and r['final_stats']==[0,0] and type(r['final_stats']) is list and
         all(type(x) is int for x in [r['submitted'],r['primary'],r['matched'],n,nrx,*r['final_stats']])
         and r['image']==r['final_image'] and checksum(r['image']) and checksum(r['transcript']),
         'HW34 missing, incomplete or inconsistent mirror check')


def audit(data,*,metadata_only=False):
    """The full review also compares the actual compressed image to every primary receipt."""
    s=data['session']
    tag=LIVE if s['origin']=='OPERATOR' else MOCK
    r=data['recovery']['mirror_guard']
    e=data['end']
    need(s.get('mirror_guard')==tag and s.get('rx_ring')==rxring.TAG,'HW34 unmarked mirror')
    valid(r,tag,e['accepted'],e['observed']['rx'])
    net=e['after'][1]['rx_packets']-s['before'][1]['rx_packets']
    need(r['matched']==net and type(e['packet']) is list and e['packet']==[net,0] and
         all(type(x) is int for x in e['packet']),'HW34 primary or netdev RX count')
    if not metadata_only:
        m=data['rx_ring']['meta']
        need(m['complete'] is True and m['sha256']==m['reread']==r['image']
             and m['stats']==[r['matched'],0] and m['tail']==[0,0],'HW34 recorded image')
        actions=[a for a in data['actions'] if a.get('accepted')==190]
        keys={a['sha']:a['index'] for a in actions}
        need(len(keys)==len(actions)==r['submitted'] and len(data['rx'])==r['matched'],
             'HW34 receipt count')
        h=sha256(HEADER)
        last=-1
        for row in data['rx']:
            frame,t=rxring.primary(row)
            j=keys.get(sha256(frame[62:]).hexdigest())
            need(type(j) is int and last<j<len(keys),'HW34 missing or reordered receipt')
            h.update(ITEM.pack(j,t)+frame)
            last=j
        need(r['transcript']==h.hexdigest(),'HW34 mirror transcript')
    return dict(r)


def certified(report):
    x=report['recovery'].get('mirror_guard')
    live=report['origin']=='OPERATOR'
    if not live and x is None and 'counter_guard' not in report['recovery']:
        return
    valid(x,LIVE if live else MOCK,report['receipts']['accepted'],report['raw']['rx'])
    m=rxring.certified(report)
    need(m['image_sha256']==x['image'] and x['matched']==m['matched'],'HW34 image differs')
    return x
