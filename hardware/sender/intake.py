"""HW32. Check primary RX immediately, without waiting for any receipt.

The sender registers a frame ONLY after the complete successful return. A
gap does not stop acquisition. A later receipt behind the high-water mark
does. Mirror, absolute timing, authentication and loss remain separate.
"""
from hashlib import sha256
import re
from struct import Struct
from plan import need, Stop
import rxmeta
import wire

LIVE='HW32-IGB'
MOCK='HW32-FIXTURE'
LIMIT=16896
START=b'HW32\0'
ITEM=Struct('>IQQ')


class BadPacket(Stop):
    """Preserve the distinction between ambiguous traffic and local metadata."""
    def __init__(self,fault):
        self.scope=fault['scope']
        super().__init__('HW32 RX '+fault['reason']+' at '+str(fault['seq']))


class Gate:
    def __init__(self,io,tag):
        need(tag in (MOCK,LIVE) and len(io.prefix)==60 and len(io.pair)==2,'intake setup')
        self.tag=tag
        self.prefix=io.prefix
        self.name=io.pair[1]['name']
        self.peer=io.pair[0]['mac'].replace(':','')
        self.requests={}
        self.used=set()
        self.observed=[]  # Index and stamp only. The request table retains exact frame bytes.
        self.last=-1
        self.stamp=self.read=0
        self.fault=None
        self.h=sha256(START)

    def submitted(self,frame,returned,index):
        need(self.fault is None and type(frame) is bytes and len(frame)==190
             and frame[:60]==self.prefix and frame not in self.requests and
             type(index) is int and index==len(self.requests)<LIMIT and
             type(returned) is int and returned>0,'unverified or repeated submission')
        # A bytes key retains and compares all 190 bytes, including UDP checksum.
        self.requests[frame]=(index,returned)

    def consume(self,row,seq):
        need(self.fault is None and type(seq) is int and seq==len(self.used),'RX gate closed or skipped')
        frame=bytes.fromhex(row['frame'])
        entry=self.requests.get(frame)
        by=row['by']
        def fail(reason,scope=False,detail=''):
            self.fault=dict(seq=seq,reason=reason,scope=scope,detail=detail[:128],by=by,
                            frame_sha256=wire.digest(frame),index=entry[0] if entry else None)
            raise BadPacket(self.fault)
        if len(frame)!=190 or frame[:60]!=self.prefix or not rxmeta.sender(row,self.name,self.peer):
            fail('foreign',True)
        if entry is None:
            # Classification only. Neither type of unaccounted frame may continue.
            if int.from_bytes(frame[60:62],'big')!=wire.checksum(frame[62:]):
                fail('checksum',True)
            fail('unsubmitted',True)
        index,returned=entry
        if index in self.used:
            fail('repeat',True)
        if index<=self.last:
            fail('reordered')
        try:
            stamp,_=rxmeta.decode(row,self.name,self.peer)
        except Stop as exc:
            fail('metadata',False,str(exc))
        if stamp<=self.stamp:
            fail('stamp_order')
        if type(by) is not int or by<max(returned,self.read) or by>=2**63:
            fail('read_order')
        self.h.update(ITEM.pack(index,stamp,by))
        self.h.update(frame)
        self.used.add(index)
        self.observed.append((index,stamp))
        self.last,self.stamp,self.read=index,stamp,by

    def evidence(self):
        return dict(format=self.tag,submitted=len(self.requests),received=len(self.used),
                    last_index=self.last,sha256=self.h.hexdigest(),fault=self.fault)


def required(session):
    live=session['origin']=='OPERATOR'
    if live or 'rx_intake' in session:
        need(session['origin'] in ('OPERATOR','SYNTHETIC') and
             session.get('rx_intake')==(LIVE if live else MOCK) and 'port_watch' in session,
             'HW32 RX intake required')
        return True
    return False


def audit(data):
    """Compare the online trace to the logged application submissions and primary RX.

    Use action digests, independent checksum calculation from stored octets
    and recorded returns. TX replies can arrive later or not at all. The
    ordinary review handles those defects, and checks AES and the mirror.
    """
    s=data['session']
    need(required(s),'unmarked HW32 intake')
    submissions={}
    for a in data['actions']:
        if a.get('accepted')!=190:
            continue
        key=a['sha']
        need(type(a['index']) is int and a['index']==len(submissions)<LIMIT
             and type(a['returned']) is int and a['returned']>0
             and type(key) is str and re.fullmatch('[a-f0-9]{64}',key)
             and key not in submissions,'HW32 duplicate or invalid submission')
        submissions[key]=a['index'],a['returned']
    h=sha256(START)
    stamp=read=0
    last=-1
    prefix=wire.header(*s['macs'])
    name=data['before'][1]['name']
    peer=s['macs'][0].replace(':','')
    for seq,row in enumerate(data['rx']):
        value,_=rxmeta.decode(row,name,peer)
        frame=bytes.fromhex(row['frame'])
        key=wire.digest(frame[62:])
        need(row['seq']==seq and type(row['seq']) is int and key in submissions and
             frame[:60]==prefix and wire.checksum(frame[62:])==int.from_bytes(frame[60:62],'big'),
             'HW32 unsubmitted RX frame or UDP checksum')
        idx,submitted=submissions[key]
        need(idx>last and value>stamp and type(row['by']) is int and
             max(submitted,read)<=row['by']<2**63,'HW32 RX or receipt order')
        last,stamp,read=idx,value,row['by']
        h.update(ITEM.pack(last,stamp,read)+frame)
    out=dict(format=s['rx_intake'],submitted=len(submissions),received=len(data['rx']),
             last_index=last,sha256=h.hexdigest(),fault=None)
    got=data['handles']['rx_intake']
    need(type(got) is dict and got==out and all(type(got[k]) is int for k in
         ('submitted','received','last_index')) and out['submitted']==data['end']['accepted'],
         'HW32 intake differs from logs')
    return out


def certified(report):
    x=report['handles'].get('rx_intake')
    need(type(x) is dict and set(x)=={'format','submitted','received','last_index','sha256','fault'}
         and x['format']==(LIVE if report['origin']=='OPERATOR' else MOCK) and x['fault'] is None
         and all(type(x[k]) is int for k in ('submitted','received','last_index'))
         and type(x['sha256']) is str and re.fullmatch('[0-9a-f]{64}',x['sha256']),
         'unverified HW32 primary RX')
    n,k,last=x['submitted'],x['received'],x['last_index']
    need(0<=k<=n<=LIMIT and n==report['planned']==report['receipts']['accepted']
         and k==report['raw']['rx']==report['validated_hw']['rx'] and
         ((k==0 and last==-1 and x['sha256']==sha256(START).hexdigest()) or
          (0<k<=last+1<=n and x['sha256']!=sha256(START).hexdigest())),
         'HW32 receipt totals')
    return x
