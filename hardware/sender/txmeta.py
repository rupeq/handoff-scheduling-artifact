"""HW19. Offline TX error queue. No socket/device calls. Linux LP64 little endian."""
from hashlib import sha256
import errno
import json
import re
import struct
from plan import need, Stop

LIVE='HW19-IGB'
MOCK='HW19-FIXTURE'
FIELDS={'seq','by','flags','addr','frame','cmsg'}
ERR=(263,16)
STAMP=(1,37)
MSG_ERRQUEUE=0x2000
KINDS={1:'invalid_param',2:'missed'}
ZERO={'invalid_param':0,'missed':0,'other':0}


def required(s):
    need(s.get('origin') in ('OPERATOR','SYNTHETIC') and
         s.get('tx_meta')==(LIVE if s['origin']=='OPERATOR' else MOCK),
         'HW19 TX queue profile required')
    return s['tx_meta']


def blob(x,n,label):
    need(type(x) is str and len(x)==2*n and re.fullmatch('[a-f0-9]+',x),label)
    return bytes.fromhex(x)


class TimeError(Stop):
    """ee_data is *not* an OPT_ID when the origin is TXTIME."""
    def __init__(self,fields):
        self.detail=dict(zip(('errno','origin','type','code','pad','info','data'),fields,strict=True))
        self.kind=KINDS.get(self.detail['code'],'other')
        super().__init__('SO_TXTIME '+self.kind+' '+str(self.detail))


def ancillary(flags,entries):
    """Only flags and ancillary data. Suitable for a partial historical cross-check."""
    need(type(flags) is int and flags==MSG_ERRQUEUE,'TX flags/truncation')
    need(type(entries) is list and 1<=len(entries)<=2,'TX cmsg count')
    cm={}
    for entry in entries:
        need(type(entry) is list and len(entry)==3,'TX cmsg shape')
        l,k,h=entry
        need(type(l) is int and type(k) is int and (l,k) in (STAMP,ERR) and
             (l,k) not in cm,'TX cmsg type or duplicate')
        cm[l,k]=h
    need(ERR in cm,'TX extended error absent')
    fields=struct.unpack('<IBBBBII',blob(cm[ERR],16,'TX extended error encoding'))
    err,origin,typ,code,pad,info,idx=fields
    if origin==6:
        raise TimeError(fields)
    need((err,origin,typ,code,pad,info)==(errno.ENOMSG,4,0,0,0,0),
         f'TX error origin={origin} errno={err} type={typ} code={code} pad={pad} info={info}')
    need(STAMP in cm,'TX SCM_TIMESTAMPING missing')
    sc,ns,rs,rn,t,n=struct.unpack('<6q',blob(cm[STAMP],48,'TX timestamp encoding'))
    need(0<t<2**32 and 0<=n<10**9,'raw HW stamp absent or outside TX profile')
    need(sc==ns==rs==rn==0,'TX ambiguous timestamp source')
    return t*10**9+n,idx


def decode(row):
    need(type(row) is dict and set(row)==FIELDS,'TX row schema')
    result=ancillary(row['flags'],row['cmsg'])
    need(type(row['addr']) is list and not row['addr'],'unexpected TX address')
    blob(row['frame'],190,'TX frame encoding or length')
    return result


def distribution(values):
    if not values:
        return None
    x=sorted(values)
    return [x[0]]+[x[(len(x)*p+99)//100-1] for p in (50,95,99,100)]


def inspect(data):
    """Bind each receipt to its own accepted action. A missing row must not shift later IDs."""
    tag=required(data['session'])
    accepted=[a for a in data['actions'] if a.get('accepted')==190]
    h=sha256()
    replies=[]
    feedback=[]
    first=last=None
    previous=-1
    errors=[]
    txtime=ZERO.copy()
    detail=[]
    well_formed=0
    displaced=[]
    # Only for diagnostics on failure. Never use payload matching to fix an OPT_ID.
    by_payload={}
    for i,action in enumerate(accepted):
        key=action.get('sha')
        if type(key) is str:
            by_payload[key]=i if key not in by_payload else None
    for j,row in enumerate(data['tx']):
        h.update((json.dumps(row,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode())
        try:
            stamp,idx=decode(row)
            well_formed+=1
            key=sha256(bytes.fromhex(row['frame'][124:])).hexdigest()
            expected=by_payload.get(key)
            if expected is not None and idx!=expected:
                action=accepted[expected]
                displaced.append(dict(seq=j,observed_id=idx,accepted_index=expected,
                                      pos=action['pos'],slot=action['slot']))
            need(type(row['seq']) is int and row['seq']==j,'TX sequence')
            need(type(row['by']) is int and stamp<=row['by']<=data['end']['by'],'TX feedback time')
            need(previous<idx<len(accepted),'TX OPT_ID range or order')
            action=accepted[idx]
            need(expected==idx and action.get('index')==idx and action.get('sha')==key,
                 'TX OPT_ID does not identify this payload')
            need(last is None or stamp>last,'TX stamp order')
            if first is None:
                first=stamp
            last=stamp
            previous=idx
            feedback.append(row['by']-stamp)
            replies.append((stamp,idx))
        except Stop as exc:
            if isinstance(exc,TimeError):
                txtime[exc.kind]+=1
                detail.append(dict(seq=j,kind=exc.kind,**exc.detail))
            errors.append([j,str(exc)])
            replies.append(str(exc))
    result=dict(format=tag,tx_sha256=h.hexdigest(),rows=len(replies),accepted=len(accepted),
                valid=len(feedback),invalid=len(errors),first_error=errors[:1],txtime=txtime,
                error_queue=detail,first_ns=first,last_ns=last,feedback_ns=distribution(feedback))
    if errors:
        # Optional diagnostic only. This bit ordering matched one archived event.
        # Neither the time nor the sequence number authenticates the failed frame.
        attempts={}
        for a in data['actions']:
            if 'returned' in a and type(a.get('tai')) is int:
                tai=a['tai']
                attempts[tai]=(None if tai in attempts else
                    dict(pos=a['pos'],slot=a['slot'],accepted=a['accepted'],send_error=a['error']))
        candidates=[]
        for msg in detail:
            tai=(msg['data']<<32)+msg['info']
            candidates.append(dict(seq=msg['seq'],tai_if_data_high=tai,
                                   unique_request=attempts.get(tai)))
        result['diagnostic']=dict(well_formed=well_formed,displaced=len(displaced),
                                  first_displaced=displaced[:1],time_hypotheses=candidates)
    return result,replies


def certified(report,tx_digest=None):
    """Require every planned TX, including padding. RX-only failure uses the same gate."""
    m=report.get('tx_meta')
    live=report['origin']=='OPERATOR'
    need(report['origin'] in ('SYNTHETIC','OPERATOR') and type(m) is dict and
         set(m)=={'format','tx_sha256','rows','accepted','valid','invalid','first_error','txtime',
                  'error_queue','first_ns','last_ns','feedback_ns'} and m['format']==(LIVE if live else MOCK),
         'unverified TX queue profile')
    n=report['planned']
    need(type(n) is int and 0<=n<=16896 and
         all(type(x) is int and x==n for x in (m['rows'],m['accepted'],m['valid'],
                report['raw']['tx'],report['receipts']['accepted'],report['validated_hw']['tx'])) and
         type(m['invalid']) is int and m['invalid']==0 and m['first_error']==m['error_queue']==[] and
         m['txtime']==ZERO and all(type(x) is int for x in m['txtime'].values()),'unverified TX counts')
    a,b,lat=m['first_ns'],m['last_ns'],m['feedback_ns']
    if n==0:
        need(a is b is lat is None,'unexpected TX times')
    else:
        need(type(a) is int and type(b) is int and 10**9<=a<=b<2**32*10**9 and (a==b)==(n==1)
             and type(lat) is list and len(lat)==5 and all(type(t) is int and 0<=t<2**63 for t in lat)
             and lat==sorted(lat),'unverified TX times')
    h=m['tx_sha256']
    need(type(h) is str and re.fullmatch('[a-f0-9]{64}',h) and
         (tx_digest is None or h==tx_digest) and (n or h==sha256(b'').hexdigest()),'TX channel digest')
    return m
