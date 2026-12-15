"""HW36. Validate each dequeued TX response, without waiting or rescheduling.

There are no device calls here. The exact-byte map is the existing HW32 map
populated only after successful sendmsg. Gaps are allowed during capture.
A missing response still fails the mandatory end-of-block review.
"""
from hashlib import sha256
import json
import re
from struct import Struct
from plan import need, Stop
import txmeta

LIVE='HW36-IGB'
MOCK='HW36-FIXTURE'
DOMAIN=b'HW36\0'
ITEM=Struct('>IIQQ')
LIMIT=16896


class BadReply(Stop):
    def __init__(self,fault):
        self.scope=fault['scope']
        super().__init__('HW36 TX '+fault['kind']+' at '+str(fault['seq']))


def row_hash(row):
    return sha256((json.dumps(row,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()).hexdigest()


class Gate:
    def __init__(self,requests,tag):
        need(tag in (MOCK,LIVE) and type(requests) is dict and not requests,'HW36 empty request table')
        self.requests=requests
        self.tag=tag
        self.valid=self.stamp=self.read=0
        self.last=-1
        self.h=sha256(DOMAIN)
        self.fault=None
        self.checking=False

    def consume(self,row,calls):
        """One record, with seq. Do not equate read order with kernel OPT_ID."""
        need(not self.checking and self.fault is None,'HW36 TX guard already closed')
        self.checking=True
        need(type(calls) is int and len(self.requests)<=calls<=LIMIT,'HW36 TX call accounting')
        seq=row['seq']
        by=row['by']
        def fail(kind,detail='',scope=False):
            # A newly opened TX queue must not yield *any* reply before the
            # first sendmsg. A rejected call may itself generate origin 6.
            self.fault=dict(kind=kind,seq=seq,by=by,submitted=len(self.requests),
                            scope=scope or calls==0,detail=detail[:200],row_sha256=row_hash(row))
            self.checking=False
            raise BadReply(self.fault)
        if type(seq) is not int or seq!=self.valid:
            fail('sequence')
        try:
            t,idx=txmeta.decode(row)
        except txmeta.TimeError as e:
            # Both halves in ee_info/ee_data are diagnostic values only.
            fail('txtime_'+e.kind,str(e))
        except Stop as e:
            fail('metadata',str(e))
        frame=bytes.fromhex(row['frame'])
        req=self.requests.get(frame)
        if req is None:
            fail('unsubmitted',scope=True)
        if idx!=req[0]:
            fail('id',scope=True)
        if idx<=self.last:
            fail('order',scope=True)
        if type(by) is not int or not (max(req[1],t,self.read)<=by<2**63 and t>self.stamp):
            fail('time')
        self.h.update(ITEM.pack(seq,idx,t,by))
        self.h.update(frame)
        self.valid+=1
        self.stamp,self.last,self.read=t,idx,by
        self.checking=False

    def evidence(self):
        return dict(format=self.tag,submitted=len(self.requests),valid=self.valid,
                    last_index=self.last,sha256=self.h.hexdigest(),fault=self.fault,
                    checking=self.checking)


def required(s):
    if s['origin']=='OPERATOR' or 'tx_guard' in s:
        need(s['origin'] in ('OPERATOR','SYNTHETIC') and
             s.get('tx_guard')==(LIVE if s['origin']=='OPERATOR' else MOCK) and
             all(k in s for k in ('counter_guard','mirror_guard','rx_intake','tx_meta')),
             'HW36 TX guard required')
        return True
    return False


def audit(data):
    """Match the online digest to recorded actions and replies. Missing rows
    remain visible to the regular loss diagnostic, including the last row."""
    s=data['session']
    need(required(s),'unmarked HW36 guard')
    sent=[a for a in data['actions'] if a.get('accepted')==190]
    h=sha256(DOMAIN)
    last=-1
    stamp=read=0
    for seq,row in enumerate(data['tx']):
        t,idx=txmeta.decode(row)
        by=row['by']
        need(type(row['seq']) is int and row['seq']==seq and last<idx<len(sent)
             and type(by) is int and max(t,read)<=by<2**63 and t>stamp,'HW36 TX order')
        a=sent[idx]
        frame=bytes.fromhex(row['frame'])
        need(type(a['index']) is int and a['index']==idx and
             type(a['returned']) is int and 0<a['returned']<=by and
             a['sha']==sha256(frame[62:]).hexdigest(),'HW36 TX action')
        h.update(ITEM.pack(seq,idx,t,by)+frame)
        last,stamp,read=idx,t,by
    answer=dict(format=s['tx_guard'],submitted=len(sent),valid=len(data['tx']),last_index=last,
                sha256=h.hexdigest(),checking=False,fault=None)
    got=data['handles']['tx_guard']
    need(type(got) is dict and row_hash(answer)==row_hash(got) and
         len(sent)==data['end']['accepted']<=s['count']<=LIMIT,'HW36 TX evidence changed')
    return answer


def certified(report):
    """Authorization requires a complete transcript, even if RX loss is investigated."""
    x=report['handles'].get('tx_guard')
    n=report['planned']
    need(report['origin'] in ('OPERATOR','SYNTHETIC') and type(x) is dict and
         set(x)=={'format','submitted','valid','last_index','sha256','fault','checking'} and
         x['format']==(LIVE if report['origin']=='OPERATOR' else MOCK) and
         x['fault'] is None and x['checking'] is False and
         all(type(i) is int for i in (n,x['submitted'],x['valid'],x['last_index'])) and
         0<=n<=LIMIT and x['valid']==x['submitted']==n==report['raw']['tx']
         ==report['validated_hw']['tx']==report['receipts']['accepted']==report['tx_meta']['valid']
         and x['last_index']==n-1 and type(x['sha256']) is str and
         re.fullmatch('[a-f0-9]{64}',x['sha256']) and
         (x['sha256']==sha256(DOMAIN).hexdigest())==(n==0),'unverified HW36 TX evidence')
    return x
