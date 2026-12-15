"""HW18. Narrow, fail-closed AF_PACKET receive profile. No I/O, socket or TX input."""
from hashlib import sha256
import json
import re
import struct
from plan import need, Stop

LIVE='HW18-IGB'
MOCK='HW18-FIXTURE'
FIELDS={'seq','by','flags','addr','peer','frame','cmsg'}
STAMP=(1,37)
AUX=(263,8)


def required(session):
    origin=session['origin']
    need(origin in ('OPERATOR','SYNTHETIC') and
         session.get('rx_meta')==(LIVE if origin=='OPERATOR' else MOCK),
         'HW18 primary RX profile required')
    return session['rx_meta']


def sender(row, name, source):
    """The peer is supplied by recvmsg. Do not recover it from the packet or the plan."""
    a=row.get('addr')
    return (type(a) is list and a==[name,0x86dd,0,1] and
            all(type(x) is int for x in a[1:]) and type(row.get('peer')) is str and
            row['peer']==source and len(source)==12)


def decode(row, name, source):
    """The ordinary queue uses PACKET_AUXDATA. Ring status bits are a different ABI."""
    need(type(row) is dict and type(row.get('flags')) is int and row['flags']==0,
         'RX flags/truncation')
    need(sender(row,name,source),'RX sockaddr_ll or peer')
    msg=row.get('frame')
    need(type(msg) is str and len(msg)==380 and msg[12:24]==source and msg[24:28]=='86dd'
         and re.fullmatch('[0-9a-f]{380}',msg),'RX Ethernet source, type or size')
    entries=row.get('cmsg')
    need(type(entries) is list and len(entries)==2,'RX cmsg count')
    cm={}
    for entry in entries:
        need(type(entry) is list and len(entry)==3,'RX cmsg shape')
        level,kind,h=entry
        need(type(level) is int and type(kind) is int and
             (level,kind) in (STAMP,AUX) and (level,kind) not in cm,'RX cmsg type or duplicate')
        size=96 if (level,kind)==STAMP else 40
        need(type(h) is str and len(h)==size and re.fullmatch('[0-9a-f]+',h),'RX cmsg encoding')
        cm[level,kind]=bytes.fromhex(h)
    status,size,snap,mac,net,tci,tpid=struct.unpack('<IIIHHHH',cm[AUX])
    need(status in (1,129),'RX AUX status outside USER[/CSUM_VALID]')
    need(size==snap==190 and mac==0 and net==14,'RX AUX length or offsets')
    need(tci==tpid==0,'RX AUX VLAN data')
    sec0,ns0,sec1,ns1,sec,ns=struct.unpack('<6q',cm[STAMP])
    need(0<sec<2**32 and 0<=ns<1_000_000_000,'raw HW stamp absent or outside ring range')
    need(sec0==ns0==sec1==ns1==0,'RX ambiguous timestamp source')
    return sec*1_000_000_000+ns,status


def inspect(data):
    """Recompute the evidence directly from primary rows, including any rejected receipts."""
    profile=required(data['session'])
    port=data['before'][1]['name']
    source=data['before'][0]['mac'].replace(':','')
    h=sha256()
    statuses={1:0,129:0}
    bad=[]
    first=last=None
    for i,row in enumerate(data['rx']):
        h.update((json.dumps(row,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode())
        try:
            need(set(row)==FIELDS and type(row['seq']) is int and row['seq']==i and
                 type(row['by']) is int and row['by']>0,'RX row or sequence')
            stamp,status=decode(row,port,source)
            need(last is None or last<stamp,'RX hardware timestamp order')
            if first is None:
                first=stamp
            last=stamp
            statuses[status]+=1
        except Stop as exc:
            bad.append([i,str(exc)])
    return dict(format=profile,rx_sha256=h.hexdigest(),rows=len(data['rx']),
                user=statuses[1],user_csum=statuses[129],invalid=len(bad),first_error=bad[:1],
                first_ns=first,last_ns=last)


def certified(report,rx_digest=None):
    """Covers observed rows only. A missing receipt is never converted into a valid stamp."""
    x=report.get('rx_meta')
    live=report['origin']=='OPERATOR'
    need(report['origin'] in ('OPERATOR','SYNTHETIC') and type(x) is dict and
         set(x)=={'format','rx_sha256','rows','user','user_csum','invalid','first_error',
                  'first_ns','last_ns'} and x['format']==(LIVE if live else MOCK),
         'unverified primary RX profile')
    n=x['rows']
    need(all(type(v) is int and v>=0 for v in (n,x['user'],x['user_csum'],x['invalid'],
         report['raw']['rx'],report['validated_hw']['rx'],report['planned'])) and
         x['invalid']==0 and x['first_error']==[] and
         n==x['user']+x['user_csum']==report['raw']['rx']==report['validated_hw']['rx']
         and n<=report['planned'],'unverified primary RX counts')
    a,b=x['first_ns'],x['last_ns']
    need((a is None and b is None) if n==0 else
         (type(a) is int and type(b) is int and 10**9<=a<=b<2**32*10**9
          and (a==b)==(n==1)),'unverified primary RX times')
    need(type(x['rx_sha256']) is str and re.fullmatch('[a-f0-9]{64}',x['rx_sha256']) and
         (rx_digest is None or x['rx_sha256']==rx_digest) and
         (n or x['rx_sha256']==sha256(b'').hexdigest()),'primary RX channel digest')
    return x
