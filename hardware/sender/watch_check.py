"""HW31. Pure offline validation of two-port checks against every heartbeat and TX booking."""
from base64 import b64decode,b64encode
from hashlib import sha256
from struct import Struct
import re
from plan import need

LIVE='HW31-SYSFS'
MOCK='HW31-FIXTURE'
ENTRY=Struct('>cQQ')
LIMIT=35917+16896+2
# linux/if.h IFF_LOOPBACK, IFF_PROMISC, IFF_ALLMULTI, IFF_MASTER, IFF_SLAVE
UNSAFE=0xF08

def check_profile(p,x):
    need(type(x) is dict and set(x)=={'name','index','mac','flags','carrier_changes'}
         and x['name']==p['name'] and x['mac']==p['mac'] and
         type(x['index']) is int and x['index']==p['index'] and
         type(x['flags']) is int and 0<x['flags']<2**32 and x['flags']&1 and
         not x['flags']&UNSAFE and type(x['carrier_changes']) is int and
         0<=x['carrier_changes']<2**64,'port profile or unsafe flags')

def requested(session):
    live=session['origin']=='OPERATOR'
    if live or 'port_watch' in session:
        need(session.get('port_watch')==(LIVE if live else MOCK),'HW31 port watch required')
        return True
    return False

def decode(record):
    text=record['checks']
    need(type(text) is str and 0<len(text)<=4*((LIMIT*ENTRY.size+2)//3),'port watch size')
    raw=b64decode(text,validate=True)
    need(b64encode(raw).decode('ascii')==text and len(raw)%ENTRY.size==0 and
         sha256(raw).hexdigest()==record['sha256'],'port watch encoding or digest')
    return raw

def audit(d):
    s=d['session']
    w=d['handles']['port_watch']
    need(requested(s) and type(w) is dict and set(w)=={'format','profile','fault','sha256','checks'}
         and w['format']==s['port_watch'] and w['fault'] is None and
         type(w['profile']) is list and len(w['profile'])==2,'missing or failed HW31 check')
    for i,(p,item) in enumerate(zip(d['before'],w['profile'],strict=True)):
        check_profile(p,item)
        need(item['carrier_changes']==d['start_device'][i]['netdev']['carrier_changes']
             ==s['before'][i]['carrier_changes']==d['end']['after'][i]['carrier_changes']
             ==d['stop_device'][i]['netdev']['carrier_changes'],'port carrier baseline')
    raw=decode(w)
    samples=d['heartbeat']
    bookings=[a for a in d['actions'] if a.get('call') is not None]
    n=len(raw)//ENTRY.size
    target={'pilot':115,'mf':285,'mf20':285,'quiet':35917,'UT':35917,'MF10':35917,'MF20':35917}
    need(len(samples)==target[s['mode']] and n==2+len(samples)+len(bookings)<=LIMIT,
         'missing port check')
    last=h=k=peak_h=peak_s=0
    for i,(kind,lo,by) in enumerate(ENTRY.iter_unpack(raw)):
        need(0<lo<=by<2**63 and last<=lo,'port check chronology')
        if i==0:
            need(kind==b'O' and by<=samples[0]['lo'],'missing initial port check')
        elif i==n-1:
            need(kind==b'F' and d['end']['by']<=lo,'missing final port check')
        elif kind==b'H':
            need(h<len(samples) and samples[h]['seq']==h and
                 samples[h]['lo']==lo<=by<=samples[h]['by'],'port heartbeat mismatch')
            peak_h=max(peak_h,by-lo)
            h+=1
        else:
            need(kind==b'S' and k<len(bookings) and bookings[k]['check_begin']==lo and
                 by<=bookings[k]['call'],'port check did not precede TX call')
            peak_s=max(peak_s,by-lo)
            k+=1
        last=by
    need(h==len(samples) and k==len(bookings),'port check counts')
    return dict(format=w['format'],ports=2,checks=n,pulses=h,bookings=k,
                max_heartbeat_ns=peak_h,max_booking_ns=peak_s,sha256=w['sha256'])

def certified(report):
    x=report['handles'].get('port_watch')
    live=report['origin']=='OPERATOR'
    need(type(x) is dict and set(x)=={'format','ports','checks','pulses','bookings',
         'max_heartbeat_ns','max_booking_ns','sha256'} and x['format']==(LIVE if live else MOCK)
         and all(type(x[k]) is int and x[k]>=0 for k in x.keys()-{'format','sha256'})
         and type(x['sha256']) is str and re.fullmatch('[a-f0-9]{64}',x['sha256'])
         and x['ports']==2 and x['checks']==2+x['pulses']+x['bookings']<=LIMIT
         and x['pulses']==report['clock']['samples'] and x['bookings']==report['planned']
         and x['max_heartbeat_ns']<=4000000 and x['max_booking_ns']<=199000
         and (x['bookings'] or x['max_booking_ns']==0),'unverified HW31 port watch')
    return x
