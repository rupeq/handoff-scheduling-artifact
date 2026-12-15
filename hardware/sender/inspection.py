"""HW20. Pure preflight predicates. Never open a socket, file or device here."""
from hashlib import sha256
import json
import re
from plan import need
from wire import SPORT,DPORT

VERSION='HW20'
MIN_PAUSE=2_000_000_000
TABLES=('packet','udp','udp6')
CLEAN={'packet':'no-pair-or-wildcard','udp':'no-local-port','udp6':'no-local-port'}
PACKET_HEADER='sk RefCnt Type Proto Iface R Rmem User Inode'.split()
UDP_HEADER='sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode ref pointer drops'.split()
UNSAFE={'MASTER','SLAVE','PROMISC','ALLMULTI','LOOPBACK'}
HEX=r'[0-9A-Fa-f]'


def digest(obj):
    return sha256((json.dumps(obj,sort_keys=True,allow_nan=False,indent=2)+'\n').encode()).hexdigest()


def ip_array(raw):
    """Uniqueness applies to nested keys too. Never coerce an empty object to a list."""
    def unique(pairs):
        row=dict(pairs)
        need(len(row)==len(pairs),'duplicate ip JSON key')
        return row
    def invalid(_):
        need(False,'nonfinite ip JSON value')
    obj=json.loads(raw,object_pairs_hook=unique,parse_constant=invalid)
    need(type(obj) is list,'ip array required')
    return obj


def ip_port(p,answer,addresses):
    """Check both independently obtained ip rows against sysfs, retaining only an empty view."""
    need(type(answer) is dict and type(answer.get('ifindex')) is int
         and answer['ifindex']==p['index'] and answer.get('ifname')==p['name']
         and answer.get('address')==p['mac'] and answer.get('link_type')=='ether',
         'ip address/link identity differs from PCI interface')
    flags=answer.get('flags')
    need(type(flags) is list and all(type(f) is str and f for f in flags) and
         len(set(flags))==len(flags) and {'UP','LOWER_UP'}<=set(flags) and
         not UNSAFE.intersection(flags),'invalid ip flags')
    need(not any(k in answer for k in ('master','linkinfo','xdp','link_netnsid','link_index'))
         and all(type(answer.get(k,0)) is int and answer.get(k,0)==0
                 for k in ('promiscuity','allmulti')),'ip port is not isolated')
    if addresses or 'addr_info' in answer:
        need(type(answer.get('addr_info')) is list and not answer['addr_info'],'missing or nonempty addr_info')
    return dict(ifname=answer['ifname'],ifindex=answer['ifindex'],address=answer['address'],
                link_type='ether',flags=sorted(flags),addr_info=[])


def permanent(text):
    m=re.fullmatch(r'Permanent address:[ \t]+((?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2})',text)
    need(m,'ambiguous permanent address')
    return m[1].lower()


def port(p,role):
    """Fail before the first write, then again on each setup/recovery readback."""
    v=p['scope']
    need(type(v) is dict and set(v)=={'addr','routes4','routes6','permanent','driver_info'}
         and type(v['routes4']) is list and type(v['routes6']) is list and
         not v['routes4'] and not v['routes6'] and p['routes']==[] and p['address']==[],
         'missing route or address evidence, or port in use')
    a=ip_port(p,v['addr'],True)
    b=ip_port(p,p['link'],False)
    need(a==b and v['addr']==a,'ip snapshots disagree')
    need(permanent(v['permanent'])==p['perm']==p['mac'],'permanent address mismatch')
    info=v['driver_info']
    need(info==p.get('driver_info',info) and
         re.findall(r'(?m)^driver:[ \t]*(.*)$',info)==['igb'] and
         re.findall(r'(?m)^bus-info:[ \t]*(.*)$',info)==[p['pci']],'preflight driver or PCI mismatch')
    caps=[x.strip() for x in p['caps'].splitlines()]
    clocks=[x for x in caps if x.startswith(('PTP Hardware Clock:', 'Hardware timestamp provider index:'))]
    need(len(clocks)==1 and re.fullmatch(r'(?:PTP Hardware Clock|Hardware timestamp provider index):[ \t]*'+p['phc'][8:],clocks[0]),
         'ambiguous timestamp PHC')
    for item in ('hardware-raw-clock','hardware-receive' if role else 'hardware-transmit'):
        need(sum(bool(re.fullmatch(item+r'(?:[ \t]+\([A-Z0-9_]+\))?',x))
                 for x in caps)==1,'missing or ambiguous '+item)
    if role:
        need(caps.count('all')==1,'missing or ambiguous RX all filter')


def rows(k,text):
    """Validate the proc table even if it is empty. Never save unrelated rows."""
    need(k in TABLES and type(text) is str and text.isascii() and text.endswith('\n'),
         'incomplete '+k+' socket table')
    lines=text.splitlines()
    fields=lines[0].split()
    if k=='packet':
        need(fields==PACKET_HEADER,'unexpected packet header')
    else:
        expected=UDP_HEADER.copy()
        if k=='udp6':
            expected[2]='remote_address'
        need(fields==expected,'unexpected '+k+' header')
    return lines[1:]


def free(k,text,indices):
    """The result deliberately contains no process, address or unrelated device information."""
    occupied=False
    for line in rows(k,text):
        c=line.split()
        if k=='packet':
            need(len(c)==9 and re.fullmatch(HEX+'{16}',c[0]) and
                 all(x.isdecimal() for x in c[1:3]+c[4:]) and re.fullmatch(HEX+'{4}',c[3])
                 and c[5] in ('0','1') and int(c[4])<2**31,'incomplete packet socket row')
            occupied |= int(c[4]) in (0,*indices)
        else:
            addr=HEX+('{8}' if k=='udp' else '{32}')+':'+HEX+'{4}'
            need(len(c)==13 and re.fullmatch(r'[0-9]+:',c[0]) and
                 all(re.fullmatch(addr,x) for x in c[1:3]) and re.fullmatch(HEX+'{2}',c[3]) and
                 re.fullmatch(HEX+'{8}:'+HEX+'{8}',c[4]) and
                 re.fullmatch(HEX+'{2}:'+HEX+'{8}',c[5]) and re.fullmatch(HEX+'{8}',c[6]) and
                 all(x.isdecimal() for x in c[7:11]+c[12:]) and re.fullmatch(HEX+'{16}',c[11]),
                 'incomplete '+k+' socket row')
            occupied |= int(c[1].split(':')[1],16) in (SPORT,DPORT)
    need(not occupied,'occupied '+k+' socket on protected interface or port')
    return CLEAN[k]


def stamps(checks):
    need(type(checks) is list and len(checks)==2,'two inspection passes required')
    for c in checks:
        need(type(c) is dict and set(c)=={'lo','by','sockets','ports'} and
             all(type(c[k]) is int for k in ('lo','by')) and 0<c['lo']<c['by']<2**63 and
             c['sockets']==CLEAN and type(c['ports']) is str and
             re.fullmatch('[a-f0-9]{64}',c['ports']),'invalid inspection evidence')
    need(checks[1]['lo']-checks[0]['by']>=MIN_PAUSE and checks[0]['ports']==checks[1]['ports'],
         'short or inconsistent preflight interval')


def attach(pair,checks):
    stamps(checks)
    # Store only one copy in the TX record. Both digests cover the ordered TX,RX pair.
    need('inspection' not in pair[0] and 'inspection' not in pair[1] and
         checks[1]['ports']==digest(pair),'inspection changed before sealing')
    pair[0]['inspection']=dict(version=VERSION,checks=checks)
    verify(pair)


def verify(pair):
    need(type(pair) is list and len(pair)==2 and 'inspection' in pair[0] and
         'inspection' not in pair[1] and all('scope' in p for p in pair),'HW20 inspection required')
    r=pair[0]['inspection']
    need(type(r) is dict and set(r)=={'version','checks'} and r['version']==VERSION,'inspection version')
    checks=r['checks']
    stamps(checks)
    bare=[{k:v for k,v in p.items() if k!='inspection'} for p in pair]
    need(checks[0]['ports']==digest(bare),'inspection digest differs from before')
    for i,p in enumerate(pair):
        port(p,i)
    return checks


def audit(data):
    pair=data['before']
    origin=data['session']['origin']
    if origin=='SYNTHETIC' and not any('scope' in p or 'inspection' in p for p in pair):
        return None   # legacy unit fixtures never qualify
    checks=verify(pair)
    a,b=checks
    base=data['recovery']['steps'][0]['lo']
    need(type(base) is int and b['by']<base,'inspection overlaps setup')
    return dict(format=VERSION,before_sha256=digest(pair),passes=2,
                separation_ns=b['lo']-a['by'],interval=[a['lo'],b['by']],baseline=base)


def certified(report):
    x=report.get('inspection')
    need(type(x) is dict and set(x)=={'format','before_sha256','passes','separation_ns',
         'interval','baseline'} and x['format']==VERSION and
         type(x['before_sha256']) is str and re.fullmatch('[a-f0-9]{64}',x['before_sha256']) and
         type(x['passes']) is int and x['passes']==2 and
         type(x['interval']) is list and len(x['interval'])==2 and
         all(type(v) is int for v in x['interval']+[x['separation_ns'],x['baseline']]),
         'unverified HW20 inspection')
    a,b=x['interval']
    need(0<a<b<x['baseline']<report['recovery']['bracket'][0] and
         MIN_PAUSE<=x['separation_ns']<b-a,'inspection time coverage')
    return x
