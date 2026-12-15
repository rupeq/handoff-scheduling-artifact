"""HW16. Validate clocks and socket readback without accessing any host devices."""
import hashlib
import watch_check
import intake
import txguard
import json
import re
from plan import need

LIVE='HW16-IGB'
MOCK='HW16-FIXTURE'
FILE='handles.json'
PHASES=('open','finish')


def digest(value):
    return hashlib.sha256((json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()).hexdigest()


def number(n):
    return type(n) is int and 0 < n < 2**63


def devno(value):
    need(type(value) is str and re.fullmatch(r'[1-9][0-9]{0,3}:(?:0|[1-9][0-9]{0,6})',value),
         'invalid PHC major:minor')
    major,minor=map(int,value.split(':'))
    need(major<4096 and minor<2**20,'PHC device number range')
    return value


def distinct(pair):
    need(len(pair)==2 and all('phc_dev' in p for p in pair),'two PHC device numbers required')
    need(devno(pair[0]['phc_dev'])!=devno(pair[1]['phc_dev']),'shared PHC major:minor')
    for key in ('mac','phc','pci','index','name'):
        need(pair[0][key]!=pair[1][key],'shared '+key)
    for p in pair:
        need(number(p['index']) and p['index']<2**31 and
             re.fullmatch(r'/dev/ptp(?:0|[1-9][0-9]*)',p['phc']),'PHC path or interface index')


def required(s):
    if s['origin']=='OPERATOR':
        need(s.get('handle_log')==LIVE,'HW16 descriptor evidence required')
        return True
    if 'handle_log' in s:
        need(s['origin']=='SYNTHETIC' and s['handle_log']==MOCK,'wrong descriptor evidence origin')
        return True
    return False


def expected(pair):
    """Fixed little-endian Linux profile. No setters or socket constants imported."""
    distinct(pair)
    def address(i,proto):
        p=pair[i]
        return dict(name=p['name'],index=p['index'],mac=p['mac'],protocol=proto,
                    hardware=1,nonblocking=True)
    return dict(clocks=[dict(path=p['phc'],device=p['phc_dev'],pci=p['pci']) for p in pair],
                tx=dict(**address(0,0),timestamping=193,priority=0,txtime=[11,2]),
                rx=dict(**address(1,3),timestamping=68,auxdata=1),
                mirror=dict(**address(1,3),version=1,timestamp=64))


def verify_sample(pair,entry,phase):
    need(type(entry) is dict and set(entry)=={'phase','lo','by','observed'} and
         entry['phase']==phase and number(entry['lo']) and number(entry['by']) and
         entry['lo']<entry['by'],'descriptor record or chronology')
    # Type-sensitive comparison also protects 0 vs false and 1 vs true.
    need(digest(entry['observed'])==digest(expected(pair)),'descriptor readback differs from plan')


def audit(data):
    s=data['session']
    if not required(s):
        need('handles' not in data,'unmarked descriptor evidence')
        return None
    pair=data['before']
    r=data.get('handles')
    watched=watch_check.requested(s)
    extra={'port_watch'} if watched else set()
    guarded=intake.required(s)
    if guarded:
        extra.add('rx_intake')
    replies=txguard.required(s)
    if replies:
        extra.add('tx_guard')
    need(type(r) is dict and set(r)=={'format','before','samples','checked_sends','complete'}|extra
         and r['format']==s['handle_log'] and r['complete'] is True and
         r['before']==digest(pair) and type(r['samples']) is list and len(r['samples'])==2,
         'missing or incomplete descriptor evidence')
    for phase,entry in zip(PHASES,r['samples'],strict=True):
        verify_sample(pair,entry,phase)
    a,b=r['samples']
    head,tail=data['clocks'][0],data['clocks'][-1]
    first=(head['wide'] or [head['raw']])[0][0]
    need(data['start_device'][1]['by']<a['lo']<a['by']<first<tail['raw'][6]<
         b['lo']<b['by']<data['stop_device'][0]['lo'],'descriptor coverage')
    calls=sum('returned' in x for x in data['actions'])
    need(type(r['checked_sends']) is int and calls==r['checked_sends']<=s['count'],
         'descriptor send count')
    return dict(format=r['format'],sha256=digest(r),observed=2,checked_sends=calls,
                **({'rx_intake':intake.audit(data)} if guarded else {}),
                **({'tx_guard':txguard.audit(data)} if replies else {}),
                **({'port_watch':watch_check.audit(data)} if watched else {}),
                devices=[p['phc_dev'] for p in pair],bracket=[a['by'],b['lo']])


def certified(report):
    x=report.get('handles')
    need(report['origin'] in ('OPERATOR','SYNTHETIC') and type(x) is dict and
         x.get('format')==(LIVE if report['origin']=='OPERATOR' else MOCK) and
         type(x.get('observed')) is int and x['observed']==2 and
         type(x.get('checked_sends')) is int and x['checked_sends']==report['planned'] and
         re.fullmatch('[a-f0-9]{64}',x.get('sha256','')),'unverified descriptors or send count')
    need(type(x['devices']) is list and len(x['devices'])==2 and
         devno(x['devices'][0])!=devno(x['devices'][1]),'descriptor PHCs')
    a,b=x['bracket']
    need(number(a) and number(b) and report['device']['bracket'][0]<a<b<
         report['device']['bracket'][1],'descriptor interval')
    if report['origin']=='OPERATOR' or 'port_watch' in x:
        watch_check.certified(report)
    if report['origin']=='OPERATOR' or 'rx_intake' in x:
        intake.certified(report)
    if report['origin']=='OPERATOR' or 'tx_guard' in x:
        txguard.certified(report)
    return x
