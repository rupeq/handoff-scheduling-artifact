"""HW15, pure validation of setup and return to idle. No device I/O."""
import re
import device_check
from guard import validate_ports
from plan import need

VERSION='HW15'
LIVE='HW15-IGB'
MOCK='HW15-FIXTURE'
PHASES=('baseline','mq','etf','tx','rx','release','off-rx','off-tx','default','settled')
BASE=[0,0,0]
ACTIVE=[[0,1,0],[0,0,1]]
# Store only the parts of each fresh inventory used for scope and return checks.
FIXED=('name','mac','perm','index','driver','pci','phc','ids','caps','queues')
STATE=FIXED+('address','routes','roles','filters','link','speed','duplex','carrier',
             'hw','qdisc','counters')
COOLDOWN=2_000_000_000


def view(ports):
    return [{k:p[k] for k in STATE+tuple(k for k in ('phc_dev','scope') if k in p)} for p in ports]


def same(a,b):
    # Avoid accepting booleans as integers after reading a journal.
    return device_check.digest(a)==device_check.digest(b)


def isolation(before,ports):
    need(type(ports) is list and len(ports)==2 and all(type(p) is dict and
         set(p)==set(STATE)|({'phc_dev','scope'} & old.keys())
         for old,p in zip(before,ports,strict=True)),'recovery port schema')
    validate_ports(ports,[p['mac'] for p in before])
    for old,p in zip(before,ports,strict=True):
        need(same(p.get('scope'),old.get('scope')),'preflight scope changed')
        need(p.get('phc_dev')==old.get('phc_dev'),'recovery PHC number changed')
        need(all(p[k]==old[k] and type(p[k]) is type(old[k]) for k in FIXED),
             'recovery port identity changed')
        need(p['qdisc']==old['qdisc'] or p is ports[0], 'unexpected RX qdisc')
        need(type(p['hw']) is list and len(p['hw'])==3 and
             all(type(n) is int for n in p['hw']), 'recovery timestamp schema')
        device_check.net(p['counters'])


def traffic(baseline,ports):
    for old,p in zip(baseline,ports,strict=True):
        a,b=device_check.net(old['counters']),device_check.net(p['counters'])
        need(all(v==a[k] if k!='carrier_changes' else v>=a[k] for k,v in b.items()),
             'traffic or counter reset outside acquisition')


def one_way(baseline,ports):
    """Only experiment-direction packets may increase while collection was possible."""
    for old,p,direction in zip(baseline,ports,('tx_packets','rx_packets'),strict=True):
        a,b=device_check.net(old['counters']),device_check.net(p['counters'])
        need(all(v>=a[k] if k==direction else v==a[k] for k,v in b.items()),
             'reverse traffic, counter reset, error or link change during collection')


def validate_tree(text,etf):
    """Only the requested mapping and four explicit leaves may become owned."""
    tree=device_check.topology(text,True,pre_etf=not etf)
    # Check the whole root stanza, not the first few tokens of tc output.
    root=device_check.normalized(text.split('\nqdisc ',1)[0])
    need(re.fullmatch(r'qdisc mqprio 100: root(?: refcnt [0-9]+)? tc 3 map 0 1(?: 2){14} '
                      r'queues: ?\(0:0\) \(1:1\) \(2:3\)(?: mode:dcb shaper:dcb fp:(?: E){16})?',root) is not None,
         'unexpected mqprio root settings')
    need(len([line for line in text.splitlines() if line.startswith('qdisc ')])==5 and
         all(line.startswith('qdisc ') for line in text.split('\nqdisc ',1)[1].splitlines()[1:]),
         'unexpected qdisc continuation')
    if etf:
        row=tree['1']
        # Any additional ETF option must be reviewed before running this profile.
        need(re.fullmatch(r'qdisc etf [a-f0-9]+: parent 100:1(?: refcnt [0-9]+)? '
                          r'(?:(?:clockid (?:CLOCK_)?TAI|delta 1500000(?:ns)?|offload on|'
                          r'deadline_mode off|skip_sock_check off)(?: |$))+',row),
             'unexpected ETF option')
    return tree


def mq_layout(initial,mq):
    old=device_check.topology(initial,False)
    new=validate_tree(mq,False)
    for k in ('1','2','3','4'):
        need(old[k].replace(' parent :',' parent 100:')==new[k],
             'unrecognized mqprio leaf '+k)


def compatible(mq,etf):
    a=validate_tree(mq,False)
    b=validate_tree(etf,True)
    need(all(a[k]==b[k] for k in ('2','3','4')), 'unrelated mqprio leaf changed')


def audit(data,*,metadata_only=False):
    """A complete acquisition requires every named readback, including the final quiet check."""
    r=data['recovery']
    s=data['session']
    live=s['origin']=='OPERATOR'
    if not live and 'version' not in r and 'recovery_log' not in s:
        need(s['origin']=='SYNTHETIC' and same(r,dict(restored=True,errors=[])),
             'recovery not confirmed')
        return None   # legacy fixtures only
    tag=LIVE if live else MOCK
    guarded=live or 'counter_guard' in r or 'counter_guard' in s
    need(s.get('recovery_log')==tag and r.get('version')==VERSION and
         set(r)=={'version','before','restored','errors','steps','pending'}|
                   ({'counter_guard','mirror_guard'} if guarded else set()) and
         r['restored'] is True and r['errors']==[] and r['pending'] is None,
         'HW15 recovery not confirmed')
    initial=data['before']
    need(r['before']==device_check.digest(initial),'recovery initial digest')
    steps=r['steps']
    need(type(steps) is list and len(steps)==len(PHASES),'recovery steps')
    mq=steps[1]['ports'][0]['qdisc']
    etf=data['configured']['qdisc']
    mq_layout(initial[0]['qdisc'],mq)
    compatible(mq,etf)
    need(same(data['configured']['hw'],ACTIVE),'recovery active stamps')
    need('start_device' in data and 'stop_device' in data,'recovery requires device snapshots')
    previous=0
    before=initial
    for i,(name,step) in enumerate(zip(PHASES,steps,strict=True)):
        need(type(step) is dict and set(step)=={'phase','lo','by','free','ports'}
             and step['phase']==name and step['free'] is True,'recovery step '+name)
        lo,by=step['lo'],step['by']
        need(device_check.number(lo) and device_check.number(by) and previous<lo<by,
             'recovery chronology '+name)
        if i==4:
            need(by<data['start_device'][0]['lo'], 'recovery after acquisition start')
        if i==5:
            one_way(before,step['ports'])
            need(lo>data['stop_device'][1]['by'], 'recovery before acquisition end')
            before=[{'counters':d['netdev']} for d in data['stop_device']]
            need([p['counters'] for p in step['ports']]==[p['counters'] for p in before],
                 'recovery start counters')
        if i==9:
            need(lo-previous>=COOLDOWN and same(step['ports'],steps[8]['ports']),
                 'recovery final quiet interval')
        ports=step['ports']
        isolation(initial,ports)
        traffic(before,ports)
        if i==4:
            need([p['counters'] for p in ports]==[p['netdev'] for p in data['start_device']],
                 'setup end counters')
        if i==0:
            need(same(ports,view(initial)),'stale initial state')
        expected=initial[0]['qdisc'] if i in (0,8,9) else (mq if i==1 else etf)
        need(ports[0]['qdisc']==expected and
             ports[0]['hw']==(ACTIVE[0] if 3<=i<=6 else BASE) and
             ports[1]['hw']==(ACTIVE[1] if 4<=i<=5 else BASE),
             'recovery configuration '+name)
        before,previous=ports,by
    info=dict(format=tag,sha256=device_check.digest(r),restored=True,
              observed=len(steps),quiet_ns=steps[9]['lo']-steps[8]['by'],
              bracket=[steps[4]['by'],steps[5]['lo']])
    if guarded:
        import release_guard
        info['counter_guard']=release_guard.audit(data,metadata_only=metadata_only)
        import mirror_guard
        info['mirror_guard']=mirror_guard.audit(data,metadata_only=metadata_only)
    return info


def certified(report):
    result=report.get('recovery')
    need(report['origin'] in ('OPERATOR','SYNTHETIC') and type(result) is dict and
         result.get('format')==(LIVE if report['origin']=='OPERATOR' else MOCK) and
         result.get('restored') is True and result['observed']==len(PHASES) and
         device_check.number(result['quiet_ns']) and result['quiet_ns']>=COOLDOWN and
         re.fullmatch('[a-f0-9]{64}',result['sha256']), 'unverified recovery report')
    a,b=result['bracket']
    need(device_check.number(a) and device_check.number(b) and
         0<a<report['device']['bracket'][0]<report['device']['bracket'][1]<b,
         'unverified recovery interval')
    import release_guard
    release_guard.certified(report)
    import mirror_guard
    mirror_guard.certified(report)
    return result
