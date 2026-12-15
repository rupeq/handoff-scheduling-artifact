"""Read-only preflight, restricted configuration transaction for the future operator."""
import ctypes as C
import fcntl
import os
from pathlib import Path
import re
import socket
import stat
import handle_check
import inspection
import struct
import subprocess
import sys
import time

from plan import need, Stop
from wire import SPORT, DPORT

TX = '02:00:00:00:00:01'
READ = 'INSPECT-ISOLATED-PAIR'
WRITE = 'ALLOW-HW01-48-ON-DEDICATED-CABLE'
WRITE_MF = 'ALLOW-MF10-94-ON-DEDICATED-CABLE'
WRITE_MF20 = 'ALLOW-MF20-94-ON-DEDICATED-CABLE'
WRITE_QUIET = 'ALLOW-CLOCKS-ONLY-ON-DEDICATED-CABLE'
NET = Path('/sys/class/net')
PCI = ('0x8086', '0x1533', '0x4c52', '0x1210')
COUNTERS = ('rx_packets', 'tx_packets', 'rx_errors', 'tx_errors', 'rx_dropped',
            'tx_dropped', 'rx_missed_errors', 'rx_crc_errors', 'collisions',
            'rx_fifo_errors', 'tx_fifo_errors', 'tx_carrier_errors', 'rx_length_errors')
MQ = ('root', 'handle', '100:', 'mqprio', 'num_tc', '3', 'map',
      '0', '1', *(['2'] * 14), 'queues', '1@0', '1@1', '2@2', 'hw', '0')
ETF = ('parent', '100:1', 'etf', 'clockid', 'CLOCK_TAI', 'delta', '1500000', 'offload')


def confirm_macs(tx,rx,confirm):
    for mac in (tx, rx):
        need(isinstance(mac, str) and re.fullmatch(r'(?:[a-f0-9]{2}:){5}[a-f0-9]{2}', mac)
             and not int(mac[:2], 16) & 1 and mac != '00:00:00:00:00:00', 'explicit unicast MACs')
    need(tx == TX and tx != rx and confirm == tx + ',' + rx, 'confirm ordered TX,RX')


def authorize(mode, tx, rx, confirm, permit, experiment='pilot'):
    need(mode in ('inspect', 'execute'), 'physical mode')
    confirm_macs(tx,rx,confirm)
    grants = {'pilot':WRITE, 'mf':WRITE_MF, 'mf20':WRITE_MF20, 'quiet':WRITE_QUIET}
    need(experiment in grants and (mode != 'inspect' or experiment == 'pilot'),
         'experiment mode')
    need(permit == (READ if mode == 'inspect' else grants[experiment]),
         'separate operator permission')


def command(*args):
    need(args[0] in ('ethtool', 'tc', 'ip', 'fuser'), 'unknown tool')
    return subprocess.run(args, text=True, capture_output=True, timeout=5,
                          env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})


def read(*args):
    p = command(*args)
    need(p.returncode == 0, ' '.join(args) + ' failed ' + p.stderr.strip())
    if args[:2]!=('tc','qdisc'):
        need(not p.stderr.strip(),'diagnostic warning from '+' '.join(args))
    return p.stdout.strip()


def field(path):
    return path.read_text('ascii').strip()


def dev_number(record):
    need(stat.S_ISCHR(record.st_mode),'PHC must be a character device, no symlinks')
    return handle_check.devno(f'{os.major(record.st_rdev)}:{os.minor(record.st_rdev)}')


def node_number(node):
    return dev_number(os.lstat(node))


def identity(mac):
    choices = []
    for path in NET.iterdir():
        name = path.name
        if name == 'nic0' or name.startswith('vmbr') or not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}', name):
            continue
        dev = path / 'device'
        if not (dev / 'driver').is_symlink() or (dev / 'driver').resolve().name != 'igb':
            continue
        if field(path / 'address') == mac:
            choices.append(path)
    need(len(choices) == 1, 'unique igb device missing')
    path = choices[0]
    dev = (path / 'device').resolve(strict=True)
    phcs = list((dev / 'ptp').glob('ptp[0-9]*'))
    need(len(phcs) == 1 and re.fullmatch(r'ptp[0-9]+', phcs[0].name), 'PHC discovery')
    node = '/dev/' + phcs[0].name
    phc=phcs[0]
    need(not phc.is_symlink() and phc.resolve(strict=True).parent==dev/'ptp','PHC PCI parent')
    devno=handle_check.devno(field(phc/'dev'))
    need(node_number(node)==devno,'PHC node does not match PCI sysfs')
    return dict(name=path.name, mac=mac, index=int(field(path/'ifindex')),
                driver=(dev/'driver').resolve(strict=True).name,
                pci=dev.name, ids=[field(dev/k) for k in ('vendor', 'device', 'subsystem_vendor',
                                                          'subsystem_device')], phc=node,phc_dev=devno)


def stats(name):
    path = NET / name
    return {k: int(field(path/'statistics'/k)) for k in COUNTERS} | {
        'carrier_changes': int(field(path/'carrier_changes'))}


def stamp(name, new=None):
    """Linux LP64 ifreq, native pointer in ifr_data. GET has no side effects."""
    config = (C.c_int * 3)(*(new or (0, 0, 0)))
    req = struct.pack('@16sP16x', name.encode('ascii'), C.addressof(config))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
        fcntl.ioctl(control, 0x89b1 if new is None else 0x89b0, req)
    return list(config)


def busy(indices, packet_rows, udp_rows):
    """Legacy truncated fixture rows only. Actual inspection uses inspection.free."""
    for line in packet_rows:
        cols = line.split()
        if int(cols[4]) in (0, *indices):
            return True
    for line in udp_rows:
        if int(line.split()[1].rsplit(':', 1)[1], 16) in (SPORT, DPORT):
            return True
    return False


def qdisc(name):
    return read('tc', '-d', 'qdisc', 'show', 'dev', name)


def clean_mq(text):
    rows = text.splitlines()
    return (len(rows) == 5 and re.fullmatch(r'qdisc mq 0: root(?: refcnt [1-9][0-9]*)? *', rows[0]) and
            all(re.match(r'qdisc (?:fq_codel|pfifo_fast|fq) 0: parent :(?:[1-4])\b', r)
                for r in rows[1:]) and
            all(any(f'parent :{i} ' in r+' ' for r in rows[1:]) for i in range(1, 5)))


def inventory(mac):
    p = identity(mac)
    name = p['name']
    path = NET / name
    addr, = inspection.ip_array(read('ip', '-j', '-d', 'address', 'show', 'dev', name))
    address_view=inspection.ip_port(p,addr,True)
    link, = inspection.ip_array(read('ip', '-j', '-d', 'link', 'show', 'dev', name))
    need(inspection.ip_port(p,link,False)==address_view,'address and link disagree')
    roles = ([k.name for k in path.glob('upper_*')] + [k.name for k in path.glob('lower_*')] +
             [k for k in ('master', 'bridge', 'brport', 'bonding', 'phy80211') if (path/k).exists() or (path/k).is_symlink()])
    routes=[inspection.ip_array(read('ip','-j',f,'route','show','table','all','dev',name))
            for f in ('-4','-6')]
    need(routes==[[],[]],'IPv4/IPv6 routes on dedicated interface')
    caps = read('ethtool', '-T', name)
    permanent = read('ethtool', '-P', name)
    perm = inspection.permanent(permanent)
    info = read('ethtool','-i',name)
    scope=dict(addr=address_view,permanent=permanent,driver_info=info,routes4=routes[0],routes6=routes[1])
    phc_use = command('fuser', p['phc'])
    need(phc_use.returncode == 1 and not (phc_use.stdout + phc_use.stderr).strip(),
         'busy PHC or fuser error')
    result=p | dict(perm=perm, roles=roles, link=link, address=addr['addr_info'], routes=[],scope=scope,
                    speed=field(path/'speed'), duplex=field(path/'duplex'), carrier=field(path/'carrier'),
                    caps=caps, driver_info=info,
                    idle_stats=read('ethtool','-S',name),
                    idle_queues=read('tc','-s','-d','qdisc','show','dev',name),
                    hw=stamp(name), qdisc=qdisc(name), counters=stats(name),
                    queues=len(list((path/'queues').glob('tx-*'))),
                    filters=read('tc', 'filter', 'show', 'dev', name, 'root'))
    unchanged(p)
    return result


def validate_ports(pair, expected, occupied=False):
    need(len(pair) == 2 and len(expected) == 2 and not occupied, 'occupied packet/UDP endpoint')
    if any('phc_dev' in p for p in pair):
        handle_check.distinct(pair)
    for key in ('mac', 'phc', 'pci', 'index', 'name'):
        need(pair[0][key] != pair[1][key], 'shared ' + key)
    for i, p in enumerate(pair):
        if 'scope' in p:
            inspection.port(p,i)
        link = p['link']
        name = p['name']
        need(name != 'nic0' and not name.startswith('vmbr') and
             re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}', name), 'excluded interface')
        need(p['mac'] == expected[i] == p['perm'] == link['address'] and
             link['ifname'] == name and link['ifindex'] == p['index'], 'identity mismatch')
        need(p['driver'] == 'igb' and tuple(p['ids']) == PCI and
             re.fullmatch('[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}[.][0-7]', p['pci']),
             'PCI/driver mismatch')
        need(not any((p['roles'], p['address'], p['routes'], p['filters'], link.get('master'),
                      link.get('xdp'), link.get('promiscuity'), link.get('allmulti'),
                      link.get('linkinfo'))) and
             not set(link['flags']) & {'SLAVE', 'MASTER', 'PROMISC', 'ALLMULTI', 'LOOPBACK'},
             'not a free layer-2 port')
        need(p['speed'] == '1000' and p['duplex'].lower() == 'full' and p['carrier'] == '1'
             and {'UP', 'LOWER_UP'} <= set(link['flags']), 'link not ready')
        need(p['queues'] == 4, 'four queues required')
        caps = p['caps']
        need(re.fullmatch('/dev/ptp[0-9]+', p['phc']) and
             re.search(r'(?:PTP Hardware Clock|Hardware timestamp provider index):\s*' + p['phc'][8:] + r'\b', caps)
             and 'hardware-raw-clock' in caps and
             ('hardware-transmit' if i == 0 else 'hardware-receive') in caps and
             (i == 0 or re.search(r'(?m)^\s*all\s*$', caps)), 'hardware timestamp capability')


def validate(pair, expected, occupied=False):
    validate_ports(pair,expected,occupied)
    if any('inspection' in p for p in pair):
        inspection.verify(pair)
    for p in pair:
        need(clean_mq(p['qdisc']) and p['hw']==[0,0,0] and
             all(type(n) is int for n in p['hw']), 'non-default queues or timestamps already active')


def check_bindings(pair):
    ids=[p['index'] for p in pair]
    # Do not log addresses, socket addresses in kernel memory, inodes or users.
    return {k:inspection.free(k,Path('/proc/net',k).read_text('ascii'),ids)
            for k in inspection.TABLES}


def inspect(macs, pause=2):
    need(sys.platform == 'linux' and sys.byteorder == 'little' and struct.calcsize('P') == 8
         and os.geteuid() == 0 and not sys.flags.optimize, 'Linux LP64 root, no -O')
    checks=[]
    def visit():
        lo=time.monotonic_ns()
        pair=[inventory(m) for m in macs]
        validate(pair,macs)
        handle_check.distinct(pair)
        sockets=check_bindings(pair)
        checks.append(dict(lo=lo,by=time.monotonic_ns(),sockets=sockets,ports=inspection.digest(pair)))
        return pair
    before=visit()
    time.sleep(pause)
    pair=visit()
    need(pair==before,'traffic or state change during quiet interval')
    inspection.attach(pair,checks)
    return pair


def unchanged(p):
    cur = identity(p['mac'])
    need(all(p[key] == v for key, v in cur.items()), 'device changed, manual recovery required')


class OperatorInterrupt(Stop):
    """Stop collection immediately or stop setup at the next verified boundary."""


class ScopeLost(Stop):
    """The pair failed reinspection. No more writes, even if it later appears free."""


def ready(pair,applied):
    import rollback
    try:
        ports=rollback.view(fresh(pair))
        rollback.isolation(pair,ports)
        rollback.validate_tree(ports[0]['qdisc'],True)
        need(ports[0]['qdisc']==applied, 'active TX qdisc differs from readback')
        need([p['hw'] for p in ports]==rollback.ACTIVE,'timestamp configuration changed')
        return ports
    except OperatorInterrupt:
        raise
    except Exception as exc:
        raise ScopeLost('active reinspection failed: '+str(exc)) from exc


def tagged(q):
    rows = q.splitlines()
    etf = [r for r in rows if r.startswith('qdisc etf ')]
    if not rows or not re.match(r'^qdisc mqprio 100: root(?:\s|$)', rows[0]) or len(etf) != 1:
        return False
    r = etf[0]
    return (re.findall(r'\bparent\s+(\S+)', r) == ['100:1'] and
            re.findall(r'\boffload\s+(\S+)', r) == ['on'] and
            re.findall(r'\bclockid\s+(\S+)', r) in (['TAI'], ['CLOCK_TAI']) and
            re.findall(r'\bdelta\s+(\S+)', r) in (['1500000'], ['1500000ns']) and
            re.findall(r'\bdeadline_mode\s+(\S+)', r) in ([], ['off']) and
            re.findall(r'\bskip_sock_check\s+(\S+)', r) in ([], ['off']))


def fresh(pair):
    """Both PHC handles and all capture sockets must have been closed before this call."""
    for p in pair:
        unchanged(p)
    ports=[inventory(p['mac']) for p in pair]
    check_bindings(ports)
    for p in pair:
        unchanged(p)
    return ports


def link_return(pair):
    """No interface is brought up here. A missing carrier prevents further writes."""
    for _ in range(60):
        time.sleep(.2)
        for p in pair:
            unchanged(p)
        if all(field(NET/p['name']/'carrier')=='1' for p in pair):
            return
    raise Stop('carrier did not return')


class Setup:
    """HW15. Own only acknowledged writes followed by a verified readback of both ports."""
    def __init__(self,pair,save):
        import rollback
        self.rules=rollback
        self.pair,self.save=pair,save
        self.dirty=False
        self.ended=False
        self.steps=[]
        self.current=rollback.view(pair)
        self.pending=None
        self.mq=None
        self.acquiring=False
        self.checkpoint=lambda:None
        self.conflict=None
        self.release_guard=None

    def snapshot(self):
        r=self.rules
        lo=time.monotonic_ns()
        ports=r.view(fresh(self.pair))
        r.isolation(self.pair,ports)
        by=time.monotonic_ns()
        need(0<lo<by,'non-increasing configuration clock')
        return dict(ports=ports,lo=lo,by=by,free=True)

    def verify(self,phase=None,change=None,release=False):
        """Check the previous state, allowing at most the single acknowledged change."""
        r=self.rules
        entry=self.snapshot()
        ports=entry['ports']
        if release:
            if self.release_guard is not None:
                self.release_guard.snapshot('release',[p['counters'] for p in ports])
            r.one_way(self.current,ports)
        else:
            r.traffic(self.current,ports)
        for i,p in enumerate(ports):
            desired=self.current[i]['hw']
            if change in ('tx','rx') and i==int(change=='rx'):
                desired=r.ACTIVE[i]
            elif change in ('off-tx','off-rx') and i==int(change=='off-rx'):
                desired=self.pair[i]['hw']
            need(p['hw']==desired,'unexpected hwtstamp on '+p['name'])
        q=ports[0]['qdisc']
        if change=='mq':
            r.mq_layout(self.pair[0]['qdisc'],q)
            self.mq=q
        elif change=='etf':
            r.compatible(self.mq,q)
        else:
            expected=self.pair[0]['qdisc'] if change=='default' else self.current[0]['qdisc']
            need(q==expected,'unexpected TX qdisc')
        if phase=='baseline':
            need(r.same(ports,self.current),'preflight stale')
        if phase=='settled':
            need(entry['lo']-self.steps[-1]['by']>=r.COOLDOWN and
                 r.same(self.current,ports),'not quiet after restore')
        if phase:
            self.steps.append(dict(phase=phase,**entry))
        self.current=ports

    def change(self,what,undo=False):
        """Never compensate an unacknowledged effect using a textual prefix."""
        r=self.rules
        # A new owner or unexplained change invalidates this transaction permanently.
        try:
            self.verify()
        except Exception as exc:
            self.conflict=str(exc)
            raise
        if not undo:
            self.checkpoint()
        self.pending=what
        if what in ('mq','etf','default'):
            n=self.pair[0]['name']
            if what=='default':
                read('tc','qdisc','del','dev',n,'root')
            else:
                read('tc','qdisc','replace','dev',n,*(MQ if what=='mq' else ETF))
            link_return(self.pair)
        else:
            need(what in ('tx','rx','off-tx','off-rx'),'unknown timestamp operation')
            i=int(what.endswith('rx'))
            desired=self.pair[i]['hw'] if undo else r.ACTIVE[i]
            need(stamp(self.pair[i]['name'],desired)==desired,'hwtstamp write mismatch')
        try:
            self.verify(what,what)
        except Exception as exc:
            self.conflict='unconfirmed '+what+' readback: '+str(exc)
            raise
        self.pending=None
        if not undo:
            self.checkpoint()

    def enable(self):
        need(not self.ended and not self.dirty,'setup already used')
        validate(self.pair,[p['mac'] for p in self.pair])
        self.verify('baseline')
        self.save('before',self.pair)
        self.checkpoint()
        self.dirty=True
        for what in ('mq','etf','tx','rx'):
            self.change(what)
        self.save('configured',dict(qdisc=self.current[0]['qdisc'],hw=[p['hw'] for p in self.current]))
        self.checkpoint()
        self.acquiring=True
        if self.release_guard is not None:
            self.release_guard.snapshot('armed',[p['counters'] for p in self.current])

    def restore(self):
        need(not self.ended,'recovery already attempted')
        self.ended=True
        if not self.dirty:
            return []
        r=self.rules
        errors=[]
        mirror=getattr(self.release_guard,'mirror',None)
        reply=getattr(self.release_guard,'tx_guard',None)
        try:
            # Keep this latch independent of exception chaining and the log writer.
            if reply is not None:
                fault=reply.fault
                need(not reply.checking and (fault is None or
                     (not fault['scope'] and 'row_write_error' not in fault)),
                     'HW36 unresolved TX response')
            if mirror is not None:
                mirror.check_release(self.release_guard.accepted)
            need(self.conflict is None,'prior scope conflict '+str(self.conflict))
            # If a command failed before taking effect, the previous exact state is
            # still known. If anything differs, leave both devices untouched.
            self.verify('release',release=self.acquiring)
            if mirror is not None:
                mirror.check_count(self.current[1]['counters']['rx_packets']-
                                   self.release_guard.base[1]['rx_packets'])
            self.pending=None
            for i,what in ((1,'off-rx'),(0,'off-tx')):
                if self.current[i]['hw']!=self.pair[i]['hw']:
                    self.change(what,True)
            if self.current[0]['qdisc']!=self.pair[0]['qdisc']:
                self.change('default',True)
            else:
                self.verify('default')
            time.sleep(r.COOLDOWN/1e9)
            self.verify('settled')
            validate(self.current,[p['mac'] for p in self.pair])
        except Exception as exc:
            errors.append(str(exc) or type(exc).__name__)
        record=dict(version=r.VERSION,before=r.device_check.digest(self.pair),steps=self.steps,
                    pending=self.pending,restored=not errors,errors=errors)
        if self.release_guard is not None:
            record['counter_guard']=self.release_guard.evidence()
        if mirror is not None:
            record['mirror_guard']=mirror.evidence()
        try:
            self.save('recovery',record)
        except Exception as exc:
            raise Stop('MANUAL RECOVERY REQUIRED, missing recovery log: '+str(exc)) from exc
        return errors
