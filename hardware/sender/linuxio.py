"""Physical Linux backend. No construction from a default/offline CLI path."""
from contextlib import ExitStack
import os
import socket
import struct
import time

from guard import NET, stats, unchanged, dev_number, ScopeLost, OperatorInterrupt
import handle_check
from plan import need, RESERVE, SHIFT, SEC
from wire import header
from rxring import Ring

SOL_PACKET, PACKET_STATS, AUXDATA = 263, 6, 8
SO_STAMP, SO_TXTIME = 37, 61
HW_TX_RAW_ID = 1 | (1 << 6) | (1 << 7)
HW_RX_RAW = (1 << 2) | (1 << 6)


def configure_socket(s, name, tx):
    # Socket was created with protocol 0. No wildcard ETH_P_ALL listener even briefly.
    s.setblocking(False)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 262144)
    s.setsockopt(socket.SOL_SOCKET, SO_STAMP, HW_TX_RAW_ID if tx else HW_RX_RAW)
    if tx:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_PRIORITY, 0)
        s.setsockopt(socket.SOL_SOCKET, SO_TXTIME, struct.pack('=iI', time.CLOCK_TAI, 2))
    else:
        s.setsockopt(SOL_PACKET, AUXDATA, 1)
    s.bind((name, 0 if tx else 3))     # ETH_P_ALL only at RX, bound to this device


def receive(s, tx, now):
    flags = socket.MSG_DONTWAIT | (socket.MSG_ERRQUEUE if tx else 0)
    try:
        frame, anc, flags, address = s.recvmsg(4096, 2048, flags)
    except BlockingIOError:
        return None
    by = now()
    row=dict(by=by, frame=frame.hex(), flags=int(flags),
             cmsg=[[level, kind, value.hex()] for level, kind, value in anc],
             addr=list(address[:4]) if address else [])
    if tx and address is not None:
        # Distinguish an empty tuple from a genuinely absent error-queue address.
        # Keep all fields for diagnosing an unsupported sockaddr_ll profile.
        row['addr']={'present':[v.hex() if type(v) is bytes else v for v in address]}
    if not tx:
        # Keep the actual fifth sockaddr_ll field. Missing is a recorded failure.
        row['peer']=(address[4].hex() if type(address) is tuple and len(address)==5
                     and type(address[4]) is bytes else None)
    return row


def port_current(p,fd=None):
    """Repeat the physical lookup. Never read a dynamic clock before fstat."""
    try:
        unchanged(p)
        if fd is not None:
            current=dev_number(os.fstat(fd))
            need(current==p['phc_dev'],'opened PHC differs from PCI sysfs')
            return dict(path=p['phc'],device=current,pci=p['pci'])
    except OperatorInterrupt:
        raise
    except Exception as exc:
        raise ScopeLost('PHC or interface identity lost: '+str(exc)) from exc


def address(s,p,proto):
    """The socket must refer to the current Ethernet address on the original index."""
    try:
        name,protocol,_,kind,mac=s.getsockname()
        need(name==p['name'] and protocol==proto and kind==1 and
             type(mac) is bytes and mac.hex(':')==p['mac'],'AF_PACKET binding changed')
        index=socket.if_nametoindex(name)
        need(index==p['index'] and not s.getblocking(),'AF_PACKET index or blocking state')
        return dict(name=name,index=index,mac=mac.hex(':'),protocol=protocol,
                    hardware=kind,nonblocking=True)
    except OperatorInterrupt:
        raise
    except Exception as exc:
        raise ScopeLost('socket identity lost: '+str(exc)) from exc


class Linux:
    handle_log = handle_check.LIVE

    def __init__(self, resources: ExitStack, pair, *, release=None):
        handle_check.distinct(pair)
        self.pair = pair
        self.prefix = header(*(p['mac'] for p in pair))
        self.entropy = os.urandom
        self.mono = time.monotonic_ns
        self.tai = lambda: time.clock_gettime_ns(time.CLOCK_TAI)
        self.armed = False
        self.checked_sends = 0
        self.phcs = []
        clocks = []
        self.cnt = []
        for p in pair:
            port_current(p)
            fd = os.open(p['phc'], os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
            resources.callback(os.close, fd)
            port_current(p,fd)
            self.phcs.append(fd)
            if not clocks:
                self.source_clock_fd = fd    # the existing read-only TX PHC
            cid = ((~fd) << 3) | 3
            clocks.append(lambda c=cid: time.clock_gettime_ns(c))
            for k in ('tx_packets', 'rx_packets', 'tx_errors', 'rx_errors', 'tx_dropped', 'rx_dropped'):
                fd = os.open(NET/p['name']/'statistics'/k, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
                resources.callback(os.close, fd)
                self.cnt.append(fd)
        self.now, self.rx_time = clocks
        self.sock = {}
        for role, p in zip(('rx', 'tx'), reversed(pair)):
            port_current(p)
            s = resources.enter_context(socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0))
            configure_socket(s, p['name'], role == 'tx')
            address(s,p,0 if role=='tx' else 3)
            self.sock[role] = s
        # A distinct queue, bound exclusively to the same RX. It has no TX methods here.
        port_current(pair[1])
        mirror = resources.enter_context(socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0))
        self.ring = Ring(resources, mirror, pair[1], self.now, release=release)
        address(mirror,pair[1],3)

    def verify(self,phase):
        need(phase==('finish' if self.armed else 'open'),'descriptor phase')
        self.armed=False
        lo=self.mono()
        clocks=[port_current(p,fd) for p,fd in zip(self.pair,self.phcs,strict=True)]
        tx,rx,mirror=self.sock['tx'],self.sock['rx'],self.ring.s
        a,b=self.pair
        observed=dict(clocks=clocks,
            tx=dict(**address(tx,a,0),timestamping=tx.getsockopt(socket.SOL_SOCKET,SO_STAMP),
                    priority=tx.getsockopt(socket.SOL_SOCKET,socket.SO_PRIORITY),
                    txtime=list(struct.unpack('=iI',tx.getsockopt(socket.SOL_SOCKET,SO_TXTIME,8)))),
            rx=dict(**address(rx,b,3),timestamping=rx.getsockopt(socket.SOL_SOCKET,SO_STAMP),
                    auxdata=rx.getsockopt(SOL_PACKET,AUXDATA)),
            mirror=dict(**address(mirror,b,3),version=mirror.getsockopt(SOL_PACKET,10),
                        timestamp=mirror.getsockopt(SOL_PACKET,17)))
        sample=dict(phase=phase,lo=lo,by=self.mono(),observed=observed)
        return sample

    def snapshot(self):
        return [stats(p['name']) for p in self.pair]

    def counters(self):
        return [int(os.pread(fd, 40, 0)) for fd in self.cnt]

    def packet_stats(self):
        return list(struct.unpack('=II', self.sock['rx'].getsockopt(SOL_PACKET, PACKET_STATS, 8)))

    def cross(self):
        return [self.mono(), self.tai(), self.now(), self.tai(),
                self.rx_time(), self.tai(), self.mono()]

    def send(self, frame, tai, *, target, begin):
        """HW17. The last PHC sample follows binding checks and argument construction.

        A None return timestamp means no sendmsg was attempted. A late *return*
        cannot undo a submitted packet and must fail review even if HW TX is exact.
        Clock read failures propagate instead of being mistaken for socket errno.
        """
        need(self.armed and len(frame)==190 and frame[:60]==self.prefix,'unverified socket or frame')
        need(all(type(v) is int and v>0 for v in (tai,target,begin))
             and (tai-target)%SEC==0 and begin>=target-SHIFT+500, 'TX booking request')
        limit=target-RESERVE-500
        if begin>limit:
            return None,None,0,'LATE_BEFORE_SEND'
        s=self.sock['tx']
        address(s,self.pair[0],0)
        if self.handle_log==handle_check.LIVE:
            import watch_check
            if getattr(getattr(self,'watch',None),'format',None)!=watch_check.LIVE:
                raise ScopeLost('HW31 missing live port watch')
        if hasattr(self,'watch'):
            self.watch.probe(b'S',begin)
        submit_frame=s.sendmsg
        buffers=[frame]
        control=[(socket.SOL_SOCKET,SO_TXTIME,struct.pack('=Q',tai))]
        flags=socket.MSG_DONTWAIT
        now=self.now
        call=now()
        need(call>=begin,'TX clock reversal during binding check')
        if call>limit:
            return call,None,0,'LATE_AFTER_BINDING'
        if hasattr(self,'release_guard'):
            # Leave this flag set across exceptions and ambiguous returns.
            self.release_guard.in_call=True
        try:
            size=submit_frame(buffers,control,flags)
        except OSError as exc:
            returned=now()
            need(type(exc.errno) is int and exc.errno>0,'unidentified sendmsg error')
            size,error=0,exc.errno
        else:
            returned=now()
            error=None if size==len(frame) else 'SHORT_SEND'
        self.checked_sends+=1
        need(returned>=call,'TX clock reversal during sendmsg')
        return call,returned,size,error

    def pull(self, role):
        return receive(self.sock[role], role == 'tx', self.now)

    def idle(self, remaining):
        if remaining > 350_000:
            time.sleep(.00004)
