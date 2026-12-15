"""HW11. Second RX queue, no polling or release of frames during the block.

The two queues share the NIC, driver and parts of the kernel path. Agreement
can never serve as the independent loss witness required by HW10.
"""
from hashlib import sha256
from collections import Counter
import mmap
import re
import socket
import struct
import zlib

from plan import need, MS, SEC, Stop
from guard import ScopeLost, OperatorInterrupt

SOL_PACKET, RX_RING, STATS, VERSION, TIMESTAMP = 263, 5, 6, 10, 17
V2, RAW, HW, ALL = 1, 1 << 6, 1 << 31, 3
BLOCK, BLOCKS, SIZE = 65536, 256, 512
TOTAL = BLOCK * BLOCKS
CAPACITY = TOTAL // SIZE
REQ = (BLOCK, BLOCKS, SIZE, CAPACITY)
HEADER = struct.Struct('<IIIHHIIHH4x')
ADDR = struct.Struct('<H2siHBB8s')
META, BLOB = 'rx-ring.json', 'rx-ring.zlib'
TAG = 'HW11-TPACKET_V2'
LIMIT = 2112*8


def digest(b):
    return sha256(b).hexdigest()


def stats(s):
    # Reading PACKET_STATISTICS resets this socket's counters.
    return list(struct.unpack('<II', s.getsockopt(SOL_PACKET, STATS, 8)))


class Ring:
    """The caller owns the socket and context stack. Only Linux creates sockets."""
    def __init__(self, resources, s, rx, clock, mapper=None, *, release=None):
        if mapper is None:
            mapper = mmap.mmap
        name = rx['name']
        need(re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}', name)
             and name != 'nic0' and not name.startswith('vmbr')
             and rx['driver']=='igb' and rx['index']>0, 'ring interface')
        self.s, self.clock = s, clock
        self.identity = [name,rx['index'],rx['mac']]
        s.setblocking(False)
        s.setsockopt(SOL_PACKET, VERSION, V2)
        s.setsockopt(SOL_PACKET, TIMESTAMP, RAW)
        need(s.getsockopt(SOL_PACKET, VERSION)==V2 and s.getsockopt(SOL_PACKET,TIMESTAMP)==RAW,
             'ring options not confirmed')
        s.setsockopt(SOL_PACKET, RX_RING, struct.pack('<4I',*REQ))
        self.view = resources.enter_context(mapper(s.fileno(),TOTAL,flags=mmap.MAP_SHARED,
                                                    prot=mmap.PROT_READ))
        need(len(self.view)==TOTAL, 'ring mapping size')
        # Protocol zero until this bind. Never use fanout, promiscuity or a wildcard.
        if release is not None:
            import mirror_guard
            import release_guard
            need(release.tag==release_guard.LIVE and not hasattr(release,'mirror'),'HW34 live ring')
            # Remain pending if binding, later setup or the capture raises.
            release.mirror=mirror_guard.Gate(mirror_guard.LIVE)
        s.bind((name, ALL))
        try:
            need(s.getsockname()[:2]==(name,ALL),'ring binding')
        except OperatorInterrupt:
            raise
        except Exception as exc:
            raise ScopeLost('ring binding: '+str(exc)) from exc
        self.armed = clock()
        self.finished = False

    def finish(self, store, complete):
        """Post-guard snapshot. Keep even a damaged or interrupted image for diagnosis."""
        need(not self.finished,'duplicate ring snapshot')
        self.finished = True
        lo = self.clock()
        first = stats(self.s)
        raw = self.view[:]
        check = digest(self.view)
        second = stats(self.s)
        hi = self.clock()
        packed = zlib.compress(raw, 1)
        meta=dict(format=TAG,complete=complete,identity=self.identity,
                  request=list(REQ),armed_by=self.armed,lo=lo,by=hi,
                  stats=first,tail=second,sha256=digest(raw),reread=check,
                  packed=digest(packed))
        monitor=getattr(self,'monitor',None)
        try:
            if monitor is not None:
                monitor.scan(raw,meta,self.primary,self.port)
        finally:
            # Even a failed write cannot clear an already detected conflict.
            store.bytes(BLOB,packed)
            store.save('rx-ring',meta)
        if monitor is not None:
            monitor.stored()


def load(path, decode):
    files = [path/META,path/BLOB]
    need(all(p.is_file() and not p.is_symlink() for p in files),'missing ring evidence')
    need(0<files[0].stat().st_size<=4096 and 0<files[1].stat().st_size<=TOTAL+65536,
         'ring file size')
    meta, packed = (p.read_bytes() for p in files)
    return dict(meta=decode(meta),metadata_sha256=digest(meta),packed=packed)


def unpack(blob):
    # Bound output on corrupt data. Reject prefixes, concatenation and trailing bytes.
    need(type(blob) is bytes and 0<len(blob)<=TOTAL+65536,'ring packed length')
    z=zlib.decompressobj()
    try:
        raw=z.decompress(blob,TOTAL+1)
    except zlib.error as exc:
        raise Stop('ring compression') from exc
    need(z.eof and len(raw)==TOTAL and not z.unconsumed_tail and not z.unused_data,
         'ring decompressed length or trailer')
    return raw


def decode_cell(raw, pos, index):
    """Linux little-endian tpacket2_hdr, sockaddr_ll and the unstripped Ethernet frame."""
    p=pos*SIZE
    status,length,snap,mac,net,sec,ns,tci,tpid=HEADER.unpack_from(raw,p)
    need(status in (HW|1,HW|1|128),'ring status, VLAN, loss or non-HW timestamp')
    need(tci==tpid==0 and length==snap==190 and mac>=HEADER.size+ADDR.size
         and mac+14==net and net%16==0 and mac+length<=SIZE,'ring length or offsets')
    need(0<sec and ns<SEC,'ring PHC timestamp')
    family,proto,ifindex,kind,ptype,alen,addr=ADDR.unpack_from(raw,p+HEADER.size)
    need((family,proto,ifindex,kind,ptype,alen)==
         (socket.AF_PACKET,b'\x86\xdd',index,1,0,6),'ring link identity')
    frame=raw[p+mac:p+mac+length]
    need(addr[:6]==frame[6:12] and frame[12:14]==proto,'ring L2 source or type')
    return frame,sec*SEC+ns


def primary(row):
    """An independent extraction of ts[2]. The ordinary audit checks all other cmsgs."""
    marks=[bytes.fromhex(v) for level,k,v in row['cmsg'] if (level,k)==(1,37)]
    need(len(marks)==1 and len(marks[0])==48,'primary timestamp message')
    sec,ns=struct.unpack_from('<qq',marks[0],32)
    need(sec>0 and 0<=ns<SEC,'primary hardware timestamp')
    return bytes.fromhex(row['frame']),sec*SEC+ns


def compare(evidence, rx, session, end, rows):
    """No use of the private plan, TX, labels, schedule or converted timestamps for matching."""
    m=evidence['meta']
    need(type(m) is dict and set(m)=={'format','complete','identity','request','armed_by',
         'lo','by','stats','tail','sha256','reread','packed'},'ring metadata schema')
    need(m['format']==TAG and m['complete'] is True and m['request']==list(REQ)
         and all(type(v) is int for v in m['request']),'ring format or incomplete')
    need(m['identity']==[rx['name'],rx['index'],rx['mac']] and type(m['identity'][1]) is int,
         'ring identity')
    need(all(type(m[k]) is int for k in ('armed_by','lo','by'))
         and 0<m['armed_by']<=session['t0']-19*MS
         and session['end']+6*MS<=end['by']<=m['lo']<=m['by'],'ring time coverage')
    need(all(type(m[k]) is list and len(m[k])==2 and all(type(v) is int and 0<=v<2**32
             for v in m[k]) for k in ('stats','tail')),'ring statistics schema')
    packed=evidence['packed']
    need(m['packed']==digest(packed),'ring file digest')
    raw=unpack(packed)
    need(m['sha256']==digest(raw),'ring image digest')
    problems=[]
    details=[]
    def issue(text, i=None):
        if text not in problems:
            problems.append(text)
        if i is not None and len(details)<8:
            details.append([i,text])
    if m['reread']!=m['sha256'] or m['tail']!=[0,0]:
        issue('unstable snapshot')
    # Inspect the entire allocation, even on quiet trials or after a hole.
    used=[i for i in range(CAPACITY) if raw[i*SIZE:i*SIZE+4]!=b'\0\0\0\0']
    n=len(used)
    if n>LIMIT or (n and used[-1]!=n-1):
        issue('occupancy')
    if m['stats']!=[n,0]:
        issue('ring packet statistics')
    if n!=len(rows):
        issue('count disagreement')
    valid=matched=0
    left,right=[],[]
    for i,row in enumerate(rows):
        try:
            left.append(primary(row))
        except (ValueError,TypeError,KeyError,Stop,struct.error) as exc:
            issue(str(exc)[:96],i)
            left.append(None)
    last=0
    for i in used:
        try:
            frame,stamp=decode_cell(raw,i,rx['index'])
            if stamp<=last:
                issue('timestamp order',i)
            last=stamp
            valid+=1
            right.append((frame,stamp))
            if i>=len(rows):
                issue('ring-only position',i)
                continue
            if left[i] is None:
                continue
            main,t=left[i]
            if main!=frame:
                issue('frame disagreement',i)
            if t!=stamp:
                issue('stamp disagreement',i)
            if main==frame and t==stamp:
                matched+=1
        except (ValueError,TypeError,KeyError,Stop,struct.error) as exc:
            issue(str(exc)[:96],i)
    # A missing middle row shifts the suffix. Also compare multisets of complete frames.
    a,b=Counter(x[0] for x in left if x),Counter(x[0] for x in right)
    if any(v!=1 for v in a.values()) or any(v!=1 for v in b.values()):
        issue('duplicate frame')
    common=sum((a & b).values())
    equal=sum((Counter(x for x in left if x) & Counter(right)).values())
    exclusive=dict(primary=sum(a.values())-common,ring=sum(b.values())-common)
    different=common-equal
    return dict(format=TAG,ok=not problems,independent_witness=False,capacity=CAPACITY,
                planned=session['count'],primary=len(rows),occupied=n,valid_hw=valid,
                only=exclusive,same_frame_different_stamp=different,unordered_matches=equal,
                matched=matched,stats=m['stats'],tail=m['tail'],issues=problems,first=details,
                image_sha256=m['sha256'],packed_sha256=m['packed'],
                metadata_sha256=evidence['metadata_sha256'])


def required(session):
    marker=session.get('rx_ring')
    if session['origin']=='OPERATOR' or 'rx_ring' in session:
        need(marker==TAG,'HW11 RX ring required')
        return True
    return False


def certified(report):
    """Require a reconciled copy for physical replay. This cannot certify a loss."""
    r=report.get('rx_ring')
    n=report['raw']['rx']
    need(isinstance(r,dict) and r['format']==TAG and r['ok'] is True
         and r['independent_witness'] is False and r['capacity']==CAPACITY
         and not r['issues'] and not r['first'] and r['stats']==[n,0] and r['tail']==[0,0]
         and r['only']==dict(primary=0,ring=0) and r['same_frame_different_stamp']==0
         and all(type(r[k]) is int and r[k]==n for k in ('occupied','primary','matched','valid_hw','unordered_matches'))
         and r['planned']==report['planned'],'RX ring not reconciled')
    need(all(type(r[k]) is str and re.fullmatch('[a-f0-9]{64}',r[k]) for k in
             ('image_sha256','packed_sha256','metadata_sha256')),'ring fingerprints')
    return r
