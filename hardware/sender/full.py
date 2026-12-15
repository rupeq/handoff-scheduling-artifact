"""L2 local PHC measurement on the dedicated pair, no ETF or clock changes."""
import csv,itertools,shutil,gc,os,sys,time,json,socket,struct,fcntl,random,signal,hashlib
from pathlib import Path
from contextlib import ExitStack
base=Path(__file__).resolve().parent
sys.path.insert(0,str(base))
import linkcal as link,guard,linuxio,wire
from plan import Fifo,need
from reference import reference,T

from local48 import local_service
S=100000000
macs=link.macs
active=link.active
dest=Path('raw')
def plan():
 rng=random.Random(151226)
 blocks=[(x,k) for x in itertools.combinations(range(32),2) for k in range(10)]
 rng.shuffle(blocks)
 rows=[]
 for x,k in blocks:
  order=list('PF'); rng.shuffle(order)
  rows.extend((x,k,p) for p in order)
 return rows
def fifo(k,p):
 q=Fifo('M' if p=='P' else 'F',k,10)
 if p=='P' and k==9:q.branch='real+tail'
 return q
def oracle(x,k,p):
 if p=='F':return reference(p,x,k)[0]
 if k<9:return T
 return tuple(sorted(x+tuple(sorted(set(range(32))-set(x),reverse=True)[:6])))
def dry():
 need(hashlib.sha256((base.parent/'expected.csv').read_bytes()).hexdigest()=='b2cb46af385f6ee29f5092dfed9b4b25ccf468b747053fb686751cb05ceead50','reference digest')
 with open(base.parent/'expected.csv') as fh:
  refs={ (tuple(map(int,r['arrivals'].split())),int(r['label']),r['policy']):r for r in csv.DictReader(fh) if r['policy'] in ('P','F') and len(r['arrivals'].split())==2}
 need(len(refs)==9920 and set(plan())==set(refs),'complete pairs')
 totals={'P':0,'F':0}
 for x,k,p in plan():
  q=fifo(k,p); events=[]
  for t in range(32):
   q.admit(t,b'a'*90 if t in x else None)
   e=q.decide(t)
   if e is not None:events.append((t,e[0]))
  q.finish()
  ref=refs[x,k,p]
  service=[t for t,a in events if a>=0]
  need(len(events)==8 and sum(1<<t for t,a in events)==int(ref['mask_hex'],16) and service==list(map(int,ref['service'].split())),'reference service')
  totals[p]+=sum(service)-sum(x)
  need(tuple(t for t,a in events)==oracle(x,k,p) and tuple(a for t,a in events if a>=0)==x,'oracle')
 need(len(plan())==9920,'plan size')
 need(totals=={'P':16848,'F':15882},'paper totals')
 print('offline OK',len(refs),totals,flush=True)
def acquire(pair,stack):
 txp=pair[0]
 fd=os.open(txp['phc'],os.O_RDONLY|os.O_NOFOLLOW)
 stack.callback(os.close,fd); linuxio.port_current(txp,fd)
 cid=((~fd)<<3)|3
 def now():return time.clock_gettime_ns(cid)
 def wait(t):
  gap=t-now()
  if gap>3500000:time.sleep((gap-3000000)/1e9)
  while now()<t: pass
 socks=[]
 for i,p in enumerate(pair):
  s=stack.enter_context(socket.socket(socket.AF_PACKET,socket.SOCK_RAW,0))
  s.setblocking(False)
  s.setsockopt(1,37,[linuxio.HW_TX_RAW_ID,linuxio.HW_RX_RAW][i])
  s.bind((p['name'],link.ether if i else 0))
  socks.append(s)
 tx,rx=socks
 rd,wr=os.pipe2(os.O_NONBLOCK|os.O_CLOEXEC)
 stack.callback(os.close,rd);stack.callback(os.close,wr)
 key=os.urandom(32)
 with (dest/'private.key').open('xb') as f:f.write(key)
 aes=wire.AES(key); prefix=link.prefix+os.urandom(46)
 aes.packet(prefix,0,0,-1,bytes(90),os.urandom(12))
 out=stack.enter_context((dest/'events.jsonl').open('x',buffering=1))
 idx=0; last_rx=0; last_tx=0
 gc.collect();gc.disable()
 need(os.sched_getaffinity(0)=={7},'affinity')
 os.sched_setscheduler(0,os.SCHED_RR,os.sched_param(10))
 stack.callback(os.sched_setscheduler,0,os.SCHED_OTHER,os.sched_param(0))
 print('RR',os.sched_getparam(0),'cpu',os.sched_getaffinity(0),flush=True)
 start=now()+250000000
 for w,(x,k,pol) in enumerate(plan()):
  if w%20==0:
   need(shutil.disk_usage(dest).free>5*1024**3 and os.statvfs(dest).f_favail>250000,'disk headroom')
   for role,p in enumerate(pair):
    delta={k:v-p['counters'][k] for k,v in guard.stats(p['name']).items() if v!=p['counters'][k]}
    need(delta==({['tx_packets','rx_packets'][role]:idx} if idx else {}),'unexpected traffic')
   os.fsync(out.fileno())
  origin=start+w*34*S
  q=fifo(k,pol); arrivals={}; word=[]
  for t in range(32):
   edge=origin+t*S
   wait(edge-15000000)
   linuxio.port_current(txp,fd)
   for i,p in enumerate(pair):
    link.checklink(p);linuxio.address(socks[i],p,link.ether if i else 0)
    need(guard.stamp(p['name'])==active[i],'stamp mode')
   need(linuxio.receive(rx,False,link.mono) is None and linuxio.receive(tx,True,link.mono) is None,'unmatched data')
   need(now()<edge,'precheck overrun')
   wait(edge+2000)
   payload=None
   if t in x:
    v=os.urandom(90)
    release=now()
    n=os.write(wr,v); written=now()
    payload=os.read(rd,90); r=now()
    q.admit(t,payload); a=now()
    need(n==90 and payload==v and edge+500<=release<=written<=r<=a<=edge+199500,'input timing')
    arrivals[t]=dict(release=release,written=written,r=r,a=a,digest=wire.digest(payload))
   else:q.admit(t,None)
   event=q.decide(t)
   row=dict(window=w,policy=pol,label=k,slot=t,edge=edge,arrival=arrivals.get(t))
   if event is not None:
    src,data=event
    data=data if src>=0 else os.urandom(90)
    frame=aes.packet(prefix,w,t,src,data,os.urandom(12))
    need(len(frame)==190 and frame[:14]==link.prefix,'scope')
    wait(edge+400000)
    begin=now()
    need(begin<edge+2000000,'late wake')
    need(tx.send(frame)==190,'send')
    returned=now()
    xt=link.collect(tx,True,frame,idx)
    yr=link.collect(rx,False,frame,idx)
    by=now()
    need(last_rx<yr and last_tx<xt and begin<=xt<=by<edge+S-500 and xt<edge+2000000,'timing')
    last_rx=yr;last_tx=xt
    need(aes.open(prefix,frame)==(w,t,src,wire.digest(data)),'auth')
    row.update(index=idx,src=src,begin=begin,returned=returned,tx=xt,rx=yr,rx_by=by)
    if src>=0:
     rec=arrivals[src];need(rec['digest']==wire.digest(data),'content')
     row['service']=local_service(edge,S,src,t,rec['r'],rec['a'],xt,by)
    word.append(t);idx+=1
   print(json.dumps(row),file=out)
  q.finish()
  need(tuple(word)==oracle(x,k,pol),'control')
  print(w+1,pol,k,x,idx,time.time_ns(),flush=True)
  if (w+1)%2==0:
   with open('progress.tmp','w') as f:json.dump(dict(windows=w+1,frames=idx,total=9920,unix=time.time()),f)
   os.replace('progress.tmp','progress.json')
 gc.enable()
 time.sleep(.15)
 need(idx==79360 and linuxio.receive(rx,False,link.mono) is None and linuxio.receive(tx,True,link.mono) is None,'final counts')
 need(struct.unpack('=II',rx.getsockopt(263,6,8))==(idx,0),'packet loss')
def live():
 raise RuntimeError('Offline review copy')
 need(sys.argv[1:]==['LOCAL-ONLY-79360',','.join(macs)] and not sys.flags.optimize and os.geteuid()==0,'scope')
 os.umask(0o077)
 lock=os.open('/run/lock/dual-i210-hw01.lock',os.O_RDONLY|os.O_NOFOLLOW)
 fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
 need(shutil.disk_usage('.').free>8*1024**3 and os.statvfs('.').f_favail>450000,'preflight disk')
 dest.mkdir(mode=0o700);link.dest=dest
 link.save('plan.json',plan())
 pair=guard.inspect(macs)
 link.save('before.json',pair)
 need([p['name'] for p in pair]==link.names and [p['pci'] for p in pair]==['0000:0e:00.0','0000:0c:00.0'] and [p['phc'] for p in pair]==['/dev/ptp1','/dev/ptp0'],'identity')
 pre=link.clocktest(pair);link.save('pre.json',pre);print(link.stats(pre),flush=True)
 guard.check_bindings(pair)
 changed=[]
 def stop(*args):raise InterruptedError
 signal.signal(signal.SIGTERM,stop)
 try:
  for i,p in enumerate(pair):
   link.checklink(p)
   need(guard.inventory(macs[i])=={k:v for k,v in p.items() if k!='inspection'},'preflight changed')
   changed.append(i)
   need(guard.stamp(p['name'],active[i])==active[i],'stamp setup')
  with ExitStack() as stack:acquire(pair,stack)
 finally:
  signal.signal(signal.SIGTERM,signal.SIG_IGN)
  for i in reversed(changed):
   link.checklink(pair[i]);name=pair[i]['name'];v=guard.stamp(name)
   if v==active[i]:need(guard.stamp(name,[0,0,0])==[0,0,0],'restore')
   else:need(v==[0,0,0],'unexpected stamp state')
  print('restored',[guard.stamp(n) for n in link.names],flush=True)
 post=link.clocktest(pair);link.save('post.json',post);print(link.stats(post))
 after=guard.inspect(macs);link.save('after.json',after)
 for i,p in enumerate(pair):
  diff={k:v-p['counters'][k] for k,v in after[i]['counters'].items() if v!=p['counters'][k]}
  print(diff)
  need(diff=={['tx_packets','rx_packets'][i]:79360} and after[i]['qdisc']==p['qdisc'],'counters')
 print('LOCAL FULL CAPTURE COMPLETE')
if __name__=='__main__':
 dry()
 if len(sys.argv)>1:live()
