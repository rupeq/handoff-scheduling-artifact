"""One isolated L2 timing experiment. No ETF, no clock setting, no HW36 qualification."""
from contextlib import ExitStack
from pathlib import Path
import os,json,time,socket,struct,statistics,sys,signal
import guard,linuxio
from plan import need,specification,SLOTS
from reference import U,T
macs=['02:00:00:00:00:01','02:00:00:00:00:02']
names=['exampletx','examplerx']
active=[[0,1,0],[0,0,1]]
ether=0x88b5
prefix=bytes.fromhex((macs[1]+macs[0]).replace(':',''))+struct.pack('!H',ether)
mono=time.monotonic_ns
def save(name,v):
 with (dest/name).open('x') as f:json.dump(v,f,indent=2)
def clocktest(pair):
 with ExitStack() as stack:
  ids=[]
  for p in pair:
   fd=os.open(p['phc'],os.O_RDONLY|os.O_NOFOLLOW)
   stack.callback(os.close,fd)
   linuxio.port_current(p,fd)
   ids.append(((~fd)<<3)|3)
  rows=[]
  for _ in range(201):
   row=[]
   for cid in ids:
    a=mono(); x=time.clock_gettime_ns(cid); b=mono()
    row.append([a,x,b])
   rows.append(row)
   time.sleep(.01)
  return rows
def stats(rows):
 result=[]
 for col in zip(*rows):
  widths=[b-a for a,x,b in col]
  a,x,b=col[0]; c,y,d=col[-1]
  dt=(c+d-a-b)/2
  need(all(i[1]<j[1] for i,j in zip(col,col[1:])),'clock reversal')
  need(max(widths)<1000000 and abs(y-x-dt)<dt*.0001,'unstable clock')
  result.append(dict(width_ns=statistics.median(widths),max_width_ns=max(widths),ppm=((y-x)/dt-1)*1e6))
 return result
def collect(s,tx,frame,i):
 end=mono()+25000000
 while True:
  msg=linuxio.receive(s,tx,mono)
  if msg: break
  need(mono()<end,'missing timestamp '+str((i,tx)))
  time.sleep(.0001)
 save(('%02d'%i)+('-tx' if tx else '-rx')+'.json',msg)
 need(msg['frame']==frame.hex() and not msg['flags'] & (socket.MSG_TRUNC|socket.MSG_CTRUNC),'frame')
 if not tx: need(msg['addr'][:3]==[names[1],ether,0] and msg['peer']==macs[0].replace(':',''),'RX identity')
 stamps=[bytes.fromhex(v) for l,t,v in msg['cmsg'] if (l,t)==(1,37)]
 need(len(stamps)==1,'timestamp count')
 sec,ns=struct.unpack('=6q',stamps[0])[4:]
 need(sec>0 and 0<=ns<10**9,'no hardware timestamp')
 if tx:
  errs=[bytes.fromhex(v) for l,t,v in msg['cmsg'] if (l,t)==(263,16)]
  need(len(errs)==1 and struct.unpack_from('=IBBBBII',errs[0])==(42,4,0,0,0,0,i),'TX acknowledgement')
 return sec*10**9+ns
def checklink(p):
 guard.unchanged(p)
 path=Path('/sys/class/net')/p['name']
 need(not (path/'master').exists() and (path/'carrier').read_text().strip()=='1' and not list(path.glob('upper_*')),'link')
def run(pair,plan):
 with ExitStack() as stack:
  socks=[]
  for i,p in enumerate(pair):
   s=stack.enter_context(socket.socket(socket.AF_PACKET,socket.SOCK_RAW,0))
   s.setblocking(False)
   s.setsockopt(1,37,[linuxio.HW_TX_RAW_ID,linuxio.HW_RX_RAW][i])
   s.bind((p['name'],ether if i else 0))
   socks.append(s)
  tx,rx=socks
  start=mono()+200000000
  values=[]
  for i,(pol,slot,tick) in enumerate(plan):
   target=start+tick*100000000
   time.sleep(max(0,(target-mono()-5000000)/1e9))
   for j,p in enumerate(pair):
    checklink(p); linuxio.address(socks[j],p,ether if j else 0)
    need(guard.stamp(p['name'])==active[j],'stamp mode')
   frame=prefix+os.urandom(176)
   need(linuxio.receive(rx,False,mono) is None and linuxio.receive(tx,True,mono) is None,'unmatched data')
   time.sleep(max(0,(target-mono()-250000)/1e9))
   while mono()<target:pass
   begin=mono()
   need(begin-target<2000000,'late wake')
   need(tx.send(frame)==190,'send')
   t=collect(tx,True,frame,i)
   r=collect(rx,False,frame,i)
   values.append(dict(policy=pol,slot=slot,tick=tick,host_target=target,host_begin=begin,tx=t,rx=r))
   if i:
    for key in ('tx','rx'):
     need(abs((values[-1][key]-values[-2][key])-(target-values[-2]['host_target']))<5000000,'interval')
  time.sleep(.1)
  need(linuxio.receive(rx,False,mono) is None and linuxio.receive(tx,True,mono) is None,'extra data')
  need(struct.unpack('=II',rx.getsockopt(263,6,8))==(48,0),'packet loss')
  save('frames.json',values)
  return values
def main():
 _,_,_,cases,count=specification('pilot')
 plan=[(p,t,i*34+t) for i,(p,x,k) in enumerate(cases) for t in SLOTS[p]]
 need(SLOTS==dict(U=U,T=T) and count==len(plan)==48,'invalid control')
 if len(sys.argv)==1: print('plan ok',len(plan));return
 need(sys.argv[1:]==['LINK-CAL-48',','.join(macs)],'scope')
 dest.mkdir(mode=0o700)
 save('plan.json',plan)
 pair=guard.inspect(macs)
 save('before.json',pair)
 need([p['name'] for p in pair]==names and [p['pci'] for p in pair]==['0000:0e:00.0','0000:0c:00.0'],'physical identity')
 rows=clocktest(pair);save('pre.json',rows);print('pre',stats(rows),flush=True)
 guard.check_bindings(pair)
 changed=[]
 try:
  for i,p in enumerate(pair):
   checklink(p)
   need(guard.inventory(macs[i])=={k:v for k,v in p.items() if k!='inspection'},'preflight changed')
   changed.append(i)
   need(guard.stamp(names[i],active[i])==active[i],'stamp setup')
  values=run(pair,plan)
 finally:
  for i in reversed(changed):
   checklink(pair[i]); state=guard.stamp(names[i])
   if state==active[i]:need(guard.stamp(names[i],[0,0,0])==[0,0,0],'restore')
   else:need(state==[0,0,0],'unexpected stamp state')
  print('stamp state',[guard.stamp(n) for n in names],flush=True)
 post=clocktest(pair);save('post.json',post);print('post',stats(post))
 after=guard.inspect(macs)
 save('after.json',after)
 for i,p in enumerate(pair):
  delta={k:v-p['counters'][k] for k,v in after[i]['counters'].items() if v!=p['counters'][k]}
  print('counter delta',delta)
  need(delta=={['tx_packets','rx_packets'][i]:48},'unexpected counters')
  need(after[i]['qdisc']==p['qdisc'],'qdisc')
 for k in ('tx','rx'):
  e=[b[k]-a[k]-(b['tick']-a['tick'])*100000000 for a,b in zip(values,values[1:])]
  print(k,len(e),'interval error ns, median absolute and max absolute',statistics.median(map(abs,e)),max(map(abs,e)))
 print('LINK-CAL PASS')
dest=Path('../linkcal01')
if __name__=='__main__':main()
