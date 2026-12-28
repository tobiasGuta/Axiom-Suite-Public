if not __debug__: raise SystemExit('Verification required')
"""Private qualification peer and independent counters. Invoked by the contained supervisor only."""
import base64,contextlib,errno,threading,socket,time,signal,re
assert mode=='qualify' and read('/gate/approval')=='AX-CANONICAL-UI-01F\n'+origin
shared_ns=os.readlink('/proc/self/ns/net')
def application():
 gate('app')
 assert os.readlink('/proc/self/ns/net')==shared_ns and shared_ns!=read('/gate/parent')
clients=0
def tcp():
 rows=[r.split()[1:] for r in read('/proc/net/snmp').splitlines() if r.startswith('Tcp:')]
 m=dict(zip(*rows,strict=True))
 return tuple(int(m[k]) for k in ('ActiveOpens','PassiveOpens','AttemptFails'))
def audit(label,expected_clients,expected_hits,closed=False):
 a,p,f=[x-y for x,y in zip(tcp(),initial_tcp)]
 print('AUDIT',label,'active_opens',a,'passive_opens',p,'attempt_fails',f,'proxy_clients',clients,'fixture',len(hits),flush=True)
 assert not faults and (clients,len(hits))==(expected_clients,expected_hits)
 assert p==clients+len(hits) and a==p+int(closed)
 assert f==int(closed)
def listeners(*ports):
 live=sorted(row[0] for row in active() if row[2]=='0A')
 assert live==sorted('0100007F:%04X'%n for n in ports),live
 assert len(read('/proc/net/tcp6').splitlines())==1
 print('LISTENERS',live,'ipv6=0',flush=True)
def active():
 return [v.split()[1:4] for v in read('/proc/net/tcp').splitlines()[1:] if v.split()[3]!='06']
def recv(label):
 while True:
  line=j.stdout.readline(4096).strip()
  assert line,'unexpected Java exit'
  print(line,flush=True)
  if line.startswith(label):return line
  assert line.startswith(('ABSENT ','CLOSED ','INTERRUPTED_START_REFUSED'))
def command(name):
 j.stdin.write(name+'\n');j.stdin.flush()
 line=recv('CLOSED state=TERMINAL ' if name=='stop' else 'RESULT '+name+' ')
 stats={k:int(v) for k,v in re.findall(r'(\w+)=(\d+)',line)}
 if name=='stop':assert all(stats[key]==0 for key in ('records','stored','in','out','queued'))
 return stats
def wait_until(f):
 for _ in range(120):
  if f():return
  time.sleep(.015)
 raise AssertionError('deadline')
def listen(n):
 s=socket.socket()
 s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
 s.bind(('127.0.0.1',n))
 s.listen(4)
 s.settimeout(.1)
 return s
def client():
 global clients
 s=socket.socket()
 s.settimeout(4)
 s.connect(('127.0.0.1',48172))
 clients+=1
 return s
def packet(path='/',method='GET',dest=origin,host='127.0.0.1:48171',extra=''):
 return (method+' '+dest+path+' HTTP/1.1\r\nHost: '+host+'\r\n'+extra+'Connection: close\r\n\r\n').encode('ascii')
def request(data,expected):
 with client() as s:
  s.sendall(data)
  reply=b''
  while len(reply)<13000:
   try:chunk=s.recv(4096)
   except ConnectionResetError:break
   if not chunk:break
   reply+=chunk
  assert reply.startswith(('HTTP/1.1 %s '%expected).encode()),('unexpected disposition',expected,len(reply))
  return reply
stop=threading.Event()
release=threading.Event()
hits=[]
faults=[]
def serve(peer):
 while not stop.is_set():
  try:conn,_=peer.accept()
  except TimeoutError:continue
  except OSError:return
  with conn:
   try:
    conn.settimeout(3)
    data=b''
    while b'\r\n\r\n' not in data and len(data)<4096:
     chunk=conn.recv(1024)
     if not chunk:break
     data+=chunk
    method,path,_=data.split(b'\r\n')[0].decode('ascii').split()
    assert method in ('GET','HEAD')
    assert path in ('/','/catalog','/status','/large','/redirect','/short','/broken','/oversize','/hold','/upgrade','/trailing')
    assert data==(method+' '+path+' HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n').encode()
    hits.append((method,path))
    if path=='/hold':release.wait(3)
    body={'/':b'Synthetic laboratory\n\nLocal fixture is ready.\nOnly disposable sample data is available.\n',
          '/catalog':b'Synthetic catalog\n\nA-01    Notebook     12 units\nB-02    Pencil       24 units\nC-03    Folder       18 units\n',
          '/large':b'x'*8192}.get(path,b'Synthetic status\nReady\n')
    n={'/short':500,'/oversize':8193}.get(path,len(body))
    head=('HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: '+str(n)+'\r\nConnection: close\r\n\r\n').encode()
    answer=head+(body if method=='GET' else b'')
    if path=='/redirect':answer=b'HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:48173/\r\nContent-Length: 0\r\n\r\n'
    if path=='/upgrade':answer=b'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n'
    if path=='/broken':answer=b'HTTP/1.1 200 OK\nBad\n\n'
    if path=='/trailing':answer+=b'excess'
    conn.sendall(answer)
   except (BrokenPipeError,ConnectionResetError):pass
   except Exception as e:faults.append(type(e).__name__)
def usage(name):
 info=read('/proc/%d/status'%j.pid)
 fields={k:v for k,v in re.findall(r'^(VmHWM|VmRSS|Threads|FDSize):\s+(\d+)',info,re.M)}
 try:fds=len(list(P('/proc/%d/fd'%j.pid).iterdir()))
 except PermissionError:fds='cross-role-access-denied'
 print('SAMPLE',name,fields,'fds',fds,
       'cgroup_bytes',read('/gate/memory.current'),'pids_peak',read('/gate/pids.peak'),
       'tmp_used',sum((os.statvfs('/'+a).f_blocks-os.statvfs('/'+a).f_bfree)*os.statvfs('/'+a).f_frsize for a in ['home','tmp','run','var','dev/shm','quota']),flush=True)
assert not active()
listeners()
initial_tcp=tcp()
assert initial_tcp==(0,0,0)
j=subprocess.Popen(java+[controls,origin],env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,preexec_fn=application)
print('KERNEL app bind=48172 connect=48171 observer bind=48171 connect=48172 LANDLOCK_ABI',gate('observer'),flush=True)
assert os.readlink('/proc/self/ns/net')==shared_ns
print('SAME_PRIVATE_NET app_preexec_and_observer',shared_ns,flush=True)
peers=[listen(48171)]
threads=[threading.Thread(target=serve,args=(peers[0],)) for _ in range(2)]
for t in threads:t.start()
try:
 recv('READY 0')
 listeners(48171,48172)
 audit('start',0,0)
 assert command('stats')['records']==0
 assert b'Synthetic' in request(packet(),200)
 assert request(packet('/status','HEAD'),200).endswith(b'\r\n\r\n')
 assert b'Synthetic' in request(packet('/catalog'),200)
 assert hits==[('GET','/'),('HEAD','/status'),('GET','/catalog')]
 audit('proxy',3,3)
 command('show')
 assert len(hits)==3
 command('send')
 wait_until(lambda:len(hits)==4)
 assert hits[-1]==('GET','/catalog')
 time.sleep(.15)
 assert command('appearance')['records']==4
 audit('manual',3,4)
 print('PASS PROXY_GET_HEAD HISTORY TARGET MANUAL_REPEATER 4 exchanges')
 for name,data,code in [
   ('other port',packet(dest='http://127.0.0.1:48173',host='127.0.0.1:48173'),403),
   ('listener',packet(dest='http://127.0.0.1:48172'),403),
   ('loopback alias',packet(dest='http://127.0.0.2:48171'),403),
   ('name',packet(dest='http://localhost:48171'),403),
   ('foreign',packet(dest='http://outside.invalid:48171'),403),
   ('authority',packet(dest='http://user@127.0.0.1:48171'),403),
   ('HTTPS',packet(dest='https://127.0.0.1:48171'),403),
   ('file',packet(dest='file:'),403),
   ('CONNECT',packet(method='CONNECT'),405),('POST',packet(method='POST'),405),
   ('version',packet().replace(b'HTTP/1.1',b'HTTP/2.0'),400),
   ('Host conflict',packet(host='127.0.0.1:48173'),400),
   ('duplicate Host',packet(extra='Host: 127.0.0.1:48171\r\n'),400),
   ('upgrade',packet(extra='Upgrade: websocket\r\n'),400),
   ('credential',packet(extra='Cookie: synthetic\r\n'),400),
   ('transfer',packet(extra='Transfer-Encoding: chunked\r\n'),400),
   ('body',packet(extra='Content-Length: 99999\r\n'),413),
   ('oversized',packet(extra='X: '+'a'*4200+'\r\n'),431),
   ('invalid path',packet('//other'),403),('bare LF',packet().replace(b'\r\n',b'\n'),400)]:
  request(data,code);print('REJECT',name,code)
 audit('input-rejections',23,4)
 for path in ['/redirect','/upgrade','/short','/oversize','/broken','/trailing']:
  request(packet(path),502);print('REJECT fixture',path,502)
 audit('response-rejections',29,10)
 assert len(hits)==10 and command('stats')['records']==4
 for _ in range(14):request(packet(),200)
 assert command('stats')['records']==12
 for _ in range(4):request(packet('/large'),200)
 stats=command('stats')
 assert stats['stored']<=24576 and stats['records']==2 and stats['evicted']==20
 print('PASS both history ceilings and remote rejection isolation',flush=True)
 audit('history',47,28)
 usage('history')
 command('stop')
 recv('JOINED 0')
 recv('READY 1')
 listeners(48171,48172)
 assert command('stats')['records']==0
 def saturate(stack):
  initial=len(hits)
  for i in range(4):
   s=stack.enter_context(client());s.sendall(packet('/hold'))
   if i==1:wait_until(lambda:len(hits)==initial+2)
  time.sleep(.15)
  a=command('stats')
  assert a['queued']==2 and a['in']==4 and a['out']==2 and a['peakBuffers']==32768
  request(packet(),503)
  command('refuse')
  assert len(hits)==initial+2
  audit('saturated',52,30)
  usage('saturated')
 with contextlib.ExitStack() as stack:
  saturate(stack)
  assert command('stop')['cancelled']==2
  recv('JOINED 1')
  release.set()
 recv('READY 2')
 peers[0].close()
 for t in threads[:2]:t.join(1)
 assert all(not t.is_alive() for t in threads[:2])
 listeners(48172)
 audit('post-cancellation',52,30)
 request(packet(),502)
 audit('fixture-closed',53,30,True)
 assert command('stats')['records']==0
 print('PASS fixture unavailable no evidence publication')
 command('stop')
 recv('JOINED 2')
 recv('JAVA_OK')
 assert j.wait(timeout=3)==0
 print('PASS saturated proxy plus manual refusal, active cancellation and queue drain',flush=True)
finally:
 release.set();stop.set()
 if j.poll() is None:j.kill();j.wait()
 for peer in peers:peer.close()
 for t in threads:t.join(2)
assert all(not t.is_alive() for t in threads) and not faults,faults
wait_until(lambda:not active())
listeners()
audit('shutdown',53,30,True)
print('TIME_WAIT',len(read('/proc/net/tcp').splitlines())-1)
print('INDEPENDENT_COUNTS denied=0 authorized='+str(len(hits))+' fixture_threads=0 active_tcp=0 JVM_reaped=true',flush=True)
for file in sorted(P('/tmp').glob('0*-*.png')):
 print('IMAGE',file.stem,base64.b64encode(file.read_bytes()).decode(),flush=True)
 file.unlink()
print('RUNTIME_PASS',flush=True)
