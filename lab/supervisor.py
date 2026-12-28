if not __debug__: raise SystemExit('Verification required')
import sys,os,subprocess,resource,runpy,shutil
from pathlib import Path as P
gate=runpy.run_path('/lab/restrictions.py')['gate']
mode=sys.argv[1]
assert mode in ('preflight','qualify')
def read(n):return P(n).read_text().strip()
assert os.readlink('/proc/self/ns/net')!=read('/gate/parent')
assert read('/proc/net/dev').count(':')==1 and 'lo:' in read('/proc/net/dev')
assert len(read('/proc/net/route').splitlines())==1
assert not any(P(n).exists() for n in ('/run/user','/run/dbus','/etc/resolv.conf','/mnt','/sys'))
assert {entry.name for entry in P('/home').iterdir()} == {'lab'}
assert all(os.statvfs(n).f_flag&os.ST_RDONLY for n in ('/','/usr','/etc/fonts','/runtime','/lab','/dev'))
assert resource.getrlimit(resource.RLIMIT_NOFILE)==(256,256)
assert 'CapEff:\t0000000000000000' in read('/proc/self/status')
for key,v in [('memory.max','1073741824'),('memory.swap.max','0'),('pids.max','192'),('cpu.max','200000 100000')]:
 assert read('/gate/'+key)==v
 print('CEILING',key,v,flush=True)
for n,v in [('home',16),('tmp',96),('run',32),('var',8),('dev/shm',32),('quota',1)]:
 st=os.statvfs('/'+n)
 assert st.f_blocks*st.f_frsize==v<<20,n
 print('TMPFS',n,v,'MiB',flush=True)
print('PRIVATE_NET',os.readlink('/proc/self/ns/net'),'lo only, no external route, resolver absent, read-only root /usr /dev /runtime, nofile 256',flush=True)
env={k:os.environ[k] for k in ('PATH','HOME','USER','DISPLAY','XAUTHORITY','LANG','LC_ALL','TZ','NO_AT_BRIDGE') if k in os.environ}
if 'XAUTHORITY' in env: assert env['XAUTHORITY'].startswith(('/tmp/','/run/private/','/home/lab/'))
java=['java','-Xmx256m','-Xss512k','-XX:ActiveProcessorCount=2','-XX:+DisableAttachMechanism','-XX:-UsePerfData','-Djava.net.preferIPv4Stack=true','-Djdk.net.hosts.file=/etc/hosts','-Djava.io.tmpdir=/tmp','-Duser.home=/home/lab','-Dopensuite.test.inMemorySettings=true','-Djava.util.prefs.PreferencesFactory=opensuite.ui.PreviewPreferences','-Dopensuite.fontSize=13','-cp','/runtime']
main='opensuite.lab.LabMain'
controls='opensuite.lab.Controls'
origin='http://127.0.0.1:48171'
assert resource.getrlimit(resource.RLIMIT_FSIZE)==(8<<20,8<<20)
assert resource.getrlimit(resource.RLIMIT_CORE)==(0,0)
assert len(read('/proc/net/tcp6').splitlines())==1
assert len(read('/proc/net/tcp').splitlines())==1
assert len([r for r in read('/proc/net/snmp').splitlines() if r.startswith('Tcp:')])==2
print('NETWORK_START tcp4=0 tcp6=0 kernel_counters_present=true',flush=True)
if mode=='preflight':
 for role in ('app','observer'):
  r=subprocess.run([sys.executable,'-IB','-c',"import runpy,sys;print(runpy.run_path('/lab/restrictions.py')['gate'](sys.argv[1]))",role],stdout=subprocess.PIPE,check=True,timeout=4)
  print('FILTER',role,'LANDLOCK_ABI',int(r.stdout),flush=True)
 print('OFFLINE LANDLOCK_ABI',gate('offline'),flush=True)
 for args in [[],[origin],['http://localhost:48171'],['http://127.0.0.1:48172']]:
  r=subprocess.run(java+[main]+args,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=8)
  assert r.returncode!=0 and b'SecurityException' in r.stderr,r.stderr[:220]
  print('COLD_REFUSED',len(args),r.returncode,flush=True)
 subprocess.run(java+['-Dopensuite.test.inMemorySettings=false',controls,'negative'],env=env,check=True,timeout=8)
 subprocess.run(java+[controls,'offline'],env=env,check=True,timeout=35)
 import errno,base64
 for n in ('offline-boundaries','offline-appearance'):
  f=P('/tmp',n+'.png')
  print('IMAGE',n,base64.b64encode(f.read_bytes()).decode(),flush=True)
  f.unlink()
 assert len(read('/proc/net/tcp').splitlines())==1
 try:
  P('/quota/limit').write_bytes(b'x'*(1+2**20))
  raise AssertionError()
 except OSError as e:assert e.errno==errno.ENOSPC
 P('/quota/limit').unlink()
 fds=[]
 try:
  for i in range(257):fds.append(os.open('/dev/null',os.O_RDONLY))
  raise AssertionError()
 except OSError as e:assert e.errno==errno.EMFILE
 finally:
  for f in fds:os.close(f)
 print('PREFLIGHT_PASS no_tcp=true tmpfs_quota=ENOSPC fd_limit=EMFILE',flush=True)
else:
 assert P('/gate/approval').stat().st_mode&0o777==0o400
 assert os.statvfs('/gate/approval').f_flag&os.ST_RDONLY
 assert read('/gate/approval')=='AX-CANONICAL-UI-01F\n'+origin
 runpy.run_path('/lab/fixture.py',init_globals=globals().copy())

# JVMs have exited. All other writable areas are namespace tmpfs, destroyed at scope teardown.
for folder in [P('/home/lab')]:
 for item in folder.iterdir():
  if item.is_dir() and not item.is_symlink():shutil.rmtree(item)
  else:item.unlink()
 assert not list(folder.iterdir())
print('DISPOSABLE_HOME_EMPTY',flush=True)
