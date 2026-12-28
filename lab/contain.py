if not __debug__: raise SystemExit('Verification required')
"""Outer supervisor. No auto-elevation or fallback to a host run."""
import os,sys,hashlib,stat,struct,subprocess,resource
from pathlib import Path as P
e=P.cwd().parent
assert P.cwd()==e/'operation' and P.cwd().stat().st_uid==os.getuid() and stat.S_IMODE(P.cwd().stat().st_mode)==0o700
root=e/'runtime'
mode=sys.argv[1]
assert mode in ('preflight','qualify') and os.uname().machine=='x86_64'
assert P('/sys/fs/selinux/enforce').read_text().strip()=='1'
assert e.stat().st_uid==os.getuid() and stat.S_IMODE(e.stat().st_mode)==0o700
files=[P(i) for i in ['contain.py','restrictions.py','supervisor.py','fixture.py','desktop.sh','launch.sh']]+[e/'runtime.sha256']
digest=hashlib.sha256(b''.join(hashlib.sha256(p.read_bytes()).digest() for p in files)).hexdigest()
print('RUNTIME_INPUTS',digest,flush=True)
if mode=='qualify':
 grant=P.cwd()/'approval'
 assert grant.is_file() and not grant.is_symlink() and grant.stat().st_uid==os.getuid() and grant.stat().st_nlink==1
 assert stat.S_IMODE(grant.stat().st_mode)==0o400 and grant.read_bytes()==b'AX-CANONICAL-UI-01F\nhttp://127.0.0.1:48171\n'
 record=(P.cwd()/'ready.log').read_text()
 assert 'PREFLIGHT_PASS' in record and 'RUNTIME_INPUTS '+digest in record and 'CONTAINER_EXIT_OK' in record
pins={e/n:h for h,n in (line.split('  ',1) for line in (e/'runtime.sha256').read_text().splitlines())}
assert not root.is_symlink() and not any(f.is_symlink() for f in root.rglob('*'))
assert pins=={p:hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob('*') if p.is_file()}
cg=P('/sys/fs/cgroup'+P('/proc/self/cgroup').read_text().strip().split('::')[1])
def limits():
 for key,v in [('memory.max','1073741824'),('memory.swap.max','0'),('pids.max','192'),('cpu.max','200000 100000')]:
  assert (cg/key).read_text().strip()==v
limits()
props=subprocess.check_output(['/usr/bin/systemctl','--user','show',cg.name,'-p','RuntimeMaxUSec','-p','KillMode'],text=True)
assert 'RuntimeMaxUSec=2min' in props and 'KillMode=control-group' in props
print('SCOPE',cg.name,*props.strip().splitlines(),'hard_timeout=105s',flush=True)
args=['/usr/bin/bwrap','--unshare-all','--unshare-user','--disable-userns','--assert-userns-disabled','--cap-drop','ALL','--new-session','--die-with-parent','--clearenv']
for k,v in dict(PATH='/usr/lib/jvm/java-25-openjdk/bin:/usr/bin',HOME='/home/lab',USER='lab',LANG='C.UTF-8',LC_ALL='C.UTF-8',TZ='UTC',XDG_RUNTIME_DIR='/run/private',GSETTINGS_BACKEND='memory',LIBGL_ALWAYS_SOFTWARE='1',NO_AT_BRIDGE='1',GIO_USE_VFS='local',XWAYLAND_NO_GLAMOR='1',__EGL_VENDOR_LIBRARY_FILENAMES='/usr/share/glvnd/egl_vendor.d/50_mesa.json').items():args+=['--setenv',k,v]
def bind(p,t):
 assert p.exists() and p.resolve()==p.absolute(),p
 args.extend(['--ro-bind',str(p.absolute()),t])
def data(text,name):
 fd=os.memfd_create('lab',0)
 os.write(fd,text.encode())
 os.lseek(fd,0,0)
 args.extend(['--ro-bind-data',str(fd),name])
for n in ('/usr','/etc/fonts','/etc/java','/etc/crypto-policies','/etc/ld.so.cache'):
 bind(P(n),n)
for n in ['lib','lib64','bin']:args+=['--symlink','usr/'+n,'/'+n]
data('lab:x:%s:%s::/home/lab:/bin/false\n'%(os.getuid(),os.getgid()),'/etc/passwd')
data('lab:x:%s:\n'%os.getgid(),'/etc/group')
data('127.0.0.1 localhost\n','/etc/hosts')
data('hosts: files\npasswd: files\ngroup: files\n','/etc/nsswitch.conf')
data('696f6c617465646c616272756e74696d\n','/etc/machine-id')
args+=['--proc','/proc','--dev','/dev']
for n,size in [('home',16),('tmp',96),('run',32),('var',8),('dev/shm',32),('quota',1)]:
 args+=['--size',str(size<<20),'--tmpfs','/'+n]
args+=['--dir','/home/lab','--dir','/run/private','--dir','/var/tmp']
for key in ('memory.max','memory.swap.max','memory.current','memory.peak','cpu.max','cpu.stat','pids.max','pids.peak'):
 bind(cg/key,'/gate/'+key)
bind(root,'/runtime')
for n in ('supervisor.py','restrictions.py','fixture.py','desktop.sh'):bind(P(n),'/lab/'+n)
if mode=='qualify':bind(grant,'/gate/approval')
data('contained\n','/gate/verified')
data(os.readlink('/proc/self/ns/net'),'/gate/parent')
args+=['--chdir','/tmp','--remount-ro','/dev','--remount-ro','/','--','/usr/bin/bash','/lab/desktop.sh',mode]
resource.setrlimit(resource.RLIMIT_NOFILE,(256,256))
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
resource.setrlimit(resource.RLIMIT_FSIZE,(8<<20,8<<20))
# Only bounded line records and five fixed, size-checked PNGs cross the namespace.
import base64,time
start=time.monotonic()
previews={}
names={'01-boundaries','02-site-map','03-history','04-repeater','05-appearance'}
names.update([n+"-wide" for n in names])
child=subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,pass_fds=tuple(int(args[i+1]) for i,x in enumerate(args) if x=='--ro-bind-data'),env={'PATH':'/usr/bin','LC_ALL':'C'})
try:
 for i in range(600):
  line=child.stdout.readline(2<<20)
  if not line:break
  assert line.endswith(b'\n')
  if line.startswith(b'IMAGE '):
   _,name,payload=line.strip().split(b' ')
   name=name.decode()
   if mode=='qualify':
    assert name in names
    names.remove(name)
   else:assert name in ('offline-boundaries','offline-appearance') and name not in previews
   content=base64.b64decode(payload,validate=True)
   assert content[:8]==b'\x89PNG\r\n\x1a\n' and struct.unpack('>II',content[16:24])==((1920,1080) if name.endswith('-wide') or name=='offline-appearance' else (1366,768))
   if mode=='qualify':
    with (P.cwd()/'screenshots'/(name+'.png')).open('xb') as f:f.write(content)
   else:previews[name]=content
   print('CAPTURED',name,len(content),flush=True)
  else:
   assert len(line)<=4096
   print(line.decode().strip(),flush=True)
 else:raise RuntimeError('log budget')
 rc=child.wait(timeout=5)
finally:
 if child.poll() is None:child.kill();child.wait()
limits()
print('MEASURE elapsed_s',round(time.monotonic()-start,3),'cpu.stat',(cg/'cpu.stat').read_text().strip().replace('\n',' '),'pids.events',(cg/'pids.events').read_text().strip().replace('\n',' '),flush=True)
print('CGROUP_EXIT',rc,'peak_bytes',(cg/'memory.peak').read_text().strip(),'peak_tasks',(cg/'pids.peak').read_text().strip(),(cg/'memory.events').read_text().strip().replace('\n',' '),flush=True)
assert rc==0 and (mode!='qualify' or not names)
if mode=='preflight':
 assert len(previews)==2
 for name,content in previews.items():
  with (P.cwd()/'screenshots'/(name+'.png')).open('wb') as f:f.write(content)
print('CONTAINER_EXIT_OK')
