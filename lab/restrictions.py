if not __debug__: raise SystemExit('Verification required')
import ctypes as c, os, socket,struct
lib=c.CDLL(None,use_errno=True)
def gate(role):
 assert role in ('app','observer','offline')
 assert lib.prctl(38,1,0,0,0)==0
 abi=lib.syscall(444,0,0,1)
 assert abi>=4
 rights=c.create_string_buffer(struct.pack('QQ',0,3))
 fd=lib.syscall(444,rights,16,0)
 assert fd>=0
 ports={'app':[(1,48172),(2,48171)],'observer':[(1,48171),(2,48172)],'offline':[]}
 for permission,port in ports[role]:
  rule=c.create_string_buffer(struct.pack('QQ',permission,port))
  assert lib.syscall(445,fd,2,rule,0)==0,c.get_errno()
 assert lib.syscall(446,fd,0)==0
 os.close(fd)
 # x86-64 only. AF_UNIX for private X11. For operational roles, IPv4 TCP only.
 def op(code,k,t=0,f=0):return struct.pack('HBBI',code,t,f,k)
 deny=op(6,0x50001)
 kill=op(6,0x80000000)
 allow=op(6,0x7fff0000)
 b=op(32,4)+op(21,0xc000003e,1)+kill+op(32,0)+op(53,0x40000000,0,1)+kill
 for nr in [101,165,166,272,308,425,426,427,321,438]: b+=op(21,nr,0,1)+deny
 b+=op(21,41,1)+allow+op(32,16)+op(21,socket.AF_UNIX,0,1)+allow
 if role!='offline':
  b+=op(21,socket.AF_INET,1)+deny+op(32,24)+op(84,15)+op(21,socket.SOCK_STREAM,1)+deny+allow
 else:b+=deny
 class Program(c.Structure):_fields_=[('n',c.c_ushort),('buf',c.c_void_p)]
 buf=c.create_string_buffer(b)
 assert lib.prctl(22,2,c.byref(Program(len(b)//8,c.addressof(buf))),0,0)==0
 for family,kind in [(socket.AF_INET,socket.SOCK_DGRAM),(socket.AF_INET6,socket.SOCK_STREAM)]+([(socket.AF_INET,socket.SOCK_STREAM)] if role=='offline' else []):
  try:socket.socket(family,kind);raise AssertionError()
  except PermissionError:pass
 return abi
