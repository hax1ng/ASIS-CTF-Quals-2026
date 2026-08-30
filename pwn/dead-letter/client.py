#!/usr/bin/env python3
import socket,struct,zlib,sys

def rol32(x,n):return ((x<<n)|(x>>(32-n)))&0xffffffff
def crc(h12,p=b''):
    c=zlib.crc32(h12)
    if p: c ^= rol32(zlib.crc32(p),1)
    return c^0x0c806284

def frame(t,id=0,p=b'',b3=0,aux=0):
    h=struct.pack('<HBBIHH',0x5144,t,b3,id,len(p),aux)
    return h+struct.pack('<I',crc(h,p))+p

def recvn(s,n):
 b=b''
 while len(b)<n:
  d=s.recv(n-len(b))
  if not d: raise EOFError(b)
  b+=d
 return b

def recv(s):
 h=recvn(s,16); q=struct.unpack('<HBBIHHI',h); p=recvn(s,q[4]); return q,p

host=sys.argv[1] if len(sys.argv)>1 else '127.0.0.1'; port=int(sys.argv[2]) if len(sys.argv)>2 else 18112
s=socket.create_connection((host,port))
for t,i,p in [(0x51,0,b''),(0x2c,0,b'A'*112),(0x28,0,b''),(0x67,0,b''),(0x44,0,b'')]:
 if i==0 and t!=0x51: i=ticket
 s.sendall(frame(t,i,p))
 q,p=recv(s);print(hex(t),q,p.hex(),p)
 if t==0x51:ticket=q[3]
