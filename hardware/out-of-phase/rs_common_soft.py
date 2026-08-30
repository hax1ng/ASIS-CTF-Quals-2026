from reedsolo import *
from pathlib import Path
from itertools import product
import struct
rs=RSCodec(64,nsize=255,fcr=5,prim=0x187,generator=2,c_exp=8)
def tq(q,k):
 x=1-2*(q&1);y=1-(q&2)
 for _ in range(k):x,y=-y,x
 return (x<0)+2*(y<0)
def tb(b,k):return sum(tq((b>>(2*j))&3,k)<<(2*j) for j in range(4))
def trans(b,ks):return bytes(tb(v,ks[i//64]) for i,v in enumerate(b))
for f in [Path(x) for x in ['frame09c.cw','frame13c.cw','frame16c.cw']]:
 b=f.read_bytes();rb=open(str(f)+'.rel','rb').read();rel=struct.unpack('<256d',rb);rank=sorted(range(255),key=lambda i:rel[i]);sol=[]
 for ks in product(range(4),repeat=4):
  z=trans(b,ks)
  for nev in list(range(0,33,4))+list(range(34,65,2)):
   ep=sorted(map(int,rank[:nev]))
   try:
    msg,full,err=rs.decode(z[:255],erase_pos=ep)
    if msg[0]==0x46:
     key=(ks,bytes(msg))
     if not any(q[0:2]==key for q in sol):sol.append((ks,bytes(msg),len(err),nev,bytes(full)))
     break
   except ReedSolomonError:pass
 print(f,'sol',len(sol))
 for q in sol[:10]:print(q[0],'corr',q[2],'erase',q[3],q[1][:16].hex(),q[1][:4])
