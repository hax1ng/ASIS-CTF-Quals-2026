#!/usr/bin/env python3
from dataclasses import dataclass
C=0x9e3779b9
INV=pow(C,-1,1<<32)
W=[0x0cf6a545,0x89397a88,0x54c2caf9,0xab02cb0c,0xcda7368c,0xb2fab02b,0xf6c4d21a]

def ror(x,n): return ((x>>n)|(x<<(32-n)))&0xffffffff

def final_hash(ws):
 h=0
 for w in ws: h=((h*33)&0xffffffff)^w
 start=h
 for _ in range(64):
  h=ror(h,11)^((h*33)&0xffffffff)
 return start,h
print('C inv',hex(INV),'hash',*[hex(x) for x in final_hash(W)])

def real(x): return (x&3)==1
def badpair(x,y): return real(x) and real(y) and ((x^y)&0x0c)==0 and ((x^y)&0x30)!=0

# State: table tuple, counts tuple, prev_a (v from two iters ago), prev_u, prev_v, prefix
# stack a/b/c all initially zero
states=[((5,21,10,14,0,0,0,0),(0,)*8,0,0,0,b'')]
for rnd,w in enumerate(W):
 out=[]
 seen=set()
 for table,counts,A,PU,PV,prefix in states:
  for ib in range(8):
   for ic in range(8):
    u=table[ic]
    for id in range(8):
     v=table[id]
     for alow in range(4):
      # Determine q exactly from a low bits
      if alow==0: q=u if real(u) else (v if real(v) else 0)
      elif alow==1: q=u
      elif alow==2: q=5
      else: q=21
      mix=((q&0xff)<<24)^((u&0xff)<<16)^((v&0xff)<<8)^ib
      p=((w^mix)*INV)&0xffffffff
      a=(p>>24)&255; b=(p>>16)&255; c=(p>>8)&255; d=p&255
      if not (0x21<=a<=0x7e and 0x21<=b<=0x7e and 0x21<=c<=0x7e and 0x21<=d<=0x7e): continue
      if a&3 != alow or b&7 != ib or c&7 != ic or d&7 != id: continue
      # Graph checks reflected by ecx bit 1/2/4.
      if badpair(PU,u) or badpair(A,u) or badpair(PU,v) or badpair(A,v): continue
      if alow==0 and real(u) and real(v) and badpair(v,u): continue
      # Existing slot -> q check is suppressed when d > 'Y'.
      if d<=0x59 and badpair(table[ib],q): continue
      # Usage counters (both increments happen before either test)
      nc=list(counts); nc[ic]=(nc[ic]+1)&255; nc[id]=(nc[id]+1)&255
      if real(u) and nc[ic]>1: continue
      if real(v) and nc[id]>1: continue
      nt=list(table); nt[ib]=q; nc[ib]=0
      np=prefix+bytes([a,b,c,d])
      key=(tuple(nt),tuple(nc),PV,u,v,np)
      if key not in seen:
       seen.add(key); out.append(key)
 states=out
 print('round',rnd,'states',len(states))
 # Print a sample
 for z in states[:10]: print(' ',z[-1])

sol=[]
for t,c,A,PU,PV,p in states:
 if real(t[0]) and (t[1]&3)==2:
  sol.append((p,t,c))
print('solutions',len(sol))
for p,t,c in sol[:100]: print(p, t,c, 'ASIS{'+p.decode('latin1')+'}')
