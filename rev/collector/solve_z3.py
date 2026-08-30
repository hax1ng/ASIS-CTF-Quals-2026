#!/usr/bin/env python3
from z3 import *
MASK=(1<<64)-1
G=0x9e3779b97f4a7c15
M1=0xbf58476d1ce4e5b9
M2=0x94d049bb133111eb
S=[0x0c,0x05,0x06,0x0b,0x09,0x00,0x0a,0x0d,0x03,0x0e,0x0f,0x08,0x04,0x07,0x01,0x02]
ST=sum(v<<(4*i) for i,v in enumerate(S))
state=0x396aae1849b77602
target=[28342,26590,14799,26263,27497,3524]
def sm(z):
 z &= MASK
 z=(z^(z>>30))*M1&MASK
 z=(z^(z>>27))*M2&MASK
 return z^(z>>31)
def sbox(n):
 shift=ZeroExt(60,n)*4
 return Extract(3,0,LShR(BitVecVal(ST,64),shift))
def sub(x):
 return Concat(*[sbox(Extract(i*4+3,i*4,x)) for i in range(15,-1,-1)])
def perm(x):
 # destination bit j receives source bit (4*j mod 63), with bit 63 fixed.
 return Concat(Extract(63,63,x), *[Extract((4*j)%63,(4*j)%63,x) for j in range(62,-1,-1)])
def pair(p,k):
 p0=Extract(15,0,p);p1=Extract(31,16,p);p2=Extract(47,32,p);p3=Extract(63,48,p)
 k0=BitVecVal(k&0xffff,16);k1=BitVecVal((k>>16)&0xffff,16)
 a=p0^k0^RotateLeft(p1,1)^RotateLeft(p2,5)^RotateRight(p3,5)
 b=RotateRight(p3,3)^RotateRight(p2,7)^k1^RotateLeft(p0,2)^p1
 return a,b
C=BitVec('C',64)
x=C ^ BitVecVal(sm(((0x43c6ef372fe94d81^state)+G)&MASK),64)
sol=Solver()
for rnd in range(1,4):
 k=sm(((state^((rnd*G)&MASK)^0xa24baed4963ee407)+G)&MASK)
 x=perm(sub(x^BitVecVal(k,64)))
 a,b=pair(x,k)
 sol.add(a==target[2*(rnd-1)],b==target[2*(rnd-1)+1])
print(sol.check())
m=sol.model(); c=m[C].as_long(); print(f'C={c:016x}', [f'{(c>>(16*i))&0xffff:04x}' for i in range(4)])
sol.add(C!=m[C]); print('unique?',sol.check())
