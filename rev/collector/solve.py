#!/usr/bin/env python3
MASK=(1<<64)-1
G=0x9e3779b97f4a7c15
M1=0xbf58476d1ce4e5b9
M2=0x94d049bb133111eb
S=[0x0c,0x05,0x06,0x0b,0x09,0x00,0x0a,0x0d,0x03,0x0e,0x0f,0x08,0x04,0x07,0x01,0x02]
def splitmix_final(z):
 z &= MASK
 z=(z^(z>>30))*M1&MASK
 z=(z^(z>>27))*M2&MASK
 return z^(z>>31)
def sub(x):
 return sum(S[(x>>(4*i))&15]<<(4*i) for i in range(16))
def perm(x):
 y=x&(1<<63)
 for i in range(63): y |= ((x>>i)&1) << ((16*i)%63)
 return y
def rol16(x,n): return ((x<<n)|(x>>(16-n)))&0xffff
def ror16(x,n): return ((x>>n)|(x<<(16-n)))&0xffff
def outpair(p,k):
 p0=p&0xffff;p1=(p>>16)&0xffff;p2=(p>>32)&0xffff;p3=p>>48
 k0=k&0xffff;k1=(k>>16)&0xffff
 a=p0^k0^rol16(p1,1)^rol16(p2,5)^ror16(p3,5)
 b=ror16(p3,3)^ror16(p2,7)^k1^rol16(p0,2)^p1
 return a,b
def calc(state,c):
 route=splitmix_final((0xd4e12c77a59b3f06^state)+G)&0xffffffff
 x=splitmix_final((0x43c6ef372fe94d81^state)+G)^c
 outs=[]
 for i in range(1,4):
  k=splitmix_final(((state^((i*G)&MASK)^0xa24baed4963ee407)+G)&MASK)
  x=perm(sub(x^k))
  outs += outpair(x,k)
 return route,outs,x
if __name__=='__main__':
 state=0x396aae1849b77602
 # solve_z3.py recovers this unique 64-bit word value from target.json.
 c=0x9e36dfd709256a68
 words=[(c>>(16*i))&0xffff for i in range(4)]
 candidate='e'+''.join(f'{w:04x}' for w in words)
 route,observations,_=calc(state,c)
 assert route==0x2812c86f
 assert observations==[28342,26590,14799,26263,27497,3524]
 print('candidate =',candidate)
 print('route_lock =',f'{route:08x}')
 print('observations =',observations)
 print('flag =',f'ASIS{{{candidate}}}')
