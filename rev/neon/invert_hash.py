import struct
MASK=0xffffffff
T1=[0x243f6a88,0x85a308d3,0x13198a2e,0x03707344,0xa4093822,0x299f31d0,0x082efa98,0xec4e6c89,0x452821e6,0x38d01377,0xbe5466cf,0x34e90c6c]
SH=[5,11,17,23,7,13,19,29,3,9,15,21]
M=[0x9e3779b1,0x85ebca77,0xc2b2ae3d,0x27d4eb2f]
def rotr(x,n):
 n&=31
 return ((x>>n)|(x<<((-n)&31)))&MASK
def F(i,h):
 iv=((i+1)*(-0x5aee164d))&MASK
 a=(iv+ ((T1[i]^h)*M[i&3]&MASK))&MASK
 r1=(-SH[i])&31
 q=(((SH[i]+11)*0x2108421085)>>37)&MASK
 r2=(~q)&31
 j=i+5 if i<=6 else i-7
 return rotr(a,r1)^rotr((T1[j]+h)&MASK,r2)
target=0xcf4fb92c6bec7f69 ^ 0x54ff53a5c6ef3720
hi=target>>32; lo=target&MASK
for i in reversed(range(12)):
 oldhi=lo
 oldlo=hi^F(i,oldhi)
 hi,lo=oldhi,oldlo
param=((hi^0x9e6d42c1)<<32)|(lo^0xa5c3f17b)
print(hex(param))
print([param>>(4*i)&15 for i in range(16)])
# forward verify
def fw(p):
 u3=(p>>32)^0x9e6d42c1;u8=(p&MASK)^0xa5c3f17b
 for i in range(12):
  old=u3;u3=F(i,old)^u8;u8=old
 return (((u3<<32)|u8)^0x54ff53a5c6ef3720)&((1<<64)-1)
print(hex(fw(param)))
