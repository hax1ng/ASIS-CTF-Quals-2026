exec(open('decode_cart.py').read().split('for pc in range')[0])
# decode ignoring CRC
def dec(pc):
 x=(pc*((-0x71630b39856b6c73)&MASK)+0x8e9cf4c67a94938d)&MASK;x=(x^0x4c282e199fe3f3dc);x=(x+0xe607e3c55f07d017)&MASK;k=((x^(x>>14))*((-0x4b1981e05fa8e2c9)&MASK))&MASK;k^=k>>30;raw=code[pc]^ror(k,(pc-0x34)&63)
 for ri,r in enumerate(recs):
  rb=raw.to_bytes(8,'little');ob=bytearray(8)
  for j in range(8):ob[r[j+1]]=rb[j]
  w=int.from_bytes(ob,'little');tag=(w>>47)&127
  if ((w>>54)&7)==r[0] and tag in desc and desc[tag][2]==r[0]:
   d=desc[tag];return ob,w,d,opmap[d[1]]

def cond(b7):
 t=b7>>5
 if t==2:return 2
 if t==3:return 0
 if t==7:return 1
 if b7<0x20:return 3
 t-=1
 return (0x60405040407>>(t*8))&0xff
names={0xa9:'NOP',0x9b:'MOVI',0x5b:'MOV',0x88:'ADD',0x18:'SUB',0x4e:'XOR',0xaa:'AND',0x46:'OR',0xac:'MUL',0x82:'ROL',2:'CRYPT',0x4b:'LD8',0xa7:'LD24',0xae:'ST8',0xb9:'ST24',0x47:'CMP',9:'JMP',0x26:'JCC',0xb0:'CALL',0xed:'RET',0xa0:'PUSH',0x6c:'POP',0xcb:'INPUT',0x3c:'EMIT',0x23:'MIX',0xd1:'YIELD',0x62:'HALT'}
for pc in range(211):
 ob,w,d,op=dec(pc);k=d[1]
 s1=ob[1]&15;s2=(w>>12)&15;dst=(ob[7]>>1)&15
 imm21=(w>>26)&0x1fffff;mid14=(w>>12)&0x3fff;signed14=mid14-(1<<14) if mid14&0x2000 else mid14
 imm24=imm21|((mid14&7)<<21)
 nm=names.get(op,hex(op));c=cond(ob[7])
 # plausible format
 if k==0: args=''
 elif k in (1,):args=f'r{dst}, #{imm24:#x}'
 elif k==2:args=f'r{dst}, r{s1}'
 elif k in range(3,9):args=f'r{dst}, r{s1}, r{s2}'
 elif k in (9,10):args=f'r{dst}, r{s1}, #{imm24:#x}'
 elif k in (11,12):args=f'r{dst}, [r{s1}{signed14:+#x}]'
 elif k in (13,14):args=f'[r{s1}{signed14:+#x}], r{dst}'
 elif k==15:args=f'r{dst}, r{s1}'
 elif k==16:args=f'{pc+1+signed14:#x} ({signed14:+#x})'
 elif k==17:args=f'cond={c} ??? imm21={imm21:#x} mid={signed14:+#x} ->A {pc+1+signed14:#x} ->B {pc+1+imm21:#x}'
 elif k==18:args=f'{pc+1+signed14:#x} ({signed14:+#x})'
 elif k in (20,21):args=f'r{s1}'
 elif k==22:args=f'r{dst},r{s1},r{s2}'
 elif k==23:args=f'type={imm21:#x}, r{s1} (mid={mid14:#x}, dst={dst})'
 elif k==24:args=f'r{dst}, r{s1}, r{s2}, imm={imm21:#x}'
 elif k==25:args=f'flag={d[3]}'
 else:args=f'raw={w:x}'
 print(f'{pc:03x}: {nm:5s} {args}')
