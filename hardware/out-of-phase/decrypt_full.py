from decode_data import seed_call,perm,RNG
# crc32 reflected table poly EDB88320 init0 no final
def crc32(b):
 t=[]
 for i in range(256):
  x=i
  for _ in range(8):x=(x>>1)^(0xedb88320 if x&1 else 0)
  t.append(x)
 c=0
 for x in b:c=(c>>8)^t[(c^x)&255]
 return c
for call,parts in [('EP2DES',[('frame12f.cw',187),('frame13f.cw',187),('frame16f.cw',127)]),('EP2AES',[('frame09f.cw',187),('frame14f.cw',187),('frame17f.cw',184)])]:
 scat=b''.join(open(f,'rb').read()[4:4+n] for f,n in parts);s=seed_call(call);p=perm(s,2,len(scat));enc=bytes(scat[p[i]] for i in range(len(scat)));r=RNG(s,1);plain=bytes(x^r.byte() for x in enc);open('decoded_'+call+'.bin','wb').write(plain)
 print('\n',call,'packetlen',len(plain),'head',plain[:10], 'msglen',int.from_bytes(plain[4:6],'little'),'crc',plain[6:10].hex())
 ml=int.from_bytes(plain[4:6],'little');msg=plain[10:10+ml];print('calc',hex(crc32(msg)), 'stored',hex(int.from_bytes(plain[6:10],'little')));print(msg.decode(errors='replace'))
