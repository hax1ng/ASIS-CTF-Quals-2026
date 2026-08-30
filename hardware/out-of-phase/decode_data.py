import wave,numpy as np,struct
MASK=0xffffffff
rol=lambda x,n: ((x<<n)|(x>>(32-n)))&MASK
ror=lambda x,n: ((x>>n)|(x<<(32-n)))&MASK
MAGIC=0x504841534f4f5048

def seed_call(call):
 u=0
 for c in call.encode():
  u*=37
  if 48<=c<=57:u+=c-47
  elif 97<=c<=122:u+=c-0x56
  elif 65<=c<=90:u+=c-0x36
 # seed expression modulo 64
 u=(70535*2) ^ (1750<<17) ^ 0x4f4f5032 ^ (589<<33) ^ (0x50555055<<7) ^ u
 u&=(1<<64)-1
 u=((u^(u>>30))*((-0x40a7b892e31b1a47)&((1<<64)-1)))&((1<<64)-1)
 u=((u^(u>>27))*((-0x6b2fb644ecceee15)&((1<<64)-1)))&((1<<64)-1)
 return (u^(u>>31))&((1<<64)-1)
class RNG:
 def __init__(self,seed,x,y=0):
  a=seed&MASK;b=seed>>32
  self.k=[a]
  ls=[MAGIC&MASK,MAGIC>>32]
  for i in range(25):
   b=(ror(b,7)+a)&MASK;b^=i;a=rol(a,2)^b
   ls.append(b);self.k.append(a)
   # Speck's three-word L schedule: consume magic_lo, magic_hi,
   # then the generated L words with a lag of three rounds.
   b=ls[i]
  self.x=x&MASK;self.y=y&MASK;self.buf=b'';self.i=8
 def byte(self):
  if self.i>=8:
   a=self.x;b=self.y
   for k in self.k:
    a=(ror(a,7)+b)&MASK;a^=k;b=rol(b,2)^a
   self.buf=struct.pack('<II',a,b);self.y=(self.y+1)&MASK;self.i=0
  z=self.buf[self.i];self.i+=1;return z

def perm(seed,domain,n):
 r=RNG(seed,domain);a=list(range(n))
 for size in range(n,1,-1):
  u=sum(r.byte()<<(8*i) for i in range(4));j=u%size
  a[size-1],a[j]=a[j],a[size-1]
 return a

def demod(fn,call,c,p):
 x=np.frombuffer(wave.open(fn).readframes(99999999),'<i2').astype(float)
 H=np.fft.fft(x[p:p+1280])[c-128+np.arange(256)]
 seed=seed_call(call);order=perm(seed,64,4); syms=np.empty(1024,dtype=np.uint8)
 print('seed',hex(seed),'order',order)
 for rnd in range(4):
  X=np.fft.fft(x[p+(rnd+1)*1440:p+(rnd+1)*1440+1280])[c-128+np.arange(256)]
  ratio=X/H
  H=X
  quarter=order[rnd]
  pm=perm(seed,16+quarter,256); rr=RNG(seed,32+quarter)
  rots=[]
  for _ in range(64):
   rb=rr.byte(); rots += [(rb>>(2*k))&3 for k in range(4)]
  zs=np.array([ratio[j]*(-1j)**rots[l] for l,j in enumerate(pm)])
  # Resolve smooth differential phase versus physical subcarrier.  The
  # fourth power removes the unknown QPSK data and 90-degree ambiguity.
  js=np.asarray(pm);si=np.argsort(js)
  # Circular linear-phase estimator.  Raising QPSK to the fourth power
  # removes the data; an oversampled FFT then finds the phase-ramp slope
  # without fragile unwrap/cycle-slip decisions.
  q4=-(zs[si]**4);q4/=np.abs(q4)+1e-30
  nfit=16384
  ft=np.fft.fft(q4,nfit)
  kk=int(np.argmax(np.abs(ft)))
  freq=2*np.pi*(kk if kk<nfit//2 else kk-nfit)/nfit
  alpha=freq/4
  beta=np.angle(np.mean(q4*np.exp(-1j*4*alpha*js[si])))/4
  phase4=alpha*js+beta
  zs*=np.exp(-1j*phase4)
  coef=(alpha,beta)
  vals=[]; qualities=[]
  for z in zs:
   b0=int(z.real<0);b1=int(z.imag<0);vals.append(b0|b1*2)
   qualities.append(min(abs(z.real),abs(z.imag))/(abs(z)+1e-20))
  syms[quarter*256:(quarter+1)*256]=vals
  print('rnd',rnd,'quarter',quarter,'qual',np.quantile(qualities,[0,.1,.5,.9,1]))
 out=bytes(sum(int(syms[4*i+k])<<(2*k) for k in range(4)) for i in range(256))
 return out
if __name__=='__main__':
 out=demod('test.wav','ASIS',192,1600)
 open('test.codeword','wb').write(out)
 print(out.hex())
 print(out[:32],out[-32:])
