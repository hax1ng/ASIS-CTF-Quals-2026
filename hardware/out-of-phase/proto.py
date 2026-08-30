import wave,numpy as np

def callval(s):
 u=0
 for c in s.encode():
  u*=37
  if 48<=c<=57:u+=c-47
  elif 97<=c<=122:u+=c-0x56
  elif 65<=c<=90:u+=c-0x36
 return u

def header_raw(call):
 u=callval(call)<<8|0x10
 a=np.zeros(71,dtype=int)
 for i in range(55):a[i]=(u>>i)&1
 # unknown crc later
 return u,a

def pn():
 s=np.ones(256); state=1
 for j in range(1,256):
  tap=state&0x80
  state=((state*2)&0xffffffff) ^ (0x12b if tap else 0)
  s[j]=-1 if tap else 1
 return s

def getfft(fn,b,start=0):
 w=wave.open(fn);x=np.frombuffer(w.readframes(w.getnframes()),'<i2')
 y=x[start+b*1440+160:start+(b+1)*1440]
 return np.fft.fft(y)
X=getfft('test.wav',1)
c=192; bins=(c-128+np.arange(256))%1280
R=X[bins]
s=pn();T=R*s
D=T[1:]*np.conj(T[:-1])
# normalize phase based known call bits: orig is 1-2*bit
u,a=header_raw('ASIS'); known=1-2*a[:55]
ph=np.angle(np.sum(D[:55]*known))
z=D*np.exp(-1j*ph)
bits=(z.real<0).astype(int)
print('u',hex(u),'phase',ph,'acc',np.mean(bits[:55]==a[:55]))
print('decoded', ''.join(map(str,bits[:71])))
print('expect ', ''.join(map(str,a)))
print('quality',np.percentile(abs(z),[0,10,50,90,100]),np.percentile(abs(z.real)/abs(z),[0,10,50,90,100]))
