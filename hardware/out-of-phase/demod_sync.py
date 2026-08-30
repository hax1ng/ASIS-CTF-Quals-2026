import wave,numpy as np
from decode_data import seed_call,perm,RNG

def pick_start(x,c,e,radius=250):
 band=c-128+np.arange(256); guard=np.r_[np.arange(c-148,c-128),np.arange(c+128,c+148)]
 best=(-1,None)
 for p in range(e-radius,e+radius+1):
  X=np.fft.fft(x[p:p+1280]); score=np.sum(abs(X[band])**2)/(np.sum(abs(X[guard])**2)+1)
  if score>best[0]:best=(score,p)
 return best

def demod(fn,call,c,p):
 x=np.frombuffer(wave.open(fn).readframes(99999999),'<i2').astype(float)
 starts=[pick_start(x,c,p+i*1440)[1] for i in range(5)]
 print('starts',starts,'delta',[starts[i]-(p+i*1440) for i in range(5)])
 bins=c-128+np.arange(256);H=np.fft.fft(x[starts[0]:starts[0]+1280])[bins]
 seed=seed_call(call);order=perm(seed,64,4); syms=np.empty(1024,dtype=np.uint8); srel=np.empty(1024)
 for rnd in range(4):
  X=np.fft.fft(x[starts[rnd+1]:starts[rnd+1]+1280])[bins];ratio=X/H;H=X
  qtr=order[rnd];pm=perm(seed,16+qtr,256);rr=RNG(seed,32+qtr);rots=[]
  for _ in range(64):
   rb=rr.byte();rots += [(rb>>(2*k))&3 for k in range(4)]
  zs=np.array([ratio[j]*(-1j)**rots[l] for l,j in enumerate(pm)])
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
  vals=[int(z.real<0)|2*int(z.imag<0) for z in zs]
  qual=[min(abs(z.real),abs(z.imag))/(abs(z)+1e-30) for z in zs]
  syms[qtr*256:(qtr+1)*256]=vals
  srel[qtr*256:(qtr+1)*256]=qual
  print('rnd',rnd,'q',qtr,'phase coef',coef,'qual',np.quantile(qual,[0,.1,.5,.9,1]))
 out=bytes(sum(int(syms[4*i+k])<<(2*k) for k in range(4)) for i in range(256))
 return out,np.array([min(srel[4*i:4*i+4]) for i in range(256)])
if __name__=='__main__':
 import sys
 out,rel=demod('capture.wav',sys.argv[1],int(sys.argv[2]),int(sys.argv[3]));open(sys.argv[4],'wb').write(out);rel.astype('<f8').tofile(sys.argv[4]+'.rel');print(out[:16].hex())
