import wave,numpy as np,subprocess,os
from decode_data import seed_call,perm,RNG

def rd(f):
 w=wave.open(f);return np.frombuffer(w.readframes(w.getnframes()),'<i2').astype(float)
def estimate_cfo(x,ref,c,base):
 bins=c-128+np.arange(256);Hs=[]
 for i in range(6):
  R=np.fft.fft(ref[i*1440+160:(i+1)*1440])[bins]
  C=np.fft.fft(x[base+i*1440+160:base+(i+1)*1440])[bins]
  H=C/R; H/=abs(H)+1e-30;Hs.append(H)
 ph=[np.angle(np.mean(Hs[i]/Hs[0])) for i in range(6)]
 ph=np.unwrap(ph);slope,intercept=np.polyfit(np.arange(6)*1440,ph,1)
 print('cfo phases',ph,'omega',slope,'Hz',slope*8000/(2*np.pi))
 return slope
def demod(fn,call,carrier,p,data_call=None):
 x=rd(fn);c=carrier*1280//8000
 rf=f'/tmp/ref_{call}_{carrier}.wav'
 if not os.path.exists(rf):subprocess.run(['./oopenc',rf,call,str(carrier),'6','0','X'],stderr=subprocess.DEVNULL,check=True)
 ref=rd(rf);base=p-(7*1440+160);omega=estimate_cfo(x,ref,c,base);bins=c-128+np.arange(256)
 def ft(start):
  n=np.arange(start,start+1280);return np.fft.fft(x[start:start+1280]*np.exp(-1j*omega*n))[bins]
 H=ft(p);seed=seed_call(data_call or call);order=perm(seed,64,4);syms=np.empty(1024,dtype=np.uint8);srel=np.empty(1024)
 for rnd in range(4):
  X=ft(p+(rnd+1)*1440);ratio=X/H;H=X;qtr=order[rnd];pm=perm(seed,16+qtr,256);rr=RNG(seed,32+qtr);rots=[]
  for _ in range(64):
   rb=rr.byte();rots +=[(rb>>(2*k))&3 for k in range(4)]
  zs=np.array([ratio[j]*(-1j)**rots[l] for l,j in enumerate(pm)])
  # residual constant and linear phase via circular fourth-power estimator
  js=np.asarray(pm);si=np.argsort(js);q4=-(zs[si]**4);q4/=abs(q4)+1e-30;nfit=16384;F=np.fft.fft(q4,nfit);k=np.argmax(abs(F));freq=2*np.pi*(k if k<nfit//2 else k-nfit)/nfit;alpha=freq/4;beta=np.angle(np.mean(q4*np.exp(-1j*4*alpha*js[si])))/4
  zs*=np.exp(-1j*(alpha*js+beta));vals=[int(z.real<0)|2*int(z.imag<0) for z in zs];qual=[min(abs(z.real),abs(z.imag))/(abs(z)+1e-30) for z in zs]
  syms[qtr*256:(qtr+1)*256]=vals;srel[qtr*256:(qtr+1)*256]=qual
  print('rnd',rnd,'q',qtr,'a,b',alpha,beta,'qual',np.quantile(qual,[0,.1,.5,.9,1]))
 out=bytes(sum(int(syms[4*i+k])<<(2*k) for k in range(4)) for i in range(256));rel=np.array([min(srel[4*i:4*i+4]) for i in range(256)])
 return out,rel
if __name__=='__main__':
 import sys
 call=sys.argv[1];carrier=int(sys.argv[2]);p=int(sys.argv[3]);fn=sys.argv[4];data_call=sys.argv[5] if len(sys.argv)>5 else None;out,rel=demod('capture.wav',call,carrier,p,data_call);open(fn,'wb').write(out);rel.astype('<f8').tofile(fn+'.rel');print('HEAD',out[:16].hex())
