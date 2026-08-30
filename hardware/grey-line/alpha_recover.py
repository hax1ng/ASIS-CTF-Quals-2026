#!/usr/bin/env python3
import numpy as np,wave,json,concurrent.futures
FS=12000;SPS=1920;SP=7.8125;NOM=79*SPS;NFFT=262144
B=open('modem.bin','rb').read();T=np.frombuffer(B[0x274a:0x2bca],'<i2').reshape(3,192);u=np.arange(SPS);q=u//10;rm=u%10;W=np.array([T[j,q]+(T[j,np.minimum(q+1,191)]-T[j,q])*rm/10 for j in range(3)])
w=wave.open('capture.wav');X=np.frombuffer(w.readframes(w.getnframes()),'<i2').astype(float);R=json.load(open('full_recover.json'));fax=np.fft.fftfreq(NFFT,1/FS)
def phase(t):
 t=np.array(t);ff=[]
 for k in range(79):ff.append(SP*(W[0]*t[max(k-1,0)]+W[1]*t[k]+W[2]*t[min(k+1,78)])/16384)
 return np.r_[0,np.cumsum(np.concatenate(ff))*2*np.pi/FS]
def ev(i,ph,a,off):
 r=R[i];L=int(np.floor(NOM/a));tau=a*np.arange(L);m=np.exp(-1j*np.interp(tau,np.arange(len(ph)),ph));seg=X[i*180000+off:i*180000+off+L];win=np.hanning(L);S=np.abs(np.fft.fft(seg*m*win,NFFT));ii=np.where((fax>r['base']-6)&(fax<r['base']+7))[0];j=ii[np.argmax(S[ii])];y=np.log(S[j-1:j+2]+1e-12);qq=.5*(y[0]-y[2])/(y[0]-2*y[1]+y[2]);fr=fax[j]+qq*FS/NFFT;sc=S[j]/(np.sqrt(np.sum((seg*win)**2))+1e-9);return float(sc),float(fr),L
def one(i):
 r=R[i];ph=phase(r['tones']);off=r['coarse_rel']; aa=np.arange(.993,1.0070001,.0001);z=[ev(i,ph,float(a),off) for a in aa];ss=np.array([x[0] for x in z]);j=int(np.argmax(ss));a=float(aa[j])
 if 0<j<len(aa)-1:
  qq=.5*(ss[j-1]-ss[j+1])/(ss[j-1]-2*ss[j]+ss[j+1]);a+=.0001*qq
 # local refine alpha and timing
 best=(-1,None,None,None)
 for da in np.arange(-.00008,.000081,.00002):
  for oo in range(off-50,off+51,10):
   sc,fr,L=ev(i,ph,a+da,oo)
   if sc>best[0]:best=(sc,a+da,fr,oo)
 sc,a,fr,off=best
 # fit parabola closer around alpha at fixed offset
 zs=[ev(i,ph,a+da,off) for da in [-.00002,0,.00002]]; s=np.array([x[0] for x in zs]);qq=.5*(s[0]-s[2])/(s[0]-2*s[1]+s[2]);qq=np.clip(qq,-1,1);a+=.00002*qq;sc,fr,L=ev(i,ph,a,off)
 return dict(slot=i+1,crc=r['crc'],metric=r['metric'],msg=r['msg'],base=r['base'],row=r['row'],alpha=a,score=sc,carrier=fr,off=off,L=L,w=(fr-1893)/a-r['base'],q=((fr-1893)/a-r['base'])/.390625)
with concurrent.futures.ProcessPoolExecutor(max_workers=20) as ex:out=list(ex.map(one,range(60)))
for r in out:print('%2d crc%d met%2d a%.7f sc%6.1f car%9.4f w%9.4f q%9.3f %r'%(r['slot'],r['crc'],r['metric'],r['alpha'],r['score'],r['carrier'],r['w'],r['q'],r['msg']))
json.dump(out,open('alpha_recover.json','w'))
