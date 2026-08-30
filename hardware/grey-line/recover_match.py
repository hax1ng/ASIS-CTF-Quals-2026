#!/usr/bin/env python3
import numpy as np,wave,sys,concurrent.futures,os
FS=12000;SPS=1920; SLOT=180000
C=np.array([[0,1,5,3,6,2,4],[0,1,6,4,3,5,2],[1,3,2,5,6,0,4],[0,2,6,5,3,4,1],[0,3,4,2,6,5,1],[0,3,5,4,2,6,1],[0,5,4,6,2,3,1],[0,6,2,3,5,4,1]])
ROUGH=np.array([17,16,16,9,7,6,3,1,17,5,3,15,9,1,7,7,12,16,11,12,8,9,3,8,2,4,17,5,6,0,10,4,20,15,9,16,13,1,14,20,19,11,18,14,10,13,5,5,17,4,17,17,16,18,1,9,2,10,9,4])
b=open('modem.bin','rb').read(); T=np.frombuffer(b[0x274a:0x2bca],'<i2').reshape(3,192)
u=np.arange(SPS);q=u//10;rem=u%10;W=np.empty((3,SPS))
for j in range(3):
 a=T[j,q];bb=T[j,np.minimum(q+1,191)];W[j]=a+(bb-a)*rem/10
# Interior 5 symbols for three blocks, all neighbors known
L=5*SPS; win=np.hanning(L); SP=7.8125
mods=[]
for row in range(8):
 tones=C[row]
 f=np.concatenate([SP*(W[0]*tones[k-1]+W[1]*tones[k]+W[2]*tones[k+1])/16384 for k in range(1,6)])
 mods.append(np.exp(-2j*np.pi*np.cumsum(f)/FS)*win)
mods=np.array(mods)
w=wave.open('capture.wav'); X=np.frombuffer(w.readframes(w.getnframes()),'<i2').astype(np.float64)

def est(off,row,base,nfft=16384):
 ss=0.; peaks=[]; amps=[]
 for pos in (1,37,73):
  seg=X[off+pos*SPS:off+pos*SPS+L]
  z=seg*mods[row]
  S=np.abs(np.fft.fft(z,nfft)); fax=np.fft.fftfreq(nfft,1/FS)
  ix=np.where((fax>=base-4)&(fax<=base+7))[0]; j=ix[np.argmax(S[ix])]
  amp=S[j]/(np.sqrt(np.sum((seg*win)**2))+1e-9)
  ss+=amp;peaks.append(fax[j]);amps.append(amp)
 return ss,peaks,amps

def one(i):
 base=300+100*ROUGH[i]; s0=i*SLOT
 best=(-1,None,None,None)
 # coarse
 for rel in range(4800,9001,120):
  off=s0+rel
  for row in range(8):
   sc,p,a=est(off,row,base,16384)
   if sc>best[0]:best=(sc,off,row,p)
 # fine offset
 _,bo,br,_=best
 for off in range(bo-180,bo+181,15):
  sc,p,a=est(off,br,base,32768)
  if sc>best[0]:best=(sc,off,br,p)
 # precise f at winning point
 sc,p,a=est(best[1],best[2],base,262144)
 return i,base,best[1]-s0,best[2],sc,p,a

n=int(sys.argv[1]) if len(sys.argv)>1 else 60
with concurrent.futures.ProcessPoolExecutor(max_workers=min(n,20)) as ex:
 for r in ex.map(one,range(n)):
  i,base,rel,row,sc,p,a=r
  print('%2d base%4d off%5d row%d sc%.2f pk %s amp %s'%(i+1,base,rel,row,sc,','.join('%.4f'%z for z in p),','.join('%.2f'%z for z in a)),flush=True)
