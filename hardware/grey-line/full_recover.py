#!/usr/bin/env python3
import numpy as np,wave,re,sys,concurrent.futures,json
FS=12000;SPS=1920;SLOT=180000;SP=7.8125;STEP=.390625
C=np.array([[0,1,5,3,6,2,4],[0,1,6,4,3,5,2],[1,3,2,5,6,0,4],[0,2,6,5,3,4,1],[0,3,4,2,6,5,1],[0,3,5,4,2,6,1],[0,5,4,6,2,3,1],[0,6,2,3,5,4,1]])
ROUGH=np.array([17,16,16,9,7,6,3,1,17,5,3,15,9,1,7,7,12,16,11,12,8,9,3,8,2,4,17,5,6,0,10,4,20,15,9,16,13,1,14,20,19,11,18,14,10,13,5,5,17,4,17,17,16,18,1,9,2,10,9,4])
B=open('modem.bin','rb').read();INTER=np.frombuffer(B[0x2bca:0x2bca+174],np.uint8);GRAY=np.frombuffer(B[0x2cb0:0x2cb8],np.uint8);CHAR=B[0x2cb8:0x2cb8+39]
T=np.frombuffer(B[0x274a:0x2bca],'<i2').reshape(3,192);u=np.arange(SPS);q=u//10;rm=u%10;W=np.array([T[j,q]+(T[j,np.minimum(q+1,191)]-T[j,q])*rm/10 for j in range(3)])
w=wave.open('capture.wav');X=np.frombuffer(w.readframes(w.getnframes()),'<i2').astype(np.float64);n=np.arange(SPS)
# Parse coarse frame locks
locks=[]
for line in open('recover_match.out'):
 m=re.match(r'\s*(\d+) base\s*(\d+) off\s*(\d+) row(\d+)',line)
 if m:locks.append(tuple(map(int,m.groups())))
assert len(locks)==60,len(locks)
def parity(v):return v.bit_count()&1
NX=np.zeros((256,2),int);OO=np.zeros((256,2,2),int)
for st in range(256):
 for bit in (0,1):
  fb=parity(st&0x1d)^bit;vv=st|(fb<<8);NX[st,bit]=(fb<<7)|(st>>1);OO[st,bit]=[parity(vv&0x171),parity(vv&0x1eb)]
def viterbi(rx):
 INF=9999;M=np.full((256,256),INF,dtype=np.int16);np.fill_diagonal(M,0)
 for i in range(87):
  NM=np.full_like(M,INF)
  for st in range(256):
   for bit in (0,1):
    nx=NX[st,bit];bm=np.sum(OO[st,bit]!=rx[2*i:2*i+2]);NM[:,nx]=np.minimum(NM[:,nx],M[:,st]+bm)
  M=NM
 q=int(np.argmin(np.diag(M)));best=int(M[q,q])
 m=np.full(256,INF,dtype=np.int16);m[q]=0;paths=[]
 for i in range(87):
  nm=np.full(256,INF,dtype=np.int16);pp=np.full(256,-1,int);pb=np.full(256,-1,int)
  for st in range(256):
   for bit in (0,1):
    nx=NX[st,bit];v=m[st]+np.sum(OO[st,bit]!=rx[2*i:2*i+2])
    if v<nm[nx]:nm[nx]=v;pp[nx]=st;pb[nx]=bit
  paths.append((pp,pb));m=nm
 st=q;bits=[]
 for pp,pb in paths[::-1]:bits.append(int(pb[st]));st=pp[st]
 return bits[::-1],best,q
def demod(off,carr):
 seg=np.array([X[off+i*SPS:off+(i+1)*SPS] for i in range(79)])
 E=np.exp(-2j*np.pi*np.outer(carr+SP*np.arange(8),n)/FS)
 A=abs(seg@E.T);return A,A.argmax(1)
def decode(t):
 dat=np.r_[t[7:36],t[43:72]];inter=[]
 for tone in dat:
  v=int(GRAY[tone]);inter += [(v>>2)&1,(v>>1)&1,v&1]
 code=np.zeros(174,int)
 for i,j in enumerate(INTER):code[j]=inter[i]
 bits,metric,st=viterbi(code)
 reg=0x2a3f
 for bit in bits[:73]:
  fb=((reg>>13)&1)^bit;reg=(reg<<1)&0x3ffe
  if fb:reg^=0x372b
 crc=[(reg>>j)&1 for j in range(13,-1,-1)]
 vals=[sum(bits[6*k+j]<<(5-j) for j in range(6)) for k in range(12)]
 msg=''.join(chr(CHAR[v]) if v<39 else '?' for v in vals)
 return bits,metric,crc==bits[73:87],msg,st
def reencode(bits,st,row):
 coded=[]
 for bit in bits:
  fb=parity(st&0x1d)^bit;v=st|(fb<<8);coded += [parity(v&0x171),parity(v&0x1eb)];st=(fb<<7)|(st>>1)
 inter=np.array(coded)[INTER];data=[]
 for k in range(0,174,3):
  v=(int(inter[k])<<2)|(int(inter[k+1])<<1)|int(inter[k+2]);data.append(int(np.where(GRAY==v)[0][0]))
 t=[];di=0
 for p in range(79):
  if p<7:t.append(int(C[row,p]))
  elif 36<=p<43:t.append(int(C[row,p-36]))
  elif 72<=p:t.append(int(C[row,p-72]))
  else:t.append(data[di]);di+=1
 return np.array(t)
def mod(t):
 ff=[]
 for k in range(79):ff.append(SP*(W[0]*t[max(k-1,0)]+W[1]*t[k]+W[2]*t[min(k+1,78)])/16384)
 return np.exp(-2j*np.pi*np.cumsum(np.concatenate(ff))/FS)
def cscore(off,m,base,N=262144):
 seg=X[off:off+len(m)];win=np.hanning(len(m));z=seg*m*win;S=np.abs(np.fft.fft(z,N));f=np.fft.fftfreq(N,1/FS);ii=np.where((f>base-3.5)&(f<base+6.0))[0];j=ii[np.argmax(S[ii])]
 y=np.log(S[j-1:j+2]+1e-12);qq=.5*(y[0]-y[2])/(y[0]-2*y[1]+y[2]);freq=float(f[j]+qq*FS/N);score=float(S[j]/(np.sqrt(np.sum((seg*win)**2))+1e-9));return score,freq

def one(i):
 sl,base,rel,row=locks[i];off=i*SLOT+rel
 # carrier fine irrelevant to hard symbols; try middle. Search tiny timing variants if decode bad.
 cand=[]
 for do in [0,-30,30,-60,60,-90,90,-120,120]:
  A,t=demod(off+do,base+1.4);bits,metric,crc,msg,st=decode(t);cand.append((not crc,metric,do,A,t,bits,crc,msg,st))
 cand.sort(key=lambda z:(z[0],z[1],abs(z[2])));_,metric,do,A,t,bits,crc,msg,st=cand[0];off+=do
 tt=reencode(bits,st,row);m=mod(tt)
 # refine time based on entire known packet waveform
 best=(-1,None,None)
 for oo in range(off-100,off+101,10):
  sc,fr=cscore(oo,m,base,131072)
  if sc>best[0]:best=(sc,oo,fr)
 for oo in range(best[1]-12,best[1]+13,2):
  sc,fr=cscore(oo,m,base,262144)
  if sc>best[0]:best=(sc,oo,fr)
 sc,bo,fr=best
 # Sync hard agreement and reencoded tone agreement
 syncidx=np.r_[np.arange(7),np.arange(36,43),np.arange(72,79)]
 syncok=int(np.sum(t[syncidx]==tt[syncidx])); toneok=int(np.sum(t==tt))
 return dict(slot=sl,base=base,coarse_rel=rel,off=bo-i*SLOT,row=row,metric=metric,crc=bool(crc),msg=msg,syncok=syncok,toneok=toneok,score=sc,carrier=fr,delta=fr-base,q=(fr-base)/STEP,tones=tt.tolist())
with concurrent.futures.ProcessPoolExecutor(max_workers=20) as ex:res=list(ex.map(one,range(60)))
for r in res:
 print('%2d b%4d off%5d r%d met%2d crc%d sync%2d tone%2d sc%6.1f car%9.4f d%7.4f q%6.2f %r'%(r['slot'],r['base'],r['off'],r['row'],r['metric'],r['crc'],r['syncok'],r['toneok'],r['score'],r['carrier'],r['delta'],r['q'],r['msg']))
json.dump(res,open('full_recover.json','w'))
