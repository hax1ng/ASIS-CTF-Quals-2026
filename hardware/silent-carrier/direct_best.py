import numpy as np, ctypes, re, sys
from scipy.io import wavfile
from scipy.signal import butter,sosfiltfilt
from scipy.ndimage import uniform_filter1d
lib=ctypes.CDLL('/tmp/mbelib/build/libmbe.so')
Frame=(ctypes.c_byte*24)*4
Data=ctypes.c_byte*49
lib.mbe_eccAmbe3600x2450C0.argtypes=[ctypes.POINTER(ctypes.c_byte*24)]
lib.mbe_eccAmbe3600x2450C0.restype=ctypes.c_int
lib.mbe_demodulateAmbe3600x2450Data.argtypes=[ctypes.POINTER(ctypes.c_byte*24)]
lib.mbe_eccAmbe3600x2450Data.argtypes=[ctypes.POINTER(ctypes.c_byte*24),ctypes.POINTER(ctypes.c_byte)]
lib.mbe_eccAmbe3600x2450Data.restype=ctypes.c_int
rW=[0,1,0,1,0,1,0,1,0,1,0,1,0,1,0,1,0,1,0,1,0,1,0,2,0,2,0,2,0,2,0,2,0,2,0,2]
rX=[23,10,22,9,21,8,20,7,19,6,18,5,17,4,16,3,15,2,14,1,13,0,12,10,11,9,10,8,9,7,8,6,7,5,6,4]
rY=[0,2,0,2,0,2,0,2,0,3,0,3,1,3,1,3,1,3,1,3,1,3,1,3,1,3,1,3,1,3,1,3,1,3,1,3]
rZ=[5,3,4,2,3,1,2,0,1,13,0,12,22,11,21,10,20,9,19,8,18,7,17,6,16,5,15,4,14,3,13,2,12,1,11,0]

def decode(dib):
    fr=Frame()
    for i,d in enumerate(dib):
        fr[rW[i]][rX[i]]=(int(d)>>1)&1
        fr[rY[i]][rZ[i]]=int(d)&1
    e1=lib.mbe_eccAmbe3600x2450C0(fr)
    lib.mbe_demodulateAmbe3600x2450Data(fr)
    out=Data()
    e2=e1+lib.mbe_eccAmbe3600x2450Data(fr,out)
    n=0
    for i in range(49): n=(n<<1)|(out[i]&1)
    return n,e1,e2

sr,x=wavfile.read('/tmp/fm.wav');v=x.astype(float)/32768
mag=np.load('/tmp/mag.npy');sm=uniform_filter1d(mag,100);b=sm>50;d=np.diff(np.r_[0,b,0].astype(int));aa=np.where(d==1)[0];ee=np.where(d==-1)[0];runs=[(a,e) for a,e in zip(aa,ee) if e-a>100]
pats={x.split()[1]:x.split()[2].strip('"') for x in open('/tmp/dsd-fme/include/dsd.h') if x.startswith('#define DMR_') and 'SYNC' in x and '"' in x}
pats={k:np.array([3 if c=='3' else -3 for c in q]) for k,q in pats.items() if len(q)==24}
groups=[(0,256),(256,398),(398,594)]
masks=[int('7856650BD34600',16)>>7,int('EE152FBA4A9880',16)>>7,int('EE152FBA4A9880',16)>>7]
def ip(t):
 i=np.floor(t).astype(int);f=t-i;return v[i]*(1-f)+v[i+1]*f
def slice_decode(t0,sps):
 times=t0+np.arange(132)*sps;q=ip(times)
 c=np.quantile(q,[.1,.35,.65,.9])
 for _ in range(20):
  z=np.argmin(abs(q[:,None]-c),1);nc=np.array([q[z==j].mean() if np.any(z==j) else c[j] for j in range(4)])
  if np.max(abs(nc-c))<1e-9:break
  c=nc
 z=np.argmin(abs(q[:,None]-c),1);dm=np.array([3,2,0,1])[z]
 pieces=[dm[:36],np.r_[dm[36:54],dm[78:96]],dm[96:132]]
 dec=[decode(piece) for piece in pieces]
 mse=float(np.mean(np.min(abs(q[:,None]-c),axis=1)**2))
 return dec,mse,z
for gi,(lo,hi) in enumerate(groups):
 known=[]
 for ri in list(range(0,min(3,hi-lo)))+list(range(3,hi-lo,6)):
  a,e=runs[lo+ri];pat=pats['DMR_MS_VOICE_SYNC' if ri<3 else 'DMR_MS_DATA_SYNC'];phases=np.linspace(0,10,101,endpoint=False)
  vals=[np.sum(np.sign(ip(a+ph+(66+np.arange(24))*10)).astype(int)!=np.sign(pat)) for ph in phases]
  ph=phases[int(np.argmin(vals))];known.append((ri,a+ph+120,min(vals)))
 ii=np.array([z[0] for z in known]);tt=np.array([z[1] for z in known]);good=np.array([z[2]<=2 for z in known]);main=good&(ii>=1)
 co=np.polyfit(ii[main],tt[main],1);sps=co[0]/288
 print('GROUP',gi+1,'fit',co,'sps',sps,'known good',good.sum(),'/',len(good))
 records=[]; chosen=[]
 for ri in range(hi-lo):
  a,e=runs[lo+ri]
  expected=(a+123 if ri==0 else np.polyval(co,ri)+3)
  best=None
  for off in np.arange(-4,4.001,.25):
   dec,mse,z=slice_decode(expected+off,sps)
   es=[q[2] for q in dec]
   # prioritize FEC then proximity, mse
   score=(sum(e>4 for e in es),sum(es),abs(off)*0.002,mse)
   if best is None or score<best[0]:best=(score,off,dec,mse,z)
  score,off,dec,mse,z=best;chosen.append((off,[q[2] for q in dec]))
  for fi,(n,e1,e2) in enumerate(dec):records.append((n^masks[gi],e1,e2,ri,fi,n))
 print('offset hist',np.unique([q[0] for q in chosen],return_counts=True),'errs',np.bincount([q[2] for q in records],minlength=10),'bad',[(i,q) for i,q in enumerate(chosen) if sum(q[1])])
 with open(f'/tmp/best{gi+1}.txt','w') as f:
  for p,e1,e2,ri,fi,ciph in records:f.write(f'{p<<7:014X} err=[{e1:X}] [{e2:X}] ri={ri} fi={fi} cipher={ciph<<7:014X}\n')
 with open(f'/tmp/best{gi+1}.amb','wb') as f:
  f.write(b'.amb')
  for p,*_ in records:f.write(b'\0'+(p>>1).to_bytes(6,'big')+bytes([p&1]))
