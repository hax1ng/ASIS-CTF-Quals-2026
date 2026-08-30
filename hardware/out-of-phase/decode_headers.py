import wave,numpy as np
x=np.frombuffer(wave.open('capture.wav').readframes(999999999),'<i2').astype(float)
runs=[(6000,23360),(24720,39200),(49600,67040),(75680,93120),(105040,122400),(130240,147600),(148960,163440),(172960,190320),(199040,216480),(227520,244880),(246240,260720),(269440,286800),(296400,313760),(324000,341360),(350240,367600),(368960,383440),(393200,410560),(418560,436000),(437280,451840),(461440,478800),(487440,504800),(506160,520640)]
state=1;s=np.ones(256)
for j in range(1,256):
 tap=state&0x80; state=state*2 ^ (0x12b if tap else 0);s[j]=-1 if tap else 1
known=np.array([0,0,0,0,1,0,0,0]);ks=1-2*known
# crc16 table reflected poly a8f4
tab=[]
for i in range(256):
 u=i
 for _ in range(8):u=(u>>1)^ (0xa8f4 if u&1 else 0)
 tab.append(u)
def crc(u):
 z=((u<<9)&0xffffffffffffffff); v=0
 for i in range(0,64,8):v=(v>>8)^tab[(v^(z>>i))&255]
 return v
def uncall(v):
 if not v:return ''
 z=''
 while v:
  v,r=divmod(v,37)
  if 1<=r<=10:z=chr(47+r)+z
  elif 11<=r<=36:z=chr(54+r)+z
  else:z='?'+z
 return z
def dec(p,c):
 X=np.fft.fft(x[p:p+1280]);R=X[c-128+np.arange(256)]
 D=R[1:]*np.conj(R[:-1])*s[1:]*s[:-1]
 ph=np.angle(np.sum(D[:8]*ks)); z=D*np.exp(-1j*ph); bits=(z.real<0).astype(int)
 u=sum(int(bits[i])<<i for i in range(55)); cr=crc(u); eb=np.array([(cr>>i)&1 for i in range(16)])
 err=int(np.sum(bits[55:71]!=eb)); fixed=int(np.sum(bits[:8]!=known)); coh=abs(np.mean((D/(abs(D)+1e-20))**2)); qual=float(np.mean(abs(z.real)/(abs(z)+1e-20)))
 return err,fixed,coh,qual,u,uncall(u>>8),bits,ph
for ni,(a,b) in enumerate(runs):
 # expected carriers based broad bands + all 150..294, times around blocks 5-8
 cand=[]
 for p in range(a+4*1440-200,b-4*1440+200,4):
  if p<0 or p+1280>len(x):continue
  X=np.fft.fft(x[p:p+1280]); A=X[1:550]*np.conj(X[:549]);Q=A*A/(abs(A)**2+1e-30);sums=np.convolve(Q,np.ones(255),mode='valid')
  cs=np.arange(150,295);cohs=abs(sums[cs-128])/255
  for ix in np.argpartition(cohs,-2)[-2:]:
   c=int(cs[ix]); d=dec(p,c)
   # rank header crc then quality
   cand.append((d[0]+d[1],-d[2],p,c)+d[:6])
 cand.sort()
 # refine p +/- 6 c +/-2 top broad candidate representations
 ref=[]
 for q in cand[:10]:
  _,_,p,c,*_=q
  for pp in range(p-5,p+6):
   for cc in range(c-2,c+3):
    d=dec(pp,cc);ref.append((d[0]+d[1],-d[2],pp,cc)+d[:6])
 ref.sort()
 print('\n',ni,runs[ni])
 for q in ref[:5]:
  total,neg,p,c,err,fixed,coh,qual,u,call=q
  print('p',p,'c',c,'Hz',c*6.25,'crc_err',err,'fixed',fixed,'coh',round(coh,3),'qual',round(qual,3),'u',hex(u),'call',call)
