import json,re,string,numpy as np,random
R=json.load(open('full_recover.json')); obs=np.array([r['q'] for r in R]); wt=np.array([min(1,r['score']/100) if r['crc'] else .05 for r in R])
def call(r):return next((x for x in r['msg'].split() if x not in ['TU','CQ','TEST','5NN'] and not x.isdigit()),'?')
calls=[call(r) for r in R]
# reorder observations/records by the contest serial field
K={}
for i,r in enumerate(R):
 m=re.search(r'\b(\d{3})\b',r['msg'])
 if m: K[int(m.group())]=i
idx=[K.get(i) for i in range(1,61)]
obs=np.array([obs[j] if j is not None else 0 for j in idx]); wt=np.array([wt[j] if j is not None else .01 for j in idx]); calls=[calls[j] if j is not None else 'MISSING%d'%i for i,j in enumerate(idx)]
names=sorted(set(calls)); choices=['A','S','I','S','{']+[string.ascii_lowercase+string.digits+'_' for _ in range(16)]+['}']
def values(s):
 bits=[(c>>j)&1 for c in s for j in range(8)];reg=15
 for bit in bits:
  fb=((reg>>3)&1)^bit;reg=(reg<<1)&14
  if fb:reg^=3
 bits += [(reg>>j)&1 for j in [3,2,1,0]]
 return np.array([bits[i]<<2|bits[i+1]<<1|bits[i+2] for i in range(0,180,3)])
def solve(x):
 D={(15,0,0):(0.,b'')};em=0
 for pos in range(22):
  ND={}
  for (reg,lv,ll),(cost,path) in D.items():
   for cc in choices[pos]:
    c=ord(cc);r=reg;v=lv;n=ll;co=cost;k=em
    for j in range(8):
     bit=(c>>j)&1;fb=((r>>3)&1)^bit;r=(r<<1)&14
     if fb:r^=3
     v=(v<<1)|bit;n+=1
     if n==3:
      d=abs((x[k]-v+4)%8-4);co+=wt[k]*d*d;k+=1;v=0;n=0
    key=(r,v,n);old=ND.get(key)
    if old is None or co<old[0]:ND[key]=(co,path+bytes([c]))
  D=ND;em=(8*(pos+1))//3
 best=None
 for (reg,v,n),(cost,path) in D.items():
  k=58
  for j in [3,2,1,0]:
   v=(v<<1)|((reg>>j)&1);n+=1
   if n==3:
    d=abs((x[k]-v+4)%8-4);cost+=wt[k]*d*d;k+=1;v=0;n=0
  if best is None or cost<best[0]:best=(cost,path)
 return best
def phase(q):
 q=np.array(q)
 # circular mean period8
 z=np.sum(np.exp(2j*np.pi*q/8));return (np.angle(z)*8/(2*np.pi))%8
# Known prefix initial phases where possible
target=values(b'ASIS{'+b'?'*16+b'}') # first 13 unaffected by ? later
known={}
for i in range(13):known.setdefault(calls[i],[]).append(obs[i]-target[i])
res=[]
for trial in range(100):
 off={c:(phase(known[c]) if c in known else random.random()*8) for c in names}
 prev=None
 for it in range(15):
  x=np.array([obs[i]-off[calls[i]] for i in range(60)]);cost,s=solve(x);v=values(s)
  for c in names:
   ix=[i for i,z in enumerate(calls) if z==c];off[c]=phase(np.array([obs[i]-v[i] for i in ix]))
  if s==prev:break
  prev=s
 d=np.array([abs((obs[i]-off[calls[i]]-v[i]+4)%8-4) for i in range(60)]);score=np.sum(wt*d*d)
 res.append((score,s,trial,it))
for z in sorted(set((round(a,6),b,c,d) for a,b,c,d in res))[:30]:print(z)
