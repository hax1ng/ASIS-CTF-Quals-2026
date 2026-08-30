#!/usr/bin/env python3
import socket, json, hashlib, sys, time
import numpy as np
from scipy.optimize import least_squares

HOST = sys.argv[1] if len(sys.argv)>1 else 'REDACTED'  # challenge host
PORT = int(sys.argv[2]) if len(sys.argv)>2 else 1337
C,D = 3,4
NQ = 320
rng = np.random.default_rng()

class Conn:
    def __init__(self, host, port):
        self.s=socket.create_connection((host,port),timeout=30)
        self.f=self.s.makefile('rwb', buffering=0)
    def send(self, line):
        self.f.write((line+'\n').encode())
    def json(self):
        while True:
            line=self.f.readline()
            if not line: raise EOFError('server closed connection')
            st=line.decode(errors='replace').strip()
            if not st: continue
            try: return json.loads(st)
            except json.JSONDecodeError: print(st, flush=True)

def pow_nonce(prefix, zeros):
    target='0'*zeros
    n=0
    while True:
        v=str(n)
        if hashlib.sha256((prefix+v).encode()).hexdigest().startswith(target):
            return v
        n+=1

def fit_model(d,z,y):
    # For X=[z+d,z], tag = z dot sum(b_c) + sum_c sigmoid(d^T A_c z)*(d dot b_c).
    def calc(p, need_jac=False):
        A=p[:48].reshape(C,D,D); b=p[48:].reshape(C,D)
        t=np.einsum('ni,cij,nj->nc',d,A,z)
        # numerically stable enough because query coordinates and A are modest
        s=1/(1+np.exp(-t))
        u=d@b.T
        pred=np.sum(s*u,axis=1)+z@b.sum(axis=0)
        if not need_jac: return pred-y
        J=np.empty((len(y),60))
        q=s*(1-s)*u
        J[:,:48]=(q[:,:,None,None]*d[:,None,:,None]*z[:,None,None,:]).reshape(len(y),48)
        # b layout is channel-major
        J[:,48:]=(s[:,:,None]*d[:,None,:]+z[:,None,:]).reshape(len(y),12)
        return J
    best=None
    for attempt in range(12):
        p0=rng.uniform(.51,1.99,60)
        sol=least_squares(lambda p: calc(p),p0,jac=lambda p:calc(p,True),bounds=(0.499999,2.000001),
                          xtol=2e-14,ftol=2e-14,gtol=2e-14,max_nfev=2500,x_scale='jac')
        err=np.max(np.abs(calc(sol.x)))
        print(f'  fit try {attempt+1}: cost={sol.cost:.3g}, max residual={err:.3g}, nfev={sol.nfev}',flush=True)
        if best is None or sol.cost<best.cost: best=sol
        if err < 2e-9: break
    if np.max(np.abs(calc(best.x))) >= 2e-7:
        raise RuntimeError('parameter recovery failed; refusing to burn challenge')
    return best.x[:48].reshape(C,D,D),best.x[48:].reshape(C,D)

def evaluate(X,A,b):
    X=np.asarray(X,dtype=float); tail=X[-1]
    logits=np.einsum('li,cij,j->cl',X,A,tail)
    logits-=logits.max(axis=1,keepdims=True)
    w=np.exp(logits)
    obs=X@b.T # length x channel
    return float(np.sum(w*obs.T,axis=1).dot(1/w.sum(axis=1)))

co=Conn(HOST,PORT)
req=co.json()
if req.get('status')!='pow_request': raise RuntimeError(req)
print(f"PoW prefix {req['prefix']}...",flush=True)
nonce=pow_nonce(req['prefix'],req['difficulty_bits']//4)
co.send(nonce)
print(co.json(),flush=True)

for rnd in range(1,8):
    print(f'[*] recovering round {rnd}',flush=True)
    # Wide enough for conditioning, but no severe sigmoid overflow/saturation.
    d=rng.uniform(-2.0,2.0,(NQ,D))
    z=rng.uniform(-1.5,1.5,(NQ,D))
    y=np.empty(NQ)
    # Pipeline the requests: otherwise network round-trip latency dominates the service's 30ms delay.
    lines=[]
    for i in range(NQ):
        X=np.stack((z[i]+d[i],z[i])).tolist()
        lines.append('eval '+json.dumps(X,separators=(',',':')))
    co.f.write(('\n'.join(lines)+'\n').encode())
    for i in range(NQ):
        ans=co.json()
        if ans.get('status')!='ok': raise RuntimeError(ans)
        y[i]=ans['tag']
        if (i+1)%80==0: print(f'  queries {i+1}/{NQ}',flush=True)
    A,b=fit_model(d,z,y)
    co.send('challenge')
    ch=co.json()
    if ch.get('status')!='challenge': raise RuntimeError(ch)
    preds=[evaluate(X,A,b) for X in ch['sequences']]
    co.send('verify '+json.dumps(preds,separators=(',',':')))
    result=co.json()
    print(result,flush=True)
    if result.get('status')!='ok': raise RuntimeError(result)
    if 'flag' in result:
        print('FLAG:',result['flag'])
        break
