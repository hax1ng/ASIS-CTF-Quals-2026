#!/usr/bin/env python3
"""Faithful reimplementation of challenge.py signing/keygen with numpy speed,
that ALSO dumps ground-truth secrets and nonces for study."""
import lim, numpy as np, struct, hashlib, json, sys, pickle
q,n,k = lim.q, lim.n, lim.k
t,w,s = lim.t, lim.w, lim.s
lam,lvs = lim.lam, lim.lvs
Shake = lim.Shake
spm = lim.spm
sch = lim.sch
kid = lim.kid
cvr = lim.cvr

def st_of(*ps): return Shake(*ps)

def mua(A,M): return lim.mua(A,M)
def miv(M): return lim.miv(M)

def rxt(A):
    R,order = lim.rref_pivots(A)
    if order is None: raise ValueError('rank deficient input')
    return R, order

def cmt_of(As, salt, msg):
    h = hashlib.sha3_256()
    for A in As:
        h.update(b''.join(bytes(int(x) for x in row[k:]) for row in A))
    h.update(salt); h.update(msg)
    return h.digest()

def rsp_of(Qm, Pi, Qt):
    qq, qt = Qm[0], Qt[0]
    return sorted(qq[qt[Pi[j]]] for j in range(k))

def lvs_of(rt): return lim.lvs_of(rt)

def nds_of(rt):
    seeds={1:rt}; stack=[1]
    while stack:
        v=stack.pop()
        if v>=lvs: continue
        ls,rs=kid(seeds[v]); seeds[2*v]=ls; seeds[2*v+1]=rs
        stack.append(2*v); stack.append(2*v+1)
    return seeds

def keygen(st):
    M=[]
    while len(M)<k:
        row=[]
        while len(row)<k:
            for byte in st.read(64):
                if byte<127:
                    row.append(byte)
                    if len(row)==k: break
        M.append(row)
    Marr=np.array(M,dtype=np.int64)
    G0=np.concatenate([np.eye(k,dtype=np.int64),Marr],axis=1)%q
    sk,pk=[],[]
    for _ in range(s-1):
        while True:
            Qm=spm(st,n)
            try:
                R,order=rxt(mua(G0,miv(Qm)))
                if order[:k]!=list(range(k)): raise AssertionError
                sk.append(Qm); pk.append(R); break
            except (ValueError,AssertionError):
                continue
    return G0,sk,pk

def sgn(G0,sk,rt,salt,msg):
    lf=lvs_of(rt)
    Qts,As,Pis=[],[],[]
    for i in range(t):
        st=st_of(lf[i],salt,struct.pack('<I',i))
        Qt=spm(st,n)
        A,Pi=rxt(mua(G0,Qt))
        Qts.append(Qt); As.append(A); Pis.append(Pi)
    cmt=cmt_of(As,salt,msg)
    b=sch(cmt)
    P=[i for i in range(t) if b[i]==0]
    nodes=nds_of(rt)
    path=[[v,nodes[v].hex()] for v in cvr(P)]
    rsp=[]
    truth=[]  # per response: (i, m, Vset)
    for i in range(t):
        if b[i]:
            r=rsp_of(sk[b[i]-1],Pis[i],Qts[i])
            rsp.append(r)
            p_t=Qts[i][0]
            V=frozenset(p_t[Pis[i][j]] for j in range(k))
            truth.append((i,b[i],sorted(V)))
    return ({'cmt':cmt.hex(),'salt':salt.hex(),'msg':msg.hex(),'path':path,'rsp':rsp},
            {'b':b,'truth':truth,'Qts':Qts,'Pis':Pis})

def main(master_hex=None):
    master = bytes.fromhex(master_hex) if master_hex else bytes(range(32))
    G0,sk,pk=keygen(st_of(b'keygen',master))
    st=st_of(b'transcripts',master)
    txs=[]; meta=[]
    for _ in range(3):
        while True:
            rt,salt,msg=st.read(lam),st.read(2*lam),st.read(12)
            try:
                tx,info=sgn(G0,sk,rt,salt,msg); txs.append(tx); meta.append(info); break
            except ValueError:
                continue
    out={'meta':{'q':q,'n':n,'k':k,'t':t,'w':w,'s':s,'lam':lam,'lvs':lvs},
         'G0':[[int(x) for x in row[k:]] for row in G0],
         'PK':[[[int(x) for x in row[k:]] for row in P] for P in pk],
         'tx':txs}
    secrets={'sk':sk,'pk_order':None,'meta':meta,'master':master.hex()}
    json.dump(out, open('normal_output.json','w'), separators=(',',':'))
    pickle.dump(secrets, open('normal_secrets.pkl','wb'))
    print('wrote normal_output.json and normal_secrets.pkl')
    # quick summary
    for z,info in enumerate(meta):
        from collections import Counter
        print('tx',z,'labelcounts', dict(sorted(Counter(x for x in info['b'] if x).items())))

if __name__=='__main__':
    main(sys.argv[1] if len(sys.argv)>1 else None)
