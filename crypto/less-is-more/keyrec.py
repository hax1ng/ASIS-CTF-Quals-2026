#!/usr/bin/env python3
"""Clean, robust key-recovery helpers: perm from (V,R) pairs, diagonal from p_m+PK, vkey."""
import lim, numpy as np, struct, hashlib
from collections import defaultdict, deque
q,n,k = lim.q,lim.n,lim.k

def gf_inv(Mat):
    Mat = np.array(Mat,dtype=np.int64)%q
    m = Mat.shape[0]
    A = np.concatenate([Mat, np.eye(m,dtype=np.int64)],axis=1)%q
    r=0
    for c in range(m):
        nz=np.nonzero(A[r:m,c])[0]
        if nz.size==0: raise ValueError('singular')
        pr=r+int(nz[0])
        if pr!=r: A[[r,pr]]=A[[pr,r]]
        A[r]=(A[r]*int(lim.inv_tab[A[r,c]]))%q
        col=A[:,c].copy(); col[r]=0
        A=(A-np.outer(col,A[r]))%q
        r+=1
    return A[:,m:]%q

def recover_perm(pairs):
    """pairs: list of (Vset,Rset). Returns (perm dict x->y, ambiguous count)."""
    vsig=[0]*n; rsig=[0]*n
    for bit,(V,R) in enumerate(pairs):
        for x in V: vsig[x]|=(1<<bit)
        for y in R: rsig[y]|=(1<<bit)
    vg=defaultdict(list); rg=defaultdict(list)
    for x in range(n): vg[vsig[x]].append(x)
    for y in range(n): rg[rsig[y]].append(y)
    perm={}; amb=0
    for sig,xs in vg.items():
        ys=rg.get(sig,[])
        if len(xs)==1 and len(ys)==1: perm[xs[0]]=ys[0]
        else: amb+=len(xs)
    return perm, amb

def recover_ckey(pm, PKright, G0full):
    """pm: full permutation list length n. PKright: (n-k)x? right block of PK_m.
    Returns ckey (p, normalized D) — deterministic, matches challenge.ckey."""
    pi=[0]*n
    for j in range(n): pi[pm[j]]=j
    B=G0full[:,pi]%q
    BL=B[:,:k]; BR=B[:,k:]
    C=(gf_inv(BL)@BR)%q                # k x (n-k)
    PKr=np.array(PKright,dtype=np.int64)%q
    # PKr[a][c] = (diR[c]/diL[a]) * C[a][c]
    diL=[None]*k; diR=[None]*(n-k); diL[0]=1
    # BFS over bipartite ratio graph
    dq=deque([('L',0)])
    while dq:
        side,idx=dq.popleft()
        if side=='L':
            a=idx
            for c in range(n-k):
                if C[a][c]%q and PKr[a][c]%q and diR[c] is None:
                    diR[c]=(diL[a]*int(PKr[a][c])%q*int(lim.inv_tab[int(C[a][c])]))%q
                    dq.append(('R',c))
        else:
            c=idx
            for a in range(k):
                if C[a][c]%q and PKr[a][c]%q and diL[a] is None:
                    diL[a]=(diR[c]*int(C[a][c])%q*int(lim.inv_tab[int(PKr[a][c])]))%q
                    dq.append(('L',a))
    assert all(x is not None for x in diL) and all(x is not None for x in diR), 'incomplete di'
    di=[0]*n
    for a in range(k): di[a]=diL[a]
    for c in range(n-k): di[k+c]=diR[c]
    # di[c]=ginv(d[j]) with c=p[j]; so d[j]=ginv(di[p[j]])
    d=[0]*n
    for j in range(n): d[j]=int(lim.inv_tab[int(di[pm[j]])%q])
    return ckey_local(pm,d)

def ckey_local(p,d):
    nn=len(p); pi=[0]*nn
    for j in range(nn): pi[p[j]]=j
    Dd=[d[pi[i]] for i in range(nn)]
    iv=int(lim.inv_tab[Dd[0]])
    return list(p),[x*iv%q for x in Dd]

def vkey(cks):
    ser=b''.join(b''.join(struct.pack('<H',x) for x in p)+bytes(Dn) for p,Dn in cks)
    return hashlib.sha256(b'vault|'+ser).digest()[:16]

if __name__=='__main__':
    # self-test on normal run
    import pickle, json
    sec=pickle.load(open('normal_secrets.pkl','rb')); out=json.load(open('normal_output.json'))
    sk=sec['sk']; meta=sec['meta']; G0=lim.build_G0(out)
    per_m=defaultdict(list)
    for z,tx in enumerate(out['tx']):
        b=meta[z]['b']; nz=[i for i in range(lim.t) if b[i]!=0]
        for j,i in enumerate(nz):
            R=frozenset(tx['rsp'][j]); ii,mm,Vs=meta[z]['truth'][j]
            per_m[mm].append((frozenset(Vs),R))
    rec=[None]*11
    for m in range(1,12):
        perm,amb=recover_perm(per_m[m])
        if len(perm)==n:
            ck=recover_ckey([perm[x] for x in range(n)], out['PK'][m-1], G0)
            true=ckey_local(sk[m-1][0],sk[m-1][1])
            rec[m-1]=ck
            print(f'm={m} full, ckey {"OK" if ck==true else "WRONG"}')
        else:
            print(f'm={m} incomplete perm ({len(perm)}/{n}), amb={amb}')
    true_cks=[ckey_local(p,d) for p,d in sk]
    print('true vkey', vkey(true_cks).hex())
    if all(rec): print('recv vkey', vkey(rec).hex(), 'MATCH' if vkey(rec)==vkey(true_cks) else 'NO')
