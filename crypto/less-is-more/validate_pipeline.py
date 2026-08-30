#!/usr/bin/env python3
"""Validate: given (V,R) pairs per secret from the NORMAL run ground truth,
recover p_m, then diagonal, then vkey; compare to true secrets."""
import lim, numpy as np, pickle, json, struct, hashlib
from collections import defaultdict
q,n,k = lim.q,lim.n,lim.k

sec = pickle.load(open('normal_secrets.pkl','rb'))
out = json.load(open('normal_output.json'))
sk = sec['sk']                 # list of 11 (p,d)
meta = sec['meta']             # per-tx: b, truth(list of (i,m,Vsorted)), Qts, Pis
G0 = lim.build_G0(out)
PKs = lim.build_PK(out)

# gather (V,R) pairs per m from truth + responses
per_m = defaultdict(list)
for z,tx in enumerate(out['tx']):
    info = meta[z]
    b = info['b']
    nz = [i for i in range(lim.t) if b[i]!=0]
    for j,i in enumerate(nz):
        R = frozenset(tx['rsp'][j])
        # true V from truth
        ii,m,Vs = info['truth'][j]
        assert ii==i and m==b[i]
        per_m[m].append((frozenset(Vs), R))

def recover_perm(pairs):
    """pairs: list of (Vset,Rset). Return dict x->y (p_m) where determinable."""
    g = len(pairs)
    vsig = [0]*n; rsig=[0]*n
    for bit,(V,R) in enumerate(pairs):
        for x in V: vsig[x] |= (1<<bit)
        for y in R: rsig[y] |= (1<<bit)
    # group
    from collections import defaultdict as dd
    vg = dd(list); rg = dd(list)
    for x in range(n): vg[vsig[x]].append(x)
    for y in range(n): rg[rsig[y]].append(y)
    perm = {}
    ambiguous = 0
    for sigv,xs in vg.items():
        ys = rg.get(sigv,[])
        if len(xs)==1 and len(ys)==1:
            perm[xs[0]] = ys[0]
        else:
            ambiguous += len(xs)
    return perm, ambiguous

# diagonal recovery: given full p_m, solve normalized diagonal from PK_m
def recover_ckey(pm, PKright, G0full):
    """pm: list length n (permutation). Returns ckey (p, normD)."""
    # miv permutation part: pi[pm[j]] = j
    pi = [0]*n
    for j in range(n): pi[pm[j]] = j
    # B = G0 columns reordered by pi:  B[:,c] = G0[:, pi[c]]
    B = G0full[:, pi] % q
    BL = B[:, :k]; BR = B[:, k:]
    # PKright = diag(diL^{-1}) (BL^{-1} BR) diag(diR)  where di are inverse-diag of Qm
    # Let C = BL^{-1} BR (mod q)
    BLinv = gf_inv(BL)
    C = (BLinv @ BR) % q
    PKr = np.array(PKright,dtype=np.int64)%q
    # PKr[a][c] = (diR[c]/diL[a]) * C[a][c]  => ratio diR[c]/diL[a] = PKr/C where C!=0
    # set diL[0]=1, propagate
    diL = [None]*k; diR=[None]*(n-k)
    diL[0]=1
    # find ratios
    # For fixed a=0: diR[c] = PKr[0][c]/C[0][c] * diL[0]
    for c in range(n-k):
        if C[0][c]%q!=0:
            diR[c] = (int(PKr[0][c]) * int(lim.inv_tab[int(C[0][c])%q])) % q
    # For each a: diL[a] = diR[c]*C[a][c]/PKr[a][c] for some c with known diR[c]
    for a in range(k):
        if diL[a] is not None: continue
        for c in range(n-k):
            if diR[c] is not None and PKr[a][c]%q!=0 and C[a][c]%q!=0:
                diL[a] = (int(diR[c])*int(C[a][c])%q * int(lim.inv_tab[int(PKr[a][c])%q]))%q
                break
    # di (inverse diag of Qm) in reordered coords: index c in 0..n-1 -> diL/diR
    di_reord = [None]*n
    for a in range(k): di_reord[a]=diL[a]
    for c in range(n-k): di_reord[k+c]=diR[c]
    # di_reord is di indexed by c where original miv di is di[c']=inv(d[?]).
    # Recall mua(G0,miv(Qm))[:,c] = di[c]*G0[:,pi[c]]. We reordered columns by pi, so
    # B[:,c]=G0[:,pi[c]] and the scaling di[c] applies at position c. So di_reord[c]=di[c].
    di = di_reord
    # di[c] = inv(d_m[ j ]) where pi[pm[j]]=j... miv: di[p[j]]=ginv(d[j]) => di[c]=ginv(d[ p^{-1}? ])
    # Simpler: reconstruct Qm diagonal via ckey formula using recovered pm and d.
    # We have di where di[c] = inv(d_m[j]) with c = p_m[j] (since miv sets di[p[j]]=inv(d[j])).
    # So for c: j = pi[c] = index with p_m[j]=c. d_m[j] = inv(di[c]).
    d_m = [0]*n
    for c in range(n):
        j = pi[c]
        d_m[j] = int(lim.inv_tab[int(di[c])%q]) if di[c] not in (None,0) else 0
    # now ckey(Qm=(pm,d_m))
    return lim.ckey_local(pm, d_m)

def gf_inv(Mat):
    """inverse of square matrix over GF(q) via numpy gauss."""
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

# helper ckey (mirrors challenge.ckey)
def ckey_local(p,d):
    nn=len(p); pi=[0]*nn
    for j in range(nn): pi[p[j]]=j
    Dd=[d[pi[i]] for i in range(nn)]
    iv=int(lim.inv_tab[Dd[0]])
    return p, [x*iv%q for x in Dd]
lim.ckey_local = ckey_local

def vkey(cks):
    ser=b''.join(b''.join(struct.pack('<H',x) for x in p)+bytes(Dn) for p,Dn in cks)
    return hashlib.sha256(b'vault|'+ser).digest()[:16]

# --- run ---
recovered_cks = [None]*11
for m in range(1,12):
    pairs = per_m[m]
    perm, amb = recover_perm(pairs)
    print(f'm={m}: pairs={len(pairs)} recovered {len(perm)}/{n} ambiguous={amb}', end=' ')
    # check against true p_m
    truep = sk[m-1][0]
    ok = all(perm[x]==truep[x] for x in perm)
    print('perm-correct' if ok else 'PERM-WRONG', end=' ')
    if len(perm)==n and ok:
        ck = recover_ckey([perm[x] for x in range(n)], out['PK'][m-1], G0)
        trueck = ckey_local(sk[m-1][0], sk[m-1][1])
        print('ckey-match' if ck==trueck else 'CKEY-WRONG')
        recovered_cks[m-1]=ck
    else:
        print()

true_cks = [ckey_local(p,d) for p,d in sk]
print('true vkey', vkey(true_cks).hex())
if all(recovered_cks):
    print('recv vkey', vkey(recovered_cks).hex(), 'MATCH' if vkey(recovered_cks)==vkey(true_cks) else 'NOMATCH')
