#!/usr/bin/env python3
"""Toolkit for 'less is more' — exact reimplementation of challenge.py primitives
plus fast numpy GF(127) linear algebra."""
import json, hashlib, struct
import numpy as np

q, n, k = 127, 548, 274
t, w, s = 137, 79, 12
lam, lvs = 16, 256

def load(path='extracted/less_is_more/output.txt'):
    return json.load(open(path))

class Shake:
    def __init__(self, *parts):
        self.h = hashlib.shake_256(); self.pos = 0
        for p in parts: self.h.update(p)
    def read(self, nn):
        out = self.h.digest(self.pos + nn)[self.pos:self.pos + nn]
        self.pos += nn; return out

def spm(st, nn=n):
    p = list(range(nn))
    for j in range(nn - 1, 0, -1):
        md = j + 1; lm = 65536 - (65536 % md)
        while True:
            x = int.from_bytes(st.read(2), 'little')
            if x < lm: break
        x %= md; p[j], p[x] = p[x], p[j]
    d = []
    while len(d) < nn:
        for byte in st.read(64):
            if byte < 126:
                d.append(byte + 1)
                if len(d) == nn: break
    return p, d

def sch(cd):
    st = Shake(cd); vals = []
    while len(vals) < w:
        for byte in st.read(64):
            if byte < 252:
                vals.append(byte % (s - 1) + 1)
                if len(vals) == w: break
    b = vals + [0] * (t - w)
    for j in range(t - 1, 0, -1):
        md = j + 1; lm = 65536 - (65536 % md)
        while True:
            x = int.from_bytes(st.read(2), 'little')
            if x < lm: break
        x %= md; b[j], b[x] = b[x], b[j]
    return b

def kid(sd):
    return (hashlib.sha256(b'L' + sd).digest()[:lam],
            hashlib.sha256(b'R' + sd).digest()[:lam])

def srg(v):
    bits = []; u = v
    while u > 1:
        bits.append(u & 1); u //= 2
    lo, hi = 0, lvs
    for b in reversed(bits):
        mid = (lo + hi) // 2
        if b: lo = mid
        else: hi = mid
    return lo, hi

def cvr(P):
    Ps = set(P)
    def ok(v):
        lo, hi = srg(v); real = [i for i in range(lo, hi) if i < t]
        return len(real) > 0 and all(i in Ps for i in real)
    out = []
    def walk(v):
        if ok(v): out.append(v); return
        if v < lvs: walk(2 * v); walk(2 * v + 1)
    walk(1); return out

def lvs_of(rt):
    seeds = {1: rt}; out = [None] * lvs; stack = [1]
    while stack:
        v = stack.pop(); sd = seeds[v]
        if v >= lvs: out[v - lvs] = sd; continue
        ls, rs = kid(sd); seeds[2*v] = ls; seeds[2*v+1] = rs
        stack.append(2*v); stack.append(2*v+1)
    return out[:t]

def expand_path(path):
    """path = list of [node, hexseed] -> {leaf_index: seed_bytes}"""
    out = {}
    stack = [(v, bytes.fromhex(sd)) for v, sd in path]
    while stack:
        v, sd = stack.pop()
        if v >= lvs:
            i = v - lvs
            if i < t: out[i] = sd
        else:
            a, b = kid(sd); stack.append((2*v, a)); stack.append((2*v+1, b))
    return out

# ---------- GF(127) linear algebra (numpy) ----------
inv_tab = np.zeros(q, dtype=np.int64)
for a in range(1, q):
    inv_tab[a] = pow(a, q-2, q)

def rref_pivots(A):
    """A: k x n int matrix over GF(q). Returns (R, pivots_list) matching rxt().
    pivots scanned c=0..n-1, first k independent columns. Returns full order pivs+nonpivs."""
    M = (np.array(A, dtype=np.int64) % q).copy()
    kk = M.shape[0]
    pivs = []
    r = 0
    for c in range(M.shape[1]):
        if r == kk: break
        # find pivot row >= r with nonzero in col c
        col = M[r:kk, c]
        nz = np.nonzero(col)[0]
        if nz.size == 0: continue
        pr = r + int(nz[0])
        if pr != r:
            M[[r, pr]] = M[[pr, r]]
        ivv = int(inv_tab[M[r, c]])
        M[r] = (M[r] * ivv) % q
        # eliminate other rows
        colc = M[:, c].copy()
        colc[r] = 0
        # M -= outer(colc, M[r])
        M = (M - np.outer(colc, M[r])) % q
        pivs.append(c); r += 1
    if r != kk:
        return None, None
    ps = set(pivs)
    order = pivs + [c for c in range(M.shape[1]) if c not in ps]
    return M, order

def mua(A, M):
    """A * monomial. M=(p,d). result[:,j] = d[j]*A[:,p[j]]."""
    p, d = M
    A = np.array(A, dtype=np.int64)
    p = np.array(p); d = np.array(d, dtype=np.int64)
    return (A[:, p] * d[None, :]) % q

def miv(M):
    p, d = M
    nn = len(p)
    pi = [0]*nn; di = [0]*nn
    for j in range(nn):
        pi[p[j]] = j
        di[p[j]] = int(inv_tab[d[j]])
    return pi, di

def build_G0(D):
    Mr = np.array(D['G0'], dtype=np.int64) % q
    G0 = np.concatenate([np.eye(k, dtype=np.int64), Mr], axis=1) % q
    return G0

def build_PK(D):
    return [ (np.concatenate([np.eye(k,dtype=np.int64), np.array(P,dtype=np.int64)%q],axis=1)%q) for P in D['PK'] ]

def is_infoset(Mat, cols):
    """Is the given column set an information set (rank k) of Mat (kxn)?"""
    sub = Mat[:, list(cols)] % q
    _, piv = rref_pivots(sub)
    return piv is not None

if __name__ == '__main__':
    D = load()
    print('loaded. tx=', len(D['tx']))
