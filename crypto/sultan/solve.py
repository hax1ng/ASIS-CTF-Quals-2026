#!/usr/bin/env python3
import hashlib
import struct
import sys
import time
import zlib

Q = 8380417
N = 64
ELL = 1
T = 16
BWIDTH = 65000
BOUND = 3
HEADER = "<4sIIIIIIIIIII"


def challenge(seed):
    h = hashlib.shake_256(b"SULTAN/challenge" + seed).digest(4096)
    z, seen, i = [0] * N, set(), 0
    while len(seen) < T:
        u = int.from_bytes(h[i:i + 2], "little") % N
        i += 2
        if u not in seen:
            seen.add(u)
            z[u] = 1 if h[i] & 1 else -1
            i += 1
    return z


def audit(seed):
    h = hashlib.shake_256(b"SULTAN/audit" + seed).digest(4 * N)
    return [int.from_bytes(h[4*i:4*i+4], "little") % Q for i in range(N)]


def inner(a, b):
    return sum(x*y for x, y in zip(a, b)) % Q


def coefficient_row(r, c):
    # Coefficient of each s[j] in <r, c*s> for negacyclic multiplication.
    out = []
    for j in range(N):
        x = 0
        for i, ci in enumerate(c):
            k = i + j
            if k < N:
                x += ci * r[k]
            else:
                x -= ci * r[k-N]
        out.append(x % Q)
    return out


def parse(path):
    raw = zlib.decompress(open(path, "rb").read())
    hs = struct.calcsize(HEADER)
    vals = struct.unpack_from(HEADER, raw, 0)
    magic, version, q, n, ell, m, t, bw, sb, committee, threshold, secret_len = vals
    assert magic == b"\xd8\x06\x00\x1a" and version == 4
    assert (q,n,ell,t,bw,sb) == (Q,N,ELL,T,BWIDTH,BOUND)
    off = hs
    nonce = raw[off:off+24]; off += 24
    enc = raw[off:off+secret_len]; off += secret_len
    tag = raw[off:off+32]; off += 32
    A, Bs, leaks = [], [], []
    for _ in range(m):
        x = raw[off:off+32]; off += 32
        y = raw[off:off+threshold]; off += threshold
        leak = struct.unpack_from("<I", raw, off)[0]; off += 4
        v = list(struct.unpack_from("<" + "I"*N, raw, off)); off += 4*N
        seed = x+y
        r = audit(seed)
        c = challenge(seed)
        A.append(coefficient_row(r,c))
        Bs.append(inner(r,v))
        leaks.append(leak)
    assert off == len(raw)
    return nonce, enc, tag, A, Bs, leaks


def validate(s, nonce, enc, tag, A=None, Bs=None, leaks=None):
    if len(s) != N or any(x < -BOUND or x > BOUND for x in s):
        return None
    if A is not None:
        for row, bb, h in zip(A, Bs, leaks):
            g = (bb - sum(a*x for a,x in zip(row,s))) % Q
            if g // BWIDTH != h:
                return None
    w = struct.pack("<" + "b"*N, *s)
    key = hashlib.shake_256(b"SULTAN/key" + w).digest(32)
    expected = hashlib.blake2s(b"SULTAN/tag" + nonce + enc,
                               key=key, digest_size=32).digest()
    if expected != tag:
        return None
    pad = hashlib.shake_256(b"SULTAN/stream" + key + nonce).digest(len(enc))
    return bytes(a^b for a,b in zip(enc,pad))


def try_rows(mat, weight, embed, args):
    nonce, enc, tag, A, Bs, leaks = args
    nr, nc = mat.nrows, mat.ncols
    for i in range(nr):
        row = [int(mat[i,j]) for j in range(nc)]
        if abs(row[-1]) != embed:
            continue
        coeff = row[-1] // embed
        # The embedded row is +target.  A useful vector may have either sign.
        for sg in (1,-1):
            nums = [sg*x for x in row[:N]]
            if any(x % weight for x in nums):
                continue
            s = [x//weight for x in nums]
            pt = validate(s, nonce, enc, tag, A, Bs, leaks)
            if pt is not None:
                return s, pt
    return None


def lattice_solve(args):
    from fpylll import IntegerMatrix, LLL, BKZ
    nonce, enc, tag, A, Bs, leaks = args
    m = len(A)
    for weight, embed in [(9000,20000),(12000,20000),(7000,15000)]:
        d = N+m+1
        M = IntegerMatrix(d,d)
        for j in range(N):
            M[j,j] = weight
            for i in range(m):
                M[j,N+i] = A[i][j]
        for i in range(m):
            M[N+i,N+i] = Q
        for i in range(m):
            # A*s should be within 32500 of this centered target modulo q.
            M[N+m,N+i] = (Bs[i] - BWIDTH*leaks[i] - BWIDTH//2) % Q
        M[N+m,N+m] = embed
        print(f"[*] LLL: dimension={d}, weight={weight}, embed={embed}", flush=True)
        LLL.reduction(M, delta=0.99, eta=0.501)
        ans = try_rows(M,weight,embed,args)
        if ans:
            return ans
        for bs in (18,24,30,36):
            print(f"[*] BKZ-{bs}",flush=True)
            BKZ.reduction(M, BKZ.Param(block_size=bs, max_loops=3,
                                       flags=BKZ.AUTO_ABORT))
            ans = try_rows(M,weight,embed,args)
            if ans:
                return ans
    return None


def z3_solve(args, timeout_ms=600000):
    import z3
    nonce, enc, tag, A, Bs, leaks = args
    s = [z3.Int(f"s{i}") for i in range(N)]
    ks = [z3.Int(f"k{i}") for i in range(len(A))]
    sol = z3.Solver()
    sol.set(timeout=timeout_ms)
    for x in s:
        sol.add(x >= -BOUND, x <= BOUND)
    for i,(row,bb,h) in enumerate(zip(A,Bs,leaks)):
        val = bb - z3.Sum([a*x for a,x in zip(row,s)]) - Q*ks[i]
        sol.add(val >= BWIDTH*h, val < BWIDTH*(h+1))
        # Loose but useful explicit multiplier bounds.
        sol.add(ks[i] >= -200, ks[i] <= 200)
    print("[*] Starting Z3 integer solve",flush=True)
    status = sol.check()
    print("[*] Z3:",status,flush=True)
    if status == z3.sat:
        model=sol.model()
        sv=[model[x].as_long() for x in s]
        pt=validate(sv,nonce,enc,tag,A,Bs,leaks)
        if pt is not None:
            return sv,pt
    return None


def main():
    path=sys.argv[1] if len(sys.argv)>1 else "secret.enc"
    args=parse(path)
    print(f"[*] Parsed {len(args[3])} transcripts, ciphertext length={len(args[1])}")
    # The embedding has a large uniqueness gap and is normally much faster.
    ans=lattice_solve(args)
    if ans is None:
        ans=z3_solve(args)
    if ans is None:
        raise SystemExit("[-] no solution recovered")
    s,pt=ans
    print("[+] s =",s)
    print("[+] secret bytes =",repr(pt))
    try: print("[+] secret =",pt.decode())
    except Exception: pass


if __name__ == "__main__":
    main()
