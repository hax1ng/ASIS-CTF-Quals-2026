#!/usr/bin/env python3
"""Invert the ten unrolled ASISARCH verifier rounds."""
from solve import VM, rol

vm = VM()
MASK = 0xffff
BASE = 0xc000
N = 22

assert len(set(vm.sbox)) == 256
inv_sbox = bytes(vm.sbox.index(i) for i in range(256))

def dec(pc):
    return vm.decode(pc)  # mnemonic, dst, immediate, src, opcode, bytes

def ptr_from_mov(pc, expected_reg=None):
    name, dst, imm, src, op, b = dec(pc)
    assert name == 'mov_i', (hex(pc), name)
    if expected_reg is not None:
        assert dst == expected_reg, (hex(pc), dst, expected_reg)
    assert BASE <= imm < BASE + 2*N
    assert (imm-BASE) % 2 == 0
    return (imm-BASE)//2

def F(x):
    return x ^ rol(x,5,16) ^ rol(x,11,16)

# Recover the exact 22 words expected after round ten.  To conceal these in the
# ROM, each is stored as the XOR of two words in a misaligned data table.
w=[]
compare=0x7878
for i in range(N):
    pc=compare+i*0x28
    assert dec(pc)[0]=='mov_i' and dec(pc+4)[0]=='ldw'
    table=dec(pc+8)[2]
    assert table == 0x7cdb
    assert dec(pc+12)[0]=='add_i'
    off=dec(pc+12)[2]
    assert dec(pc+16)[0]=='ldw' and dec(pc+20)[0]=='add_i'
    assert dec(pc+20)[2]==2 and dec(pc+24)[0]=='ldw'
    target=vm.rw(table+off) ^ vm.rw(table+off+2)
    w.append(target)

print('final target:', ' '.join(f'{x:04x}' for x in w))

ROUND0=0x24
ROUND_SIZE=0xc08
for rnd in reversed(range(10)):
    start=ROUND0+rnd*ROUND_SIZE
    a=start
    b=a+N*6*4
    c=b+N*7*4
    assert c+N*22*4 == start+ROUND_SIZE

    # C: in-place diffusion.  Every block is
    #   w[t] ^= F(w[s1]) ^ rol16(F(w[s2]), 1)
    # Reverse store order makes all source words take their original values at
    # the precise point at which the corresponding forward store occurred.
    for j in reversed(range(N)):
        pc=c+j*22*4
        s1=ptr_from_mov(pc,1)
        assert dec(pc+4)[0]=='ldw'
        s2=ptr_from_mov(pc+8*4,1)
        assert dec(pc+9*4)[0]=='ldw'
        assert dec(pc+16*4)[0]=='rol_i'
        rotation=dec(pc+16*4)[2]
        t=ptr_from_mov(pc+17*4,6)
        assert [dec(pc+k*4)[0] for k in range(18,22)] == ['ldw','xor_r','xor_r','stw']
        w[t] ^= F(w[s1]) ^ rol(F(w[s2]),rotation,16)
        w[t] &= MASK

    # B: in-place neighbor/permutation addition:
    #   w[t] = w[t] + w[s] + constant
    for j in reversed(range(N)):
        pc=b+j*7*4
        t=ptr_from_mov(pc,6)
        s=ptr_from_mov(pc+8,1)
        assert dec(pc+20)[0]=='add_i'
        k=dec(pc+20)[2]
        assert dec(pc+24)[0]=='stw'
        w[t]=(w[t]-w[s]-k)&MASK

    # A: bytewise S-box followed by a round/position constant.
    for j in reversed(range(N)):
        pc=a+j*6*4
        t=ptr_from_mov(pc,6)
        assert dec(pc+4)[0]=='ldw' and dec(pc+8)[0]=='sbox'
        assert dec(pc+12)[0]=='mov_i' and dec(pc+16)[0]=='xor_r'
        k=dec(pc+12)[2]
        x=w[t]^k
        w[t]=(inv_sbox[x&255] | inv_sbox[x>>8]<<8)

    print(f'after inverse round {rnd}:', b''.join(x.to_bytes(2,'little') for x in w))

flag=b''.join(x.to_bytes(2,'little') for x in w)
print('flag:',repr(flag))

# Validate in the independently implemented instruction-level VM.
test=VM(flag+b'\n')
out=test.run()
assert b'Access Granted' in out, out
print(out.decode(errors='replace'),end='')
