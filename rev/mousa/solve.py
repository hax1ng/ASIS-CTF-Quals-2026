#!/usr/bin/env python3
"""
Mousa -- offline flag recovery.

Requires the provided mousa.elf (~18 MB, not included in this repo) alongside
flag.enc. The attack:
  1. Reveal the 93-byte hidden config from the 16 MB table (last 32 bytes are
     the expected SHA-256 of the flag).
  2. Invert the broken custom MAC. Its four 32-bit lanes never interact and use
     only reversible ops, so each lane is a 4-byte problem solvable by a
     meet-in-the-middle over 2*2^16 states. 4 lanes -> 8^4 = 4096 candidate keys.
  3. Decrypt with each key (stream cipher) and keep the one whose SHA-256 matches.
"""
from pathlib import Path
from itertools import product
import hashlib

MASK = 0xffffffff

def rol32(x, n): return ((x << n) | (x >> (32 - n))) & MASK
def ror32(x, n): return ((x >> n) | (x << (32 - n))) & MASK

def reveal_config(elf):
    table = elf[0x1a5720:0x1a5720 + 0x1000000]
    enc = elf[0x1a0c40:0x1a0c40 + 93]
    h = 0x6d2b79f5
    for i in range(128):
        h = (rol32(h ^ (table[i] + 157 * i), 5) + 0x7f4a7c15) & MASK
    base = (h & 0xfffff) << 4
    return bytes(
        enc[i] ^ table[(base + 31 * i + 0x7000) & 0xffffff] ^ ((75 * i + 41) & 0xff)
        for i in range(93)
    )

def recover_keys(nonce, ciphertext, tag):
    state = [int.from_bytes(tag[4 * i:4 * i + 4], 'big') for i in range(4)]
    mul_inv = pow(0x85ebca6b, -1, 1 << 32)
    for i in range(len(ciphertext) - 1, -1, -1):
        j = i & 3
        state[j] = (ror32((state[j] * mul_inv) & MASK, 11)
                    - ciphertext[i] - i - 0x9e3779b9) & MASK
    for i in range(len(nonce) - 1, -1, -1):
        state[i & 3] ^= nonce[i] << (8 * (i & 3))

    initial = [0x243f6a88, 0x85a308d3, 0x13198a2e, 0x03707344]
    lanes = []
    for lane in range(4):
        pos = [lane, lane + 4, lane + 8, lane + 12]
        middle = {}
        for a in range(256):
            s = rol32(initial[lane] ^ (a + 23 * pos[0] + 0x31), 7)
            for b in range(256):
                t = rol32(s ^ (b + 23 * pos[1] + 0x31), 7)
                middle.setdefault(t, []).append((a, b))
        hits = []
        for d in range(256):
            s = ror32(state[lane], 7) ^ (d + 23 * pos[3] + 0x31)
            for c in range(256):
                wanted = ror32(s, 7) ^ (c + 23 * pos[2] + 0x31)
                for a, b in middle.get(wanted, []):
                    hits.append((a, b, c, d))
        lanes.append((pos, hits))

    for choice in product(*(hits for _, hits in lanes)):
        key = bytearray(16)
        for (pos, _), values in zip(lanes, choice):
            for p, v in zip(pos, values):
                key[p] = v
        yield bytes(key)

def decrypt(key, nonce, ciphertext):
    state = [int.from_bytes(key[4 * i:4 * i + 4], 'big')
             ^ int.from_bytes(nonce[4 * i:4 * i + 4], 'big') for i in range(4)]
    out = bytearray()
    for i, byte in enumerate(ciphertext):
        state[0] = (state[0] + 0x7f4a7c15) & MASK
        state[0] ^= (41 * i) ^ state[3]
        state[1] ^= rol32(state[0], 9)
        state[2] = (state[2] + rol32(state[1], 13)) & MASK
        state[3] ^= (state[2] + 0x243f6a88) & MASK
        out.append(byte ^ ((state[i & 3] >> (8 * (i & 3))) & 0xff))
    return bytes(out)

if __name__ == '__main__':
    elf = Path('mousa.elf').read_bytes()
    data = Path('flag.enc').read_bytes()
    target_hash = reveal_config(elf)[61:93]
    nonce, ciphertext, tag = data[:16], data[16:72], data[72:]
    for key in recover_keys(nonce, ciphertext, tag):
        pt = decrypt(key, nonce, ciphertext)
        if hashlib.sha256(pt).digest() == target_hash:
            print('key :', key.hex())
            print('flag:', pt.decode())
            break
