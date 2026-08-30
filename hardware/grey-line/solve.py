#!/usr/bin/env python3
# Gray_Line MODEM demodulator - recover the provisioned device-ID (flag).
#
# TX STRUCTURE (traced from firmware, base 0x08000000):
#   The 22-byte device-ID string -> 176 bits (LSB-first per byte) + 4-bit LFSR CRC
#     = 180 bits -> 60 three-bit symbols (sym = b0<<2 | b1<<1 | b2).
#   The transmitter sends 60 consecutive FT8-like frames (one per outer iter sl=1..60).
#   Frame sl carries a fixed "GL 0NN" payload (a DECOY), 79 MFSK-8 symbols,
#     1920 samples/symbol @12kHz (baud 6.25), tone spacing 6.25 Hz.
#   The i-th ID 3-bit symbol is encoded as a CARRIER OFFSET of that whole frame:
#     carrier(i) = 1875 + 625*(x%21) + 6.25*ID_symbol[i]   Hz
#     (base 300 units, coarse 100 units per x%21, +ID_symbol units; 1 unit = 6.25 Hz,
#      phase accumulator cycle = 2^28, incr = base*2048/375, f = incr*Fs/2^28).
#   In this capture x%21 is constant (=0 -> base ~1875 Hz).
#   The 8 MFSK data tones sit at carrier(i) + 6.25*tone.
#
#   -> Recover ID_symbol[i] from the absolute carrier of each frame, using the
#      known Costas sync tones as an absolute-frequency reference.
#
# INVERSE: 60 ID symbols -> 180 bits -> drop 4 CRC -> 176 bits -> 22 bytes (LSB-first) -> ASCII.

import wave, numpy as np

FR=12000; SPS=1920; NSYM=79; UNIT=6.25
FRAME_SAMP=SPS*NSYM                    # 151680
NFRAMES=60
CHARSET="ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 /-"
# 8 Costas rows (each a perm of tones 0..6), from sync table @0x08002c78
COSTAS=[[0,1,5,3,6,2,4],[0,1,6,4,3,5,2],[1,3,2,5,6,0,4],[0,2,6,5,3,4,1],
        [0,3,4,2,6,5,1],[0,3,5,4,2,6,1],[0,5,4,6,2,3,1],[0,6,2,3,5,4,1]]
SYNC_POS=[0,36,72]

def load():
    w=wave.open('capture.wav','rb'); n=w.getnframes()
    return np.frombuffer(w.readframes(n),dtype='<i2').astype(np.float64)

def goertzel(seg, f):
    n=np.arange(len(seg))
    return np.sum(seg*np.exp(-2j*np.pi*f*n/FR))

def frame_carrier(x, foff):
    """For the frame starting at sample foff, find the carrier freq (Hz) by
    correlating the 3 Costas sync blocks over a fine grid of candidate carriers.
    Returns (best_carrier, best_row, score, sync_powers_ok)."""
    # candidate carrier: base 1875 + k*6.25, k over a generous range to also catch x%21 hops
    best=None
    # coarse search
    for carr in np.arange(1850.0, 1975.0, UNIT/2):
        for r,cos in enumerate(COSTAS):
            sc=0.0
            for pos in SYNC_POS:
                for kk in range(7):
                    o=foff+(pos+kk)*SPS
                    seg=x[o:o+SPS]
                    if len(seg)<SPS: return None
                    sc+=abs(goertzel(seg, carr+cos[kk]*UNIT))
            if best is None or sc>best[0]:
                best=(sc,carr,r)
    sc,carr,row=best
    # fine carrier refine (sub-Hz) around best
    bestf=None
    for carr2 in np.arange(carr-UNIT/2, carr+UNIT/2+1e-9, 0.125):
        cos=COSTAS[row]; s=0.0
        for pos in SYNC_POS:
            for kk in range(7):
                o=foff+(pos+kk)*SPS; seg=x[o:o+SPS]
                s+=abs(goertzel(seg, carr2+cos[kk]*UNIT))
        if bestf is None or s>bestf[0]: bestf=(s,carr2)
    return bestf[1], row, bestf[0]

def parity(v):
    v^=v>>8; v^=v>>4; v^=v>>2; v^=v>>1; return v&1

def id_from_symbols(idsyms):
    """60 three-bit symbols -> 180 bits -> 176 ID bits + 4 CRC -> 22 bytes."""
    bits=[]
    for s in idsyms:
        bits += [(s>>2)&1,(s>>1)&1,s&1]      # MSB-first triplet (b0<<2|b1<<1|b2)
    assert len(bits)==180
    idbits=bits[:176]; crcbits=bits[176:180]
    # bytes: LSB-first per byte
    out=bytearray()
    for b in range(22):
        v=0
        for j in range(8):
            v |= idbits[b*8+j]<<j
        out.append(v)
    # verify 4-bit LFSR CRC (seed 0xf, tap: b3=(r>>3)&1; r=(r<<1)&0xe; if b3!=inbit: r^=3)
    reg=0xf
    for bit in idbits:
        b3=(reg>>3)&1
        reg=(reg<<1)&0xe
        if b3!=bit: reg^=3
    crc_calc=[(reg>>3)&1,(reg>>2)&1,(reg>>1)&1,reg&1]
    crc_ok = crc_calc==crcbits
    return bytes(out), crc_ok, reg, crcbits

def main():
    x=load()
    print("[*] samples",len(x),"= %.1fs; expecting %d frames of %d samples"%(len(x)/FR,NFRAMES,FRAME_SAMP))
    # Find frame-0 start: scan a coarse offset window; frames are contiguous FRAME_SAMP apart.
    # Search start in [0, FRAME_SAMP) for best summed sync score across first few frames.
    print("[*] searching frame-0 start offset...")
    best=None
    for start in range(0, FRAME_SAMP, 480):
        r=frame_carrier(x, start)
        if r is None: continue
        carr,row,sc=r
        if best is None or sc>best[0]: best=(sc,start,carr,row)
    sc,start0,carr0,row0=best
    # refine start to sample level around start0
    bests=None
    for start in range(max(0,start0-480), start0+481, 30):
        r=frame_carrier(x,start)
        if r is None: continue
        carr,row,s=r
        if bests is None or s>bests[0]: bests=(s,start,carr,row)
    sc,start0,carr0,row0=bests
    print("[*] frame-0 start=%d carrier=%.3f Hz costas_row=%d score=%.3g"%(start0,carr0,row0,sc))

    carriers=[]; rows=[]
    for i in range(NFRAMES):
        foff=start0+i*FRAME_SAMP
        if foff+FRAME_SAMP>len(x):
            print("[!] frame",i,"out of range"); break
        r=frame_carrier(x,foff)
        if r is None: break
        carr,row,s=r
        carriers.append(carr); rows.append(row)
    carriers=np.array(carriers)
    print("[*] measured %d frame carriers"%len(carriers))
    print("    carriers:",[round(c,2) for c in carriers])
    # ID symbol = round((carrier - base)/6.25) mod 8, base = min carrier aligned to grid.
    base=np.min(carriers)
    # snap base to a 6.25 grid, choose reference so symbols land 0..7
    idsyms=[int(round((c-base)/UNIT))%8 for c in carriers]
    print("    ID symbols (base=%.2f):"%base, idsyms)
    idbytes,crc_ok,reg,crcbits=id_from_symbols(idsyms) if len(idsyms)==60 else (b'',False,0,[])
    print("[*] CRC ok:",crc_ok, "-> ID string:", repr(idbytes))
    try: print("[*] ASCII:", idbytes.decode('latin1'))
    except: pass
    print("    Costas rows per frame:",rows)

if __name__=="__main__":
    main()
