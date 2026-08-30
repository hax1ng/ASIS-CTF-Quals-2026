#!/usr/bin/env python3
import struct, binascii
data=open("extracted2/app/last-cartridge.inner","rb").read(); BASE=0x100000
def at(va,n): return data[va-BASE:va-BASE+n]
def xorb(a,b): return bytes(x^y for x,y in zip(a,b))

FIRST16=[4,8,5,1,2,9,7,4,4,2,10,4,5,2,6,4]
# second half records 16..30 (15 non-E moves): down,right then 13 waits -> ends at K(8,5)
SECOND=[2,4]+[5]*13
assert len(SECOND)==15
ACTIONS=FIRST16+SECOND+[11]   # record 31 = E
assert len(ACTIONS)==32

def item(a): return (a-7) if a in (8,9,10) else 0

# ---- validate full VM-order path (positions in-bounds, midpoint (7,4)) ----
# VM order visible indices: rotate [1..6] -> [4,5,6,1,2,3]; rest identity
perm=list(range(32)); perm[1:7]=[4,5,6,1,2,3]
x,y=2,2
mid=None
for vm in range(32):
    vis=perm[vm]; a=ACTIONS[vis]
    nx,ny=x,y
    if a==1: ny=y-1
    elif a==2: ny=y+1
    elif a==3: nx=x-1
    elif a==4: nx=x+1
    # else no move
    if a!=11:  # E uses current pos; movement uses dest
        if not (1<=nx<=9 and 1<=ny<=9):
            print(f"OUT OF BOUNDS vm={vm} vis={vis} a={a} -> ({nx},{ny})");
        x,y=nx,ny
    if vm==15: mid=(x,y)
print("midpoint(vm15) pos =",mid,"expect (7,4)")
print("final pos =",(x,y))

# ---- build raw blob ----
recs=bytearray()
for a in ACTIONS: recs+=bytes([a,item(a)])
assert len(recs)==64
blob=bytearray()
blob+=b"TLRP"
blob+=bytes([1,0])
blob+=struct.pack("<H",32)     # count
blob+=struct.pack("<H",1)      # sched count
blob+=struct.pack("<H",0)
blob+=recs                     # 64 bytes records
blob+=struct.pack("<HHHH",1,6,4,1)  # schedule entry [lo,hi,mid,epoch]
crc=binascii.crc32(bytes(blob))&0xffffffff
blob+=struct.pack("<I",crc)
assert len(blob)==0x58, hex(len(blob))
open("blob.bin","wb").write(blob)
print("blob len",hex(len(blob)),"crc",hex(crc))
print("blob:",blob.hex())

# ---- room digests for param_2 ----
roomdig=xorb(at(0x121214,24),at(0x1211fc,24))
rd=struct.unpack("<6I",roomdig)
print("room digests:",[hex(v) for v in rd])
open("roomdig.txt","w").write(" ".join(hex(v) for v in rd))
