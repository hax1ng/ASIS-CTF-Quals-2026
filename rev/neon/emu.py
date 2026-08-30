#!/usr/bin/env python3
import struct
from unicorn import *
from unicorn.arm64_const import *

data=open("extracted2/app/last-cartridge.inner","rb").read(); BASE=0x100000
def at(va,n): return data[va-BASE:va-BASE+n]
pt=open("payload.bin","rb").read()

CODE=0x10000000
STACK=0x20000000; STACK_SZ=0x200000
P5=0x30000000            # param_5 (local_1cf0 buffer), 0x670 bytes
OUT=0x30040000           # output buffer (param_1+1), 0x80 bytes
SENT=0x40000000

def rup(x,a=0x1000): return (x+a-1)&~(a-1)

mu=Uc(UC_ARCH_ARM64, UC_MODE_LITTLE_ENDIAN)
mu.mem_map(CODE, rup(len(pt)))
mu.mem_write(CODE, pt)
mu.mem_map(STACK, STACK_SZ)
mu.mem_map(P5, 0x10000)
mu.mem_map(OUT, 0x1000)

# param_5 = local_1cf0 contents (mostly zero)
p5=bytearray(0x670)
p5[0:8]=at(0x11b430,8)      # "R7S2" + 2
p5[8:16]=at(0x11b438,8)     # 0x670, 0x20
p5[0x14:0x24]=at(0x11b710,16)
mu.mem_write(P5, bytes(p5))
mu.mem_write(OUT, b"\x00"*0x80)

mu.reg_write(UC_ARM64_REG_SP, STACK+STACK_SZ-0x400)
mu.reg_write(UC_ARM64_REG_X0, P5)
mu.reg_write(UC_ARM64_REG_X1, OUT)
mu.reg_write(UC_ARM64_REG_LR, SENT)

try:
    mu.emu_start(CODE, SENT, count=200_000_000)
except UcError as e:
    print("uc err:", e, "pc=", hex(mu.reg_read(UC_ARM64_REG_PC)))

out=mu.mem_read(OUT,0x80)
print("OUTPUT buffer (0x80):")
print(out.hex())
print("as ascii:", ''.join(chr(c) if 32<=c<127 else '.' for c in out))
print("flag region out[0x40:0x60]:", bytes(out[0x40:0x60]))
# also dump param5 scratch in case flag lands there
p5o=mu.mem_read(P5,0x670)
import re
for buf,name in [(out,"OUT"),(bytes(p5o),"P5")]:
    for m in re.findall(rb"ASIS\{[^}]*\}", buf):
        print("FLAG in",name,":",m)
    for m in re.findall(rb"[ -~]{6,}", buf):
        if b'ASIS' in m or b'{' in m: print(name,"str:",m)
