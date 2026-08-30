#!/usr/bin/env python3
import struct, sys

MASK=0xffff

def rol(x,n,bits):
    n %= bits
    m=(1<<bits)-1
    return ((x<<n)|(x>>(bits-n)))&m

HANDLERS = {
  0x1690:'halt', 0x16a0:'sbox', 0x1700:'out', 0x1730:'in',
  0x1760:'ret', 0x1798:'call', 0x17d0:'pop', 0x1810:'push',
  0x1848:'jnz', 0x1868:'jz', 0x1888:'jmp',
  0x1890:'stw', 0x18d0:'ldw', 0x1918:'stb', 0x1950:'ldb',
  0x1988:'xor_r', 0x19b0:'sub_r', 0x19f0:'add_r', 0x1a30:'mov_r',
  0x1a60:'rol_i', 0x1a78:'and_i', 0x1a90:'xor_i', 0x1aa8:'sub_i',
  0x1ad0:'add_i', 0x1b00:'mov_i', 0x1b18:'nop'
}

class VM:
    def __init__(self, inp=b'', trace=False):
        rom=open('challenge.rom','rb').read()
        assert rom[:4] == b'AARQ' and rom[4] == 2
        self.mem=bytearray(65536)
        self.mem[:len(rom)-32]=rom[32:]
        self.reg=[0]*8
        self.sp=0xfff0
        a=rol(rom[9],4,8)<<8 | rol(rom[8],4,8)
        self.pc=rol(a,5,16)
        self.inp=bytearray(inp); self.ipos=0; self.output=bytearray()
        self.trace=trace; self.cycles=0
        elf=open('qemu-asisarch','rb').read()
        # vaddr .data.rel.ro 0x35e0 corresponds to file offset 0x25e0.
        vals=struct.unpack_from('<256Q',elf,0x25e0)
        self.optab={i:HANDLERS.get(v) for i,v in enumerate(vals) if v}
        self.sbox=elf[0x2160:0x2260]
        self.perms=[(0,1,2,3),(2,0,3,1),(3,2,1,0),(1,3,0,2)]

    def rw(self,a): return self.mem[a&MASK] | self.mem[(a+1)&MASK]<<8
    def ww(self,a,v):
        self.mem[a&MASK]=v&255; self.mem[(a+1)&MASK]=(v>>8)&255

    def decode(self,pc=None):
        if pc is None: pc=self.pc
        key=(((pc ^ 0x9e37)*0x1039)+0x79b9)&MASK
        kr=rol(key,5,16)
        p=self.perms[(key>>14)&3]
        b=[self.mem[(pc+i)&MASK] for i in p]
        op=rol(((0x5d*pc)^kr^b[2])&255,(kr>>5)&255,8)^0x6d
        name=self.optab.get(op)
        dst=((((7*pc)^(kr>>2)^b[0])&255)*5^3)&7
        dst=((dst*5)^3)&7
        lo=rol((b[1]^kr)&255,4,8)
        hi=rol((b[3]^(kr>>8))&255,4,8)
        operand=rol((hi<<8)|lo,5,16)
        src=((((operand&7)*5)^3)&7)
        return name,dst,operand,src,op,b

    def fmt(self,pc=None):
        if pc is None: pc=self.pc
        n,d,o,s,opi,b=self.decode(pc)
        if n in ('mov_i','add_i','sub_i','xor_i','and_i','rol_i'):
            arg=f'r{d}, 0x{o:04x}'
        elif n in ('mov_r','add_r','sub_r','xor_r'):
            arg=f'r{d}, r{s}'
        elif n in ('ldb','ldw','stb','stw'):
            arg=f'r{d}, [r{s}+0x{o>>3:04x}]'
        elif n in ('jz','jnz'):
            arg=f'r{d}, 0x{o:04x}'
        elif n in ('jmp','call'):
            arg=f'0x{o:04x}'
        elif n in ('in','out','push','pop','sbox'):
            arg=f'r{d}'
        else: arg=''
        return f'{pc:04x}: {n or "illegal":6s} {arg}'

    def step(self):
        oldpc=self.pc
        n,d,o,s,opi,b=self.decode()
        if not n: raise Exception(f'illegal {opi:02x} at {oldpc:04x}')
        if self.trace: print(self.fmt(), ' R=', ' '.join(f'{x:04x}' for x in self.reg),f'SP={self.sp:04x}',file=sys.stderr)
        self.pc=(self.pc+4)&MASK
        if n=='halt': return False
        elif n=='nop': pass
        elif n=='mov_i': self.reg[d]=o
        elif n=='add_i': self.reg[d]=(self.reg[d]+o)&MASK
        elif n=='sub_i': self.reg[d]=(self.reg[d]-o)&MASK
        elif n=='xor_i': self.reg[d]^=o
        elif n=='and_i': self.reg[d]&=o
        elif n=='rol_i': self.reg[d]=rol(self.reg[d],o,16)
        elif n=='mov_r': self.reg[d]=self.reg[s]
        elif n=='add_r': self.reg[d]=(self.reg[d]+self.reg[s])&MASK
        elif n=='sub_r': self.reg[d]=(self.reg[d]-self.reg[s])&MASK
        elif n=='xor_r': self.reg[d]^=self.reg[s]
        elif n=='sbox': self.reg[d]=(self.sbox[self.reg[d]>>8]<<8)|self.sbox[self.reg[d]&255]
        elif n=='out': self.output.append(self.reg[d]&255)
        elif n=='in':
            self.reg[d]=self.inp[self.ipos] if self.ipos<len(self.inp) else 0
            self.ipos += self.ipos<len(self.inp)
        elif n=='ret': self.pc=self.rw(self.sp); self.sp=(self.sp+2)&MASK
        elif n=='call': self.sp=(self.sp-2)&MASK; self.ww(self.sp,self.pc); self.pc=o
        elif n=='pop': self.reg[d]=self.rw(self.sp); self.sp=(self.sp+2)&MASK
        elif n=='push': self.sp=(self.sp-2)&MASK; self.ww(self.sp,self.reg[d])
        elif n=='jz':
            if self.reg[d]==0:self.pc=o
        elif n=='jnz':
            if self.reg[d]!=0:self.pc=o
        elif n=='jmp': self.pc=o
        else:
            a=(self.reg[s]+(o>>3))&MASK
            if n=='ldw': self.reg[d]=self.rw(a)
            elif n=='ldb': self.reg[d]=self.mem[a]
            elif n=='stw': self.ww(a,self.reg[d])
            elif n=='stb': self.mem[a]=self.reg[d]&255
            else: raise Exception(n)
        self.cycles += 1
        return True

    def run(self,maxcyc=10_000_000):
        while self.cycles<maxcyc and self.step(): pass
        return bytes(self.output)

if __name__=='__main__':
    vm=VM((sys.argv[1]+'\n').encode() if len(sys.argv)>1 else b'', '--trace' in sys.argv)
    out=vm.run()
    sys.stdout.buffer.write(out)
    print(f'\ncycles={vm.cycles} consumed={vm.ipos}',file=sys.stderr)
