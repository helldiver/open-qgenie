#!/usr/bin/env python3
"""Tiny MIPS32 (little-endian, non-PIC) linear disassembler, just enough to
trace address-loads (lui/addiu/ori), loads/stores, and calls in ezpup, and to
resolve pointer constants into .rodata strings."""
import struct, sys

import os
PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                    "extracted", "recovery", "rootfs", "usr", "sbin", "ezpup")
d = open(PATH, "rb").read()

# segment1: file off 0 -> vaddr 0x400000, size 0x14780 (R-X incl rodata)
# segment2: file off 0x15000 -> vaddr 0x425000, size 0x4cb (RW data)
def va2off(va):
    if 0x400000 <= va < 0x400000 + 0x14780:
        return va - 0x400000
    if 0x425000 <= va < 0x425000 + 0x4cb:
        return 0x15000 + (va - 0x425000)
    return None

def cstr(va, maxlen=96):
    o = va2off(va)
    if o is None:
        return None
    e = d.find(b"\x00", o)
    if e < 0 or e - o > maxlen:
        e = min(o + maxlen, len(d))
    raw = d[o:e]
    try:
        s = raw.decode("ascii")
        if all(32 <= c < 127 for c in raw):
            return s
    except Exception:
        pass
    return None

REG = ["zero","at","v0","v1","a0","a1","a2","a3","t0","t1","t2","t3","t4","t5","t6","t7",
       "s0","s1","s2","s3","s4","s5","s6","s7","t8","t9","k0","k1","gp","sp","fp","ra"]

def se16(x):
    return x - 0x10000 if x & 0x8000 else x

def disasm_range(va_start, va_end):
    """Return list of (va, text, addrconst_or_None)."""
    out = []
    regval = {}  # last lui/addiu-computed value per reg (approx)
    o = va2off(va_start)
    va = va_start
    while va < va_end:
        w = struct.unpack_from("<I", d, va2off(va))[0]
        op = w >> 26
        rs = (w >> 21) & 31; rt = (w >> 16) & 31; rd = (w >> 11) & 31
        sh = (w >> 6) & 31; funct = w & 63; imm = w & 0xffff; target = w & 0x3ffffff
        txt = f".word 0x{w:08x}"; const = None
        if w == 0:
            txt = "nop"
        elif op == 0x0f:  # lui
            regval[rt] = imm << 16
            txt = f"lui ${REG[rt]}, 0x{imm:x}"
        elif op == 0x09:  # addiu
            base = regval.get(rs)
            if base is not None:
                regval[rt] = (base + se16(imm)) & 0xffffffff
                const = regval[rt]
            txt = f"addiu ${REG[rt]}, ${REG[rs]}, {se16(imm)}"
            if const is not None:
                s = cstr(const)
                txt += f"   ; =0x{const:x}" + (f'  "{s}"' if s else "")
        elif op == 0x0d:  # ori
            base = regval.get(rs, 0)
            regval[rt] = (base | imm) & 0xffffffff
            const = regval.get(rt)
            txt = f"ori ${REG[rt]}, ${REG[rs]}, 0x{imm:x}"
            if const is not None:
                s = cstr(const)
                txt += f"   ; =0x{const:x}" + (f'  "{s}"' if s else "")
        elif op == 0x08:  # addi
            txt = f"addi ${REG[rt]}, ${REG[rs]}, {se16(imm)}"
        elif op == 0x24:  # lbu
            txt = f"lbu ${REG[rt]}, {se16(imm)}(${REG[rs]})"
        elif op == 0x23:  # lw
            b = regval.get(rs)
            txt = f"lw ${REG[rt]}, {se16(imm)}(${REG[rs]})"
            if b is not None:
                a = (b + se16(imm)) & 0xffffffff; const = a
                s = cstr(a); txt += f"   ; [0x{a:x}]" + (f' ->"{s}"' if s else "")
            regval.pop(rt, None)
        elif op == 0x2b:  # sw
            txt = f"sw ${REG[rt]}, {se16(imm)}(${REG[rs]})"
        elif op == 0x28:  # sb
            txt = f"sb ${REG[rt]}, {se16(imm)}(${REG[rs]})"
        elif op == 0x03:  # jal
            a = (target << 2) | ((va + 4) & 0xf0000000)
            txt = f"jal 0x{a:x}"; const = a
        elif op == 0x02:  # j
            a = (target << 2) | ((va + 4) & 0xf0000000)
            txt = f"j 0x{a:x}"
        elif op == 0x00:
            if funct == 0x08: txt = f"jr ${REG[rs]}"
            elif funct == 0x09: txt = f"jalr ${REG[rd]}, ${REG[rs]}"
            elif funct == 0x21: txt = f"addu ${REG[rd]}, ${REG[rs]}, ${REG[rt]}"
            elif funct == 0x25:
                txt = f"move ${REG[rd]}, ${REG[rs]}" if rt==0 else f"or ${REG[rd]}, ${REG[rs]}, ${REG[rt]}"
                if rt==0 and rs in regval: regval[rd]=regval[rs]
            elif funct == 0x24: txt = f"and ${REG[rd]}, ${REG[rs]}, ${REG[rt]}"
            else: txt = f"special funct=0x{funct:x} rd={REG[rd]} rs={REG[rs]} rt={REG[rt]}"
        elif op == 0x04: txt = f"beq ${REG[rs]}, ${REG[rt]}, 0x{(va+4+(se16(imm)<<2))&0xffffffff:x}"
        elif op == 0x05: txt = f"bne ${REG[rs]}, ${REG[rt]}, 0x{(va+4+(se16(imm)<<2))&0xffffffff:x}"
        elif op == 0x01: txt = f"regimm rt=0x{rt:x} ${REG[rs]}, 0x{(va+4+(se16(imm)<<2))&0xffffffff:x}"
        out.append((va, txt, const))
        va += 4
    return out


if __name__ == "__main__":
    start = int(sys.argv[1], 16)
    end = int(sys.argv[2], 16)
    for va, txt, const in disasm_range(start, end):
        print(f"{va:08x}:  {txt}")
