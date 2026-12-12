#!/usr/bin/env python3
"""SP-box optimized DES + 3DES-EDE + LTC-style little-endian CTR."""
import hashlib
from des3ctr import IP, FP, E, P, PC1, PC2, SHIFT, SBOX, _perm, _keys

# Build SP-boxes: SP[i] indexed by 6-bit input -> 32-bit value already P-permuted
def _build_sp():
    SP = [[0]*64 for _ in range(8)]
    for i in range(8):
        for b in range(64):
            row = ((b >> 5) << 1) | (b & 1)
            col = (b >> 1) & 0xf
            sval = SBOX[i][row*16 + col]  # 4-bit
            # place sval into a 32-bit word at nibble position i (bits 31-28 for i=0)
            word = sval << (28 - 4*i)
            # apply P permutation (P maps 32-bit -> 32-bit, input bit 'pos' numbered from MSB=1)
            SP[i][b] = _perm(word, P, 32)
    return SP
SP = _build_sp()

# Precompute E as list of source bit positions already known (E table). We'll
# compute E(R) fast by slicing R into the 8 six-bit groups E defines.
# Each SBOX group i uses E bits [6i .. 6i+5]; build per-group masks from E table.
_EGROUPS = []
for i in range(8):
    bits = E[6*i:6*i+6]  # positions into 32-bit R (1=MSB)
    _EGROUPS.append(bits)

def _f(R, k48):
    # R: 32-bit int. Return f(R,K) 32-bit.
    x = 0
    out = 0
    for i in range(8):
        six = 0
        for pos in _EGROUPS[i]:
            six = (six << 1) | ((R >> (32 - pos)) & 1)
        six ^= (k48 >> (42 - 6*i)) & 0x3f
        out ^= SP[i][six]
    return out

def des_block(block64, ks):
    b = _perm(block64, IP, 64)
    L = b >> 32; R = b & 0xffffffff
    for i in range(16):
        L, R = R, L ^ _f(R, ks[i])
    return _perm((R << 32) | L, FP, 64)

class TDES:
    def __init__(self, key24):
        self.ks1 = _keys(int.from_bytes(key24[:8],'big'))
        self.ks2 = list(reversed(_keys(int.from_bytes(key24[8:16],'big'))))
        self.ks3 = _keys(int.from_bytes(key24[16:24],'big'))
    def encrypt_int(self, v):
        return des_block(des_block(des_block(v, self.ks1), self.ks2), self.ks3)

def ctr_keystream_decrypt(tdes, iv8, data):
    """LTC little-endian CTR: pad0=enc(IV), then increment ctr[0] first."""
    out = bytearray(len(data))
    ctr = bytearray(iv8)
    n = len(data)
    pos = 0
    # first pad = enc(IV)
    pad = tdes.encrypt_int(int.from_bytes(ctr,'big')).to_bytes(8,'big')
    while pos < n:
        chunk = data[pos:pos+8]
        for j in range(len(chunk)):
            out[pos+j] = chunk[j] ^ pad[j]
        pos += 8
        if pos < n:
            # little-endian increment
            k = 0
            while k < 8:
                ctr[k] = (ctr[k]+1) & 0xff
                if ctr[k] != 0: break
                k += 1
            pad = tdes.encrypt_int(int.from_bytes(ctr,'big')).to_bytes(8,'big')
    return bytes(out)

def _selftest():
    assert des_block(0x0123456789ABCDEF, _keys(0x133457799BBCDFF1)) == 0x85E813540F0AB405
    # cross-check this fast engine vs the reference des3ctr, with a generic test
    # key + synthetic data (no real secret / firmware needed).
    import des3ctr
    key = bytes.fromhex("0123456789abcdef23456789abcdef0123456789abcdef01")
    iv = bytes.fromhex("0011223344556677")
    data = bytes(range(256))
    a = ctr_keystream_decrypt(TDES(key), iv, data)
    b = des3ctr.ctr_decrypt(des3ctr.TDES(key), iv, data, True)
    assert a == b, "fast vs ref mismatch"
    print("fast DES self-test + cross-check OK")

if __name__=="__main__":
    _selftest()
