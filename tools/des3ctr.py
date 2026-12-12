#!/usr/bin/env python3
"""Pure-Python DES / 3DES-EDE + CTR, to replicate LibTomCrypt des3 CTR used by
QGenie ezpup. Includes a DES self-test vector."""
import hashlib, struct, sys

# ---- DES tables ----
IP = [58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,
      62,54,46,38,30,22,14,6,64,56,48,40,32,24,16,8,
      57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,
      61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7]
FP = [40,8,48,16,56,24,64,32,39,7,47,15,55,23,63,31,
      38,6,46,14,54,22,62,30,37,5,45,13,53,21,61,29,
      36,4,44,12,52,20,60,28,35,3,43,11,51,19,59,27,
      34,2,42,10,50,18,58,26,33,1,41,9,49,17,57,25]
E = [32,1,2,3,4,5,4,5,6,7,8,9,8,9,10,11,12,13,12,13,14,15,16,17,
     16,17,18,19,20,21,20,21,22,23,24,25,24,25,26,27,28,29,28,29,30,31,32,1]
P = [16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,
     2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25]
PC1 = [57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,
       59,51,43,35,27,19,11,3,60,52,44,36,63,55,47,39,
       31,23,15,7,62,54,46,38,30,22,14,6,61,53,45,37,
       29,21,13,5,28,20,12,4]
PC2 = [14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,
       26,8,16,7,27,20,13,2,41,52,31,37,47,55,30,40,
       51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32]
SHIFT = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1]
SBOX = [
 [14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7,0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8,
  4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0,15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13],
 [15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10,3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5,
  0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15,13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9],
 [10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8,13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1,
  13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7,1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12],
 [7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15,13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9,
  10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4,3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14],
 [2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9,14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6,
  4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14,11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3],
 [12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11,10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8,
  9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6,4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13],
 [4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1,13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6,
  1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2,6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12],
 [13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7,1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2,
  7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8,2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11],
]

def _perm(block, table, nin):
    out = 0
    for pos in table:
        out = (out << 1) | ((block >> (nin - pos)) & 1)
    return out

def _keys(key64):
    k = _perm(key64, PC1, 64)
    C = k >> 28; D = k & 0xfffffff
    ks = []
    for i in range(16):
        C = ((C << SHIFT[i]) | (C >> (28 - SHIFT[i]))) & 0xfffffff
        D = ((D << SHIFT[i]) | (D >> (28 - SHIFT[i]))) & 0xfffffff
        ks.append(_perm((C << 28) | D, PC2, 56))
    return ks

def _feistel(R, k):
    x = _perm(R, E, 32) ^ k
    out = 0
    for i in range(8):
        six = (x >> (42 - 6*i)) & 0x3f
        row = ((six >> 5) << 1) | (six & 1)
        col = (six >> 1) & 0xf
        out = (out << 4) | SBOX[i][row*16 + col]
    return _perm(out, P, 32)

def _des_block(block64, ks):
    b = _perm(block64, IP, 64)
    L = b >> 32; R = b & 0xffffffff
    for i in range(16):
        L, R = R, L ^ _feistel(R, ks[i])
    return _perm((R << 32) | L, FP, 64)

def des_encrypt_block(block8, ks):
    return _des_block(int.from_bytes(block8, 'big'), ks).to_bytes(8, 'big')

class TDES:
    def __init__(self, key24):
        k1, k2, k3 = key24[:8], key24[8:16], key24[16:24]
        self.ks1 = _keys(int.from_bytes(k1, 'big'))
        self.ks2 = _keys(int.from_bytes(k2, 'big'))
        self.ks3 = _keys(int.from_bytes(k3, 'big'))
        self.ks2d = list(reversed(self.ks2))
        self.ks1d = list(reversed(self.ks1))
    def encrypt(self, b8):  # EDE
        x = _des_block(int.from_bytes(b8, 'big'), self.ks1)
        x = _des_block(x, self.ks2d)
        x = _des_block(x, self.ks3)
        return x.to_bytes(8, 'big')


def ctr_decrypt(cipher, iv8, data, little_endian):
    out = bytearray()
    ctr = bytearray(iv8)
    pad = bytearray(cipher.encrypt(bytes(ctr)))  # ctr_start pre-encrypts IV
    padlen = 0
    blocklen = 8
    for byte in data:
        if padlen == blocklen:
            if little_endian:
                i = 0
                while i < blocklen:
                    ctr[i] = (ctr[i] + 1) & 0xff
                    if ctr[i] != 0: break
                    i += 1
            else:
                i = blocklen - 1
                while i >= 0:
                    ctr[i] = (ctr[i] + 1) & 0xff
                    if ctr[i] != 0: break
                    i -= 1
            pad = bytearray(cipher.encrypt(bytes(ctr)))
            padlen = 0
        out.append(byte ^ pad[padlen])
        padlen += 1
    return bytes(out)


def selftest():
    ks = _keys(0x133457799BBCDFF1)
    ct = _des_block(0x0123456789ABCDEF, ks)
    assert ct == 0x85E813540F0AB405, hex(ct)
    print("DES self-test OK")


if __name__ == "__main__":
    selftest()
    # 3DES-CTR round-trip with a generic test key (no real secret / firmware).
    key24 = bytes.fromhex("0123456789abcdef23456789abcdef0123456789abcdef01")
    iv = bytes.fromhex("0011223344556677")
    tdes = TDES(key24)
    data = bytes(range(256))
    enc = ctr_decrypt(tdes, iv, data, True)          # CTR encrypt (symmetric)
    back = ctr_decrypt(tdes, iv, enc, True)           # and decrypt
    assert back == data, "3DES-CTR round-trip failed"
    print("3DES-CTR (little-endian counter) round-trip OK")
