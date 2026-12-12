#!/usr/bin/env python3
"""Parse the decrypted QGenie uImage (EZPacket): dump header, carve kernel +
squashfs, and extract the squashfs rootfs via unsquash.py."""
import os
import struct
import sys
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from unsquash import Squash, extract

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = sys.argv[1] if len(sys.argv) > 1 else os.path.join(_ROOT, "extracted", "firmware_3.2.3.decrypted.uImage")
OUT = sys.argv[2] if len(sys.argv) > 2 else os.path.join(_ROOT, "extracted", "fw323")

with open(SRC, "rb") as f:
    d = f.read()

if len(d) < 64:
    sys.exit(f"error: input too short ({len(d)} B; expected >= 64 B uImage header)")

magic, hcrc, t, size, load, ep, dcrc = struct.unpack(">IIIIIII", d[:28])
os_, arch, typ, comp = d[28], d[29], d[30], d[31]
name = d[32:64].split(b"\x00")[0].decode("latin1", "replace")

if magic != 0x27051956:
    sys.exit(f"error: bad uImage magic 0x{magic:08x} (expected 0x27051956)")
hdr_zeroed = d[:4] + b"\x00\x00\x00\x00" + d[8:64]
if (zlib.crc32(hdr_zeroed) & 0xFFFFFFFF) != hcrc:
    sys.exit("error: uImage header CRC32 mismatch")
if 64 + size > len(d):
    sys.exit(f"error: uImage payload truncated (header size={size}, file={len(d)})")
if (zlib.crc32(d[64:64 + size]) & 0xFFFFFFFF) != dcrc:
    sys.exit("error: uImage data CRC32 mismatch")

print(f"uImage magic={magic:#x} size={size} load={load:#x} entry={ep:#x} "
      f"os={os_} arch={arch} type={typ} comp={comp} name={name!r}")
print(f"file={len(d)} payload=64..{64+size} trailing={len(d)-(64+size)}")

# locate all valid SquashFS v4 superblocks within the uImage payload
sqs = []
payload_end = 64 + size
i = 64
while i < payload_end:
    i = d.find(b"hsqs", i, payload_end)
    if i < 0:
        break
    if i + 96 <= payload_end:
        vmaj = struct.unpack_from("<H", d, i + 28)[0]
        bu = struct.unpack_from("<Q", d, i + 40)[0]
        if vmaj == 4 and 96 <= bu <= payload_end - i:
            sqs.append((i, bu))
    i += 4
print("squashfs found:", [(hex(o), bu) for o, bu in sqs])

os.makedirs(OUT, exist_ok=True)
if sqs:
    sq_off, sq_len = sqs[0]
    # kernel = payload start (64) up to squashfs, trimming trailing zeros
    k = d[64:sq_off]
    kt = k.rstrip(b"\x00")
    with open(os.path.join(OUT, "kernel.bin"), "wb") as f:
        f.write(kt)
    print(f"kernel carved 0x40..0x{sq_off:x} ({len(kt)} bytes non-zero)")
    sqdata = d[sq_off:sq_off + sq_len]
    with open(os.path.join(OUT, "rootfs.squashfs"), "wb") as f:
        f.write(sqdata)
    print(f"squashfs carved 0x{sq_off:x} len={sq_len}")
    sq = Squash(sqdata)
    print(f"squashfs v{sq.vmaj}.{sq.vmin} comp={sq.comp} block={sq.block_size} "
          f"inodes={sq.inode_count} frags={sq.frag_count}")
    stats, manifest = extract(sq, os.path.join(OUT, "rootfs"))
    print("extracted:", stats)
    # trailing data after uImage payload
    tail = d[64 + size:]
    if tail.strip(b"\x00"):
        with open(os.path.join(OUT, "trailing.bin"), "wb") as f:
            f.write(tail)
        print(f"trailing data saved: {len(tail)} bytes (non-zero present)")
