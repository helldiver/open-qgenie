#!/usr/bin/env python3
"""Decrypt a QGenie `.bin` (ezpup 3DES-CTR) into a plaintext uImage.

Uses the fast pycryptodome backend when available (seconds) or the pure-Python
fallback (~4-5 min for a full image). See SPEC.md §3 for the algorithm.
"""
from __future__ import annotations

import argparse
import os
import struct
import sys
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from crypto_backend import ctr_crypt, key_from_secret, backend_name

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def decrypt(data: bytes) -> bytes:
    """IV = first 8 bytes; 3DES-CTR decrypt the rest."""
    if len(data) < 8 + 64:
        raise ValueError(f"input too short ({len(data)} B; need at least 72 B for IV + uImage header)")
    return ctr_crypt(key_from_secret(), data[:8], data[8:])


def main() -> None:
    p = argparse.ArgumentParser(description="Decrypt a QGenie firmware .bin to a uImage.")
    p.add_argument("infile", nargs="?",
                   default=os.path.join(_ROOT, "source", "QGenie_20180726-3.2.3.bin"),
                   help="encrypted .bin (default: stock 3.2.3)")
    p.add_argument("-o", "--out",
                   help="output uImage path (default: extracted/<infile>.uImage)")
    p.add_argument("--force", action="store_true",
                   help="write output even if uImage magic/CRC validation fails")
    args = p.parse_args()

    with open(args.infile, "rb") as f:
        data = f.read()
    if len(data) < 8 + 64:
        sys.exit(f"error: input too short ({len(data)} B; expected >= 72 B)")

    default_out = os.path.join(
        _ROOT, "extracted", os.path.splitext(os.path.basename(args.infile))[0] + ".uImage")
    out = args.out or default_out
    print(f"decrypting {len(data):,} B via {backend_name()} backend...")
    uimg = decrypt(data)

    magic, hcrc, _, size, _, _, dcrc = struct.unpack(">IIIIIII", uimg[:28])
    hdr_zeroed = uimg[:4] + b"\x00\x00\x00\x00" + uimg[8:64]
    hcrc_ok = (zlib.crc32(hdr_zeroed) & 0xFFFFFFFF) == hcrc
    size_ok = (64 + size) <= len(uimg)
    dcrc_ok = size_ok and ((zlib.crc32(uimg[64:64 + size]) & 0xFFFFFFFF) == dcrc)

    if magic == 0x27051956 and hcrc_ok and dcrc_ok:
        name = uimg[32:64].split(b"\x00")[0].decode("latin1", "replace")
        print(f"uImage OK: name={name!r} data={size:,} B hcrc_valid=True dcrc_valid=True")
    else:
        msg = (f"uImage validation failed (magic=0x{magic:08x}, "
               f"hcrc_valid={hcrc_ok}, size_ok={size_ok}, dcrc_valid={dcrc_ok}) — wrong key/input?")
        if not args.force:
            sys.exit(f"error: {msg} (pass --force to write anyway)")
        print(f"WARNING: {msg}", file=sys.stderr)

    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    with open(out, "wb") as f:
        f.write(uimg)
    print(f"wrote {out} ({len(uimg):,} B)")


if __name__ == "__main__":
    main()
