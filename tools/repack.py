#!/usr/bin/env python3
"""Repack a (modified) QGenie rootfs into a flashable firmware image.

Reverses tools/extract_firmware.py. Pipeline:

    rootfs/ --(mksquashfs)--> squashfs --(assemble @0x1d0000)--> EZPacket payload
          --(pure-Python uImage header + CRC32)--> uImage
          --(optional 3DES-CTR encrypt + 8B IV)--> .bin

Outputs:
  * <out>.uImage  — unencrypted; flash via RECOVERY web UI (192.168.60.1).
  * <out>.bin     — 3DES-CTR encrypted; flash via the NORMAL web firmware-upgrade.

The uImage header/CRC32 are built in-house (verified to reproduce the stock
image's hcrc/dcrc byte-for-byte), so `mtd verify` on-device passes. Only the
SquashFS step needs an external tool (`mksquashfs`); a writer is too large to
hand-roll reliably. See SPEC.md §2.1–§2.2 and §3 for the format and constraints.
"""
from __future__ import annotations

import argparse
import os
import shutil
import struct
import subprocess
import sys
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from crypto_backend import ctr_crypt, key_from_secret, backend_name

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# --- stock uImage header fields (SPEC.md §2.1) ---
UIMAGE_NAME = b"EZPacket MIPS Linux-2.6.36&M2E"
LOAD_ADDR = 0x80000000
ENTRY_ADDR = 0x8000C2F0
IH_OS_LINUX, IH_ARCH_MIPS, IH_TYPE_KERNEL, IH_COMP_LZMA = 5, 5, 2, 3

# --- layout / partition constraints (SPEC.md §2.2) ---
SQFS_FILE_OFFSET = 0x1D0000          # squashfs must land here (= flash rootfs @0x220000)
HEADER_LEN = 64
LINUX_PART_SIZE = 0xF90000           # uImage must fit the "linux" partition
ROOTFS_PART_SIZE = 0xCC0000          # squashfs must fit the "rootfs" view
KERNEL_MAX = SQFS_FILE_OFFSET - HEADER_LEN  # 0x1CFFC0

# The 3DES SECRET is loaded by crypto_backend from $QGENIE_SECRET / .env (SPEC.md §3).


def build_uimage(payload: bytes, *, name: bytes = UIMAGE_NAME,
                 load: int = LOAD_ADDR, entry: int = ENTRY_ADDR,
                 os_: int = IH_OS_LINUX, arch: int = IH_ARCH_MIPS,
                 typ: int = IH_TYPE_KERNEL, comp: int = IH_COMP_LZMA,
                 timestamp: int = 0) -> bytes:
    """Build a legacy U-Boot uImage (64-byte header + payload) with valid CRCs."""
    if len(name) > 31:
        raise ValueError("uImage name must be <= 31 bytes")
    dcrc = zlib.crc32(payload) & 0xFFFFFFFF
    name_field = name.ljust(32, b"\x00")
    # header with hcrc = 0, then patch in the computed header CRC
    hdr = struct.pack(">IIIIIIIBBBB32s",
                      0x27051956, 0, timestamp, len(payload),
                      load, entry, dcrc, os_, arch, typ, comp, name_field)
    hcrc = zlib.crc32(hdr) & 0xFFFFFFFF
    hdr = hdr[:4] + struct.pack(">I", hcrc) + hdr[8:]
    return hdr + payload


def assemble_payload(kernel: bytes, squashfs: bytes) -> bytes:
    """Place kernel then squashfs so squashfs begins at file offset 0x1D0000."""
    if len(kernel) > KERNEL_MAX:
        raise ValueError(f"kernel {len(kernel)} > max {KERNEL_MAX} (0x{KERNEL_MAX:x})")
    pad = KERNEL_MAX - len(kernel)
    return kernel + b"\x00" * pad + squashfs


def encrypt_bin(uimage: bytes, iv: bytes | None = None) -> bytes:
    """Prepend an 8-byte IV and 3DES-CTR encrypt the uImage (ezpup format)."""
    if iv is None:
        iv = os.urandom(8)
    if len(iv) != 8:
        raise ValueError("IV must be 8 bytes (3DES block size)")
    # CTR keystream XOR is symmetric: the same call encrypts and decrypts.
    return iv + ctr_crypt(key_from_secret(), iv, uimage)


def make_squashfs(rootfs_dir: str, out_path: str) -> bytes:
    """Build a SquashFS 4.0 gzip image matching the stock parameters."""
    tool = shutil.which("mksquashfs")
    if tool is None:
        sys.exit("error: mksquashfs not found. Install it:\n"
                 "  macOS:  brew install squashfs-tools\n"
                 "  Debian: apt install squashfs-tools\n"
                 "Or build the squashfs elsewhere and pass it with --squashfs.")
    rootfs_abs = os.path.abspath(rootfs_dir)
    out_abs = os.path.abspath(out_path)
    if not os.path.isdir(rootfs_abs):
        sys.exit(f"error: rootfs directory not found: {rootfs_dir}")
    if os.path.islink(out_abs):
        sys.exit(f"error: refusing to overwrite symlink: {out_path}")
    if os.path.exists(out_abs):
        os.remove(out_abs)
    subprocess.run(
        [tool, rootfs_abs, out_abs,
         "-comp", "gzip", "-b", "131072", "-noappend", "-all-root", "-no-xattrs"],
        check=True)
    with open(out_abs, "rb") as f:
        return f.read()


def check_sizes(squashfs: bytes, uimage: bytes) -> None:
    if len(squashfs) > ROOTFS_PART_SIZE:
        sys.exit(f"error: squashfs {len(squashfs):#x} > rootfs partition {ROOTFS_PART_SIZE:#x}")
    if len(uimage) > LINUX_PART_SIZE:
        sys.exit(f"error: uImage {len(uimage):#x} > linux partition {LINUX_PART_SIZE:#x}")


def verify_original() -> None:
    """Self-test: rebuild the stock uImage from its carved parts and compare CRCs."""
    base = os.path.join(_ROOT, "extracted", "fw323")
    with open(os.path.join(base, "kernel.bin"), "rb") as f:
        kernel = f.read()
    with open(os.path.join(base, "rootfs.squashfs"), "rb") as f:
        squashfs = f.read()
    with open(os.path.join(_ROOT, "extracted", "firmware_3.2.3.decrypted.uImage"), "rb") as f:
        orig = f.read()
    o_ts = struct.unpack(">I", orig[8:12])[0]
    payload = assemble_payload(kernel, squashfs)
    # pad payload to the stock payload length (stock has trailing slack after squashfs)
    stock_payload_len = struct.unpack(">I", orig[12:16])[0]
    if len(payload) < stock_payload_len:
        payload = payload + b"\x00" * (stock_payload_len - len(payload))
    uimg = build_uimage(payload, timestamp=o_ts)
    o_h = orig[4:8]; o_d = orig[24:28]
    n_h = uimg[4:8]; n_d = uimg[24:28]
    print(f"stock  hcrc={o_h.hex()} dcrc={o_d.hex()}")
    print(f"rebuilt hcrc={n_h.hex()} dcrc={n_d.hex()}")
    print("header+payload identical:", uimg[:len(orig)] == orig,
          "| hcrc match:", o_h == n_h, "| dcrc match:", o_d == n_d)


def main() -> None:
    p = argparse.ArgumentParser(description="Repack QGenie firmware.",
                                formatter_class=argparse.RawDescriptionHelpFormatter,
                                epilog=__doc__)
    src = p.add_mutually_exclusive_group()
    src.add_argument("--rootfs", help="rootfs directory to (re)build into a squashfs")
    src.add_argument("--squashfs", help="use a prebuilt squashfs image instead")
    p.add_argument("--kernel", default=os.path.join(_ROOT, "extracted", "fw323", "kernel.bin"),
                   help="LZMA kernel blob to reuse (default: stock 3.2.3 kernel)")
    p.add_argument("--out", default=os.path.join(_ROOT, "extracted", "custom"),
                   help="output path prefix (writes <out>.uImage and <out>.bin)")
    p.add_argument("--iv", help="hex 8-byte IV for the .bin (default: random)")
    p.add_argument("--no-encrypt", action="store_true", help="skip the .bin (uImage only)")
    p.add_argument("--verify-original", action="store_true",
                   help="self-test: rebuild stock image and compare CRCs, then exit")
    args = p.parse_args()

    if args.verify_original:
        verify_original()
        return
    if not args.rootfs and not args.squashfs:
        p.error("one of --rootfs or --squashfs is required")

    with open(args.kernel, "rb") as f:
        kernel = f.read()
    if args.squashfs:
        with open(args.squashfs, "rb") as f:
            squashfs = f.read()
    else:
        squashfs = make_squashfs(args.rootfs, args.out + ".squashfs")

    payload = assemble_payload(kernel, squashfs)
    uimage = build_uimage(payload)
    check_sizes(squashfs, uimage)

    uimg_path = args.out + ".uImage"
    with open(uimg_path, "wb") as f:
        f.write(uimage)
    print(f"[uImage] {uimg_path}  {len(uimage):,} B  (linux partition budget "
          f"{LINUX_PART_SIZE:,} B) -> recovery flash @192.168.60.1")

    if not args.no_encrypt:
        try:
            iv = bytes.fromhex(args.iv) if args.iv else None
        except ValueError:
            sys.exit("error: --iv must be 16 hex characters (8 bytes)")
        if iv is not None and len(iv) != 8:
            sys.exit(f"error: --iv must be 8 bytes (16 hex chars), got {len(iv)} bytes")
        print(f"[.bin]   encrypting 3DES-CTR via {backend_name()} backend...")
        enc = encrypt_bin(uimage, iv)
        bin_path = args.out + ".bin"
        with open(bin_path, "wb") as f:
            f.write(enc)
        print(f"[.bin]   {bin_path}  {len(enc):,} B  -> normal web firmware-upgrade")

    print(f"[parts]  kernel={len(kernel):,}B (max {KERNEL_MAX:,})  "
          f"squashfs={len(squashfs):,}B (max {ROOTFS_PART_SIZE:,})")


if __name__ == "__main__":
    main()
