#!/usr/bin/env python3
"""Minimal pure-Python SquashFS 4.0 (gzip/zlib) extractor.

Enough of the format to list and extract a QGenie rootfs. Handles:
  - gzip (zlib) compression for metadata and data blocks
  - basic + extended dir/file/symlink inodes, device/fifo/socket nodes
  - fragments
"""
import os, sys, struct, zlib, stat

SQUASHFS_MAGIC = 0x73717368
SQUASHFS_METADATA_SIZE = 8192
MAX_BLOCK_SIZE = 1024 * 1024  # SquashFS 4.0 maximum block size (1 MiB)

T_DIR, T_FILE, T_SYMLINK, T_BLKDEV, T_CHRDEV, T_FIFO, T_SOCKET = 1,2,3,4,5,6,7
T_LDIR, T_LFILE, T_LSYMLINK, T_LBLKDEV, T_LCHRDEV, T_LFIFO, T_LSOCKET = 8,9,10,11,12,13,14


class Squash:
    def __init__(self, data):
        self.d = data
        sb = struct.unpack_from("<IIIIIHHHHHHQQQQQQQQ", data, 0)
        (self.magic, self.inode_count, self.mtime, self.block_size,
         self.frag_count, self.comp, self.block_log, self.flags,
         self.id_count, self.vmaj, self.vmin, self.root_ref,
         self.bytes_used, self.id_table, self.xattr_table,
         self.inode_table, self.dir_table, self.frag_table,
         self.export_table) = sb
        assert self.magic == SQUASHFS_MAGIC, "bad magic"
        assert self.vmaj == 4, f"only v4 supported, got {self.vmaj}"
        assert self.comp == 1, f"only gzip(1) supported, got {self.comp}"
        assert 0 < self.block_size <= MAX_BLOCK_SIZE, f"invalid block size {self.block_size}"
        self.inode_buf, self.inode_idx = self._meta_region(self.inode_table, self.dir_table)
        dir_end = self.frag_table if self.frag_table not in (0, 0xffffffffffffffff) else \
                  (self.export_table if self.export_table not in (0, 0xffffffffffffffff) else self.id_table)
        self.dir_buf, self.dir_idx = self._meta_region(self.dir_table, dir_end)
        self._load_fragments()

    def _decomp(self, chunk, max_size):
        d = zlib.decompressobj()
        out = d.decompress(chunk, max_size + 1)
        if len(out) > max_size or d.unconsumed_tail:
            raise ValueError(f"decompressed block exceeds limit ({max_size} B)")
        tail = d.flush(max_size - len(out) + 1)
        if len(out) + len(tail) > max_size or not d.eof:
            raise ValueError(f"decompressed block exceeds limit ({max_size} B)")
        return out + tail

    def _meta_region(self, start, end):
        out = bytearray(); index = {}
        pos = start
        while pos < end:
            rel = pos - start
            hdr = struct.unpack_from("<H", self.d, pos)[0]; pos += 2
            size = hdr & 0x7fff
            uncompressed = bool(hdr & 0x8000)
            chunk = self.d[pos:pos+size]; pos += size
            if not uncompressed:
                chunk = self._decomp(chunk, SQUASHFS_METADATA_SIZE)
            index[rel] = len(out)
            out += chunk
        return bytes(out), index

    def _meta_at(self, buf, index, block, offset):
        return index[block] + offset

    def _read_metadata_block_abs(self, pos):
        hdr = struct.unpack_from("<H", self.d, pos)[0]
        size = hdr & 0x7fff
        uncompressed = bool(hdr & 0x8000)
        chunk = self.d[pos+2:pos+2+size]
        if not uncompressed:
            chunk = self._decomp(chunk, SQUASHFS_METADATA_SIZE)
        return chunk, pos+2+size

    def _load_fragments(self):
        self.fragments = []
        if self.frag_count == 0 or self.frag_table in (0, 0xffffffffffffffff):
            return
        nptr = (self.frag_count + 511) // 512
        ptrs = struct.unpack_from("<%dQ" % nptr, self.d, self.frag_table)
        buf = bytearray()
        for p in ptrs:
            chunk, _ = self._read_metadata_block_abs(p)
            buf += chunk
        for i in range(self.frag_count):
            start, size, _ = struct.unpack_from("<QII", buf, i*16)
            self.fragments.append((start, size))

    # ---- inode parsing ----
    def read_inode(self, ref):
        block = (ref >> 16) & 0xffffffff
        offset = ref & 0xffff
        p = self._meta_at(self.inode_buf, self.inode_idx, block, offset)
        b = self.inode_buf
        itype, mode, uid, gid, mtime, inum = struct.unpack_from("<HHHHII", b, p)
        base = {"type": itype, "mode": mode, "uid": uid, "gid": gid,
                "mtime": mtime, "inum": inum}
        q = p + 16
        if itype == T_DIR:
            sb, nlink, fsize, off, parent = struct.unpack_from("<IIHHI", b, q)
            base.update(start_block=sb, dir_size=fsize, dir_offset=off)
        elif itype == T_LDIR:
            nlink, fsize, sb, parent, idx_count, off, xattr = struct.unpack_from("<IIIIHHI", b, q)
            base.update(start_block=sb, dir_size=fsize, dir_offset=off)
        elif itype == T_FILE:
            sb, frag, foff, fsize = struct.unpack_from("<IIII", b, q)
            base.update(start=sb, frag=frag, frag_off=foff, size=fsize)
            base["blocks"] = self._block_sizes(q+16, fsize, frag)
        elif itype == T_LFILE:
            sb, fsize, sparse, nlink, frag, foff, xattr = struct.unpack_from("<QQQIIII", b, q)
            base.update(start=sb, frag=frag, frag_off=foff, size=fsize)
            base["blocks"] = self._block_sizes(q+40, fsize, frag)
        elif itype in (T_SYMLINK, T_LSYMLINK):
            nlink, tsize = struct.unpack_from("<II", b, q)
            target = b[q+8:q+8+tsize]
            base.update(target=target.decode("latin1"))
        elif itype in (T_BLKDEV, T_CHRDEV, T_LBLKDEV, T_LCHRDEV):
            nlink, dev = struct.unpack_from("<II", b, q)
            base.update(dev=dev)
        return base

    def _block_sizes(self, p, fsize, frag):
        b = self.inode_buf
        if frag == 0xffffffff:
            n = (fsize + self.block_size - 1) // self.block_size
        else:
            n = fsize // self.block_size
        sizes = list(struct.unpack_from("<%dI" % n, b, p)) if n else []
        return sizes

    def read_dir(self, inode):
        """Return list of (name, child_ref, type)."""
        entries = []
        start = inode["start_block"]; size = inode["dir_size"]; off = inode["dir_offset"]
        if size == 0:
            return entries
        base = self._meta_at(self.dir_buf, self.dir_idx, start, off)
        b = self.dir_buf
        # directory listing length is dir_size-3 per squashfs quirk
        end = base + size - 3
        p = base
        while p < end:
            count, start_block, inum_base = struct.unpack_from("<III", b, p); p += 12
            count += 1
            for _ in range(count):
                e_off, e_inum_delta, e_type, e_namesz = struct.unpack_from("<HhHH", b, p); p += 8
                e_namesz += 1
                name = b[p:p+e_namesz].decode("latin1"); p += e_namesz
                child_ref = (start_block << 16) | e_off
                entries.append((name, child_ref, e_type))
        return entries

    # ---- file data ----
    def read_file(self, inode):
        out = bytearray()
        pos = inode["start"]
        for bs in inode["blocks"]:
            size = bs & 0xffffff
            uncompressed = bool(bs & 0x1000000)
            if size == 0:
                out += b"\x00" * self.block_size
                continue
            chunk = self.d[pos:pos+size]; pos += size
            if not uncompressed:
                chunk = self._decomp(chunk, self.block_size)
            out += chunk
        if inode["frag"] != 0xffffffff:
            fstart, fsize = self.fragments[inode["frag"]]
            fs = fsize & 0xffffff
            unc = bool(fsize & 0x1000000)
            fchunk = self.d[fstart:fstart+fs]
            if not unc:
                fchunk = self._decomp(fchunk, self.block_size)
            out += fchunk[inode["frag_off"]:inode["frag_off"]+(inode["size"] - len(out))]
        return bytes(out[:inode["size"]])


def _validate_entry_name(name):
    """Reject path separators, NUL bytes, or empty/traversal names."""
    if (not name or name in (".", "..") or "/" in name or "\x00" in name
            or os.sep in name or (os.altsep and os.altsep in name)):
        raise ValueError(f"unsafe SquashFS entry name: {name!r}")


def extract(sq, outdir):
    os.makedirs(outdir, exist_ok=True)
    base = os.path.realpath(outdir)
    stats = {"dirs":0,"files":0,"symlinks":0,"nodes":0,"bytes":0}
    manifest = []
    visited_dirs = set()
    open_flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)

    def safe_path(rel_path, *, is_dir=False):
        target = os.path.normpath(os.path.join(base, rel_path))
        if os.path.commonpath([base, target]) != base:
            raise ValueError(f"path escapes output directory: {rel_path!r}")
        if target != base:
            parent = os.path.dirname(target)
            if os.path.islink(parent) or os.path.commonpath([base, os.path.realpath(parent)]) != base:
                raise ValueError(f"parent escapes output directory: {rel_path!r}")
        if is_dir and os.path.islink(target):
            raise ValueError(f"refusing to traverse symlink as directory: {rel_path!r}")
        return target

    def walk(ref, path):
        inode = sq.read_inode(ref)
        t = inode["type"]
        if t in (T_DIR, T_LDIR):
            if ref in visited_dirs:
                raise ValueError(f"cyclic or duplicate directory inode: {ref:#x}")
            visited_dirs.add(ref)
            real = safe_path(path, is_dir=True)
            os.makedirs(real, exist_ok=True)
            if os.path.commonpath([base, os.path.realpath(real)]) != base:
                raise ValueError(f"directory escapes output directory: {path!r}")
            stats["dirs"] += 1
            for name, child_ref, etype in sq.read_dir(inode):
                if name in (".", ".."): continue
                _validate_entry_name(name)
                walk(child_ref, os.path.join(path, name))
        elif t in (T_FILE, T_LFILE):
            data = sq.read_file(inode)
            real = safe_path(path)
            if os.path.islink(real):
                raise ValueError(f"refusing to overwrite symlink with file: {path!r}")
            fd = os.open(real, open_flags, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                try:
                    os.fchmod(f.fileno(), inode["mode"] & 0o777)
                except (OSError, AttributeError):
                    pass
            stats["files"] += 1; stats["bytes"] += len(data)
            manifest.append((path, len(data), oct(inode["mode"] & 0o7777)))
        elif t in (T_SYMLINK, T_LSYMLINK):
            if "\x00" in inode["target"]:
                raise ValueError(f"unsafe symlink target in {path!r}")
            real = safe_path(path)
            if os.path.lexists(real):
                if os.path.isdir(real) and not os.path.islink(real):
                    raise ValueError(f"refusing to replace directory with symlink: {path!r}")
                os.unlink(real)
            try:
                os.symlink(inode["target"], real)
            except OSError: pass
            stats["symlinks"] += 1
            manifest.append((path+" -> "+inode["target"], 0, "lnk"))
        else:
            stats["nodes"] += 1
            manifest.append((path+" (special)", 0, oct(inode["mode"]&0o7777)))
    walk(sq.root_ref, ".")
    return stats, manifest


if __name__ == "__main__":
    src = sys.argv[1]; outdir = sys.argv[2]
    data = open(src,"rb").read()
    sq = Squash(data)
    print(f"squashfs v{sq.vmaj}.{sq.vmin} comp={sq.comp} block={sq.block_size} "
          f"inodes={sq.inode_count} frags={sq.frag_count}")
    stats, manifest = extract(sq, outdir)
    print("extracted:", stats)
    print("total manifest entries:", len(manifest))
