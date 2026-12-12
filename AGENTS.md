# AGENTS.md

Guidance for AI coding agents working in this repository. (`CLAUDE.md` points here so Claude Code and other agents share one source of truth.)

## What this repository is

A **firmware reverse-engineering workspace** for the QNAP **QG-103N (QGenie)**, a MIPS (MediaTek MT7620, 24KEc) portable NAS. QNAP's last official firmware shipped 2018-08-10; the goal is to decrypt, unpack, and eventually rebuild/self-update the firmware. This is not a buildable application — it is a set of Python analysis tools plus the firmware artifacts they produce.

`SPEC.md` is the authoritative record: full hardware specs, the uImage/EZPacket container layout, the encryption algorithm and key-derivation parameters (algorithm/IV; key value omitted), the upgrade/verify flow, and the two reflash paths. **Read `SPEC.md` before doing firmware work** — do not re-derive these facts.

## Layout

- `source/` — original vendor artifacts (inputs, do not modify): the encrypted `QGenie_20180726-3.2.3.bin`, the **unencrypted** `QGenie_Recovery.bix` (+ its `.zip`), and `Recovery_Instruction.pdf`. **Gitignored** — QNAP proprietary firmware is not redistributed here; supply your own dump locally. No tool reads the `.bix` path (it was unpacked once into `extracted/recovery/`); the `.bin` is the default input for `decrypt.py`.
- `tools/` — pure-Python analysis tools (stdlib only; see constraint below).
- `extracted/` — generated outputs: `firmware_3.2.3.decrypted.uImage`, and `fw323/` (full 3.2.3 kernel + squashfs + extracted `rootfs/`) and `recovery/` (recovery kernel + rootfs). Regenerable from `tools/`.
- `.env.example` → `.env` — holds `QGENIE_SECRET` (the 16-byte ezpup key, not published in this repo). First-time setup: `cp .env.example .env` and fill in the value recovered from your own device firmware (`SPEC.md` §3). `.env` is gitignored; `.env.example` ships a blank placeholder only.
- `worklog/` — dated development logs (`YYYY-MM-DD-NN.md`), with `worklog/README.md` as the index (one line per entry, newest first). Tracked in git; add a new file per work session rather than appending to old ones. `SPEC.md`/`AGENTS.md`/`CLAUDE.md`/`README.md` stay at the repo root as the standing authoritative docs.

## Tools and how to run them

Run from anywhere — each tool resolves its inputs relative to its own location (`source/` and `extracted/`), so no build, install, network, or specific cwd is required.

- `python3 tools/des3ctr.py` — reference 3DES/CTR with a DES known-answer self-test; probes both counter endiannesses.
- `python3 tools/des_fast.py` — SP-box-optimized 3DES-CTR (≈100× faster) used for full-file decryption; runs a self-test + cross-check against `des3ctr.py`. Full 13 MB decrypt takes ~4–5 min in pure Python — run it backgrounded.
- `python3 tools/extract_firmware.py [decrypted.uImage]` — parses the uImage/EZPacket header, locates the squashfs by `hsqs` magic, carves kernel + rootfs, and extracts the rootfs via `unsquash.py`. Defaults to `extracted/firmware_3.2.3.decrypted.uImage`.
- `tools/unsquash.py` — pure-Python **SquashFS 4.0 / gzip** reader (`Squash(data)` + `extract(sq, outdir)`); importable, or `python3 tools/unsquash.py <file.squashfs> <outdir>`.
- `tools/mipsdis.py` — minimal MIPS32-LE disassembler written to reverse the `ezpup` decryptor (resolves lui/addiu pointer loads and GOT-based calls). Reuse it for any further MIPS ELF analysis in the rootfs.
- `tools/pc1.py` *(gitignored, local-only)* — QNAP QTS "PC1" cipher probe; ruled-out hypothesis (QGenie uses 3DES-CTR, not PC1). Not tracked in git because its `Cryptor` class is transcribed from an unlicensed third-party gist.
- `tools/crypto_backend.py` — 3DES-CTR entry point; uses **pycryptodome** when installed (seconds) else the pure-Python `des_fast` (~4–5 min/13 MB). `python3 tools/crypto_backend.py` cross-checks both backends byte-for-byte when pycryptodome is present — run it after any crypto change. Also owns the SECRET loader (`get_secret()`): the 16-byte ezpup key is **not stored in the repo** — it is read from `$QGENIE_SECRET` or the repo-root `.env` (`cp .env.example .env`, then fill in the value recovered from your own firmware). `decrypt.py`/`repack.py` go through this; the engine self-tests use generic test keys and need no `.env`.
- `tools/decrypt.py` — decrypt a `.bin` → plaintext uImage (defaults to the stock 3.2.3), validating the uImage magic/dcrc.
- `tools/repack.py` — **rebuild** flashable firmware (reverses extraction): `--rootfs DIR` (needs `mksquashfs`) or `--squashfs FILE` → assembles the EZPacket payload with squashfs pinned at file offset `0x1d0000`, builds the uImage header + CRC32 in pure Python (verified to reproduce the stock CRCs), and optionally 3DES-CTR encrypts. Emits `<out>.uImage` (recovery path) and `<out>.bin` (normal web upgrade). `--verify-original` self-tests the builder against the stock image.

## Architecture / big picture

Two firmware formats, one container, two reflash paths:

- **Container (both images):** U-Boot legacy **uImage** named `EZPacket MIPS Linux-2.6.36&M2E` → `[64B header][LZMA kernel][padding][SquashFS 4.0 rootfs @ 0x1d0000][trailing 64 KB]`. The squashfs is always located by scanning for `hsqs`, never a fixed offset.
- **Distributed `.bin` is encrypted; recovery `.bix` is not.** The `.bin` is whole-file **3DES-EDE in CTR mode (little-endian counter)**, key = `SHA256(secret)[:24]`, IV = the file's first 8 bytes, ciphertext = the rest. The 16-byte `secret` is hardcoded in `ezpup` (not published in this repo; recovery method and algorithm in `SPEC.md` §3). The decryption chain was: entropy analysis → unpack the unencrypted recovery `.bix` → reverse `ezpup` (LibTomCrypt) with `tools/mipsdis.py` to recover the algorithm. The recovery `.bix` being plaintext is the lever that made everything else possible.
- **No cryptographic signature.** `ezpup` validates only the uImage **CRC32** (via OpenWRT `mtd verify`) before `mtd write - linux`. Rebuilt firmware therefore only needs correct CRC32 (plus re-encryption for the normal web-upgrade path, or none for the recovery path). See `SPEC.md` §3.1 and §5.

## Constraints and gotchas

- **Stdlib by default, optional acceleration.** The analysis tools were hand-rolled (DES/3DES, squashfs reader, MIPS disassembler) because the original environment blocked `pip`/`brew`/`git clone`. They still run with **zero dependencies**. Two optional speedups exist and degrade gracefully: `pycryptodome` (via `tools/crypto_backend.py`, ~300–1000× on the 13 MB crypto passes) and `mksquashfs` (for `repack.py --rootfs`). The **`Dockerfile`** provisions a Linux env with both plus MIPS binutils/gdb and `qemu-user-static` (to actually run the device's MIPS binaries). Keep new core tooling fall-back-capable; don't make stdlib paths hard-depend on extras. (The existing tools are terse single-file RE scripts — match that style over the general Python house style when editing them.)
- **For faithful rebuilds, re-extract the rootfs with real `unsquashfs`** (in the Docker image), not the Python reader: `tools/unsquash.py` is analysis-grade and drops device nodes / real ownership, which a flashable image needs. `repack.py` uses `mksquashfs -all-root` to restore root ownership.
- **Tool input paths are `__file__`-relative** to `source/` and `extracted/`. If files are moved or renamed, update the path constants near the top of each tool (or its `__main__`).
- Extracting a squashfs locally writes real symlinks/perms; treat `extracted/**/rootfs/` as untrusted firmware content, not host config.
