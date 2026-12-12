# Notices & Disclaimer

This repository contains **original work** by the project authors (the
reverse-engineering tools under `tools/`, the documentation, and the build
scripts), licensed under the MIT License (see [LICENSE.md](./LICENSE.md)). It
does **not** contain, and does not redistribute, QNAP's firmware or any other
vendor-owned material.

---

## 1. Third-party and vendor materials

- **QNAP**, **QGenie**, **QG-103N**, and related names and logos are
  trademarks of QNAP Systems, Inc. This project is an **independent,
  unofficial** effort and is **not affiliated with, endorsed by, or sponsored
  by QNAP Systems, Inc.**
- QNAP firmware images (`*.bin`, `*.bix`), the recovery instruction PDF, the
  on-device root filesystem, bootloader, kernel, and bundled Wi-Fi firmware
  blobs are **the property of QNAP Systems, Inc. and their respective
  copyright holders**. They are **not included** in this repository (see
  `.gitignore`); you must supply your own copy, obtained lawfully for a device
  you own.
- The firmware's encryption constant (and the key derived from it) is a vendor
  value and is **not reproduced** here. The repository documents only the
  *method* by which it can be recovered from a firmware image you already
  possess (see `SPEC.md` §3).
- The on-device software is a MediaTek/Ralink SDK fork of **OpenWrt** with
  **BusyBox**, **uClibc**, the Linux kernel, and other components, each under
  its own license (GPLv2 and others). Those licenses govern that software; this
  repository's MIT license in [LICENSE.md](./LICENSE.md) covers only the
  original tools and docs here.

## 2. Purpose and intended use

This project exists for **interoperability research, education, and the owner's
own maintenance and repair** of QG-103N hardware whose official updates ended
in 2018. Use it only on devices you own or are authorized to modify, and in
compliance with the laws of your jurisdiction.

## 3. Disclaimer — use at your own risk

Reflashing firmware can **permanently damage ("brick") your device**, void any
warranty, and cause data loss. Everything here is provided for informational
purposes **without warranty of any kind**. The authors accept **no liability**
for any damage, loss, or legal consequence arising from its use. You are solely
responsible for what you do with it.

---

*This file is a good-faith draft, not legal advice. If the stakes warrant it,
have it reviewed by a qualified professional in your jurisdiction.*
