# QGenie (QNAP QG-103N) firmware dev/RE environment.
#
# Linux-first toolchain for firmware work that is awkward or impossible on macOS:
#   fast 3DES (python3-pycryptodome), native squashfs-tools, MIPS binutils/gdb,
#   and qemu-user to actually RUN the device's little-endian MIPS binaries (ezpup).
#
# Build:
#   docker build -t qgenie-dev .
#
# Use (mount only needed dirs; pass QGENIE_SECRET via --env-file instead of
# exposing .env inside /work):
#   docker run --rm -it --env-file .env \
#       -v "$PWD/tools":/work/tools:ro \
#       -v "$PWD/source":/work/source:ro \
#       -v "$PWD/extracted":/work/extracted \
#       -w /work qgenie-dev
#   (on Apple Silicon add --platform linux/amd64 only if you need x86;
#    arm64 + qemu-mipsel-static emulates MIPS fine either way)
#   (if running unsquashfs to preserve device nodes, add `--user 0` explicitly)
#
# Running untrusted vendor MIPS binaries (isolated: no network, read-only root
# and extracted mount, no .env / secret passed):
#   docker run --rm -it --network=none --read-only \
#       -v "$PWD/extracted":/work/extracted:ro -w /work qgenie-dev \
#       qemu-mipsel-static extracted/fw323/rootfs/usr/sbin/ezpup
#
# Examples inside the dev container:
#   python3 tools/crypto_backend.py            # cross-checks fast vs pure backend
#   python3 tools/decrypt.py -o extracted/firmware_3.2.3.decrypted.uImage
#   python3 tools/repack.py --rootfs extracted/fw323/rootfs --out extracted/custom
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 python3-pycryptodome \
        squashfs-tools u-boot-tools binwalk \
        qemu-user-static binfmt-support \
        binutils-mipsel-linux-gnu gcc-mipsel-linux-gnu gdb-multiarch \
        file xxd lzma xz-utils ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /work && chown ubuntu:ubuntu /work

USER ubuntu
WORKDIR /work
CMD ["/bin/bash"]
