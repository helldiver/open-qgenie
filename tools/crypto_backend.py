#!/usr/bin/env python3
"""3DES-CTR backend selector for QGenie firmware (ezpup algorithm, SPEC.md §3).

Uses pycryptodome (fast, C) when available, otherwise falls back to the pure
-Python engine in des_fast.py. CTR XOR is symmetric, so one function both
encrypts and decrypts.

LTC/ezpup CTR semantics replicated exactly:
  * cipher = 3DES-EDE, block = 8 bytes
  * counter block 0 = IV; keystream_i = E(counter_i)
  * counter increments by 1 as a LITTLE-ENDIAN 64-bit integer, wrapping
Matching these is why `_selftest()` cross-checks both backends byte-for-byte
whenever pycryptodome is present — a mismatch would mean silently broken output.
"""
from __future__ import annotations

import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

try:
    from Crypto.Cipher import DES3 as _DES3
    from Crypto.Util import Counter as _Counter
    _HAVE_PYCRYPTODOME = True
except ImportError:
    try:
        from Cryptodome.Cipher import DES3 as _DES3
        from Cryptodome.Util import Counter as _Counter
        _HAVE_PYCRYPTODOME = True
    except ImportError:
        _HAVE_PYCRYPTODOME = False


def _pycryptodome_crypt(key24: bytes, iv8: bytes, data: bytes) -> bytes:
    ctr = _Counter.new(64, initial_value=int.from_bytes(iv8, "little"),
                       little_endian=True, allow_wraparound=True)
    return _DES3.new(key24, _DES3.MODE_CTR, counter=ctr).encrypt(data)


def _pure_crypt(key24: bytes, iv8: bytes, data: bytes) -> bytes:
    from des_fast import TDES, ctr_keystream_decrypt
    return ctr_keystream_decrypt(TDES(key24), iv8, data)


def backend_name(force_pure: bool = False) -> str:
    return "pycryptodome" if (_HAVE_PYCRYPTODOME and not force_pure) else "pure-python"


def ctr_crypt(key24: bytes, iv8: bytes, data: bytes, *, force_pure: bool = False) -> bytes:
    """Encrypt or decrypt (symmetric) `data` under 3DES-CTR. Picks the fast
    backend when available; `force_pure` forces the pure-Python engine."""
    if not isinstance(key24, (bytes, bytearray)):
        raise TypeError(f"3DES key must be bytes, got {type(key24).__name__}")
    if len(key24) != 24:
        raise ValueError(f"3DES key must be 24 bytes, got {len(key24)}")
    if not isinstance(iv8, (bytes, bytearray)):
        raise TypeError(f"IV must be bytes, got {type(iv8).__name__}")
    if len(iv8) != 8:
        raise ValueError(f"IV must be 8 bytes (3DES block size), got {len(iv8)}")
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError(f"data must be bytes, got {type(data).__name__}")
    if _HAVE_PYCRYPTODOME and not force_pure:
        try:
            return _pycryptodome_crypt(key24, iv8, data)
        except ValueError:
            # e.g. pycryptodome rejecting a degenerate key -> fall back
            pass
    return _pure_crypt(key24, iv8, data)


# The 16-byte ezpup SECRET (SPEC.md §3) is NOT published in this repo. It is a
# vendor firmware constant hardcoded in the device's /usr/sbin/ezpup, loaded at
# runtime from the QGENIE_SECRET env var or the gitignored repo-root .env file
# (`cp .env.example .env` and fill in the value recovered from your own image).
_ENV_KEY = "QGENIE_SECRET"
_secret_cache: bytes | None = None


def _read_dotenv(path: str) -> dict[str, str]:
    """Tiny stdlib .env parser (KEY=value, # comments, optional quotes)."""
    out: dict[str, str] = {}
    if not os.path.exists(path):
        return out
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, val = line.partition("=")
            val = val.strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
                val = val[1:-1].strip()
            elif "#" in val:
                val = val.split("#", 1)[0].strip()
            out[key.strip()] = val
    return out


def get_secret() -> bytes:
    """Load the 16-byte SECRET from $QGENIE_SECRET or repo-root .env (cached)."""
    global _secret_cache
    if _secret_cache is not None:
        return _secret_cache
    env_val = os.environ.get(_ENV_KEY)
    if env_val is not None and env_val.strip():
        raw, source = env_val.strip(), f"environment variable ${_ENV_KEY}"
    else:
        raw = _read_dotenv(os.path.join(_ROOT, ".env")).get(_ENV_KEY, "").strip()
        source = ".env"
    if not raw:
        raise RuntimeError(
            f"{_ENV_KEY} not set. Copy `.env.example` to `.env` in the repo root and "
            f"fill in the 32-hex-char value recovered from your own firmware, or run "
            f"`export {_ENV_KEY}=<32 hex chars>`. See SPEC.md §3 for details.")
    try:
        secret = bytes.fromhex(raw)
    except ValueError:
        raise ValueError(
            f"invalid {_ENV_KEY} in {source}: must be 32 valid hex characters "
            f"(0-9, a-f), got {len(raw)} chars") from None
    if len(secret) != 16:
        raise ValueError(
            f"invalid {_ENV_KEY} in {source}: must be 16 bytes (32 hex chars), "
            f"got {len(secret)} bytes")
    _secret_cache = secret
    return secret


def key_from_secret(secret: bytes | None = None) -> bytes:
    """3DES key = SHA256(secret)[:24] (SPEC.md §3). Secret defaults to get_secret()."""
    if secret is None:
        secret = get_secret()
    else:
        if not isinstance(secret, (bytes, bytearray)):
            raise TypeError(f"secret must be bytes, got {type(secret).__name__}")
        if len(secret) != 16:
            raise ValueError(f"secret must be 16 bytes, got {len(secret)}")
    return hashlib.sha256(secret).digest()[:24]


def _selftest() -> None:
    import des_fast
    des_fast._selftest()  # proves the pure engine against a DES test vector
    # Generic test key — the cross-check validates the crypto math, not the
    # real secret, so this self-test needs no .env.
    key = bytes.fromhex("0123456789abcdef23456789abcdef0123456789abcdef01")
    iv = bytes.fromhex("0011223344556677")  # arbitrary sample IV
    sample = os.urandom(4096) + b"\x00" * 16  # include a block boundary
    pure = _pure_crypt(key, iv, sample)
    assert _pure_crypt(key, iv, pure) == sample, "pure CTR not involutive"
    if _HAVE_PYCRYPTODOME:
        fast = _pycryptodome_crypt(key, iv, sample)
        assert fast == pure, "pycryptodome backend disagrees with pure-Python!"
        print("cross-check OK: pycryptodome == pure-python (byte-for-byte)")
    else:
        print("pycryptodome not installed; pure-Python fallback verified")
    print("active backend:", backend_name())


if __name__ == "__main__":
    _selftest()
