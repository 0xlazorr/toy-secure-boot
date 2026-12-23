"""Tests for Toy Secure Boot signing, endian layout, and tamper matrix."""

import struct
import sys
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from sign import HEADER_SIZE, sign_image, verify_image


def test_secure_boot_endian_layout_and_tamper_matrix():
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    other_pub = Ed25519PrivateKey.generate().public_key()

    payload = b"\x00\x00\x02\x20\x6d\x80\x00\x08" + b"\xAA" * 64
    img = sign_image(payload, version=2, priv_key=priv)
    assert HEADER_SIZE == 108

    # Verify header matches C bootloader/verify.c little-endian offsets:
    # bytes 0..4 == b"BOOT", bytes 4..8 == u32 LE version, bytes 8..12 == u32 LE length
    assert img[:4] == b"BOOT"
    assert struct.unpack("<I", img[4:8])[0] == 2
    assert struct.unpack("<I", img[8:12])[0] == len(payload)

    ver, out = verify_image(img, pub, min_version=2)
    assert ver == 2 and out == payload

    # Empty payload must be rejected
    with pytest.raises(ValueError, match="empty"):
        sign_image(b"", version=1, priv_key=priv)

    # 1. Flip payload bit
    bad_payload = bytearray(img)
    bad_payload[-1] ^= 0x01
    with pytest.raises(ValueError, match="SHA-256"):
        verify_image(bytes(bad_payload), pub, min_version=2)

    # 2. Flip header version bit
    bad_hdr = bytearray(img)
    bad_hdr[4] ^= 0x01
    with pytest.raises((ValueError, InvalidSignature)):
        verify_image(bytes(bad_hdr), pub, min_version=2)

    # 3. Wrong signing key
    with pytest.raises(InvalidSignature):
        verify_image(img, other_pub, min_version=2)

    # 4. Anti-rollback rejection
    with pytest.raises(ValueError, match="Rollback"):
        verify_image(img, pub, min_version=3)
