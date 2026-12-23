"""Host signing and verification tool for Toy Secure Boot (little-endian Cortex-M format)."""

import argparse
import hashlib
import hmac
import struct
import sys
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

MAGIC = b"BOOT"
# Little-endian to match ARM Cortex-M native word order:
# magic(4s) | version(u32 LE) | length(u32 LE) | sha256(32s) | ed25519_sig(64s)
HEADER_FMT = "<4sII32s64s"
SIGNED_PREFIX_FMT = "<4sII32s"
HEADER_SIZE = struct.calcsize(HEADER_FMT)
MAX_APP_SIZE = 224 * 1024


def sign_image(payload: bytes, version: int, priv_key: Ed25519PrivateKey) -> bytes:
    if len(payload) == 0:
        raise ValueError("Payload must not be empty")
    if len(payload) > MAX_APP_SIZE:
        raise ValueError("Payload exceeds MAX_APP_SIZE")
    if not (0 < version <= 0xFFFFFFFF):
        raise ValueError("Version must be a positive 32-bit integer")

    digest = hashlib.sha256(payload).digest()
    signed_data = struct.pack(SIGNED_PREFIX_FMT, MAGIC, version, len(payload), digest)
    sig = priv_key.sign(signed_data)
    header = struct.pack(HEADER_FMT, MAGIC, version, len(payload), digest, sig)
    return header + payload


def verify_image(image: bytes, pub_key: Ed25519PublicKey, min_version: int = 1) -> tuple[int, bytes]:
    if len(image) <= HEADER_SIZE:
        raise ValueError("Image shorter than header + non-empty payload")
    magic, version, length, digest, sig = struct.unpack(HEADER_FMT, image[:HEADER_SIZE])
    if magic != MAGIC:
        raise ValueError("Invalid magic")
    if version < min_version:
        raise ValueError(f"Rollback rejected: version {version} < {min_version}")
    if length == 0 or length > MAX_APP_SIZE or len(image) != HEADER_SIZE + length:
        raise ValueError("Invalid payload length")

    payload = image[HEADER_SIZE : HEADER_SIZE + length]
    actual_digest = hashlib.sha256(payload).digest()
    if not hmac.compare_digest(actual_digest, digest):
        raise ValueError("SHA-256 mismatch")

    signed_data = struct.pack(SIGNED_PREFIX_FMT, magic, version, length, digest)
    pub_key.verify(sig, signed_data)
    return version, payload


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Toy Secure Boot Image Signer")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_kg = sub.add_parser("keygen", help="Generate Ed25519 key pair")
    p_kg.add_argument("--priv", required=True)
    p_kg.add_argument("--pub", required=True)

    p_sign = sub.add_parser("sign", help="Sign firmware binary")
    p_sign.add_argument("--in", dest="inp", required=True)
    p_sign.add_argument("--out", required=True)
    p_sign.add_argument("--priv", required=True)
    p_sign.add_argument("--version", type=int, required=True)

    args = parser.parse_args(argv)
    if args.cmd == "keygen":
        priv = Ed25519PrivateKey.generate()
        Path(args.priv).write_bytes(
            priv.private_bytes(
                serialization.Encoding.Raw,
                serialization.PrivateFormat.Raw,
                serialization.NoEncryption(),
            )
        )
        Path(args.pub).write_bytes(
            priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        )
    elif args.cmd == "sign":
        priv = Ed25519PrivateKey.from_private_bytes(Path(args.priv).read_bytes())
        signed = sign_image(Path(args.inp).read_bytes(), args.version, priv)
        Path(args.out).write_bytes(signed)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
