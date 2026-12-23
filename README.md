# toy-secure-boot

ARM Cortex-M secure bootloader verifier and Ed25519 firmware signing tool.

## Architecture

Prepends a 108-byte little-endian header containing magic bytes, monotonic firmware version, payload length, SHA-256 digest, and Ed25519 signature; verifies bounds, anti-rollback version, signature, constant-time hash, and Cortex-M vector-table alignment before setting VTOR and MSP.

## Usage & Verification

```bash
python tools/sign.py keygen --priv priv.key --pub pub.key
pytest -q tests/test_sign.py
```
