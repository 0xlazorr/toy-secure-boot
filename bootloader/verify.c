/* Cortex-M Toy Secure Boot image verification (little-endian, constant-time compare) */
#include "verify.h"
#include <string.h>

static uint32_t read_le32(const uint8_t b[4]) {
    return (uint32_t)b[0]
         | ((uint32_t)b[1] << 8)
         | ((uint32_t)b[2] << 16)
         | ((uint32_t)b[3] << 24);
}

static int ct_memeq(const uint8_t *a, const uint8_t *b, size_t n) {
    uint32_t diff = 0;
    for (size_t i = 0; i < n; i++) {
        diff |= (uint32_t)(a[i] ^ b[i]);
    }
    return (int)(1u & ((diff - 1u) >> 8));
}

boot_status_t boot_parse_header(const uint8_t raw[BOOT_HEADER_SIZE], boot_header_t *out) {
    if (!raw || !out) {
        return BOOT_ERR_NULL;
    }
    memcpy(out->magic, raw, 4);
    out->version = read_le32(raw + 4);
    out->length = read_le32(raw + 8);
    memcpy(out->sha256, raw + 12, 32);
    memcpy(out->sig, raw + 44, 64);
    return BOOT_OK;
}

boot_status_t boot_verify_image(
    const uint8_t *slot_base,
    size_t slot_capacity,
    uint32_t min_version,
    const uint8_t pub_key[32],
    sha256_fn sha256,
    ed25519_verify_fn eddsa_check,
    const uint8_t **verified_app_out
) {
    if (!slot_base || !pub_key || !sha256 || !eddsa_check) {
        return BOOT_ERR_NULL;
    }
    if (slot_capacity <= BOOT_HEADER_SIZE) {
        return BOOT_ERR_LENGTH;
    }

    boot_header_t hdr;
    boot_parse_header(slot_base, &hdr);

    if (memcmp(hdr.magic, "BOOT", 4) != 0) {
        return BOOT_ERR_MAGIC;
    }
    if (hdr.version < min_version) {
        return BOOT_ERR_ROLLBACK;
    }
    if (hdr.length == 0 || hdr.length > MAX_APP_SIZE || hdr.length > (slot_capacity - BOOT_HEADER_SIZE)) {
        return BOOT_ERR_LENGTH;
    }

    /* Verify Ed25519 signature over magic(4) || version(4) || length(4) || sha256(32) = 44 bytes */
    if (eddsa_check(hdr.sig, pub_key, slot_base, 44u) != 0) {
        return BOOT_ERR_SIGNATURE;
    }

    const uint8_t *payload = slot_base + BOOT_HEADER_SIZE;
    uint8_t computed_hash[32];
    sha256(payload, hdr.length, computed_hash);

    int hash_ok = ct_memeq(computed_hash, hdr.sha256, 32u);
    /* Zeroize stack digest buffer */
    volatile uint8_t *wipe = computed_hash;
    for (size_t i = 0; i < sizeof(computed_hash); i++) {
        wipe[i] = 0;
    }
    if (!hash_ok) {
        return BOOT_ERR_HASH;
    }

    if (verified_app_out) {
        *verified_app_out = payload;
    }
    return BOOT_OK;
}
