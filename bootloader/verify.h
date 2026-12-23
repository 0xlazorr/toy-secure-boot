#ifndef BOOT_VERIFY_H
#define BOOT_VERIFY_H

#include <stddef.h>
#include <stdint.h>

#define BOOT_HEADER_SIZE 108u
#define MAX_APP_SIZE (224u * 1024u)

typedef enum {
    BOOT_OK = 0,
    BOOT_ERR_NULL = -1,
    BOOT_ERR_MAGIC = -2,
    BOOT_ERR_ROLLBACK = -3,
    BOOT_ERR_LENGTH = -4,
    BOOT_ERR_HASH = -5,
    BOOT_ERR_SIGNATURE = -6
} boot_status_t;

typedef struct {
    uint8_t magic[4];
    uint32_t version;
    uint32_t length;
    uint8_t sha256[32];
    uint8_t sig[64];
} boot_header_t;

typedef void (*sha256_fn)(const uint8_t *data, size_t len, uint8_t out_hash[32]);
typedef int (*ed25519_verify_fn)(const uint8_t sig[64], const uint8_t pub[32], const uint8_t *msg, size_t len);

boot_status_t boot_parse_header(const uint8_t raw[BOOT_HEADER_SIZE], boot_header_t *out);
boot_status_t boot_verify_image(
    const uint8_t *slot_base,
    size_t slot_capacity,
    uint32_t min_version,
    const uint8_t pub_key[32],
    sha256_fn sha256,
    ed25519_verify_fn eddsa_check,
    const uint8_t **verified_app_out
);

#endif
