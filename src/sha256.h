#pragma once

#include <stddef.h>
#include <stdint.h>

#define AUTHD_SHA256_DIGEST_SIZE 32
#define AUTHD_SHA256_HEX_SIZE 65

/// Streaming SHA-256 (FIPS 180-4).  Used for package digests, index pins and
/// the manifest's per-file hashes.
struct authd_sha256 {
    uint32_t      state[8];
    uint64_t      length;
    unsigned char buffer[64];
    size_t        buffered;
};

void authd_sha256_init(struct authd_sha256* context);
void authd_sha256_update(struct authd_sha256* context, const void* data, size_t length);
void authd_sha256_final(struct authd_sha256* context,
                        unsigned char        digest[AUTHD_SHA256_DIGEST_SIZE]);

/// Lowercase hex, NUL-terminated.
void authd_sha256_hex(const unsigned char digest[AUTHD_SHA256_DIGEST_SIZE],
                      char                out[AUTHD_SHA256_HEX_SIZE]);
