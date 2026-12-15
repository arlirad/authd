#pragma once

#include <stddef.h>

enum {
    authd_store_salt_max   = 32,
    authd_store_digest_max = 64,
};

/// Verifies `password` for `user` against the credential store at `path`.
/// Returns 1 when it matches, 0 when it does not (including an unknown user),
/// and -1 when the store cannot be read.
int authd_store_verify(const char* path, const char* user, const char* password);

/// True when the store names `user`.  Never reads the hash.
int authd_store_has(const char* path, const char* user);

/// Sets or replaces the credentials of `user` with a fresh salt and
/// `iterations` rounds.  Writes the store atomically.  Returns 0 on success.
int authd_store_set(const char* path, const char* user, const char* password,
                    unsigned iterations);

/// Rounds used when a caller does not choose one.
unsigned authd_store_default_iterations(void);
