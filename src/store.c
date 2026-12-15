#include "store.h"

#include "config.h"
#include "sha256.h"
#include <sys/stat.h>

#include <errno.h>
#include <fcntl.h>
#include <sqlite3.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

enum {
    authd_store_iterations_min = 1000,
    authd_store_salt_size      = 16,
    authd_store_busy_ms        = 1000,
};

unsigned authd_store_default_iterations(void) {
    return 100000;
}

/* ------------------------------------------------------------------------- */
/* Password-based key derivation.                                            */
/* ------------------------------------------------------------------------- */

static void hmac_sha256(const unsigned char* key, size_t key_length,
                        const unsigned char* data, size_t data_length,
                        unsigned char out[AUTHD_SHA256_DIGEST_SIZE]) {
    unsigned char block[64] = {0};
    unsigned char inner[64];
    unsigned char outer[64];

    if (key_length > sizeof block) {
        struct authd_sha256 hash;

        authd_sha256_init(&hash);
        authd_sha256_update(&hash, key, key_length);
        authd_sha256_final(&hash, block);
    }
    else {
        memcpy(block, key, key_length);
    }

    for (size_t index = 0; index < sizeof block; ++index) {
        inner[index] = block[index] ^ 0x36;
        outer[index] = block[index] ^ 0x5c;
    }

    unsigned char stage[AUTHD_SHA256_DIGEST_SIZE];

    struct authd_sha256 hash;

    authd_sha256_init(&hash);
    authd_sha256_update(&hash, inner, sizeof inner);
    authd_sha256_update(&hash, data, data_length);
    authd_sha256_final(&hash, stage);

    authd_sha256_init(&hash);
    authd_sha256_update(&hash, outer, sizeof outer);
    authd_sha256_update(&hash, stage, sizeof stage);
    authd_sha256_final(&hash, out);
}

static void pbkdf2_sha256(const char* password, const unsigned char* salt,
                          size_t salt_length, unsigned iterations,
                          unsigned char out[AUTHD_SHA256_DIGEST_SIZE]) {
    const size_t password_length = strlen(password);

    unsigned char message[authd_store_salt_max + 4];

    if (salt_length > authd_store_salt_max)
        salt_length = authd_store_salt_max;

    memcpy(message, salt, salt_length);

    message[salt_length]     = 0;
    message[salt_length + 1] = 0;
    message[salt_length + 2] = 0;
    message[salt_length + 3] = 1;

    unsigned char block[AUTHD_SHA256_DIGEST_SIZE];
    unsigned char round[AUTHD_SHA256_DIGEST_SIZE];

    hmac_sha256((const unsigned char*) password, password_length, message,
                salt_length + 4, block);
    memcpy(out, block, sizeof block);

    for (unsigned index = 1; index < iterations; ++index) {
        hmac_sha256((const unsigned char*) password, password_length, block, sizeof block,
                    round);
        memcpy(block, round, sizeof block);

        for (size_t byte = 0; byte < sizeof block; ++byte) {
            out[byte] ^= block[byte];
        }
    }
}

static int constant_time_equal(const unsigned char* left, const unsigned char* right,
                               size_t length) {
    unsigned char difference = 0;

    for (size_t index = 0; index < length; ++index) {
        difference |= (unsigned char) (left[index] ^ right[index]);
    }

    return difference == 0;
}

static int random_salt(unsigned char* salt, size_t length) {
    const int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0)
        return -1;

    size_t got = 0;

    while (got < length) {
        const ssize_t read_length = read(fd, salt + got, length - got);
        if (read_length <= 0) {
            close(fd);

            return -1;
        }

        got += (size_t) read_length;
    }

    close(fd);

    return 0;
}

/* ------------------------------------------------------------------------- */
/* SQLite store: one row per user.                                           */
/* ------------------------------------------------------------------------- */

static const char schema[] = "CREATE TABLE IF NOT EXISTS credentials ("
                             "  user       TEXT PRIMARY KEY,"
                             "  algorithm  TEXT NOT NULL,"
                             "  iterations INTEGER NOT NULL,"
                             "  salt       BLOB NOT NULL,"
                             "  digest     BLOB NOT NULL,"
                             "  updated    INTEGER NOT NULL"
                             ");"
                             "PRAGMA user_version = 1;";

/// Creates the directory that holds `path`, so the daemon owns its state.
static void ensure_parent(const char* path) {
    char parent[authd_path_max];

    if (snprintf(parent, sizeof parent, "%s", path) >= (int) sizeof parent)
        return;

    char* slash = strrchr(parent, '/');

    if (slash == NULL || slash == parent)
        return;

    *slash = '\0';

    for (char* cursor = parent + 1; *cursor != '\0'; ++cursor) {
        if (*cursor != '/')
            continue;

        *cursor = '\0';

        (void) mkdir(parent, 0755);

        *cursor = '/';
    }

    (void) mkdir(parent, 0755);
}

static int open_database(const char* path, bool create, sqlite3** database) {
    const int flags =
        create ? (SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE) : SQLITE_OPEN_READONLY;

    ensure_parent(path);

    if (sqlite3_open_v2(path, database, flags, NULL) != SQLITE_OK) {
        sqlite3_close(*database);

        *database = NULL;

        return -1;
    }

    sqlite3_busy_timeout(*database, authd_store_busy_ms);

    if (create) {
        if (sqlite3_exec(*database, schema, NULL, NULL, NULL) != SQLITE_OK) {
            sqlite3_close(*database);

            *database = NULL;

            return -1;
        }

        (void) chmod(path, 0600);
    }

    return 0;
}

struct stored_credentials {
    unsigned      iterations;
    unsigned char salt[authd_store_salt_max];
    int           salt_length;
    unsigned char digest[AUTHD_SHA256_DIGEST_SIZE];
    int           digest_length;
};

static int find_user(sqlite3* database, const char* user,
                     struct stored_credentials* out) {
    sqlite3_stmt* statement = NULL;

    if (sqlite3_prepare_v2(database,
                           "SELECT iterations, salt, digest FROM credentials "
                           "WHERE user = ?1",
                           -1, &statement, NULL) != SQLITE_OK)
        return -1;

    sqlite3_bind_text(statement, 1, user, -1, SQLITE_STATIC);

    const int step   = sqlite3_step(statement);
    int       status = 0;

    if (step == SQLITE_ROW) {
        const void* salt = sqlite3_column_blob(statement, 1);

        const int salt_length = sqlite3_column_bytes(statement, 1);

        const void* digest = sqlite3_column_blob(statement, 2);

        const int digest_length = sqlite3_column_bytes(statement, 2);

        out->iterations    = (unsigned) sqlite3_column_int64(statement, 0);
        out->salt_length   = salt_length;
        out->digest_length = digest_length;

        if (salt_length > 0 && (size_t) salt_length <= sizeof out->salt &&
            digest_length == (int) sizeof out->digest) {
            memcpy(out->salt, salt, (size_t) salt_length);
            memcpy(out->digest, digest, sizeof out->digest);

            status = 1;
        }
    }
    else if (step != SQLITE_DONE) {
        status = -1;
    }

    sqlite3_finalize(statement);

    return status;
}

int authd_store_has(const char* path, const char* user) {
    if (path == NULL || user == NULL || user[0] == '\0')
        return 0;

    if (access(path, F_OK) != 0)
        return 0;

    sqlite3* database = NULL;

    if (open_database(path, false, &database) != 0)
        return 0;

    struct stored_credentials credentials;

    memset(&credentials, 0, sizeof credentials);

    const int found = find_user(database, user, &credentials);

    sqlite3_close(database);

    return found > 0;
}

int authd_store_verify(const char* path, const char* user, const char* password) {
    if (path == NULL || user == NULL || password == NULL)
        return -1;

    if (access(path, F_OK) != 0)
        return 0;

    sqlite3* database = NULL;

    if (open_database(path, false, &database) != 0)
        return -1;

    struct stored_credentials credentials;

    memset(&credentials, 0, sizeof credentials);

    const int found = find_user(database, user, &credentials);

    int status = found;

    if (found > 0) {
        unsigned char computed[AUTHD_SHA256_DIGEST_SIZE] = {0};

        if (credentials.salt_length > 0 && credentials.iterations != 0) {
            pbkdf2_sha256(password, credentials.salt, (size_t) credentials.salt_length,
                          credentials.iterations, computed);

            status = constant_time_equal(computed, credentials.digest,
                                         AUTHD_SHA256_DIGEST_SIZE)
                         ? 1
                         : 0;
        }
        else {
            status = 0;
        }
    }

    sqlite3_close(database);

    return status;
}

int authd_store_set(const char* path, const char* user, const char* password,
                    unsigned iterations) {
    if (path == NULL || user == NULL || password == NULL || user[0] == '\0')
        return -1;

    if (iterations < authd_store_iterations_min)
        iterations = authd_store_default_iterations();

    unsigned char salt[authd_store_salt_size]      = {0};
    unsigned char digest[AUTHD_SHA256_DIGEST_SIZE] = {0};

    if (random_salt(salt, sizeof salt) != 0)
        return -1;

    pbkdf2_sha256(password, salt, sizeof salt, iterations, digest);

    sqlite3* database = NULL;

    if (open_database(path, true, &database) != 0)
        return -1;

    sqlite3_stmt* statement = NULL;

    if (sqlite3_prepare_v2(database,
                           "INSERT INTO credentials"
                           "(user, algorithm, iterations, salt, digest, updated)"
                           "VALUES(?1, 'pbkdf2-sha256', ?2, ?3, ?4, ?5)"
                           "ON CONFLICT(user) DO UPDATE SET"
                           "  algorithm = excluded.algorithm,"
                           "  iterations = excluded.iterations,"
                           "  salt = excluded.salt,"
                           "  digest = excluded.digest,"
                           "  updated = excluded.updated",
                           -1, &statement, NULL) != SQLITE_OK) {
        sqlite3_close(database);

        return -1;
    }

    sqlite3_bind_text(statement, 1, user, -1, SQLITE_STATIC);
    sqlite3_bind_int64(statement, 2, (sqlite3_int64) iterations);
    sqlite3_bind_blob(statement, 3, salt, (int) sizeof salt, SQLITE_STATIC);
    sqlite3_bind_blob(statement, 4, digest, (int) sizeof digest, SQLITE_STATIC);
    sqlite3_bind_int64(statement, 5, (sqlite3_int64) time(NULL));

    const int status = sqlite3_step(statement) == SQLITE_DONE ? 0 : -1;

    sqlite3_finalize(statement);
    sqlite3_close(database);

    return status;
}
