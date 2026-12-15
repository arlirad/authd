#include "store.h"

#include "sha256.h"

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

enum {
    authd_store_iterations_min = 1000,
    authd_store_salt_size      = 16,
    authd_store_key_max        = 128,
    authd_store_line_max       = 512,
    authd_store_text_max       = 64 * 1024,
};

unsigned authd_store_default_iterations(void) {
    return 100000;
}

static int hex_value(char character) {
    if (character >= '0' && character <= '9')
        return character - '0';

    if (character >= 'a' && character <= 'f')
        return character - 'a' + 10;

    return -1;
}

static int decode_hex(const char* text, unsigned char* out, size_t capacity,
                      size_t* length) {
    const size_t count = strlen(text);

    if ((count % 2) != 0 || count / 2 > capacity)
        return -1;

    for (size_t index = 0; index < count / 2; ++index) {
        const int high = hex_value(text[index * 2]);
        const int low  = hex_value(text[index * 2 + 1]);

        if (high < 0 || low < 0)
            return -1;

        out[index] = (unsigned char) ((high << 4) | low);
    }

    *length = count / 2;

    return 0;
}

static void encode_hex(const unsigned char* bytes, size_t length, char* out) {
    static const char digits[] = "0123456789abcdef";

    for (size_t index = 0; index < length; ++index) {
        out[index * 2]     = digits[bytes[index] >> 4];
        out[index * 2 + 1] = digits[bytes[index] & 0x0f];
    }

    out[length * 2] = '\0';
}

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
        hmac_sha256((const unsigned char*) password, password_length, block,
                    sizeof block, round);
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

struct stored_credentials {
    unsigned      iterations;
    unsigned char salt[authd_store_salt_max];
    size_t        salt_length;
    unsigned char digest[authd_store_digest_max];
    size_t        digest_length;
};

static int parse_line(const char* line, const char* user, struct stored_credentials* out) {
    const size_t user_length = strlen(user);

    if (strncmp(line, user, user_length) != 0 || line[user_length] != ':')
        return 0;

    const char* rest = line + user_length + 1;

    char*     end        = NULL;
    const unsigned long iterations = strtoul(rest, &end, 10);

    if (end == rest || *end != ':' || iterations == 0 || iterations > 100000000ul)
        return -1;

    const char* salt_text = end + 1;

    const char* separator = strchr(salt_text, ':');
    if (separator == NULL)
        return -1;

    char salt_hex[authd_store_line_max];
    const size_t salt_length = (size_t) (separator - salt_text);

    if (salt_length + 1 > sizeof salt_hex)
        return -1;

    memcpy(salt_hex, salt_text, salt_length);
    salt_hex[salt_length] = '\0';

    out->iterations = (unsigned) iterations;

    if (decode_hex(salt_hex, out->salt, sizeof out->salt, &out->salt_length) != 0 ||
        decode_hex(separator + 1, out->digest, sizeof out->digest, &out->digest_length) !=
            0 ||
        out->digest_length != AUTHD_SHA256_DIGEST_SIZE)
        return -1;

    return 1;
}

/// Finds the line for `user`.  Returns 1 when found, 0 when absent and -1 on a
/// malformed store.
static int lookup(FILE* file, const char* user, struct stored_credentials* credentials) {
    char line[authd_store_line_max];

    while (fgets(line, sizeof line, file) != NULL) {
        char* newline = strchr(line, '\n');
        if (newline != NULL)
            *newline = '\0';

        if (line[0] == '\0' || line[0] == '#')
            continue;

        const int status = parse_line(line, user, credentials);

        if (status < 0)
            return -1;

        if (status > 0)
            return 1;
    }

    return 0;
}

int authd_store_has(const char* path, const char* user) {
    if (path == NULL || user == NULL || user[0] == '\0' || strchr(user, ':') != NULL)
        return 0;

    FILE* file = fopen(path, "r");
    if (file == NULL)
        return 0;

    struct stored_credentials credentials;

    memset(&credentials, 0, sizeof credentials);

    const int found = lookup(file, user, &credentials);

    fclose(file);

    return found > 0;
}

int authd_store_verify(const char* path, const char* user, const char* password) {
    if (path == NULL || user == NULL || password == NULL)
        return -1;

    FILE* file = fopen(path, "r");
    if (file == NULL)
        return errno == ENOENT ? 0 : -1;

    struct stored_credentials credentials;

    memset(&credentials, 0, sizeof credentials);

    const int found = lookup(file, user, &credentials);

    fclose(file);

    if (found <= 0)
        return found;

    unsigned char digest[AUTHD_SHA256_DIGEST_SIZE];

    pbkdf2_sha256(password, credentials.salt, credentials.salt_length,
                  credentials.iterations, digest);

    return constant_time_equal(digest, credentials.digest,
                               AUTHD_SHA256_DIGEST_SIZE)
               ? 1
               : 0;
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

int authd_store_set(const char* path, const char* user, const char* password,
                    unsigned iterations) {
    if (path == NULL || user == NULL || password == NULL || user[0] == '\0' ||
        strchr(user, ':') != NULL)
        return -1;

    if (iterations < authd_store_iterations_min)
        iterations = authd_store_default_iterations();

    unsigned char salt[authd_store_salt_size];

    if (random_salt(salt, sizeof salt) != 0)
        return -1;

    unsigned char digest[AUTHD_SHA256_DIGEST_SIZE];

    pbkdf2_sha256(password, salt, sizeof salt, iterations, digest);

    char salt_hex[authd_store_salt_size * 2 + 1];
    char digest_hex[AUTHD_SHA256_DIGEST_SIZE * 2 + 1];

    encode_hex(salt, sizeof salt, salt_hex);
    encode_hex(digest, sizeof digest, digest_hex);

    char updated[authd_store_line_max];

    snprintf(updated, sizeof updated, "%s:%u:%s:%s", user, iterations, salt_hex,
             digest_hex);

    FILE* source = fopen(path, "r");
    if (source == NULL && errno != ENOENT)
        return -1;

    char text[authd_store_text_max];
    size_t used = 0;
    int    replaced = 0;

    if (source != NULL) {
        char line[authd_store_line_max];

        while (fgets(line, sizeof line, source) != NULL) {
            char* newline = strchr(line, '\n');

            if (newline != NULL)
                *newline = '\0';

            const size_t user_length = strlen(user);
            const bool   mine = strncmp(line, user, user_length) == 0 &&
                              line[user_length] == ':';
            const char* chosen = mine ? updated : line;

            if (mine)
                replaced = 1;

            const size_t length = strlen(chosen);

            if (used + length + 2 > sizeof text) {
                fclose(source);

                return -1;
            }

            memcpy(text + used, chosen, length);
            used += length;
            text[used++] = '\n';
        }

        fclose(source);
    }

    if (!replaced) {
        const size_t length = strlen(updated);

        if (used + length + 2 > sizeof text)
            return -1;

        memcpy(text + used, updated, length);
        used += length;
        text[used++] = '\n';
    }

    char temporary[authd_store_line_max + 8];

    snprintf(temporary, sizeof temporary, "%s.tmp", path);

    FILE* destination = fopen(temporary, "w");
    if (destination == NULL)
        return -1;

    int status = fwrite(text, 1, used, destination) == used ? 0 : -1;

    if (fclose(destination) != 0)
        status = -1;

    if (status == 0 && rename(temporary, path) != 0)
        status = -1;

    if (status != 0)
        remove(temporary);

    return status;
}
