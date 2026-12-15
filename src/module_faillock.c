#include "module.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

enum {
    authd_faillock_line_max = 256,
    authd_faillock_text_max = 16 * 1024,
};

struct lockout_state {
    unsigned failures;
    long     last;
};

static int read_state(const char* path, const char* user, struct lockout_state* state) {
    memset(state, 0, sizeof *state);

    FILE* file = fopen(path, "r");
    if (file == NULL)
        return errno == ENOENT ? 0 : -1;

    char line[authd_faillock_line_max];

    while (fgets(line, sizeof line, file) != NULL) {
        char* newline = strchr(line, '\n');
        if (newline != NULL)
            *newline = '\0';

        const size_t user_length = strlen(user);

        if (strncmp(line, user, user_length) != 0 || line[user_length] != ':')
            continue;

        unsigned failures = 0;
        long     last     = 0;

        if (sscanf(line + user_length + 1, "%u:%ld", &failures, &last) != 2) {
            fclose(file);

            return -1;
        }

        state->failures = failures;
        state->last     = last;

        break;
    }

    fclose(file);

    return 0;
}

static void ensure_parent(const char* path) {
    char parent[authd_path_max];

    if (snprintf(parent, sizeof parent, "%s", path) >= (int) sizeof parent)
        return;

    char* slash = strrchr(parent, '/');

    if (slash == NULL || slash == parent)
        return;

    *slash = '\0';

    (void) mkdir(parent, 0755);
}

static int write_state(const char* path, const char* user,
                       const struct lockout_state* state) {
    ensure_parent(path);

    FILE* source = fopen(path, "r");

    char text[authd_faillock_text_max];
    size_t used = 0;
    int    replaced = 0;

    if (source != NULL) {
        char line[authd_faillock_line_max];

        while (fgets(line, sizeof line, source) != NULL) {
            char* newline = strchr(line, '\n');

            if (newline != NULL)
                *newline = '\0';

            const size_t user_length = strlen(user);

            if (strncmp(line, user, user_length) == 0 && line[user_length] == ':') {
                replaced = 1;

                continue;
            }

            const size_t length = strlen(line);

            if (used + length + 2 > sizeof text) {
                fclose(source);

                return -1;
            }

            memcpy(text + used, line, length);
            used += length;
            text[used++] = '\n';
        }

        fclose(source);
    }

    if (state->failures != 0 || !replaced) {
        char line[authd_faillock_line_max];

        const int length =
            snprintf(line, sizeof line, "%s:%u:%ld", user, state->failures, state->last);

        if (length < 0 || (size_t) length + 2 > sizeof text - used)
            return -1;

        memcpy(text + used, line, (size_t) length);
        used += (size_t) length;
        text[used++] = '\n';
    }

    char temporary[authd_path_max + 8];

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

static int locked_out(const struct authd_config* config, const char* user,
                      unsigned* remaining) {
    struct lockout_state state;

    if (read_state(config->lockout_state, user, &state) != 0)
        return 0;

    const long now = (long) time(NULL);

    if (state.failures < config->deny)
        return 0;

    if (now >= state.last + (long) config->unlock_seconds)
        return 0;

    if (remaining != NULL)
        *remaining = (unsigned) (state.last + (long) config->unlock_seconds - now);

    return 1;
}

void authd_faillock_record(const struct authd_config* config, const char* user) {
    if (config == NULL || user == NULL || config->lockout_state[0] == '\0')
        return;

    struct lockout_state state;

    if (read_state(config->lockout_state, user, &state) != 0)
        return;

    const long now = (long) time(NULL);

    if (state.failures != 0 && now >= state.last + (long) config->unlock_seconds)
        state.failures = 0;

    ++state.failures;
    state.last = now;

    (void) write_state(config->lockout_state, user, &state);
}

void authd_faillock_clear(const struct authd_config* config, const char* user) {
    if (config == NULL || user == NULL || config->lockout_state[0] == '\0')
        return;

    struct lockout_state state;

    if (read_state(config->lockout_state, user, &state) != 0 || state.failures == 0)
        return;

    state.failures = 0;

    (void) write_state(config->lockout_state, user, &state);
}

static enum authd_result faillock_account(struct authd_auth* auth,
                                          const struct authd_rule* rule) {
    (void) rule;

    if (auth == NULL || auth->config == NULL)
        return authd_error;

    return locked_out(auth->config, auth->user, NULL) ? authd_denied : authd_ok;
}

const struct authd_module authd_faillock_module = {"faillock", NULL,
                                                   faillock_account};
