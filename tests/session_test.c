#include "config.h"
#include "session.h"
#include "store.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define CHECK(condition)                                                     \
    do {                                                                     \
        if (!(condition)) {                                                  \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, \
                    #condition);                                             \
            return 1;                                                        \
        }                                                                    \
    } while (0)

static struct authd_config   config;
static struct authd_sessions sessions;
static char                  store[256];

static void add_rule(struct authd_service* service, enum authd_group group,
                     const char* module, enum authd_control control) {
    struct authd_rule* rule = &service->rules[group][service->rule_count[group]];

    snprintf(rule->module, sizeof rule->module, "%s", module);

    rule->control = control;

    ++service->rule_count[group];
}

static void setup(void) {
    memset(&config, 0, sizeof config);
    memset(&sessions, 0, sizeof sessions);

    snprintf(store, sizeof store, "/tmp/authd-session-test-%d", (int) getpid());
    snprintf(config.credential_store, sizeof config.credential_store, "%s", store);
    snprintf(config.lockout_state, sizeof config.lockout_state,
             "/tmp/authd-session-faillock-%d", (int) getpid());

    config.deny           = 2;
    config.unlock_seconds = 3600;

    struct authd_service* service = &config.services[config.service_count++];

    snprintf(service->name, sizeof service->name, "test");

    add_rule(service, authd_auth, "password", authd_required);
    add_rule(service, authd_account, "faillock", authd_required);

    remove(store);
    remove(config.lockout_state);
}

static int test_conversation(void) {
    setup();
    CHECK(authd_store_set(store, "alice", "secret", 1000) == 0);

    char error[256] = {0};

    struct authd_outcome outcome;

    const unsigned handle = authd_session_begin(&sessions, &config, "test", "alice",
                                                &outcome, error, sizeof error);

    CHECK(handle == 1);
    CHECK(outcome.pending == 1);
    CHECK(strcmp(outcome.challenge, "Password:") == 0);

    CHECK(authd_session_respond(&sessions, &config, handle, "secret", &outcome, error,
                                sizeof error) == 0);
    CHECK(outcome.pending == 0);
    CHECK(outcome.result == 0);

    CHECK(authd_session_end(&sessions, handle) == 0);
    CHECK(authd_session_end(&sessions, handle) != 0);

    return 0;
}

static int test_wrong_password_locks_out(void) {
    setup();
    CHECK(authd_store_set(store, "alice", "secret", 1000) == 0);

    char error[256] = {0};

    struct authd_outcome outcome;

    for (int attempt = 0; attempt < 2; ++attempt) {
        const unsigned handle = authd_session_begin(&sessions, &config, "test", "alice",
                                                    &outcome, error, sizeof error);

        CHECK(handle != 0);

        CHECK(authd_session_respond(&sessions, &config, handle, "wrong", &outcome, error,
                                    sizeof error) == 0);
        CHECK(outcome.pending == 0);
        CHECK(outcome.result != 0);

        CHECK(authd_session_end(&sessions, handle) == 0);
    }

    const unsigned handle = authd_session_begin(&sessions, &config, "test", "alice",
                                                &outcome, error, sizeof error);

    CHECK(handle != 0);

    CHECK(authd_session_respond(&sessions, &config, handle, "secret", &outcome, error,
                                sizeof error) == 0);
    CHECK(outcome.pending == 0);
    CHECK(outcome.result != 0);

    CHECK(authd_session_end(&sessions, handle) == 0);

    remove(store);
    remove(config.lockout_state);

    return 0;
}

int main(void) {
    CHECK(test_conversation() == 0);
    CHECK(test_wrong_password_locks_out() == 0);

    return 0;
}
