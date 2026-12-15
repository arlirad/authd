#include "config.h"
#include "module.h"
#include "store.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define CHECK(condition)                                                           \
    do {                                                                           \
        if (!(condition)) {                                                        \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__,        \
                    #condition);                                                   \
            return 1;                                                              \
        }                                                                          \
    } while (0)

static enum authd_result fake_ok(struct authd_auth* auth, const struct authd_rule* rule) {
    (void) auth;
    (void) rule;

    return authd_ok;
}

static enum authd_result fake_deny(struct authd_auth* auth,
                                   const struct authd_rule* rule) {
    (void) auth;
    (void) rule;

    return authd_denied;
}

static const struct authd_module ok_module = {"test-ok", fake_ok, fake_ok};
static const struct authd_module deny_module = {"test-deny", fake_deny, fake_deny};

static const char* answer;

static int fake_conversation(void* context, const struct authd_message* messages,
                             size_t count, struct authd_response* responses) {
    (void) context;
    (void) messages;

    for (size_t index = 0; index < count; ++index) {
        snprintf(responses[index].text, responses[index].capacity, "%s", answer);
    }

    return 0;
}

static void add_rule(struct authd_service* service, enum authd_group group,
                     const char* module, enum authd_control control) {
    struct authd_rule* rule = &service->rules[group][service->rule_count[group]];

    snprintf(rule->module, sizeof rule->module, "%s", module);

    rule->control = control;

    ++service->rule_count[group];
}

static int run(struct authd_config* config, struct authd_service* service) {
    struct authd_auth auth;

    memset(&auth, 0, sizeof auth);

    auth.config               = config;
    auth.service              = service;
    auth.user                 = "alice";
    auth.conversation         = fake_conversation;
    auth.conversation_context = NULL;

    char error[256] = {0};

    return authd_authenticate(&auth, error, sizeof error);
}

static int test_control_flow(void) {
    struct authd_config  config;
    struct authd_service service;

    memset(&config, 0, sizeof config);
    memset(&service, 0, sizeof service);
    snprintf(service.name, sizeof service.name, "test");

    add_rule(&service, authd_auth, "test-ok", authd_sufficient);
    CHECK(run(&config, &service) == 0);

    memset(&service, 0, sizeof service);
    add_rule(&service, authd_auth, "test-deny", authd_required);
    add_rule(&service, authd_auth, "test-ok", authd_sufficient);
    CHECK(run(&config, &service) != 0);

    memset(&service, 0, sizeof service);
    add_rule(&service, authd_auth, "test-deny", authd_requisite);
    add_rule(&service, authd_auth, "test-ok", authd_required);
    CHECK(run(&config, &service) != 0);

    memset(&service, 0, sizeof service);
    add_rule(&service, authd_auth, "test-deny", authd_optional);
    CHECK(run(&config, &service) != 0);

    memset(&service, 0, sizeof service);
    add_rule(&service, authd_auth, "test-ok", authd_required);
    add_rule(&service, authd_auth, "test-deny", authd_optional);
    CHECK(run(&config, &service) == 0);

    return 0;
}

static int test_password_module(void) {
    struct authd_config  config;
    struct authd_service service;

    memset(&config, 0, sizeof config);
    memset(&service, 0, sizeof service);
    snprintf(config.credential_store, sizeof config.credential_store,
             "/tmp/authd-stack-store-%d", (int) getpid());
    snprintf(service.name, sizeof service.name, "password-test");

    remove(config.credential_store);
    CHECK(authd_store_set(config.credential_store, "alice", "secret", 1000) == 0);

    add_rule(&service, authd_auth, "password", authd_required);

    answer = "secret";
    CHECK(run(&config, &service) == 0);

    answer = "wrong";
    CHECK(run(&config, &service) != 0);

    remove(config.credential_store);

    return 0;
}

static int test_faillock_module(void) {
    struct authd_config  config;
    struct authd_service service;

    memset(&config, 0, sizeof config);
    memset(&service, 0, sizeof service);
    snprintf(config.lockout_state, sizeof config.lockout_state,
             "/tmp/authd-stack-faillock-%d", (int) getpid());
    config.deny           = 1;
    config.unlock_seconds = 3600;
    snprintf(service.name, sizeof service.name, "faillock-test");

    remove(config.lockout_state);

    add_rule(&service, authd_auth, "test-ok", authd_required);
    add_rule(&service, authd_account, "faillock", authd_required);

    authd_faillock_record(&config, "alice");
    CHECK(run(&config, &service) != 0);

    authd_faillock_clear(&config, "alice");
    CHECK(run(&config, &service) == 0);

    remove(config.lockout_state);

    return 0;
}

int main(void) {
    CHECK(authd_module_register(&ok_module) == 0);
    CHECK(authd_module_register(&deny_module) == 0);
    CHECK(authd_module_register(&ok_module) != 0);

    CHECK(test_control_flow() == 0);
    CHECK(test_password_module() == 0);
    CHECK(test_faillock_module() == 0);

    return 0;
}
