#pragma once

#include "config.h"
#include "conversation.h"

/// Outcome of one module rule.
enum authd_result {
    authd_ok,
    authd_denied,
    authd_ignore,
    authd_error,
};

/// Per-request state handed to every module.
struct authd_auth {
    const struct authd_config*  config;
    const struct authd_service* service;
    const char*                 user;
    authd_conversation          conversation;
    void*                       conversation_context;
    unsigned                    failures;
    /// Set by the conversation when the module asked for input the caller
    /// has not supplied yet; the stack stops without counting a failure.
    int needs_input;
};

/// One module.  Either operation may be null when the module does not serve
/// that management group.
struct authd_module {
    const char* name;
    enum authd_result (*auth)(struct authd_auth* auth, const struct authd_rule* rule);
    enum authd_result (*account)(struct authd_auth* auth, const struct authd_rule* rule);
};

extern const struct authd_module authd_password_module;
extern const struct authd_module authd_faillock_module;

/// Lockout bookkeeping driven by the stack after the auth and account groups.
void authd_faillock_record(const struct authd_config* config, const char* user);
void authd_faillock_clear(const struct authd_config* config, const char* user);

/// Resolves a module by name, or NULL.
const struct authd_module* authd_module_find(const char* name);

/// Adds a module to the process-wide table (tests register fakes here).
/// Returns 0 on success, -1 when the name exists or the table is full.
int authd_module_register(const struct authd_module* module);

/// Runs the auth group, then the account group.  Returns 0 when both pass,
/// 1 when a module is waiting for input, and -1 on a denial or an error.
int authd_authenticate(struct authd_auth* auth, char* error, size_t error_size);

/// Runs one management group of the service stack.
int authd_run_group(struct authd_auth* auth, enum authd_group group, char* error,
                    size_t error_size);
