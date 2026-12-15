#pragma once

#include <stddef.h>

enum {
    authd_path_max        = 256,
    authd_name_max        = 64,
    authd_module_max      = 32,
    authd_services_max    = 16,
    authd_rules_max       = 16,
    authd_executables_max = 8,
    authd_arguments_max   = 8,
};

enum authd_control {
    authd_required,
    authd_requisite,
    authd_sufficient,
    authd_optional,
};

enum authd_group {
    authd_auth,
    authd_account,
    authd_session,
    authd_password,
    authd_group_count,
};

struct authd_rule {
    char               module[authd_module_max];
    enum authd_control control;
    char               arguments[authd_arguments_max][authd_name_max];
    unsigned           argument_count;
};

struct authd_service {
    char              name[authd_name_max];
    char              executables[authd_executables_max][authd_path_max];
    unsigned          executable_count;
    struct authd_rule rules[authd_group_count][authd_rules_max];
    unsigned          rule_count[authd_group_count];
};

struct authd_config {
    char                 credential_store[authd_path_max];
    char                 account_store[authd_path_max];
    char                 passwd_file[authd_path_max];
    char                 group_file[authd_path_max];
    char                 lockout_state[authd_path_max];
    unsigned             retry;
    unsigned             deny;
    unsigned             unlock_seconds;
    struct authd_service services[authd_services_max];
    unsigned             service_count;
};

/// Loads /etc/authd: the global authd.yaml and one file per service in
/// services/. Unknown keys and unreadable files are errors; a missing
/// services/ directory is not.
int authd_config_load(const char* directory, struct authd_config* config, char* error,
                      size_t error_size);

const struct authd_service* authd_config_service(const struct authd_config* config,
                                                 const char*                name);

const char* authd_group_name(enum authd_group group);
const char* authd_control_name(enum authd_control control);
