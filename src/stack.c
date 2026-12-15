#include "module.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

enum { authd_modules_max = 16 };

static const struct authd_module* modules[authd_modules_max];
static unsigned                   module_count;
static int                        initialized;

static int fail(char* error, size_t error_size, const char* format, ...) {
    if (error != NULL && error_size != 0) {
        va_list arguments;

        va_start(arguments, format);
        vsnprintf(error, error_size, format, arguments);
        va_end(arguments);
    }

    return -1;
}

static int add_module(const struct authd_module* module) {
    if (module == NULL || module->name == NULL)
        return -1;

    for (unsigned index = 0; index < module_count; ++index) {
        if (strcmp(modules[index]->name, module->name) == 0)
            return -1;
    }

    if (module_count == authd_modules_max)
        return -1;

    modules[module_count++] = module;

    return 0;
}

static void initialize(void) {
    if (initialized)
        return;

    initialized = 1;

    (void) add_module(&authd_password_module);
    (void) add_module(&authd_faillock_module);
}

const struct authd_module* authd_module_find(const char* name) {
    initialize();

    if (name == NULL)
        return NULL;

    for (unsigned index = 0; index < module_count; ++index) {
        if (strcmp(modules[index]->name, name) == 0)
            return modules[index];
    }

    return NULL;
}

int authd_module_register(const struct authd_module* module) {
    initialize();

    return add_module(module);
}

/// Combines one rule result with the PAM-style control flags.  `failed` and
/// `succeeded` carry the stack state; a sufficient success ends the stack.
static int combine(const struct authd_rule* rule, enum authd_result result, int* failed,
                   int* succeeded, int* decided) {
    *decided = 0;

    switch (rule->control) {
    case authd_required:
        if (result == authd_ok)
            *succeeded = 1;
        else if (result != authd_ignore)
            *failed = 1;

        break;
    case authd_requisite:
        if (result == authd_ok)
            *succeeded = 1;
        else if (result != authd_ignore)
            return -1;

        break;
    case authd_sufficient:
        if (result == authd_ok) {
            *succeeded = 1;

            if (!*failed)
                *decided = 1;
        }

        break;
    case authd_optional:
        if (result == authd_ok)
            *succeeded = 1;

        break;
    }

    return 0;
}

int authd_run_group(struct authd_auth* auth, enum authd_group group, char* error,
                    size_t error_size) {
    if (auth == NULL || auth->service == NULL)
        return fail(error, error_size, "no service");

    int failed    = 0;
    int succeeded = 0;
    int decided   = 0;

    for (unsigned index = 0; index < auth->service->rule_count[group] && !decided;
         ++index) {
        const struct authd_rule*   rule   = &auth->service->rules[group][index];
        const struct authd_module* module = authd_module_find(rule->module);

        if (module == NULL)
            return fail(error, error_size, "%s: unknown module %s",
                        authd_group_name(group), rule->module);

        enum authd_result result = authd_ignore;

        if (group == authd_auth && module->auth != NULL)
            result = module->auth(auth, rule);
        else if (group == authd_account && module->account != NULL)
            result = module->account(auth, rule);

        if (auth->needs_input)
            return 0;

        if (result == authd_error)
            return fail(error, error_size, "%s: module %s failed",
                        authd_group_name(group), rule->module);

        if (combine(rule, result, &failed, &succeeded, &decided) != 0)
            return fail(error, error_size, "%s: module %s denied",
                        authd_group_name(group), rule->module);
    }

    if (failed)
        return fail(error, error_size, "%s: authentication failed",
                    authd_group_name(group));

    if (!succeeded && auth->service->rule_count[group] != 0)
        return fail(error, error_size, "%s: no module granted access",
                    authd_group_name(group));

    return 0;
}

static int service_uses(const struct authd_service* service, const char* module) {
    for (unsigned group = 0; group < authd_group_count; ++group) {
        for (unsigned index = 0; index < service->rule_count[group]; ++index) {
            if (strcmp(service->rules[group][index].module, module) == 0)
                return 1;
        }
    }

    return 0;
}

int authd_authenticate(struct authd_auth* auth, char* error, size_t error_size) {
    if (auth == NULL || auth->config == NULL || auth->service == NULL ||
        auth->user == NULL || auth->user[0] == '\0')
        return fail(error, error_size, "no service or user");

    if (auth->service->rule_count[authd_auth] == 0)
        return fail(error, error_size, "%s: no auth rules", auth->service->name);

    int result = authd_run_group(auth, authd_auth, error, error_size);

    if (auth->needs_input)
        return 1;

    if (result == 0)
        result = authd_run_group(auth, authd_account, error, error_size);

    if (auth->needs_input)
        return 1;

    if (service_uses(auth->service, "faillock")) {
        if (result == 0)
            authd_faillock_clear(auth->config, auth->user);
        else
            authd_faillock_record(auth->config, auth->user);
    }

    return result;
}
