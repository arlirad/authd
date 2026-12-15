#include "config.h"

#include <stdio.h>
#include <stdlib.h>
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

static char base[256];
static char directory[512];
static char services[1024];

static int write_file(const char* path, const char* text) {
    FILE* file = fopen(path, "w");

    if (file == NULL) {
        perror(path);

        return -1;
    }

    const int status = fputs(text, file) < 0 ? -1 : 0;

    fclose(file);

    return status;
}

static void remove_file(const char* path) {
    remove(path);
}

static int setup(void) {
    snprintf(base, sizeof base, "%s/authd-config-test-%d", "/tmp", (int) getpid());
    snprintf(directory, sizeof directory, "%s/etc/authd", base);
    snprintf(services, sizeof services, "%s/services", directory);

    char command[2048];

    snprintf(command, sizeof command, "rm -rf %s && mkdir -p %s", base, services);

    if (system(command) != 0)
        return -1;

    return 0;
}

static int test_loads_the_tree(void) {
    char error[256] = {0};

    char path[2048];

    snprintf(path, sizeof path, "%s/authd.yaml", directory);
    CHECK(write_file(path, "credential_store: /etc/authd/passwd\n"
                           "lockout_state: /var/lib/authd/faillock\n"
                           "retry: 2\n"
                           "deny: 7\n"
                           "unlock_seconds: 120\n") == 0);

    snprintf(path, sizeof path, "%s/sshd.yaml", services);
    CHECK(write_file(path, "executables:\n"
                           "  - /usr/bin/sshd\n"
                           "auth:\n"
                           "  - module: faillock\n"
                           "    control: required\n"
                           "  - module: password\n"
                           "    control: sufficient\n"
                           "    args:\n"
                           "      - tries=2\n"
                           "      - quiet\n"
                           "account:\n"
                           "  - module: faillock\n") == 0);

    struct authd_config config;

    const int loaded = authd_config_load(directory, &config, error, sizeof error);

    if (loaded != 0)
        fprintf(stderr, "load error: %s\n", error);

    CHECK(loaded == 0);

    CHECK(strcmp(config.credential_store, "/etc/authd/passwd") == 0);
    CHECK(strcmp(config.lockout_state, "/var/lib/authd/faillock") == 0);
    CHECK(config.retry == 2);
    CHECK(config.deny == 7);
    CHECK(config.unlock_seconds == 120);
    CHECK(config.service_count == 1);

    const struct authd_service* sshd = authd_config_service(&config, "sshd");
    CHECK(sshd != NULL);
    CHECK(sshd->executable_count == 1);
    CHECK(strcmp(sshd->executables[0], "/usr/bin/sshd") == 0);
    CHECK(sshd->rule_count[authd_auth] == 2);
    CHECK(strcmp(sshd->rules[authd_auth][0].module, "faillock") == 0);
    CHECK(sshd->rules[authd_auth][0].control == authd_required);
    CHECK(strcmp(sshd->rules[authd_auth][1].module, "password") == 0);
    CHECK(sshd->rules[authd_auth][1].control == authd_sufficient);
    CHECK(sshd->rules[authd_auth][1].argument_count == 2);
    CHECK(strcmp(sshd->rules[authd_auth][1].arguments[0], "tries=2") == 0);
    CHECK(sshd->rule_count[authd_account] == 1);

    return 0;
}

static int test_defaults_without_files(void) {
    char error[256] = {0};

    remove_file(directory);
    snprintf(directory, sizeof directory, "%s/empty", base);

    char command[2048];
    snprintf(command, sizeof command, "mkdir -p %s", directory);
    CHECK(system(command) == 0);

    struct authd_config config;

    CHECK(authd_config_load(directory, &config, error, sizeof error) == 0);
    CHECK(strcmp(config.credential_store, "/var/authd/passwd.db") == 0);
    CHECK(config.retry == 3);
    CHECK(config.deny == 5);
    CHECK(config.service_count == 0);

    return 0;
}

static int test_unknown_key_is_an_error(void) {
    char error[256] = {0};

    snprintf(directory, sizeof directory, "%s/etc/authd", base);

    char path[2048];
    snprintf(path, sizeof path, "%s/authd.yaml", directory);
    CHECK(write_file(path, "credential_store: /etc/authd/passwd\n"
                           "surprise: 1\n") == 0);

    struct authd_config config;

    CHECK(authd_config_load(directory, &config, error, sizeof error) != 0);
    CHECK(strstr(error, "unknown key") != NULL);

    snprintf(path, sizeof path, "%s/authd.yaml", directory);
    CHECK(write_file(path, "credential_store: /etc/authd/passwd\n") == 0);

    snprintf(path, sizeof path, "%s/bad.yaml", services);
    CHECK(write_file(path, "unknown_group: value\n") == 0);

    CHECK(authd_config_load(directory, &config, error, sizeof error) != 0);
    CHECK(strstr(error, "unknown key") != NULL);

    remove_file(path);

    return 0;
}

int main(void) {
    CHECK(setup() == 0);
    CHECK(test_loads_the_tree() == 0);
    CHECK(test_defaults_without_files() == 0);
    CHECK(test_unknown_key_is_an_error() == 0);

    char command[2048];
    snprintf(command, sizeof command, "rm -rf %s", base);
    (void) system(command);

    return 0;
}
