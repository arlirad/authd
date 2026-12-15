#include "config.h"

#include <astia/utils/yaml.h>

#include <dirent.h>
#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fail(char* error, size_t error_size, const char* format, ...) {
    if (error != NULL && error_size != 0) {
        va_list arguments;

        va_start(arguments, format);
        vsnprintf(error, error_size, format, arguments);
        va_end(arguments);
    }

    return -1;
}

static int copy_text(char* destination, size_t capacity, const char* source) {
    const size_t length = strlen(source);

    if (length + 1 > capacity)
        return -1;

    memcpy(destination, source, length + 1);

    return 0;
}

static int read_file(const char* path, char** text, size_t* length, char* error,
                     size_t error_size) {
    FILE* file = fopen(path, "rb");
    if (file == NULL)
        return fail(error, error_size, "%s: %s", path, strerror(errno));

    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);

        return fail(error, error_size, "%s: cannot size the file", path);
    }

    const long size = ftell(file);

    if (size < 0 || fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);

        return fail(error, error_size, "%s: cannot size the file", path);
    }

    char* buffer = (char*) malloc((size_t) size + 1);
    if (buffer == NULL) {
        fclose(file);

        return fail(error, error_size, "%s: out of memory", path);
    }

    if (size != 0 && fread(buffer, 1, (size_t) size, file) != (size_t) size) {
        free(buffer);
        fclose(file);

        return fail(error, error_size, "%s: cannot read the file", path);
    }

    buffer[size] = '\0';

    fclose(file);

    *text   = buffer;
    *length = (size_t) size;

    return 0;
}

static const struct yaml_value* parse_file(const char*           path,
                                           struct yaml_document* document, char* error,
                                           size_t error_size) {
    char* text = NULL;

    size_t length = 0;

    if (read_file(path, &text, &length, error, error_size) != 0)
        return NULL;

    char reason[256] = {0};

    const int status = yaml_parse(text, length, document, reason, sizeof reason);

    free(text);

    if (status != 0) {
        fail(error, error_size, "%s: %s", path, reason);

        return NULL;
    }

    return yaml_root(document);
}

static int scalar(const struct yaml_value* mapping, const char* key, char* out,
                  size_t capacity, bool required, const char* path, char* error,
                  size_t error_size) {
    const struct yaml_value* value = yaml_mapping_get(mapping, key);
    if (value == NULL) {
        if (!required)
            return 0;

        return fail(error, error_size, "%s: missing %s", path, key);
    }

    const char* text = yaml_scalar(value);
    if (text == NULL)
        return fail(error, error_size, "%s: %s must be a scalar", path, key);

    if (copy_text(out, capacity, text) != 0)
        return fail(error, error_size, "%s: %s is too long", path, key);

    return 0;
}

static int number(const struct yaml_value* mapping, const char* key, unsigned* out,
                  const char* path, char* error, size_t error_size) {
    char text[32] = {0};

    if (scalar(mapping, key, text, sizeof text, false, path, error, error_size) != 0)
        return -1;

    if (text[0] == '\0')
        return 0;

    char* end = NULL;

    const unsigned long parsed = strtoul(text, &end, 10);

    if (end == text || *end != '\0')
        return fail(error, error_size, "%s: %s is not a number", path, key);

    *out = (unsigned) parsed;

    return 0;
}

const char* authd_group_name(enum authd_group group) {
    static const char* const names[authd_group_count] = {"auth", "account", "session",
                                                         "password"};

    return group < authd_group_count ? names[group] : "?";
}

const char* authd_control_name(enum authd_control control) {
    switch (control) {
    case authd_required:
        return "required";
    case authd_requisite:
        return "requisite";
    case authd_sufficient:
        return "sufficient";
    case authd_optional:
        return "optional";
    }

    return "?";
}

static int parse_control(const char* text, enum authd_control* control) {
    if (text == NULL || strcmp(text, "required") == 0) {
        *control = authd_required;

        return 0;
    }

    if (strcmp(text, "requisite") == 0) {
        *control = authd_requisite;

        return 0;
    }

    if (strcmp(text, "sufficient") == 0) {
        *control = authd_sufficient;

        return 0;
    }

    if (strcmp(text, "optional") == 0) {
        *control = authd_optional;

        return 0;
    }

    return -1;
}

static int group_index(const char* key, enum authd_group* group) {
    for (unsigned index = 0; index < authd_group_count; ++index) {
        if (strcmp(key, authd_group_name((enum authd_group) index)) == 0) {
            *group = (enum authd_group) index;

            return 0;
        }
    }

    return -1;
}

static int parse_rule(const struct yaml_value* value, struct authd_rule* rule,
                      const char* path, char* error, size_t error_size) {
    if (yaml_type_of(value) != YAML_MAPPING)
        return fail(error, error_size, "%s: a rule must be a mapping", path);

    memset(rule, 0, sizeof *rule);

    if (scalar(value, "module", rule->module, sizeof rule->module, true, path, error,
               error_size) != 0)
        return -1;

    char control[32] = {0};

    if (scalar(value, "control", control, sizeof control, false, path, error,
               error_size) != 0)
        return -1;

    if (parse_control(control[0] == '\0' ? NULL : control, &rule->control) != 0)
        return fail(error, error_size, "%s: unknown control '%s'", path, control);

    const struct yaml_value* arguments = yaml_mapping_get(value, "args");
    if (arguments != NULL) {
        if (yaml_type_of(arguments) != YAML_SEQUENCE)
            return fail(error, error_size, "%s: args must be a sequence", path);

        const size_t count = yaml_sequence_count(arguments);
        if (count > authd_arguments_max)
            return fail(error, error_size, "%s: too many args", path);

        for (size_t index = 0; index < count; ++index) {
            const char* argument = yaml_scalar(yaml_sequence_at(arguments, index));

            if (argument == NULL || copy_text(rule->arguments[rule->argument_count],
                                              authd_name_max, argument) != 0)
                return fail(error, error_size, "%s: bad args entry", path);

            ++rule->argument_count;
        }
    }

    return 0;
}

static int parse_group(const struct yaml_value* value, struct authd_service* service,
                       enum authd_group group, const char* path, char* error,
                       size_t error_size) {
    if (yaml_type_of(value) != YAML_SEQUENCE)
        return fail(error, error_size, "%s: %s must be a sequence", path,
                    authd_group_name(group));

    const size_t count = yaml_sequence_count(value);
    if (count > authd_rules_max)
        return fail(error, error_size, "%s: too many %s rules", path,
                    authd_group_name(group));

    for (size_t index = 0; index < count; ++index) {
        struct authd_rule* rule = &service->rules[group][service->rule_count[group]];

        if (parse_rule(yaml_sequence_at(value, index), rule, path, error, error_size) !=
            0)
            return -1;

        ++service->rule_count[group];
    }

    return 0;
}

static int parse_service_document(const struct yaml_value* root, const char* path,
                                  const char* name, struct authd_service* service,
                                  char* error, size_t error_size) {
    if (yaml_type_of(root) != YAML_MAPPING)
        return fail(error, error_size, "%s: the document must be a mapping", path);

    memset(service, 0, sizeof *service);

    if (copy_text(service->name, sizeof service->name, name) != 0)
        return fail(error, error_size, "%s: service name is too long", path);

    for (const struct yaml_value* entry = yaml_mapping_first(root); entry != NULL;
         entry                          = yaml_next(entry)) {
        const char* key = yaml_key(entry);

        enum authd_group group;

        if (strcmp(key, "executables") == 0) {
            if (yaml_type_of(entry) != YAML_SEQUENCE)
                return fail(error, error_size, "%s: executables must be a sequence",
                            path);

            const size_t count = yaml_sequence_count(entry);
            if (count > authd_executables_max)
                return fail(error, error_size, "%s: too many executables", path);

            for (size_t index = 0; index < count; ++index) {
                const char* executable = yaml_scalar(yaml_sequence_at(entry, index));

                if (executable == NULL ||
                    copy_text(service->executables[service->executable_count],
                              authd_path_max, executable) != 0)
                    return fail(error, error_size, "%s: bad executable", path);

                ++service->executable_count;
            }
        }
        else if (group_index(key, &group) == 0) {
            if (parse_group(entry, service, group, path, error, error_size) != 0)
                return -1;
        }
        else {
            return fail(error, error_size, "%s: unknown key %s", path, key);
        }
    }

    return 0;
}

static int parse_service(const char* path, const char* name,
                         struct authd_service* service, char* error, size_t error_size) {
    struct yaml_document parsed;

    const struct yaml_value* root = parse_file(path, &parsed, error, error_size);
    if (root == NULL)
        return -1;

    const int status =
        parse_service_document(root, path, name, service, error, error_size);

    yaml_document_free(&parsed);

    return status;
}

static int load_services(const char* directory, struct authd_config* config, char* error,
                         size_t error_size) {
    DIR* dir = opendir(directory);
    if (dir == NULL) {
        if (errno == ENOENT)
            return 0;

        return fail(error, error_size, "%s: %s", directory, strerror(errno));
    }

    int status = 0;

    while (status == 0) {
        const struct dirent* entry = readdir(dir);
        if (entry == NULL)
            break;

        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0)
            continue;

        const char* suffix = strrchr(entry->d_name, '.');

        if (suffix == NULL || strcmp(suffix, ".yaml") != 0)
            continue;

        char         name[authd_name_max];
        const size_t length = (size_t) (suffix - entry->d_name);

        if (length == 0 || length >= sizeof name) {
            status = fail(error, error_size, "%s/%s: service name is too long", directory,
                          entry->d_name);

            break;
        }

        memcpy(name, entry->d_name, length);

        name[length] = '\0';

        if (config->service_count == authd_services_max) {
            status = fail(error, error_size, "%s: too many services", directory);

            break;
        }

        char path[authd_path_max];

        if (snprintf(path, sizeof path, "%s/%s", directory, entry->d_name) >=
            (int) sizeof path) {
            status = fail(error, error_size, "%s/%s: path is too long", directory,
                          entry->d_name);

            break;
        }

        status = parse_service(path, name, &config->services[config->service_count],
                               error, error_size);
        if (status == 0)
            ++config->service_count;
    }

    closedir(dir);

    return status;
}

static int load_defaults_document(const struct yaml_value* root, const char* path,
                                  struct authd_config* config, char* error,
                                  size_t error_size) {
    if (yaml_type_of(root) != YAML_MAPPING)
        return fail(error, error_size, "%s: the document must be a mapping", path);

    for (const struct yaml_value* entry = yaml_mapping_first(root); entry != NULL;
         entry                          = yaml_next(entry)) {
        const char* key = yaml_key(entry);

        if (strcmp(key, "credential_store") == 0) {
            if (scalar(root, key, config->credential_store, authd_path_max, true, path,
                       error, error_size) != 0)
                return -1;
        }
        else if (strcmp(key, "account_store") == 0) {
            if (scalar(root, key, config->account_store, authd_path_max, true, path,
                       error, error_size) != 0)
                return -1;
        }
        else if (strcmp(key, "passwd_file") == 0) {
            if (scalar(root, key, config->passwd_file, authd_path_max, true, path, error,
                       error_size) != 0)
                return -1;
        }
        else if (strcmp(key, "group_file") == 0) {
            if (scalar(root, key, config->group_file, authd_path_max, true, path, error,
                       error_size) != 0)
                return -1;
        }
        else if (strcmp(key, "lockout_state") == 0) {
            if (scalar(root, key, config->lockout_state, authd_path_max, true, path,
                       error, error_size) != 0)
                return -1;
        }
        else if (strcmp(key, "retry") == 0) {
            if (number(root, key, &config->retry, path, error, error_size) != 0)
                return -1;
        }
        else if (strcmp(key, "deny") == 0) {
            if (number(root, key, &config->deny, path, error, error_size) != 0)
                return -1;
        }
        else if (strcmp(key, "unlock_seconds") == 0) {
            if (number(root, key, &config->unlock_seconds, path, error, error_size) != 0)
                return -1;
        }
        else {
            return fail(error, error_size, "%s: unknown key %s", path, key);
        }
    }

    return 0;
}

static int load_defaults(const char* path, struct authd_config* config, char* error,
                         size_t error_size) {
    struct yaml_document parsed;

    const struct yaml_value* root = parse_file(path, &parsed, error, error_size);
    if (root == NULL) {
        if (errno == ENOENT)
            return 0;

        return -1;
    }

    const int status = load_defaults_document(root, path, config, error, error_size);

    yaml_document_free(&parsed);

    return status;
}

int authd_config_load(const char* directory, struct authd_config* config, char* error,
                      size_t error_size) {
    memset(config, 0, sizeof *config);

    copy_text(config->credential_store, authd_path_max, "/var/authd/passwd.db");
    copy_text(config->account_store, authd_path_max, "/var/authd/accounts.db");
    copy_text(config->passwd_file, authd_path_max, "/etc/passwd");
    copy_text(config->group_file, authd_path_max, "/etc/group");
    copy_text(config->lockout_state, authd_path_max, "/var/authd/faillock");

    config->retry          = 3;
    config->deny           = 5;
    config->unlock_seconds = 600;

    char path[authd_path_max];

    if (snprintf(path, sizeof path, "%s/authd.yaml", directory) >= (int) sizeof path)
        return fail(error, error_size, "%s: path is too long", directory);

    if (load_defaults(path, config, error, error_size) != 0)
        return -1;

    if (snprintf(path, sizeof path, "%s/services", directory) >= (int) sizeof path)
        return fail(error, error_size, "%s: path is too long", directory);

    return load_services(path, config, error, error_size);
}

const struct authd_service* authd_config_service(const struct authd_config* config,
                                                 const char*                name) {
    for (unsigned index = 0; index < config->service_count; ++index) {
        if (strcmp(config->services[index].name, name) == 0)
            return &config->services[index];
    }

    return NULL;
}
