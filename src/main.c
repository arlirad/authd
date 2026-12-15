#include "bus.h"
#include "config.h"
#include "module.h"
#include "store.h"
#include <sys/stat.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

static const char authd_default_directory[] = "/etc/authd";

static int usage(void) {
    fprintf(stderr, "usage: authd [-d DIR] --check\n"
                    "       authd [-d DIR] --authenticate SERVICE USER\n"
                    "       authd --passwd USER [--iterations N]\n");

    return 2;
}

/* Read one line with terminal echo disabled.  A pipe or file keeps its
 * bytes untouched: there is no echo to suppress there. */
static int read_line_hidden(char* out, int capacity) {
    struct termios original;
    int            echo_hidden = 0;

    if (isatty(STDIN_FILENO) && tcgetattr(STDIN_FILENO, &original) == 0) {
        struct termios hidden = original;
        hidden.c_lflag &= ~(tcflag_t) ECHO;
        echo_hidden = tcsetattr(STDIN_FILENO, TCSAFLUSH, &hidden) == 0;
    }

    const int result = fgets(out, capacity, stdin) == NULL ? -1 : 0;

    if (echo_hidden) {
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &original);
        fputc('\n', stderr);
    }

    return result;
}

static int read_password(const char* prompt, char* out, size_t capacity) {
    fprintf(stderr, "%s", prompt);

    if (read_line_hidden(out, (int) capacity) != 0)
        return -1;

    const size_t length = strlen(out);

    if (length != 0 && out[length - 1] == '\n')
        out[length - 1] = '\0';

    return 0;
}

static int stdin_conversation(void* context, const struct authd_message* messages,
                              size_t count, struct authd_response* responses) {
    (void) context;

    for (size_t index = 0; index < count; ++index) {
        fprintf(stderr, "%s", messages[index].text);

        if (messages[index].type == authd_info ||
            messages[index].type == authd_error_message) {
            fprintf(stderr, "\n");

            continue;
        }

        const int read_result =
            messages[index].type == authd_prompt_echo_off
                ? read_line_hidden(responses[index].text, (int) responses[index].capacity)
                : (fgets(responses[index].text, (int) responses[index].capacity, stdin) ==
                           NULL
                       ? -1
                       : 0);
        if (read_result != 0)
            return -1;

        const size_t length = strlen(responses[index].text);

        if (length != 0 && responses[index].text[length - 1] == '\n')
            responses[index].text[length - 1] = '\0';
    }

    return 0;
}

int main(int argc, char** argv) {
    umask(0077);

    const char* directory    = authd_default_directory;
    const char* check        = NULL;
    const char* service_name = NULL;
    const char* user         = NULL;
    const char* passwd_user  = NULL;

    unsigned iterations = 0;
    int      bus        = 0;

    for (int index = 1; index < argc; ++index) {
        if (strcmp(argv[index], "-d") == 0 || strcmp(argv[index], "--directory") == 0) {
            if (++index == argc)
                return usage();

            directory = argv[index];
        }
        else if (strcmp(argv[index], "--check") == 0) {
            check = directory;
        }
        else if (strcmp(argv[index], "--authenticate") == 0) {
            if (index + 2 >= argc)
                return usage();

            service_name = argv[++index];
            user         = argv[++index];
        }
        else if (strcmp(argv[index], "--passwd") == 0) {
            if (++index == argc)
                return usage();

            passwd_user = argv[index];
        }
        else if (strcmp(argv[index], "--bus") == 0) {
            bus = 1;
        }
        else if (strcmp(argv[index], "--iterations") == 0) {
            if (++index == argc)
                return usage();

            iterations = (unsigned) strtoul(argv[index], NULL, 10);
        }
        else {
            return usage();
        }
    }

    static struct authd_config config;

    char error[256] = {0};

    if (authd_config_load(directory, &config, error, sizeof error) != 0) {
        fprintf(stderr, "authd: %s\n", error);

        return 1;
    }

    if (passwd_user != NULL) {
        char first[128]  = {0};
        char second[128] = {0};

        if (read_password("New password: ", first, sizeof first) != 0 ||
            read_password("Repeat password: ", second, sizeof second) != 0) {
            fprintf(stderr, "authd: cannot read the password\n");

            return 1;
        }

        if (strcmp(first, second) != 0) {
            fprintf(stderr, "authd: the passwords do not match\n");

            return 1;
        }

        if (authd_store_set(config.credential_store, passwd_user, first, iterations) !=
            0) {
            fprintf(stderr, "authd: cannot update the credential store\n");

            return 1;
        }

        printf("authd: updated %s\n", passwd_user);

        return 0;
    }

    if (bus)
        return authd_bus_run(&config);

    if (check != NULL) {
        printf("authd: %s ok: %u service(s)\n", directory, config.service_count);

        return 0;
    }

    if (service_name == NULL || user == NULL)
        return usage();

    const struct authd_service* service = authd_config_service(&config, service_name);
    if (service == NULL) {
        fprintf(stderr, "authd: unknown service %s\n", service_name);

        return 1;
    }

    struct authd_auth auth;

    memset(&auth, 0, sizeof auth);

    auth.config               = &config;
    auth.service              = service;
    auth.user                 = user;
    auth.conversation         = stdin_conversation;
    auth.conversation_context = NULL;

    if (authd_authenticate(&auth, error, sizeof error) != 0) {
        fprintf(stderr, "authd: %s\n", error);

        return 1;
    }

    printf("authd: %s authenticated\n", user);

    return 0;
}
