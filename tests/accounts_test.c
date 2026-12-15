#include "accounts.h"
#include "config.h"

#include <stdio.h>
#include <stdlib.h>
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

static struct authd_config config;
static char                base[128];

static int write_file(const char* path, const char* text) {
    FILE* file = fopen(path, "w");
    if (file == NULL)
        return -1;

    const int status = fputs(text, file) < 0 ? -1 : 0;

    fclose(file);

    return status;
}

static int contains(const char* path, const char* needle) {
    FILE* file = fopen(path, "r");
    if (file == NULL)
        return 0;

    char line[512];
    int  found = 0;

    while (fgets(line, sizeof line, file) != NULL) {
        if (strstr(line, needle) != NULL) {
            found = 1;

            break;
        }
    }

    fclose(file);

    return found;
}

static void setup(void) {
    memset(&config, 0, sizeof config);

    snprintf(base, sizeof base, "/tmp/authd-accounts-test-%d", (int) getpid());

    char command[512];

    snprintf(command, sizeof command, "rm -rf %s && mkdir -p %s", base, base);
    (void) system(command);

    snprintf(config.account_store, sizeof config.account_store, "%s/accounts.db", base);
    snprintf(config.passwd_file, sizeof config.passwd_file, "%s/passwd", base);
    snprintf(config.group_file, sizeof config.group_file, "%s/group", base);

    write_file(config.passwd_file, "root:x:0:0:root:/root:/bin/zsh\n");
    write_file(config.group_file, "root:x:0:\nwheel:x:10:root\n");
}

static int test_lifecycle(void) {
    setup();

    char     error[256] = {0};
    unsigned uid        = 0;
    unsigned gid        = 0;

    struct authd_account_request request;

    memset(&request, 0, sizeof request);

    request.name = "alice";

    CHECK(authd_account_create(&config, &request, &uid, &gid, error, sizeof error) == 0);
    CHECK(uid == 1000);
    CHECK(gid == 1000);
    CHECK(contains(config.passwd_file, "root:x:0:0:"));
    CHECK(contains(config.passwd_file, "alice:x:1000:1000::/home/alice:/bin/zsh"));
    CHECK(contains(config.group_file, "alice:x:1000:"));

    memset(&request, 0, sizeof request);

    const char* groups[] = {"wheel"};

    request.name        = "bob";
    request.groups      = groups;
    request.group_count = 1;

    CHECK(authd_account_create(&config, &request, &uid, &gid, error, sizeof error) == 0);
    CHECK(uid == 1001);
    CHECK(contains(config.group_file, "wheel:x:10:root,bob"));

    memset(&request, 0, sizeof request);

    request.name     = "alice";
    request.shell    = "/bin/dash";
    request.new_name = "alice2";

    CHECK(authd_account_modify(&config, &request, error, sizeof error) == 0);
    CHECK(!contains(config.passwd_file, "alice:x:"));
    CHECK(contains(config.passwd_file, "alice2:x:1000:1000::/home/alice:/bin/dash"));

    memset(&request, 0, sizeof request);

    const char* new_groups[] = {"wheel"};

    request.name        = "alice2";
    request.groups      = new_groups;
    request.group_count = 1;
    request.have_groups = 1;

    CHECK(authd_account_modify(&config, &request, error, sizeof error) == 0);
    CHECK(contains(config.group_file, "wheel:x:10:root,bob,alice2"));

    memset(&request, 0, sizeof request);

    request.name = "bob";

    CHECK(authd_account_delete(&config, &request, error, sizeof error) == 0);
    CHECK(!contains(config.passwd_file, "bob"));
    CHECK(contains(config.group_file, "wheel:x:10:root,alice2"));

    return 0;
}

static int test_import_keeps_empty_password(void) {
    setup();

    write_file(config.passwd_file,
               "root:x:0:0:root:/root:/bin/zsh\n"
               "user::1000:1000:User:/home/user:/bin/zsh\n");
    write_file(config.group_file, "root:x:0:\nusers:x:1000:\n");

    char error[256] = {0};

    struct authd_account_request request;
    memset(&request, 0, sizeof request);

    request.name = "carol";

    unsigned uid = 0;
    unsigned gid = 0;

    CHECK(authd_account_create(&config, &request, &uid, &gid, error, sizeof error) == 0);
    CHECK(uid == 1001);
    CHECK(contains(config.passwd_file, "user:x:1000:1000:User:/home/user:/bin/zsh"));
    CHECK(contains(config.group_file, "users:x:1000:"));

    return 0;
}

int main(void) {
    CHECK(test_lifecycle() == 0);
    CHECK(test_import_keeps_empty_password() == 0);

    char command[512];

    snprintf(command, sizeof command, "rm -rf %s", base);
    (void) system(command);

    return 0;
}
