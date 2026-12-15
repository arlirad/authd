#pragma once

#include "config.h"

#include <stddef.h>

/// One account change.  Zero ids and empty strings mean "allocate" for a
/// create and "keep" for a modify; `have_groups` replaces the supplementary
/// memberships with `groups`.
struct authd_account_request {
    const char*        name;
    unsigned           uid;
    unsigned           gid;
    const char*        home;
    const char*        shell;
    const char*        gecos;
    const char*        new_name;
    const char* const* groups;
    unsigned           group_count;
    int                have_groups;
    int                remove_home;
};

/// The SQLite database is the source of truth; /etc/passwd and /etc/group are
/// regenerated from it after every change.
int authd_account_create(const struct authd_config*           config,
                         const struct authd_account_request* request, unsigned* uid,
                         unsigned* gid, char* error, size_t error_size);

int authd_account_modify(const struct authd_config*           config,
                         const struct authd_account_request* request, char* error,
                         size_t error_size);

int authd_account_delete(const struct authd_config*           config,
                         const struct authd_account_request* request, char* error,
                         size_t error_size);

/// Rewrites the passwd and group mirrors from the database.
int authd_account_sync(const struct authd_config* config, char* error,
                       size_t error_size);
