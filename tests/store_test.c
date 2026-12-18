#include "check.h"
#include "store.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(void) {
    char path[256];

    snprintf(path, sizeof path, "/tmp/authd-store-test-%d", (int) getpid());

    remove(path);

    CHECK(authd_store_verify(path, "alice", "secret") == 0);
    CHECK(authd_store_has(path, "alice") == 0);

    CHECK(authd_store_set(path, "alice", "secret", 1000) == 0);
    CHECK(authd_store_has(path, "alice") == 1);
    CHECK(authd_store_has(path, "bob") == 0);
    CHECK(authd_store_verify(path, "alice", "secret") == 1);
    CHECK(authd_store_verify(path, "alice", "wrong") == 0);

    CHECK(authd_store_set(path, "bob", "other", 1000) == 0);
    CHECK(authd_store_verify(path, "alice", "secret") == 1);
    CHECK(authd_store_verify(path, "bob", "other") == 1);

    CHECK(authd_store_set(path, "alice", "new", 2000) == 0);
    CHECK(authd_store_verify(path, "alice", "secret") == 0);
    CHECK(authd_store_verify(path, "alice", "new") == 1);
    CHECK(authd_store_verify(path, "bob", "other") == 1);

    remove(path);

    return 0;
}
