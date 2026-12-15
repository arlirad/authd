#!/bin/sh
# Host tests: configuration, credential store and stack control flow run
# against the vendored YAML parser, without an Astia runtime.
set -eu

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
out=${AUTHD_TEST_BUILD:-${TMPDIR:-/tmp}/authd-test}
cc=${CC:-cc}

mkdir -p "$out"

common="-std=c11 -Wall -Wextra -Werror -pedantic -I$root/src -I$root/vendor/astiautils/include"

$cc $common "$root/tests/config_test.c" "$root/src/config.c" \
    "$root/vendor/astiautils/src/yaml.c" -o "$out/config_test"
"$out/config_test"

$cc $common "$root/tests/store_test.c" "$root/src/store.c" "$root/src/sha256.c" -lsqlite3 \
    -o "$out/store_test"
"$out/store_test"

$cc $common "$root/tests/stack_test.c" "$root/src/stack.c" \
    "$root/src/module_password.c" "$root/src/module_faillock.c" \
    "$root/src/config.c" "$root/vendor/astiautils/src/yaml.c" \
    "$root/src/store.c" "$root/src/sha256.c" -lsqlite3 -o "$out/stack_test"
"$out/stack_test"

$cc $common "$root/tests/session_test.c" "$root/src/session.c" \
    "$root/src/stack.c" "$root/src/module_password.c" \
    "$root/src/module_faillock.c" "$root/src/config.c" \
    "$root/vendor/astiautils/src/yaml.c" "$root/src/store.c" "$root/src/sha256.c" \
    -lsqlite3 -o "$out/session_test"
"$out/session_test"

if pkg-config --exists dbus-1 2>/dev/null; then
    # shellcheck disable=SC2046
    $cc $common -D_DEFAULT_SOURCE $(pkg-config --cflags dbus-1) "$root"/src/*.c \
        "$root/vendor/astiautils/src/yaml.c" $(pkg-config --libs dbus-1) \
        -lsqlite3 -o "$out/authd"
    $cc -std=c11 -Wall -Wextra -Werror -I"$root/include" -I"$root/shim" \
        $(pkg-config --cflags dbus-1) "$root/tests/pam_test.c" "$root/shim/pam.c" \
        $(pkg-config --libs dbus-1) -o "$out/pam_test"
    sh "$root/tests/bus_test.sh"
else
    echo "authd: libdbus-1 not available; skipping the bus test"
fi

$cc $common -D_DEFAULT_SOURCE "$root/tests/accounts_test.c" "$root/src/accounts.c" \
    "$root/src/config.c" "$root/vendor/astiautils/src/yaml.c" -lsqlite3 \
    -o "$out/accounts_test"
"$out/accounts_test"

echo "authd: all host tests passed"
