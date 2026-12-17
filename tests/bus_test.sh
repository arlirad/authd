#!/bin/sh
# D-Bus integration test: a private dbus-daemon, the host authd serving
# org.astia.Auth, and dbus-send as the client.
set -eu

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
out=${AUTHD_TEST_BUILD:-${TMPDIR:-/tmp}/authd-test}
binary=$out/authd

if [ ! -x "$binary" ]; then
    echo "bus_test: missing host authd binary: $binary" >&2
    exit 2
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/authd-bus-test.XXXXXX")
bus_pid=
daemon_pid=

cleanup() {
    [ -n "$daemon_pid" ] && kill "$daemon_pid" 2>/dev/null || true
    [ -n "$bus_pid" ] && kill "$bus_pid" 2>/dev/null || true
    rm -rf "$work"
}
trap cleanup EXIT INT TERM

mkdir -p "$work/etc/authd/services"

cat >"$work/etc/authd/authd.yaml" <<EOF
credential_store: $work/authd.db
account_store: $work/accounts.db
passwd_file: $work/passwd
group_file: $work/group
lockout_state: $work/faillock
deny: 3
unlock_seconds: 3600
EOF

cat >"$work/etc/authd/services/test.yaml" <<'EOF'
auth:
  - module: password
    control: required
account:
  - module: faillock
EOF

printf 'root:x:0:0:root:/root:/bin/zsh\n' >"$work/passwd"
printf 'root:x:0:\nwheel:x:10:root\ndisk:x:20:\n' >"$work/group"

printf 'secret\nsecret\n' | "$binary" -d "$work/etc/authd" --passwd alice >/dev/null

dbus-daemon --session --print-address >"$work/address" 2>/dev/null &
bus_pid=$!

sleep 1

address=$(head -n 1 "$work/address")
test -n "$address"

DBUS_SYSTEM_BUS_ADDRESS=$address "$binary" -d "$work/etc/authd" --bus \
    >"$work/authd.log" 2>&1 &
daemon_pid=$!

sleep 1

call() {
    method=$1
    shift
    dbus-send --bus="$address" --print-reply --dest=org.astia.Auth \
        /org/astia/Auth "org.astia.Auth.$method" "$@"
}

begin=$(call Begin string:test string:alice)
echo "$begin"

handle=$(printf '%s\n' "$begin" | sed -n 's/.*uint32 \([0-9][0-9]*\).*/\1/p' | head -n 1)
test -n "$handle"

respond=$(call Respond "uint32:$handle" array:byte:115,101,99,114,101,116)
echo "$respond"

printf '%s\n' "$respond" | grep -q 'int32 0'

call End "uint32:$handle" >/dev/null

wrong=$(call Begin string:test string:bob)
handle=$(printf '%s\n' "$wrong" | sed -n 's/.*uint32 \([0-9][0-9]*\).*/\1/p' | head -n 1)
respond=$(call Respond "uint32:$handle" array:byte:110,111,112,101)
echo "$respond"
printf '%s\n' "$respond" | grep -qv 'int32 0'

created=$(call CreateUser string:carol uint32:0 uint32:0 string: string:/bin/zsh \
    string:Carol array:string:wheel)
echo "$created"
grep -q '^carol:' "$work/passwd"
grep -q 'wheel:.*carol' "$work/group"

call ModifyUser string:carol uint32:0 uint32:0 string:/home/carol \
    string:/bin/dash string:Carol string:carol array:string:wheel,disk \
    boolean:true >/dev/null
grep -q 'carol:.*:/bin/dash' "$work/passwd"
grep -q 'disk:.*carol' "$work/group"

if call SetPassword string:carol array:byte: array:byte:110,101,119 >/dev/null 2>&1; then
    echo "bus_test: SetPassword allowed for another user" >&2
    exit 1
fi

call DeleteUser string:carol boolean:false >/dev/null
if grep -q '^carol:' "$work/passwd"; then
    echo "bus_test: the deleted account is still in passwd" >&2
    exit 1
fi

DBUS_SYSTEM_BUS_ADDRESS=$address "$out/pam_test" alice
if created=$(call CreateUser string:carol uint32:0 uint32:0 string: string:/bin/zsh \
    string:Carol array:string:wheel)
echo "$created"
grep -q '^carol:' "$work/passwd"
grep -q 'wheel:.*carol' "$work/group"

call ModifyUser string:carol uint32:0 uint32:0 string:/home/carol \
    string:/bin/dash string:Carol string:carol array:string:wheel,disk \
    boolean:true >/dev/null
grep -q 'carol:.*:/bin/dash' "$work/passwd"
grep -q 'disk:.*carol' "$work/group"

if call SetPassword string:carol array:byte: array:byte:110,101,119 >/dev/null 2>&1; then
    echo "bus_test: SetPassword allowed for another user" >&2
    exit 1
fi

call DeleteUser string:carol boolean:false >/dev/null
if grep -q '^carol:' "$work/passwd"; then
    echo "bus_test: the deleted account is still in passwd" >&2
    exit 1
fi

DBUS_SYSTEM_BUS_ADDRESS=$address "$out/pam_test" alice wrong; then
    echo "bus_test: the pam shim accepted a wrong password" >&2
    exit 1
fi

if ! call Account string:test string:alice >/dev/null 2>&1; then
    echo "bus_test: the account check denied a valid user" >&2
    exit 1
fi

if call Account string:nosuch string:alice >/dev/null 2>&1; then
    echo "bus_test: the account check accepted an unknown service" >&2
    exit 1
fi

# Failed attempts pile up in faillock; deny is 3, so bob ends up locked.
for attempt in 1 2 3; do
    begin=$(call Begin string:test string:bob)
    handle=$(printf '%s\n' "$begin" | sed -n 's/.*uint32 \([0-9][0-9]*\).*/\1/p' | head -n 1)
    call Respond "uint32:$handle" array:byte:110,111,112,101 >/dev/null
    call End "uint32:$handle" >/dev/null
done

if call Account string:test string:bob >/dev/null 2>&1; then
    echo "bus_test: the account check accepted a locked-out user" >&2
    exit 1
fi

echo "authd: bus test passed"
