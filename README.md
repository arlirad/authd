# authd

Astia authentication broker.  Applications keep the conversation (the
prompt and the answer) and authd runs a configured stack of modules
against them, in the style of PAM but with the modules in the broker
instead of loaded into the caller.

## Configuration

Configuration lives in `/etc/authd`:

```
/etc/authd/
  authd.yaml            # global defaults
  services/
    sshd.yaml           # one stack per service
```

`authd.yaml` names the credential store (a SQLite database with one row
per user), the lockout state and the lockout policy:

```yaml
credential_store: /var/authd/passwd.db
lockout_state: /var/authd/faillock
retry: 3
deny: 5
unlock_seconds: 600
```

A service file lists the executables allowed to use it and one stack per
management group.  A rule names a module and an optional `control`
(`required` by default, or `requisite`, `sufficient`, `optional`):

```yaml
executables:
  - /usr/bin/sshd
auth:
  - module: faillock
    control: required
  - module: password
    control: sufficient
account:
  - module: faillock
```

Unknown keys are errors, and a service without auth rules denies.

## Tools

- `authd --check` validates the configuration.
- `authd --authenticate SERVICE USER` runs the stack, reading answers
  from standard input.
- `authd --passwd USER` sets a credential in the store.
- `authd --bus` serves `org.astia.Auth` on the system bus: `Begin(service,
  user)` returns a handle, a challenge and a result, `Respond(handle,
  answer)` returns the next challenge or the result, and `End(handle)`
  drops the session.

## PAM shim

`libpam.so` is built beside the daemon from `shim/pam.c` with the header in
`include/security/pam_appl.h`.  Applications keep calling
`pam_start`/`pam_authenticate`/`pam_acct_mgmt`; the shim forwards the stack to
authd over D-Bus and runs the application's conversation callback locally.

## Building

```sh
ASTIA_SYSROOT=<sysroot> ASTIA_CRT0=<crt0.o> ./build.sh
```

## Tests

The host tests need only a C compiler:

```sh
sh tests/run.sh
```
