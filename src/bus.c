#include "bus.h"

#include "accounts.h"
#include "module.h"
#include "session.h"
#include "store.h"
#include <dbus/dbus.h>

#include <pwd.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static const char bus_name[]       = "org.astia.Auth";
static const char object_path[]    = "/org/astia/Auth";
static const char interface_name[] = "org.astia.Auth";

struct bus_state {
    const struct authd_config* config;
    struct authd_sessions      sessions;
};

static void append_bytes(DBusMessageIter* iter, const char* text) {
    DBusMessageIter array;

    dbus_message_iter_open_container(iter, DBUS_TYPE_ARRAY, "y", &array);

    for (const char* cursor = text; *cursor != '\0'; ++cursor) {
        const unsigned char byte = (unsigned char) *cursor;

        dbus_message_iter_append_basic(&array, DBUS_TYPE_BYTE, &byte);
    }

    dbus_message_iter_close_container(iter, &array);
}

static int read_bytes(DBusMessageIter* iter, char* out, size_t capacity) {
    if (dbus_message_iter_get_arg_type(iter) != DBUS_TYPE_ARRAY)
        return -1;

    DBusMessageIter array;

    dbus_message_iter_recurse(iter, &array);

    size_t used = 0;

    while (dbus_message_iter_get_arg_type(&array) == DBUS_TYPE_BYTE) {
        unsigned char byte = 0;

        dbus_message_iter_get_basic(&array, &byte);

        if (used + 1 >= capacity)
            return -1;

        out[used++] = (char) byte;

        dbus_message_iter_next(&array);
    }

    out[used] = '\0';

    return 0;
}

static void send_error(DBusConnection* connection, DBusMessage* message,
                       const char* text) {
    DBusMessage* reply = dbus_message_new_error(message, "org.astia.Auth.Error", text);
    if (reply == NULL)
        return;

    dbus_connection_send(connection, reply, NULL);
    dbus_message_unref(reply);
}

static void send_outcome(DBusConnection* connection, DBusMessage* message,
                         unsigned handle, const struct authd_outcome* outcome) {
    DBusMessage* reply = dbus_message_new_method_return(message);
    if (reply == NULL)
        return;

    DBusMessageIter iter;

    dbus_message_iter_init_append(reply, &iter);

    if (handle != 0) {
        dbus_uint32_t value = handle;

        dbus_message_iter_append_basic(&iter, DBUS_TYPE_UINT32, &value);
    }

    append_bytes(&iter, outcome->pending ? outcome->challenge : "");

    dbus_int32_t result = outcome->pending ? 0 : outcome->result;

    dbus_message_iter_append_basic(&iter, DBUS_TYPE_INT32, &result);

    dbus_connection_send(connection, reply, NULL);
    dbus_message_unref(reply);
}

struct reader {
    DBusMessageIter iter;
    int             ok;
};

static struct reader reader_open(DBusMessage* message) {
    struct reader reader;

    memset(&reader, 0, sizeof reader);

    reader.ok = dbus_message_iter_init(message, &reader.iter) ? 1 : 0;

    return reader;
}

static const char* reader_string(struct reader* reader) {
    const char* value = NULL;

    if (!reader->ok ||
        dbus_message_iter_get_arg_type(&reader->iter) != DBUS_TYPE_STRING) {
        reader->ok = 0;

        return NULL;
    }

    dbus_message_iter_get_basic(&reader->iter, &value);
    dbus_message_iter_next(&reader->iter);

    return value;
}

static unsigned reader_uint32(struct reader* reader) {
    dbus_uint32_t value = 0;

    if (!reader->ok ||
        dbus_message_iter_get_arg_type(&reader->iter) != DBUS_TYPE_UINT32) {
        reader->ok = 0;

        return 0;
    }

    dbus_message_iter_get_basic(&reader->iter, &value);
    dbus_message_iter_next(&reader->iter);

    return value;
}

static int reader_boolean(struct reader* reader) {
    dbus_bool_t value = 0;

    if (!reader->ok ||
        dbus_message_iter_get_arg_type(&reader->iter) != DBUS_TYPE_BOOLEAN) {
        reader->ok = 0;

        return 0;
    }

    dbus_message_iter_get_basic(&reader->iter, &value);
    dbus_message_iter_next(&reader->iter);

    return value != 0;
}

static unsigned reader_strings(struct reader* reader, const char** values, unsigned max) {
    if (!reader->ok || dbus_message_iter_get_arg_type(&reader->iter) != DBUS_TYPE_ARRAY) {
        reader->ok = 0;

        return 0;
    }

    DBusMessageIter array;

    dbus_message_iter_recurse(&reader->iter, &array);

    unsigned count = 0;

    while (dbus_message_iter_get_arg_type(&array) == DBUS_TYPE_STRING) {
        if (count == max) {
            reader->ok = 0;

            return 0;
        }

        dbus_message_iter_get_basic(&array, &values[count]);
        ++count;
        dbus_message_iter_next(&array);
    }

    dbus_message_iter_next(&reader->iter);

    return count;
}

static DBusMessage* call(DBusConnection* connection, DBusMessage* message) {
    DBusError error;

    dbus_error_init(&error);

    DBusMessage* reply =
        dbus_connection_send_with_reply_and_block(connection, message, 25000, &error);

    if (reply == NULL && dbus_error_is_set(&error))
        dbus_error_free(&error);

    return reply;
}

/// The caller's uid, asked from the bus daemon: the message carries no
/// identity of its own.
static int caller_uid(DBusConnection* connection, DBusMessage* message, unsigned* uid) {
    const char* sender = dbus_message_get_sender(message);
    if (sender == NULL) {
        *uid = (unsigned) geteuid();

        return 0;
    }

    DBusMessage* request = dbus_message_new_method_call(
        DBUS_SERVICE_DBUS, DBUS_PATH_DBUS, DBUS_INTERFACE_DBUS, "GetConnectionUnixUser");
    if (request == NULL)
        return -1;

    dbus_message_append_args(request, DBUS_TYPE_STRING, &sender, DBUS_TYPE_INVALID);

    DBusMessage* reply = call(connection, request);

    dbus_message_unref(request);

    if (reply == NULL)
        return -1;

    dbus_uint32_t value = ~0u;

    const int ok =
        dbus_message_get_args(reply, NULL, DBUS_TYPE_UINT32, &value, DBUS_TYPE_INVALID);

    dbus_message_unref(reply);

    if (!ok)
        return -1;

    *uid = value;

    return 0;
}

/// Account changes are privileged: the caller must run as the same user the
/// broker runs as (root on a real system).
static int caller_allowed(DBusConnection* connection, DBusMessage* message) {
    unsigned uid = 0;

    return caller_uid(connection, message, &uid) == 0 && uid == (unsigned) geteuid();
}

static void send_empty(DBusConnection* connection, DBusMessage* message) {
    DBusMessage* reply = dbus_message_new_method_return(message);
    if (reply == NULL)
        return;

    dbus_connection_send(connection, reply, NULL);
    dbus_message_unref(reply);
}

static void send_ids(DBusConnection* connection, DBusMessage* message, unsigned uid,
                     unsigned gid) {
    DBusMessage* reply = dbus_message_new_method_return(message);
    if (reply == NULL)
        return;

    DBusMessageIter iter;

    dbus_message_iter_init_append(reply, &iter);

    dbus_uint32_t values[2] = {uid, gid};

    dbus_message_iter_append_basic(&iter, DBUS_TYPE_UINT32, &values[0]);
    dbus_message_iter_append_basic(&iter, DBUS_TYPE_UINT32, &values[1]);

    dbus_connection_send(connection, reply, NULL);
    dbus_message_unref(reply);
}

/// Management checks run without a session, so a module that asks the
/// application for input cannot be served: the account group is read-only.
static int refuse_conversation(void* context, const struct authd_message* messages,
                               size_t count, struct authd_response* responses) {
    (void) context;
    (void) messages;
    (void) count;
    (void) responses;

    return -1;
}

static DBusHandlerResult handle_message(DBusConnection* connection, DBusMessage* message,
                                        void* context) {
    struct bus_state* state = (struct bus_state*) context;

    if (dbus_message_get_type(message) != DBUS_MESSAGE_TYPE_METHOD_CALL)
        return DBUS_HANDLER_RESULT_NOT_YET_HANDLED;

    char error[128] = {0};

    if (dbus_message_is_method_call(message, interface_name, "Begin")) {
        const char* service = NULL;
        const char* user    = NULL;

        if (!dbus_message_get_args(message, NULL, DBUS_TYPE_STRING, &service,
                                   DBUS_TYPE_STRING, &user, DBUS_TYPE_INVALID)) {
            send_error(connection, message, "Begin expects service and user");

            return DBUS_HANDLER_RESULT_HANDLED;
        }

        struct authd_outcome outcome;

        const unsigned handle =
            authd_session_begin(&state->sessions, state->config, service, user, &outcome,
                                error, sizeof error);

        if (handle == 0)
            send_error(connection, message, error);
        else
            send_outcome(connection, message, handle, &outcome);

        return DBUS_HANDLER_RESULT_HANDLED;
    }

    if (dbus_message_is_method_call(message, interface_name, "Respond")) {
        DBusMessageIter iter;

        if (!dbus_message_iter_init(message, &iter) ||
            dbus_message_iter_get_arg_type(&iter) != DBUS_TYPE_UINT32) {
            send_error(connection, message, "Respond expects handle and answer");

            return DBUS_HANDLER_RESULT_HANDLED;
        }

        dbus_uint32_t handle = 0;

        dbus_message_iter_get_basic(&iter, &handle);
        dbus_message_iter_next(&iter);

        char answer[authd_session_answer_max] = {0};

        if (read_bytes(&iter, answer, sizeof answer) != 0) {
            send_error(connection, message, "Respond expects handle and answer");

            return DBUS_HANDLER_RESULT_HANDLED;
        }

        struct authd_outcome outcome;

        if (authd_session_respond(&state->sessions, state->config, handle, answer,
                                  &outcome, error, sizeof error) != 0)
            send_error(connection, message, error);
        else
            send_outcome(connection, message, 0, &outcome);

        return DBUS_HANDLER_RESULT_HANDLED;
    }

    if (dbus_message_is_method_call(message, interface_name, "End")) {
        dbus_uint32_t handle = 0;

        if (!dbus_message_get_args(message, NULL, DBUS_TYPE_UINT32, &handle,
                                   DBUS_TYPE_INVALID)) {
            send_error(connection, message, "End expects a handle");

            return DBUS_HANDLER_RESULT_HANDLED;
        }

        if (authd_session_end(&state->sessions, handle) != 0) {
            send_error(connection, message, "unknown session");

            return DBUS_HANDLER_RESULT_HANDLED;
        }

        DBusMessage* reply = dbus_message_new_method_return(message);
        if (reply != NULL) {
            dbus_connection_send(connection, reply, NULL);
            dbus_message_unref(reply);
        }

        return DBUS_HANDLER_RESULT_HANDLED;
    }

    if (dbus_message_is_method_call(message, interface_name, "Account")) {
        const char* service = NULL;
        const char* user    = NULL;

        if (!dbus_message_get_args(message, NULL, DBUS_TYPE_STRING, &service,
                                   DBUS_TYPE_STRING, &user, DBUS_TYPE_INVALID)) {
            send_error(connection, message, "Account expects service and user");

            return DBUS_HANDLER_RESULT_HANDLED;
        }

        if (user == NULL || user[0] == '\0') {
            send_error(connection, message, "Account expects a user");

            return DBUS_HANDLER_RESULT_HANDLED;
        }

        const struct authd_service* entry = authd_config_service(state->config, service);
        if (entry == NULL) {
            send_error(connection, message, "unknown service");

            return DBUS_HANDLER_RESULT_HANDLED;
        }

        struct authd_auth auth;

        memset(&auth, 0, sizeof auth);

        auth.config       = state->config;
        auth.service      = entry;
        auth.user         = user;
        auth.conversation = refuse_conversation;

        char error[authd_session_error_max] = {0};

        if (authd_run_group(&auth, authd_account, error, sizeof error) != 0 ||
            auth.needs_input) {
            if (error[0] == '\0')
                snprintf(error, sizeof error, "account: the stack asked for input");

            send_error(connection, message, error);
        }
        else {
            send_empty(connection, message);
        }

        return DBUS_HANDLER_RESULT_HANDLED;
    }

    if (dbus_message_is_method_call(message, interface_name, "CreateUser")) {
        if (!caller_allowed(connection, message)) {
            send_error(connection, message, "permission denied");

            return DBUS_HANDLER_RESULT_HANDLED;
        }

        struct reader reader = reader_open(message);

        const char* name = reader_string(&reader);

        const unsigned uid = reader_uint32(&reader);
        const unsigned gid = reader_uint32(&reader);

        const char* home  = reader_string(&reader);
        const char* shell = reader_string(&reader);
        const char* gecos = reader_string(&reader);
        const char* groups[16];

        const unsigned group_count = reader_strings(&reader, groups, 16);

        if (!reader.ok || name == NULL) {
            send_error(connection, message,
                       "CreateUser expects name, ids, home, shell, gecos, groups");

            return DBUS_HANDLER_RESULT_HANDLED;
        }

        struct authd_account_request request;

        memset(&request, 0, sizeof request);

        request.name        = name;
        request.uid         = uid;
        request.gid         = gid;
        request.home        = home;
        request.shell       = shell;
        request.gecos       = gecos;
        request.groups      = groups;
        request.group_count = group_count;

        unsigned assigned_uid = 0;
        unsigned assigned_gid = 0;

        if (authd_account_create(state->config, &request, &assigned_uid, &assigned_gid,
                                 error, sizeof error) != 0)
            send_error(connection, message, error);
        else
            send_ids(connection, message, assigned_uid, assigned_gid);

        return DBUS_HANDLER_RESULT_HANDLED;
    }

    if (dbus_message_is_method_call(message, interface_name, "ModifyUser")) {
        if (!caller_allowed(connection, message)) {
            send_error(connection, message, "permission denied");

            return DBUS_HANDLER_RESULT_HANDLED;
        }

        struct reader reader = reader_open(message);

        const char* name = reader_string(&reader);

        const unsigned uid = reader_uint32(&reader);
        const unsigned gid = reader_uint32(&reader);

        const char* home     = reader_string(&reader);
        const char* shell    = reader_string(&reader);
        const char* gecos    = reader_string(&reader);
        const char* new_name = reader_string(&reader);
        const char* groups[16];

        const unsigned group_count = reader_strings(&reader, groups, 16);
        const int      have_groups = reader_boolean(&reader);

        if (!reader.ok || name == NULL) {
            send_error(connection, message,
                       "ModifyUser expects name, ids, home, shell, gecos, new name, "
                       "groups, replace");

            return DBUS_HANDLER_RESULT_HANDLED;
        }

        struct authd_account_request request;

        memset(&request, 0, sizeof request);

        request.name        = name;
        request.uid         = uid;
        request.gid         = gid;
        request.home        = home;
        request.shell       = shell;
        request.gecos       = gecos;
        request.new_name    = new_name;
        request.groups      = groups;
        request.group_count = group_count;
        request.have_groups = have_groups;

        if (authd_account_modify(state->config, &request, error, sizeof error) != 0)
            send_error(connection, message, error);
        else
            send_empty(connection, message);

        return DBUS_HANDLER_RESULT_HANDLED;
    }

    if (dbus_message_is_method_call(message, interface_name, "DeleteUser")) {
        if (!caller_allowed(connection, message)) {
            send_error(connection, message, "permission denied");

            return DBUS_HANDLER_RESULT_HANDLED;
        }

        struct reader reader = reader_open(message);

        const char* name = reader_string(&reader);

        const int remove_home = reader_boolean(&reader);

        if (!reader.ok || name == NULL) {
            send_error(connection, message, "DeleteUser expects name and remove-home");

            return DBUS_HANDLER_RESULT_HANDLED;
        }

        struct authd_account_request request;

        memset(&request, 0, sizeof request);

        request.name        = name;
        request.remove_home = remove_home;

        if (authd_account_delete(state->config, &request, error, sizeof error) != 0)
            send_error(connection, message, error);
        else
            send_empty(connection, message);

        return DBUS_HANDLER_RESULT_HANDLED;
    }

    if (dbus_message_is_method_call(message, interface_name, "SetPassword")) {
        unsigned caller = 0;

        if (caller_uid(connection, message, &caller) != 0) {
            send_error(connection, message, "cannot resolve the caller");

            return DBUS_HANDLER_RESULT_HANDLED;
        }

        struct reader reader = reader_open(message);

        const char* user = reader_string(&reader);

        char old_password[authd_session_answer_max] = {0};
        char new_password[authd_session_answer_max] = {0};

        if (user == NULL ||
            read_bytes(&reader.iter, old_password, sizeof old_password) != 0 ||
            !dbus_message_iter_next(&reader.iter) ||
            read_bytes(&reader.iter, new_password, sizeof new_password) != 0) {
            send_error(connection, message,
                       "SetPassword expects user, old and new password");

            return DBUS_HANDLER_RESULT_HANDLED;
        }

        if (new_password[0] == '\0') {
            send_error(connection, message, "the new password is empty");

            return DBUS_HANDLER_RESULT_HANDLED;
        }

        if (caller != 0) {
            const struct passwd* account = getpwuid((uid_t) caller);

            if (account == NULL || strcmp(account->pw_name, user) != 0) {
                send_error(connection, message, "permission denied");

                return DBUS_HANDLER_RESULT_HANDLED;
            }

            if (authd_store_verify(state->config->credential_store, user, old_password) !=
                1) {
                send_error(connection, message, "authentication failed");

                return DBUS_HANDLER_RESULT_HANDLED;
            }
        }

        if (authd_store_set(state->config->credential_store, user, new_password, 0) != 0)
            send_error(connection, message, "cannot update the credential store");
        else
            send_empty(connection, message);

        return DBUS_HANDLER_RESULT_HANDLED;
    }

    return DBUS_HANDLER_RESULT_NOT_YET_HANDLED;
}

int authd_bus_run(const struct authd_config* config) {
    DBusError error;

    dbus_error_init(&error);

    DBusConnection* connection = dbus_bus_get(DBUS_BUS_SYSTEM, &error);
    if (connection == NULL) {
        fprintf(stderr, "authd: cannot connect to the system bus: %s\n",
                error.message != NULL ? error.message : "unknown error");
        dbus_error_free(&error);

        return 1;
    }

    dbus_connection_set_exit_on_disconnect(connection, 0);

    const int request =
        dbus_bus_request_name(connection, bus_name, DBUS_NAME_FLAG_DO_NOT_QUEUE, &error);
    if (request != DBUS_REQUEST_NAME_REPLY_PRIMARY_OWNER) {
        fprintf(stderr, "authd: cannot own %s: %s\n", bus_name,
                error.message != NULL ? error.message : "name is taken");
        dbus_error_free(&error);

        return 1;
    }

    struct bus_state state;

    memset(&state, 0, sizeof state);

    state.config = config;

    static const DBusObjectPathVTable table = {
        .message_function = handle_message,
    };

    if (!dbus_connection_register_object_path(connection, object_path, &table, &state))
        return 1;

    printf("authd: serving %s on %s\n", bus_name, object_path);
    fflush(stdout);

    while (dbus_connection_read_write_dispatch(connection, -1)) {
    }

    return 0;
}
