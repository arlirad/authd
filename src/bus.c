#include "bus.h"

#include "session.h"

#include <dbus/dbus.h>

#include <stdio.h>
#include <string.h>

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

static DBusHandlerResult handle_message(DBusConnection* connection,
                                        DBusMessage* message, void* context) {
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

        const unsigned handle = authd_session_begin(
            &state->sessions, state->config, service, user, &outcome, error, sizeof error);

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
