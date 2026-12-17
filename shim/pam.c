#include "security/pam_appl.h"
#include <dbus/dbus.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char authd_bus_name[]  = "org.astia.Auth";
static const char authd_path[]      = "/org/astia/Auth";
static const char authd_interface[] = "org.astia.Auth";

enum { pam_env_max = 16 };

struct pam_handle {
    char                   service[64];
    char                   user[64];
    char                   tty[64];
    const struct pam_conv* conversation;
    int                    authenticated;
    char*                  environment[pam_env_max];
};

static int copy_text(char* destination, size_t capacity, const char* source) {
    const size_t length = strlen(source);

    if (length + 1 > capacity)
        return -1;

    memcpy(destination, source, length + 1);

    return 0;
}

int pam_start(const char* service_name, const char* user,
              const struct pam_conv* pam_conversation, pam_handle_t** pamh) {
    if (service_name == NULL || pamh == NULL)
        return PAM_SYSTEM_ERR;

    pam_handle_t* handle = (pam_handle_t*) calloc(1, sizeof *handle);
    if (handle == NULL)
        return PAM_BUF_ERR;

    if (copy_text(handle->service, sizeof handle->service, service_name) != 0 ||
        (user != NULL && copy_text(handle->user, sizeof handle->user, user) != 0)) {
        free(handle);

        return PAM_SYSTEM_ERR;
    }

    handle->conversation = pam_conversation;
    *pamh                = handle;

    return PAM_SUCCESS;
}

int pam_end(pam_handle_t* pamh, int pam_status) {
    (void) pam_status;

    if (pamh != NULL) {
        for (int index = 0; index < pam_env_max; ++index) {
            free(pamh->environment[index]);
        }
    }

    free(pamh);

    return PAM_SUCCESS;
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

static int parse_uint32(DBusMessageIter* iter, unsigned* value) {
    if (dbus_message_iter_get_arg_type(iter) != DBUS_TYPE_UINT32)
        return -1;

    dbus_uint32_t raw = 0;

    dbus_message_iter_get_basic(iter, &raw);

    *value = raw;

    return 0;
}

static int parse_int32(DBusMessageIter* iter, int* value) {
    if (dbus_message_iter_get_arg_type(iter) != DBUS_TYPE_INT32)
        return -1;

    dbus_int32_t raw = 0;

    dbus_message_iter_get_basic(iter, &raw);

    *value = raw;

    return 0;
}

static int begin(DBusConnection* connection, const char* service, const char* user,
                 unsigned* handle, char* challenge, size_t capacity, int* result) {
    DBusMessage* message = dbus_message_new_method_call(authd_bus_name, authd_path,
                                                        authd_interface, "Begin");
    if (message == NULL)
        return -1;

    dbus_message_append_args(message, DBUS_TYPE_STRING, &service, DBUS_TYPE_STRING, &user,
                             DBUS_TYPE_INVALID);

    DBusMessage* reply = call(connection, message);

    dbus_message_unref(message);

    if (reply == NULL)
        return -1;

    DBusMessageIter iter;

    int status = -1;

    if (dbus_message_iter_init(reply, &iter) == TRUE &&
        parse_uint32(&iter, handle) == 0 && dbus_message_iter_next(&iter) &&
        read_bytes(&iter, challenge, capacity) == 0 && dbus_message_iter_next(&iter) &&
        parse_int32(&iter, result) == 0)
        status = 0;

    dbus_message_unref(reply);

    return status;
}

static int respond(DBusConnection* connection, unsigned handle, const char* answer,
                   char* challenge, size_t capacity, int* result) {
    DBusMessage* message = dbus_message_new_method_call(authd_bus_name, authd_path,
                                                        authd_interface, "Respond");
    if (message == NULL)
        return -1;

    DBusMessageIter iter;

    dbus_message_iter_init_append(message, &iter);

    const dbus_uint32_t raw = handle;

    dbus_message_iter_append_basic(&iter, DBUS_TYPE_UINT32, &raw);
    append_bytes(&iter, answer);

    DBusMessage* reply = call(connection, message);

    dbus_message_unref(message);

    if (reply == NULL)
        return -1;

    int status = -1;

    if (dbus_message_iter_init(reply, &iter) == TRUE &&
        read_bytes(&iter, challenge, capacity) == 0 && dbus_message_iter_next(&iter) &&
        parse_int32(&iter, result) == 0)
        status = 0;

    dbus_message_unref(reply);

    return status;
}

static void end(DBusConnection* connection, unsigned handle) {
    DBusMessage* message =
        dbus_message_new_method_call(authd_bus_name, authd_path, authd_interface, "End");
    if (message == NULL)
        return;

    const dbus_uint32_t raw = handle;

    dbus_message_append_args(message, DBUS_TYPE_UINT32, &raw, DBUS_TYPE_INVALID);

    DBusMessage* reply = call(connection, message);

    dbus_message_unref(message);

    if (reply != NULL)
        dbus_message_unref(reply);
}

int pam_authenticate(pam_handle_t* pamh, int flags) {
    (void) flags;

    if (pamh == NULL || pamh->conversation == NULL)
        return PAM_SYSTEM_ERR;

    DBusError error;

    dbus_error_init(&error);

    DBusConnection* connection = dbus_bus_get(DBUS_BUS_SYSTEM, &error);
    if (connection == NULL) {
        dbus_error_free(&error);

        return PAM_AUTHINFO_UNAVAIL;
    }

    dbus_connection_set_exit_on_disconnect(connection, 0);

    unsigned handle         = 0;
    int      result         = 0;
    char     challenge[128] = {0};

    if (begin(connection, pamh->service, pamh->user, &handle, challenge, sizeof challenge,
              &result) != 0)
        return PAM_SERVICE_ERR;

    while (challenge[0] != '\0') {
        const struct pam_message  prompt      = {PAM_PROMPT_ECHO_OFF, challenge};
        const struct pam_message* messages[1] = {&prompt};
        struct pam_response*      responses   = NULL;

        const int conversation = pamh->conversation->conv(
            1, messages, &responses, pamh->conversation->appdata_ptr);

        if (conversation != PAM_SUCCESS || responses == NULL) {
            free(responses);
            end(connection, handle);

            return PAM_CONV_ERR;
        }

        const char* answer = responses[0].resp != NULL ? responses[0].resp : "";

        const int status =
            respond(connection, handle, answer, challenge, sizeof challenge, &result);

        free(responses[0].resp);
        free(responses);

        if (status != 0) {
            end(connection, handle);

            return PAM_SERVICE_ERR;
        }
    }

    end(connection, handle);

    if (result == 0) {
        pamh->authenticated = 1;

        return PAM_SUCCESS;
    }

    return result == -EACCES ? PAM_PERM_DENIED : PAM_AUTH_ERR;
}

int pam_setcred(pam_handle_t* pamh, int flags) {
    (void) pamh;
    (void) flags;

    return PAM_SUCCESS;
}

int pam_acct_mgmt(pam_handle_t* pamh, int flags) {
    (void) flags;

    if (pamh == NULL)
        return PAM_SYSTEM_ERR;

    DBusError error;

    dbus_error_init(&error);

    DBusConnection* connection = dbus_bus_get(DBUS_BUS_SYSTEM, &error);
    if (connection == NULL) {
        dbus_error_free(&error);

        return PAM_AUTHINFO_UNAVAIL;
    }

    dbus_connection_set_exit_on_disconnect(connection, 0);

    DBusMessage* message = dbus_message_new_method_call(authd_bus_name, authd_path,
                                                        authd_interface, "Account");
    if (message == NULL)
        return PAM_BUF_ERR;

    const char* service = pamh->service;
    const char* user    = pamh->user;

    dbus_message_append_args(message, DBUS_TYPE_STRING, &service, DBUS_TYPE_STRING, &user,
                             DBUS_TYPE_INVALID);

    DBusMessage* reply = call(connection, message);

    dbus_message_unref(message);

    if (reply == NULL)
        return PAM_AUTHINFO_UNAVAIL;

    const int denied = dbus_message_get_type(reply) == DBUS_MESSAGE_TYPE_ERROR;

    dbus_message_unref(reply);

    return denied ? PAM_AUTH_ERR : PAM_SUCCESS;
}

int pam_open_session(pam_handle_t* pamh, int flags) {
    (void) pamh;
    (void) flags;

    return PAM_SUCCESS;
}

int pam_close_session(pam_handle_t* pamh, int flags) {
    (void) pamh;
    (void) flags;

    return PAM_SUCCESS;
}

int pam_chauthtok(pam_handle_t* pamh, int flags) {
    (void) pamh;
    (void) flags;

    return PAM_SYSTEM_ERR;
}

int pam_get_item(const pam_handle_t* pamh, int item_type, const void** item) {
    if (pamh == NULL || item == NULL)
        return PAM_SYSTEM_ERR;

    switch (item_type) {
    case PAM_SERVICE:
        *item = pamh->service;

        return PAM_SUCCESS;
    case PAM_USER:
        *item = pamh->user;

        return PAM_SUCCESS;
    case PAM_TTY:
        *item = pamh->tty;

        return PAM_SUCCESS;
    case PAM_CONV:
        *item = pamh->conversation;

        return PAM_SUCCESS;
    default:
        return PAM_BAD_ITEM;
    }
}

int pam_set_item(pam_handle_t* pamh, int item_type, const void* item) {
    if (pamh == NULL)
        return PAM_SYSTEM_ERR;

    switch (item_type) {
    case PAM_USER:
        return item != NULL && copy_text(pamh->user, sizeof pamh->user, item) == 0
                   ? PAM_SUCCESS
                   : PAM_SYSTEM_ERR;
    case PAM_TTY:
        return item != NULL && copy_text(pamh->tty, sizeof pamh->tty, item) == 0
                   ? PAM_SUCCESS
                   : PAM_SYSTEM_ERR;
    case PAM_CONV:
        pamh->conversation = item;

        return PAM_SUCCESS;
    case PAM_SERVICE:
        return item != NULL && copy_text(pamh->service, sizeof pamh->service, item) == 0
                   ? PAM_SUCCESS
                   : PAM_SYSTEM_ERR;
    default:
        // Callers (sshd) set items this shim does not track; accepting them
        // keeps the PAM setup from failing on bookkeeping it never reads.
        return PAM_SUCCESS;
    }
}

int pam_get_user(pam_handle_t* pamh, const char** user, const char* prompt) {
    (void) prompt;

    if (pamh == NULL || user == NULL)
        return PAM_SYSTEM_ERR;

    if (pamh->user[0] == '\0')
        return PAM_USER_UNKNOWN;

    *user = pamh->user;

    return PAM_SUCCESS;
}

const char* pam_strerror(pam_handle_t* pamh, int pam_status) {
    (void) pamh;

    switch (pam_status) {
    case PAM_SUCCESS:
        return "Success";
    case PAM_AUTH_ERR:
        return "Authentication failure";
    case PAM_PERM_DENIED:
        return "Permission denied";
    case PAM_USER_UNKNOWN:
        return "Unknown user";
    case PAM_CONV_ERR:
        return "Conversation error";
    case PAM_AUTHINFO_UNAVAIL:
        return "Authentication service unavailable";
    case PAM_SERVICE_ERR:
        return "Service error";
    case PAM_BAD_ITEM:
        return "Unknown item";
    case PAM_ACCT_EXPIRED:
        return "Account expired";
    default:
        return "Unknown error";
    }
}

int pam_putenv(pam_handle_t* pamh, const char* name_value) {
    if (pamh == NULL || name_value == NULL)
        return PAM_SYSTEM_ERR;

    const char* equals = strchr(name_value, '=');

    const size_t name_length =
        equals != NULL ? (size_t) (equals - name_value) : strlen(name_value);
    int free_index = -1;

    for (int index = 0; index < pam_env_max; ++index) {
        char* entry = pamh->environment[index];
        if (entry == NULL) {
            if (free_index < 0)
                free_index = index;

            continue;
        }

        if (strncmp(entry, name_value, name_length) == 0 && entry[name_length] == '=') {
            free(entry);

            pamh->environment[index] = NULL;
            free_index               = index;

            if (equals == NULL)
                return PAM_SUCCESS;
        }
    }

    if (equals == NULL)
        return PAM_SUCCESS;

    if (free_index < 0)
        return PAM_BUF_ERR;

    const size_t length = strlen(name_value) + 1;

    char* copy = (char*) malloc(length);

    if (copy == NULL)
        return PAM_BUF_ERR;

    memcpy(copy, name_value, length);

    pamh->environment[free_index] = copy;

    return PAM_SUCCESS;
}

char** pam_getenvlist(pam_handle_t* pamh) {
    if (pamh == NULL)
        return NULL;

    size_t count = 0;

    for (int index = 0; index < pam_env_max; ++index) {
        if (pamh->environment[index] != NULL)
            ++count;
    }

    char** list = (char**) calloc(count + 1, sizeof *list);
    if (list == NULL)
        return NULL;

    size_t used = 0;

    for (int index = 0; index < pam_env_max; ++index) {
        const char* entry = pamh->environment[index];
        if (entry == NULL)
            continue;

        const size_t length = strlen(entry) + 1;

        list[used] = (char*) malloc(length);

        if (list[used] == NULL) {
            for (size_t done = 0; done < used; ++done) {
                free(list[done]);
            }

            free(list);

            return NULL;
        }

        memcpy(list[used], entry, length);
        ++used;
    }

    return list;
}
