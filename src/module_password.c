#include "module.h"
#include "store.h"

#include <string.h>

enum { authd_password_max = 128 };

static enum authd_result password_auth(struct authd_auth*       auth,
                                       const struct authd_rule* rule) {
    (void) rule;

    if (auth == NULL || auth->conversation == NULL || auth->config == NULL)
        return authd_error;

    char password[authd_password_max] = {0};

    const struct authd_message message  = {authd_prompt_echo_off, "Password:"};
    struct authd_response      response = {password, sizeof password};

    if (auth->conversation(auth->conversation_context, &message, 1, &response) != 0) {
        memset(password, 0, sizeof password);

        return authd_error;
    }

    const int status =
        authd_store_verify(auth->config->credential_store, auth->user, password);

    memset(password, 0, sizeof password);

    if (status < 0)
        return authd_error;

    return status > 0 ? authd_ok : authd_denied;
}

const struct authd_module authd_password_module = {"password", password_auth, NULL};
