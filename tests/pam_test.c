#include <security/pam_appl.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char* answer = "secret";

static char* duplicate(const char* text) {
    const size_t length = strlen(text) + 1;

    char* copy = malloc(length);

    if (copy != NULL)
        memcpy(copy, text, length);

    return copy;
}

static int conversation(int count, const struct pam_message** messages,
                        struct pam_response** responses, void* data) {
    (void) data;

    struct pam_response* reply = calloc((size_t) count, sizeof *reply);
    if (reply == NULL)
        return PAM_BUF_ERR;

    for (int index = 0; index < count; ++index) {
        if (messages[index]->msg_style == PAM_PROMPT_ECHO_OFF ||
            messages[index]->msg_style == PAM_PROMPT_ECHO_ON) {
            reply[index].resp = duplicate(answer);

            if (reply[index].resp == NULL) {
                for (int done = 0; done < index; ++done) {
                    free(reply[done].resp);
                }

                free(reply);

                return PAM_BUF_ERR;
            }
        }
        else {
            printf("pam: %s\n", messages[index]->msg);
        }
    }

    *responses = reply;

    return PAM_SUCCESS;
}

int main(int argc, char** argv) {
    const char* user = argc > 1 ? argv[1] : "alice";

    if (argc > 2)
        answer = argv[2];

    struct pam_conv conversation_value = {conversation, NULL};
    pam_handle_t*   handle             = NULL;

    int status = pam_start("test", user, &conversation_value, &handle);
    if (status != PAM_SUCCESS) {
        printf("pam_test: start %d\n", status);

        return 1;
    }

    status = pam_authenticate(handle, 0);

    printf("pam_test: authenticate %d (%s)\n", status, pam_strerror(handle, status));

    const int account = pam_acct_mgmt(handle, 0);

    printf("pam_test: account %d\n", account);

    pam_end(handle, status);

    return status == PAM_SUCCESS && account == PAM_SUCCESS ? 0 : 1;
}
