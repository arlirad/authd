#include "session.h"

#include "module.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

struct run_context {
    struct authd_session* session;
    struct authd_auth*    auth;
};

/// Conversation over a session: answers recorded by earlier calls are
/// replayed, and the first question without an answer stops the run with the
/// challenge instead of failing the module.
static int session_conversation(void* context, const struct authd_message* messages,
                                size_t count, struct authd_response* responses) {
    struct run_context* run = (struct run_context*) context;

    for (size_t index = 0; index < count; ++index) {
        if (messages[index].type == authd_info ||
            messages[index].type == authd_error_message)
            continue;

        if (run->session->answer_index == run->session->answer_count) {
            snprintf(run->session->challenge, sizeof run->session->challenge, "%s",
                     messages[index].text);
            run->auth->needs_input = 1;

            return -1;
        }

        snprintf(responses[index].text, responses[index].capacity, "%s",
                 run->session->answers[run->session->answer_index++]);
    }

    return 0;
}

static int run(const struct authd_config* config, struct authd_session* session,
               struct authd_outcome* outcome) {
    memset(outcome, 0, sizeof *outcome);

    const struct authd_service* service = authd_config_service(config, session->service);

    if (service == NULL) {
        snprintf(session->error, sizeof session->error, "unknown service %s",
                 session->service);
        outcome->result = -EINVAL;

        return 0;
    }

    struct authd_auth auth;

    memset(&auth, 0, sizeof auth);

    auth.config               = config;
    auth.service              = service;
    auth.user                 = session->user;
    auth.conversation         = session_conversation;
    auth.conversation_context = NULL;

    struct run_context context = {session, &auth};

    auth.conversation_context = &context;
    session->answer_index     = 0;
    session->challenge[0]     = '\0';
    session->error[0]         = '\0';

    const int status = authd_authenticate(&auth, session->error, sizeof session->error);

    if (status == 1) {
        outcome->pending = 1;
        snprintf(outcome->challenge, sizeof outcome->challenge, "%s",
                 session->challenge);

        return 0;
    }

    outcome->result = status == 0 ? 0 : -EPERM;

    return 0;
}

static struct authd_session* find(struct authd_sessions* sessions, unsigned handle) {
    if (handle == 0 || handle > authd_session_max)
        return NULL;

    struct authd_session* session = &sessions->entries[handle - 1];

    return session->used ? session : NULL;
}

unsigned authd_session_begin(struct authd_sessions*     sessions,
                             const struct authd_config* config, const char* service,
                             const char* user, struct authd_outcome* outcome,
                             char* error, size_t error_size) {
    if (sessions == NULL || config == NULL || service == NULL || user == NULL ||
        outcome == NULL)
        return 0;

    if (authd_config_service(config, service) == NULL) {
        snprintf(error, error_size, "unknown service %s", service);

        return 0;
    }

    for (unsigned index = 0; index < authd_session_max; ++index) {
        struct authd_session* session = &sessions->entries[index];

        if (session->used)
            continue;

        memset(session, 0, sizeof *session);

        session->used = 1;
        snprintf(session->service, sizeof session->service, "%s", service);
        snprintf(session->user, sizeof session->user, "%s", user);

        (void) run(config, session, outcome);

        return index + 1;
    }

    snprintf(error, error_size, "too many sessions");

    return 0;
}

int authd_session_respond(struct authd_sessions*     sessions,
                          const struct authd_config* config, unsigned handle,
                          const char* answer, struct authd_outcome* outcome,
                          char* error, size_t error_size) {
    struct authd_session* session = find(sessions, handle);

    if (session == NULL) {
        snprintf(error, error_size, "unknown session");

        return -1;
    }

    if (answer == NULL ||
        session->answer_count == authd_session_answers_max ||
        strlen(answer) >= authd_session_answer_max) {
        snprintf(error, error_size, "bad answer");

        return -1;
    }

    snprintf(session->answers[session->answer_count], authd_session_answer_max, "%s",
             answer);
    ++session->answer_count;

    return run(config, session, outcome);
}

int authd_session_end(struct authd_sessions* sessions, unsigned handle) {
    struct authd_session* session = find(sessions, handle);

    if (session == NULL)
        return -1;

    memset(session, 0, sizeof *session);

    return 0;
}
