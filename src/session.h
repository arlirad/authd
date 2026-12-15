#pragma once

#include "config.h"

enum {
    authd_session_max           = 8,
    authd_session_answers_max   = 8,
    authd_session_answer_max    = 128,
    authd_session_challenge_max = 128,
    authd_session_error_max     = 128,
};

/// The visible state of one Begin/Respond exchange.
struct authd_outcome {
    int  pending;
    int  result;
    char challenge[authd_session_challenge_max];
};

struct authd_session {
    int      used;
    char     service[authd_name_max];
    char     user[authd_name_max];
    char     answers[authd_session_answers_max][authd_session_answer_max];
    unsigned answer_count;
    unsigned answer_index;
    char     challenge[authd_session_challenge_max];
    char     error[authd_session_error_max];
};

struct authd_sessions {
    struct authd_session entries[authd_session_max];
};

/// Starts a session and runs the stack once.  Returns the handle (>= 1) or 0
/// on an unknown service or a full table, with `error` filled in.
unsigned authd_session_begin(struct authd_sessions*     sessions,
                             const struct authd_config* config, const char* service,
                             const char* user, struct authd_outcome* outcome, char* error,
                             size_t error_size);

/// Records one answer and re-runs the stack.  Returns 0 on success, -1 for an
/// unknown handle or a full answer list.
int authd_session_respond(struct authd_sessions*     sessions,
                          const struct authd_config* config, unsigned handle,
                          const char* answer, struct authd_outcome* outcome, char* error,
                          size_t error_size);

/// Drops the session.  Returns 0 when it existed.
int authd_session_end(struct authd_sessions* sessions, unsigned handle);
