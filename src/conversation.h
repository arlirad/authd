#pragma once

#include <stddef.h>

/// One message a module hands to the application.
enum authd_message_type {
    authd_prompt_echo_off,
    authd_prompt_echo_on,
    authd_info,
    authd_error_message,
};

struct authd_message {
    enum authd_message_type type;
    const char*             text;
};

/// The application-owned buffer for one message answer.
struct authd_response {
    char*  text;
    size_t capacity;
};

/// Renders the messages and fills one response per message.  Returns 0 when
/// every answer was provided, -1 otherwise.  The callback stays in the
/// application: the broker never touches the terminal.
typedef int (*authd_conversation)(void* context, const struct authd_message* messages,
                                  size_t count, struct authd_response* responses);
