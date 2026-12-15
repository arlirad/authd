#pragma once

#include "config.h"

/// Serves org.astia.Auth on the system bus until the connection drops.
/// Returns 0 when the bus loop ends cleanly, 1 when the bus cannot be
/// reached or the name cannot be owned.
int authd_bus_run(const struct authd_config* config);
