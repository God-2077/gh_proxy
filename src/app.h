#pragma once
#include "common.h"

namespace app {

using gh::Config;

// Executes the configured subcommand (run/install/uninstall/status/check).
// Returns a process exit code.
int Run(const Config& cfg, int argc, char** argv);

}  // namespace app
