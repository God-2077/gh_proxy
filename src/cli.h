#pragma once
#include "common.h"

namespace cli {

using gh::Config;

// Parses argv (argv[0] is the program name). On failure returns false with a
// message in *err. Accepts --help/--version by setting subcommand.
bool Parse(int argc, char** argv, Config* cfg, std::string* err);
void PrintHelp();

}  // namespace cli
