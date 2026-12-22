#pragma once

#include "common.hpp"

namespace aether {

// The console version (src/main.cpp): the full command-line interface (the
// flags, the dashboard and scripts from stdin). Returns the process exit code.
int cli_main(int argc, wchar_t** argv);

// The window app (src/app_main.cpp): Win32 controls only, no console window.
// Returns the process exit code.
int window_main(HINSTANCE instance, int show);

}  // namespace aether
