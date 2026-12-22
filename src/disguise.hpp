#pragma once

#include "common.hpp"

namespace aether {

// Disguises the loader so a process or window scan does not see "aether": sets
// the console and window titles to a neutral Windows-looking name, and rewrites
// this process's own PEB image path, command line and its module entry in the
// PEB loader list (BaseDllName and FullDllName) to that name too. Returns
// what was applied ("none" when nothing could be).
std::string apply_disguise();

}  // namespace aether
