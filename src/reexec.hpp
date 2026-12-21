#pragma once

#include "common.hpp"

namespace aether {

// The executable file this process is actually running from (the path the
// loader was started as).
std::wstring running_file();

// True when a file name says what the loader is: it contains "aether" or
// "executor" in any case.
bool is_telltale_file_name(const std::wstring& name);

// When the loader's own file name contains a telltale word ("aether" or
// "executor"), copies its executable to a neutral Windows-looking name in the
// temp folder, starts that copy with the same arguments, and returns true (the
// original should exit); `report` says what was done. When the name is already
// neutral, returns false with `report` empty. When the copy or the start fails,
// returns false with `report` saying why, and the loader goes on from the
// original file.
bool reexec_neutral(std::string& report);

}  // namespace aether
