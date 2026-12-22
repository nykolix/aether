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
// original should exit); `report` says what was done. A name that already
// exists is a stale copy from an earlier run: it is deleted and copied over
// (a copy that is still running refuses the delete and the next name is
// tried), and `report` says whether a stale copy was replaced. When the name
// is already neutral, returns false with `report` empty. When the copy or the
// start fails, returns false with `report` saying why, and the loader goes on
// from the original file.
bool reexec_neutral(std::string& report);

// When this process is running from one of the neutral-named copies in the
// temp folder, deletes the other `RuntimeBroker<N>.exe` copies left in the
// temp folder by earlier runs (not the file this process is running from; a
// copy that is still running refuses DeleteFileW and is skipped), so old copies
// do not pile up there for a folder scan to find. Returns how many were
// removed; `report` says how many (empty when this process is not running
// from a neutral-named copy in the temp folder), and a failed delete is logged.
std::size_t remove_stale_copies(std::string& report);

}  // namespace aether
