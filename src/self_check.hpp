#pragma once

#include "common.hpp"

namespace aether {

// What an anti-cheat-like scan of the loader's own process would see: its window
// title, PEB image path and command line, module names, RWX pages, and the
// telltale strings a YARA-style scan would match in its image, its executable
// file on disk and its heap (the narrow text and its wide UTF-16LE form).
struct SelfCheck {
    struct StringHit {
        std::string word;
        std::string where;        // "image", "file" or "heap"
        std::uintptr_t offset = 0;  // RVA in the image, file offset, or heap address
        bool wide = false;          // found as the wide (UTF-16LE) form of the word
    };

    bool known = false;  // false: the check could not run
    std::string detail;  // why it is unknown

    std::wstring title;
    std::wstring image_path;
    std::wstring command_line;
    std::wstring running_file;  // the file the loader is actually running from
    std::size_t module_count = 0;
    std::vector<std::wstring> telltale_modules;
    std::vector<std::uintptr_t> rwx_pages;
    std::vector<StringHit> string_hits;

    bool file_scanned = false;  // false: the executable file could not be read
    std::string file_detail;
    bool heap_scanned = false;  // false: the heap could not be walked
    std::string heap_detail;
};

// Runs the self-check on the loader itself and fills `out`.
void run_self_check(SelfCheck& out);

// One line for the --stealth report: what a scan would see, or "unknown (...)"
// when the check could not run.
std::string self_check_summary(const SelfCheck& check);

// What a handle-enumeration scan of the system would see: every handle to the
// client process that Aether's own pid holds, with its granted rights and
// whether it is open between bursts.
struct HandleCheck {
    struct ClientHandle {
        std::uintptr_t handle = 0;
        std::uint32_t access = 0;
        bool open_between_bursts = false;
    };

    bool known = false;  // false: the enumeration could not run
    std::string detail;  // why it is unknown
    bool between_bursts = false;

    std::size_t own_handles = 0;      // handles Aether's pid holds in the system
    std::size_t handles_checked = 0;  // of those, the process handles queried
    std::vector<ClientHandle> client_handles;
};

// Enumerates the system's handles (NtQuerySystemInformation,
// ExtendedHandleInformation, falling back to SystemHandleInformation), keeps
// the ones Aether's own pid owns and queries each with
// NtQueryInformationProcess (ProcessBasicInformation) for the client pid.
// `between_bursts` is whether the session's handle is closed at this point.
void run_handle_check(std::uint32_t target_pid, bool between_bursts, HandleCheck& out);

// One line for the --stealth report: what a handle scan would see, or
// "unknown (...)" when the enumeration could not run.
std::string handle_check_summary(const HandleCheck& check);

}  // namespace aether
