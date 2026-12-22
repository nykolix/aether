#pragma once

#include "common.hpp"
#include "self_check.hpp"

namespace aether {

// The loader-side observations the --audit checklist shows next to the
// session's own: the mapped executor image and its thread, the patched check
// sites, the profile file that was loaded and the page protection changes.
// They are sampled before the payload is removed, because the image, the thread
// and the patched sites are gone after remove().
struct AuditFacts {
    // The mapped executor image (image_base 0: no image was mapped).
    std::string image_path;
    std::uintptr_t image_base = 0;
    std::uintptr_t image_size = 0;
    std::size_t executable_pages = 0;   // private executable pages the code sections got
    bool headers_zeroed = false;        // the PE header (first page) was zeroed
    std::string headers_zero_error;     // why it was not zeroed
    // The executor's thread (thread_start 0: no thread was started).
    std::uintptr_t thread_start = 0;
    bool thread_in_module = false;      // the start address is inside the client's module
    std::string thread_module;          // that module's name
    std::string thread_name;            // the neutral name the thread set (empty: not set)
    // The anti-tamper's integrity check sites.
    bool integrity_scanned = false;     // false: the check sites could not be scanned
    std::string integrity_detail;       // why the scan could not run
    std::size_t integrity_sites_found = 0;
    std::size_t integrity_sites_patched = 0;
    std::uint64_t integrity_reapplied = 0;
    std::size_t integrity_holding = 0;  // how many still held the bypass at the end
    // The offsets profile file that was loaded (profile_loaded false: none).
    bool profile_loaded = false;
    std::string profile_path;
    bool profile_legacy = false;        // the legacy aether.offsets was loaded
};

// Prints the --audit checklist to the console and, when a report file is open,
// to it as well: one line per known detection point with what was observed
// (open handles to the client, the mapped image's private executable pages and
// its PE header, the patched check sites and page protection changes, telltale
// strings in the loader's image, file and heap, the executor thread's start
// address and name, the temp copy, the profile file on disk, and the driver's
// device and service). Each line says clear, visible or unknown (...), and a
// check that could not run is never reported as clear.
void print_audit(const AuditFacts& facts, const HandleCheck& handles,
                 const SelfCheck& self_check, bool driver_active,
                 std::string_view driver_fallback);

}  // namespace aether
