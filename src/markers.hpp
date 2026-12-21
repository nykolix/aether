#pragma once

#include "common.hpp"
#include "process.hpp"

namespace aether {

// What the anti-tamper marker scan found in the client's module.
struct MarkerScan {
    struct Hit {
        std::string marker;      // the marker as written in the list
        std::uintptr_t rva = 0;  // where the module holds it
    };

    bool known = false;  // false: the module could not be scanned (not "clear")
    std::string detail;  // why it is unknown
    std::vector<Hit> found;
    std::size_t total = 0;
};

// Scans the client's module for the markers the anti-tamper checks leave behind:
// placeholder guard strings, check names and byte patterns, so a new client
// version can be compared with the previous one.
void scan_markers(const Process& process, std::uintptr_t module_base, std::size_t module_size,
                  MarkerScan& out);

// One line for the --stealth report: what was found, or "unknown (...)" when the
// module could not be scanned.
std::string markers_summary(const MarkerScan& scan);

}  // namespace aether
