#pragma once

#include "common.hpp"
#include "process.hpp"

namespace aether {

struct Pattern {
    std::vector<std::uint8_t> bytes;
    std::vector<bool> wildcards;

    std::size_t size() const { return bytes.size(); }

    bool matches(const std::uint8_t* data) const {
        for (std::size_t i = 0; i < bytes.size(); ++i) {
            if (!wildcards[i] && data[i] != bytes[i]) return false;
        }
        return true;
    }
};

// Parses a pattern such as "48 8B 05 ? ? ? ?" ("?" and "??" are wildcards).
bool parse_pattern(std::string_view text, Pattern& out);

// Finds `pattern` inside [start, start + size) of another process. Each region is
// queried first with NtQueryVirtualMemory: free, reserved, guard and no-access
// regions are skipped by their size instead of being read, and a match has to sit
// inside one readable region.
std::vector<std::uintptr_t> find_pattern(const Process& process, std::uintptr_t start,
                                         std::size_t size, const Pattern& pattern,
                                         std::size_t max_results = 1);

}  // namespace aether
