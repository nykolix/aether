#include "scan.hpp"

namespace aether {
namespace {

int hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

}  // namespace

bool parse_pattern(std::string_view text, Pattern& out) {
    out = {};
    std::size_t index = 0;
    while (index < text.size()) {
        while (index < text.size() && (text[index] == ' ' || text[index] == '\t')) ++index;
        if (index >= text.size()) break;
        if (text[index] == '?') {
            ++index;
            if (index < text.size() && text[index] == '?') ++index;
            out.bytes.push_back(0);
            out.wildcards.push_back(true);
            continue;
        }
        const int high = hex_digit(text[index]);
        if (high < 0 || index + 1 >= text.size()) return false;
        const int low = hex_digit(text[index + 1]);
        if (low < 0) return false;
        out.bytes.push_back(static_cast<std::uint8_t>((high << 4) | low));
        out.wildcards.push_back(false);
        index += 2;
    }
    return !out.bytes.empty();
}

std::vector<std::uintptr_t> find_pattern(const Process& process, std::uintptr_t start,
                                         std::size_t size, const Pattern& pattern,
                                         std::size_t max_results) {
    std::vector<std::uintptr_t> results;
    if (!process.valid() || pattern.bytes.empty() || size < pattern.size()) return results;

    constexpr std::size_t kChunk = 1u << 20;
    std::vector<std::uint8_t> buffer(kChunk);
    const std::uintptr_t end = start + size;
    const std::size_t overlap = pattern.size() - 1;

    std::uintptr_t address = start;
    while (address + pattern.size() <= end && results.size() < max_results) {
        Region region;
        if (!process.region(address, region)) {
            address += 0x1000;  // the region query failed: step a page
            continue;
        }
        if (!region.readable) {
            // Free, reserved, guard and no-access regions are skipped by their
            // size: they are never read and never retried.
            address = region.base + region.size;
            continue;
        }

        const std::uintptr_t region_end = (std::min)(region.base + region.size, end);
        std::uintptr_t cursor = address;
        while (cursor + pattern.size() <= region_end && results.size() < max_results) {
            const std::size_t want = static_cast<std::size_t>(
                (std::min)(static_cast<std::uintptr_t>(kChunk), region_end - cursor));
            if (want < pattern.size()) break;
            // The region was checked readable, so this read covers committed,
            // accessible pages only.
            if (!process.read(cursor, buffer.data(), want)) break;
            for (std::size_t i = 0; i + pattern.size() <= want; ++i) {
                if (pattern.matches(buffer.data() + i)) {
                    results.push_back(cursor + i);
                    if (results.size() >= max_results) break;
                }
            }
            if (results.size() >= max_results) break;
            const std::size_t step = want > overlap ? want - overlap : want;
            cursor += step;
        }
        address = region.base + region.size;
    }
    return results;
}

}  // namespace aether
