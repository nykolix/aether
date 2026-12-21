#include "markers.hpp"

#include "scan.hpp"
#include "scrub.hpp"

namespace aether {
namespace {

// The anti-tamper markers looked for in the client's module. They are
// placeholders like the signatures: fill them in from a disassembly of the client
// version being compared. `pattern` selects an AOB byte pattern instead of a
// plain string.
struct Marker {
    const char* text;
    bool pattern;
};

constexpr Marker kMarkers[] = {
    // Guard strings and check names.
    {"guard_page_check", false},
    {"tamper_check", false},
    {"hyperion", false},
    // Guard byte patterns.
    {"48 8B 05 ? ? ? ? 48 85 C0 75", true},
    {"CC CC CC CC 48 89 5C 24", true},
};

constexpr std::size_t kMarkerCount = sizeof(kMarkers) / sizeof(kMarkers[0]);

}  // namespace

void scan_markers(const Process& process, std::uintptr_t module_base, std::size_t module_size,
                  MarkerScan& out) {
    out = {};
    out.total = kMarkerCount;
    if (!process.valid() || module_base == 0 || module_size == 0) {
        out.detail = "the client's module is not known";
        return;
    }

    // The module has to be readable before a marker means anything: a scan that
    // cannot read it is unknown, not clear.
    std::uint8_t header[2] = {};
    if (!process.read(module_base, header, sizeof(header))) {
        out.detail = "the client's module could not be read";
        return;
    }
    out.known = true;

    for (const Marker& marker : kMarkers) {
        if (marker.text == nullptr) continue;
        Pattern pattern;
        if (marker.pattern) {
            if (!parse_pattern(marker.text, pattern)) continue;
        } else {
            // A string marker: its bytes, as a plain pattern without wildcards;
            // the literal may have been scrubbed in the loader's image.
            const std::string text = unscrub(marker.text);
            pattern.bytes.assign(text.begin(), text.end());
            pattern.wildcards.assign(text.size(), false);
        }
        const auto hits = find_pattern(process, module_base, module_size, pattern, 1);
        if (hits.empty()) continue;
        MarkerScan::Hit hit;
        hit.marker = marker.text;
        hit.rva = hits[0] - module_base;
        out.found.push_back(hit);
    }
}

std::string markers_summary(const MarkerScan& scan) {
    if (!scan.known) {
        const std::string why =
            scan.detail.empty() ? std::string("the client's module could not be scanned")
                                : scan.detail;
        return "unknown (" + why + ")";
    }

    std::string text =
        std::to_string(scan.found.size()) + " of " + std::to_string(scan.total) + " found";
    if (scan.found.empty()) return text + " (nothing matched)";

    text += ": ";
    for (std::size_t i = 0; i < scan.found.size(); ++i) {
        if (i > 0) text += "; ";
        char rva[40];
        std::snprintf(rva, sizeof(rva), " at rva 0x%llX",
                      static_cast<unsigned long long>(scan.found[i].rva));
        text += "\"" + scan.found[i].marker + "\"" + rva;
    }
    return text;
}

}  // namespace aether
