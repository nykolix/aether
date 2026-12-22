#include "profile.hpp"

#include <filesystem>
#include <fstream>
#include <iterator>

#include "scrub.hpp"

namespace aether {
namespace {

std::string format_offsets(const Offsets& offsets) {
    char buffer[256];
    std::snprintf(buffer, sizeof(buffer),
                  "name=0x%llX,parent=0x%llX,children=0x%llX,class=0x%llX,datamodel=0x%llX",
                  static_cast<unsigned long long>(offsets.name),
                  static_cast<unsigned long long>(offsets.parent),
                  static_cast<unsigned long long>(offsets.children),
                  static_cast<unsigned long long>(offsets.class_name),
                  static_cast<unsigned long long>(offsets.datamodel_global));
    std::string text = buffer;
    // Property offsets are written when they are known.
    auto add = [&](const char* key, std::ptrdiff_t value) {
        if (value < 0) return;
        char part[48];
        std::snprintf(part, sizeof(part), ",%s=0x%llX", key,
                      static_cast<unsigned long long>(value));
        text += part;
    };
    add("position", offsets.position);
    add("size", offsets.size);
    add("color", offsets.color);
    add("health", offsets.health);
    add("maxhealth", offsets.max_health);
    add("walkspeed", offsets.walkspeed);
    add("anchored", offsets.anchored);
    add("jumppower", offsets.jump_power);
    add("jump", offsets.jump);
    // Method RVAs are written when they are known (0 = unknown).
    auto add_rva = [&](const char* key, std::uintptr_t value) {
        if (value == 0) return;
        char part[48];
        std::snprintf(part, sizeof(part), ",%s=0x%llX", key,
                      static_cast<unsigned long long>(value));
        text += part;
    };
    add_rva("destroy", offsets.destroy);
    add_rva("take_damage", offsets.take_damage);
    return text;
}

}  // namespace

bool load_profile(const std::wstring& path, Offsets& out, std::string& version) {
    out = {};
    version.clear();
    if (path.empty()) return false;
    std::ifstream stream(std::filesystem::path(path), std::ios::binary);
    if (!stream) return false;
    const std::string contents((std::istreambuf_iterator<char>(stream)),
                               std::istreambuf_iterator<char>());

    // Line by line: a `version=<client version>` line is kept apart, and the
    // rest is the offsets in the --offsets form (whitespace ignored).
    std::string text;
    std::string line;
    auto finish_line = [&]() {
        std::string trimmed;
        for (const char c : line) {
            if (c == ' ' || c == '\t' || c == '\r') continue;
            trimmed += c;
        }
        if (trimmed.empty()) return;
        if (trimmed.compare(0, 8, "version=") == 0) version = trimmed.substr(8);
        else text += trimmed;
    };
    for (const char c : contents) {
        if (c == '\n') {
            finish_line();
            line.clear();
        } else {
            line += c;
        }
    }
    finish_line();
    if (text.empty()) return false;
    return parse_offsets(text, out);
}

bool load_default_profile(Offsets& out, std::string& version, std::wstring& path, bool& legacy) {
    out = {};
    version.clear();
    path.clear();
    legacy = false;
    // runtime.offsets when it exists; the legacy aether.offsets only when
    // runtime.offsets does not exist.
    std::error_code error;
    if (std::filesystem::exists(std::filesystem::path(kDefaultProfile), error) && !error) {
        path = kDefaultProfile;
        return load_profile(kDefaultProfile, out, version);
    }
    error.clear();
    // The legacy name is a scrubbed wide literal (see scrub.cpp).
    const std::wstring legacy_name = unscrub_wide(kLegacyProfile);
    if (std::filesystem::exists(std::filesystem::path(legacy_name), error) && !error) {
        if (load_profile(legacy_name, out, version)) {
            legacy = true;
            path = legacy_name;
            return true;
        }
    }
    return false;
}

bool save_profile(const std::wstring& path, const Offsets& offsets, std::string_view version) {
    if (path.empty() || !offsets.complete()) return false;
    std::ofstream stream(std::filesystem::path(path), std::ios::binary | std::ios::trunc);
    if (!stream) return false;
    // The client version the offsets were found for, beside the offsets.
    if (!version.empty()) stream << "version=" << version << "\n";
    stream << format_offsets(offsets) << "\n";
    return stream.good();
}

}  // namespace aether
