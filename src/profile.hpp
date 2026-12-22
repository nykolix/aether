#pragma once

#include "common.hpp"
#include "roblox.hpp"

namespace aether {

// The default profile file: the offsets found once by --discover, kept in the
// working directory. A neutral name; the legacy aether.offsets is still read
// when runtime.offsets does not exist.
inline constexpr const wchar_t* kDefaultProfile = L"runtime.offsets";
inline constexpr const wchar_t* kLegacyProfile = L"aether.offsets";

// Reads a profile file: plain text, an optional `version=<client version>` line
// and the offsets in the same form --offsets takes
// ("name=0x48,parent=0x50,children=0x58,class=0x18,datamodel=0x2F1A4C0", plus any
// of the property keys position, size, color, health, maxhealth when they were
// known), whitespace and newlines ignored. `version` comes back empty when the
// profile has no version line.
bool load_profile(const std::wstring& path, Offsets& out, std::string& version);

// Loads the profile to use when --profile was not given: runtime.offsets when
// it exists, else the legacy aether.offsets when that exists. `path` gets the
// file that was loaded and `legacy` is set when it was the legacy one. Returns
// false when neither exists or the one that exists could not be read.
bool load_default_profile(Offsets& out, std::string& version, std::wstring& path, bool& legacy);

// Writes the offsets (and the client version they were found for, as a
// `version=...` line) to a profile file in that same plain text form.
bool save_profile(const std::wstring& path, const Offsets& offsets, std::string_view version);

}  // namespace aether
