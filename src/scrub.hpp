#pragma once

#include "common.hpp"

namespace aether {

// The loader's own telltale strings: "aether", "executor" and the guard names.
// The words are kept obfuscated in scrub.cpp and XORed in place wherever they
// appear as whole literals in the loader's own image (the narrow form, and the
// wide UTF-16LE literal around a word), so a memory string scan of the loader
// does not find them; every use decodes them with `unscrub` / `unscrub_wide`.
std::size_t scrub_image();

// Returns `text` decoded when it is a scrubbed telltale word, else `text`.
std::string unscrub(std::string_view text);

// Returns `text` decoded when it is a scrubbed wide (UTF-16LE) literal
// containing a telltale word, else `text`.
std::wstring unscrub_wide(std::wstring_view text);

// How many narrow literals the scrubbing XORed (0 until scrub_image runs).
std::size_t scrubbed_count();

// How many wide (UTF-16LE) literals the scrubbing XORed (0 until scrub_image
// runs).
std::size_t scrubbed_wide_count();

}  // namespace aether
