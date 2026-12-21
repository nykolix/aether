#pragma once

#include "common.hpp"

namespace aether {

// The loader's own telltale strings: "aether", "executor" and the guard names.
// The words are kept obfuscated in scrub.cpp and XORed in place wherever they
// appear as whole literals in the loader's own image, so a memory string scan of
// the loader does not find them; every use decodes them with `unscrub`.
std::size_t scrub_image();

// Returns `text` decoded when it is a scrubbed telltale word, else `text`.
std::string unscrub(std::string_view text);

// How many literals the scrubbing XORed (0 until scrub_image runs).
std::size_t scrubbed_count();

}  // namespace aether
