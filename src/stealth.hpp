#pragma once

#include "common.hpp"

namespace aether::stealth {

// Seeds the loader's random number generator from the clock and the system
// entropy source, so polling and read timing aren't a fixed pattern.
void init();

// Returns a value in [low, high); used to jitter wait and read timing.
std::uint32_t random_between(std::uint32_t low, std::uint32_t high);

}  // namespace aether::stealth
