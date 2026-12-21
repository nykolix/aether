#include "stealth.hpp"

#include <chrono>
#include <intrin.h>
#include <random>

namespace aether::stealth {
namespace {

std::mt19937& engine() {
    static std::mt19937 generator([] {
        // Seeded from the clock, the cycle counter and a stack address, so no
        // Win32 randomness API is called on the loader path.
        const auto clock = std::chrono::steady_clock::now().time_since_epoch().count();
        int local = 0;
        const std::uint64_t cycles = __rdtsc();
        const std::uint64_t address = reinterpret_cast<std::uintptr_t>(&local);
        const std::uint64_t seed = static_cast<std::uint64_t>(clock) ^ cycles ^ (address << 7);
        return static_cast<std::uint32_t>(seed ^ (seed >> 32));
    }());
    return generator;
}

}  // namespace

void init() {
    (void)engine();
}

std::uint32_t random_between(std::uint32_t low, std::uint32_t high) {
    if (high <= low) return low;
    std::uniform_int_distribution<std::uint32_t> distribution(low, high - 1);
    return distribution(engine());
}

}  // namespace aether::stealth
