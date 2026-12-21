#pragma once

#include "common.hpp"

namespace aether {

// The payload mapped into the client when the injection gate is clear: the Luau
// host's small position-independent image. One page: the entry code at 0, the
// host block at kBlockOffset. The entry stores kReadyMagic in `ready`, spins on
// `stop`, and then ends its thread with NtTerminateThread (whose syscall number
// is carried in the host block).
struct PayloadImage {
    static constexpr std::size_t kPageSize = 0x1000;
    static constexpr std::size_t kBlockOffset = 0x80;
    static constexpr std::size_t kReadyOffset = kBlockOffset + 0x00;
    static constexpr std::size_t kStopOffset = kBlockOffset + 0x04;
    static constexpr std::size_t kTerminateOffset = kBlockOffset + 0x08;
    static constexpr std::uint32_t kReadyMagic = 0xA37E2B01u;

    // The host block, laid out at kBlockOffset.
    struct HostBlock {
        std::uint32_t ready;          // +0x00  the payload writes kReadyMagic
        std::uint32_t stop;           // +0x04  the loader writes 1 to stop it
        std::uint32_t terminate_ssn;  // +0x08  NtTerminateThread's syscall number
        std::uint32_t pad;            // +0x0C
        char tag[24];                 // +0x10  "aether-luau-host"
    };

    // Builds the page: the entry code plus the host block.
    static std::vector<std::uint8_t> build(std::uint32_t terminate_ssn);
};

}  // namespace aether
