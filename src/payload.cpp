#include "payload.hpp"

namespace aether {

std::vector<std::uint8_t> PayloadImage::build(std::uint32_t terminate_ssn) {
    std::vector<std::uint8_t> page(kPageSize, 0);

    // Entry code, x64, position independent (rcx = the host block):
    //   mov eax, kReadyMagic
    //   mov dword ptr [rcx], eax      ; report ready
    // loop:
    //   cmp dword ptr [rcx+4], 0      ; the stop flag
    //   je loop
    //   xor edx, edx                  ; NtTerminateThread(NULL, 0)
    //   xor r10d, r10d
    //   mov eax, dword ptr [rcx+8]    ; its syscall number
    //   syscall
    //   jmp $
    const std::uint8_t code[] = {
        0xB8, 0x01, 0x2B, 0x7E, 0xA3,  // mov eax, 0xA37E2B01 (kReadyMagic)
        0x89, 0x01,                    // mov dword ptr [rcx], eax
        0x83, 0x79, 0x04, 0x00,        // cmp dword ptr [rcx+4], 0
        0x74, 0xFA,                    // je -6 (back to the cmp)
        0x31, 0xD2,                    // xor edx, edx
        0x45, 0x31, 0xD2,              // xor r10d, r10d
        0x8B, 0x41, 0x08,              // mov eax, dword ptr [rcx+8]
        0x0F, 0x05,                    // syscall
        0xEB, 0xFE,                    // jmp $
    };
    std::memcpy(page.data(), code, sizeof(code));

    HostBlock block{};
    block.ready = 0;
    block.stop = 0;
    block.terminate_ssn = terminate_ssn;
    std::memcpy(block.tag, "aether-luau-host", 16);  // fits in char[24], NUL padded
    std::memcpy(page.data() + kBlockOffset, &block, sizeof(block));
    return page;
}

}  // namespace aether
