#pragma once

#include "common.hpp"
#include "process.hpp"

namespace aether {

// The mailbox the in-client executor writes into: the same layout as
// src/exec_mailbox.h (AETHER_EXEC_MAILBOX).
struct ExecMailbox {
    std::uint32_t magic = 0;          // AETHER_EXEC_MAILBOX_MAGIC
    std::uint32_t loaded = 0;         // 1 when the Luau state started and the test ran
    std::uint32_t failed = 0;         // 1 when the executor failed (see error)
    std::uint32_t stop = 0;           // Aether writes 1 to stop the executor thread
    std::uint32_t output_length = 0;  // bytes written in output
    std::uint32_t reserved = 0;
    char output[512] = {};  // what the test script printed
    char error[256] = {};   // why it failed

    static constexpr std::uint32_t kMagic = 0x58454341u;
    static constexpr std::size_t kStopOffset = 12;  // offsetof(.., stop)
};
static_assert(sizeof(ExecMailbox) == 24 + 512 + 256, "exec mailbox layout");

// The mailbox's page in the client: one page (PAGE_READWRITE).
inline constexpr std::size_t kMailboxPageSize = 0x1000;

// What the in-client executor did.
struct ExecResult {
    bool loaded = false;    // the executor image loaded and its entry started
    bool test_ran = false;  // the mailbox says the Luau state started and the test ran
    std::string output;     // what the built-in test script printed
    std::string error;      // why it failed
    std::string image_path;  // the PE file that was mapped
    std::size_t image_bytes = 0;
    std::size_t sections = 0;
    std::size_t relocations = 0;
    std::size_t imports = 0;
    std::size_t head_bytes = 0;
};

// Reads the executor image: aether-exec.dll next to aether.exe, a
// self-contained PE (the Luau VM plus the small bootstrap entry). Missing or
// unreadable fails, with `error` saying why.
bool load_exec_image(std::vector<std::uint8_t>& image, std::string& path_out,
                     std::string& error);

// The entry address the injected thread starts at: the image base plus the PE's
// AddressOfEntryPoint (0 when the image has none).
std::uintptr_t exec_image_entry(const std::vector<std::uint8_t>& image, std::uintptr_t base);

// Manual-maps `image` into the client through `handle` (opened with
// PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_CREATE_THREAD):
//  - NtAllocateVirtualMemory for SizeOfImage (PAGE_READWRITE), then write the
//    headers and every section at its virtual address;
//  - fix the base relocations (IMAGE_REL_BASED_DIR64) for the actual base;
//  - resolve the imports against the client's loaded modules (read through
//    `process`) and write the import address table;
//  - NtProtectVirtualMemory for each section (code execute-read, data
//    read-write, the rest read);
//  - allocate the mailbox page (PAGE_READWRITE) and fill its magic.
// Nothing is added to the client's module list. On failure everything mapped
// is freed again and `error` says why.
bool map_exec_image(const Process& process, HANDLE handle, const std::vector<std::uint8_t>& image,
                    std::uintptr_t& base, std::uintptr_t& image_size, std::uintptr_t& mailbox,
                    ExecResult& out, std::string& error);

// Reads the mailbox back through `process` (the read session): `finished` is
// true once the executor reported loaded or failed, and `out` gets the output
// text or the error.
bool read_exec_mailbox(const Process& process, std::uintptr_t mailbox, ExecResult& out,
                       bool& finished);

// Writes the stop flag into the mailbox (through `handle`'s write handle).
bool write_exec_stop(HANDLE handle, std::uintptr_t mailbox);

}  // namespace aether
