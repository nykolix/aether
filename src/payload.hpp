#pragma once

#include "common.hpp"
#include "exec_mailbox.h"
#include "process.hpp"

#include <cstddef>

namespace aether {

// The mailbox header the executor writes into, read back in one small read: the
// first 40 bytes of AETHER_EXEC_MAILBOX (src/exec_mailbox.h).
struct ExecHeader {
    std::uint32_t magic = 0;
    std::uint32_t loaded = 0;
    std::uint32_t failed = 0;
    std::uint32_t stop = 0;
    std::uint32_t output_length = 0;
    std::uint32_t request_id = 0;
    std::uint32_t request_state = 0;
    std::uint32_t script_length = 0;
    std::uint32_t reserved = 0;
    std::uint32_t reserved2 = 0;

    static constexpr std::uint32_t kMagic = AETHER_EXEC_MAILBOX_MAGIC;
};
static_assert(sizeof(ExecHeader) == 40, "exec mailbox header layout");

// The mailbox layout as Aether sees it (the same as AETHER_EXEC_MAILBOX): the
// header above, then error[256], output[1024] and script[12288].
struct ExecMailbox {
    ExecHeader header;
    char error[256] = {};
    char output[1024] = {};
    char script[12288] = {};

    static constexpr std::uint32_t kMagic = AETHER_EXEC_MAILBOX_MAGIC;
    static constexpr std::size_t kErrorOffset = offsetof(AETHER_EXEC_MAILBOX, error);
    static constexpr std::size_t kOutputOffset = offsetof(AETHER_EXEC_MAILBOX, output);
    static constexpr std::size_t kScriptOffset = offsetof(AETHER_EXEC_MAILBOX, script);
    static constexpr std::size_t kStopOffset = offsetof(AETHER_EXEC_MAILBOX, stop);
    static constexpr std::size_t kMaxScriptBytes = AETHER_EXEC_MAX_SCRIPT;
};
static_assert(sizeof(ExecMailbox) == sizeof(AETHER_EXEC_MAILBOX), "exec mailbox layout");

// The mailbox's page in the client: 16 KiB (PAGE_READWRITE).
inline constexpr std::size_t kMailboxPageSize = 0x4000;

// What the in-client executor did.
struct ExecResult {
    bool loaded = false;    // the executor image loaded and its entry started
    bool test_ran = false;  // the Luau state is up (the built-in test ran)
    std::string output;     // what the script printed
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

// Reads the mailbox header back through `process` (one small read): `finished`
// is true once the executor reports loaded or failed, and `out` gets the output
// text or the error.
bool read_exec_mailbox(const Process& process, std::uintptr_t mailbox, ExecResult& out,
                       bool& finished);

// Sends `script` to the in-client executor: clears the previous output, writes
// the script and its length into the mailbox and then a new `request_id`
// through `handle`, and returns at once; poll with `poll_exec_script` for the
// answer with the same id. `sent` counts the bytes written.
bool send_exec_script(HANDLE handle, std::uintptr_t mailbox, std::string_view script,
                      std::uint32_t request_id, ExecResult& out, std::size_t& sent,
                      std::string& error);

// Reads the mailbox header once: `finished` is true when the answer carries
// `request_id` (done or failed), and `out` gets what the script printed or its
// error. `received` counts the bytes read back.
bool poll_exec_script(const Process& process, std::uintptr_t mailbox, std::uint32_t request_id,
                      ExecResult& out, bool& finished, std::size_t& received);

// Writes the stop flag into the mailbox (through `handle`'s write handle).
bool write_exec_stop(HANDLE handle, std::uintptr_t mailbox);

}  // namespace aether
