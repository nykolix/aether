#pragma once

#include "common.hpp"
#include "exec_mailbox.h"
#include "process.hpp"
#include "roblox.hpp"

#include <cstddef>

namespace aether {

// The mailbox header the executor writes into, read back in one small read: the
// first 44 bytes of AETHER_EXEC_MAILBOX (src/exec_mailbox.h).
struct ExecHeader {
    std::uint32_t magic = 0;
    std::uint32_t loaded = 0;
    std::uint32_t failed = 0;
    std::uint32_t stop = 0;
    std::uint32_t output_length = 0;
    std::uint32_t request_id = 0;
    std::uint32_t request_state = 0;
    std::uint32_t script_length = 0;
    std::uint32_t writes = 0;     // writes the executor's thread made
    std::uint32_t thread_id = 0;  // the executor thread's id inside the client
    std::uint32_t calls = 0;      // client method calls the executor's thread made

    static constexpr std::uint32_t kMagic = AETHER_EXEC_MAILBOX_MAGIC;
};
static_assert(sizeof(ExecHeader) == 44, "exec mailbox header layout");

// The write API's offsets and root instances the in-client Lua API uses: the
// same layout as AETHER_EXEC_API (src/exec_mailbox.h). An unknown offset is
// -1; an unknown address (method, DataModel or Workspace) is 0.
struct ExecApi {
    std::uint64_t datamodel = 0;
    std::uint64_t workspace = 0;
    std::int64_t name = -1;
    std::int64_t parent = -1;
    std::int64_t children = -1;
    std::int64_t class_name = -1;
    std::int64_t position = -1;
    std::int64_t size = -1;
    std::int64_t color = -1;
    std::int64_t health = -1;
    std::int64_t max_health = -1;
    std::int64_t walkspeed = -1;
    std::int64_t anchored = -1;    // Part.Anchored (one byte)
    std::int64_t jump_power = -1;  // Humanoid.JumpPower (one float)
    std::int64_t jump = -1;        // Humanoid.Jump (one byte)
    std::uint64_t destroy = 0;      // the client's Instance:Destroy
    std::uint64_t take_damage = 0;  // the client's Humanoid:TakeDamage
};
static_assert(sizeof(ExecApi) == sizeof(AETHER_EXEC_API), "exec write API layout");

// The write API for the in-client executor from the game it read: the offsets,
// the module base (for the client's method addresses), the DataModel and
// Workspace addresses.
ExecApi make_exec_api(const Offsets& offsets, std::uintptr_t module_base,
                      std::uintptr_t data_model, std::uintptr_t workspace);

// The mailbox layout as Aether sees it (the same as AETHER_EXEC_MAILBOX): the
// header above, then error[256], output[1024], script[12288] and the write
// API's offsets (api).
struct ExecMailbox {
    ExecHeader header;
    char error[256] = {};
    char output[1024] = {};
    char script[12288] = {};
    ExecApi api;
    std::uint32_t loop = 0;  // 1 when the request runs as a background loop

    static constexpr std::uint32_t kMagic = AETHER_EXEC_MAILBOX_MAGIC;
    static constexpr std::size_t kErrorOffset = offsetof(AETHER_EXEC_MAILBOX, error);
    static constexpr std::size_t kOutputOffset = offsetof(AETHER_EXEC_MAILBOX, output);
    static constexpr std::size_t kScriptOffset = offsetof(AETHER_EXEC_MAILBOX, script);
    static constexpr std::size_t kStopOffset = offsetof(AETHER_EXEC_MAILBOX, stop);
    static constexpr std::size_t kApiOffset = offsetof(AETHER_EXEC_MAILBOX, api);
    static constexpr std::size_t kLoopOffset = offsetof(AETHER_EXEC_MAILBOX, loop);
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
    std::uint32_t writes = 0;     // writes the executor's thread made
    std::uint32_t thread_id = 0;  // the executor thread's id inside the client
    std::uint32_t calls = 0;      // client method calls the executor's thread made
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
// the write API's offsets and roots (`api`), the loop flag (`loop`: the
// request keeps running as a background loop instead of answering when it
// yields) and the script with its length into the mailbox and then a new
// `request_id` through `handle`, and returns at once; poll with
// `poll_exec_script` for the answer with the same id. `sent` counts the bytes
// written.
bool send_exec_script(HANDLE handle, std::uintptr_t mailbox, std::string_view script,
                      std::uint32_t request_id, const ExecApi& api, bool loop,
                      ExecResult& out, std::size_t& sent, std::string& error);

// Reads a running loop's mailbox through `process`: `out.output` gets the whole
// text it printed so far, and `out.writes` and `out.thread_id` its counters;
// `finished` is true when the loop ended (done or failed), with `out.error`
// saying why when it failed.
bool poll_exec_loop(const Process& process, std::uintptr_t mailbox, std::uint32_t request_id,
                     ExecResult& out, bool& finished);

// Reads the mailbox header once: `finished` is true when the answer carries
// `request_id` (done or failed), and `out` gets what the script printed or its
// error. `received` counts the bytes read back.
bool poll_exec_script(const Process& process, std::uintptr_t mailbox, std::uint32_t request_id,
                      ExecResult& out, bool& finished, std::size_t& received);

// Writes the stop flag into the mailbox (through `handle`'s write handle).
bool write_exec_stop(HANDLE handle, std::uintptr_t mailbox);

}  // namespace aether
