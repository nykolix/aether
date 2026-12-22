#pragma once

#include "common.hpp"
#include "exec_mailbox.h"
#include "process.hpp"
#include "roblox.hpp"

#include <cstddef>

namespace aether {

// The mailbox header the executor writes into, read back in one small read: the
// first 76 bytes of AETHER_EXEC_MAILBOX (src/exec_mailbox.h).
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
    char thread_name[32] = {};    // the name the executor set for its thread (empty: not set)

    static constexpr std::uint32_t kMagic = AETHER_EXEC_MAILBOX_MAGIC;
};
static_assert(sizeof(ExecHeader) == 76, "exec mailbox header layout");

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

// One background loop's request slot, as Aether sees it (the same layout as
// AETHER_EXEC_LOOP_SLOT in src/exec_mailbox.h).
struct ExecLoopSlot {
    std::uint32_t request_id = 0;
    std::uint32_t active = 0;
    std::uint32_t stop = 0;
    std::uint32_t request_state = 0;
    std::uint32_t output_length = 0;
    std::uint32_t writes = 0;
    char error[256] = {};
    char output[1024] = {};
};
static_assert(sizeof(ExecLoopSlot) == sizeof(AETHER_EXEC_LOOP_SLOT), "loop slot layout");

// The mailbox layout as Aether sees it (the same as AETHER_EXEC_MAILBOX): the
// header above, then error[256], output[1024], script[12288], the write
// API's offsets (api) and the loops' request slots (loops).
struct ExecMailbox {
    ExecHeader header;
    char error[256] = {};
    char output[1024] = {};
    char script[12288] = {};
    ExecApi api;
    ExecLoopSlot loops[AETHER_EXEC_LOOP_SLOTS];

    static constexpr std::uint32_t kMagic = AETHER_EXEC_MAILBOX_MAGIC;
    static constexpr std::size_t kErrorOffset = offsetof(AETHER_EXEC_MAILBOX, error);
    static constexpr std::size_t kOutputOffset = offsetof(AETHER_EXEC_MAILBOX, output);
    static constexpr std::size_t kScriptOffset = offsetof(AETHER_EXEC_MAILBOX, script);
    static constexpr std::size_t kStopOffset = offsetof(AETHER_EXEC_MAILBOX, stop);
    static constexpr std::size_t kApiOffset = offsetof(AETHER_EXEC_MAILBOX, api);
    static constexpr std::size_t kLoopsOffset = offsetof(AETHER_EXEC_MAILBOX, loops);
    static constexpr std::size_t kLoopSlotSize = sizeof(ExecLoopSlot);
    static constexpr std::size_t kLoopRequestIdOffset = offsetof(AETHER_EXEC_LOOP_SLOT, request_id);
    static constexpr std::size_t kLoopStopOffset = offsetof(AETHER_EXEC_LOOP_SLOT, stop);
    static constexpr std::size_t kLoopStateOffset = offsetof(AETHER_EXEC_LOOP_SLOT, request_state);
    static constexpr std::size_t kLoopOutputLengthOffset =
        offsetof(AETHER_EXEC_LOOP_SLOT, output_length);
    static constexpr std::size_t kLoopOutputOffset = offsetof(AETHER_EXEC_LOOP_SLOT, output);
    static constexpr std::size_t kLoopErrorOffset = offsetof(AETHER_EXEC_LOOP_SLOT, error);
    static constexpr std::size_t kMaxScriptBytes = AETHER_EXEC_MAX_SCRIPT;
};
static_assert(sizeof(ExecMailbox) == sizeof(AETHER_EXEC_MAILBOX), "exec mailbox layout");

// The mailbox's page in the client: 32 KiB (PAGE_READWRITE; the loop slots
// share it with the script request).
inline constexpr std::size_t kMailboxPageSize = 0x8000;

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
    std::uint32_t loop_writes = 0;  // writes one loop made (read_exec_slot)
    std::string thread_name;      // the name the executor set for its thread (empty: not set)
    std::size_t executable_pages = 0;  // executable pages the code sections got
    bool section_view = false;    // mapped as a section view (MEM_MAPPED), not private memory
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
//  - map the image's pages as a pagefile-backed section view (NtCreateSection
//    SEC_COMMIT + NtMapViewOfSection, PAGE_READWRITE while it is written), so
//    a region query reports MEM_MAPPED instead of MEM_PRIVATE; when that fails
//    it falls back to NtAllocateVirtualMemory (private pages) and logs why;
//    then write the headers and every section at its virtual address;
//  - fix the base relocations (IMAGE_REL_BASED_DIR64) for the actual base;
//  - resolve the imports against the client's loaded modules (read through
//    `process`) and write the import address table;
//  - NtProtectVirtualMemory for each section (code execute-read, data
//    read-write, the rest read);
//  - allocate the mailbox page (PAGE_READWRITE) and fill its magic.
// `section` gets the section handle when the image is a section view (nullptr
// for a private allocation): unmap the view with NtUnmapViewOfSection and close
// the handle when the executor is removed. Nothing is added to the client's
// module list. On failure everything mapped is freed again and `error` says why.
bool map_exec_image(const Process& process, HANDLE handle, const std::vector<std::uint8_t>& image,
                    std::uintptr_t& base, std::uintptr_t& image_size, std::uintptr_t& mailbox,
                    HANDLE& section, ExecResult& out, std::string& error);

// Reads the mailbox header back through `process` (one small read): `finished`
// is true once the executor reports loaded or failed, and `out` gets the output
// text or the error.
bool read_exec_mailbox(const Process& process, std::uintptr_t mailbox, ExecResult& out,
                       bool& finished);

// Writes `size` bytes at `address` in the client for the payload: through the
// kernel helper driver when it holds the client (`--driver` loaded it), else
// through the user-mode write handle `handle` (opened for this write burst;
// nullptr when the driver is active and no handle was opened). A driver write
// that fails is logged and the bytes go through a write handle opened for the
// fallback; returns false (with `error` saying which write failed) when the
// bytes were not all written.
bool write_payload(const Process& process, HANDLE handle, std::uintptr_t address,
                   const void* buffer, std::size_t size, const char* what,
                   std::string& error);

// Sends `script` to the in-client executor: writes the write API's offsets and
// roots (`api`) and the script with its length into the mailbox and then a new
// `request_id` through `handle` (or the kernel helper driver when it holds the
// client), and returns at once; poll with `poll_exec_script` for the answer
// with the same id. `sent` counts the bytes written.
bool send_exec_script(const Process& process, HANDLE handle, std::uintptr_t mailbox,
                      std::string_view script, std::uint32_t request_id, const ExecApi& api,
                      ExecResult& out, std::size_t& sent, std::string& error);

// Sends `script` as a loop in the mailbox's slot `slot`: writes the write
// API's offsets and roots, the slot's state as running, its output length and
// error cleared, its stop flag as 0, the script and its length, and then the
// slot's new `request_id`, all through `handle` (or the kernel helper driver
// when it holds the client), and returns at once; poll with `read_exec_slot`
// for its state, prints, writes and error. `sent` counts the bytes written.
bool send_exec_loop(const Process& process, HANDLE handle, std::uintptr_t mailbox,
                    std::uint32_t slot, std::string_view script, std::uint32_t request_id,
                    const ExecApi& api, ExecResult& out, std::size_t& sent, std::string& error);

// Reads the mailbox header and one loop slot through `process`: `started` is
// true once the executor has the loop (the slot is active) or has ended it,
// `finished` once the loop ended (done or failed); `out.output` gets the prints
// so far, `out.loop_writes` its writes, `out.error` its error, and the
// header's counters are in `out.writes`, `out.calls` and `out.thread_id`.
bool read_exec_slot(const Process& process, std::uintptr_t mailbox, std::uint32_t slot,
                     std::uint32_t request_id, ExecResult& out, bool& started,
                     bool& finished);

// Reads the mailbox header once: `finished` is true when the answer carries
// `request_id` (done or failed), and `out` gets what the script printed or its
// error. `received` counts the bytes read back.
bool poll_exec_script(const Process& process, std::uintptr_t mailbox, std::uint32_t request_id,
                      ExecResult& out, bool& finished, std::size_t& received);

// Writes the stop flag into the mailbox (through the kernel helper driver when
// it holds the client, else through `handle`).
bool write_exec_stop(const Process& process, HANDLE handle, std::uintptr_t mailbox);

}  // namespace aether
