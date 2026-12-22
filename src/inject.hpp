#pragma once

#include "common.hpp"
#include "integrity.hpp"
#include "payload.hpp"
#include "process.hpp"

namespace aether {

// What the pre-injection check found. Every signal means "injection is
// suspected to be detectable".
struct InjectCheck {
    bool hyperion_guard = false;       // a guard module name or a thread outside the modules
    bool guard_pages = false;          // guarded or no-access pages around the modules
    bool kernel_guard_driver = false;  // a guard driver is loaded in the kernel
    bool incomplete = false;           // a check could not be carried out
    std::string hyperion_detail;
    std::string pages_detail;
    std::string driver_detail;
    std::string incomplete_detail;

    bool detectable() const {
        return hyperion_guard || guard_pages || kernel_guard_driver || incomplete;
    }
    // Short verdict, e.g. "nothing found" or "guard pages around modules;
    // kernel guard driver".
    std::string verdict() const;
    // Logs what was found.
    void print() const;
};

// Runs the check (read-only: the module list, region queries and system
// information). Logs what it finds and fills `out`.
void check_injection(const Process& process, InjectCheck& out);

// The in-client executor once the gate is clear (or forced): the executor image
// (aether-exec.dll: the Luau VM plus the small bootstrap entry) is manual-mapped
// into the client, its headers and sections written, relocations fixed, imports
// resolved against the client's modules and section permissions set with
// NtProtectVirtualMemory, then started in a remote thread with NtCreateThreadEx
// with the mailbox as the argument. The image's pages are mapped as a
// pagefile-backed section view (NtCreateSection + NtMapViewOfSection, so a
// region query reports MEM_MAPPED, not MEM_PRIVATE); when that fails it falls
// back to NtAllocateVirtualMemory (private pages) and logs why. The thread
// starts at a small jump stub inside the client's own module (a few executable
// bytes written into a code cave: `mov rax, entry; jmp rax`, the cave picked at
// random among up to 64 candidates), so its start address is inside the client
// module and not at the payload entry outside every module; when no stub can be
// placed the thread starts at the entry. It waits until the mailbox says the
// Luau state started and the built-in test script ran, then overwrites the
// mapped image's DOS and NT headers (its first page) with zeros right after, so
// a region scan sees executable pages without an MZ/PE header (the image's code
// and data keep working; the headers are not read after startup), and removes
// the stub and the image (unmapping the view and closing its section handle)
// before the loader exits. The executor's thread names itself a neutral
// Windows-looking name (NtSetInformationThread, ThreadNameInformation) and the
// name it set is read back for the report; a name it could not set is logged
// here and ignored.
// After the stub is placed, the anti-tamper's integrity check sites in the
// client's module are found and patched (below) so the checks do not flag the
// mapped image's pages, the stub and the patched bytes.
// When the kernel helper driver holds the client (--driver), every write
// (scripts, loop starts, the stop flag, mailbox clears and the final wipe and
// the image's headers) goes through it and no write handle of Aether's own is
// opened for the client; a driver write that fails is logged and the bytes go
// through a write handle opened for the fallback. Without the driver each
// write opens a write-only handle for that write and closes it right after.
class InjectedPayload {
public:
    InjectedPayload() = default;
    ~InjectedPayload();
    InjectedPayload(const InjectedPayload&) = delete;
    InjectedPayload& operator=(const InjectedPayload&) = delete;

    // Maps the executor image, starts it and waits until the mailbox reports
    // the test script ran (or failed, with `error` saying why).
    bool start(const Process& process, std::string& error);
    // Stops the executor's thread, waits for it and frees its image and
    // mailbox pages.
    void remove();

    bool ready() const { return ready_; }
    std::uintptr_t base() const { return remote_; }
    // What the in-client executor did (loaded, test output, error, counts).
    const ExecResult& result() const { return result_; }

    // The address the executor's thread started at (the stub inside the
    // client's module when one was placed, else the payload entry) and whether
    // that address was inside the client's module; the --stealth report shows
    // them.
    std::uintptr_t start_address() const { return start_; }
    std::uintptr_t entry_address() const { return entry_; }
    bool start_in_module() const { return in_module_; }
    std::string_view start_module() const { return module_; }

    // The mapped image's DOS and NT headers (its first page) were zeroed after
    // the executor's thread reported ready; the --stealth report shows it, or
    // `headers_zero_error` says why the zeroing failed.
    bool headers_zeroed() const { return headers_zeroed_; }
    std::string_view headers_zero_error() const { return headers_zero_error_; }

    // The neutral name the executor's thread set for itself (empty when it
    // could not set one); the --stealth report's executor start line shows it.
    std::string_view thread_name() const { return thread_name_; }

    // The anti-tamper's integrity check sites found and patched; the --stealth
    // report shows them.
    const IntegrityPatch& integrity() const { return integrity_; }

    // While the executor runs, every random 200-1200 ms, reads the patched
    // integrity check sites back through `process` and rewrites the bypass
    // through the injection handle at any site where the original bytes are
    // back (the client or its anti-tamper re-validated them). Each re-apply
    // increments the write count and is logged.
    void poll_integrity(const Process& process);
    // How many re-applications of the bypass ran.
    std::uint64_t integrity_reapplied() const { return integrity_.reapplied; }
    // Reads the patched sites back now through `process`: how many still hold
    // the bypass (0 when none were patched).
    std::size_t integrity_holding(const Process& process) const;

    // The writes the in-client executor's thread made (the write APIs' property
    // writes and Instance.new) and that thread's id inside the client; the
    // --stealth report shows them.
    std::uint32_t writes() const { return writes_; }
    std::uint32_t client_thread() const { return client_thread_; }
    // The client method calls the executor's thread made (Destroy, TakeDamage);
    // the --stealth report shows them and the thread.
    std::uint32_t calls() const { return calls_; }
    // How many times the mailbox was cleared after an answer was read (its
    // script, output and error zeroed); the --stealth report shows it.
    std::uint64_t mailbox_clears() const { return mailbox_clears_; }
    // The whole mailbox page was zeroed right before it was freed (the final
    // wipe); the --stealth report's mailbox line shows it, and
    // `mailbox_wipe_detail` says why the final wipe failed or did not run.
    bool mailbox_wiped() const { return mailbox_wiped_; }
    std::string_view mailbox_wipe_detail() const { return mailbox_wipe_detail_; }

    // Sends a script to the in-client executor and waits for its answer with the
    // same request id: `out.output` (in result()) gets what it printed, and
    // `error` why it failed. The write API's offsets and roots (`api`) go to
    // the executor first, so its Lua API can write the properties and create
    // instances from its own thread inside the client. The Luau state inside
    // the client is kept between scripts, and task.wait works in them.
    bool run_script(const Process& process, std::string_view script, const ExecApi& api,
                    std::string& error);
    std::uint64_t scripts_sent() const { return scripts_sent_; }
    std::uint64_t bytes_sent() const { return bytes_sent_; }
    std::uint64_t bytes_back() const { return bytes_back_; }
    std::string_view last_error() const { return last_error_; }

    // One background loop in the client: its request slot in the mailbox, its
    // request id, its prints shown so far, its write count and its state
    // (running, stopped by the loader, or failed with its error).
    struct LoopState {
        std::uint32_t slot = 0;
        std::uint32_t request_id = 0;
        std::size_t printed = 0;
        std::uint64_t writes = 0;
        bool running = true;   // the poll still checks it (it has not ended yet)
        bool failed = false;   // ended with an error (or failed to start)
        bool stopped = false;  // stopped by the loader
        std::string error;
    };
    // What one poll of the loops found for one loop: its new prints, its write
    // count and whether it ended (with its error, once).
    struct LoopUpdate {
        std::uint32_t slot = 0;
        std::uint32_t request_id = 0;
        std::string printed;
        std::uint64_t writes = 0;
        bool finished = false;
        std::string error;
    };

    // Starts `script` as a background loop in the in-client executor: it picks
    // a free slot in the mailbox (four loops at most), writes the script with
    // the loop's own request id and waits until the executor has taken it. Each
    // loop has its own request slot in the mailbox (request id, prints, write
    // count, loop state and error).
    bool start_loop(const Process& process, std::string_view script, const ExecApi& api,
                    std::string& error);
    // Polls every running loop through `process`: each loop's new prints, its
    // write count and whether it ended (with its error, once) go to `updates`.
    void poll_loops(const Process& process, std::vector<LoopUpdate>& updates);
    // Stops every running loop: each slot's stop flag is written (through a
    // write handle opened for this and closed right after) and the loops are
    // marked stopped (the executor's thread is stopped when the payload is
    // removed, at exit or when the user asks).
    void stop_loops();
    const std::vector<LoopState>& loops() const { return loops_; }
    std::uint32_t loops_started() const { return static_cast<std::uint32_t>(loops_.size()); }
    std::uint64_t loop_writes() const;
    bool any_loop_running() const;
    bool any_loop_stopped() const;

private:
    // Opens a write handle to the client for one write burst: only
    // PROCESS_VM_OPERATION | PROCESS_VM_WRITE (the thread right is only asked
    // for when NtCreateThreadEx is called), so no handle to the client sits in
    // Aether's handle table between writes. It is closed again after the
    // writes (close_write). With the kernel helper driver holding the client
    // no handle is opened for a plain write (`need_handle` false): the driver
    // does the write; a real handle is still opened when the write also
    // changes a page's protection (`need_handle` true: the integrity sites,
    // the start stub and freeing the pages).
    bool open_write(std::string& error, bool need_handle = false);
    void close_write();
    // Clears the mailbox after an answer was read: its script, output and
    // error areas are overwritten with zeros and script_length and
    // output_length are reset through the driver when it holds the client,
    // else through a write handle opened for this clear and closed right
    // after. A clear that fails is logged.
    bool clear_mailbox();
    // Overwrites the whole mailbox page (the header's magic and counters, the
    // error, output and script areas, the write API block and the loop slots)
    // with zeros right before it is freed, through the driver when it holds
    // the client, else through a write handle opened for the wipe and closed
    // right after, so a memory scan during the removal sees no mailbox magic.
    // A wipe that fails is logged and the run goes on.
    bool wipe_mailbox_page();
    // Overwrites the mapped image's DOS and NT headers (its first page) with
    // zeros once the executor's thread reported ready, through the driver
    // when it holds the client, else through a write handle opened for this
    // write and closed right after. A failed zeroing is logged and the run
    // goes on.
    void zero_image_headers();

    const Process* process_ = nullptr;  // the client (for the driver and the fallback)
    HANDLE handle_ = nullptr;  // the open write handle (only during a write burst)
    std::uint32_t pid_ = 0;    // the client's pid (to reopen a write handle)
    HANDLE thread_ = nullptr;
    std::uintptr_t remote_ = 0;
    std::uintptr_t image_size_ = 0;
    HANDLE section_ = nullptr;  // the image's section handle when it is a section view
    std::uintptr_t mailbox_ = 0;
    bool ready_ = false;
    std::uintptr_t start_ = 0;  // where the executor's thread started
    std::uintptr_t entry_ = 0;  // the payload entry it jumps to
    bool in_module_ = false;    // the start address is inside the client's module
    std::string module_;       // the module the stub was placed in
    std::uintptr_t stub_address_ = 0;           // the stub written into the client's module
    std::vector<std::uint8_t> stub_original_;  // the bytes it replaced
    std::uint32_t stub_protect_ = 0;            // the page's protection before the write
    bool headers_zeroed_ = false;               // the image's PE headers were zeroed
    std::string headers_zero_error_;            // why the zeroing failed
    std::string thread_name_;                   // the name the executor's thread set
    IntegrityPatch integrity_;                 // the integrity check sites patched
    std::uint64_t next_integrity_ms_ = 0;      // when the sites are read back next
    ExecResult result_;
    std::uint32_t request_id_ = 0;
    std::uint64_t scripts_sent_ = 0;
    std::uint64_t bytes_sent_ = 0;
    std::uint64_t bytes_back_ = 0;
    std::uint32_t writes_ = 0;         // writes the executor's thread made
    std::uint32_t client_thread_ = 0;  // the executor thread's id inside the client
    std::uint32_t calls_ = 0;          // client method calls the executor's thread made
    std::uint64_t mailbox_clears_ = 0;  // mailbox clears after the answer was read
    bool mailbox_wiped_ = false;       // the whole mailbox page was zeroed before it was freed
    std::string mailbox_wipe_detail_;  // why the final wipe failed or did not run
    std::string last_error_;
    std::vector<LoopState> loops_;  // every loop started (for the report)
};

// One line for the --stealth report: each loop's started/stopped state and
// writes separately, and the total loops, or that none was started.
std::string loops_summary(const std::vector<InjectedPayload::LoopState>& loops);

// One line for the --stealth report: the mapped executor image (its file, base
// and size) and whether its PE headers (its first page) were zeroed after the
// executor's thread started, or why the zeroing failed.
std::string mapped_image_summary(std::string_view path, std::uintptr_t base,
                                 std::uintptr_t size, bool headers_zeroed,
                                 std::string_view headers_error);

}  // namespace aether
