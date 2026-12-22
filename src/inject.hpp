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
// into the client with NtAllocateVirtualMemory, its headers and sections
// written, relocations fixed, imports resolved against the client's modules and
// section permissions set with NtProtectVirtualMemory, then started in a remote
// thread with NtCreateThreadEx with the mailbox as the argument. The thread
// starts at a small jump stub inside the client's own module (a few executable
// bytes written into a code cave: `mov rax, entry; jmp rax`), so its start
// address is inside the client module and not at the payload entry outside
// every module; when no stub can be placed the thread starts at the entry. It
// waits until the mailbox says the Luau state started and the built-in test
// script ran, and removes the stub and the image before the loader exits. After
// the stub is placed, the anti-tamper's integrity check sites in the client's
// module are found and patched (below) so the checks do not flag the mapped
// image's pages, the stub and the patched bytes.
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

    // Starts `script` as a background loop in the in-client executor: it is
    // written like a script with the loop flag and a new request id, and this
    // returns at once instead of waiting for it to return. poll_loop shows its
    // prints and write count while it keeps running; stop_loop marks it stopped
    // (the executor's thread is stopped when the payload is removed, at exit or
    // when the user asks).
    bool start_loop(std::string_view script, const ExecApi& api, std::string& error);
    // Polls the running loop through `process`: `printed` gets the new prints,
    // `writes` its write count, and `finished` is true once it ended (with
    // `error` saying why, once, when it failed).
    bool poll_loop(const Process& process, std::string& printed, std::uint64_t& writes,
                   bool& finished, std::string& error);
    void stop_loop();
    bool loop_running() const { return loop_active_; }
    std::uint32_t loops_started() const { return loops_started_; }
    std::uint64_t loop_writes() const { return loop_writes_; }
    bool loop_stopped() const { return loop_stopped_; }

private:
    // Opens a write handle to the client for one write burst: only
    // PROCESS_VM_OPERATION | PROCESS_VM_WRITE (the thread right is only asked
    // for when NtCreateThreadEx is called), so no handle to the client sits in
    // Aether's handle table between writes. It is closed again after the
    // write (close_write).
    bool open_write(std::string& error);
    void close_write();
    // Clears the mailbox after an answer was read: its script, output and
    // error areas are overwritten with zeros and script_length and
    // output_length are reset, through a write handle opened for this write
    // and closed right after. A clear that fails is logged.
    bool clear_mailbox();

    HANDLE handle_ = nullptr;  // the open write handle (only during a write burst)
    std::uint32_t pid_ = 0;    // the client's pid (to reopen a write handle)
    HANDLE thread_ = nullptr;
    std::uintptr_t remote_ = 0;
    std::uintptr_t image_size_ = 0;
    std::uintptr_t mailbox_ = 0;
    bool ready_ = false;
    std::uintptr_t start_ = 0;  // where the executor's thread started
    std::uintptr_t entry_ = 0;  // the payload entry it jumps to
    bool in_module_ = false;    // the start address is inside the client's module
    std::string module_;       // the module the stub was placed in
    std::uintptr_t stub_address_ = 0;           // the stub written into the client's module
    std::vector<std::uint8_t> stub_original_;  // the bytes it replaced
    std::uint32_t stub_protect_ = 0;            // the page's protection before the write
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
    std::string last_error_;
    std::uint32_t loop_id_ = 0;         // the running loop's request id
    std::size_t loop_printed_ = 0;      // how much of its output was shown
    std::uint64_t loop_base_writes_ = 0;  // the write count when the loop started
    std::uint64_t loop_writes_ = 0;     // writes the loop made
    std::uint32_t loops_started_ = 0;
    bool loop_active_ = false;
    bool loop_stopped_ = false;
};

}  // namespace aether
