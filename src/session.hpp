#pragma once

#include "common.hpp"
#include "audit.hpp"
#include "driver.hpp"
#include "guard_watch.hpp"

namespace aether {

// A memory region as NtQueryVirtualMemory(MemoryBasicInformation) reports it.
// A region is readable when it is committed and neither guard nor no-access.
struct Region {
    std::uintptr_t base = 0;
    std::size_t size = 0;
    bool readable = false;
    std::uint32_t state = 0;    // MEM_COMMIT / MEM_RESERVE / MEM_FREE
    std::uint32_t protect = 0;  // PAGE_* flags
};

// A stealth preset: the settings tuned together. The --stealth-profile flag
// picks quiet, balanced (the default) or paranoid.
struct StealthProfile {
    std::string name = "balanced";
    std::uint32_t decoys = 1;                   // decoy reads per real read
    std::uint32_t pause_min_ms = 0;             // jittered pause between chunks
    std::uint32_t pause_max_ms = 2;
    std::size_t burst_min_bytes = 256u * 1024u;  // burst caps
    std::size_t burst_max_bytes = 1024u * 1024u;
    std::uint32_t guard_pause_max_ms = 500;     // cap on a guard pause
    double backoff_factor = 2.0;                // latency back-off factor
};

// Looks a preset up by name: "quiet", "balanced" or "paranoid". Returns false
// for an unknown name and still fills `out` with balanced.
bool stealth_profile(std::string_view name, StealthProfile& out);

// A read-only session with another process. The handle is opened only for a
// burst of reads, with the smallest rights that work (PROCESS_VM_READ plus the
// limited query right: nothing that allows writing or creating threads), closed
// when the burst goes idle, and every read is split into randomly sized chunks
// with jittered pauses between the system calls.
class StealthSession {
public:
    struct Stats {
        bool query_escalated = false;  // PEB lookup needed PROCESS_QUERY_INFORMATION
        std::uint64_t opens = 0;
        std::uint64_t closes = 0;
        std::uint64_t bursts_limited_mask = 0;  // bursts opened with PROCESS_QUERY_LIMITED_INFORMATION
        std::uint64_t bursts_query_mask = 0;    // bursts opened with PROCESS_QUERY_INFORMATION
        std::uint64_t syscalls = 0;  // every direct system call issued
        std::uint64_t read_syscalls = 0;
        std::uint64_t query_syscalls = 0;
        std::uint64_t virtual_queries = 0;  // NtQueryVirtualMemory calls
        std::uint64_t regions = 0;
        std::uint64_t regions_unreadable = 0;
        std::uint64_t failed_reads = 0;  // read syscalls that returned an error
        std::uint64_t guard_pauses = 0;  // reads skipped while the guard's check ran
        double guard_pause_total_ms = 0.0;
        std::uint64_t backoffs = 0;          // latency back-offs
        double backoff_trigger_ms = 0.0;     // the latency that triggered the last one
        std::uint64_t trims = 0;             // working set trims between bursts
        std::uint64_t trim_before_bytes = 0;  // working set before the last trim
        std::uint64_t trim_after_bytes = 0;   // working set after the last trim
        std::uint64_t decoys = 0;        // decoy read syscalls
        std::uint64_t decoy_bytes = 0;
        std::uint64_t decoy_recollects = 0;  // decoy pool recollections
        std::uint64_t bursts = 0;        // bursts that read something
        std::uint64_t bursts_capped = 0;  // bursts ended by the size cap
        std::uint64_t bursts_backward = 0;  // bursts that read from the end toward the start
        std::uint64_t driver_reads = 0;    // reads served by the kernel helper driver
        std::uint64_t driver_queries = 0;  // region queries served by the driver
        std::uint64_t driver_writes = 0;   // writes served by the kernel helper driver
        std::uint64_t driver_write_fallbacks = 0;  // driver writes that failed and used the handle
        std::uint64_t scripts_sent = 0;    // scripts sent to the in-client executor
        std::uint64_t script_bytes_sent = 0;  // script bytes written into its mailbox
        std::uint64_t script_bytes_back = 0;  // prints and errors read back from it
        std::uint64_t rate_throttles = 0;  // read syscalls held back by the rate cap
        double rate_sleep_ms = 0.0;         // total sleep spent under the rate cap
        std::size_t burst_bytes_min = 0;
        std::size_t burst_bytes_max = 0;
        std::uint64_t burst_bytes_total = 0;
        std::size_t chunk_min = 0;
        std::size_t chunk_max = 0;
        double syscall_min_ms = 0.0;
        double syscall_max_ms = 0.0;
        double syscall_total_ms = 0.0;
        double pause_min_ms = 0.0;
        double pause_max_ms = 0.0;
        std::uint64_t pauses = 0;
        std::uint64_t writes = 0;              // the session only reads: always 0
        std::uint64_t protection_changes = 0;  // the session never changes protections: always 0
    };

    StealthSession() = default;
    ~StealthSession();
    StealthSession(const StealthSession&) = delete;
    StealthSession& operator=(const StealthSession&) = delete;

    // Starts a session with this pid and opens the first burst with the smallest
    // rights.
    bool attach(std::uint32_t pid);
    void detach();

    bool valid() const { return pid_ != 0; }
    std::uint32_t pid() const { return pid_; }
    bool handle_open() const { return handle_ != nullptr; }

    // Decoy reads issued after each real read (default 1; 0 disables them).
    void set_decoys(std::uint32_t per_read);
    // The kernel helper driver (--driver <path>): when it can be loaded and
    // opens the client, reads, region queries and writes go through it and no
    // process handle to the client sits in Aether's handle table; otherwise the
    // session falls back to the user-mode handle.
    void set_driver(const std::wstring& driver_path);
    // The kernel helper driver holds the client: writes go through it and no
    // write handle of Aether's own is opened for the client.
    bool driver_active() const { return driver_active_; }
    // Writes `size` bytes at `address` through the kernel helper driver:
    // false when the driver is not active or its write failed (`status` gets
    // the driver's status, negative on failure); the caller then writes
    // through the user-mode write handle.
    bool driver_write(std::uintptr_t address, const void* buffer, std::size_t size,
                      std::int32_t& status);
    // A driver write failed (`status`) and the bytes went through the
    // user-mode write handle instead; the report's read path line shows how
    // many did.
    void note_driver_write_fallback(std::int32_t status);
    // Caps read syscalls at this many per second (0 = no cap): a read that
    // would cross the cap sleeps briefly until the window rolls over.
    void set_rate(std::uint32_t per_second);
    // Applies a stealth preset: decoy count, pauses, burst caps, guard pause cap
    // and the latency back-off factor together.
    void set_profile(const StealthProfile& profile);
    // Where the offsets came from ("signatures (n/m matched)", "the version
    // table" or "--offsets"); the report shows it.
    void set_offsets_source(std::string_view source);
    // The injection gate's outcome; the report shows it.
    void set_injection_state(std::string_view state, bool injected = false);
    // The executor thread's start address, whether it was inside the client's
    // module, the payload entry it jumped to and the neutral name the thread
    // set for itself; the report shows them.
    void set_executor_start(std::uintptr_t start, bool in_module, std::string_view module,
                             std::uintptr_t entry, std::string_view thread_name);
    // The mapped executor image (its file, base and size) and whether its PE
    // headers were zeroed after the thread started; the report shows it.
    void set_mapped_image(std::string_view report);
    // The --audit checklist: the loader-side observations the session does not
    // keep itself (the mapped image, the thread, the check sites and the
    // profile file). When `enabled`, the checklist is printed after the
    // report.
    void set_audit(bool enabled, const AuditFacts& facts);
    // The disguise the loader runs under; the report shows it.
    void set_disguise(std::string_view disguise);
    // The anti-tamper marker scan's summary; the report shows it.
    void set_markers_report(std::string_view report);
    // The integrity check sites patched in the client's module; the report
    // shows how many were found and patched (or that none was found).
    void set_integrity_report(std::string_view report);
    // The self-check's summary; the report shows it.
    void set_self_check(std::string_view report);
    // The in-client executor's traffic: scripts sent, bytes exchanged and the
    // last error; the report shows them.
    void set_injected_traffic(std::uint64_t scripts, std::uint64_t bytes_sent,
                              std::uint64_t bytes_back, std::string_view last_error);
    // The writes the in-client executor's thread made (the write APIs) and that
    // client thread's id; the report shows them.
    void set_in_client_writes(std::uint64_t writes, std::uint32_t thread_id);
    // The background loops started in the client, the writes the loops made,
    // whether one is running and whether one was stopped; the report shows them.
    void set_in_client_loops(std::uint32_t loops_started, std::uint64_t writes, bool running,
                              bool stopped);
    // The loops' report line: each loop's started/stopped state and writes
    // separately, and the total loops.
    void set_in_client_loops_report(std::string_view report);
    // The client method calls the in-client executor's thread made (Destroy,
    // TakeDamage) and that thread's id; the report shows them.
    void set_in_client_calls(std::uint32_t calls, std::uint32_t thread_id);
    // The integrity bypass re-applications and whether the patched sites still
    // held the bypass when the report was printed; the report shows them.
    void set_integrity_reapply(std::uint64_t reapplied, std::string_view report);
    // How many times the mailbox was cleared after an answer was read, whether
    // the whole mailbox page was zeroed right before it was freed (the final
    // wipe) and why that wipe failed or did not run; the report shows them.
    void set_mailbox_clears(std::uint64_t clears, bool wiped, std::string_view wipe_detail);
    // The helper driver's leftovers an earlier run that exited abnormally left
    // behind and the startup cleanup stopped and removed (or why that failed);
    // the report's driver cleanup line shows it.
    void set_driver_cleanup(std::string_view report);

    // Reads memory. Every region the range touches is queried first: a free,
    // reserved, guard or no-access region makes the read fail before any read
    // syscall is issued.
    bool read(std::uintptr_t address, void* buffer, std::size_t size);
    // Queries the memory region that holds `address` (NtQueryVirtualMemory,
    // MemoryBasicInformation).
    bool query_region(std::uintptr_t address, Region& out);

    // Watches the client's guard activity (guard threads that start outside
    // `modules`, and the guard driver): reads are skipped while the guard is
    // running its check, with a cap on the pause.
    void watch_guard(const std::vector<GuardWatch::Module>& modules);
    // PROCESS_BASIC_INFORMATION.PebBaseAddress.
    bool query_basic_information(std::uintptr_t& peb_base);
    // Full path of the target's image, read from the target's PEB
    // (PEB.ProcessParameters.ImagePathName).
    bool image_path(std::wstring& out);

    // Closes the handle once the current burst has been idle for its random gap.
    void tick();
    // Waits out the current burst's idle gap and closes the handle.
    void settle();
    void end_burst();

    const Stats& stats() const { return stats_; }
    // Whether the current burst reads ranges from their end toward their start
    // (picked at random when the burst opens).
    bool burst_is_backward() const { return backward_; }
    std::string_view offsets_source() const { return offsets_source_; }
    std::string_view injection_state() const { return injection_state_; }
    bool injected() const { return injected_; }
    // The live in-client activity for the dashboard: the writes the executor's
    // thread made, that thread's id, the client method calls, the loops
    // started and whether one is running, and the integrity re-applications.
    std::uint64_t in_client_writes() const { return in_client_writes_; }
    std::uint32_t client_thread_id() const { return client_thread_; }
    std::uint32_t in_client_calls() const { return in_client_calls_; }
    std::uint32_t loops_started() const { return loops_started_; }
    bool loop_running() const { return loop_running_; }
    std::uint64_t integrity_reapplied() const { return integrity_reapplied_; }

    // Ends the current burst and prints what the session did.
    void print_report();

private:
    struct DecoyRegion {
        std::uintptr_t base = 0;
        std::size_t size = 0;
    };

    bool prepare();
    bool open_burst();
    void close_burst(bool capped = false);
    bool idle_expired() const;
    bool decoy_read();
    void collect_decoy_regions();
    void recollect_decoy_regions();
    void wait_for_guard();
    void wait_for_rate();
    void trim_working_set();

    HANDLE handle_ = nullptr;
    std::uint32_t pid_ = 0;
    std::uint32_t mask_ = 0;
    Stats stats_{};
    GuardWatch guard_;
    double last_activity_ms_ = 0.0;
    double burst_idle_ms_ = 0.0;
    bool escalated_ = false;
    std::uint32_t decoys_per_read_ = 1;
    std::string profile_name_ = "balanced";
    std::uint32_t pause_min_ms_ = 0;
    std::uint32_t pause_max_ms_ = 2;
    std::size_t burst_min_bytes_ = 256u * 1024u;
    std::size_t burst_max_bytes_ = 1024u * 1024u;
    std::uint32_t guard_pause_max_ms_ = 500;
    double backoff_factor_ = 2.0;
    std::string offsets_source_;
    std::string injection_state_;
    std::string disguise_;
    std::string markers_report_;
    std::string integrity_report_;
    std::string self_check_;
    std::string injection_last_error_;
    std::uintptr_t executor_start_ = 0;  // where the executor's thread started
    bool executor_in_module_ = false;    // that address was inside the client's module
    std::string executor_module_;       // the client module it was inside
    std::uintptr_t executor_entry_ = 0;  // the payload entry the stub jumped to
    std::string executor_thread_name_;    // the name the executor's thread set
    std::string mapped_image_;           // the mapped image's report line
    bool audit_enabled_ = false;          // --audit: print the checklist after the report
    AuditFacts audit_facts_;              // the loader-side observations for the checklist
    std::uint64_t in_client_writes_ = 0;  // writes made by the in-client executor's thread
    std::uint32_t client_thread_ = 0;     // that thread's id inside the client
    std::uint32_t loops_started_ = 0;     // background loops started in the client
    std::uint64_t loop_writes_ = 0;       // writes the loop made
    bool loop_running_ = false;           // a loop script is running now
    bool loop_stopped_ = false;           // the loop was stopped by the loader
    std::string loops_report_;            // the loops' report line
    std::uint32_t in_client_calls_ = 0;   // client method calls made in the executor
    std::uint32_t calls_thread_ = 0;      // the thread that made them
    std::string integrity_reapply_;       // the bypass re-applications (report line)
    std::uint64_t integrity_reapplied_ = 0;  // how many bypass re-applications ran
    std::uint64_t mailbox_clears_ = 0;       // mailbox clears after answers were read
    bool mailbox_wiped_ = false;             // the whole page was zeroed before it was freed
    std::string mailbox_wipe_detail_;        // why the final wipe failed or did not run
    std::string driver_cleanup_;             // the helper driver's leftovers cleaned up at startup
    bool injected_ = false;
    std::vector<DecoyRegion> decoy_regions_;
    bool decoy_regions_ready_ = false;
    double next_decoy_recollect_ms_ = 0.0;
    std::size_t burst_cap_ = 0;
    std::size_t burst_bytes_ = 0;
    bool burst_open_ = false;  // a burst is active (with or without a user-mode handle)
    bool backward_ = false;  // this burst reads ranges from the end toward the start
    std::wstring driver_path_;
    KernelHelper driver_;
    bool driver_active_ = false;  // the driver holds the client; no process handle is opened
    std::string driver_fallback_;  // why the driver could not be used (--driver given)
    std::uint32_t rate_per_second_ = 0;  // read syscall cap per second (0 = no cap)
    double rate_window_start_ms_ = 0.0;
    std::uint32_t rate_window_reads_ = 0;
    double norm_ms_ = 0.0;           // recent norm of the read syscall latency
    bool backoff_ = false;
    double backoff_until_ms_ = 0.0;
};

}  // namespace aether
