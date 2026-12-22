#pragma once

#include "common.hpp"
#include "session.hpp"

namespace aether {

// A read-only view of another process, backed by a stealth read session: the
// handle is opened only for bursts of reads and closed when a burst goes idle.
class Process {
public:
    struct ModuleInfo {
        std::uintptr_t base = 0;
        std::size_t size = 0;
    };

    Process() = default;
    ~Process();
    Process(const Process&) = delete;
    Process& operator=(const Process&) = delete;

    bool attach(const wchar_t* exe_name);
    void detach();

    bool valid() const { return session_.valid(); }
    std::uint32_t pid() const { return session_.pid(); }

    // Decoy reads issued after each real read (default 1; 0 disables them).
    void set_decoys(std::uint32_t per_read) const { session_.set_decoys(per_read); }
    // The kernel helper driver (--driver <path>): when it can be loaded, reads,
    // region queries and writes go through it and no process handle to the
    // client sits in Aether's handle table; otherwise the session uses the
    // user-mode handle.
    void set_driver(const std::wstring& driver_path) const { session_.set_driver(driver_path); }
    // The kernel helper driver holds the client: writes go through it and no
    // write handle of Aether's own is opened for the client.
    bool driver_active() const { return session_.driver_active(); }
    // Writes `size` bytes at `address` through the kernel helper driver: false
    // when the driver is not active or its write failed (`status` gets the
    // driver's status); the caller then writes through the user-mode write
    // handle.
    bool driver_write(std::uintptr_t address, const void* buffer, std::size_t size,
                      std::int32_t& status) const {
        return session_.driver_write(address, buffer, size, status);
    }
    // A driver write failed (`status`) and the bytes went through the user-mode
    // write handle instead; the --stealth report shows how many did.
    void note_driver_write_fallback(std::int32_t status) const {
        session_.note_driver_write_fallback(status);
    }
    // Caps read syscalls at this many per second (0 = no cap); the --stealth
    // report shows the cap and how often it throttled.
    void set_rate(std::uint32_t per_second) const { session_.set_rate(per_second); }
    // Applies a stealth preset (decoys, pauses, burst caps, guard pause cap and
    // back-off factor together); the --stealth report shows it.
    void set_profile(const StealthProfile& profile) const { session_.set_profile(profile); }
    // Where the offsets came from; the --stealth report shows it.
    void set_offsets_source(std::string_view source) const {
        session_.set_offsets_source(source);
    }
    // The injection gate's outcome; the --stealth report shows it.
    void set_injection_state(std::string_view state, bool injected = false) const {
        session_.set_injection_state(state, injected);
    }
    // The executor thread's start address, whether it was inside the client's
    // module and the neutral name it set for itself; the --stealth report shows
    // them.
    void set_executor_start(std::uintptr_t start, bool in_module, std::string_view module,
                             std::uintptr_t entry, std::string_view thread_name) const {
        session_.set_executor_start(start, in_module, module, entry, thread_name);
    }
    // The mapped executor image and whether its PE headers were zeroed; the
    // --stealth report shows it.
    void set_mapped_image(std::string_view report) const {
        session_.set_mapped_image(report);
    }
    // The --audit checklist and the loader-side observations it needs; with
    // `enabled`, the --stealth report prints the checklist after it.
    void set_audit(bool enabled, const AuditFacts& facts) const {
        session_.set_audit(enabled, facts);
    }
    // The disguise the loader runs under; the --stealth report shows it.
    void set_disguise(std::string_view disguise) const { session_.set_disguise(disguise); }
    // The anti-tamper marker scan's summary; the --stealth report shows it.
    void set_markers_report(std::string_view report) const {
        session_.set_markers_report(report);
    }
    // The integrity check sites patched in the client's module; the --stealth
    // report shows them.
    void set_integrity_report(std::string_view report) const {
        session_.set_integrity_report(report);
    }
    // The self-check's summary; the --stealth report shows it.
    void set_self_check(std::string_view report) const { session_.set_self_check(report); }
    // The in-client executor's traffic: scripts sent, bytes exchanged and the
    // last error; the --stealth report shows them.
    void set_injected_traffic(std::uint64_t scripts, std::uint64_t bytes_sent,
                              std::uint64_t bytes_back,
                              std::string_view last_error) const {
        session_.set_injected_traffic(scripts, bytes_sent, bytes_back, last_error);
    }
    // The writes the in-client executor's thread made (the write APIs) and that
    // client thread's id; the --stealth report shows them.
    void set_in_client_writes(std::uint64_t writes, std::uint32_t thread_id) const {
        session_.set_in_client_writes(writes, thread_id);
    }
    // The background loops started in the client, the writes the loop made,
    // whether a loop is running and whether it was stopped; the --stealth
    // report shows them.
    void set_in_client_loops(std::uint32_t loops_started, std::uint64_t writes, bool running,
                              bool stopped) const {
        session_.set_in_client_loops(loops_started, writes, running, stopped);
    }
    // The loops' report line: each loop's started/stopped state and writes
    // separately, and the total loops; the --stealth report shows it.
    void set_in_client_loops_report(std::string_view report) const {
        session_.set_in_client_loops_report(report);
    }
    // The client method calls the in-client executor's thread made and its id;
    // the --stealth report shows them.
    void set_in_client_calls(std::uint32_t calls, std::uint32_t thread_id) const {
        session_.set_in_client_calls(calls, thread_id);
    }
    // The integrity bypass re-applications and whether the sites still hold
    // the bypass; the --stealth report shows them.
    void set_integrity_reapply(std::uint64_t reapplied, std::string_view report) const {
        session_.set_integrity_reapply(reapplied, report);
    }
    // How many times the mailbox was cleared after an answer was read, whether
    // the whole mailbox page was zeroed before it was freed (the final wipe)
    // and why that wipe failed or did not run; the --stealth report shows them.
    void set_mailbox_clears(std::uint64_t clears, bool wiped,
                             std::string_view wipe_detail) const {
        session_.set_mailbox_clears(clears, wiped, wipe_detail);
    }
    // The helper driver's leftovers an earlier run that exited abnormally left
    // behind and the startup cleanup stopped and removed (or why that failed);
    // the --stealth report's driver cleanup line shows it.
    void set_driver_cleanup(std::string_view report) const {
        session_.set_driver_cleanup(report);
    }
    // The live in-client activity for the dashboard: the writes the executor's
    // thread made, that thread's id, the client method calls, the loops
    // started and whether one is running, and the integrity re-applications.
    std::uint64_t in_client_writes() const { return session_.in_client_writes(); }
    std::uint32_t client_thread_id() const { return session_.client_thread_id(); }
    std::uint32_t in_client_calls() const { return session_.in_client_calls(); }
    std::uint32_t loops_started() const { return session_.loops_started(); }
    bool loop_running() const { return session_.loop_running(); }
    std::uint64_t integrity_reapplied() const { return session_.integrity_reapplied(); }

    // For the dashboard: the session's counters and its state lines.
    const StealthSession::Stats& stats() const { return session_.stats(); }
    std::string_view offsets_source() const { return session_.offsets_source(); }
    std::string_view injection_state() const { return session_.injection_state(); }
    bool injected() const { return session_.injected(); }
    // Whether the current burst reads ranges from their end toward their start.
    bool burst_is_backward() const { return session_.burst_is_backward(); }

    bool read(std::uintptr_t address, void* buffer, std::size_t size) const;

    template <typename T>
    bool read(std::uintptr_t address, T& out) const {
        return read(address, &out, sizeof(T));
    }

    std::uintptr_t read_pointer(std::uintptr_t address) const;
    bool read_c_string(std::uintptr_t address, std::string& out,
                       std::size_t max_length = 256) const;

    // Finds a module in the target's PEB loader list and its loaded size.
    bool module(const wchar_t* name, ModuleInfo& out) const;
    std::wstring image_path() const;

    // A module from the target's loader list.
    struct LoadedModule {
        std::uintptr_t base = 0;
        std::size_t size = 0;
        std::wstring name;
    };
    // Lists the modules in the target's PEB loader list (load order).
    bool modules(std::vector<LoadedModule>& out) const;

    // Queries the memory region that holds `address` (NtQueryVirtualMemory,
    // MemoryBasicInformation); reads check their regions first and the scan
    // walks readable regions.
    bool region(std::uintptr_t address, Region& out) const;

    // Closes the read handle once the current burst has been idle.
    void tick() const { session_.tick(); }
    // Waits out the current burst's idle gap and closes the handle.
    void settle() const { session_.settle(); }
    // Ends the current burst and prints what the session did.
    void print_report() const { session_.print_report(); }

private:
    mutable StealthSession session_;
};

// Finds a process id by executable name (case-insensitive).
std::uint32_t find_process(const wchar_t* exe_name);

// Reads the fixed file version of an executable, e.g. "0.640.0.6400123".
std::string file_version(const std::wstring& image_path);

}  // namespace aether
