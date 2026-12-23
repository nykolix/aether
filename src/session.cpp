#include "session.hpp"

#include <psapi.h>

#include "log.hpp"
#include "scrub.hpp"
#include "self_check.hpp"
#include "stealth.hpp"
#include "syscall.hpp"

namespace aether {
namespace {

// Read plus the smallest query right: no write rights, no thread creation.
constexpr std::uint32_t kSmallestMask = PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION;
// Used instead if the kernel refuses the PEB lookup with the limited query
// right. Still read-only: no write rights, no thread creation.
constexpr std::uint32_t kQueryMask = PROCESS_VM_READ | PROCESS_QUERY_INFORMATION;

constexpr std::size_t kMinChunk = 4u * 1024u;    // 4 KiB
constexpr std::size_t kMaxChunk = 512u * 1024u;  // 512 KiB

constexpr std::uint32_t kMinIdleMs = 2;
constexpr std::uint32_t kMaxIdleMs = 12;

// How often the decoy page pool is recollected (random per schedule).
constexpr std::uint32_t kMinDecoyRecollectMs = 60u * 1000u;    // 1 minute
constexpr std::uint32_t kMaxDecoyRecollectMs = 300u * 1000u;   // 5 minutes

// Back off when read latency rises above its own recent norm: a read slower than
// the factor starts a back-off for a while, with longer pauses between chunks
// and shorter burst caps.
constexpr double kMinLatencyNormMs = 0.05;
constexpr std::uint32_t kMinBackoffMs = 2000u;
constexpr std::uint32_t kMaxBackoffMs = 5000u;
constexpr std::uint32_t kBackoffPauseMinMs = 5u;
constexpr std::uint32_t kBackoffPauseMaxMs = 20u;

constexpr std::int32_t kAccessDenied = static_cast<std::int32_t>(0xC0000022u);

double now_ms() {
    return std::chrono::duration<double, std::milli>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

// Picks the size of the next chunk of a read: whatever is left when it is
// small, otherwise a random size from kMinChunk up to kMaxChunk.
std::size_t next_chunk(std::size_t remaining) {
    if (remaining <= kMinChunk) return remaining;
    const std::size_t upper = (std::min)(remaining, kMaxChunk);
    if (upper <= kMinChunk) return upper;
    return static_cast<std::size_t>(stealth::random_between(
        static_cast<std::uint32_t>(kMinChunk), static_cast<std::uint32_t>(upper) + 1));
}

std::string mask_text(std::uint32_t mask) {
    std::string text;
    auto add = [&](std::uint32_t bit, const char* name) {
        if ((mask & bit) == 0) return;
        if (!text.empty()) text += " | ";
        text += name;
    };
    add(PROCESS_VM_READ, "PROCESS_VM_READ");
    add(PROCESS_QUERY_LIMITED_INFORMATION, "PROCESS_QUERY_LIMITED_INFORMATION");
    add(PROCESS_QUERY_INFORMATION, "PROCESS_QUERY_INFORMATION");
    if (text.empty()) text = "none";
    return text;
}

// PROCESS_BASIC_INFORMATION, x64.
struct ProcessBasicInformation {
    std::int32_t exit_status;          // 0x00
    std::uint32_t pad;                 // 0x04
    std::uintptr_t peb_base;           // 0x08
    std::uintptr_t affinity;           // 0x10
    std::int32_t base_priority;        // 0x18
    std::uint32_t pad2;                // 0x1C
    std::uintptr_t unique_process_id;  // 0x20
    std::uintptr_t inherited_from;     // 0x28
};

std::uintptr_t read_pointer(StealthSession& session, std::uintptr_t address) {
    std::uintptr_t value = 0;
    return session.read(address, &value, sizeof(value)) ? value : 0;
}

// MEMORY_BASIC_INFORMATION, x64.
struct MemoryBasicInformation {
    std::uintptr_t base_address;      // 0x00
    std::uintptr_t allocation_base;   // 0x08
    std::uint32_t allocation_protect;  // 0x10
    std::uint32_t pad;                  // 0x14
    std::size_t region_size;            // 0x18
    std::uint32_t state;                // 0x20
    std::uint32_t protect;              // 0x24
    std::uint32_t type;                 // 0x28
    std::uint32_t pad2;                 // 0x2C
};

// Free, reserved, guard and no-access regions cannot be read.
bool page_readable(std::uint32_t state, std::uint32_t protect) {
    if (state != MEM_COMMIT) return false;
    if (protect == 0) return false;
    if ((protect & PAGE_GUARD) != 0) return false;
    return (protect & 0xFFu) != PAGE_NOACCESS;
}

}  // namespace

StealthSession::~StealthSession() {
    detach();
}

void StealthSession::detach() {
    close_burst();
    driver_.unload();
    driver_active_ = false;
    pid_ = 0;
}

bool StealthSession::attach(std::uint32_t pid) {
    if (burst_open_) close_burst();
    pid_ = pid;
    mask_ = kSmallestMask;
    escalated_ = false;
    if (pid_ == 0) return false;

    // With --driver the kernel helper driver opens the client inside the kernel,
    // so no process handle to the client is opened in Aether's own handle table;
    // when it cannot be loaded or refuses, reads fall back to the user-mode
    // handle.
    driver_active_ = false;
    driver_fallback_.clear();
    if (!driver_path_.empty()) {
        std::string why;
        if (driver_.load(driver_path_, pid_, why)) {
            driver_active_ = true;
        } else {
            driver_fallback_ = why;
            LOG_WARN("driver: %s; reading through the user-mode handle", why.c_str());
        }
    }

    if (!open_burst()) {
        driver_.unload();
        driver_active_ = false;
        pid_ = 0;
        return false;
    }
    return true;
}

bool StealthSession::idle_expired() const {
    return burst_open_ && (now_ms() - last_activity_ms_) >= burst_idle_ms_;
}

bool StealthSession::open_burst() {
    if (!pid_) return false;

    // The kernel helper driver holds the client itself: no handle is opened
    // here, so none sits in Aether's handle table.
    if (!driver_active_) {
        // Most bursts open with the smallest rights that work; on a random part
        // of them (one in four) the alternate query right is used instead, so
        // the access mask is not a constant across the bursts.
        const bool alternate = !escalated_ && stealth::random_between(0, 4) == 0;
        mask_ = (escalated_ || alternate) ? kQueryMask : kSmallestMask;

        HANDLE handle = nullptr;
        const auto status = sys::open_process(pid_, mask_, &handle);
        ++stats_.syscalls;
        if (status < 0 || !handle) return false;
        handle_ = handle;
        ++stats_.opens;
        if (mask_ == kQueryMask) ++stats_.bursts_query_mask;
        else ++stats_.bursts_limited_mask;
    }
    burst_open_ = true;
    last_activity_ms_ = now_ms();
    burst_idle_ms_ = static_cast<double>(stealth::random_between(kMinIdleMs, kMaxIdleMs + 1));
    // While backing off, bursts are capped much shorter.
    const std::size_t min_bytes = backoff_ ? burst_min_bytes_ / 4 : burst_min_bytes_;
    const std::size_t max_bytes = backoff_ ? burst_max_bytes_ / 4 : burst_max_bytes_;
    burst_cap_ = static_cast<std::size_t>(stealth::random_between(
        static_cast<std::uint32_t>(min_bytes), static_cast<std::uint32_t>(max_bytes) + 1));
    burst_bytes_ = 0;

    // On a random part of the bursts (one in three), every range is read from
    // its end toward its start instead of always forward, so the access order
    // is not always ascending.
    backward_ = stealth::random_between(0, 3) == 0;
    return true;
}

void StealthSession::close_burst(bool capped) {
    if (!burst_open_) return;
    burst_open_ = false;
    if (burst_bytes_ > 0) {
        if (stats_.bursts == 0) {
            stats_.burst_bytes_min = burst_bytes_;
            stats_.burst_bytes_max = burst_bytes_;
        } else {
            stats_.burst_bytes_min = (std::min)(stats_.burst_bytes_min, burst_bytes_);
            stats_.burst_bytes_max = (std::max)(stats_.burst_bytes_max, burst_bytes_);
        }
        stats_.burst_bytes_total += burst_bytes_;
        ++stats_.bursts;
        if (capped) ++stats_.bursts_capped;
        if (backward_) ++stats_.bursts_backward;
    }
    burst_bytes_ = 0;
    if (handle_) {
        sys::close(handle_);
        ++stats_.syscalls;
        ++stats_.closes;
        handle_ = nullptr;
    }

    // Between bursts the loader releases its own unused memory.
    trim_working_set();
}

void StealthSession::trim_working_set() {
    // Release the loader's own unused memory - compact its heap (temporary
    // buffers) and empty its working set - so its footprint stays small.
    const HANDLE current = GetCurrentProcess();

    PROCESS_MEMORY_COUNTERS before{};
    before.cb = sizeof(before);
    const bool have_before = GetProcessMemoryInfo(current, &before, sizeof(before)) != 0;

    (void)HeapCompact(GetProcessHeap(), 0);
    EmptyWorkingSet(current);

    PROCESS_MEMORY_COUNTERS after{};
    after.cb = sizeof(after);
    const bool have_after = GetProcessMemoryInfo(current, &after, sizeof(after)) != 0;

    ++stats_.trims;
    if (have_before) stats_.trim_before_bytes = static_cast<std::uint64_t>(before.WorkingSetSize);
    if (have_after) stats_.trim_after_bytes = static_cast<std::uint64_t>(after.WorkingSetSize);
}

bool StealthSession::prepare() {
    if (idle_expired()) close_burst();
    if (burst_open_) return true;
    return open_burst();
}

void StealthSession::set_decoys(std::uint32_t per_read) {
    decoys_per_read_ = per_read > 32u ? 32u : per_read;
}

void StealthSession::set_driver(const std::wstring& driver_path) {
    driver_path_ = driver_path;
}

bool StealthSession::driver_write(std::uintptr_t address, const void* buffer, std::size_t size,
                                   std::int32_t& status) {
    status = -1;
    if (!driver_active_) return false;
    if (address == 0 || buffer == nullptr || size == 0) return false;
    ++stats_.syscalls;
    if (!driver_.write(address, buffer, size, status)) return false;
    ++stats_.driver_writes;
    last_activity_ms_ = now_ms();
    return true;
}

void StealthSession::note_driver_write_fallback(std::int32_t status) {
    (void)status;
    ++stats_.driver_write_fallbacks;
}

void StealthSession::set_rate(std::uint32_t per_second) {
    rate_per_second_ = per_second;
    rate_window_start_ms_ = 0.0;
    rate_window_reads_ = 0;
}

void StealthSession::set_profile(const StealthProfile& profile) {
    profile_name_ = profile.name;
    decoys_per_read_ = profile.decoys;
    pause_min_ms_ = profile.pause_min_ms;
    pause_max_ms_ = profile.pause_max_ms;
    burst_min_bytes_ = profile.burst_min_bytes;
    burst_max_bytes_ = profile.burst_max_bytes;
    guard_pause_max_ms_ = profile.guard_pause_max_ms;
    backoff_factor_ = profile.backoff_factor;
}

bool stealth_profile(std::string_view name, StealthProfile& out) {
    StealthProfile profile;
    profile.name = "balanced";
    bool known = false;

    if (name == "quiet") {
        // Quiet slows down and reads less: no decoys, longer pauses, shorter
        // bursts and an earlier back-off.
        profile.name = "quiet";
        profile.decoys = 0;
        profile.pause_min_ms = 2;
        profile.pause_max_ms = 6;
        profile.burst_min_bytes = 64u * 1024u;
        profile.burst_max_bytes = 256u * 1024u;
        profile.guard_pause_max_ms = 250;
        profile.backoff_factor = 1.5;
        known = true;
    } else if (name == "paranoid") {
        // Paranoid stretches the pauses and the burst caps further, and issues
        // more decoy reads.
        profile.name = "paranoid";
        profile.decoys = 2;
        profile.pause_min_ms = 5;
        profile.pause_max_ms = 15;
        profile.burst_min_bytes = 32u * 1024u;
        profile.burst_max_bytes = 128u * 1024u;
        profile.guard_pause_max_ms = 1000;
        profile.backoff_factor = 1.5;
        known = true;
    } else if (name == "balanced" || name.empty()) {
        known = true;
    }
    out = profile;
    return known;
}

void StealthSession::set_offsets_source(std::string_view source) {
    offsets_source_.assign(source.data(), source.size());
}

void StealthSession::set_injection_state(std::string_view state, bool injected) {
    injection_state_.assign(state.data(), state.size());
    injected_ = injected;
}

void StealthSession::set_executor_start(std::uintptr_t start, bool in_module,
                                         std::string_view module, std::uintptr_t entry,
                                         std::string_view thread_name) {
    executor_start_ = start;
    executor_in_module_ = in_module;
    executor_module_.assign(module.data(), module.size());
    executor_entry_ = entry;
    executor_thread_name_.assign(thread_name.data(), thread_name.size());
}

void StealthSession::set_mapped_image(std::string_view report) {
    mapped_image_.assign(report.data(), report.size());
}

void StealthSession::set_audit(bool enabled, const AuditFacts& facts) {
    audit_enabled_ = enabled;
    audit_facts_ = facts;
}

void StealthSession::set_disguise(std::string_view disguise) {
    disguise_.assign(disguise.data(), disguise.size());
}

void StealthSession::set_markers_report(std::string_view report) {
    markers_report_.assign(report.data(), report.size());
}

void StealthSession::set_integrity_report(std::string_view report) {
    integrity_report_.assign(report.data(), report.size());
}

void StealthSession::set_self_check(std::string_view report) {
    self_check_.assign(report.data(), report.size());
}

void StealthSession::set_injected_traffic(std::uint64_t scripts, std::uint64_t bytes_sent,
                                          std::uint64_t bytes_back, std::string_view last_error) {
    stats_.scripts_sent = scripts;
    stats_.script_bytes_sent = bytes_sent;
    stats_.script_bytes_back = bytes_back;
    injection_last_error_.assign(last_error.data(), last_error.size());
}

void StealthSession::set_in_client_writes(std::uint64_t writes, std::uint32_t thread_id) {
    in_client_writes_ = writes;
    client_thread_ = thread_id;
}

void StealthSession::set_in_client_loops(std::uint32_t loops_started, std::uint64_t writes,
                                         bool running, bool stopped) {
    loops_started_ = loops_started;
    loop_writes_ = writes;
    loop_running_ = running;
    loop_stopped_ = stopped;
}

void StealthSession::set_in_client_loops_report(std::string_view report) {
    loops_report_.assign(report.data(), report.size());
}

void StealthSession::set_in_client_calls(std::uint32_t calls, std::uint32_t thread_id) {
    in_client_calls_ = calls;
    calls_thread_ = thread_id;
}

void StealthSession::set_integrity_reapply(std::uint64_t reapplied, std::string_view report) {
    integrity_reapplied_ = reapplied;
    integrity_reapply_.assign(report.data(), report.size());
}

void StealthSession::set_mailbox_clears(std::uint64_t clears, bool wiped,
                                         std::string_view wipe_detail) {
    mailbox_clears_ = clears;
    mailbox_wiped_ = wiped;
    mailbox_wipe_detail_.assign(wipe_detail.data(), wipe_detail.size());
}

void StealthSession::set_driver_cleanup(std::string_view report) {
    driver_cleanup_.assign(report.data(), report.size());
}

void StealthSession::collect_decoy_regions() {
    decoy_regions_.clear();

    // Walk the target's address space with NtQueryVirtualMemory and keep its
    // readable regions as the pool for decoy pages.
    constexpr std::uintptr_t kFirstUserPage = 0x10000;
    constexpr std::uintptr_t kLastUserAddress = 0x7FFFFFFFFFFFull;
    std::uintptr_t cursor = kFirstUserPage;
    int failures = 0;
    for (int i = 0; i < 4096 && cursor < kLastUserAddress && decoy_regions_.size() < 1024; ++i) {
        Region region;
        if (!query_region(cursor, region)) {
            if (++failures > 8) break;
            cursor += 0x1000;
            continue;
        }
        failures = 0;
        if (region.readable) decoy_regions_.push_back({region.base, region.size});
        const std::uintptr_t next = region.base + region.size;
        if (next <= cursor) break;
        cursor = next;
    }
    next_decoy_recollect_ms_ =
        now_ms() + static_cast<double>(stealth::random_between(kMinDecoyRecollectMs,
                                                               kMaxDecoyRecollectMs + 1));
}

void StealthSession::recollect_decoy_regions() {
    // Drop the entries that are no longer readable.
    std::vector<DecoyRegion> kept;
    kept.reserve(decoy_regions_.size());
    for (const DecoyRegion& entry : decoy_regions_) {
        Region region;
        if (!query_region(entry.base, region)) continue;
        if (!region.readable) continue;
        kept.push_back(entry);
    }
    decoy_regions_.swap(kept);

    // Walk the address space again for the regions that are committed now.
    collect_decoy_regions();
    ++stats_.decoy_recollects;
}

bool StealthSession::decoy_read() {
    if (!pid_ || !prepare()) return false;
    if (!decoy_regions_ready_) {
        decoy_regions_ready_ = true;
        collect_decoy_regions();
    } else if (now_ms() >= next_decoy_recollect_ms_) {
        recollect_decoy_regions();
    }
    if (decoy_regions_.empty()) return false;

    // A random page of a random committed region, a small random read.
    const DecoyRegion& region = decoy_regions_[stealth::random_between(
        0, static_cast<std::uint32_t>(decoy_regions_.size()))];
    std::size_t pages = region.size / 0x1000;
    if (pages == 0) return false;
    if (pages > 0xFFFFFFFFu) pages = 0xFFFFFFFFu;
    const std::size_t page = stealth::random_between(0, static_cast<std::uint32_t>(pages));
    const std::uintptr_t address = region.base + page * 0x1000;
    const std::size_t size = stealth::random_between(8u, 65u);  // 8 - 64 bytes

    std::uint8_t scratch[64] = {};
    std::size_t got = 0;
    wait_for_rate();
    std::int32_t status = 0;
    if (driver_active_) {
        driver_.read(address, scratch, size, got, status);
    } else {
        status = sys::read_memory(handle_, address, scratch, size, &got);
    }
    ++stats_.syscalls;
    ++stats_.decoys;
    if (driver_active_) ++stats_.driver_reads;
    last_activity_ms_ = now_ms();
    if (status < 0 || got == 0) {
        ++stats_.failed_reads;
        return false;
    }
    stats_.decoy_bytes += got;
    return true;
}

void StealthSession::watch_guard(const std::vector<GuardWatch::Module>& modules) {
    guard_.attach(pid_, modules);
}

void StealthSession::wait_for_rate() {
    if (rate_per_second_ == 0) return;
    const double now = now_ms();
    if (rate_window_start_ms_ <= 0.0 || now - rate_window_start_ms_ >= 1000.0) {
        rate_window_start_ms_ = now;
        rate_window_reads_ = 0;
    }
    if (rate_window_reads_ >= rate_per_second_) {
        // The cap would be crossed: sleep briefly until the second is over.
        const double wait = rate_window_start_ms_ + 1000.0 - now;
        if (wait > 0.0) {
            Sleep(static_cast<DWORD>(wait + 0.5));
            stats_.rate_sleep_ms += wait;
        }
        ++stats_.rate_throttles;
        rate_window_start_ms_ = now_ms();
        rate_window_reads_ = 0;
    }
    ++rate_window_reads_;
}

void StealthSession::wait_for_guard() {
    // The guard is running its check: skip reads (pause) until it settles, with a
    // cap on the pause.
    if (!guard_.active()) return;
    const double started = now_ms();
    ++stats_.guard_pauses;
    while (guard_.active() && now_ms() - started < static_cast<double>(guard_pause_max_ms_)) {
        Sleep(stealth::random_between(5, 15));
    }
    stats_.guard_pause_total_ms += now_ms() - started;
}

bool StealthSession::query_region(std::uintptr_t address, Region& out) {
    out = {};
    if (!pid_ || !address) return false;
    if (!prepare()) return false;

    MemoryBasicInformation info{};
    if (driver_active_) {
        // The same page check, asked through the kernel helper driver: it
        // queries the client with its kernel handle (no handle in this pid).
        DriverMemoryInfo raw{};
        std::int32_t status = 0;
        driver_.query_region(address, raw, status);
        ++stats_.syscalls;
        ++stats_.driver_queries;
        last_activity_ms_ = now_ms();
        if (status < 0 || raw.region_size == 0) return false;
        info.base_address = raw.base_address;
        info.allocation_base = raw.allocation_base;
        info.allocation_protect = raw.allocation_protect;
        info.region_size = raw.region_size;
        info.state = raw.state;
        info.protect = raw.protect;
        info.type = raw.type;
    } else {
        std::size_t returned = 0;
        const auto status =
            sys::query_virtual_memory(handle_, address, &info, sizeof(info), &returned);
        ++stats_.syscalls;
        ++stats_.virtual_queries;
        last_activity_ms_ = now_ms();
        if (status < 0 || info.region_size == 0) return false;
    }

    out.base = info.base_address;
    out.size = static_cast<std::size_t>(info.region_size);
    out.readable = page_readable(info.state, info.protect);
    out.state = info.state;
    out.protect = info.protect;
    ++stats_.regions;
    if (!out.readable) ++stats_.regions_unreadable;
    return true;
}

bool StealthSession::read(std::uintptr_t address, void* buffer, std::size_t size) {
    if (!pid_ || !address || size == 0) return false;
    wait_for_guard();
    if (!prepare()) return false;

    // The latency has settled: ease back out of the back-off.
    if (backoff_ && now_ms() >= backoff_until_ms_) backoff_ = false;

    // Query every region the range touches first: a free, reserved, guard or
    // no-access region would make the read fail, so no read is issued.
    const std::uintptr_t end = address + size;
    std::uintptr_t cursor = address;
    while (cursor < end) {
        Region region;
        if (!query_region(cursor, region)) return false;
        if (!region.readable) return false;
        const std::uintptr_t next = region.base + region.size;
        if (next <= cursor) return false;
        cursor = next;
    }

    auto* out = static_cast<std::uint8_t*>(buffer);
    std::size_t head = 0;  // bytes filled from the start of the range
    std::size_t tail = 0;  // bytes filled from the end of the range
    while (head + tail < size) {
        // Keep the burst under its cap: a chunk never crosses it, and a burst
        // that has reached it ends so the remaining bytes open a new one.
        if (burst_bytes_ >= burst_cap_) {
            close_burst(true);
            if (!prepare()) return false;
        }
        const std::size_t room = burst_cap_ - burst_bytes_;
        const std::size_t chunk = (std::min)(next_chunk(size - head - tail), room);
        // A backward burst fills the buffer from its end: each chunk sits just
        // below the bytes already read, so the range is read from its end
        // toward its start. A burst can change mid-range (a burst that reaches
        // its cap ends), so both ends are tracked apart.
        const std::size_t offset = backward_ ? (size - tail - chunk) : head;
        stats_.chunk_min = (stats_.chunk_min == 0) ? chunk : (std::min)(stats_.chunk_min, chunk);
        stats_.chunk_max = (std::max)(stats_.chunk_max, chunk);

        wait_for_rate();
        std::size_t got = 0;
        const double started = now_ms();
        std::int32_t status = 0;
        if (driver_active_) {
            driver_.read(address + offset, out + offset, chunk, got, status);
        } else {
            status = sys::read_memory(handle_, address + offset, out + offset, chunk, &got);
        }
        const double elapsed = now_ms() - started;

        ++stats_.syscalls;
        if (driver_active_) ++stats_.driver_reads;
        else ++stats_.read_syscalls;
        stats_.syscall_total_ms += elapsed;
        if (stats_.read_syscalls == 1) {
            stats_.syscall_min_ms = elapsed;
            stats_.syscall_max_ms = elapsed;
        } else {
            stats_.syscall_min_ms = (std::min)(stats_.syscall_min_ms, elapsed);
            stats_.syscall_max_ms = (std::max)(stats_.syscall_max_ms, elapsed);
        }
        last_activity_ms_ = now_ms();

        // Track the recent norm of read latency: a read far slower than the norm
        // (a sign that the guard or anti-tamper is probing) starts a back-off.
        if (norm_ms_ <= 0.0) {
            norm_ms_ = elapsed;
        } else if (elapsed > (std::max)(norm_ms_, kMinLatencyNormMs) * backoff_factor_) {
            if (!backoff_) {
                backoff_ = true;
                ++stats_.backoffs;
                stats_.backoff_trigger_ms = elapsed;
                backoff_until_ms_ = now_ms() + static_cast<double>(
                    stealth::random_between(kMinBackoffMs, kMaxBackoffMs + 1));
            }
            norm_ms_ = norm_ms_ * 0.99 + elapsed * 0.01;
        } else {
            norm_ms_ = norm_ms_ * 0.9 + elapsed * 0.1;
        }

        if (status < 0 || got == 0) {
            ++stats_.failed_reads;
            return false;
        }
        if (backward_) tail += got;
        else head += got;
        burst_bytes_ += got;

        // A jittered pause before the next chunk's system call; while backing
        // off the pause is much longer.
        if (head + tail < size) {
            const std::uint32_t pause =
                backoff_ ? stealth::random_between(kBackoffPauseMinMs, kBackoffPauseMaxMs + 1)
                         : stealth::random_between(pause_min_ms_, pause_max_ms_ + 1);
            if (pause > 0) Sleep(pause);
            else SwitchToThread();
            const double pause_ms = static_cast<double>(pause);
            stats_.pause_min_ms =
                (stats_.pauses == 0) ? pause_ms : (std::min)(stats_.pause_min_ms, pause_ms);
            stats_.pause_max_ms = (std::max)(stats_.pause_max_ms, pause_ms);
            ++stats_.pauses;
        }
    }

    // Interleave decoy reads of random committed pages after this real read.
    for (std::uint32_t i = 0; i < decoys_per_read_; ++i) {
        if (!decoy_read()) break;
    }
    if (burst_open_ && burst_bytes_ >= burst_cap_) close_burst(true);
    return true;
}

bool StealthSession::query_basic_information(std::uintptr_t& peb_base) {
    peb_base = 0;
    if (!pid_ || !prepare()) return false;

    ProcessBasicInformation basic{};
    if (driver_active_) {
        // The PEB lookup through the kernel helper driver's kernel handle.
        DriverBasicInfo raw{};
        std::int32_t status = 0;
        driver_.basic_information(raw, status);
        ++stats_.syscalls;
        last_activity_ms_ = now_ms();
        if (status < 0 || !raw.peb_base) return false;
        basic.peb_base = raw.peb_base;
        peb_base = basic.peb_base;
        return true;
    }

    std::uint32_t returned = 0;
    auto status = sys::query_information_process(handle_, 0 /*ProcessBasicInformation*/, &basic,
                                                 sizeof(basic), &returned);
    ++stats_.syscalls;
    ++stats_.query_syscalls;
    last_activity_ms_ = now_ms();

    // If the limited query right is refused for the PEB lookup, reopen with the
    // non-limited query right (still read-only) and try once more.
    if (status == kAccessDenied && !escalated_) {
        escalated_ = true;
        stats_.query_escalated = true;
        mask_ = kQueryMask;
        close_burst();
        if (!open_burst()) return false;
        status = sys::query_information_process(handle_, 0, &basic, sizeof(basic), &returned);
        ++stats_.syscalls;
        ++stats_.query_syscalls;
        last_activity_ms_ = now_ms();
    }
    if (status < 0 || !basic.peb_base) return false;
    peb_base = basic.peb_base;
    return true;
}

bool StealthSession::image_path(std::wstring& out) {
    out.clear();
    std::uintptr_t peb = 0;
    if (!query_basic_information(peb) || !peb) return false;

    // PEB.ProcessParameters at 0x20; RTL_USER_PROCESS_PARAMETERS.ImagePathName at
    // 0x60 (UNICODE_STRING: Length at 0, Buffer at 8).
    const std::uintptr_t parameters = read_pointer(*this, peb + 0x20);
    if (!parameters) return false;
    std::uint16_t length = 0;
    if (!read(parameters + 0x60, &length, sizeof(length)) || length == 0 || length > 4096) {
        return false;
    }
    const std::uintptr_t buffer = read_pointer(*this, parameters + 0x60 + 8);
    if (!buffer) return false;
    std::wstring path(static_cast<std::size_t>(length) / sizeof(wchar_t), L'\0');
    if (!read(buffer, path.data(), path.size() * sizeof(wchar_t))) return false;
    out.swap(path);
    return true;
}

void StealthSession::tick() {
    if (idle_expired()) close_burst();
}

void StealthSession::settle() {
    if (!burst_open_) return;
    const double remaining = burst_idle_ms_ - (now_ms() - last_activity_ms_);
    if (remaining > 0.0) Sleep(static_cast<DWORD>(remaining + 1.0));
    close_burst();
}

void StealthSession::end_burst() {
    close_burst();
}

void StealthSession::print_report() {
    end_burst();

    // Re-run the self-check now, when the report is printed and the run's reads
    // are done: log lines, script prints and report strings have been added to
    // the heap and to files since the startup check. A re-check that cannot run
    // is reported as unknown, not clear.
    SelfCheck recheck;
    run_self_check(recheck);

    // What a handle-enumeration scan would see now that the burst's handle is
    // closed (between bursts).
    HandleCheck handles;
    run_handle_check(pid_, !burst_open_, handles);

    const Stats& s = stats_;
    const std::uint32_t mask = s.query_escalated ? kQueryMask : kSmallestMask;

    LOG_INFO("stealth session report");
    report_print("stealth session report\n");
    if (driver_active_) {
        const std::string driver_text(driver_.path_text());
        if (s.driver_write_fallbacks > 0) {
            report_print("  read path             : kernel helper driver \"%s\" (%llu reads, %llu "
                         "region queries, %llu writes through the driver, %llu writes through the "
                         "user-mode handle after a driver write failed; the driver opened the "
                         "client in the kernel, no handle to the client in the loader's pid)\n",
                         driver_text.empty() ? "unknown" : driver_text.c_str(),
                         static_cast<unsigned long long>(s.driver_reads),
                         static_cast<unsigned long long>(s.driver_queries),
                         static_cast<unsigned long long>(s.driver_writes),
                         static_cast<unsigned long long>(s.driver_write_fallbacks));
        } else {
            report_print("  read path             : kernel helper driver \"%s\" (%llu reads, %llu "
                         "region queries, %llu writes through the driver; the driver opened the "
                         "client in the kernel, no handle to the client in the loader's pid)\n",
                         driver_text.empty() ? "unknown" : driver_text.c_str(),
                         static_cast<unsigned long long>(s.driver_reads),
                         static_cast<unsigned long long>(s.driver_queries),
                         static_cast<unsigned long long>(s.driver_writes));
        }
    } else if (!driver_fallback_.empty()) {
        report_print("  read path             : user-mode handle (--driver could not be used: %s; "
                     "reads and writes through Aether's user-mode handles)\n",
                     driver_fallback_.c_str());
    } else {
        report_print("  read path             : user-mode handle (no --driver; the client's handle "
                     "is open only during bursts, and writes go through a write handle)\n");
    }
    report_print("  driver cleanup        : %s\n",
                 driver_cleanup_.empty()
                     ? "none (no leftover RuntimeBrokerHelper service key or loaded helper "
                       "driver was found at startup)"
                     : driver_cleanup_.c_str());
    report_print("  handle rights        : %s (0x%X)\n", mask_text(mask).c_str(), mask);
    if (s.query_escalated) {
        report_print(
            "  query right          : PEB lookup refused PROCESS_QUERY_LIMITED_INFORMATION, "
            "used PROCESS_QUERY_INFORMATION\n");
    }
    report_print("  handle opens / closes: %llu / %llu\n",
                 static_cast<unsigned long long>(s.opens),
                 static_cast<unsigned long long>(s.closes));
    report_print("  mask mix             : %llu bursts with PROCESS_VM_READ | "
                 "PROCESS_QUERY_LIMITED_INFORMATION, %llu with PROCESS_VM_READ | "
                 "PROCESS_QUERY_INFORMATION\n",
                 static_cast<unsigned long long>(s.bursts_limited_mask),
                 static_cast<unsigned long long>(s.bursts_query_mask));
    report_print(
        "  syscalls             : %llu (NtReadVirtualMemory %llu, decoy reads %llu, "
        "NtQueryInformationProcess %llu, NtQueryVirtualMemory %llu)\n",
        static_cast<unsigned long long>(s.syscalls),
        static_cast<unsigned long long>(s.read_syscalls),
        static_cast<unsigned long long>(s.decoys),
        static_cast<unsigned long long>(s.query_syscalls),
        static_cast<unsigned long long>(s.virtual_queries));
    report_print("  stub pages           : %u used (the stub page moves after 200-2000 system "
                "calls)\n",
                static_cast<unsigned>(sys::stub_page_count()));
    report_print("  working set          : %llu trims, before %.1f MB, after %.1f MB (empty working "
                "set + heap compact between bursts)\n",
                static_cast<unsigned long long>(s.trims),
                static_cast<double>(s.trim_before_bytes) / (1024.0 * 1024.0),
                static_cast<double>(s.trim_after_bytes) / (1024.0 * 1024.0));
    report_print("  page checks          : %llu regions queried, %llu unreadable "
                "(free, reserved, guard or no-access)\n",
                static_cast<unsigned long long>(s.regions),
                static_cast<unsigned long long>(s.regions_unreadable));
    report_print("  failed reads         : %llu (read syscalls that returned an error; pages are "
                "checked first)\n",
                static_cast<unsigned long long>(s.failed_reads));
    report_print("  guard pauses         : %llu pauses, %.0f ms total (reads skipped while the "
                "client's guard was running its check)\n",
                static_cast<unsigned long long>(s.guard_pauses), s.guard_pause_total_ms);
    report_print("  decoy reads          : %llu (%u per real read; %llu bytes on random committed "
                "pages)\n",
                static_cast<unsigned long long>(s.decoys), static_cast<unsigned>(decoys_per_read_),
                static_cast<unsigned long long>(s.decoy_bytes));
    report_print("  decoy pool           : %llu recollects, %zu regions now (every 1-5 minutes)\n",
                static_cast<unsigned long long>(s.decoy_recollects), decoy_regions_.size());
    report_print("  stealth profile      : %s (decoys %u, pauses %u-%u ms, bursts %zu-%zu bytes, "
                "guard pause %u ms, back-off factor %.1f)\n",
                profile_name_.c_str(), static_cast<unsigned>(decoys_per_read_), pause_min_ms_,
                pause_max_ms_, burst_min_bytes_, burst_max_bytes_,
                static_cast<unsigned>(guard_pause_max_ms_), backoff_factor_);
    if (s.bursts > 0) {
        const double burst_mean =
            static_cast<double>(s.burst_bytes_total) / static_cast<double>(s.bursts);
        report_print("  burst profile        : %llu bursts (%llu capped), real bytes per burst "
                    "min %zu, max %zu, mean %.0f (cap %zu - %zu bytes)\n",
                    static_cast<unsigned long long>(s.bursts),
                    static_cast<unsigned long long>(s.bursts_capped), s.burst_bytes_min,
                    s.burst_bytes_max, burst_mean, burst_min_bytes_, burst_max_bytes_);
    } else {
        report_print("  burst profile        : no burst with real reads (cap %zu - %zu bytes)\n",
                    burst_min_bytes_, burst_max_bytes_);
    }
    report_print("  backward bursts       : %llu of %llu bursts (chunks read from the end of the "
                "range toward its start, one burst in three)\n",
                static_cast<unsigned long long>(s.bursts_backward),
                static_cast<unsigned long long>(s.bursts));
    if (s.read_syscalls > 0) {
        report_print("  chunk size range     : %zu - %zu bytes\n", s.chunk_min, s.chunk_max);
        const double mean = s.syscall_total_ms / static_cast<double>(s.read_syscalls);
        report_print("  syscall timing       : min %.3f ms, max %.3f ms, mean %.3f ms\n",
                    s.syscall_min_ms, s.syscall_max_ms, mean);
    } else {
        report_print("  chunk size range     : no reads\n");
        report_print("  syscall timing       : no reads\n");
    }
    report_print("  latency back-off     : %llu back-offs, trigger latency %.3f ms (recent norm "
                "%.3f ms; pauses 5-20 ms and a quarter of the burst caps while backing off)\n",
                static_cast<unsigned long long>(s.backoffs), s.backoff_trigger_ms, norm_ms_);
    if (rate_per_second_ > 0) {
        report_print("  read rate             : cap %u read syscalls/s, throttled %llu times, "
                    "slept %.0f ms total\n",
                    static_cast<unsigned>(rate_per_second_),
                    static_cast<unsigned long long>(s.rate_throttles), s.rate_sleep_ms);
    } else {
        report_print("  read rate             : no cap (--rate <n> caps read syscalls per second)\n");
    }
    if (s.pauses > 0) {
        report_print("  pause between calls  : min %.0f ms, max %.0f ms (%llu pauses)\n",
                    s.pause_min_ms, s.pause_max_ms, static_cast<unsigned long long>(s.pauses));
    } else {
        report_print("  pause between calls  : none (no multi-chunk reads)\n");
    }
    report_print("  writes               : %llu\n", static_cast<unsigned long long>(s.writes));
    report_print("  page protection changes: %llu\n",
                static_cast<unsigned long long>(s.protection_changes));
    report_print("  offsets              : %s\n",
                offsets_source_.empty() ? "none" : offsets_source_.c_str());
    report_print("  injection            : %s\n",
                injection_state_.empty() ? "not run" : injection_state_.c_str());
    report_print("  mapped image          : %s\n",
                mapped_image_.empty() ? "none (no executor image was mapped)"
                                      : mapped_image_.c_str());
    if (executor_start_ != 0) {
        const std::string thread_name =
            executor_thread_name_.empty()
                ? std::string("not set (the executor could not name its thread)")
                : "\"" + executor_thread_name_ + "\"";
        if (executor_in_module_) {
            report_print("  executor start        : 0x%llX inside the module (%s): a jump stub in "
                        "the client's module jumped to the payload entry at 0x%llX; thread name "
                        "%s\n",
                        static_cast<unsigned long long>(executor_start_),
                        executor_module_.empty() ? "name unknown" : executor_module_.c_str(),
                        static_cast<unsigned long long>(executor_entry_), thread_name.c_str());
        } else {
            report_print("  executor start        : 0x%llX outside the module (started at the "
                        "payload entry; no stub in the client's module); thread name %s\n",
                        static_cast<unsigned long long>(executor_start_), thread_name.c_str());
        }
    } else {
        report_print("  executor start        : none (the loader stayed external, or injection "
                    "failed)\n");
    }
    report_print("  integrity checks     : %s\n",
                integrity_report_.empty()
                    ? "not run (no injection, or it failed before the checks were patched)"
                    : integrity_report_.c_str());
    report_print("  injected scripts      : %llu sent, %llu bytes to the client, %llu bytes back, "
                "last error: %s\n",
                static_cast<unsigned long long>(s.scripts_sent),
                static_cast<unsigned long long>(s.script_bytes_sent),
                static_cast<unsigned long long>(s.script_bytes_back),
                injection_last_error_.empty() ? "none" : injection_last_error_.c_str());
    // The mailbox line: the clears after answers were read, and the final wipe
    // of the whole page before it was freed.
    std::string mailbox_wipe;
    if (mailbox_wiped_) {
        mailbox_wipe = "final wipe: the whole mailbox page was zeroed before it was freed";
    } else if (!mailbox_wipe_detail_.empty()) {
        mailbox_wipe = "final wipe: not done (" + mailbox_wipe_detail_ + ")";
    } else {
        mailbox_wipe = "final wipe: none (no executor mailbox was mapped)";
    }
    if (mailbox_clears_ == 0) {
        report_print("  mailbox               : not cleared (no answer was read); %s\n",
                    mailbox_wipe.c_str());
    } else {
        report_print("  mailbox               : %llu clears (script, output and error zeroed and their "
                    "lengths reset after the answer was read); %s\n",
                    static_cast<unsigned long long>(mailbox_clears_), mailbox_wipe.c_str());
    }
    if (client_thread_ != 0) {
        report_print("  in-client writes      : %llu writes by the client thread %u (the executor "
                    "thread inside the client: Part.Position, Part.Size, Part.Color, Part.Anchored, "
                    "Humanoid.WalkSpeed, Humanoid.JumpPower, Humanoid.Jump and Instance.new)\n",
                    static_cast<unsigned long long>(in_client_writes_), client_thread_);
    } else {
        report_print("  in-client writes      : none (the loader stayed external; the write APIs "
                    "only warn)\n");
    }
    report_print("  in-client loops        : %s\n",
                loops_report_.empty()
                    ? "none started (--loop <path> runs one inside the client's executor)"
                    : loops_report_.c_str());
    if (in_client_calls_ == 0) {
        report_print("  in-client calls        : none (no client method was called in the "
                    "in-client executor)\n");
    } else {
        report_print("  in-client calls        : %u calls by the client thread %u (Instance:Destroy, "
                    "Humanoid:TakeDamage)\n",
                    static_cast<unsigned>(in_client_calls_), calls_thread_);
    }
    report_print("  integrity re-apply     : %s\n",
                integrity_reapply_.empty()
                    ? "not run (no injection, or the sites were not patched)"
                    : integrity_reapply_.c_str());
    report_print("  disguise             : %s\n",
                disguise_.empty() ? "none" : disguise_.c_str());
    report_print("  anti-tamper markers : %s\n",
                markers_report_.empty() ? "unknown (not scanned)" : markers_report_.c_str());
    report_print("  scrubbed strings     : %zu narrow literals and %zu wide literals XORed in the "
                "loader's own image; %zu heap hits XORed in the loader's own heaps\n",
                scrubbed_count(), scrubbed_wide_count(), scrubbed_heap_count());
    report_print("  self-check           : at startup: %s; at the report: %s\n",
                self_check_.empty() ? "unknown (not run)" : self_check_.c_str(),
                self_check_summary(recheck).c_str());
    report_print("  client handles       : %s (handle-enumeration scan view)\n",
                handle_check_summary(handles).c_str());
    report_print("  loader path          : 0 user-mode API calls (process list: "
                "NtQuerySystemInformation, image path: PEB, version: PE version resource via "
                "NtOpenFile / NtReadFile)\n");
    if (injected_) {
        report_print("  confirmed            : the session was read-only (no write, no "
                    "page-protection change); the loader injected through its own handle\n");
    } else {
        report_print("  confirmed            : read-only - only NtReadVirtualMemory and "
                    "NtQueryInformationProcess were used; no write and no page-protection change\n");
    }
    // The --audit checklist: one line per known detection point with what was
    // observed, each clear, visible or unknown (...); it goes to the console
    // and, with --report, to the report file.
    if (audit_enabled_) {
        print_audit(audit_facts_, handles, recheck, driver_active_, driver_fallback_);
    }
    std::fflush(stdout);
}

}  // namespace aether
