#include "guard_watch.hpp"

#include "scrub.hpp"
#include "syscall.hpp"

namespace aether {
namespace {

constexpr std::uint32_t kStatusInfoLengthMismatch = 0xC0000004u;
constexpr std::uint32_t kStatusBufferOverflow = 0x80000005u;
constexpr std::uint32_t kThreadRunning = 2;

// How often the process list is sampled; between samples the last result holds.
constexpr double kSampleIntervalMs = 50.0;

// Placeholder guard names, like the signature patterns.
constexpr std::string_view kGuardNames[] = {"hyperion", "byfron", "guard"};

std::uint32_t load32(const std::uint8_t* data, std::size_t offset) {
    return static_cast<std::uint32_t>(data[offset]) |
           (static_cast<std::uint32_t>(data[offset + 1]) << 8) |
           (static_cast<std::uint32_t>(data[offset + 2]) << 16) |
           (static_cast<std::uint32_t>(data[offset + 3]) << 24);
}

std::uint64_t load64(const std::uint8_t* data, std::size_t offset) {
    std::uint64_t value = 0;
    std::memcpy(&value, data + offset, sizeof(value));
    return value;
}

std::uintptr_t load_pointer(const std::uint8_t* data, std::size_t offset) {
    return static_cast<std::uintptr_t>(load64(data, offset));
}

double now_ms() {
    return std::chrono::duration<double, std::milli>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

char fold(char c) {
    if (c >= 'A' && c <= 'Z') return static_cast<char>(c - 'A' + 'a');
    return c;
}

bool contains_ci(std::string_view text, std::string_view needle) {
    if (needle.empty() || needle.size() > text.size()) return false;
    for (std::size_t i = 0; i + needle.size() <= text.size(); ++i) {
        bool match = true;
        for (std::size_t j = 0; j < needle.size(); ++j) {
            if (fold(text[i + j]) != fold(needle[j])) {
                match = false;
                break;
            }
        }
        if (match) return true;
    }
    return false;
}

std::size_t ansi_length(const char* text, std::size_t max) {
    std::size_t length = 0;
    while (length < max && text[length] != '\0') ++length;
    return length;
}

// Finds the SYSTEM_PROCESS_INFORMATION entry of `pid` in the process list.
bool process_entry(std::uint32_t pid, std::vector<std::uint8_t>& buffer, std::size_t& entry) {
    std::uint32_t capacity = 256u * 1024u;
    for (int attempt = 0; attempt < 8; ++attempt) {
        buffer.assign(capacity, 0);
        std::uint32_t needed = 0;
        const auto status = sys::query_system_information(
            5 /*SystemProcessInformation*/, buffer.data(), capacity, &needed);
        const std::uint32_t code = static_cast<std::uint32_t>(status);
        if (code == kStatusInfoLengthMismatch || code == kStatusBufferOverflow) {
            const std::uint32_t grown = capacity * 2u;
            capacity = (std::max)(grown, needed + 64u * 1024u);
            continue;
        }
        if (status < 0) return false;

        std::size_t offset = 0;
        while (offset + 0x100 <= capacity) {
            const std::uint32_t next = load32(buffer.data(), offset);
            const std::uintptr_t unique = load_pointer(buffer.data(), offset + 0x50);
            if (static_cast<std::uint32_t>(unique) == pid) {
                entry = offset;
                return true;
            }
            if (next == 0) break;
            offset += next;
        }
        return false;
    }
    return false;
}

// NtQuerySystemInformation(SystemModuleInformation = 11): RTL_PROCESS_MODULES.
bool guard_driver_loaded() {
    std::uint32_t capacity = 256u * 1024u;
    for (int attempt = 0; attempt < 8; ++attempt) {
        std::vector<std::uint8_t> buffer(capacity);
        std::uint32_t needed = 0;
        const auto status = sys::query_system_information(
            11 /*SystemModuleInformation*/, buffer.data(), capacity, &needed);
        const std::uint32_t code = static_cast<std::uint32_t>(status);
        if (code == kStatusInfoLengthMismatch || code == kStatusBufferOverflow) {
            const std::uint32_t grown = capacity * 2u;
            capacity = (std::max)(grown, needed + 64u * 1024u);
            continue;
        }
        if (status < 0) return false;

        const std::uint32_t count = load32(buffer.data(), 0);
        if (count == 0 || count > 4096) return false;
        for (std::uint32_t i = 0; i < count; ++i) {
            // RTL_PROCESS_MODULE_INFORMATION is 0x128 bytes, FullPathName at 0x28.
            const std::size_t entry = 8u + static_cast<std::size_t>(i) * 0x128u;
            if (entry + 0x128u > capacity) break;
            const char* path = reinterpret_cast<const char*>(buffer.data() + entry + 0x28);
            const std::string name(path, ansi_length(path, 256));
            for (const std::string_view guard : kGuardNames) {
                // The guard names may have been scrubbed in the loader's image.
                if (contains_ci(name, unscrub(guard))) return true;
            }
        }
        return false;
    }
    return false;
}

}  // namespace

bool GuardWatch::in_modules(std::uintptr_t address) const {
    for (const Module& module : modules_) {
        if (module.base != 0 && address >= module.base && address < module.base + module.size) {
            return true;
        }
    }
    return false;
}

bool GuardWatch::sample_threads(std::vector<ThreadSample>& out) const {
    out.clear();
    if (pid_ == 0) return false;
    std::vector<std::uint8_t> buffer;
    std::size_t entry = 0;
    if (!process_entry(pid_, buffer, entry)) return false;

    // SYSTEM_PROCESS_INFORMATION, x64: NumberOfThreads at 0x04, thread entries
    // from 0x100, SYSTEM_THREAD_INFORMATION is 0x50 bytes: KernelTime at 0x00,
    // UserTime at 0x08, StartAddress at 0x20, ThreadState at 0x44.
    const std::uint32_t count = load32(buffer.data(), entry + 0x04);
    if (count == 0 || count > 0x1000) return true;
    const std::size_t available =
        buffer.size() > entry + 0x100 ? (buffer.size() - entry - 0x100) / 0x50 : 0;
    const std::uint32_t limit = (std::min)(count, static_cast<std::uint32_t>(available));
    for (std::uint32_t i = 0; i < limit; ++i) {
        const std::size_t thread = entry + 0x100 + static_cast<std::size_t>(i) * 0x50;
        ThreadSample sample;
        sample.start = load_pointer(buffer.data(), thread + 0x20);
        sample.cpu_time = load64(buffer.data(), thread + 0x00) + load64(buffer.data(), thread + 0x08);
        sample.state = load32(buffer.data(), thread + 0x44);
        out.push_back(sample);
    }
    return true;
}

void GuardWatch::attach(std::uint32_t pid, const std::vector<Module>& modules) {
    pid_ = pid;
    modules_ = modules;
    threads_.clear();
    driver_loaded_ = false;
    sampled_ = false;
    last_sample_ms_ = 0.0;
    active_ = false;
    if (pid_ == 0) return;

    driver_loaded_ = guard_driver_loaded();

    std::vector<ThreadSample> samples;
    if (!sample_threads(samples)) return;
    for (const ThreadSample& sample : samples) {
        if (sample.start == 0 || in_modules(sample.start)) continue;
        GuardThread guard;
        guard.start = sample.start;
        guard.cpu_time = sample.cpu_time;
        threads_.push_back(guard);
    }
}

bool GuardWatch::active() {
    if (threads_.empty()) return false;
    const double now = now_ms();
    if (sampled_ && now - last_sample_ms_ < kSampleIntervalMs) return active_;
    last_sample_ms_ = now;
    sampled_ = true;

    std::vector<ThreadSample> samples;
    if (!sample_threads(samples)) {
        active_ = false;
        return active_;
    }

    bool active = false;
    for (const ThreadSample& sample : samples) {
        for (GuardThread& guard : threads_) {
            if (guard.start != sample.start) continue;
            if (sample.state == kThreadRunning) active = true;
            if (sample.cpu_time > guard.cpu_time) active = true;
            guard.cpu_time = sample.cpu_time;
        }
    }
    active_ = active;
    return active_;
}

}  // namespace aether
