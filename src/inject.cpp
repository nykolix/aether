#include "inject.hpp"

#include "log.hpp"
#include "scrub.hpp"
#include "syscall.hpp"

namespace aether {
namespace {

// Placeholder names, like the signature patterns: fill them in from a
// disassembly of the client and its guard driver.
constexpr std::string_view kGuardNames[] = {"hyperion", "byfron", "guard"};

constexpr std::uint32_t kStatusInfoLengthMismatch = 0xC0000004u;
constexpr std::uint32_t kStatusBufferOverflow = 0x80000005u;
constexpr std::uint32_t kStatusTimeout = 0x00000102u;

// How long the loader waits for the payload to report ready or to end.
constexpr std::uint32_t kPayloadWaitMs = 2000;
constexpr std::uint32_t kPayloadPollMs = 5;

std::uint32_t load32(const std::uint8_t* data, std::size_t offset) {
    return static_cast<std::uint32_t>(data[offset]) |
           (static_cast<std::uint32_t>(data[offset + 1]) << 8) |
           (static_cast<std::uint32_t>(data[offset + 2]) << 16) |
           (static_cast<std::uint32_t>(data[offset + 3]) << 24);
}

std::uintptr_t load_pointer(const std::uint8_t* data, std::size_t offset) {
    std::uintptr_t value = 0;
    std::memcpy(&value, data + offset, sizeof(value));
    return value;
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

// A guard or no-access page: committed, with PAGE_GUARD or PAGE_NOACCESS.
bool guard_or_noaccess(const Region& region) {
    if (region.state != MEM_COMMIT) return false;
    if ((region.protect & PAGE_GUARD) != 0) return true;
    return (region.protect & 0xFFu) == PAGE_NOACCESS;
}

std::string protect_text(const Region& region) {
    if ((region.protect & PAGE_GUARD) != 0) return "PAGE_GUARD";
    return "PAGE_NOACCESS";
}

bool is_guard_name(std::string_view name) {
    for (const std::string_view guard : kGuardNames) {
        // The guard names may have been scrubbed in the loader's image.
        if (contains_ci(name, unscrub(guard))) return true;
    }
    return false;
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

// A thread that starts outside every loaded module is a sign of guard code.
bool threads_outside_modules(const Process& process,
                             const std::vector<Process::LoadedModule>& modules,
                             std::string& detail, bool& unreadable) {
    unreadable = false;
    std::vector<std::uint8_t> buffer;
    std::size_t entry = 0;
    if (!process_entry(process.pid(), buffer, entry)) {
        unreadable = true;
        return false;
    }

    // SYSTEM_PROCESS_INFORMATION, x64: NumberOfThreads at 0x04, thread entries
    // from 0x100, SYSTEM_THREAD_INFORMATION is 0x50 bytes, StartAddress at 0x20.
    const std::uint32_t count = load32(buffer.data(), entry + 0x04);
    if (count == 0 || count > 0x1000) return false;
    const std::size_t available =
        buffer.size() > entry + 0x100 ? (buffer.size() - entry - 0x100) / 0x50 : 0;
    const std::uint32_t limit = (std::min)(count, static_cast<std::uint32_t>(available));

    for (std::uint32_t i = 0; i < limit; ++i) {
        const std::size_t thread = entry + 0x100 + static_cast<std::size_t>(i) * 0x50;
        const std::uintptr_t start = load_pointer(buffer.data(), thread + 0x20);
        if (start == 0) continue;
        bool inside = false;
        for (const auto& module : modules) {
            if (module.base != 0 && start >= module.base && start < module.base + module.size) {
                inside = true;
                break;
            }
        }
        if (!inside) {
            char text[160];
            std::snprintf(text, sizeof(text), "thread starts outside the modules at 0x%llX",
                          static_cast<unsigned long long>(start));
            detail = text;
            return true;
        }
    }
    return false;
}

// NtQuerySystemInformation(SystemModuleInformation = 11): RTL_PROCESS_MODULES.
bool kernel_guard_driver(std::string& detail, bool& unreadable) {
    unreadable = false;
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
        if (status < 0) {
            unreadable = true;
            return false;
        }

        const std::uint32_t count = load32(buffer.data(), 0);
        if (count == 0 || count > 4096) {
            unreadable = true;
            return false;
        }
        for (std::uint32_t i = 0; i < count; ++i) {
            // RTL_PROCESS_MODULE_INFORMATION is 0x128 bytes, FullPathName at 0x28.
            const std::size_t entry = 8u + static_cast<std::size_t>(i) * 0x128u;
            if (entry + 0x128u > capacity) break;
            const char* path = reinterpret_cast<const char*>(buffer.data() + entry + 0x28);
            const std::string name(path, ansi_length(path, 256));
            if (is_guard_name(name)) {
                detail = "driver " + name;
                return true;
            }
        }
        return false;
    }
    unreadable = true;
    return false;
}

}  // namespace

std::string InjectCheck::verdict() const {
    std::string text;
    auto add = [&](const char* label) {
        if (!text.empty()) text += "; ";
        text += label;
    };
    if (hyperion_guard) add("anti-tamper guard");
    if (guard_pages) add("guard/no-access pages around modules");
    if (kernel_guard_driver) add("kernel guard driver");
    if (incomplete) add("a check could not be completed");
    return text.empty() ? "nothing found" : text;
}

void InjectCheck::print() const {
    if (hyperion_guard) LOG_WARN("injection check: anti-tamper guard: %s", hyperion_detail.c_str());
    if (guard_pages) LOG_WARN("injection check: guard/no-access pages: %s", pages_detail.c_str());
    if (kernel_guard_driver) {
        LOG_WARN("injection check: kernel guard driver: %s", driver_detail.c_str());
    }
    if (incomplete) LOG_WARN("injection check: incomplete: %s", incomplete_detail.c_str());
}

void check_injection(const Process& process, InjectCheck& out) {
    out = {};

    std::vector<Process::LoadedModule> modules;
    if (!process.modules(modules) || modules.empty()) {
        out.incomplete = true;
        out.incomplete_detail = "the module list could not be read";
        out.print();
        return;
    }

    // Guarded or no-access pages in and around each module: its image plus one
    // page on either side.
    for (const auto& module : modules) {
        if (module.base == 0 || module.size == 0) continue;
        const std::uintptr_t first = module.base;
        const std::uintptr_t last = module.base + module.size;
        const std::uintptr_t begin = first >= 0x1000 ? first - 0x1000 : first;
        const std::uintptr_t end = last + 0x1000;
        std::uintptr_t cursor = begin;
        while (cursor < end) {
            Region region;
            if (!process.region(cursor, region)) {
                out.incomplete = true;
                if (out.incomplete_detail.empty()) {
                    out.incomplete_detail = "a page query failed around a module";
                }
                break;
            }
            if (guard_or_noaccess(region)) {
                out.guard_pages = true;
                if (out.pages_detail.empty()) {
                    char text[256];
                    std::snprintf(text, sizeof(text), "%s at 0x%llX in %s",
                                  protect_text(region).c_str(),
                                  static_cast<unsigned long long>(region.base),
                                  wide_to_utf8(module.name).c_str());
                    out.pages_detail = text;
                }
            }
            const std::uintptr_t next = region.base + region.size;
            if (next <= cursor) break;
            cursor = next;
        }
    }

    // A guard module name in the loader list.
    for (const auto& module : modules) {
        const std::string name = wide_to_utf8(module.name);
        if (is_guard_name(name)) {
            out.hyperion_guard = true;
            out.hyperion_detail = "module " + name;
            break;
        }
    }

    // A thread that starts outside every module.
    std::string thread_detail;
    bool threads_unreadable = false;
    if (threads_outside_modules(process, modules, thread_detail, threads_unreadable)) {
        out.hyperion_guard = true;
        if (out.hyperion_detail.empty()) out.hyperion_detail = thread_detail;
    } else if (threads_unreadable) {
        out.incomplete = true;
        if (out.incomplete_detail.empty()) {
            out.incomplete_detail = "the thread list could not be read";
        }
    }

    // A guard driver in the kernel.
    std::string driver_detail;
    bool drivers_unreadable = false;
    if (kernel_guard_driver(driver_detail, drivers_unreadable)) {
        out.kernel_guard_driver = true;
        out.driver_detail = driver_detail;
    } else if (drivers_unreadable) {
        out.incomplete = true;
        if (out.incomplete_detail.empty()) {
            out.incomplete_detail = "the kernel driver list could not be read";
        }
    }

    out.print();
}

InjectedPayload::~InjectedPayload() {
    remove();
}

bool InjectedPayload::start(const Process& process, std::string& error) {
    remove();

    // The executor image: aether-exec.dll (the Luau VM plus the bootstrap).
    std::vector<std::uint8_t> image;
    std::string image_path;
    if (!load_exec_image(image, image_path, error)) return false;

    HANDLE handle = nullptr;
    const auto opened = sys::open_process(
        process.pid(), PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_CREATE_THREAD, &handle);
    if (opened < 0 || !handle) {
        error = "could not open the process with write and thread rights";
        return false;
    }

    ExecResult result;
    result.image_path = image_path;
    std::uintptr_t remote = 0;
    std::uintptr_t image_size = 0;
    std::uintptr_t mailbox = 0;
    if (!map_exec_image(process, handle, image, remote, image_size, mailbox, result, error)) {
        sys::close(handle);
        return false;
    }

    const std::uintptr_t entry = exec_image_entry(image, remote);
    if (entry == 0) {
        error = "the executor image has no entry point";
        sys::free_memory(handle, mailbox, kMailboxPageSize);
        sys::free_memory(handle, remote, static_cast<std::size_t>(image_size));
        sys::close(handle);
        return false;
    }

    HANDLE thread = nullptr;
    if (sys::create_thread(handle, entry, mailbox, &thread) < 0 || !thread) {
        error = "NtCreateThreadEx failed for the executor image";
        sys::free_memory(handle, mailbox, kMailboxPageSize);
        sys::free_memory(handle, remote, static_cast<std::size_t>(image_size));
        sys::close(handle);
        return false;
    }

    handle_ = handle;
    thread_ = thread;
    remote_ = remote;
    image_size_ = image_size;
    mailbox_ = mailbox;
    ready_ = false;
    result_ = result;

    // Wait until the mailbox says the Luau state started and the built-in test
    // script ran (or failed): read back through the read session.
    for (std::uint32_t waited = 0; waited <= kPayloadWaitMs; waited += kPayloadPollMs) {
        bool finished = false;
        if (read_exec_mailbox(process, mailbox_, result_, finished) && finished) {
            ready_ = result_.test_ran;
            if (!result_.test_ran) error = result_.error;
            return result_.test_ran;
        }
        Sleep(kPayloadPollMs);
    }
    error = "the executor image did not report the test script in time";
    return false;
}

bool InjectedPayload::run_script(const Process& process, std::string_view script,
                                 std::string& error) {
    error.clear();
    if (!ready_ || handle_ == nullptr || mailbox_ == 0) {
        error = "the executor is not running";
        return false;
    }
    const std::uint32_t id = ++request_id_;
    ExecResult out;
    out.loaded = true;
    out.image_path = result_.image_path;
    std::size_t sent = 0;
    if (!send_exec_script(handle_, mailbox_, script, id, out, sent, error)) return false;
    ++scripts_sent_;
    bytes_sent_ += sent;

    // Wait for the answer with the same request id: what the script printed, or
    // its error. task.wait scripts may take a while.
    constexpr std::uint32_t kScriptWaitMs = 120000;
    bool answered = false;
    for (std::uint32_t waited = 0; waited <= kScriptWaitMs; waited += kPayloadPollMs) {
        bool finished = false;
        std::size_t received = 0;
        if (poll_exec_script(process, mailbox_, id, out, finished, received)) {
            bytes_back_ += received;
            if (finished) {
                answered = true;
                break;
            }
        }
        if (waited < kScriptWaitMs) Sleep(kPayloadPollMs);
    }
    result_ = out;
    if (!answered) {
        error = "the executor did not answer the script in time";
        last_error_ = error;
        return false;
    }
    if (!out.error.empty()) {
        last_error_ = out.error;
        error = out.error;
        return false;
    }
    last_error_.clear();
    return true;
}

void InjectedPayload::remove() {
    if (handle_ == nullptr) {
        thread_ = nullptr;
        remote_ = 0;
        image_size_ = 0;
        mailbox_ = 0;
        ready_ = false;
        return;
    }

    bool ended = true;
    if (mailbox_ != 0) {
        // Tell the executor's thread to stop: it ends after its loop.
        write_exec_stop(handle_, mailbox_);
        if (thread_ != nullptr) {
            const auto status = sys::wait(thread_, kPayloadWaitMs);
            ended = static_cast<std::uint32_t>(status) != kStatusTimeout;
        }
    }
    if (thread_ != nullptr) {
        sys::close(thread_);
        thread_ = nullptr;
    }
    if (ended) {
        if (mailbox_ != 0) sys::free_memory(handle_, mailbox_, kMailboxPageSize);
        if (remote_ != 0 && image_size_ != 0) {
            sys::free_memory(handle_, remote_, static_cast<std::size_t>(image_size_));
        }
    } else {
        LOG_WARN("executor: its thread did not end, leaving its image at 0x%llX",
                 static_cast<unsigned long long>(remote_));
    }
    mailbox_ = 0;
    remote_ = 0;
    image_size_ = 0;
    ready_ = false;

    sys::close(handle_);
    handle_ = nullptr;
}

}  // namespace aether
