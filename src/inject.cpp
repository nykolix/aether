#include "inject.hpp"

#include "log.hpp"
#include "scrub.hpp"
#include "stealth.hpp"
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

// A file name out of a full path.
std::string file_name(std::string_view path) {
    const std::size_t slash = path.find_last_of("\\/");
    return slash == std::string_view::npos ? std::string(path)
                                           : std::string(path.substr(slash + 1));
}

bool same_name(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (fold(a[i]) != fold(b[i])) return false;
    }
    return true;
}

// The client's own module: the loaded module whose file name matches the
// client's image path, else the first module of the loader list.
bool client_module(const Process& process, std::vector<Process::LoadedModule>& modules,
                   Process::LoadedModule& out) {
    modules.clear();
    if (!process.modules(modules) || modules.empty()) return false;
    const std::wstring image = process.image_path();
    if (!image.empty()) {
        const std::string wanted = file_name(wide_to_utf8(image));
        for (const Process::LoadedModule& module : modules) {
            if (module.base == 0 || module.size == 0) continue;
            if (same_name(file_name(wide_to_utf8(module.name)), wanted)) {
                out = module;
                return true;
            }
        }
    }
    for (const Process::LoadedModule& module : modules) {
        if (module.base != 0 && module.size != 0) {
            out = module;
            return true;
        }
    }
    return false;
}

// The room the start stub needs (16 aligned bytes) and how far into the
// client's module a code cave is looked for.
constexpr std::size_t kStubBytes = 16;
constexpr std::size_t kCaveScanBytes = 32u * 1024u * 1024u;

// A code region: committed, readable and executable.
bool executable_region(const Region& region) {
    if (!region.readable) return false;
    const std::uint32_t protect = region.protect & 0xFFu;
    return protect == PAGE_EXECUTE || protect == PAGE_EXECUTE_READ ||
           protect == PAGE_EXECUTE_READWRITE || protect == PAGE_EXECUTE_WRITECOPY;
}

// A padding cave found in the client's module: its address and the bytes it
// covers.
struct CaveCandidate {
    std::uintptr_t address = 0;
    std::vector<std::uint8_t> original;
};

// Finds a random run of `need` padding bytes (all 00 or all CC) at a 16-byte
// aligned address inside the module's executable regions. Every candidate (up
// to 64) is collected and one is picked at random, so the bytes Aether writes
// into the client's module are not always at the same address; `original` gets
// the bytes the picked cave covers.
bool find_code_cave(const Process& process, std::uintptr_t module_base, std::size_t module_size,
                    std::size_t need, std::uintptr_t& out, std::vector<std::uint8_t>& original) {
    out = 0;
    original.clear();
    constexpr std::size_t kCandidates = 64;
    constexpr std::size_t kChunk = 64u * 1024u;
    std::vector<std::uint8_t> buffer(kChunk);
    std::vector<CaveCandidate> candidates;
    const std::uintptr_t end = module_base + module_size;
    std::uintptr_t address = module_base;
    std::size_t scanned = 0;
    while (address + need <= end && scanned < kCaveScanBytes &&
           candidates.size() < kCandidates) {
        Region region;
        if (!process.region(address, region)) {
            address += 0x1000;  // the region query failed: step a page
            continue;
        }
        if (!executable_region(region)) {
            const std::uintptr_t next = region.base + region.size;
            address = next > address ? next : address + 0x1000;
            continue;
        }
        const std::uintptr_t region_end = (std::min)(region.base + region.size, end);
        std::uintptr_t cursor = address;
        while (cursor + need <= region_end && scanned < kCaveScanBytes &&
               candidates.size() < kCandidates) {
            const std::size_t want = static_cast<std::size_t>(
                (std::min)(static_cast<std::uintptr_t>(kChunk), region_end - cursor));
            if (want < need) break;
            if (!process.read(cursor, buffer.data(), want)) break;
            scanned += want;
            for (std::size_t i = 0; i + need <= want && candidates.size() < kCandidates; ++i) {
                const std::uintptr_t at = cursor + i;
                if ((at & 0x0F) != 0) continue;  // a 16-byte aligned start
                const std::uint8_t fill = buffer[i];
                if (fill != 0x00 && fill != 0xCC) continue;
                bool padding = true;
                for (std::size_t j = 1; j < need; ++j) {
                    if (buffer[i + j] != fill) {
                        padding = false;
                        break;
                    }
                }
                if (!padding) continue;
                CaveCandidate candidate;
                candidate.address = at;
                candidate.original.assign(buffer.data() + i, buffer.data() + i + need);
                candidates.push_back(std::move(candidate));
            }
            cursor += want;
        }
        address = region.base + region.size;
    }
    if (candidates.empty()) return false;
    const std::size_t index = static_cast<std::size_t>(
        stealth::random_between(0, static_cast<std::uint32_t>(candidates.size())));
    out = candidates[index].address;
    original = std::move(candidates[index].original);
    return true;
}

// The start stub placed in the client's module.
struct ModuleStub {
    std::uintptr_t address = 0;
    std::string module;
    std::vector<std::uint8_t> original;  // the bytes it replaces
    std::uint32_t protect = 0;            // the page's protection before the write
};

// Writes the thread's start stub into the client's own module: `mov rax, entry;
// jmp rax` in a code cave inside one of the module's executable regions. The
// page is made writable for the write and its old protection is put back
// afterwards. Returns false (with `detail` saying why) when the module or a
// cave cannot be used.
bool place_module_stub(const Process& process, HANDLE handle, std::uintptr_t entry,
                       ModuleStub& out, std::string& detail) {
    out = {};
    detail.clear();
    std::vector<Process::LoadedModule> modules;
    Process::LoadedModule module;
    if (!client_module(process, modules, module)) {
        detail = "the client's module could not be found";
        return false;
    }
    const std::string module_name = file_name(wide_to_utf8(module.name));

    std::uintptr_t cave = 0;
    std::vector<std::uint8_t> original;
    if (!find_code_cave(process, module.base, module.size, kStubBytes, cave, original)) {
        detail = "no 16-byte code cave was found in " + module_name;
        return false;
    }

    std::uintptr_t page = cave;
    std::size_t page_size = kStubBytes;
    std::uint32_t old_protect = 0;
    if (sys::protect_virtual_memory(handle, &page, &page_size, PAGE_EXECUTE_READWRITE,
                                     &old_protect) < 0) {
        detail = "NtProtectVirtualMemory failed for the stub in " + module_name;
        return false;
    }

    std::uint8_t stub[kStubBytes] = {};
    stub[0] = 0x48;  // mov rax, imm64 (the payload entry)
    stub[1] = 0xB8;
    std::memcpy(stub + 2, &entry, sizeof(entry));
    stub[10] = 0xFF;  // jmp rax
    stub[11] = 0xE0;
    std::memset(stub + 12, 0x90, kStubBytes - 12);  // nop padding

    std::size_t written = 0;
    const auto status = sys::write_memory(handle, cave, stub, sizeof(stub), &written);
    std::uintptr_t restore_base = cave;
    std::size_t restore_size = kStubBytes;
    std::uint32_t restored = 0;
    const bool restored_ok =
        sys::protect_virtual_memory(handle, &restore_base, &restore_size, old_protect,
                                     &restored) >= 0;
    if (status < 0 || written != sizeof(stub)) {
        detail = "NtWriteVirtualMemory failed for the stub in " + module_name;
        return false;
    }
    if (!restored_ok) {
        LOG_WARN("executor: could not put back the protection of the stub page in %s",
                 module_name.c_str());
    }

    out.address = cave;
    out.module = module_name;
    out.original = original;
    out.protect = old_protect;
    return true;
}

// Puts the original bytes and protection back where the start stub was.
void remove_module_stub(HANDLE handle, std::uintptr_t address,
                        const std::vector<std::uint8_t>& original, std::uint32_t protect) {
    if (handle == nullptr || address == 0 || original.empty()) return;
    std::uintptr_t page = address;
    std::size_t page_size = original.size();
    std::uint32_t old_protect = 0;
    if (sys::protect_virtual_memory(handle, &page, &page_size, PAGE_EXECUTE_READWRITE,
                                     &old_protect) < 0) {
        LOG_WARN("executor: could not make the stub page writable to restore it");
        return;
    }
    std::size_t written = 0;
    const auto status = sys::write_memory(handle, address, original.data(), original.size(),
                                           &written);
    std::uintptr_t restore_base = address;
    std::size_t restore_size = original.size();
    std::uint32_t restored = 0;
    if (sys::protect_virtual_memory(handle, &restore_base, &restore_size, protect, &restored) < 0) {
        LOG_WARN("executor: could not put the protection back after restoring the stub");
    }
    if (status < 0 || written != original.size()) {
        LOG_WARN("executor: could not restore the bytes of the stub in the client's module");
    }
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

bool InjectedPayload::open_write(std::string& error, bool need_handle) {
    if (handle_ != nullptr) return true;
    // The kernel helper driver holds the client: a plain write goes through
    // it, so no write handle is opened for the client.
    if (!need_handle && process_ != nullptr && process_->driver_active()) return true;
    if (pid_ == 0) {
        error = "the client's pid is not known";
        return false;
    }
    HANDLE handle = nullptr;
    const auto opened = sys::open_process(pid_, PROCESS_VM_OPERATION | PROCESS_VM_WRITE, &handle);
    if (opened < 0 || !handle) {
        error = "could not open a write handle to the client";
        return false;
    }
    handle_ = handle;
    return true;
}

void InjectedPayload::close_write() {
    if (handle_ != nullptr) sys::close(handle_);
    handle_ = nullptr;
}

bool InjectedPayload::clear_mailbox() {
    if (process_ == nullptr || pid_ == 0 || mailbox_ == 0) return false;
    std::string open_error;
    if (!open_write(open_error)) {
        LOG_WARN("mailbox: %s; the mailbox was not cleared", open_error.c_str());
        return false;
    }
    bool ok = true;
    // Overwrite the script, output and error areas with zeros.
    const std::size_t areas[3] = {ExecMailbox::kScriptOffset, ExecMailbox::kOutputOffset,
                                   ExecMailbox::kErrorOffset};
    const std::size_t sizes[3] = {sizeof(ExecMailbox::script), sizeof(ExecMailbox::output),
                                   sizeof(ExecMailbox::error)};
    const char* names[3] = {"script area", "output area", "error area"};
    for (int i = 0; i < 3 && ok; ++i) {
        const std::vector<char> zeros(sizes[i], '\0');
        std::string error;
        if (!write_payload(*process_, handle_, mailbox_ + areas[i], zeros.data(), zeros.size(),
                            names[i], error)) {
            ok = false;
        }
    }
    // Reset the two length fields.
    const std::uint32_t zero = 0;
    std::string error;
    if (ok && !write_payload(*process_, handle_,
                              mailbox_ + offsetof(AETHER_EXEC_MAILBOX, script_length), &zero,
                              sizeof(zero), "script length", error)) {
        ok = false;
    }
    if (ok && !write_payload(*process_, handle_,
                              mailbox_ + offsetof(AETHER_EXEC_MAILBOX, output_length), &zero,
                              sizeof(zero), "output length", error)) {
        ok = false;
    }
    close_write();
    if (!ok) {
        LOG_WARN("mailbox: the clear failed; the script, output or error may still be in the "
                 "client");
        return false;
    }
    ++mailbox_clears_;
    return true;
}

bool InjectedPayload::wipe_mailbox_page() {
    if (process_ == nullptr || mailbox_ == 0) {
        mailbox_wiped_ = false;
        mailbox_wipe_detail_ = "no write handle was open for it";
        LOG_WARN("mailbox: the final wipe failed (no write handle was open); the run goes on");
        return false;
    }
    // The whole mailbox page: the header's magic and counters, the error,
    // output and script areas, the write API block and the loop slots.
    const std::vector<char> zeros(kMailboxPageSize, '\0');
    std::string error;
    if (!write_payload(*process_, handle_, mailbox_, zeros.data(), zeros.size(),
                        "final mailbox wipe", error)) {
        mailbox_wiped_ = false;
        mailbox_wipe_detail_ = "the write failed (" + error + ")";
        LOG_WARN("mailbox: the final wipe failed (%s); the page was freed as it was and the run "
                 "goes on",
                 error.c_str());
        return false;
    }
    mailbox_wiped_ = true;
    mailbox_wipe_detail_.clear();
    return true;
}

void InjectedPayload::zero_image_headers() {
    if (remote_ == 0 || image_size_ == 0 || process_ == nullptr) return;
    // The mapped image's first page holds its DOS and NT headers; the image's
    // code and data keep working (the headers are not read after startup), and
    // a region scan then sees private executable pages without an MZ/PE header.
    std::string open_error;
    if (!open_write(open_error)) {
        headers_zero_error_ = open_error;
        LOG_WARN("executor: %s; the mapped image's PE headers were not zeroed",
                 open_error.c_str());
        return;
    }
    constexpr std::size_t kHeaderPage = 0x1000;
    const std::size_t bytes = (std::min)(kHeaderPage, static_cast<std::size_t>(image_size_));
    const std::vector<char> zeros(bytes, '\0');
    std::string error;
    const bool zeroed = write_payload(*process_, handle_, remote_, zeros.data(), zeros.size(),
                                       "mapped image's PE headers", error);
    close_write();
    if (!zeroed) {
        headers_zero_error_ = error;
        LOG_WARN("executor: the mapped image's PE headers could not be zeroed (%s); the run goes "
                 "on",
                 error.c_str());
        return;
    }
    headers_zeroed_ = true;
}

bool InjectedPayload::start(const Process& process, std::string& error) {
    remove();
    process_ = &process;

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
    HANDLE section = nullptr;
    if (!map_exec_image(process, handle, image, remote, image_size, mailbox, section, result,
                         error)) {
        sys::close(handle);
        return false;
    }
    if (result.section_view) {
        LOG_INFO("executor: image mapped at 0x%llX as a section view (MEM_MAPPED)",
                 static_cast<unsigned long long>(remote));
    } else {
        LOG_WARN("executor: image mapped at 0x%llX as a private allocation (MEM_PRIVATE)",
                 static_cast<unsigned long long>(remote));
    }

    // Frees the image's mapping again after a failure: a section view is
    // unmapped and its handle closed, a private allocation is freed.
    auto release_image = [&]() {
        if (section != nullptr) {
            sys::unmap_view(handle, remote);
            sys::close(section);
            section = nullptr;
        } else if (remote != 0 && image_size != 0) {
            sys::free_memory(handle, remote, static_cast<std::size_t>(image_size));
        }
        remote = 0;
        image_size = 0;
    };

    const std::uintptr_t entry = exec_image_entry(image, remote);
    if (entry == 0) {
        error = "the executor image has no entry point";
        sys::free_memory(handle, mailbox, kMailboxPageSize);
        release_image();
        sys::close(handle);
        return false;
    }

    // The thread's start address: a small jump stub inside the client's own
    // module (`mov rax, entry; jmp rax`), so the new thread starts at an
    // address inside the module instead of the payload entry outside every
    // module. Without a stub the thread starts at the entry itself.
    ModuleStub stub;
    std::string stub_detail;
    const bool stub_placed = place_module_stub(process, handle, entry, stub, stub_detail);
    if (stub_placed) {
        LOG_INFO("executor: thread start stub at 0x%llX inside %s (jumps to the payload entry "
                 "at 0x%llX)",
                 static_cast<unsigned long long>(stub.address), stub.module.c_str(),
                 static_cast<unsigned long long>(entry));
    } else {
        LOG_WARN("executor: no start stub in the client's module (%s); the thread starts at "
                 "the payload entry 0x%llX outside every module",
                 stub_detail.c_str(), static_cast<unsigned long long>(entry));
    }
    const std::uintptr_t start = stub_placed ? stub.address : entry;

    // The anti-tamper's integrity check sites in the client's module: find them
    // and patch them so the checks do not flag the changes the executor makes
    // (the mapped image's pages, the start stub in the client's module and the
    // patched bytes themselves). With no site found nothing is patched.
    IntegrityPatch integrity;
    {
        std::vector<Process::LoadedModule> modules;
        Process::LoadedModule client;
        if (client_module(process, modules, client)) {
            find_integrity_sites(process, client.base, client.size,
                                  file_name(wide_to_utf8(client.name)), integrity);
        } else {
            integrity.detail = "the client's module could not be found";
        }
        if (integrity.scanned && integrity.sites_found > 0) {
            patch_integrity_sites(handle, integrity);
        }
        if (integrity.sites_patched > 0) {
            LOG_INFO("integrity checks: %zu site(s) found, %zu patched", integrity.sites_found,
                     integrity.sites_patched);
        } else {
            LOG_WARN("integrity checks: %s", integrity_summary(integrity).c_str());
        }
    }

    HANDLE thread = nullptr;
    if (sys::create_thread(handle, start, mailbox, &thread) < 0 || !thread) {
        error = "NtCreateThreadEx failed for the executor image";
        restore_integrity_sites(handle, integrity);
        if (stub_placed) remove_module_stub(handle, stub.address, stub.original, stub.protect);
        sys::free_memory(handle, mailbox, kMailboxPageSize);
        release_image();
        sys::close(handle);
        return false;
    }

    // The thread is started: its right (PROCESS_CREATE_THREAD) was only needed
    // for NtCreateThreadEx, so the handle is closed now. Every write opens a
    // write-only handle (PROCESS_VM_OPERATION | PROCESS_VM_WRITE) for the
    // write and closes it right after, so no handle to the client sits in
    // Aether's handle table between writes and none has the thread right.
    sys::close(handle);
    handle_ = nullptr;
    pid_ = process.pid();

    thread_ = thread;
    remote_ = remote;
    image_size_ = image_size;
    section_ = section;
    mailbox_ = mailbox;
    ready_ = false;
    start_ = start;
    entry_ = entry;
    in_module_ = stub_placed;
    module_ = stub_placed ? stub.module : std::string();
    stub_address_ = stub_placed ? stub.address : 0;
    stub_original_ = stub_placed ? stub.original : std::vector<std::uint8_t>();
    stub_protect_ = stub_placed ? stub.protect : 0;
    integrity_ = integrity;
    result_ = result;

    // Wait until the mailbox says the Luau state started and the built-in test
    // script ran (or failed): read back through the read session.
    for (std::uint32_t waited = 0; waited <= kPayloadWaitMs; waited += kPayloadPollMs) {
        bool finished = false;
        if (read_exec_mailbox(process, mailbox_, result_, finished)) {
            if (result_.thread_id != 0) client_thread_ = result_.thread_id;
            writes_ = result_.writes;
            if (result_.calls > calls_) calls_ = result_.calls;
            if (finished) {
                ready_ = result_.test_ran;
                if (!result_.test_ran) error = result_.error;
                // The thread names itself as it starts; a name it could not
                // set is logged here and the run goes on.
                thread_name_ = result_.thread_name;
                if (result_.test_ran && thread_name_.empty()) {
                    LOG_WARN("executor: its thread name was not set; the thread stays unnamed");
                }
                // The thread reported ready: the image's headers are not read
                // again, so overwrite its DOS and NT headers (its first page)
                // with zeros. A failed zeroing is logged and the run goes on.
                if (result_.test_ran) zero_image_headers();
                return result_.test_ran;
            }
        }
        Sleep(kPayloadPollMs);
    }
    error = "the executor image did not report the test script in time";
    return false;
}

bool InjectedPayload::run_script(const Process& process, std::string_view script,
                                 const ExecApi& api, std::string& error) {
    error.clear();
    if (!ready_ || pid_ == 0 || mailbox_ == 0) {
        error = "the executor is not running";
        return false;
    }
    const std::uint32_t id = ++request_id_;
    ExecResult out;
    out.loaded = true;
    out.image_path = result_.image_path;
    std::size_t sent = 0;
    // The script is written through the kernel helper driver when it holds the
    // client, else through a write handle opened for this write and closed
    // right after.
    if (!open_write(error)) return false;
    const bool sent_ok =
        send_exec_script(process, handle_, mailbox_, script, id, api, out, sent, error);
    close_write();
    if (!sent_ok) return false;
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
            if (out.thread_id != 0) client_thread_ = out.thread_id;
            if (out.writes > writes_) writes_ = out.writes;
            if (out.calls > calls_) calls_ = out.calls;
            if (finished) {
                answered = true;
                break;
            }
        }
        if (waited < kScriptWaitMs) {
            poll_integrity(process);  // re-apply the bypass if the client restored it
            Sleep(kPayloadPollMs);
        }
    }
    result_ = out;
    if (!answered) {
        error = "the executor did not answer the script in time";
        last_error_ = error;
        return false;
    }
    // The answer (its prints and error) was read: clear the mailbox so the
    // script text and prints do not stay in the client's memory. A clear that
    // fails is logged and the run goes on.
    clear_mailbox();
    if (!out.error.empty()) {
        last_error_ = out.error;
        error = out.error;
        return false;
    }
    last_error_.clear();
    return true;
}

bool InjectedPayload::start_loop(const Process& process, std::string_view script,
                                 const ExecApi& api, std::string& error) {
    error.clear();
    if (!ready_ || pid_ == 0 || mailbox_ == 0) {
        error = "the executor is not running";
        return false;
    }
    // A free slot: one not used by a loop that is still running.
    bool used[AETHER_EXEC_LOOP_SLOTS] = {};
    for (const LoopState& loop : loops_) {
        if (loop.running) used[loop.slot] = true;
    }
    std::uint32_t slot = AETHER_EXEC_LOOP_SLOTS;
    for (std::uint32_t s = 0; s < AETHER_EXEC_LOOP_SLOTS; ++s) {
        if (!used[s]) {
            slot = s;
            break;
        }
    }
    if (slot == AETHER_EXEC_LOOP_SLOTS) {
        error = "all loop slots are in use (4 loops at most)";
        return false;
    }

    const std::uint32_t id = ++request_id_;
    ExecResult out;
    out.loaded = true;
    out.image_path = result_.image_path;
    std::size_t sent = 0;
    // The loop is started through the kernel helper driver when it holds the
    // client, else through a write handle opened for this write and closed
    // right after.
    if (!open_write(error)) return false;
    const bool sent_ok =
        send_exec_loop(process, handle_, mailbox_, slot, script, id, api, out, sent, error);
    close_write();
    if (!sent_ok) return false;
    ++scripts_sent_;
    bytes_sent_ += sent;

    // Wait until the executor has taken the loop (its slot is active) or failed
    // to start it (its slot failed with the error).
    constexpr std::uint32_t kLoopStartWaitMs = 5000;
    for (std::uint32_t waited = 0; waited <= kLoopStartWaitMs; waited += kPayloadPollMs) {
        ExecResult slot_out;
        bool started = false;
        bool finished = false;
        if (read_exec_slot(process, mailbox_, slot, id, slot_out, started, finished)) {
            if (slot_out.thread_id != 0) client_thread_ = slot_out.thread_id;
            if (slot_out.writes > writes_) writes_ = slot_out.writes;
            if (slot_out.calls > calls_) calls_ = slot_out.calls;
            if (started) {
                LoopState loop;
                loop.slot = slot;
                loop.request_id = id;
                loop.printed = 0;
                loop.writes = slot_out.loop_writes;
                loop.failed = finished && !slot_out.error.empty();
                loop.error = slot_out.error;
                loop.running = !loop.failed;  // the poll reports its prints and its end
                loops_.push_back(loop);
                if (loop.failed) {
                    error = loop.error;
                    last_error_ = error;
                    return false;
                }
                return true;
            }
        }
        Sleep(kPayloadPollMs);
    }
    error = "the loop did not start in time";
    last_error_ = error;
    return false;
}

void InjectedPayload::poll_loops(const Process& process, std::vector<LoopUpdate>& updates) {
    updates.clear();
    if (!ready_ || pid_ == 0 || mailbox_ == 0) return;
    for (LoopState& loop : loops_) {
        if (!loop.running || loop.stopped) continue;
        ExecResult out;
        bool started = false;
        bool finished = false;
        if (!read_exec_slot(process, mailbox_, loop.slot, loop.request_id, out, started,
                             finished)) {
            continue;
        }
        if (out.thread_id != 0) {
            client_thread_ = out.thread_id;
            result_.thread_id = out.thread_id;
        }
        if (out.writes > writes_) writes_ = out.writes;
        if (out.calls > calls_) calls_ = out.calls;
        loop.writes = out.loop_writes;
        if (!started) continue;  // the executor has not taken it yet

        LoopUpdate update;
        update.slot = loop.slot;
        update.request_id = loop.request_id;
        if (out.output.size() > loop.printed) {
            update.printed = out.output.substr(loop.printed);
            loop.printed = out.output.size();
        }
        update.writes = loop.writes;
        if (finished) {
            loop.running = false;
            update.finished = true;
            if (!out.error.empty()) {
                loop.failed = true;
                loop.error = out.error;
                update.error = out.error;
                last_error_ = out.error;
            }
            // The loop ended: its last prints and error were read, so the
            // mailbox is cleared now (a running loop's output is not cleared
            // before it ends). A clear that fails is logged and the run goes on.
            clear_mailbox();
        }
        if (!update.printed.empty() || update.finished) updates.push_back(update);
    }
}

void InjectedPayload::stop_loops() {
    bool any = false;
    for (const LoopState& loop : loops_) {
        if (loop.running && !loop.stopped) any = true;
    }
    if (!any) return;
    // The running loops' stop flags are written through the kernel helper
    // driver when it holds the client, else through a write handle opened for
    // this and closed right after; if it cannot be opened, the loops are still
    // marked stopped (the payload's removal ends the executor's thread).
    std::string open_error;
    const bool have_handle = open_write(open_error);
    if (!have_handle) {
        LOG_WARN("loops: %s; their stop flags were not written (the executor's thread is still "
                 "stopped when the payload is removed)",
                 open_error.c_str());
    }
    for (LoopState& loop : loops_) {
        if (!loop.running || loop.stopped) continue;
        if (have_handle && process_ != nullptr) {
            const std::uint32_t stop = 1;
            std::string error;
            if (!write_payload(*process_, handle_,
                               mailbox_ + ExecMailbox::kLoopsOffset +
                                   static_cast<std::uintptr_t>(loop.slot) *
                                       ExecMailbox::kLoopSlotSize +
                                   ExecMailbox::kLoopStopOffset,
                               &stop, sizeof(stop), "loop's stop flag", error)) {
                LOG_WARN("loops: the stop flag for slot %u could not be written (%s)",
                         static_cast<unsigned>(loop.slot), error.c_str());
            }
        }
        loop.running = false;
        loop.stopped = true;
    }
    if (have_handle) close_write();
}

std::uint64_t InjectedPayload::loop_writes() const {
    std::uint64_t total = 0;
    for (const LoopState& loop : loops_) total += loop.writes;
    return total;
}

bool InjectedPayload::any_loop_running() const {
    for (const LoopState& loop : loops_) {
        if (loop.running && !loop.stopped) return true;
    }
    return false;
}

bool InjectedPayload::any_loop_stopped() const {
    for (const LoopState& loop : loops_) {
        if (loop.stopped) return true;
    }
    return false;
}

void InjectedPayload::poll_integrity(const Process& process) {
    if (!ready_ || pid_ == 0 || integrity_.sites_patched == 0) return;
    const std::uint64_t now = GetTickCount64();
    if (now < next_integrity_ms_) return;
    // A new random interval until the next read-back.
    next_integrity_ms_ =
        now + static_cast<std::uint64_t>(stealth::random_between(200u, 1201u));
    // Read first, without a handle: only a site whose bypass is gone opens a
    // write handle (closed right after the rewrite).
    if (!integrity_any_restored(process, integrity_)) return;
    std::string open_error;
    // The re-apply changes a page's protection, which needs a real write
    // handle even when the kernel helper driver holds the client.
    if (!open_write(open_error, true)) {
        LOG_WARN("integrity checks: %s; the bypass could not be re-applied", open_error.c_str());
        return;
    }
    const std::size_t count = reapply_integrity_sites(process, handle_, integrity_);
    close_write();
    if (count == 0) return;
    writes_ += static_cast<std::uint32_t>(count);  // the re-applies are writes too
    LOG_INFO("integrity checks: re-applied the bypass at %zu site(s) (%llu re-application(s) "
             "so far)",
             count, static_cast<unsigned long long>(integrity_.reapplied));
}

std::size_t InjectedPayload::integrity_holding(const Process& process) const {
    if (integrity_.sites_patched == 0) return 0;
    return integrity_sites_holding(process, integrity_);
}

void InjectedPayload::remove() {
    if (handle_ == nullptr && pid_ == 0) {
        thread_ = nullptr;
        remote_ = 0;
        image_size_ = 0;
        mailbox_ = 0;
        ready_ = false;
        start_ = 0;
        entry_ = 0;
        in_module_ = false;
        module_.clear();
        stub_address_ = 0;
        stub_original_.clear();
        stub_protect_ = 0;
        headers_zeroed_ = false;
        headers_zero_error_.clear();
        thread_name_.clear();
        integrity_ = {};
        next_integrity_ms_ = 0;
        writes_ = 0;
        client_thread_ = 0;
        calls_ = 0;
        mailbox_clears_ = 0;
        mailbox_wiped_ = false;
        mailbox_wipe_detail_.clear();
        loops_.clear();
        section_ = nullptr;
        process_ = nullptr;
        pid_ = 0;
        return;
    }

    // The removal's writes (the stop flag, the final mailbox wipe) go through
    // the kernel helper driver when it holds the client, else through a write
    // handle opened for this and closed at the end; the restored bytes and the
    // freed pages need a real write handle and are handled below when the
    // thread has ended.
    std::string open_error;
    if (!open_write(open_error)) {
        LOG_WARN("executor: %s; leaving its image at 0x%llX, its start stub and its patched "
                 "check sites in place",
                 open_error.c_str(), static_cast<unsigned long long>(remote_));
        mailbox_wiped_ = false;
        mailbox_wipe_detail_ =
            "the removal's write handle could not be opened, so the page was left as it was";
        if (thread_ != nullptr) {
            sys::close(thread_);
            thread_ = nullptr;
        }
        if (section_ != nullptr) {
            sys::close(section_);
            section_ = nullptr;
        }
    } else {
        bool ended = true;
        if (mailbox_ != 0 && process_ != nullptr) {
            // Tell the executor's thread to stop: it ends after its loop.
            write_exec_stop(*process_, handle_, mailbox_);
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
            // Restoring the check sites and the start stub and freeing the
            // pages need a real handle (page protection changes and
            // NtFreeVirtualMemory): with the kernel helper driver holding the
            // client, one is opened for this now that the thread has ended.
            if (handle_ == nullptr) {
                std::string remove_error;
                if (!open_write(remove_error, true)) {
                    LOG_WARN("executor: %s; its image at 0x%llX, its start stub and its check "
                             "sites are left in place",
                             remove_error.c_str(), static_cast<unsigned long long>(remote_));
                }
            }
            // Put the integrity check sites' own bytes back first, then the
            // bytes where the start stub was written.
            restore_integrity_sites(handle_, integrity_);
            if (stub_address_ != 0) {
                remove_module_stub(handle_, stub_address_, stub_original_, stub_protect_);
            }
            if (mailbox_ != 0) {
                // The final wipe: zero the whole mailbox page right before it
                // is freed, so a memory scan during the removal sees no
                // mailbox magic.
                wipe_mailbox_page();
                if (handle_ != nullptr) sys::free_memory(handle_, mailbox_, kMailboxPageSize);
            }
            if (remote_ != 0 && image_size_ != 0 && handle_ != nullptr) {
                if (section_ != nullptr) {
                    // The image was mapped as a section view: unmap it (the
                    // section handle is closed below).
                    if (sys::unmap_view(handle_, remote_) < 0) {
                        LOG_WARN("executor: NtUnmapViewOfSection failed; the section view at "
                                 "0x%llX was left mapped",
                                 static_cast<unsigned long long>(remote_));
                    }
                } else {
                    sys::free_memory(handle_, remote_, static_cast<std::size_t>(image_size_));
                }
            }
        } else {
            LOG_WARN("executor: its thread did not end, leaving its image at 0x%llX, its start "
                     "stub and its patched check sites in place",
                     static_cast<unsigned long long>(remote_));
            mailbox_wiped_ = false;
            mailbox_wipe_detail_ =
                "its thread did not end, so the mailbox page was left in place";
        }
        if (section_ != nullptr) {
            sys::close(section_);
            section_ = nullptr;
        }
        close_write();
    }
    mailbox_ = 0;
    remote_ = 0;
    image_size_ = 0;
    section_ = nullptr;
    ready_ = false;
    start_ = 0;
    entry_ = 0;
    in_module_ = false;
    module_.clear();
    stub_address_ = 0;
    stub_original_.clear();
    stub_protect_ = 0;
    headers_zeroed_ = false;
    headers_zero_error_.clear();
    thread_name_.clear();
    integrity_ = {};
    next_integrity_ms_ = 0;
    writes_ = 0;
    client_thread_ = 0;
    calls_ = 0;
    mailbox_clears_ = 0;
    loops_.clear();
    process_ = nullptr;
    pid_ = 0;
}

std::string loops_summary(const std::vector<InjectedPayload::LoopState>& loops) {
    if (loops.empty()) {
        return "none started (--loop <path> runs one inside the client's executor)";
    }
    std::string text = std::to_string(loops.size()) + " started:";
    for (std::size_t i = 0; i < loops.size(); ++i) {
        const InjectedPayload::LoopState& loop = loops[i];
        if (i > 0) text += ";";
        text += " #" + std::to_string(i + 1) + " started, writes " +
                std::to_string(static_cast<unsigned long long>(loop.writes));
        if (loop.failed) {
            text += ", failed: " +
                    (loop.error.empty() ? std::string("the loop failed") : loop.error);
        } else if (loop.stopped) {
            text += ", stopped: yes";
        } else if (loop.running) {
            text += ", running";
        } else {
            text += ", stopped: no";
        }
    }
    return text;
}

std::string mapped_image_summary(std::string_view path, std::uintptr_t base,
                                 std::uintptr_t size, bool headers_zeroed,
                                 std::string_view headers_error) {
    const std::string name(path);
    char text[768];
    if (headers_zeroed) {
        std::snprintf(text, sizeof(text),
                      "\"%s\" at 0x%llX (0x%llX bytes, mapped into the client, not in its module "
                      "list): the PE headers (its first page) were zeroed after the thread started",
                      name.empty() ? "unknown" : name.c_str(),
                      static_cast<unsigned long long>(base),
                      static_cast<unsigned long long>(size));
    } else {
        const std::string why(headers_error);
        std::snprintf(text, sizeof(text),
                      "\"%s\" at 0x%llX (0x%llX bytes, mapped into the client, not in its module "
                      "list): the PE headers were not zeroed (%s)",
                      name.empty() ? "unknown" : name.c_str(),
                      static_cast<unsigned long long>(base),
                      static_cast<unsigned long long>(size),
                      why.empty() ? "the zeroing did not run" : why.c_str());
    }
    return text;
}

}  // namespace aether
