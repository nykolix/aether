#include "self_check.hpp"

#include "reexec.hpp"
#include "scrub.hpp"
#include "syscall.hpp"

#include <cstring>
#include <filesystem>
#include <fstream>
#include <malloc.h>

namespace aether {
namespace {

constexpr std::size_t kMaxModules = 512;
constexpr std::size_t kMaxRwxPages = 64;
constexpr std::size_t kMaxStringHits = 16;

// The words a scan would look for in the loader; scrubbed like the rest of the
// loader's own strings, so they are decoded before use.
constexpr std::string_view kTelltale[] = {"aether", "executor", "hyperion", "byfron", "guard"};
constexpr std::size_t kTelltaleCount = sizeof(kTelltale) / sizeof(kTelltale[0]);

struct UnicodeString {
    std::uint16_t length;
    std::uint16_t maximum;
    std::uint32_t pad;
    wchar_t* buffer;
};

// LDR_DATA_TABLE_ENTRY, x64.
struct LdrEntry {
    void* load_links[2];    // 0x00
    void* memory_links[2];  // 0x10
    void* init_links[2];    // 0x20
    void* dll_base;         // 0x30
    void* entry_point;      // 0x38
    std::uint32_t size_of_image;  // 0x40
    std::uint32_t pad;            // 0x44
    UnicodeString full_name;      // 0x48
    UnicodeString base_name;      // 0x58
};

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

bool contains_telltale(std::string_view text) {
    for (const std::string_view word : kTelltale) {
        if (contains_ci(text, unscrub(word))) return true;
    }
    return false;
}

// The wide (UTF-16LE) bytes of a telltale word: each character followed by a
// zero byte, so a wide string scan for the word matches this.
std::vector<unsigned char> wide_bytes(const std::string& text) {
    std::vector<unsigned char> pattern;
    pattern.reserve(text.size() * 2);
    for (const char c : text) {
        pattern.push_back(static_cast<unsigned char>(c));
        pattern.push_back(0);
    }
    return pattern;
}

void read_unicode(const unsigned char* base, std::wstring& out) {
    const auto* text = reinterpret_cast<const UnicodeString*>(base);
    if (text->buffer == nullptr || text->length == 0 || text->length >= 4096) return;
    out.assign(text->buffer, static_cast<std::size_t>(text->length) / sizeof(wchar_t));
}

void check_modules(const unsigned char* peb, SelfCheck& out) {
    const auto ldr = *reinterpret_cast<const unsigned char* const*>(peb + 0x18);
    if (ldr == nullptr) return;
    const auto head = ldr + 0x20;
    const unsigned char* current = *reinterpret_cast<const unsigned char* const*>(head);
    for (std::size_t i = 0; i < kMaxModules && current != nullptr && current != head; ++i) {
        const auto* entry = reinterpret_cast<const LdrEntry*>(current - 0x10);
        ++out.module_count;
        const UnicodeString& name = entry->base_name;
        if (name.buffer != nullptr && name.length > 0 && name.length < 512) {
            const std::wstring base_name(name.buffer,
                                         static_cast<std::size_t>(name.length) / sizeof(wchar_t));
            if (contains_telltale(wide_to_utf8(base_name))) {
                out.telltale_modules.push_back(base_name);
            }
        }
        current = *reinterpret_cast<const unsigned char* const*>(current);
    }
}

void check_rwx_pages(SelfCheck& out) {
    std::uintptr_t address = 0x10000;
    const std::uintptr_t limit = 0x7FFFFFFFFFFFull;
    while (address < limit && out.rwx_pages.size() < kMaxRwxPages) {
        MEMORY_BASIC_INFORMATION info{};
        if (VirtualQuery(reinterpret_cast<const void*>(address), &info, sizeof(info)) == 0) break;
        const auto region_base = reinterpret_cast<std::uintptr_t>(info.BaseAddress);
        const std::size_t region_size = info.RegionSize;
        if (region_size == 0) break;
        if (info.State == MEM_COMMIT && (info.Protect & 0xFFu) == PAGE_EXECUTE_READWRITE) {
            out.rwx_pages.push_back(region_base);
        }
        address = region_base + region_size;
    }
}

void check_strings(SelfCheck& out) {
    const auto module = reinterpret_cast<const unsigned char*>(GetModuleHandleW(nullptr));
    if (module == nullptr) return;
    const auto dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(module);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    const auto nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(module + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return;

    const IMAGE_SECTION_HEADER* section = IMAGE_FIRST_SECTION(nt);
    std::size_t collected = 0;
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections && collected < kMaxStringHits;
         ++i, ++section) {
        if ((section->Characteristics & IMAGE_SCN_MEM_READ) == 0) continue;
        const std::size_t length = section->Misc.VirtualSize;
        const unsigned char* base = module + section->VirtualAddress;
        for (const std::string_view word : kTelltale) {
            if (collected >= kMaxStringHits) return;
            const std::string text = unscrub(word);
            if (text.empty() || text.size() > length) continue;
            for (std::size_t at = 0; at + text.size() <= length && collected < kMaxStringHits;
                 ++at) {
                if (std::memcmp(base + at, text.data(), text.size()) != 0) continue;
                SelfCheck::StringHit hit;
                hit.word = text;
                hit.where = "image";
                hit.offset = static_cast<std::uintptr_t>(section->VirtualAddress) + at;
                out.string_hits.push_back(hit);
                ++collected;
                at += text.size() - 1;
            }
        }
    }

    // The wide (UTF-16LE) form of the same words.
    section = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections && collected < kMaxStringHits;
         ++i, ++section) {
        if ((section->Characteristics & IMAGE_SCN_MEM_READ) == 0) continue;
        const std::size_t length = section->Misc.VirtualSize;
        const unsigned char* base = module + section->VirtualAddress;
        for (const std::string_view word : kTelltale) {
            if (collected >= kMaxStringHits) return;
            const std::string text = unscrub(word);
            const std::vector<unsigned char> pattern = wide_bytes(text);
            if (pattern.empty() || pattern.size() > length) continue;
            for (std::size_t at = 0; at + pattern.size() <= length && collected < kMaxStringHits;
                 ++at) {
                if (std::memcmp(base + at, pattern.data(), pattern.size()) != 0) continue;
                SelfCheck::StringHit hit;
                hit.word = text;
                hit.where = "image";
                hit.offset = static_cast<std::uintptr_t>(section->VirtualAddress) + at;
                hit.wide = true;
                out.string_hits.push_back(hit);
                ++collected;
                at += pattern.size() - 1;
            }
        }
    }
}

// The loader's executable file on disk: what a YARA-style file scan would match.
void check_file_strings(SelfCheck& out) {
    wchar_t path[1024] = {};
    const DWORD length =
        GetModuleFileNameW(nullptr, path, static_cast<DWORD>(sizeof(path) / sizeof(path[0])));
    if (length == 0 || length >= sizeof(path) / sizeof(path[0])) {
        out.file_detail = "the executable's path could not be read";
        return;
    }
    std::ifstream stream(std::filesystem::path(std::wstring(path, length)), std::ios::binary);
    if (!stream) {
        out.file_detail = "the executable could not be opened";
        return;
    }

    // Read the file in chunks (up to 128 MiB) and scan them for the words.
    constexpr std::size_t kMaxFileBytes = 128u * 1024u * 1024u;
    constexpr std::size_t kChunk = 64u * 1024u;
    std::vector<unsigned char> data;
    data.reserve(1u << 20);
    unsigned char buffer[kChunk];
    while (data.size() < kMaxFileBytes) {
        stream.read(reinterpret_cast<char*>(buffer), sizeof(buffer));
        const std::streamsize got = stream.gcount();
        if (got <= 0) break;
        const std::size_t room = kMaxFileBytes - data.size();
        const std::size_t take = (std::min)(static_cast<std::size_t>(got), room);
        data.insert(data.end(), buffer, buffer + take);
        if (static_cast<std::size_t>(got) < sizeof(buffer)) break;
    }
    if (data.empty()) {
        out.file_detail = "the executable is empty";
        return;
    }

    std::size_t collected = 0;
    for (const std::string_view word : kTelltale) {
        if (collected >= kMaxStringHits) break;
        const std::string text = unscrub(word);
        if (text.empty() || text.size() > data.size()) continue;
        for (std::size_t at = 0; at + text.size() <= data.size() && collected < kMaxStringHits;
             ++at) {
            if (std::memcmp(data.data() + at, text.data(), text.size()) != 0) continue;
            SelfCheck::StringHit hit;
            hit.word = text;
            hit.where = "file";
            hit.offset = at;
            out.string_hits.push_back(hit);
            ++collected;
            at += text.size() - 1;
        }
    }
    // The wide (UTF-16LE) form of the same words.
    for (const std::string_view word : kTelltale) {
        if (collected >= kMaxStringHits) break;
        const std::string text = unscrub(word);
        const std::vector<unsigned char> pattern = wide_bytes(text);
        if (pattern.empty() || pattern.size() > data.size()) continue;
        for (std::size_t at = 0; at + pattern.size() <= data.size() && collected < kMaxStringHits;
             ++at) {
            if (std::memcmp(data.data() + at, pattern.data(), pattern.size()) != 0) continue;
            SelfCheck::StringHit hit;
            hit.word = text;
            hit.where = "file";
            hit.offset = at;
            hit.wide = true;
            out.string_hits.push_back(hit);
            ++collected;
            at += pattern.size() - 1;
        }
    }
    out.file_scanned = true;
}

// A heap hit found during HeapWalk, kept in a fixed slot so the walk does not
// allocate on the heap it is walking.
struct RawHeapHit {
    std::size_t word = 0;  // index into kTelltale
    std::uintptr_t address = 0;
    bool wide = false;     // found as the wide (UTF-16LE) form of the word
};

void scan_heap_block(const unsigned char* data, std::size_t size, const std::string* words,
                     const std::vector<unsigned char>* wide_words, RawHeapHit* hits,
                     std::size_t& count) {
    for (std::size_t w = 0; w < kTelltaleCount && count < kMaxStringHits; ++w) {
        const std::string& text = words[w];
        if (text.empty() || text.size() > size) continue;
        for (std::size_t at = 0; at + text.size() <= size && count < kMaxStringHits; ++at) {
            if (std::memcmp(data + at, text.data(), text.size()) != 0) continue;
            hits[count].word = w;
            hits[count].address = reinterpret_cast<std::uintptr_t>(data + at);
            hits[count].wide = false;
            ++count;
            at += text.size() - 1;
        }
    }
    for (std::size_t w = 0; w < kTelltaleCount && count < kMaxStringHits; ++w) {
        const std::vector<unsigned char>& pattern = wide_words[w];
        if (pattern.empty() || pattern.size() > size) continue;
        for (std::size_t at = 0; at + pattern.size() <= size && count < kMaxStringHits; ++at) {
            if (std::memcmp(data + at, pattern.data(), pattern.size()) != 0) continue;
            hits[count].word = w;
            hits[count].address = reinterpret_cast<std::uintptr_t>(data + at);
            hits[count].wide = true;
            ++count;
            at += pattern.size() - 1;
        }
    }
}

// The loader's heap: messages, log lines, stdio and report buffers live on the
// process heap and the C runtime's own heap.
void check_heap_strings(SelfCheck& out) {
    std::string words[kTelltaleCount];
    std::vector<unsigned char> wide_words[kTelltaleCount];
    for (std::size_t i = 0; i < kTelltaleCount; ++i) {
        words[i] = unscrub(kTelltale[i]);
        wide_words[i] = wide_bytes(words[i]);
    }

    RawHeapHit hits[kMaxStringHits];
    std::size_t hit_count = 0;

    const HANDLE process_heap = GetProcessHeap();
    const HANDLE crt_heap = reinterpret_cast<HANDLE>(_get_heap_handle());
    const HANDLE heaps[2] = {process_heap, crt_heap};
    constexpr std::size_t kMaxHeapBytes = 64u * 1024u * 1024u;

    bool walked = false;
    for (int i = 0; i < 2 && hit_count < kMaxStringHits; ++i) {
        const HANDLE heap = heaps[i];
        if (heap == nullptr) continue;
        if (i == 1 && heap == heaps[0]) continue;  // the same heap twice

        std::size_t scanned = 0;
        if (!HeapLock(heap)) continue;
        SetLastError(ERROR_SUCCESS);
        PROCESS_HEAP_ENTRY entry{};
        BOOL ok = HeapWalk(heap, &entry);
        if (ok != FALSE) walked = true;
        while (ok != FALSE && hit_count < kMaxStringHits && scanned < kMaxHeapBytes) {
            if ((entry.wFlags & PROCESS_HEAP_ENTRY_BUSY) != 0 && entry.lpData != nullptr &&
                entry.cbData > 0) {
                const std::size_t room = kMaxHeapBytes - scanned;
                const std::size_t take = (std::min)(static_cast<std::size_t>(entry.cbData), room);
                scan_heap_block(static_cast<const unsigned char*>(entry.lpData), take, words,
                                wide_words, hits, hit_count);
                scanned += take;
            }
            ok = HeapWalk(heap, &entry);
        }
        if (GetLastError() == ERROR_NO_MORE_ITEMS) walked = true;
        HeapUnlock(heap);
    }
    if (!walked) {
        out.heap_detail = "the loader's heaps could not be walked";
        return;
    }

    out.heap_scanned = true;
    for (std::size_t i = 0; i < hit_count; ++i) {
        SelfCheck::StringHit hit;
        hit.word = words[hits[i].word];
        hit.where = "heap";
        hit.offset = hits[i].address;
        hit.wide = hits[i].wide;
        out.string_hits.push_back(hit);
    }
}

}  // namespace

void run_self_check(SelfCheck& out) {
    out = {};

    const auto peb =
        reinterpret_cast<const unsigned char*>(static_cast<std::uintptr_t>(__readgsqword(0x60)));
    if (peb == nullptr) {
        out.detail = "the loader's PEB could not be read";
        return;
    }
    const auto* parameters = *reinterpret_cast<const unsigned char* const*>(peb + 0x20);
    if (parameters == nullptr) {
        out.detail = "the loader's process parameters could not be read";
        return;
    }

    wchar_t title[512] = {};
    if (GetConsoleTitleW(title, 512) > 0) out.title = title;
    read_unicode(parameters + 0x60, out.image_path);
    read_unicode(parameters + 0x70, out.command_line);
    out.running_file = running_file();

    out.known = true;
    check_modules(peb, out);
    check_rwx_pages(out);
    check_strings(out);
    check_file_strings(out);
    check_heap_strings(out);
}

std::string self_check_summary(const SelfCheck& check) {
    if (!check.known) {
        const std::string why = check.detail.empty() ? std::string("the check could not run")
                                                     : check.detail;
        return "unknown (" + why + ")";
    }

    std::string text;
    const std::string title = wide_to_utf8(check.title);
    text += "title \"" + (title.empty() ? std::string("(none)") : title) + "\"";
    text += "; PEB image \"" + wide_to_utf8(check.image_path) + "\"";
    text += "; running file \"" + wide_to_utf8(check.running_file) + "\"";
    text += "; command line \"" + wide_to_utf8(check.command_line) + "\"";
    text += "; " + std::to_string(check.module_count) + " modules";
    if (!check.telltale_modules.empty()) {
        text += ", telltale:";
        for (std::size_t i = 0; i < check.telltale_modules.size() && i < 4; ++i) {
            if (i > 0) text += ",";
            text += " \"" + wide_to_utf8(check.telltale_modules[i]) + "\"";
        }
        if (check.telltale_modules.size() > 4) text += ", ...";
    }
    text += "; ";
    if (check.rwx_pages.empty()) {
        text += "no RWX pages";
    } else {
        text += std::to_string(check.rwx_pages.size()) + " RWX page(s):";
        for (std::size_t i = 0; i < check.rwx_pages.size() && i < 4; ++i) {
            char page[40];
            std::snprintf(page, sizeof(page), " 0x%llX",
                          static_cast<unsigned long long>(check.rwx_pages[i]));
            text += page;
        }
        if (check.rwx_pages.size() > 4) text += " ...";
    }
    text += "; ";
    if (check.string_hits.empty()) {
        text += "no telltale strings in the image, file or heap";
    } else {
        text += std::to_string(check.string_hits.size()) + " telltale string(s):";
        for (std::size_t i = 0; i < check.string_hits.size() && i < 4; ++i) {
            char offset[64];
            std::snprintf(offset, sizeof(offset), " %s%s 0x%llX",
                          check.string_hits[i].wide ? "wide " : "",
                          check.string_hits[i].where.c_str(),
                          static_cast<unsigned long long>(check.string_hits[i].offset));
            text += " \"" + check.string_hits[i].word + "\"" + offset;
        }
        if (check.string_hits.size() > 4) text += " ...";
    }
    if (!check.file_scanned) {
        text += "; file unknown (" +
                (check.file_detail.empty() ? std::string("the executable could not be read")
                                           : check.file_detail) +
                ")";
    }
    if (!check.heap_scanned) {
        text += "; heap unknown (" +
                (check.heap_detail.empty() ? std::string("the heap could not be walked")
                                           : check.heap_detail) +
                ")";
    }
    return text;
}

namespace {

constexpr std::uint32_t kStatusInfoLengthMismatch = 0xC0000004u;
constexpr std::uint32_t kStatusBufferOverflow = 0x80000005u;

constexpr std::size_t kMaxHandles = 200000;    // cap the walk over a huge system
constexpr std::size_t kMaxOwnHandles = 4096;   // handles Aether's pid holds

// SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX (SystemExtendedHandleInformation = 64),
// x64: 0x28 bytes each after a 16-byte header (number of handles, reserved).
struct HandleEntryEx {
    void* object;                     // 0x00
    std::uintptr_t process_id;        // 0x08
    std::uintptr_t handle_value;      // 0x10
    std::uint32_t granted_access;     // 0x18
    std::uint16_t creator_backtrace;  // 0x1C
    std::uint16_t type_index;         // 0x1E
    std::uint32_t attributes;         // 0x20
    std::uint32_t reserved;           // 0x24
};

// SYSTEM_HANDLE_TABLE_ENTRY_INFO (SystemHandleInformation = 16), x64:
// 0x18 bytes each after an 8-byte header (number of handles).
struct HandleEntry {
    std::uint32_t process_id;      // 0x00
    std::uint8_t object_type;      // 0x04
    std::uint8_t flags;            // 0x05
    std::uint16_t handle_value;    // 0x06
    void* object;                   // 0x08
    std::uint32_t granted_access;  // 0x10
    std::uint32_t pad;              // 0x14
};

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

bool query_handles(std::vector<std::uint8_t>& buffer, bool& extended) {
    std::uint32_t capacity = 256u * 1024u;
    // ExtendedHandleInformation (64) first; SystemHandleInformation (16) when
    // the extended query is refused.
    for (const std::uint32_t info_class : {64u, 16u}) {
        for (int attempt = 0; attempt < 8; ++attempt) {
            std::vector<std::uint8_t> data(capacity, 0);
            std::uint32_t needed = 0;
            const auto status =
                sys::query_system_information(info_class, data.data(), capacity, &needed);
            const std::uint32_t code = static_cast<std::uint32_t>(status);
            if (code == kStatusInfoLengthMismatch || code == kStatusBufferOverflow) {
                const std::uint32_t grown = capacity * 2u;
                capacity = (std::max)(grown, needed + 64u * 1024u);
                continue;
            }
            if (status < 0) break;
            buffer.swap(data);
            extended = info_class == 64u;
            return true;
        }
    }
    return false;
}

std::string access_text(std::uint32_t access) {
    std::string text;
    auto add = [&](std::uint32_t bit, const char* name) {
        if ((access & bit) == 0) return;
        if (!text.empty()) text += " | ";
        text += name;
    };
    add(PROCESS_VM_READ, "PROCESS_VM_READ");
    add(PROCESS_QUERY_LIMITED_INFORMATION, "PROCESS_QUERY_LIMITED_INFORMATION");
    add(PROCESS_QUERY_INFORMATION, "PROCESS_QUERY_INFORMATION");
    add(PROCESS_VM_WRITE, "PROCESS_VM_WRITE");
    add(PROCESS_VM_OPERATION, "PROCESS_VM_OPERATION");
    add(PROCESS_CREATE_THREAD, "PROCESS_CREATE_THREAD");
    add(PROCESS_SET_INFORMATION, "PROCESS_SET_INFORMATION");
    add(PROCESS_SUSPEND_RESUME, "PROCESS_SUSPEND_RESUME");
    add(PROCESS_DUP_HANDLE, "PROCESS_DUP_HANDLE");
    add(PROCESS_TERMINATE, "PROCESS_TERMINATE");
    add(SYNCHRONIZE, "SYNCHRONIZE");
    if (text.empty()) {
        char part[24];
        std::snprintf(part, sizeof(part), "0x%X", access);
        text = part;
    }
    return text;
}

}  // namespace

void run_handle_check(std::uint32_t target_pid, bool between_bursts, HandleCheck& out) {
    out = {};
    out.between_bursts = between_bursts;
    if (target_pid == 0) {
        out.detail = "no target process";
        return;
    }
    const std::uint32_t own_pid = GetCurrentProcessId();

    bool extended = false;
    std::vector<std::uint8_t> buffer;
    if (!query_handles(buffer, extended)) {
        out.detail = "NtQuerySystemInformation(SystemHandleInformation) failed";
        return;
    }

    // Keep the handles Aether's own pid holds.
    std::vector<std::uintptr_t> own_handles;
    std::vector<std::uint32_t> own_access;
    if (extended) {
        if (buffer.size() < 16) {
            out.detail = "empty handle list";
            return;
        }
        std::size_t count = 0;
        std::memcpy(&count, buffer.data(), sizeof(count));
        const std::size_t available = (buffer.size() - 16) / sizeof(HandleEntryEx);
        if (count > available) count = available;
        if (count > kMaxHandles) count = kMaxHandles;
        const auto* entries = reinterpret_cast<const HandleEntryEx*>(buffer.data() + 16);
        for (std::size_t i = 0; i < count; ++i) {
            const HandleEntryEx& entry = entries[i];
            if (static_cast<std::uint32_t>(entry.process_id) != own_pid) continue;
            if (own_handles.size() >= kMaxOwnHandles) break;
            own_handles.push_back(static_cast<std::uintptr_t>(entry.handle_value));
            own_access.push_back(entry.granted_access);
        }
    } else {
        if (buffer.size() < 8) {
            out.detail = "empty handle list";
            return;
        }
        std::uint32_t count = 0;
        std::memcpy(&count, buffer.data(), sizeof(count));
        const std::size_t available = (buffer.size() - 8) / sizeof(HandleEntry);
        if (count > available) count = static_cast<std::uint32_t>(available);
        if (count > kMaxHandles) count = static_cast<std::uint32_t>(kMaxHandles);
        const auto* entries = reinterpret_cast<const HandleEntry*>(buffer.data() + 8);
        for (std::size_t i = 0; i < count; ++i) {
            const HandleEntry& entry = entries[i];
            if (entry.process_id != own_pid) continue;
            if (own_handles.size() >= kMaxOwnHandles) break;
            own_handles.push_back(static_cast<std::uintptr_t>(entry.handle_value));
            own_access.push_back(entry.granted_access);
        }
    }

    out.known = true;
    out.own_handles = own_handles.size();

    // Which of them are handles to the client: query each with
    // ProcessBasicInformation (a non-process handle is refused) and compare the
    // process id the handle points at.
    for (std::size_t i = 0; i < own_handles.size(); ++i) {
        const HANDLE handle = reinterpret_cast<HANDLE>(own_handles[i]);
        if (handle == nullptr) continue;
        ProcessBasicInformation basic{};
        std::uint32_t returned = 0;
        const auto status = sys::query_information_process(
            handle, 0 /*ProcessBasicInformation*/, &basic, sizeof(basic), &returned);
        ++out.handles_checked;
        if (status < 0) continue;
        if (static_cast<std::uint32_t>(basic.unique_process_id) != target_pid) continue;
        HandleCheck::ClientHandle hit;
        hit.handle = own_handles[i];
        hit.access = own_access[i];
        hit.open_between_bursts = between_bursts;
        out.client_handles.push_back(hit);
    }
}

std::string handle_check_summary(const HandleCheck& check) {
    if (!check.known) {
        const std::string why =
            check.detail.empty() ? std::string("the enumeration could not run") : check.detail;
        return "unknown (" + why + ")";
    }

    std::string text;
    text += std::to_string(check.own_handles) + " handles owned by the loader's pid";
    if (check.client_handles.empty()) {
        text += ", none to the client";
        if (check.between_bursts) text += " (no handle open between bursts)";
        text += ": a handle scan finds nothing";
        return text;
    }
    text += ", " + std::to_string(check.client_handles.size()) + " to the client:";
    for (std::size_t i = 0; i < check.client_handles.size() && i < 4; ++i) {
        const auto& hit = check.client_handles[i];
        char part[160];
        std::snprintf(part, sizeof(part), " 0x%llX (%s)",
                      static_cast<unsigned long long>(hit.handle),
                      access_text(hit.access).c_str());
        text += part;
        text += hit.open_between_bursts ? " open between bursts" : " open during a burst";
    }
    if (check.client_handles.size() > 4) text += " ...";
    return text;
}

}  // namespace aether
