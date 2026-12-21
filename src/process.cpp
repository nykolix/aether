#include "process.hpp"

#include "syscall.hpp"

#include <cwchar>

namespace aether {
namespace {

struct UnicodeString {
    std::uint16_t length;
    std::uint16_t maximum;
    std::uint32_t pad;
    wchar_t* buffer;
};

// LDR_DATA_TABLE_ENTRY, x64.
struct LdrDataTableEntry {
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

// --- reading the version resource straight from the file ---------------------

std::uint16_t load16(const std::uint8_t* data, std::size_t offset) {
    return static_cast<std::uint16_t>(static_cast<std::uint32_t>(data[offset]) |
                                      (static_cast<std::uint32_t>(data[offset + 1]) << 8));
}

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

// Reads exactly `length` bytes at an explicit offset (NtReadFile on a
// synchronous handle), retrying partial reads.
bool read_at(HANDLE file, std::uint64_t offset, void* buffer, std::uint32_t length) {
    auto* out = static_cast<std::uint8_t*>(buffer);
    std::uint32_t done = 0;
    while (done < length) {
        std::uint32_t got = 0;
        const auto status = sys::read_file(file, offset + done, out + done, length - done, &got);
        if (status < 0 || got == 0) return false;
        done += got;
    }
    return true;
}

struct Section {
    std::uint32_t virtual_address = 0;
    std::uint32_t raw_size = 0;
    std::uint32_t raw_pointer = 0;
};

// Just enough of the PE image to turn an RVA into a file offset.
struct PeImage {
    std::vector<Section> sections;
    std::uint32_t resource_rva = 0;
    std::uint32_t resource_size = 0;

    bool load(HANDLE file) {
        std::uint8_t dos[64] = {};
        if (!read_at(file, 0, dos, static_cast<std::uint32_t>(sizeof(dos)))) return false;
        if (load16(dos, 0) != 0x5A4D) return false;  // "MZ"
        const std::uint32_t nt_offset = load32(dos, 0x3C);

        std::uint8_t nt[24 + 0x90] = {};
        if (!read_at(file, nt_offset, nt, static_cast<std::uint32_t>(sizeof(nt)))) return false;
        if (load32(nt, 0) != 0x00004550u) return false;  // "PE\0\0"
        if (load16(nt, 24) != 0x020B) return false;       // PE32+ (x64) only

        const std::uint16_t count = load16(nt, 4 + 2);      // FileHeader.NumberOfSections
        const std::uint16_t optional = load16(nt, 4 + 16);  // FileHeader.SizeOfOptionalHeader
        if (count == 0 || count > 96) return false;

        // OptionalHeader64.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE (2)].
        resource_rva = load32(nt, 24 + 0x70 + 2 * 8);
        resource_size = load32(nt, 24 + 0x70 + 2 * 8 + 4);
        if (resource_rva == 0 || resource_size == 0) return false;

        std::vector<std::uint8_t> table(static_cast<std::size_t>(count) * 40u);
        if (!read_at(file, nt_offset + 24u + optional, table.data(),
                     static_cast<std::uint32_t>(table.size()))) {
            return false;
        }
        sections.clear();
        for (std::size_t i = 0; i < count; ++i) {
            const std::uint8_t* entry = table.data() + i * 40u;
            Section section;
            section.virtual_address = load32(entry, 12);
            section.raw_size = load32(entry, 16);
            section.raw_pointer = load32(entry, 20);
            sections.push_back(section);
        }
        return true;
    }

    bool rva_to_offset(std::uint32_t rva, std::uint64_t& offset) const {
        for (const auto& section : sections) {
            if (rva < section.virtual_address) continue;
            const std::uint32_t delta = rva - section.virtual_address;
            if (delta < section.raw_size) {
                offset = static_cast<std::uint64_t>(section.raw_pointer) + delta;
                return true;
            }
        }
        return false;
    }
};

// Looks in the resource directory at `relative` (relative to the resource
// directory itself) for the entry with `id`, or for the first entry. Returns
// the entry's offset field: its high bit tells a subdirectory from a data entry.
bool resource_entry(HANDLE file, const PeImage& image, std::uint32_t relative, bool by_id,
                    std::uint32_t id, std::uint32_t& value) {
    std::uint64_t offset = 0;
    if (!image.rva_to_offset(image.resource_rva + relative, offset)) return false;

    std::uint8_t directory[16] = {};
    if (!read_at(file, offset, directory, static_cast<std::uint32_t>(sizeof(directory)))) {
        return false;
    }
    const std::uint32_t total = static_cast<std::uint32_t>(load16(directory, 0x0C)) +
                                static_cast<std::uint32_t>(load16(directory, 0x0E));
    if (total == 0 || total > 0x1000) return false;

    std::vector<std::uint8_t> entries(total * 8u);
    if (!read_at(file, offset + 16, entries.data(), static_cast<std::uint32_t>(entries.size()))) {
        return false;
    }

    std::size_t index = 0;
    if (by_id) {
        bool found = false;
        for (std::uint32_t i = 0; i < total; ++i) {
            const std::uint32_t name_field = load32(entries.data(), i * 8u);
            if ((name_field & 0x80000000u) == 0 && name_field == id) {
                index = i;
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    value = load32(entries.data(), index * 8u + 4);
    return true;
}

// VS_VERSIONINFO: wLength, wValueLength, wType, "VS_VERSION_INFO", then a
// VS_FIXEDFILEINFO: signature 0xFEEF04BD, dwFileVersionMS at +8, dwFileVersionLS
// at +12.
std::string parse_version_resource(const std::vector<std::uint8_t>& data) {
    if (data.size() < 40) return {};
    for (std::size_t i = 0; i + 16 <= data.size(); i += 4) {
        if (load32(data.data(), i) != 0xFEEF04BDu) continue;
        const std::uint32_t ms = load32(data.data(), i + 8);
        const std::uint32_t ls = load32(data.data(), i + 12);
        return std::to_string(ms >> 16) + "." + std::to_string(ms & 0xFFFFu) + "." +
               std::to_string(ls >> 16) + "." + std::to_string(ls & 0xFFFFu);
    }
    return {};
}

}  // namespace

Process::~Process() {
    detach();
}

void Process::detach() {
    session_.detach();
}

bool Process::attach(const wchar_t* exe_name) {
    detach();
    const std::uint32_t pid = find_process(exe_name);
    if (!pid) return false;
    if (!session_.attach(pid)) return false;

    // Watch the client's guard activity: its guard threads (threads that start
    // outside the loaded modules) and its guard driver.
    std::vector<LoadedModule> loaded;
    if (modules(loaded)) {
        std::vector<GuardWatch::Module> spans;
        spans.reserve(loaded.size());
        for (const LoadedModule& module : loaded) spans.push_back({module.base, module.size});
        session_.watch_guard(spans);
    }
    return true;
}

bool Process::read(std::uintptr_t address, void* buffer, std::size_t size) const {
    return session_.read(address, buffer, size);
}

std::uintptr_t Process::read_pointer(std::uintptr_t address) const {
    std::uintptr_t value = 0;
    return read(address, value) ? value : 0;
}

bool Process::read_c_string(std::uintptr_t address, std::string& out, std::size_t max_length) const {
    if (!address) return false;
    out.clear();
    char buffer[64];
    std::size_t offset = 0;
    while (offset < max_length) {
        const std::size_t chunk = (std::min)(sizeof(buffer), max_length - offset);
        if (!read(address + offset, buffer, chunk)) return !out.empty();
        const void* terminator = std::memchr(buffer, 0, chunk);
        if (terminator) {
            out.append(buffer, static_cast<const char*>(terminator) - buffer);
            return true;
        }
        out.append(buffer, chunk);
        offset += chunk;
    }
    return true;
}

bool Process::module(const wchar_t* name, ModuleInfo& out) const {
    if (!name) return false;
    out = {};

    std::uintptr_t peb_base = 0;
    if (!session_.query_basic_information(peb_base)) return false;

    // PEB.Ldr at 0x18, PEB_LDR_DATA.InMemoryOrderModuleList at 0x20.
    const std::uintptr_t ldr = read_pointer(peb_base + 0x18);
    if (!ldr) return false;
    const std::uintptr_t head = ldr + 0x20;
    std::uintptr_t link = read_pointer(head);
    for (int i = 0; i < 512 && link && link != head; ++i) {
        const std::uintptr_t entry = link - 0x10;
        LdrDataTableEntry record{};
        if (!read(entry, record)) break;
        const std::uintptr_t dll_base = reinterpret_cast<std::uintptr_t>(record.dll_base);
        const std::uint16_t length = record.base_name.length;
        if (dll_base && length > 0 && length < 512 && record.base_name.buffer) {
            std::wstring base_name(length / sizeof(wchar_t), L'\0');
            if (read(reinterpret_cast<std::uintptr_t>(record.base_name.buffer), base_name.data(),
                     base_name.size() * sizeof(wchar_t))) {
                if (_wcsicmp(base_name.c_str(), name) == 0) {
                    out.base = dll_base;
                    out.size = record.size_of_image;
                    return true;
                }
            }
        }
        link = read_pointer(entry);
    }
    return false;
}

std::wstring Process::image_path() const {
    std::wstring path;
    if (!session_.image_path(path)) return {};
    return path;
}

bool Process::modules(std::vector<LoadedModule>& out) const {
    out.clear();
    std::uintptr_t peb_base = 0;
    if (!session_.query_basic_information(peb_base)) return false;

    // PEB.Ldr at 0x18, PEB_LDR_DATA.InMemoryOrderModuleList at 0x20.
    const std::uintptr_t ldr = read_pointer(peb_base + 0x18);
    if (!ldr) return false;
    const std::uintptr_t head = ldr + 0x20;
    std::uintptr_t link = read_pointer(head);
    for (int i = 0; i < 512 && link && link != head; ++i) {
        const std::uintptr_t entry = link - 0x10;
        LdrDataTableEntry record{};
        if (!read(entry, record)) break;

        LoadedModule loaded;
        loaded.base = reinterpret_cast<std::uintptr_t>(record.dll_base);
        loaded.size = record.size_of_image;
        const UnicodeString& name =
            record.full_name.length > 0 ? record.full_name : record.base_name;
        const std::uint16_t length = name.length;
        if (loaded.base && length > 0 && length < 1024 && name.buffer) {
            loaded.name.resize(length / sizeof(wchar_t));
            if (!read(reinterpret_cast<std::uintptr_t>(name.buffer), loaded.name.data(),
                      loaded.name.size() * sizeof(wchar_t))) {
                loaded.name.clear();
            }
            out.push_back(std::move(loaded));
        }
        link = read_pointer(entry);
    }
    return !out.empty();
}

bool Process::region(std::uintptr_t address, Region& out) const {
    return session_.query_region(address, out);
}

std::uint32_t find_process(const wchar_t* exe_name) {
    if (!exe_name) return 0;
    const std::size_t name_length = wcslen(exe_name);

    std::uint32_t capacity = 256u * 1024u;
    for (int attempt = 0; attempt < 8; ++attempt) {
        std::vector<std::uint8_t> buffer(capacity);
        std::uint32_t needed = 0;
        const auto status = sys::query_system_information(5 /*SystemProcessInformation*/,
                                                          buffer.data(), capacity, &needed);
        const std::uint32_t code = static_cast<std::uint32_t>(status);
        if (code == 0xC0000004u /*STATUS_INFO_LENGTH_MISMATCH*/ || code == 0x80000005u) {
            const std::uint32_t grown = capacity * 2u;
            capacity = (std::max)(grown, needed + 64u * 1024u);
            continue;
        }
        if (status < 0) return 0;

        // SYSTEM_PROCESS_INFORMATION, x64: NextEntryOffset at 0x00, ImageName at
        // 0x38 (UNICODE_STRING: Length, then Buffer at 0x40), UniqueProcessId at
        // 0x50.
        const std::uintptr_t base = reinterpret_cast<std::uintptr_t>(buffer.data());
        std::size_t offset = 0;
        while (offset + 0x58 <= capacity) {
            const std::uint32_t next = load32(buffer.data(), offset);
            const std::uint16_t length = load16(buffer.data(), offset + 0x38);
            const std::uintptr_t pointer = load_pointer(buffer.data(), offset + 0x40);
            const std::uintptr_t pid = load_pointer(buffer.data(), offset + 0x50);
            if (length > 0 && length <= 1024 && pointer >= base &&
                static_cast<std::size_t>(length) / sizeof(wchar_t) == name_length) {
                const std::size_t name_offset = static_cast<std::size_t>(pointer - base);
                if (name_offset + length <= capacity) {
                    const auto* name =
                        reinterpret_cast<const wchar_t*>(buffer.data() + name_offset);
                    if (_wcsnicmp(name, exe_name, name_length) == 0) {
                        return static_cast<std::uint32_t>(pid);
                    }
                }
            }
            if (next == 0) break;
            offset += next;
        }
        return 0;
    }
    return 0;
}

std::string file_version(const std::wstring& image_path) {
    if (image_path.empty()) return {};
    HANDLE file = nullptr;
    if (sys::open_file(image_path, &file) < 0 || !file) return {};

    std::string version;
    PeImage image;
    if (image.load(file)) {
        std::uint32_t value = 0;
        std::uint32_t relative = 0;
        // RT_VERSION (16) -> name -> language -> data entry.
        if (resource_entry(file, image, 0, true, 16, value) && (value & 0x80000000u) != 0) {
            relative = value & 0x7FFFFFFFu;
            if (resource_entry(file, image, relative, false, 0, value) &&
                (value & 0x80000000u) != 0) {
                relative = value & 0x7FFFFFFFu;
                if (resource_entry(file, image, relative, false, 0, value) &&
                    (value & 0x80000000u) == 0) {
                    std::uint64_t entry_offset = 0;
                    if (image.rva_to_offset(image.resource_rva + value, entry_offset)) {
                        // IMAGE_RESOURCE_DATA_ENTRY: data RVA, size, ...
                        std::uint8_t entry[16] = {};
                        if (read_at(file, entry_offset, entry,
                                    static_cast<std::uint32_t>(sizeof(entry)))) {
                            const std::uint32_t data_rva = load32(entry, 0);
                            const std::uint32_t data_size = load32(entry, 4);
                            std::uint64_t data_offset = 0;
                            if (data_size > 0 && data_size <= 64u * 1024u &&
                                image.rva_to_offset(data_rva, data_offset)) {
                                std::vector<std::uint8_t> data(data_size);
                                if (read_at(file, data_offset, data.data(), data_size)) {
                                    version = parse_version_resource(data);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    sys::close(file);
    return version;
}

}  // namespace aether
