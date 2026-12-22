#include "payload.hpp"

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <vector>

#include "log.hpp"
#include "scrub.hpp"
#include "syscall.hpp"

namespace aether {
namespace {

char fold(char c) {
    if (c >= 'A' && c <= 'Z') return static_cast<char>(c - 'A' + 'a');
    return c;
}

bool same_ci(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (fold(a[i]) != fold(b[i])) return false;
    }
    return true;
}

std::string base_name(std::string_view path) {
    const std::size_t slash = path.find_last_of("\\/");
    return slash == std::string_view::npos ? std::string(path) : std::string(path.substr(slash + 1));
}

std::size_t text_length(const char* text, std::size_t max_length) {
    std::size_t length = 0;
    while (length < max_length && text[length] != '\0') ++length;
    return length;
}

// A NUL-terminated string inside the image buffer at an RVA.
bool image_string(const std::vector<std::uint8_t>& image, std::size_t rva, std::string& out,
                  std::size_t max_length = 256) {
    out.clear();
    if (rva >= image.size()) return false;
    for (std::size_t i = 0; i < max_length && rva + i < image.size(); ++i) {
        const char c = static_cast<char>(image[rva + i]);
        if (c == '\0') return !out.empty();
        out += c;
    }
    return false;
}

// Finds a loaded module of the client by its file name (case-insensitive).
bool find_module(const std::vector<Process::LoadedModule>& modules, const std::string& dll_name,
                 std::uintptr_t& out) {
    const std::string wanted = base_name(dll_name);
    for (const Process::LoadedModule& module : modules) {
        const std::string name = base_name(wide_to_utf8(module.name));
        if (name.empty()) continue;
        if (same_ci(name, wanted)) {
            out = module.base;
            return true;
        }
        // Import tables sometimes carry a different case or no ".dll" suffix.
        if (wanted.size() > 4 && same_ci(wanted.substr(0, wanted.size() - 4), name)) {
            out = module.base;
            return true;
        }
    }
    return false;
}

// The export directory of a client module.
bool read_exports_directory(const Process& process, std::uintptr_t module_base,
                            IMAGE_EXPORT_DIRECTORY& out) {
    out = {};
    IMAGE_DOS_HEADER dos{};
    if (!process.read(module_base, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE) {
        return false;
    }
    IMAGE_NT_HEADERS64 nt{};
    if (!process.read(module_base + dos.e_lfanew, &nt, sizeof(nt)) ||
        nt.Signature != IMAGE_NT_SIGNATURE) {
        return false;
    }
    const auto& directory = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (directory.VirtualAddress == 0 || directory.Size == 0) return false;
    return process.read(module_base + directory.VirtualAddress, &out, sizeof(out));
}

// An export of a client module by name: read out of the target's PE exports
// (forwarded exports are not followed).
bool resolve_export(const Process& process, std::uintptr_t module_base, const char* name,
                    std::uintptr_t& out) {
    IMAGE_DOS_HEADER dos{};
    if (!process.read(module_base, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE) {
        return false;
    }
    IMAGE_NT_HEADERS64 nt{};
    if (!process.read(module_base + dos.e_lfanew, &nt, sizeof(nt)) ||
        nt.Signature != IMAGE_NT_SIGNATURE) {
        return false;
    }
    const auto& directory = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (directory.VirtualAddress == 0 || directory.Size == 0) return false;

    IMAGE_EXPORT_DIRECTORY exports{};
    if (!read_exports_directory(process, module_base, exports)) return false;
    for (DWORD i = 0; i < exports.NumberOfNames && i < 100000; ++i) {
        DWORD name_rva = 0;
        if (!process.read(module_base + exports.AddressOfNames + i * sizeof(DWORD), name_rva)) {
            return false;
        }
        std::string candidate;
        if (!process.read_c_string(module_base + name_rva, candidate, 256)) continue;
        if (candidate != name) continue;
        WORD ordinal = 0;
        if (!process.read(module_base + exports.AddressOfNameOrdinals + i * sizeof(WORD),
                          ordinal)) {
            return false;
        }
        DWORD function_rva = 0;
        if (!process.read(module_base + exports.AddressOfFunctions + ordinal * sizeof(DWORD),
                          function_rva)) {
            return false;
        }
        if (function_rva >= directory.VirtualAddress &&
            function_rva < directory.VirtualAddress + directory.Size) {
            return false;  // a forwarded export: not followed
        }
        out = module_base + function_rva;
        return true;
    }
    return false;
}

struct ParsedImage {
    const IMAGE_NT_HEADERS64* nt = nullptr;
    const IMAGE_SECTION_HEADER* sections = nullptr;
    std::size_t size_of_image = 0;
    std::uintptr_t preferred_base = 0;
};

bool parse_image(const std::vector<std::uint8_t>& image, ParsedImage& out) {
    out = {};
    if (image.size() < sizeof(IMAGE_DOS_HEADER)) return false;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(image.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    const std::size_t nt_offset = static_cast<std::size_t>(dos->e_lfanew);
    if (nt_offset + sizeof(IMAGE_NT_HEADERS64) > image.size()) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(image.data() + nt_offset);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    if (nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) return false;
    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return false;

    out.nt = nt;
    out.sections = IMAGE_FIRST_SECTION(nt);
    out.size_of_image = nt->OptionalHeader.SizeOfImage;
    out.preferred_base = static_cast<std::uintptr_t>(nt->OptionalHeader.ImageBase);
    return out.size_of_image > 0;
}

void free_remote(HANDLE handle, std::uintptr_t& base, std::uintptr_t& size) {
    if (base != 0 && size != 0) sys::free_memory(handle, base, static_cast<std::size_t>(size));
    base = 0;
    size = 0;
}

// Applies the base relocations (only IMAGE_REL_BASED_DIR64) for `delta`.
bool apply_relocations(const Process& process, HANDLE handle, const ParsedImage& parsed,
                       const std::vector<std::uint8_t>& image, std::uintptr_t base,
                       std::uintptr_t delta, ExecResult& out, std::string& error) {
    const auto& directory = parsed.nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (directory.VirtualAddress == 0 || directory.Size == 0 || delta == 0) return true;
    if (directory.VirtualAddress >= image.size()) return true;

    std::size_t offset = directory.VirtualAddress;
    const std::size_t end = (std::min)(static_cast<std::size_t>(directory.VirtualAddress) +
                                           static_cast<std::size_t>(directory.Size),
                                       image.size());
    while (offset + sizeof(IMAGE_BASE_RELOCATION) <= end) {
        IMAGE_BASE_RELOCATION block{};
        std::memcpy(&block, image.data() + offset, sizeof(block));
        if (block.SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION)) break;
        const std::size_t entries =
            (block.SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
        for (std::size_t i = 0; i < entries && out.relocations < 100000; ++i) {
            WORD entry = 0;
            const std::size_t at = offset + sizeof(IMAGE_BASE_RELOCATION) + i * sizeof(WORD);
            if (at + sizeof(WORD) > image.size()) break;
            std::memcpy(&entry, image.data() + at, sizeof(entry));
            const WORD type = static_cast<WORD>(entry >> 12);
            const WORD inside = static_cast<WORD>(entry & 0x0FFF);
            if (type != IMAGE_REL_BASED_DIR64) continue;
            const std::uintptr_t address = base + block.VirtualAddress + inside;
            std::uintptr_t value = 0;
            if (!process.read(address, value)) {
                error = "could not read a relocation slot at 0x" +
                        std::to_string(static_cast<unsigned long long>(address));
                return false;
            }
            value += delta;
            std::size_t written = 0;
            if (sys::write_memory(handle, address, &value, sizeof(value), &written) < 0 ||
                written != sizeof(value)) {
                error = "could not write a relocation slot";
                return false;
            }
            ++out.relocations;
        }
        if (block.SizeOfBlock == 0) break;
        offset += block.SizeOfBlock;
    }
    return true;
}

// Resolves the imports against the client's loaded modules and writes the
// import address table.
bool resolve_imports(const Process& process, HANDLE handle, const ParsedImage& parsed,
                     const std::vector<std::uint8_t>& image, std::uintptr_t base,
                     ExecResult& out, std::string& error) {
    const auto& directory = parsed.nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (directory.VirtualAddress == 0 || directory.Size == 0) return true;
    if (directory.VirtualAddress >= image.size()) return true;

    std::vector<Process::LoadedModule> modules;
    if (!process.modules(modules)) {
        error = "could not read the client's loaded modules to resolve the imports";
        return false;
    }

    std::size_t offset = directory.VirtualAddress;
    while (offset + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= image.size()) {
        IMAGE_IMPORT_DESCRIPTOR descriptor{};
        std::memcpy(&descriptor, image.data() + offset, sizeof(descriptor));
        if (descriptor.Name == 0 && descriptor.FirstThunk == 0) break;

        std::string dll_name;
        if (!image_string(image, descriptor.Name, dll_name)) {
            error = "the executor image has a nameless import module";
            return false;
        }
        std::uintptr_t module_base = 0;
        if (!find_module(modules, dll_name, module_base)) {
            error = "the executor image imports " + dll_name + ", which is not loaded in the client";
            return false;
        }

        const std::size_t lookup = descriptor.OriginalFirstThunk != 0
                                       ? static_cast<std::size_t>(descriptor.OriginalFirstThunk)
                                       : static_cast<std::size_t>(descriptor.FirstThunk);
        const std::size_t iat = static_cast<std::size_t>(descriptor.FirstThunk);
        for (std::size_t i = 0; i < 65536 && lookup + (i + 1) * sizeof(std::uint64_t) <= image.size();
             ++i) {
            std::uint64_t thunk = 0;
            std::memcpy(&thunk, image.data() + lookup + i * sizeof(std::uint64_t), sizeof(thunk));
            if (thunk == 0) break;

            std::uintptr_t resolved = 0;
            if ((thunk & 0x8000000000000000ull) != 0) {
                // Imported by ordinal.
                IMAGE_EXPORT_DIRECTORY exports{};
                if (!read_exports_directory(process, module_base, exports)) {
                    error = "could not read " + dll_name + "'s exports";
                    return false;
                }
                const std::size_t ordinal = static_cast<std::size_t>(thunk & 0xFFFF);
                if (ordinal < exports.Base ||
                    ordinal >= exports.Base + exports.NumberOfFunctions) {
                    error = "an ordinal import of " + dll_name + " is out of range";
                    return false;
                }
                DWORD function_rva = 0;
                if (!process.read(module_base + exports.AddressOfFunctions +
                                      (ordinal - exports.Base) * sizeof(DWORD),
                                  function_rva)) {
                    error = "could not read an ordinal import of " + dll_name;
                    return false;
                }
                resolved = module_base + function_rva;
            } else {
                std::string function_name;
                if (!image_string(image, static_cast<std::size_t>(thunk & 0xFFFFFFFFu) +
                                            sizeof(WORD),
                                  function_name)) {
                    error = "the executor image has a nameless import in " + dll_name;
                    return false;
                }
                if (!resolve_export(process, module_base, function_name.c_str(), resolved)) {
                    error = "the executor image imports " + dll_name + "!" + function_name +
                            ", which was not found";
                    return false;
                }
            }
            std::size_t written = 0;
            if (sys::write_memory(handle, base + iat + i * sizeof(std::uintptr_t), &resolved,
                                  sizeof(resolved), &written) < 0 ||
                written != sizeof(resolved)) {
                error = "could not write the import address table";
                return false;
            }
            ++out.imports;
        }
        offset += sizeof(IMAGE_IMPORT_DESCRIPTOR);
    }
    return true;
}

std::uint32_t section_protection(std::uint32_t characteristics) {
    if ((characteristics & IMAGE_SCN_MEM_EXECUTE) != 0) return PAGE_EXECUTE_READ;
    if ((characteristics & IMAGE_SCN_MEM_WRITE) != 0) return PAGE_READWRITE;
    return PAGE_READONLY;
}

}  // namespace

ExecApi make_exec_api(const Offsets& offsets, std::uintptr_t module_base,
                      std::uintptr_t data_model, std::uintptr_t workspace) {
    ExecApi api;
    api.datamodel = data_model;
    api.workspace = workspace;
    api.name = offsets.name;
    api.parent = offsets.parent;
    api.children = offsets.children;
    api.class_name = offsets.class_name;
    api.position = offsets.position;
    api.size = offsets.size;
    api.color = offsets.color;
    api.health = offsets.health;
    api.max_health = offsets.max_health;
    api.walkspeed = offsets.walkspeed;
    api.anchored = offsets.anchored;
    api.jump_power = offsets.jump_power;
    api.jump = offsets.jump;
    // The client's methods are RVAs from its module base, found by the
    // signature scan; 0 when no signature matched.
    if (offsets.destroy != 0) api.destroy = module_base + offsets.destroy;
    if (offsets.take_damage != 0) api.take_damage = module_base + offsets.take_damage;
    return api;
}

bool load_exec_image(std::vector<std::uint8_t>& image, std::string& path_out, std::string& error) {
    image.clear();
    path_out.clear();
    error.clear();

    wchar_t module_path[MAX_PATH] = {};
    const DWORD length = GetModuleFileNameW(nullptr, module_path, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) {
        error = "could not find the loader's own folder";
        return false;
    }
    std::filesystem::path path(std::wstring(module_path, length));
    // The image's file name is a scrubbed wide literal (see scrub.cpp).
    path = path.parent_path() / std::filesystem::path(unscrub_wide(L"aether-exec.dll"));
    path_out = wide_to_utf8(path.wstring());

    std::ifstream stream(path, std::ios::binary);
    if (!stream) {
        error = "the executor image \"" + path_out + "\" was not found next to aether.exe";
        return false;
    }
    constexpr std::size_t kMaxImage = 64u * 1024u * 1024u;
    unsigned char buffer[64u * 1024u];
    while (image.size() < kMaxImage) {
        stream.read(reinterpret_cast<char*>(buffer), sizeof(buffer));
        const std::streamsize got = stream.gcount();
        if (got <= 0) break;
        const std::size_t room = kMaxImage - image.size();
        const std::size_t take = (std::min)(static_cast<std::size_t>(got), room);
        image.insert(image.end(), buffer, buffer + take);
        if (static_cast<std::size_t>(got) < sizeof(buffer)) break;
    }
    if (image.empty()) {
        error = "the executor image \"" + path_out + "\" is empty";
        return false;
    }
    ParsedImage parsed;
    if (!parse_image(image, parsed)) {
        error = "the executor image \"" + path_out + "\" is not a 64-bit PE image";
        return false;
    }
    return true;
}

std::uintptr_t exec_image_entry(const std::vector<std::uint8_t>& image, std::uintptr_t base) {
    ParsedImage parsed;
    if (!parse_image(image, parsed)) return 0;
    if (parsed.nt->OptionalHeader.AddressOfEntryPoint == 0) return 0;
    return base + parsed.nt->OptionalHeader.AddressOfEntryPoint;
}

bool map_exec_image(const Process& process, HANDLE handle, const std::vector<std::uint8_t>& image,
                    std::uintptr_t& base, std::uintptr_t& image_size, std::uintptr_t& mailbox,
                    HANDLE& section, ExecResult& out, std::string& error) {
    base = 0;
    image_size = 0;
    mailbox = 0;
    section = nullptr;
    const std::string image_path = out.image_path;
    out = {};
    out.image_path = image_path;
    error.clear();

    ParsedImage parsed;
    if (!parse_image(image, parsed)) {
        error = "the executor image is not a 64-bit PE image";
        return false;
    }
    out.image_bytes = parsed.size_of_image;

    // Map the image's memory: as a pagefile-backed section view when the
    // kernel allows it (the pages then report MEM_MAPPED, not MEM_PRIVATE, to
    // a region scan), else as a private allocation; PAGE_READWRITE while it
    // is written.
    std::uintptr_t remote = 0;
    HANDLE section_handle = nullptr;
    bool section_mapped = false;
    {
        HANDLE created = nullptr;
        std::uintptr_t view_base = 0;
        std::size_t view_size = parsed.size_of_image;
        if (sys::create_section(&created, parsed.size_of_image, PAGE_EXECUTE_READWRITE) >= 0 &&
            created != nullptr) {
            if (sys::map_view(handle, created, &view_base, &view_size, PAGE_READWRITE) >= 0 &&
                view_base != 0) {
                section_handle = created;
                remote = view_base;
                section_mapped = true;
            } else {
                sys::close(created);
            }
        }
    }
    if (!section_mapped) {
        if (sys::allocate_memory(handle, &remote, parsed.size_of_image, PAGE_READWRITE) < 0 ||
            remote == 0) {
            error = "NtAllocateVirtualMemory failed for the executor image";
            return false;
        }
        LOG_WARN("executor: the image could not be mapped as a section view; it is a private "
                 "allocation (MEM_PRIVATE) instead");
    }
    out.section_view = section_mapped;
    base = remote;
    image_size = parsed.size_of_image;

    // Frees the image's mapping again: the section view is unmapped and its
    // handle closed, or the private allocation is freed.
    auto release_image = [&]() {
        if (base != 0) {
            if (section_mapped) {
                sys::unmap_view(handle, base);
            } else {
                sys::free_memory(handle, base, static_cast<std::size_t>(image_size));
            }
        }
        if (section_handle != nullptr) sys::close(section_handle);
        section_handle = nullptr;
        base = 0;
        image_size = 0;
    };

    // Write the headers, then every section at its virtual address.
    const std::size_t head = (std::min)(static_cast<std::size_t>(parsed.nt->OptionalHeader.SizeOfHeaders),
                                        image.size());
    std::size_t written = 0;
    if (head > 0 &&
        (sys::write_memory(handle, remote, image.data(), head, &written) < 0 || written != head)) {
        error = "NtWriteVirtualMemory failed for the executor headers";
        release_image();
        return false;
    }
    out.head_bytes = head;

    for (std::size_t i = 0; i < parsed.nt->FileHeader.NumberOfSections; ++i) {
        const IMAGE_SECTION_HEADER& section_header = parsed.sections[i];
        const std::size_t raw_size = section_header.SizeOfRawData;
        const std::size_t raw_offset = section_header.PointerToRawData;
        if (raw_size == 0 || raw_offset >= image.size()) continue;
        const std::size_t take = (std::min)(raw_size, image.size() - raw_offset);
        if (sys::write_memory(handle, remote + section_header.VirtualAddress,
                              image.data() + raw_offset, take, &written) < 0 ||
            written != take) {
            error = "NtWriteVirtualMemory failed for a section";
            release_image();
            return false;
        }
        ++out.sections;
    }

    // Fix the relocations for the actual base, then resolve the imports against
    // the client's loaded modules.
    const std::uintptr_t delta = remote - parsed.preferred_base;
    if (!apply_relocations(process, handle, parsed, image, remote, delta, out, error) ||
        !resolve_imports(process, handle, parsed, image, remote, out, error)) {
        release_image();
        return false;
    }

    // Set every section's permissions (code execute-read, data read-write).
    for (std::size_t i = 0; i < parsed.nt->FileHeader.NumberOfSections; ++i) {
        const IMAGE_SECTION_HEADER& section_header = parsed.sections[i];
        if (section_header.Misc.VirtualSize == 0) continue;
        std::uintptr_t section_base = remote + section_header.VirtualAddress;
        std::size_t section_size = section_header.Misc.VirtualSize;
        const std::uint32_t protection = section_protection(section_header.Characteristics);
        if (sys::protect_virtual_memory(handle, &section_base, &section_size, protection) < 0) {
            error = "NtProtectVirtualMemory failed for a section";
            release_image();
            return false;
        }
        // The executable pages a region scan sees (code execute-read).
        if (protection == PAGE_EXECUTE_READ) {
            out.executable_pages +=
                (static_cast<std::size_t>(section_header.Misc.VirtualSize) + 0xFFF) / 0x1000;
        }
    }

    // The mailbox page: a zeroed PAGE_READWRITE page with the header's magic
    // filled in.
    std::uintptr_t box = 0;
    if (sys::allocate_memory(handle, &box, kMailboxPageSize, PAGE_READWRITE) < 0 || box == 0) {
        error = "NtAllocateVirtualMemory failed for the executor mailbox";
        release_image();
        return false;
    }
    ExecHeader header{};
    header.magic = ExecHeader::kMagic;
    if (sys::write_memory(handle, box, &header, sizeof(header), &written) < 0 ||
        written != sizeof(header)) {
        error = "NtWriteVirtualMemory failed for the executor mailbox";
        std::uintptr_t box_size = kMailboxPageSize;
        free_remote(handle, box, box_size);
        release_image();
        return false;
    }
    mailbox = box;
    section = section_mapped ? section_handle : nullptr;
    return true;
}

bool read_exec_mailbox(const Process& process, std::uintptr_t mailbox, ExecResult& out,
                       bool& finished) {
    finished = false;
    ExecHeader header{};
    if (!process.read(mailbox, &header, sizeof(header))) return false;
    if (header.magic != ExecHeader::kMagic) return false;
    out.writes = header.writes;
    out.thread_id = header.thread_id;
    out.calls = header.calls;
    out.thread_name.assign(header.thread_name,
                            text_length(header.thread_name, sizeof(header.thread_name)));
    if (header.failed != 0) {
        finished = true;
        out.test_ran = false;
        out.error.clear();
        char text[256] = {};
        if (process.read(mailbox + ExecMailbox::kErrorOffset, text, sizeof(text))) {
            out.error.assign(text, text_length(text, sizeof(text)));
        }
        if (out.error.empty()) out.error = "the executor failed";
        return true;
    }
    if (header.loaded != 0) {
        finished = true;
        out.test_ran = true;
        out.output.clear();
        const std::size_t length = (std::min)(static_cast<std::size_t>(header.output_length),
                                              sizeof(ExecMailbox::output) - 1);
        if (length > 0) {
            char text[sizeof(ExecMailbox::output)] = {};
            if (process.read(mailbox + ExecMailbox::kOutputOffset, text, length)) {
                out.output.assign(text, text_length(text, length));
            }
        }
        return true;
    }
    return true;
}

bool write_payload(const Process& process, HANDLE handle, std::uintptr_t address,
                   const void* buffer, std::size_t size, const char* what,
                   std::string& error) {
    if (address == 0 || buffer == nullptr || size == 0) {
        error = std::string("nothing to write for the ") + what;
        return false;
    }
    if (process.driver_active()) {
        std::int32_t status = 0;
        if (process.driver_write(address, buffer, size, status)) return true;
        // The driver write failed: log it, note the fallback for the report and
        // write the same bytes through a user-mode write handle.
        process.note_driver_write_fallback(status);
        char code[24];
        std::snprintf(code, sizeof(code), "0x%08X", static_cast<unsigned>(status));
        LOG_WARN("driver: the write of %s failed (status %s); writing it through a user-mode "
                 "write handle instead",
                 what, code);
        HANDLE fallback = handle;
        bool opened = false;
        if (fallback == nullptr) {
            const auto open_status =
                sys::open_process(process.pid(), PROCESS_VM_OPERATION | PROCESS_VM_WRITE, &fallback);
            if (open_status < 0 || fallback == nullptr) {
                error = std::string("could not open a write handle for the ") + what;
                return false;
            }
            opened = true;
        }
        std::size_t written = 0;
        const auto written_status = sys::write_memory(fallback, address, buffer, size, &written);
        if (opened) sys::close(fallback);
        if (written_status < 0 || written != size) {
            error = std::string("NtWriteVirtualMemory failed for the ") + what;
            return false;
        }
        return true;
    }
    if (handle == nullptr) {
        error = std::string("the client's write handle is not open for the ") + what;
        return false;
    }
    std::size_t written = 0;
    const auto status = sys::write_memory(handle, address, buffer, size, &written);
    if (status < 0 || written != size) {
        error = std::string("NtWriteVirtualMemory failed for the ") + what;
        return false;
    }
    return true;
}

bool send_exec_script(const Process& process, HANDLE handle, std::uintptr_t mailbox,
                      std::string_view script, std::uint32_t request_id, const ExecApi& api,
                      ExecResult& out, std::size_t& sent, std::string& error) {
    sent = 0;
    error.clear();
    out = {};
    if (mailbox == 0) {
        error = "the executor is not running";
        return false;
    }
    if (request_id == 0) {
        error = "the request id must not be zero";
        return false;
    }
    if (script.size() > ExecMailbox::kMaxScriptBytes) {
        error = "the script is longer than the mailbox (" +
                std::to_string(ExecMailbox::kMaxScriptBytes) + " bytes)";
        return false;
    }

    // The write API's offsets and root instances first: the executor's Lua API
    // finds the game and writes the properties through them.
    if (!write_payload(process, handle, mailbox + ExecMailbox::kApiOffset, &api, sizeof(api),
                        "write API's offsets", error)) {
        return false;
    }
    sent += sizeof(api);

    // The script and its length first, then the request id (the executor polls
    // the id, so it sees a complete script).
    std::vector<char> text(script.begin(), script.end());
    if (!text.empty() &&
        !write_payload(process, handle, mailbox + ExecMailbox::kScriptOffset, text.data(),
                        text.size(), "script", error)) {
        return false;
    }
    const std::uint32_t script_length = static_cast<std::uint32_t>(script.size());
    if (!write_payload(process, handle, mailbox + offsetof(AETHER_EXEC_MAILBOX, script_length),
                        &script_length, sizeof(script_length), "script length", error)) {
        return false;
    }
    if (!write_payload(process, handle, mailbox + offsetof(AETHER_EXEC_MAILBOX, request_id),
                        &request_id, sizeof(request_id), "request id", error)) {
        return false;
    }
    sent += text.size();
    return true;
}

bool send_exec_loop(const Process& process, HANDLE handle, std::uintptr_t mailbox,
                    std::uint32_t slot, std::string_view script, std::uint32_t request_id,
                    const ExecApi& api, ExecResult& out, std::size_t& sent, std::string& error) {
    sent = 0;
    error.clear();
    out = {};
    if (mailbox == 0) {
        error = "the executor is not running";
        return false;
    }
    if (request_id == 0) {
        error = "the request id must not be zero";
        return false;
    }
    if (slot >= AETHER_EXEC_LOOP_SLOTS) {
        error = "the loop slot is out of range";
        return false;
    }
    if (script.size() > ExecMailbox::kMaxScriptBytes) {
        error = "the script is longer than the mailbox (" +
                std::to_string(ExecMailbox::kMaxScriptBytes) + " bytes)";
        return false;
    }
    const std::uintptr_t base = mailbox + ExecMailbox::kLoopsOffset +
                                static_cast<std::uintptr_t>(slot) * ExecMailbox::kLoopSlotSize;

    // The write API's offsets and root instances first.
    if (!write_payload(process, handle, mailbox + ExecMailbox::kApiOffset, &api, sizeof(api),
                        "write API's offsets", error)) {
        return false;
    }
    sent += sizeof(api);

    // The slot's state as running, its output length and error cleared, its
    // writes reset and its stop flag as 0: the executor starts the loop once
    // the slot's request id changes, and Aether waits for the slot to become
    // active (or failed).
    const std::uint32_t running = AETHER_EXEC_STATE_RUNNING;
    const std::uint32_t zero = 0;
    const char nul = '\0';
    if (!write_payload(process, handle, base + ExecMailbox::kLoopStateOffset, &running,
                        sizeof(running), "loop state", error)) {
        return false;
    }
    if (!write_payload(process, handle, base + ExecMailbox::kLoopOutputLengthOffset, &zero,
                        sizeof(zero), "loop's output length", error)) {
        return false;
    }
    if (!write_payload(process, handle, base + ExecMailbox::kLoopErrorOffset, &nul, sizeof(nul),
                        "loop's error", error)) {
        return false;
    }
    if (!write_payload(process, handle, base + ExecMailbox::kLoopStopOffset, &zero, sizeof(zero),
                        "loop's stop flag", error)) {
        return false;
    }

    // The script (in the shared script area) and its length, then the slot's
    // new request id: the executor sees the complete script when the id changes.
    std::vector<char> text(script.begin(), script.end());
    if (!text.empty() &&
        !write_payload(process, handle, mailbox + ExecMailbox::kScriptOffset, text.data(),
                        text.size(), "script", error)) {
        return false;
    }
    const std::uint32_t script_length = static_cast<std::uint32_t>(script.size());
    if (!write_payload(process, handle, mailbox + offsetof(AETHER_EXEC_MAILBOX, script_length),
                        &script_length, sizeof(script_length), "script length", error)) {
        return false;
    }
    if (!write_payload(process, handle, base + ExecMailbox::kLoopRequestIdOffset, &request_id,
                        sizeof(request_id), "loop's request id", error)) {
        return false;
    }
    sent += text.size();
    return true;
}

bool poll_exec_script(const Process& process, std::uintptr_t mailbox, std::uint32_t request_id,
                      ExecResult& out, bool& finished, std::size_t& received) {
    finished = false;
    received = 0;
    ExecHeader header{};
    if (!process.read(mailbox, &header, sizeof(header))) return false;
    if (header.magic != ExecHeader::kMagic) return false;
    out.writes = header.writes;
    out.thread_id = header.thread_id;
    out.calls = header.calls;
    if (header.request_id != request_id) return true;  // not our answer (yet)

    if (header.failed != 0) {
        finished = true;
        out.test_ran = false;
        out.output.clear();
        out.error.clear();
        char text[256] = {};
        if (process.read(mailbox + ExecMailbox::kErrorOffset, text, sizeof(text))) {
            out.error.assign(text, text_length(text, sizeof(text)));
            received += text_length(text, sizeof(text));
        }
        if (out.error.empty()) out.error = "the executor failed";
        return true;
    }
    if (header.request_state == AETHER_EXEC_STATE_DONE) {
        finished = true;
        out.test_ran = true;
        out.error.clear();
        out.output.clear();
        const std::size_t length = (std::min)(static_cast<std::size_t>(header.output_length),
                                              sizeof(ExecMailbox::output) - 1);
        if (length > 0) {
            char text[sizeof(ExecMailbox::output)] = {};
            if (process.read(mailbox + ExecMailbox::kOutputOffset, text, length)) {
                const std::size_t got = text_length(text, length);
                out.output.assign(text, got);
                received += got;
            }
        }
        if (out.output.empty()) out.output = "(no output)\n";
        return true;
    }
    if (header.request_state == AETHER_EXEC_STATE_FAILED) {
        finished = true;
        out.test_ran = false;
        out.output.clear();
        out.error.clear();
        char text[256] = {};
        if (process.read(mailbox + ExecMailbox::kErrorOffset, text, sizeof(text))) {
            out.error.assign(text, text_length(text, sizeof(text)));
            received += text_length(text, sizeof(text));
        }
        if (out.error.empty()) out.error = "the script failed";
        return true;
    }
    return true;
}

bool read_exec_slot(const Process& process, std::uintptr_t mailbox, std::uint32_t slot,
                     std::uint32_t request_id, ExecResult& out, bool& started,
                     bool& finished) {
    started = false;
    finished = false;
    out.output.clear();
    out.error.clear();
    out.loop_writes = 0;
    if (slot >= AETHER_EXEC_LOOP_SLOTS) return false;
    ExecHeader header{};
    if (!process.read(mailbox, &header, sizeof(header))) return false;
    if (header.magic != ExecHeader::kMagic) return false;
    out.writes = header.writes;
    out.thread_id = header.thread_id;
    out.calls = header.calls;

    // The slot's fixed fields: its request id, active flag, stop flag, state,
    // output length and writes.
    const std::uintptr_t base = mailbox + ExecMailbox::kLoopsOffset +
                                static_cast<std::uintptr_t>(slot) * ExecMailbox::kLoopSlotSize;
    struct SlotHeader {
        std::uint32_t request_id;
        std::uint32_t active;
        std::uint32_t stop;
        std::uint32_t request_state;
        std::uint32_t output_length;
        std::uint32_t writes;
    };
    static_assert(sizeof(SlotHeader) == 24, "loop slot header layout");
    SlotHeader sh{};
    if (!process.read(base, &sh, sizeof(sh))) return false;
    if (sh.request_id != request_id) return true;  // not our loop (yet)
    out.loop_writes = sh.writes;
    // Started: the executor has it (its slot is active) or has ended it (a
    // script that returned at once or failed to load).
    started = sh.active != 0 || sh.request_state != AETHER_EXEC_STATE_RUNNING;
    finished = sh.active == 0 && (sh.request_state == AETHER_EXEC_STATE_DONE ||
                                   sh.request_state == AETHER_EXEC_STATE_FAILED);

    // What the loop printed so far.
    const std::size_t length = (std::min)(static_cast<std::size_t>(sh.output_length),
                                          sizeof(ExecLoopSlot::output) - 1);
    if (length > 0) {
        char text[sizeof(ExecLoopSlot::output)] = {};
        if (process.read(base + ExecMailbox::kLoopOutputOffset, text, length)) {
            out.output.assign(text, text_length(text, length));
        }
    }
    if (sh.request_state == AETHER_EXEC_STATE_FAILED) {
        char text[256] = {};
        if (process.read(base + ExecMailbox::kLoopErrorOffset, text, sizeof(text))) {
            out.error.assign(text, text_length(text, sizeof(text)));
        }
        if (out.error.empty()) out.error = "the loop failed";
    }
    return true;
}

bool write_exec_stop(const Process& process, HANDLE handle, std::uintptr_t mailbox) {
    if (mailbox == 0) return false;
    const std::uint32_t stop = 1;
    std::string error;
    return write_payload(process, handle, mailbox + ExecMailbox::kStopOffset, &stop, sizeof(stop),
                         "stop flag", error);
}

}  // namespace aether
