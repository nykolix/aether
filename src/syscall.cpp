#include "syscall.hpp"

#include "stealth.hpp"

namespace aether::sys {
namespace {

// NtOpenFile create options (the FILE_* option bits from winternl.h).
constexpr std::uint32_t kFileSynchronousIoNonAlert = 0x00000020;
constexpr std::uint32_t kFileNonDirectoryFile = 0x00000040;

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

std::uintptr_t peb_address() {
    return static_cast<std::uintptr_t>(__readgsqword(0x60));
}

std::uintptr_t module_at(int index) {
    const auto peb = peb_address();
    const auto ldr = *reinterpret_cast<std::uintptr_t*>(peb + 0x18);
    if (!ldr) return 0;
    auto entry = *reinterpret_cast<std::uintptr_t*>(ldr + 0x20);  // InMemoryOrderModuleList.Flink
    const auto head = ldr + 0x20;
    for (int i = 0; i < 64 && entry != 0 && entry != head; ++i) {
        const auto base = reinterpret_cast<LdrDataTableEntry*>(entry - 0x10)->dll_base;
        if (i == index) return reinterpret_cast<std::uintptr_t>(base);
        entry = *reinterpret_cast<std::uintptr_t*>(entry);
    }
    return 0;
}

}  // namespace

void* export_by_name(HMODULE module, const char* name) {
    if (!module || !name) return nullptr;
    const auto base = reinterpret_cast<std::uint8_t*>(module);
    const auto dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return nullptr;
    const auto nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return nullptr;

    const auto& directory = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (directory.VirtualAddress == 0 || directory.Size == 0) return nullptr;
    const auto exports = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(base + directory.VirtualAddress);

    const auto names = reinterpret_cast<const DWORD*>(base + exports->AddressOfNames);
    const auto functions = reinterpret_cast<const DWORD*>(base + exports->AddressOfFunctions);
    const auto ordinals = reinterpret_cast<const WORD*>(base + exports->AddressOfNameOrdinals);

    for (DWORD i = 0; i < exports->NumberOfNames; ++i) {
        const auto* candidate = reinterpret_cast<const char*>(base + names[i]);
        if (std::strcmp(candidate, name) == 0) {
            return base + functions[ordinals[i]];
        }
    }
    return nullptr;
}

HMODULE ntdll() {
    return reinterpret_cast<HMODULE>(module_at(1));
}

std::uint32_t syscall_number(void* function) {
    if (!function) return 0;
    const auto* code = static_cast<const unsigned char*>(function);
    // 4C 8B D1          mov r10, rcx
    // B8 xx xx 00 00    mov eax, <ssn>
    // 0F 05             syscall
    // C3                ret
    if (code[0] == 0x4C && code[1] == 0x8B && code[2] == 0xD1 && code[3] == 0xB8) {
        std::uint32_t ssn = 0;
        std::memcpy(&ssn, code + 4, sizeof(ssn));
        return ssn;
    }
    // Some builds put a Wow64 test or a jump before the mov; scan the first bytes.
    for (int i = 0; i < 32; ++i) {
        if (code[i] == 0xB8 && code[i + 5] == 0x0F && code[i + 6] == 0x05) {
            std::uint32_t ssn = 0;
            std::memcpy(&ssn, code + i + 1, sizeof(ssn));
            return ssn;
        }
    }
    return 0;
}

namespace {

// The syscall stub page: one RWX page the 11-byte stubs are written into before
// each system call. It is replaced with a fresh page at a new address after a
// random number of calls, and the old page is freed then (the previous call has
// already returned, so nothing is using it).
struct StubPage {
    unsigned char* page = nullptr;
    unsigned int calls = 0;  // system calls issued on this page
    unsigned int limit = 0;  // calls before the page is replaced
    unsigned int pages = 0;  // pages allocated so far
};

StubPage& stub_page() {
    static StubPage state;
    return state;
}

// How many NtProtectVirtualMemory calls succeeded (the mapped image's sections,
// the stub page and the patched check sites): the --audit checklist shows it.
std::uint32_t g_protection_changes = 0;

void rotate_stub_page(StubPage& state) {
    unsigned char* fresh = static_cast<unsigned char*>(
        VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    if (fresh == nullptr) return;  // keep the old page when a new one cannot be allocated
    if (state.page != nullptr) VirtualFree(state.page, 0, MEM_RELEASE);
    state.page = fresh;
    state.calls = 0;
    state.limit = 200u + stealth::random_between(0, 1801);  // 200 - 2000 calls
    ++state.pages;
}

}  // namespace

NtStatus call(std::uint32_t ssn, std::uintptr_t a1, std::uintptr_t a2, std::uintptr_t a3,
              std::uintptr_t a4, std::uintptr_t a5, std::uintptr_t a6, std::uintptr_t a7,
              std::uintptr_t a8, std::uintptr_t a9, std::uintptr_t a10, std::uintptr_t a11) {
    if (ssn == 0) return -1;
    StubPage& state = stub_page();
    if (state.page == nullptr || state.calls >= state.limit) rotate_stub_page(state);
    unsigned char* stub = state.page;
    if (stub == nullptr) return -1;
    ++state.calls;
    stub[0] = 0x4C;
    stub[1] = 0x8B;
    stub[2] = 0xD1;
    stub[3] = 0xB8;
    std::memcpy(stub + 4, &ssn, sizeof(ssn));
    stub[8] = 0x0F;
    stub[9] = 0x05;
    stub[10] = 0xC3;

    using StubFn = std::int32_t (*)(std::uintptr_t, std::uintptr_t, std::uintptr_t, std::uintptr_t,
                                    std::uintptr_t, std::uintptr_t, std::uintptr_t, std::uintptr_t,
                                    std::uintptr_t, std::uintptr_t, std::uintptr_t);
    const auto function = reinterpret_cast<StubFn>(stub);
    return function(a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11);
}

std::uint32_t stub_page_count() {
    return stub_page().pages;
}

std::uint32_t protection_changes() {
    return g_protection_changes;
}

namespace {

std::uint32_t ssn_of(const char* name) {
    void* function = export_by_name(ntdll(), name);
    return function ? syscall_number(function) : 0;
}

struct ObjectAttributes {
    std::uint32_t length;
    std::uint32_t pad;
    void* root_directory;
    void* object_name;
    std::uint32_t attributes;
    std::uint32_t pad2;
    void* security_descriptor;
    void* security_qos;
};

struct ClientId {
    void* unique_process;
    void* unique_thread;
};

struct IoStatusBlock {
    std::uintptr_t status;
    std::uintptr_t information;
};

}  // namespace

NtStatus open_process(std::uint32_t pid, std::uint32_t access, HANDLE* out) {
    static const std::uint32_t ssn = ssn_of("NtOpenProcess");
    if (!ssn || !out) return -1;
    ObjectAttributes attributes{};
    attributes.length = sizeof(attributes);
    ClientId client{reinterpret_cast<void*>(static_cast<std::uintptr_t>(pid)), nullptr};
    std::uintptr_t handle = 0;
    const auto status = call(ssn, reinterpret_cast<std::uintptr_t>(&handle), access,
                             reinterpret_cast<std::uintptr_t>(&attributes),
                             reinterpret_cast<std::uintptr_t>(&client));
    if (status >= 0) *out = reinterpret_cast<HANDLE>(handle);
    return status;
}

NtStatus close(HANDLE handle) {
    static const std::uint32_t ssn = ssn_of("NtClose");
    if (!ssn) return -1;
    return call(ssn, reinterpret_cast<std::uintptr_t>(handle));
}

NtStatus read_memory(HANDLE process, std::uintptr_t base, void* buffer, std::size_t size,
                     std::size_t* read) {
    static const std::uint32_t ssn = ssn_of("NtReadVirtualMemory");
    if (!ssn) return -1;
    std::uintptr_t got = 0;
    const auto status = call(ssn, reinterpret_cast<std::uintptr_t>(process), base,
                             reinterpret_cast<std::uintptr_t>(buffer), size,
                             reinterpret_cast<std::uintptr_t>(&got));
    if (read) *read = static_cast<std::size_t>(got);
    return status;
}

NtStatus query_information_process(HANDLE process, std::uint32_t info_class, void* buffer,
                                   std::uint32_t length, std::uint32_t* returned) {
    static const std::uint32_t ssn = ssn_of("NtQueryInformationProcess");
    if (!ssn) return -1;
    std::uintptr_t got = 0;
    const auto status = call(ssn, reinterpret_cast<std::uintptr_t>(process), info_class,
                             reinterpret_cast<std::uintptr_t>(buffer), length,
                             reinterpret_cast<std::uintptr_t>(&got));
    if (returned) *returned = static_cast<std::uint32_t>(got);
    return status;
}

NtStatus query_virtual_memory(HANDLE process, std::uintptr_t base, void* buffer, std::size_t length,
                              std::size_t* returned) {
    static const std::uint32_t ssn = ssn_of("NtQueryVirtualMemory");
    if (!ssn) return -1;
    std::uintptr_t got = 0;
    const auto status = call(ssn, reinterpret_cast<std::uintptr_t>(process), base, 0,
                             reinterpret_cast<std::uintptr_t>(buffer), length,
                             reinterpret_cast<std::uintptr_t>(&got));
    if (returned) *returned = static_cast<std::size_t>(got);
    return status;
}

NtStatus query_system_information(std::uint32_t info_class, void* buffer, std::uint32_t length,
                                  std::uint32_t* returned) {
    static const std::uint32_t ssn = ssn_of("NtQuerySystemInformation");
    if (!ssn) return -1;
    std::uintptr_t got = 0;
    const auto status = call(ssn, info_class, reinterpret_cast<std::uintptr_t>(buffer), length,
                             reinterpret_cast<std::uintptr_t>(&got));
    if (returned) *returned = static_cast<std::uint32_t>(got);
    return status;
}

NtStatus open_file(const std::wstring& path, HANDLE* out) {
    static const std::uint32_t ssn = ssn_of("NtOpenFile");
    if (!ssn || !out || path.empty() || path.size() > 0x7FFF) return -1;

    std::wstring name = path;
    UnicodeString unicode{};
    unicode.length = static_cast<std::uint16_t>(name.size() * sizeof(wchar_t));
    unicode.maximum = static_cast<std::uint16_t>(unicode.length + sizeof(wchar_t));
    unicode.buffer = name.data();

    ObjectAttributes attributes{};
    attributes.length = sizeof(attributes);
    attributes.object_name = &unicode;

    IoStatusBlock io{};
    std::uintptr_t handle = 0;
    const auto status = call(
        ssn, reinterpret_cast<std::uintptr_t>(&handle), FILE_READ_DATA | SYNCHRONIZE,
        reinterpret_cast<std::uintptr_t>(&attributes), reinterpret_cast<std::uintptr_t>(&io),
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        kFileSynchronousIoNonAlert | kFileNonDirectoryFile);
    if (status >= 0) *out = reinterpret_cast<HANDLE>(handle);
    return status;
}

NtStatus device_io_control(HANDLE device, std::uint32_t ioctl, const void* in,
                           std::uint32_t in_size, void* out, std::uint32_t out_size,
                           std::uint32_t* returned) {
    static const std::uint32_t ssn = ssn_of("NtDeviceIoControlFile");
    if (!ssn || !device) return -1;
    IoStatusBlock io{};
    // NtDeviceIoControlFile(FileHandle, Event, ApcRoutine, ApcContext,
    //                       IoStatusBlock, IoControlCode, InputBuffer,
    //                       InputBufferLength, OutputBuffer, OutputBufferLength)
    const auto status = call(ssn, reinterpret_cast<std::uintptr_t>(device), 0, 0, 0,
                             reinterpret_cast<std::uintptr_t>(&io), ioctl,
                             reinterpret_cast<std::uintptr_t>(in), in_size,
                             reinterpret_cast<std::uintptr_t>(out), out_size);
    if (returned) *returned = static_cast<std::uint32_t>(io.information);
    return status;
}

NtStatus load_driver(const std::wstring& service_path) {
    static const std::uint32_t ssn = ssn_of("NtLoadDriver");
    if (!ssn || service_path.empty() || service_path.size() > 0x7FFF) return -1;
    std::wstring name = service_path;
    UnicodeString unicode{};
    unicode.length = static_cast<std::uint16_t>(name.size() * sizeof(wchar_t));
    unicode.maximum = static_cast<std::uint16_t>(unicode.length + sizeof(wchar_t));
    unicode.buffer = name.data();
    return call(ssn, reinterpret_cast<std::uintptr_t>(&unicode));
}

NtStatus unload_driver(const std::wstring& service_path) {
    static const std::uint32_t ssn = ssn_of("NtUnloadDriver");
    if (!ssn || service_path.empty() || service_path.size() > 0x7FFF) return -1;
    std::wstring name = service_path;
    UnicodeString unicode{};
    unicode.length = static_cast<std::uint16_t>(name.size() * sizeof(wchar_t));
    unicode.maximum = static_cast<std::uint16_t>(unicode.length + sizeof(wchar_t));
    unicode.buffer = name.data();
    return call(ssn, reinterpret_cast<std::uintptr_t>(&unicode));
}

NtStatus open_device(const std::wstring& path, HANDLE* out) {
    static const std::uint32_t ssn = ssn_of("NtOpenFile");
    if (!ssn || !out || path.empty() || path.size() > 0x7FFF) return -1;

    std::wstring name = path;
    UnicodeString unicode{};
    unicode.length = static_cast<std::uint16_t>(name.size() * sizeof(wchar_t));
    unicode.maximum = static_cast<std::uint16_t>(unicode.length + sizeof(wchar_t));
    unicode.buffer = name.data();

    ObjectAttributes attributes{};
    attributes.length = sizeof(attributes);
    attributes.object_name = &unicode;

    IoStatusBlock io{};
    std::uintptr_t handle = 0;
    const auto status = call(
        ssn, reinterpret_cast<std::uintptr_t>(&handle),
        SYNCHRONIZE | FILE_READ_DATA | FILE_WRITE_DATA,
        reinterpret_cast<std::uintptr_t>(&attributes), reinterpret_cast<std::uintptr_t>(&io),
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, kFileSynchronousIoNonAlert);
    if (status >= 0) *out = reinterpret_cast<HANDLE>(handle);
    return status;
}

NtStatus read_file(HANDLE file, std::uint64_t offset, void* buffer, std::uint32_t length,
                   std::uint32_t* read) {
    static const std::uint32_t ssn = ssn_of("NtReadFile");
    if (!ssn) return -1;
    IoStatusBlock io{};
    std::uint64_t position = offset;
    const auto status = call(ssn, reinterpret_cast<std::uintptr_t>(file), 0, 0, 0,
                             reinterpret_cast<std::uintptr_t>(&io),
                             reinterpret_cast<std::uintptr_t>(buffer), length,
                             reinterpret_cast<std::uintptr_t>(&position));
    if (read) *read = static_cast<std::uint32_t>(io.information);
    return status;
}

NtStatus allocate_memory(HANDLE process, std::uintptr_t* base, std::size_t size,
                          std::uint32_t protection) {
    static const std::uint32_t ssn = ssn_of("NtAllocateVirtualMemory");
    if (!ssn || !base) return -1;
    std::uintptr_t region_base = *base;  // 0: the kernel picks the address
    std::size_t region_size = size;
    const auto status = call(ssn, reinterpret_cast<std::uintptr_t>(process),
                             reinterpret_cast<std::uintptr_t>(&region_base), 0,
                             reinterpret_cast<std::uintptr_t>(&region_size),
                             MEM_COMMIT | MEM_RESERVE, protection);
    if (status >= 0) *base = region_base;
    return status;
}

NtStatus protect_virtual_memory(HANDLE process, std::uintptr_t* base, std::size_t* size,
                                 std::uint32_t protection, std::uint32_t* old_protection) {
    static const std::uint32_t ssn = ssn_of("NtProtectVirtualMemory");
    if (!ssn || !base || !size) return -1;
    std::uint32_t old = 0;
    // NtProtectVirtualMemory(ProcessHandle, BaseAddress, RegionSize, NewProtect,
    //                         OldProtect)
    const auto status = call(ssn, reinterpret_cast<std::uintptr_t>(process),
                             reinterpret_cast<std::uintptr_t>(base),
                             reinterpret_cast<std::uintptr_t>(size), protection,
                             reinterpret_cast<std::uintptr_t>(&old));
    if (old_protection) *old_protection = old;
    if (status >= 0) ++g_protection_changes;
    return status;
}

NtStatus write_memory(HANDLE process, std::uintptr_t base, const void* buffer, std::size_t size,
                      std::size_t* written) {
    static const std::uint32_t ssn = ssn_of("NtWriteVirtualMemory");
    if (!ssn) return -1;
    std::uintptr_t got = 0;
    const auto status = call(ssn, reinterpret_cast<std::uintptr_t>(process), base,
                             reinterpret_cast<std::uintptr_t>(buffer), size,
                             reinterpret_cast<std::uintptr_t>(&got));
    if (written) *written = static_cast<std::size_t>(got);
    return status;
}

NtStatus create_thread(HANDLE process, std::uintptr_t start, std::uintptr_t argument,
                       HANDLE* out) {
    static const std::uint32_t ssn = ssn_of("NtCreateThreadEx");
    if (!ssn || !out) return -1;
    std::uintptr_t handle = 0;
    // NtCreateThreadEx(ThreadHandle, DesiredAccess, ObjectAttributes, ProcessHandle,
    //                  StartRoutine, Argument, CreateFlags, ZeroBits, StackSize,
    //                  MaximumStackSize, AttributeList)
    const auto status = call(ssn, reinterpret_cast<std::uintptr_t>(&handle), SYNCHRONIZE, 0,
                             reinterpret_cast<std::uintptr_t>(process), start, argument, 0, 0, 0,
                             0, 0);
    if (status >= 0) *out = reinterpret_cast<HANDLE>(handle);
    return status;
}

NtStatus wait(HANDLE object, std::uint32_t milliseconds) {
    static const std::uint32_t ssn = ssn_of("NtWaitForSingleObject");
    if (!ssn) return -1;
    if (milliseconds == 0) {
        // Not alertable, no timeout: waits until the object is signalled.
        return call(ssn, reinterpret_cast<std::uintptr_t>(object), 0, 0);
    }
    std::int64_t timeout = -static_cast<std::int64_t>(milliseconds) * 10000;
    return call(ssn, reinterpret_cast<std::uintptr_t>(object), 0,
                reinterpret_cast<std::uintptr_t>(&timeout));
}

NtStatus free_memory(HANDLE process, std::uintptr_t base, std::size_t size) {
    static const std::uint32_t ssn = ssn_of("NtFreeVirtualMemory");
    if (!ssn) return -1;
    std::uintptr_t region_base = base;
    std::size_t region_size = size;
    return call(ssn, reinterpret_cast<std::uintptr_t>(process),
                reinterpret_cast<std::uintptr_t>(&region_base),
                reinterpret_cast<std::uintptr_t>(&region_size), MEM_RELEASE);
}

NtStatus create_section(HANDLE* section, std::size_t size, std::uint32_t protection) {
    static const std::uint32_t ssn = ssn_of("NtCreateSection");
    if (!ssn || !section || size == 0) return -1;
    std::uintptr_t handle = 0;
    std::int64_t maximum = static_cast<std::int64_t>(size);
    // NtCreateSection(SectionHandle, DesiredAccess, ObjectAttributes,
    //                 MaximumSize, SectionPageProtection, AllocationAttributes,
    //                 FileHandle)
    const auto status =
        call(ssn, reinterpret_cast<std::uintptr_t>(&handle),
             0x000F0001u /* SECTION_ALL_ACCESS */, 0,
             reinterpret_cast<std::uintptr_t>(&maximum), protection,
             0x08000000u /* SEC_COMMIT, pagefile-backed */, 0);
    if (status >= 0) *section = reinterpret_cast<HANDLE>(handle);
    return status;
}

NtStatus map_view(HANDLE process, HANDLE section, std::uintptr_t* base, std::size_t* size,
                  std::uint32_t protection) {
    static const std::uint32_t ssn = ssn_of("NtMapViewOfSection");
    if (!ssn || !process || !section || !base || !size || *size == 0) return -1;
    std::uintptr_t view_base = *base;  // 0: the kernel picks the address
    std::size_t view_size = *size;
    // NtMapViewOfSection(SectionHandle, ProcessHandle, BaseAddress, ZeroBits,
    //                    CommitSize, SectionOffset, ViewSize,
    //                    InheritDisposition, AllocationType, Win32Protect)
    const auto status =
        call(ssn, reinterpret_cast<std::uintptr_t>(section),
             reinterpret_cast<std::uintptr_t>(process), reinterpret_cast<std::uintptr_t>(&view_base),
             0, 0, 0, reinterpret_cast<std::uintptr_t>(&view_size), 2 /* ViewUnmap */, 0,
             protection);
    if (status >= 0) {
        *base = view_base;
        *size = view_size;
    }
    return status;
}

NtStatus unmap_view(HANDLE process, std::uintptr_t base) {
    static const std::uint32_t ssn = ssn_of("NtUnmapViewOfSection");
    if (!ssn || !process || base == 0) return -1;
    // NtUnmapViewOfSection(ProcessHandle, BaseAddress)
    return call(ssn, reinterpret_cast<std::uintptr_t>(process), base);
}

std::uint32_t syscall_number_of(const char* name) {
    return name ? ssn_of(name) : 0;
}

}  // namespace aether::sys
