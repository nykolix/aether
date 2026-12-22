#include "disguise.hpp"

#include "log.hpp"
#include "reexec.hpp"

#include <cwchar>

namespace aether {
namespace {

// UNICODE_STRING, x64.
struct UnicodeString {
    std::uint16_t length;
    std::uint16_t maximum;
    std::uint32_t pad;
    wchar_t* buffer;
};

// LDR_DATA_TABLE_ENTRY, x64 (the fields this file touches).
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

// The neutral name the loader runs under: no "aether" and no "executor" in it.
constexpr const wchar_t* kTitle = L"Runtime Broker";
constexpr const wchar_t* kImagePath = L"C:\\Windows\\System32\\RuntimeBroker.exe";
constexpr const wchar_t* kCommandLine = L"\"C:\\Windows\\System32\\RuntimeBroker.exe\"";
constexpr const wchar_t* kModuleName = L"RuntimeBroker.exe";

// Our own writable buffers: the PEB strings are pointed at these.
wchar_t g_image_path[128] = {};
wchar_t g_command_line[160] = {};
wchar_t g_module_name[64] = {};
wchar_t g_module_path[128] = {};

void set_unicode_string(UnicodeString* target, wchar_t* buffer, const wchar_t* text) {
    const std::size_t size = wcslen(text);
    wmemcpy(buffer, text, size + 1);
    target->length = static_cast<std::uint16_t>(size * sizeof(wchar_t));
    target->maximum = static_cast<std::uint16_t>((size + 1) * sizeof(wchar_t));
    target->buffer = buffer;
}

// Rewrites this process's own module entry in the PEB loader list: the entry
// whose base is our own image gets its BaseDllName and FullDllName pointed at
// the neutral name, so a module walk of the loader sees RuntimeBroker.exe
// instead of aether.exe. Our own process only. Returns false when the list or
// the entry cannot be read (the caller logs it and the run goes on).
bool rewrite_module_name(unsigned char* peb) {
    const auto own_base = reinterpret_cast<std::uintptr_t>(GetModuleHandleW(nullptr));
    if (own_base == 0) return false;
    auto* ldr = *reinterpret_cast<unsigned char**>(peb + 0x18);
    if (ldr == nullptr) return false;
    auto* head = ldr + 0x20;
    auto* current = *reinterpret_cast<unsigned char**>(head);
    for (std::size_t i = 0; i < 64 && current != nullptr && current != head; ++i) {
        // InMemoryOrderLinks is at 0x10 in the entry.
        auto* entry = reinterpret_cast<LdrEntry*>(current - 0x10);
        if (reinterpret_cast<std::uintptr_t>(entry->dll_base) == own_base) {
            set_unicode_string(&entry->full_name, g_module_path, kImagePath);
            set_unicode_string(&entry->base_name, g_module_name, kModuleName);
            return true;
        }
        current = *reinterpret_cast<unsigned char**>(current);
    }
    return false;
}

}  // namespace

std::string apply_disguise() {
    std::string applied;

    // The console title, which is also the console window's title.
    if (SetConsoleTitleW(kTitle)) {
        applied = "console/window title \"" + wide_to_utf8(kTitle) + "\"";
    }
    if (const HWND window = GetConsoleWindow()) {
        SetWindowTextW(window, kTitle);
    }

    // Rewrite this process's own PEB image path and command line.
    const auto peb = reinterpret_cast<unsigned char*>(
        static_cast<std::uintptr_t>(__readgsqword(0x60)));
    if (peb != nullptr) {
        auto* parameters = *reinterpret_cast<unsigned char**>(peb + 0x20);
        if (parameters != nullptr) {
            auto* image = reinterpret_cast<UnicodeString*>(parameters + 0x60);
            auto* command = reinterpret_cast<UnicodeString*>(parameters + 0x70);
            set_unicode_string(image, g_image_path, kImagePath);
            set_unicode_string(command, g_command_line, kCommandLine);
            if (!applied.empty()) applied += "; ";
            applied += "PEB image path \"" + wide_to_utf8(kImagePath) + "\"; command line \"" +
                       wide_to_utf8(kCommandLine) + "\"";
        }
    }

    // Rewrite this process's own module entry in the PEB loader list: its
    // BaseDllName and FullDllName are pointed at the neutral name, so a module
    // walk of the loader sees RuntimeBroker.exe instead of aether.exe. A name
    // that cannot be rewritten is logged and the run goes on.
    if (peb != nullptr) {
        if (rewrite_module_name(peb)) {
            if (!applied.empty()) applied += "; ";
            applied += "module list name \"" + wide_to_utf8(kModuleName) +
                       "\" (BaseDllName and FullDllName)";
        } else {
            LOG_WARN("disguise: could not rewrite this process's module name in its loader "
                     "list; the module list still shows the loader's own name");
        }
    } else {
        LOG_WARN("disguise: could not read the PEB; this process's module name in its loader "
                 "list was not rewritten");
    }

    // Which file is running: the neutral-named copy when the loader
    // re-executed to one, or the executable it was started from.
    const std::wstring file = running_file();
    if (!file.empty()) {
        if (!applied.empty()) applied += "; ";
        applied += "running file \"" + wide_to_utf8(file) + "\"";
    }
    return applied.empty() ? "none" : applied;
}

}  // namespace aether
