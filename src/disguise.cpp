#include "disguise.hpp"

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

// The neutral name the loader runs under: no "aether" and no "executor" in it.
constexpr const wchar_t* kTitle = L"Runtime Broker";
constexpr const wchar_t* kImagePath = L"C:\\Windows\\System32\\RuntimeBroker.exe";
constexpr const wchar_t* kCommandLine = L"\"C:\\Windows\\System32\\RuntimeBroker.exe\"";

// Our own writable buffers: the PEB strings are pointed at these.
wchar_t g_image_path[128] = {};
wchar_t g_command_line[160] = {};

void set_unicode_string(UnicodeString* target, wchar_t* buffer, const wchar_t* text) {
    const std::size_t size = wcslen(text);
    wmemcpy(buffer, text, size + 1);
    target->length = static_cast<std::uint16_t>(size * sizeof(wchar_t));
    target->maximum = static_cast<std::uint16_t>((size + 1) * sizeof(wchar_t));
    target->buffer = buffer;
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
