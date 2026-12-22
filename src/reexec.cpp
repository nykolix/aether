#include "reexec.hpp"

#include <cwchar>

namespace aether {
namespace {

constexpr std::size_t kMaxPath = 1024;

// The neutral file names the copy runs under: Windows-looking names with no
// "aether" and no "executor" in them (more than three, so a stale copy left
// in the temp folder does not push the loader back to its own name).
constexpr const wchar_t* kNeutralNames[] = {
    L"RuntimeBroker.exe",  L"RuntimeBroker2.exe", L"RuntimeBroker3.exe",
    L"RuntimeBroker4.exe", L"RuntimeBroker5.exe", L"RuntimeBroker6.exe",
    L"RuntimeBroker7.exe", L"RuntimeBroker8.exe", L"RuntimeBroker9.exe"};

// The arguments after the program name of a command line (quote-aware).
std::wstring arguments_after_program(const std::wstring& line) {
    std::size_t i = 0;
    if (!line.empty() && line[0] == L'"') {
        ++i;
        while (i < line.size() && line[i] != L'"') ++i;
        if (i < line.size()) ++i;
    } else {
        while (i < line.size() && line[i] != L' ' && line[i] != L'\t') ++i;
    }
    return line.substr(i);
}

std::wstring quoted_path(const std::wstring& text) {
    std::wstring out = L"\"";
    out += text;
    out += L"\"";
    return out;
}

char fold(char c) {
    if (c >= 'A' && c <= 'Z') return static_cast<char>(c - 'A' + 'a');
    return c;
}

bool contains_ci(const std::string& text, const char* needle) {
    const std::size_t length = std::strlen(needle);
    if (length == 0 || length > text.size()) return false;
    for (std::size_t i = 0; i + length <= text.size(); ++i) {
        bool match = true;
        for (std::size_t j = 0; j < length; ++j) {
            if (fold(text[i + j]) != fold(needle[j])) {
                match = false;
                break;
            }
        }
        if (match) return true;
    }
    return false;
}

}  // namespace

std::wstring running_file() {
    std::wstring path(kMaxPath, L'\0');
    for (int attempt = 0; attempt < 4; ++attempt) {
        const DWORD length =
            GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
        if (length == 0) return {};
        if (length < path.size()) {
            path.resize(length);
            return path;
        }
        path.resize(path.size() * 2);
    }
    return {};
}

bool is_telltale_file_name(const std::wstring& name) {
    // Only the file name, not the folders around it.
    const std::size_t slash = name.find_last_of(L"\\/");
    const std::wstring file = slash == std::wstring::npos ? name : name.substr(slash + 1);
    const std::string text = wide_to_utf8(file);
    return contains_ci(text, "aether") || contains_ci(text, "executor");
}

bool reexec_neutral(std::string& report) {
    report.clear();
    const std::wstring source = running_file();
    if (source.empty()) {
        report = "could not read the loader's own file name";
        return false;
    }
    if (!is_telltale_file_name(source)) return false;  // already neutral: no switch

    wchar_t temp[kMaxPath] = {};
    const DWORD temp_length = GetTempPathW(kMaxPath, temp);
    if (temp_length == 0 || temp_length >= kMaxPath) {
        report = "the temp folder could not be found; running from \"" +
                 wide_to_utf8(source) + "\"";
        return false;
    }
    const std::wstring folder(temp, temp_length);

    // Copy the executable to a neutral-looking name in the temp folder (never
    // over an existing file).
    std::wstring destination;
    for (const wchar_t* name : kNeutralNames) {
        const std::wstring candidate = folder + name;
        if (CopyFileW(source.c_str(), candidate.c_str(), TRUE)) {
            destination = candidate;
            break;
        }
    }
    if (destination.empty()) {
        report = "could not copy \"" + wide_to_utf8(source) +
                 "\" to a neutral-named file in the temp folder; running from the original";
        return false;
    }

    // Start the copy with the same arguments, in the same console.
    std::wstring command = quoted_path(destination);
    command += arguments_after_program(GetCommandLineW());

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    std::vector<wchar_t> command_line(command.begin(), command.end());
    command_line.push_back(L'\0');
    const BOOL started = CreateProcessW(destination.c_str(), command_line.data(), nullptr,
                                        nullptr, FALSE, 0, nullptr, nullptr, &startup, &process);
    if (started == FALSE) {
        const DWORD error = GetLastError();
        DeleteFileW(destination.c_str());
        char code[24];
        std::snprintf(code, sizeof(code), "%lu", static_cast<unsigned long>(error));
        report = "could not start the neutral-named copy \"" + wide_to_utf8(destination) +
                 "\" (error " + code + "); running from the original \"" + wide_to_utf8(source) +
                 "\"";
        return false;
    }
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);

    report = "running from the neutral-named copy \"" + wide_to_utf8(destination) +
             "\" (started it from \"" + wide_to_utf8(source) + "\")";
    return true;
}

}  // namespace aether
