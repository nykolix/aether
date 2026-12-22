#include "reexec.hpp"

#include <cwchar>

#include "log.hpp"
#include "stealth.hpp"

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

std::wstring file_name_of(const std::wstring& path) {
    const std::size_t slash = path.find_last_of(L"\\/");
    return slash == std::wstring::npos ? path : path.substr(slash + 1);
}

bool is_neutral_file_name(const std::wstring& file) {
    for (const wchar_t* name : kNeutralNames) {
        if (file == name) return true;
    }
    return false;
}

bool starts_with_ci(const std::wstring& text, const std::wstring& prefix) {
    if (text.size() < prefix.size()) return false;
    for (std::size_t i = 0; i < prefix.size(); ++i) {
        wchar_t a = text[i];
        wchar_t b = prefix[i];
        if (a >= L'A' && a <= L'Z') a = static_cast<wchar_t>(a - L'A' + L'a');
        if (b >= L'A' && b <= L'Z') b = static_cast<wchar_t>(b - L'A' + L'a');
        if (a != b) return false;
    }
    return true;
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
    const std::wstring file = file_name_of(name);
    const std::string text = wide_to_utf8(file);
    return contains_ci(text, "aether") || contains_ci(text, "executor");
}

std::size_t remove_stale_copies(std::string& report) {
    report.clear();
    const std::wstring source = running_file();
    if (source.empty()) return 0;
    const std::wstring file = file_name_of(source);
    if (!is_neutral_file_name(file)) return 0;  // not a neutral-named copy

    wchar_t temp[kMaxPath] = {};
    const DWORD temp_length = GetTempPathW(kMaxPath, temp);
    if (temp_length == 0 || temp_length >= kMaxPath) return 0;
    const std::wstring folder(temp, temp_length);
    // Only a copy running from the temp folder removes the other copies there.
    if (!starts_with_ci(source, folder)) return 0;

    std::size_t removed = 0;
    for (const wchar_t* name : kNeutralNames) {
        if (file == name) continue;  // the file this process is running from
        const std::wstring candidate = folder + name;
        if (!DeleteFileW(candidate.c_str())) {
            const DWORD error = GetLastError();
            if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) continue;
            // A copy that is still running refuses the delete (the file is in
            // use); it is skipped and the failed delete is logged.
            LOG_WARN("reexec: could not delete the stale copy \"%s\" (error %lu)",
                     wide_to_utf8(candidate).c_str(),
                     static_cast<unsigned long>(error));
            continue;
        }
        ++removed;
    }
    if (removed == 0) {
        report = "no stale neutral copies were left in the temp folder (kept \"" +
                 wide_to_utf8(file) + "\", the file this loader is running from)";
    } else {
        report = "removed " + std::to_string(removed) + " stale neutral " +
                 (removed == 1 ? "copy" : "copies") + " from the temp folder (kept \"" +
                 wide_to_utf8(file) + "\", the file this loader is running from)";
    }
    return removed;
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

    // Copy the executable to a neutral-looking name in the temp folder: the
    // names are tried from a random start position (wrapping around), so the
    // file a copy runs under is not always RuntimeBroker.exe. A stale copy left
    // by an earlier run (a name that already exists) is deleted and copied
    // over: a copy that is still running refuses the delete and is skipped, so
    // the leftover does not push the loader back to its own name. A failed
    // delete or copy is logged and the next name is tried.
    constexpr std::size_t kNameCount = sizeof(kNeutralNames) / sizeof(kNeutralNames[0]);
    const std::size_t start = static_cast<std::size_t>(
        stealth::random_between(0u, static_cast<std::uint32_t>(kNameCount)));
    LOG_INFO("reexec: starting the neutral copy names at \"%s\" (name %zu of %zu, picked at "
             "random)",
             wide_to_utf8(kNeutralNames[start]).c_str(), start + 1, kNameCount);
    std::wstring destination;
    bool replaced = false;
    for (std::size_t step = 0; step < kNameCount; ++step) {
        const wchar_t* name = kNeutralNames[(start + step) % kNameCount];
        const std::wstring candidate = folder + name;
        if (CopyFileW(source.c_str(), candidate.c_str(), TRUE)) {
            destination = candidate;
            break;
        }
        const DWORD copy_error = GetLastError();
        if (copy_error != ERROR_FILE_EXISTS && copy_error != ERROR_ALREADY_EXISTS) {
            LOG_WARN("reexec: could not copy to \"%s\" (error %lu); trying the next name",
                     wide_to_utf8(candidate).c_str(),
                     static_cast<unsigned long>(copy_error));
            continue;
        }
        // A stale copy: delete it and copy again. A copy that is still
        // running refuses the delete (the file is in use) and the next name
        // is tried.
        if (!DeleteFileW(candidate.c_str())) {
            LOG_WARN("reexec: could not delete the stale copy \"%s\" (error %lu); trying the "
                     "next name",
                     wide_to_utf8(candidate).c_str(),
                     static_cast<unsigned long>(GetLastError()));
            continue;
        }
        LOG_INFO("reexec: deleted the stale copy \"%s\" to reuse its name",
                 wide_to_utf8(candidate).c_str());
        if (!CopyFileW(source.c_str(), candidate.c_str(), TRUE)) {
            LOG_WARN("reexec: could not copy to \"%s\" after deleting the stale copy (error "
                     "%lu); trying the next name",
                     wide_to_utf8(candidate).c_str(),
                     static_cast<unsigned long>(GetLastError()));
            continue;
        }
        destination = candidate;
        replaced = true;
        break;
    }
    if (destination.empty()) {
        report = "could not copy \"" + wide_to_utf8(source) +
                 "\" to a neutral-named file in the temp folder (every name already exists and "
                 "refused the delete, or the copy failed); running from the original";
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
             "\" (started it from \"" + wide_to_utf8(source) + "\"; " +
             (replaced ? "replaced a stale copy of that name" : "no stale copy was replaced") +
             ")";
    return true;
}

}  // namespace aether
