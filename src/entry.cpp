// The single entry point of aether.exe: the window app when no arguments are
// given (double-clicked), the console version with arguments or --cli. The
// executable is a window app and has no console of its own, so the console
// version attaches to the parent's console when it is started from one (or
// opens a console window when it has arguments and no parent console is
// there), then binds stdin, stdout and stderr to it in UTF-8.

#include "entry.hpp"

#include <shellapi.h>

#include <cwchar>

namespace {

// Attaches to the parent's console (or opens one), makes the console's
// handles the process's standard handles and binds stdin, stdout and stderr
// to it.
void bind_console() {
    if (!AttachConsole(ATTACH_PARENT_PROCESS)) {
        if (!AllocConsole()) return;
    }
    HANDLE input = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0,
                                nullptr);
    if (input != INVALID_HANDLE_VALUE) SetStdHandle(STD_INPUT_HANDLE, input);
    HANDLE output = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0,
                                 nullptr);
    if (output != INVALID_HANDLE_VALUE) {
        SetStdHandle(STD_OUTPUT_HANDLE, output);
        SetStdHandle(STD_ERROR_HANDLE, output);
    }
    FILE* stream = nullptr;
    (void)freopen_s(&stream, "CONIN$", "r", stdin);
    (void)freopen_s(&stream, "CONOUT$", "w", stdout);
    (void)freopen_s(&stream, "CONOUT$", "w", stderr);
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
}

bool has_arg(int argc, wchar_t** argv, const wchar_t* wanted) {
    for (int i = 1; i < argc; ++i) {
        if (std::wcscmp(argv[i], wanted) == 0) return true;
    }
    return false;
}

}  // namespace

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE previous, PWSTR command_line, int show) {
    UNREFERENCED_PARAMETER(previous);
    UNREFERENCED_PARAMETER(command_line);

    int argc = 0;
    wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (argv == nullptr) argc = 0;

    int result = 0;
    // The console version runs with arguments (--help, --script, --stealth,
    // ...) or with --cli; with no arguments the window app opens.
    if (argc > 1 || has_arg(argc, argv, L"--cli")) {
        bind_console();
        result = aether::cli_main(argc, argv);
    } else {
        result = aether::window_main(instance, show);
    }
    if (argv != nullptr) LocalFree(argv);
    return result;
}
