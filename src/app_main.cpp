// The window app: Aether without a terminal. It uses Win32 controls only (no
// console window): a status line, four buttons, a script box and an output box.
// It is what aether.exe opens with no arguments (src/entry.cpp).

#include "common.hpp"

#include "disguise.hpp"
#include "driver.hpp"
#include "entry.hpp"
#include "inject.hpp"
#include "log.hpp"
#include "lua_host.hpp"
#include "process.hpp"
#include "profile.hpp"
#include "roblox.hpp"
#include "scrub.hpp"
#include "stealth.hpp"

#include <atomic>
#include <cstdio>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace {

constexpr int kStatusId = 101;
constexpr int kScriptId = 102;
constexpr int kOutputId = 103;
constexpr int kDiscoverId = 104;
constexpr int kSaveId = 105;
constexpr int kRunId = 106;
constexpr int kClearId = 107;
constexpr UINT kMessageStatus = WM_APP + 1;

HWND g_window = nullptr;
HWND g_status = nullptr;
HWND g_script = nullptr;
HWND g_output = nullptr;
HWND g_discover = nullptr;
HWND g_save = nullptr;
HWND g_run = nullptr;
HWND g_clear = nullptr;

std::mutex g_status_mutex;
std::string g_pending_status;
bool g_status_waiting = false;
std::string g_last_output;

std::atomic<bool> g_busy{false};

// Kept between clicks so Run script does not attach again. Deliberately never
// deleted: a detached worker may still be using them when the window closes.
aether::Process* g_process = nullptr;
aether::Game* g_game = nullptr;
aether::LuaHost* g_host = nullptr;
aether::InjectedPayload* g_payload = nullptr;
std::string g_version;
aether::Offsets g_found_offsets{};
bool g_found_offsets_ready = false;

void set_status(const std::string& text) {
    {
        std::lock_guard<std::mutex> lock(g_status_mutex);
        g_pending_status = text;
        g_status_waiting = true;
    }
    if (g_window != nullptr) PostMessageW(g_window, kMessageStatus, 0, 0);
}

void show_pending_status() {
    std::string text;
    bool waiting = false;
    {
        std::lock_guard<std::mutex> lock(g_status_mutex);
        text = g_pending_status;
        waiting = g_status_waiting;
        g_status_waiting = false;
    }
    if (waiting && g_status != nullptr) {
        SetWindowTextW(g_status, aether::utf8_to_wide(text).c_str());
    }
}

void refresh_output() {
    const std::vector<std::string>& lines = aether::output_history();
    std::string text;
    for (const std::string& line : lines) {
        text += line;
        text += "\r\n";
    }
    if (text == g_last_output) return;
    g_last_output = text;
    if (g_output != nullptr) {
        SetWindowTextW(g_output, aether::utf8_to_wide(text).c_str());
    }
}

// Attaches read-only, resolves the offsets and starts the Lua host the first
// time Run script is clicked.
bool ensure_attached(std::string& error) {
    if (g_host != nullptr) return true;

    auto* process = new aether::Process();
    if (!process->attach(L"RobloxPlayerBeta.exe")) {
        delete process;
        error = "Roblox is not running. Start Roblox, then click Run script again.";
        return false;
    }
    aether::Process::ModuleInfo module{};
    if (!process->module(L"RobloxPlayerBeta.exe", module)) {
        delete process;
        error = "could not find RobloxPlayerBeta.exe in the client's module list";
        return false;
    }
    const std::wstring image = process->image_path();
    g_version = aether::file_version(image);
    LOG_INFO("attached to pid %u, client version %s, module base 0x%llX (0x%zX bytes)",
             process->pid(), g_version.c_str(),
             static_cast<unsigned long long>(module.base), module.size);

    aether::Offsets offsets{};
    std::string profile_version;
    std::wstring profile_path;
    bool legacy_profile = false;
    if (aether::load_default_profile(offsets, profile_version, profile_path, legacy_profile)) {
        process->set_offsets_source("the profile (" + aether::wide_to_utf8(profile_path) +
                                     (legacy_profile ? ", legacy aether.offsets" : "") + ")");
    } else {
        aether::Discovery discovery;
        aether::discover_offsets(*process, module.base, module.size, discovery);
        if (discovery.offsets.complete()) {
            offsets = discovery.offsets;
            process->set_offsets_source("signatures (" + std::to_string(discovery.matched) + "/" +
                                        std::to_string(discovery.fields.size()) + " matched)");
        } else if (aether::offsets_for_version(g_version, offsets)) {
            process->set_offsets_source("the version table");
        } else {
            delete process;
            error = "no offsets are known for this client (no runtime.offsets and no signature "
                    "matched). Click Discover offsets, then Save offsets.";
            return false;
        }
    }

    auto* game = new aether::Game();
    std::string attach_error;
    if (!game->attach(*process, module.base, offsets, attach_error)) {
        delete game;
        delete process;
        error = attach_error.empty() ? "could not read the game's DataModel" : attach_error;
        return false;
    }
    LOG_INFO("DataModel 0x%llX", static_cast<unsigned long long>(game->data_model()));
    auto* host = new aether::LuaHost(*game);
    if (host->raw() == nullptr) {
        delete host;
        delete game;
        delete process;
        error = "could not create the Lua state";
        return false;
    }

    g_process = process;
    g_game = game;
    g_host = host;
    return true;
}

void do_discover() {
    set_status("Discover offsets: attaching to Roblox...");
    aether::Process process;
    if (!process.attach(L"RobloxPlayerBeta.exe")) {
        set_status("Roblox is not running. Start Roblox, then click Discover offsets.");
        g_busy = false;
        return;
    }
    aether::Process::ModuleInfo module{};
    if (!process.module(L"RobloxPlayerBeta.exe", module)) {
        set_status("Could not find RobloxPlayerBeta.exe in the client's module list.");
        g_busy = false;
        return;
    }
    const std::wstring image = process.image_path();
    const std::string version = aether::file_version(image);
    LOG_INFO("client version %s, module base 0x%llX (0x%zX bytes)", version.c_str(),
             static_cast<unsigned long long>(module.base), module.size);

    aether::Discovery discovery;
    aether::discover_offsets(process, module.base, module.size, discovery);
    aether::print_discovery(discovery, module.base);
    g_found_offsets = discovery.offsets;
    g_found_offsets_ready = discovery.offsets.complete();
    g_version = version;
    if (g_found_offsets_ready) {
        set_status("Discover offsets: every signature matched. Click Save offsets to write "
                   "runtime.offsets.");
    } else {
        set_status("Discover offsets: matched " + std::to_string(discovery.matched) + " of " +
                   std::to_string(discovery.fields.size()) +
                   " signatures. The placeholder patterns in the code need updating.");
    }
    g_busy = false;
}

void do_save() {
    if (!g_found_offsets_ready) {
        set_status("Save offsets: nothing found yet. Click Discover offsets first.");
        g_busy = false;
        return;
    }
    if (!aether::save_profile(aether::kDefaultProfile, g_found_offsets, g_version)) {
        set_status("Save offsets: could not write runtime.offsets next to the app.");
        g_busy = false;
        return;
    }
    LOG_INFO("profile: saved the offsets (client version %s) to runtime.offsets", g_version.c_str());
    set_status("Save offsets: saved the offsets to runtime.offsets.");
    g_busy = false;
}

void run_worker(std::string source) {
    if (source.empty()) {
        set_status("The script box is empty. Paste a script first.");
        g_busy = false;
        return;
    }
    std::string error;
    set_status("Run script: attaching to Roblox...");
    if (!ensure_attached(error)) {
        set_status("Run script: " + error);
        g_busy = false;
        return;
    }

    // The script box goes to the in-client executor (the script is written into
    // its mailbox with a request id, its prints or error come back with the same
    // id). As with --inject, the gate decides whether to inject; when it finds
    // something detectable, the script runs in the local Lua host instead.
    aether::InjectCheck check;
    aether::check_injection(*g_process, check);
    if (!check.detectable()) {
        if (g_payload == nullptr) g_payload = new aether::InjectedPayload();
        std::string inject_error;
        if (!g_payload->ready()) {
            set_status("Run script: injecting the executor image...");
            if (!g_payload->start(*g_process, inject_error)) {
                LOG_WARN("inject: %s; running the script in the local Lua host",
                         inject_error.c_str());
            }
        }
        if (g_payload->ready()) {
            set_status("Run script: running the script inside the client...");
            // The write API's offsets and roots go to the executor with the
            // script, so its Lua API writes the properties from inside the
            // client.
            const aether::ExecApi exec_api = aether::make_exec_api(
                g_game->offsets(), g_game->module_base(), g_game->data_model(),
                g_game->find_first_child(g_game->data_model(), "Workspace", 1));
            std::string run_error;
            const bool ok = g_payload->run_script(*g_process, source, exec_api, run_error);
            g_process->set_in_client_writes(g_payload->writes(), g_payload->client_thread());
            g_process->set_in_client_calls(g_payload->calls(), g_payload->client_thread());
            const std::string& printed = g_payload->result().output;
            std::size_t start = 0;
            while (start < printed.size()) {
                const std::size_t newline = printed.find('\n', start);
                const std::size_t end = newline == std::string::npos ? printed.size() : newline;
                aether::log_raw(printed.substr(start, end - start));
                start = end + 1;
            }
            set_status(ok ? "Script finished inside the client." : "Script error: " + run_error);
            g_busy = false;
            return;
        }
    } else {
        LOG_INFO("inject: gate says %s; running the script in the local Lua host",
                 check.verdict().c_str());
    }

    set_status("Run script: running the script...");
    if (!g_host->execute("script.lua", source, error)) {
        set_status("Script error: " + error);
        g_busy = false;
        return;
    }
    // Let task.wait and task.delay run their tasks, for up to 30 seconds.
    const ULONGLONG deadline = GetTickCount64() + 30000ull;
    while (!g_host->idle() && GetTickCount64() < deadline) {
        g_host->pump();
        Sleep(10);
    }
    set_status(g_host->idle() ? "Script finished." : "Script is still waiting on a task.");
    g_busy = false;
}

void layout(HWND window) {
    RECT client{};
    GetClientRect(window, &client);
    const int width = client.right - client.left;
    const int height = client.bottom - client.top;
    if (width <= 0 || height <= 0) return;

    const int margin = 10;
    const int gap = 8;
    const int status_height = 22;
    const int button_height = 30;
    int y = margin;

    if (g_status != nullptr) {
        MoveWindow(g_status, margin, y, width - 2 * margin, status_height, TRUE);
    }
    y += status_height + gap;

    int x = margin;
    const int button_width = 120;
    HWND buttons[] = {g_discover, g_save, g_run, g_clear};
    for (HWND button : buttons) {
        if (button == nullptr) continue;
        MoveWindow(button, x, y, button_width, button_height, TRUE);
        x += button_width + gap;
    }
    y += button_height + gap;

    const int remaining = height - y - margin - gap;
    if (remaining < 40) return;
    const int script_height = remaining * 55 / 100;
    const int output_height = remaining - script_height;
    if (g_script != nullptr) {
        MoveWindow(g_script, margin, y, width - 2 * margin, script_height, TRUE);
    }
    y += script_height + gap;
    if (g_output != nullptr) {
        MoveWindow(g_output, margin, y, width - 2 * margin, output_height, TRUE);
    }
}

void create_controls(HWND window) {
    const HINSTANCE instance =
        reinterpret_cast<HINSTANCE>(GetWindowLongPtrW(window, GWLP_HINSTANCE));
    auto id = [](int value) { return reinterpret_cast<HMENU>(static_cast<INT_PTR>(value)); };

    g_status = CreateWindowExW(0, L"STATIC",
                               L"Ready. Start Roblox, then click Discover offsets (or Run script).",
                               WS_CHILD | WS_VISIBLE, 0, 0, 10, 10, window, id(kStatusId), instance,
                               nullptr);
    g_discover = CreateWindowExW(0, L"BUTTON", L"Discover offsets",
                                 WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON, 0, 0, 10, 10,
                                 window, id(kDiscoverId), instance, nullptr);
    g_save = CreateWindowExW(0, L"BUTTON", L"Save offsets",
                             WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON, 0, 0, 10, 10, window,
                             id(kSaveId), instance, nullptr);
    g_run = CreateWindowExW(0, L"BUTTON", L"Run script",
                            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON, 0, 0, 10, 10, window,
                            id(kRunId), instance, nullptr);
    g_clear = CreateWindowExW(0, L"BUTTON", L"Clear output",
                              WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON, 0, 0, 10, 10,
                              window, id(kClearId), instance, nullptr);

    g_script = CreateWindowExW(0, L"EDIT", L"print(\"hello\")",
                               WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL | ES_MULTILINE |
                                   ES_AUTOVSCROLL | ES_WANTRETURN | ES_LEFT,
                               0, 0, 10, 10, window, id(kScriptId), instance, nullptr);
    g_output = CreateWindowExW(0, L"EDIT", L"",
                               WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL | ES_MULTILINE |
                                   ES_AUTOVSCROLL | ES_READONLY | ES_LEFT,
                               0, 0, 10, 10, window, id(kOutputId), instance, nullptr);

    const HGDIOBJ font = GetStockObject(DEFAULT_GUI_FONT);
    for (HWND control : {g_status, g_discover, g_save, g_run, g_clear, g_script, g_output}) {
        if (control != nullptr) SendMessageW(control, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
    }
}

LRESULT CALLBACK window_proc(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
    switch (message) {
    case WM_CREATE:
        create_controls(window);
        SetTimer(window, 1, 200, nullptr);
        return 0;
    case WM_SIZE:
        layout(window);
        return 0;
    case WM_TIMER:
        refresh_output();
        return 0;
    case kMessageStatus:
        show_pending_status();
        return 0;
    case WM_COMMAND:
        switch (LOWORD(wparam)) {
        case kDiscoverId:
            if (!g_busy.exchange(true)) {
                std::thread([]() { do_discover(); }).detach();
            }
            return 0;
        case kSaveId:
            if (!g_busy.exchange(true)) {
                std::thread([]() { do_save(); }).detach();
            }
            return 0;
        case kRunId:
            if (!g_busy.exchange(true)) {
                const int length = GetWindowTextLengthW(g_script);
                std::wstring text(static_cast<std::size_t>(length) + 1, L'\0');
                GetWindowTextW(g_script, text.data(), length + 1);
                text.resize(static_cast<std::size_t>(length));
                const std::string source = aether::wide_to_utf8(text);
                std::thread([source]() { run_worker(source); }).detach();
            }
            return 0;
        case kClearId:
            g_last_output.clear();
            SetWindowTextW(g_output, L"");
            return 0;
        default:
            return 0;
        }
    case WM_CLOSE:
        DestroyWindow(window);
        return 0;
    case WM_DESTROY:
        KillTimer(window, 1);
        PostQuitMessage(0);
        return 0;
    default:
        return DefWindowProcW(window, message, wparam, lparam);
    }
}

}  // namespace

int aether::window_main(HINSTANCE instance, int show) {
    UNREFERENCED_PARAMETER(show);

    // No terminal: the log lines stay in the output box, not on stdout.
    FILE* sink = nullptr;
    (void)freopen_s(&sink, "NUL", "w", stdout);

    aether::scrub_image();
    aether::stealth::init();

    // A run that exited abnormally can leave the helper driver's
    // RuntimeBrokerHelper service key behind, and possibly the driver still
    // loaded with the client open in it: stop the driver (NtUnloadDriver) and
    // delete the service key at startup, whether or not --driver is used this
    // time, so a service or driver scan finds neither. A failed cleanup is
    // logged and the window goes on.
    const std::string driver_cleanup = aether::cleanup_leftover_driver();
    if (!driver_cleanup.empty()) LOG_INFO("driver: %s", driver_cleanup.c_str());

    WNDCLASSW window_class{};
    window_class.style = CS_HREDRAW | CS_VREDRAW;
    window_class.lpfnWndProc = window_proc;
    window_class.hInstance = instance;
    window_class.hCursor = LoadCursorA(nullptr, IDC_ARROW);
    window_class.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    window_class.lpszClassName = L"RuntimeBrokerWindow";
    if (RegisterClassW(&window_class) == 0) return 1;

    g_window = CreateWindowExW(0, window_class.lpszClassName, L"Runtime Broker",
                               WS_OVERLAPPEDWINDOW | WS_VISIBLE | WS_CLIPCHILDREN, CW_USEDEFAULT,
                               CW_USEDEFAULT, 780, 640, nullptr, nullptr, instance, nullptr);
    if (g_window == nullptr) return 1;
    layout(g_window);
    aether::apply_disguise();

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return static_cast<int>(msg.wParam);
}
