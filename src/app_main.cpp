// The window app: the executor's UI. It uses Win32 controls only (no console
// window) and draws a dark theme around them: a header with the live state, a
// toolbar (Inject, Run script, Discover offsets, Save offsets, Open..., Save...
// and Clear output), a script editor and a console output pane, and a status
// bar. It is what aether.exe opens with no arguments (src/entry.cpp). It uses
// the same read-only session, offsets, Lua host, API and in-client executor as
// the console version.

#include "common.hpp"

#include <commdlg.h>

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
#include <filesystem>
#include <fstream>
#include <iterator>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace {

constexpr int kScriptId = 101;
constexpr int kOutputId = 102;
constexpr int kInjectId = 103;
constexpr int kRunId = 104;
constexpr int kDiscoverId = 105;
constexpr int kSaveOffsetsId = 106;
constexpr int kOpenId = 107;
constexpr int kSaveScriptId = 108;
constexpr int kClearId = 109;
constexpr UINT kMessageStatus = WM_APP + 1;

struct ButtonSpec {
    int id;
    const wchar_t* label;
};

constexpr ButtonSpec kButtons[] = {
    {kInjectId, L"Inject"},
    {kRunId, L"Run script"},
    {kDiscoverId, L"Discover offsets"},
    {kSaveOffsetsId, L"Save offsets"},
    {kOpenId, L"Open..."},
    {kSaveScriptId, L"Save..."},
    {kClearId, L"Clear output"},
};
constexpr int kButtonCount = static_cast<int>(sizeof(kButtons) / sizeof(kButtons[0]));

// The dark palette.
constexpr COLORREF kBg = RGB(14, 16, 22);
constexpr COLORREF kPanel = RGB(21, 24, 33);
constexpr COLORREF kInput = RGB(17, 19, 26);
constexpr COLORREF kBorder = RGB(38, 43, 56);
constexpr COLORREF kBorderSoft = RGB(29, 33, 44);
constexpr COLORREF kText = RGB(232, 234, 240);
constexpr COLORREF kMuted = RGB(138, 146, 166);
constexpr COLORREF kAccent = RGB(110, 123, 255);
constexpr COLORREF kAccentPressed = RGB(86, 98, 224);
constexpr COLORREF kAccentLight = RGB(190, 196, 255);
constexpr COLORREF kGreen = RGB(45, 180, 105);
constexpr COLORREF kGreenPressed = RGB(34, 146, 84);
constexpr COLORREF kGreenLight = RGB(120, 220, 160);

HWND g_window = nullptr;
HWND g_script = nullptr;
HWND g_output = nullptr;
HWND g_buttons[kButtonCount] = {};

HFONT g_font_title = nullptr;
HFONT g_font_subtitle = nullptr;
HFONT g_font_button = nullptr;
HFONT g_font_mono = nullptr;
HBRUSH g_brush_bg = nullptr;
HBRUSH g_brush_panel = nullptr;
HBRUSH g_brush_border = nullptr;
HBRUSH g_brush_input = nullptr;

std::mutex g_text_mutex;
std::string g_status_text = "Ready. Start Roblox, then click Inject or Run script.";
std::string g_info_text = "no client attached";
std::string g_last_output;
bool g_controls_enabled = true;

std::atomic<bool> g_busy{false};
// 0 = ready (no client attached), 1 = attached, 2 = executor injected.
std::atomic<int> g_mode{0};

// Kept between clicks so Run script does not attach again. Deliberately never
// deleted: a detached worker may still be using them when the window closes.
aether::Process* g_process = nullptr;
aether::Game* g_game = nullptr;
aether::LuaHost* g_host = nullptr;
aether::InjectedPayload* g_payload = nullptr;
std::string g_version;
aether::Offsets g_found_offsets{};
bool g_found_offsets_ready = false;

void wake_ui() {
    if (g_window != nullptr) PostMessageW(g_window, kMessageStatus, 0, 0);
}

void set_status(const std::string& text) {
    {
        std::lock_guard<std::mutex> lock(g_text_mutex);
        g_status_text = text;
    }
    wake_ui();
}

void set_info(const std::string& text) {
    {
        std::lock_guard<std::mutex> lock(g_text_mutex);
        g_info_text = text;
    }
    wake_ui();
}

void set_mode(int mode) {
    if (g_mode.load() == mode) return;
    g_mode = mode;
    wake_ui();
}

void show_pending_status() {
    if (g_window != nullptr) {
        InvalidateRect(g_window, nullptr, FALSE);
    }
}

void clear_output_views() {
    aether::output_history().clear();
    g_last_output.clear();
    if (g_output != nullptr) SetWindowTextW(g_output, L"");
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

// --- drawing helpers ---------------------------------------------------------

HFONT create_font(int height, int weight, const wchar_t* face) {
    return CreateFontW(-height, 0, 0, 0, weight, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                       OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                       DEFAULT_PITCH | FF_DONTCARE, face);
}

void create_theme() {
    g_brush_bg = CreateSolidBrush(kBg);
    g_brush_panel = CreateSolidBrush(kPanel);
    g_brush_border = CreateSolidBrush(kBorder);
    g_brush_input = CreateSolidBrush(kInput);
    g_font_title = create_font(23, FW_SEMIBOLD, L"Segoe UI");
    g_font_subtitle = create_font(12, FW_NORMAL, L"Segoe UI");
    g_font_button = create_font(13, FW_SEMIBOLD, L"Segoe UI");
    g_font_mono = create_font(14, FW_NORMAL, L"Consolas");
    if (g_font_mono == nullptr) g_font_mono = create_font(14, FW_NORMAL, L"Courier New");
}

void destroy_theme() {
    for (HFONT* font : {&g_font_title, &g_font_subtitle, &g_font_button, &g_font_mono}) {
        if (*font != nullptr) DeleteObject(*font);
        *font = nullptr;
    }
    for (HBRUSH* brush : {&g_brush_bg, &g_brush_panel, &g_brush_border, &g_brush_input}) {
        if (*brush != nullptr) DeleteObject(*brush);
        *brush = nullptr;
    }
}

RECT make_rect(int x, int y, int width, int height) {
    RECT rect{};
    rect.left = x;
    rect.top = y;
    rect.right = x + width;
    rect.bottom = y + height;
    return rect;
}

int rect_width(const RECT& rect) {
    return static_cast<int>(rect.right - rect.left);
}

int rect_height(const RECT& rect) {
    return static_cast<int>(rect.bottom - rect.top);
}

void fill_round_rect(HDC dc, const RECT& rect, int radius, COLORREF fill, COLORREF border) {
    HBRUSH brush = CreateSolidBrush(fill);
    HPEN pen = CreatePen(PS_SOLID, 1, border);
    HGDIOBJ old_brush = SelectObject(dc, brush);
    HGDIOBJ old_pen = SelectObject(dc, pen);
    RoundRect(dc, rect.left, rect.top, rect.right, rect.bottom, radius, radius);
    SelectObject(dc, old_pen);
    SelectObject(dc, old_brush);
    DeleteObject(pen);
    DeleteObject(brush);
}

void draw_text(HDC dc, const RECT& rect, std::wstring_view text, COLORREF color, HFONT font,
               UINT flags) {
    if (font == nullptr) return;
    HGDIOBJ old = SelectObject(dc, font);
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, color);
    RECT area = rect;
    DrawTextW(dc, text.data(), static_cast<int>(text.size()), &area, flags | DT_NOPREFIX);
    SelectObject(dc, old);
}

SIZE measure_text(HDC dc, std::wstring_view text, HFONT font) {
    SIZE size{};
    HGDIOBJ old = font != nullptr ? SelectObject(dc, font) : nullptr;
    GetTextExtentPoint32W(dc, text.data(), static_cast<int>(text.size()), &size);
    if (old != nullptr) SelectObject(dc, old);
    return size;
}

const wchar_t* button_label(int id) {
    for (const ButtonSpec& spec : kButtons) {
        if (spec.id == id) return spec.label;
    }
    return L"";
}

// --- layout --------------------------------------------------------------------

struct Layout {
    RECT buttons[kButtonCount] = {};
    RECT script_panel{};
    RECT output_panel{};
    RECT script_edit{};
    RECT output_edit{};
    bool valid = false;
};

Layout compute_layout(int width, int height) {
    Layout out{};
    const int margin = 14;
    const int gap = 10;
    if (width < 420 || height < 320) return out;

    // The header is drawn in the top 66 pixels; the buttons sit below it.
    int y = 78;
    const int button_height = 36;
    const int available = width - 2 * margin - (kButtonCount - 1) * gap;
    int button_width = available / kButtonCount;
    if (button_width < 56) button_width = 56;
    int x = margin;
    for (int i = 0; i < kButtonCount; ++i) {
        out.buttons[i] = make_rect(x, y, button_width, button_height);
        x += button_width + gap;
    }
    y += button_height + 14;

    const int status_height = 28;
    const int content_bottom = height - status_height - 10;
    const int content_height = content_bottom - y;
    if (content_height < 120) return out;

    const int script_height = (content_height - gap) * 56 / 100;
    const int output_height = content_height - gap - script_height;
    out.script_panel = make_rect(margin, y, width - 2 * margin, script_height);
    out.output_panel = make_rect(margin, y + script_height + gap, width - 2 * margin, output_height);

    // The edits sit inside the panels, below their header rows.
    const int pad = 10;
    const int header = 30;
    out.script_edit = make_rect(out.script_panel.left + pad, out.script_panel.top + header,
                                rect_width(out.script_panel) - 2 * pad,
                                rect_height(out.script_panel) - header - pad);
    out.output_edit = make_rect(out.output_panel.left + pad, out.output_panel.top + header,
                                rect_width(out.output_panel) - 2 * pad,
                                rect_height(out.output_panel) - header - pad);
    out.valid = rect_width(out.script_edit) > 0 && rect_height(out.script_edit) > 0 &&
                rect_width(out.output_edit) > 0 && rect_height(out.output_edit) > 0;
    return out;
}

void layout(HWND window) {
    RECT client{};
    GetClientRect(window, &client);
    const Layout layout_info = compute_layout(rect_width(client), rect_height(client));
    for (int i = 0; i < kButtonCount; ++i) {
        if (g_buttons[i] == nullptr) continue;
        const RECT& rect = layout_info.buttons[i];
        MoveWindow(g_buttons[i], rect.left, rect.top, rect_width(rect), rect_height(rect), TRUE);
    }
    if (g_script != nullptr) {
        const RECT& rect = layout_info.script_edit;
        MoveWindow(g_script, rect.left, rect.top, rect_width(rect), rect_height(rect), TRUE);
    }
    if (g_output != nullptr) {
        const RECT& rect = layout_info.output_edit;
        MoveWindow(g_output, rect.left, rect.top, rect_width(rect), rect_height(rect), TRUE);
    }
}

// --- painting ------------------------------------------------------------------

void paint_window(HWND window) {
    PAINTSTRUCT paint{};
    HDC target = BeginPaint(window, &paint);
    RECT client{};
    GetClientRect(window, &client);
    const int width = rect_width(client);
    const int height = rect_height(client);
    if (width <= 0 || height <= 0) {
        EndPaint(window, &paint);
        return;
    }

    HDC dc = CreateCompatibleDC(target);
    HBITMAP bitmap = CreateCompatibleBitmap(target, width, height);
    HGDIOBJ old_bitmap = SelectObject(dc, bitmap);
    if (g_brush_bg != nullptr) FillRect(dc, &client, g_brush_bg);

    std::string status;
    std::string info;
    {
        std::lock_guard<std::mutex> lock(g_text_mutex);
        status = g_status_text;
        info = g_info_text;
    }
    const std::wstring status_text = aether::utf8_to_wide(status);
    const std::wstring info_text = aether::utf8_to_wide(info);

    // The header: title, subtitle and the live state pill.
    draw_text(dc, make_rect(18, 8, width - 190, 34), L"Runtime Broker", kText, g_font_title,
              DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    draw_text(dc, make_rect(20, 41, width - 190, 18),
              L"Roblox script executor  |  external and read-only by default", kMuted,
              g_font_subtitle, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

    const int mode = g_mode.load();
    const wchar_t* pill_label = mode == 2 ? L"INJECTED" : (mode == 1 ? L"ATTACHED" : L"READY");
    const COLORREF pill_fill =
        mode == 2 ? RGB(33, 35, 92) : (mode == 1 ? RGB(18, 48, 33) : RGB(28, 31, 42));
    const COLORREF pill_border = mode == 2 ? kAccent : (mode == 1 ? kGreen : kBorder);
    const COLORREF pill_text = mode == 2 ? kAccentLight : (mode == 1 ? kGreenLight : kMuted);
    const SIZE pill_size = measure_text(dc, pill_label, g_font_button);
    const int pill_width = static_cast<int>(pill_size.cx) + 46;
    const RECT pill = make_rect(width - 18 - pill_width, 19, pill_width, 28);
    fill_round_rect(dc, pill, 14, pill_fill, pill_border);
    {
        HBRUSH dot_brush = CreateSolidBrush(pill_border);
        HPEN dot_pen = CreatePen(PS_SOLID, 1, pill_border);
        HGDIOBJ old_brush = SelectObject(dc, dot_brush);
        HGDIOBJ old_pen = SelectObject(dc, dot_pen);
        Ellipse(dc, pill.left + 12, pill.top + 10, pill.left + 20, pill.top + 18);
        SelectObject(dc, old_pen);
        SelectObject(dc, old_brush);
        DeleteObject(dot_pen);
        DeleteObject(dot_brush);
    }
    RECT pill_label_rect = pill;
    pill_label_rect.left += 26;
    draw_text(dc, pill_label_rect, pill_label, pill_text, g_font_button,
              DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    if (g_brush_border != nullptr) {
        RECT line = make_rect(0, 66, width, 1);
        FillRect(dc, &line, g_brush_border);
    }

    // The script and output panels (the edits sit inside them).
    const Layout layout_info = compute_layout(width, height);
    if (layout_info.valid) {
        fill_round_rect(dc, layout_info.script_panel, 12, kPanel, kBorder);
        draw_text(dc, make_rect(layout_info.script_panel.left + 14,
                                layout_info.script_panel.top + 5, 180, 22),
                  L"SCRIPT EDITOR", kMuted, g_font_button, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        if (g_script != nullptr) {
            const std::wstring hint =
                std::to_wstring(GetWindowTextLengthW(g_script)) + L" chars  |  " +
                std::to_wstring(static_cast<long long>(SendMessageW(g_script, EM_GETLINECOUNT, 0, 0))) +
                L" lines";
            draw_text(dc, make_rect(layout_info.script_panel.right - 244,
                                    layout_info.script_panel.top + 5, 230, 22),
                      hint, kMuted, g_font_subtitle,
                      DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        }

        fill_round_rect(dc, layout_info.output_panel, 12, kPanel, kBorder);
        draw_text(dc, make_rect(layout_info.output_panel.left + 14,
                                layout_info.output_panel.top + 5, 180, 22),
                  L"CONSOLE OUTPUT", kMuted, g_font_button,
                  DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        draw_text(dc, make_rect(layout_info.output_panel.right - 244,
                                layout_info.output_panel.top + 5, 230, 22),
                  L"log lines and script prints", kMuted, g_font_subtitle,
                  DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    }

    // The status bar: the latest status on the left, the client state on the
    // right.
    const RECT bar = make_rect(0, height - 28, width, 28);
    if (g_brush_panel != nullptr) FillRect(dc, &bar, g_brush_panel);
    if (g_brush_border != nullptr) {
        RECT line = make_rect(0, bar.top, width, 1);
        FillRect(dc, &line, g_brush_border);
    }
    draw_text(dc, make_rect(14, bar.top + 1, width / 2 - 18, 26), status_text, kText,
              g_font_subtitle, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    draw_text(dc, make_rect(width / 2, bar.top + 1, width - width / 2 - 14, 26), info_text, kMuted,
              g_font_subtitle, DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

    BitBlt(target, 0, 0, width, height, dc, 0, 0, SRCCOPY);
    SelectObject(dc, old_bitmap);
    DeleteObject(bitmap);
    DeleteDC(dc);
    EndPaint(window, &paint);
}

void draw_button(const DRAWITEMSTRUCT* item) {
    if (item == nullptr || item->CtlType != ODT_BUTTON) return;
    const int id = static_cast<int>(item->CtlID);
    const bool inject = id == kInjectId;
    const bool run = id == kRunId;
    COLORREF fill = kPanel;
    COLORREF border = kBorder;
    COLORREF text = kText;
    if (inject) {
        fill = kAccent;
        border = kAccent;
        text = RGB(255, 255, 255);
    } else if (run) {
        fill = kGreen;
        border = kGreen;
        text = RGB(255, 255, 255);
    }
    if ((item->itemState & ODS_SELECTED) != 0) {
        if (inject) fill = kAccentPressed;
        else if (run) fill = kGreenPressed;
        else fill = RGB(31, 35, 50);
    }
    if ((item->itemState & ODS_DISABLED) != 0) {
        fill = RGB(23, 26, 35);
        border = kBorderSoft;
        text = kMuted;
    } else if ((item->itemState & ODS_FOCUS) != 0) {
        border = inject ? kAccentLight : (run ? kGreenLight : kAccent);
    }
    if (g_brush_bg != nullptr) FillRect(item->hDC, &item->rcItem, g_brush_bg);
    RECT rect = item->rcItem;
    rect.left += 1;
    rect.top += 1;
    rect.right -= 1;
    rect.bottom -= 1;
    fill_round_rect(item->hDC, rect, 10, fill, border);
    draw_text(item->hDC, rect, button_label(id), text, g_font_button,
              DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
}

// --- attaching and workers ---------------------------------------------------

// Attaches read-only, resolves the offsets and starts the Lua host the first
// time a button needs them.
bool ensure_attached(std::string& error) {
    if (g_host != nullptr) return true;

    auto* process = new aether::Process();
    if (!process->attach(L"RobloxPlayerBeta.exe")) {
        delete process;
        error = "Roblox is not running. Start Roblox, then try again.";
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
    set_info("pid " + std::to_string(process->pid()) + "  |  client " + g_version);
    set_mode(1);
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

void inject_worker() {
    std::string error;
    set_status("Inject: attaching to Roblox...");
    if (!ensure_attached(error)) {
        LOG_WARN("inject: %s", error.c_str());
        set_status("Inject: " + error);
        g_busy = false;
        return;
    }
    if (g_payload != nullptr && g_payload->ready()) {
        LOG_INFO("inject: the executor image is already running in the client");
        set_mode(2);
        set_status("Injected: the executor image is already running in the client.");
        g_busy = false;
        return;
    }

    // The gate's verdict is logged, and the explicit Inject button injects
    // even when the gate finds something that could make it detectable (Run
    // script still injects only when the gate is clear unless the executor is
    // already running).
    aether::InjectCheck check;
    aether::check_injection(*g_process, check);
    if (check.detectable()) {
        LOG_WARN("inject: gate says %s; injecting anyway", check.verdict().c_str());
    } else {
        LOG_INFO("inject: gate says %s", check.verdict().c_str());
    }

    if (g_payload == nullptr) g_payload = new aether::InjectedPayload();
    set_status("Inject: injecting the executor image...");
    std::string inject_error;
    if (!g_payload->start(*g_process, inject_error) || !g_payload->ready()) {
        LOG_ERR("inject: %s", inject_error.c_str());
        set_status("Inject failed: " +
                   (inject_error.empty() ? std::string("the executor image did not start")
                                         : inject_error));
        g_busy = false;
        return;
    }
    const aether::ExecResult& exec = g_payload->result();
    LOG_INFO("inject: the executor image is running in the client (pid %u, %s)",
             g_process->pid(), exec.image_path.c_str());
    g_process->set_injection_state("inject button: injected", true);
    g_process->set_mapped_image(aether::mapped_image_summary(
        exec.image_path, g_payload->base(), exec.image_bytes, g_payload->headers_zeroed(),
        g_payload->headers_zero_error()));
    g_process->set_executor_start(g_payload->start_address(), g_payload->start_in_module(),
                                  g_payload->start_module(), g_payload->entry_address(),
                                  g_payload->thread_name());
    g_process->set_integrity_report(aether::integrity_summary(g_payload->integrity()));
    g_process->set_in_client_writes(g_payload->writes(), g_payload->client_thread());
    g_process->set_in_client_calls(g_payload->calls(), g_payload->client_thread());
    set_mode(2);
    set_status("Injected: the executor image is running in the client. Click Run script to run Lua.");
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
        LOG_WARN("script: %s", error.c_str());
        set_status("Run script: " + error);
        g_busy = false;
        return;
    }

    // An executor image injected with the Inject button (or by an earlier Run
    // script) is used as it is, even if the gate finds something now.
    // Otherwise the gate decides: when it finds something detectable, the
    // script runs in the local Lua host instead.
    if (g_payload == nullptr || !g_payload->ready()) {
        aether::InjectCheck check;
        aether::check_injection(*g_process, check);
        if (!check.detectable()) {
            if (g_payload == nullptr) g_payload = new aether::InjectedPayload();
            std::string inject_error;
            set_status("Run script: injecting the executor image...");
            if (!g_payload->start(*g_process, inject_error)) {
                LOG_WARN("inject: %s; running the script in the local Lua host",
                         inject_error.c_str());
            }
        } else {
            LOG_INFO("inject: gate says %s; running the script in the local Lua host",
                     check.verdict().c_str());
        }
    }
    if (g_payload != nullptr && g_payload->ready()) {
        set_mode(2);
        set_status("Run script: running the script inside the client...");
        // The write API's offsets and roots go to the executor with the
        // script, so its Lua API writes the properties from inside the client.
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
        if (ok) {
            set_status("Script finished inside the client.");
        } else {
            LOG_WARN("script: %s", run_error.c_str());
            set_status("Script error: " + run_error);
        }
        g_busy = false;
        return;
    }

    set_status("Run script: running the script in the local Lua host...");
    if (!g_host->execute("script.lua", source, error)) {
        LOG_WARN("script: %s", error.c_str());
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

// --- opening and saving scripts ----------------------------------------------

void open_script() {
    wchar_t file[1024] = {};
    OPENFILENAMEW dialog{};
    dialog.lStructSize = sizeof(dialog);
    dialog.hwndOwner = g_window;
    dialog.lpstrFilter = L"Lua scripts (*.lua)\0*.lua\0All files (*.*)\0*.*\0";
    dialog.nFilterIndex = 1;
    dialog.lpstrFile = file;
    dialog.nMaxFile = 1024;
    dialog.lpstrTitle = L"Open script";
    dialog.Flags = OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
    if (!GetOpenFileNameW(&dialog)) return;

    std::ifstream stream(std::filesystem::path(file), std::ios::binary);
    if (!stream) {
        LOG_WARN("open: could not read %ls", file);
        set_status("Could not open the script file.");
        return;
    }
    std::string text((std::istreambuf_iterator<char>(stream)), std::istreambuf_iterator<char>());
    if (g_script != nullptr) {
        SetWindowTextW(g_script, aether::utf8_to_wide(text).c_str());
    }
    const std::string name = aether::wide_to_utf8(file);
    LOG_INFO("open: loaded \"%s\" (%zu bytes)", name.c_str(), text.size());
    set_status("Opened " + name + ".");
}

void save_script() {
    wchar_t file[1024] = L"script.lua";
    OPENFILENAMEW dialog{};
    dialog.lStructSize = sizeof(dialog);
    dialog.hwndOwner = g_window;
    dialog.lpstrFilter = L"Lua scripts (*.lua)\0*.lua\0All files (*.*)\0*.*\0";
    dialog.nFilterIndex = 1;
    dialog.lpstrFile = file;
    dialog.nMaxFile = 1024;
    dialog.lpstrTitle = L"Save script";
    dialog.lpstrDefExt = L"lua";
    dialog.Flags = OFN_EXPLORER | OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
    if (!GetSaveFileNameW(&dialog)) return;

    std::wstring wide;
    if (g_script != nullptr) {
        const int length = GetWindowTextLengthW(g_script);
        wide.resize(static_cast<std::size_t>(length) + 1);
        GetWindowTextW(g_script, wide.data(), length + 1);
        wide.resize(static_cast<std::size_t>(length));
    }
    const std::string text = aether::wide_to_utf8(wide);
    std::ofstream stream(std::filesystem::path(file), std::ios::binary | std::ios::trunc);
    if (!stream) {
        LOG_WARN("save: could not write %ls", file);
        set_status("Could not write the script file.");
        return;
    }
    stream.write(text.data(), static_cast<std::streamsize>(text.size()));
    if (!stream) {
        LOG_WARN("save: could not write %ls", file);
        set_status("Could not write the script file.");
        return;
    }
    const std::string name = aether::wide_to_utf8(file);
    LOG_INFO("save: wrote %zu bytes to \"%s\"", text.size(), name.c_str());
    set_status("Saved " + name + ".");
}

// --- controls and window -------------------------------------------------------
void create_controls(HWND window) {
    const HINSTANCE instance =
        reinterpret_cast<HINSTANCE>(GetWindowLongPtrW(window, GWLP_HINSTANCE));
    auto id = [](int value) { return reinterpret_cast<HMENU>(static_cast<INT_PTR>(value)); };

    for (int i = 0; i < kButtonCount; ++i) {
        g_buttons[i] = CreateWindowExW(
            0, L"BUTTON", kButtons[i].label,
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW, 0, 0, 10, 10, window,
            reinterpret_cast<HMENU>(static_cast<INT_PTR>(kButtons[i].id)), instance, nullptr);
        if (g_buttons[i] != nullptr && g_font_button != nullptr) {
            SendMessageW(g_buttons[i], WM_SETFONT, reinterpret_cast<WPARAM>(g_font_button), TRUE);
        }
    }

    g_script = CreateWindowExW(
        0, L"EDIT", L"print(\"hello\")",
        WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_WANTRETURN |
            ES_LEFT | ES_NOHIDESEL,
        0, 0, 10, 10, window, id(kScriptId), instance, nullptr);
    if (g_script != nullptr) {
        SendMessageW(g_script, EM_SETLIMITTEXT, static_cast<WPARAM>(0x7FFFFFFE), 0);
        if (g_font_mono != nullptr) {
            SendMessageW(g_script, WM_SETFONT, reinterpret_cast<WPARAM>(g_font_mono), TRUE);
        }
    }

    g_output = CreateWindowExW(
        0, L"EDIT", L"",
        WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY |
            ES_LEFT,
        0, 0, 10, 10, window, id(kOutputId), instance, nullptr);
    if (g_output != nullptr && g_font_mono != nullptr) {
        SendMessageW(g_output, WM_SETFONT, reinterpret_cast<WPARAM>(g_font_mono), TRUE);
    }
}

void update_controls() {
    const bool enabled = !g_busy.load();
    if (enabled == g_controls_enabled) return;
    g_controls_enabled = enabled;
    for (HWND button : g_buttons) {
        if (button == nullptr) continue;
        EnableWindow(button, enabled ? TRUE : FALSE);
        InvalidateRect(button, nullptr, TRUE);
    }
}

LRESULT CALLBACK window_proc(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
    switch (message) {
    case WM_CREATE:
        create_theme();
        create_controls(window);
        SetTimer(window, 1, 200, nullptr);
        return 0;
    case WM_SIZE:
        layout(window);
        InvalidateRect(window, nullptr, FALSE);
        return 0;
    case WM_GETMINMAXINFO: {
        auto* info = reinterpret_cast<MINMAXINFO*>(lparam);
        info->ptMinTrackSize.x = 620;
        info->ptMinTrackSize.y = 460;
        return 0;
    }
    case WM_ERASEBKGND:
        return 1;
    case WM_PAINT:
        paint_window(window);
        return 0;
    case WM_CTLCOLOREDIT:
    case WM_CTLCOLORSTATIC: {
        const HWND control = reinterpret_cast<HWND>(lparam);
        const HDC dc = reinterpret_cast<HDC>(wparam);
        if (control == g_script || control == g_output) {
            SetTextColor(dc, kText);
            SetBkColor(dc, kInput);
            return reinterpret_cast<LRESULT>(g_brush_input);
        }
        SetTextColor(dc, kText);
        SetBkColor(dc, kBg);
        return reinterpret_cast<LRESULT>(g_brush_bg);
    }
    case WM_DRAWITEM:
        draw_button(reinterpret_cast<const DRAWITEMSTRUCT*>(lparam));
        return TRUE;
    case WM_TIMER:
        refresh_output();
        update_controls();
        return 0;
    case kMessageStatus:
        show_pending_status();
        refresh_output();
        update_controls();
        return 0;
    case WM_COMMAND: {
        const int id = LOWORD(wparam);
        const int code = HIWORD(wparam);
        if (id == kScriptId && code == EN_CHANGE) {
            InvalidateRect(window, nullptr, FALSE);
            return 0;
        }
        if (code != BN_CLICKED) return 0;
        switch (id) {
        case kInjectId:
            if (!g_busy.exchange(true)) {
                update_controls();
                std::thread([]() { inject_worker(); }).detach();
            }
            return 0;
        case kRunId:
            if (!g_busy.exchange(true)) {
                update_controls();
                const int length = g_script != nullptr ? GetWindowTextLengthW(g_script) : 0;
                std::wstring text(static_cast<std::size_t>(length) + 1, L'\0');
                if (g_script != nullptr && length > 0) {
                    GetWindowTextW(g_script, text.data(), length + 1);
                }
                text.resize(static_cast<std::size_t>(length));
                const std::string source = aether::wide_to_utf8(text);
                std::thread([source]() { run_worker(source); }).detach();
            }
            return 0;
        case kDiscoverId:
            if (!g_busy.exchange(true)) {
                update_controls();
                std::thread([]() { do_discover(); }).detach();
            }
            return 0;
        case kSaveOffsetsId:
            if (!g_busy.exchange(true)) {
                update_controls();
                std::thread([]() { do_save(); }).detach();
            }
            return 0;
        case kOpenId:
            open_script();
            return 0;
        case kSaveScriptId:
            save_script();
            return 0;
        case kClearId:
            clear_output_views();
            return 0;
        default:
            return 0;
        }
    }
    case WM_CLOSE:
        DestroyWindow(window);
        return 0;
    case WM_DESTROY:
        KillTimer(window, 1);
        destroy_theme();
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
    window_class.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));  // IDC_ARROW
    window_class.hbrBackground = nullptr;
    window_class.lpszClassName = L"RuntimeBrokerWindow";
    if (RegisterClassW(&window_class) == 0) return 1;

    g_window = CreateWindowExW(0, window_class.lpszClassName, L"Runtime Broker",
                               WS_OVERLAPPEDWINDOW | WS_VISIBLE | WS_CLIPCHILDREN, CW_USEDEFAULT,
                               CW_USEDEFAULT, 1080, 760, nullptr, nullptr, instance, nullptr);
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
