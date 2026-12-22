#include "dashboard.hpp"

#ifndef ENABLE_VIRTUAL_TERMINAL_PROCESSING
#define ENABLE_VIRTUAL_TERMINAL_PROCESSING 0x0004
#endif

namespace aether {
namespace {

void write_out(HANDLE output, const std::string& text) {
    DWORD written = 0;
    WriteConsoleA(output, text.data(), static_cast<DWORD>(text.size()), &written, nullptr);
}

// One UTF-8 sequence's length from its first byte.
std::size_t sequence_length(unsigned char first) {
    if ((first & 0x80) == 0) return 1;
    if ((first & 0xE0) == 0xC0) return 2;
    if ((first & 0xF0) == 0xE0) return 3;
    if ((first & 0xF8) == 0xF0) return 4;
    return 1;
}

// Display columns: continuation bytes are not columns.
int columns(const std::string& text) {
    int count = 0;
    for (const char c : text) {
        if ((static_cast<unsigned char>(c) & 0xC0) != 0x80) ++count;
    }
    return count;
}

// Clips `text` to `width` columns without cutting a UTF-8 sequence in half.
std::string clip(const std::string& text, int width) {
    if (width <= 0) return {};
    int used = 0;
    std::size_t cut = 0;
    while (cut < text.size() && used < width) {
        const std::size_t length = sequence_length(static_cast<unsigned char>(text[cut]));
        cut += length <= text.size() - cut ? length : text.size() - cut;
        ++used;
    }
    return text.substr(0, cut);
}

// Pads (or clips) to exactly `width` columns.
std::string pad(const std::string& text, int width) {
    const std::string clipped = clip(text, width);
    const int used = columns(clipped);
    if (used >= width) return clipped;
    return clipped + std::string(static_cast<std::size_t>(width - used), ' ');
}

// Whether a tree row has a following sibling at its depth.
bool has_next_sibling(const std::vector<InstanceTree::Row>& rows, std::size_t index) {
    const int depth = rows[index].depth;
    for (std::size_t j = index + 1; j < rows.size(); ++j) {
        if (rows[j].depth < depth) return false;
        if (rows[j].depth == depth) return true;
    }
    return false;
}

// The parent of a tree row: the nearest row above it at depth - 1.
std::size_t parent_row(const std::vector<InstanceTree::Row>& rows, std::size_t index) {
    const int depth = rows[index].depth;
    if (depth == 0) return rows.size();
    for (std::size_t j = index; j-- > 0;) {
        if (rows[j].depth == depth - 1) return j;
    }
    return rows.size();
}

// One tree line: the branch glyphs for its ancestors and itself, the expand
// marker, its name and its class.
std::string tree_row_text(const std::vector<InstanceTree::Row>& rows, std::size_t index) {
    const InstanceTree::Row& row = rows[index];
    std::string text;
    if (row.depth > 0) {
        std::vector<std::size_t> ancestors;
        std::size_t current = index;
        while (true) {
            const std::size_t parent = parent_row(rows, current);
            if (parent == rows.size()) break;
            ancestors.push_back(parent);
            current = parent;
        }
        std::reverse(ancestors.begin(), ancestors.end());
        for (const std::size_t ancestor : ancestors) {
            text += has_next_sibling(rows, ancestor) ? "\u2502 " : "  ";
        }
        text += has_next_sibling(rows, index) ? "\u251C\u2500" : "\u2514\u2500";
    }
    text += row.expanded ? "\u25BE " : "\u25B8 ";
    if (!row.name.empty() && !row.class_name.empty()) {
        text += row.name + " (" + row.class_name + ")";
    } else if (!row.name.empty()) {
        text += row.name;
    } else {
        text += row.class_name;
    }
    return text;
}

}  // namespace

Dashboard::~Dashboard() {
    close();
}

bool Dashboard::open() {
    if (open_) return true;
    const HANDLE output = GetStdHandle(STD_OUTPUT_HANDLE);
    if (output == nullptr || output == INVALID_HANDLE_VALUE) return false;

    DWORD mode = 0;
    if (!GetConsoleMode(output, &mode)) return false;  // not a console

    original_codepage_ = GetConsoleOutputCP();
    SetConsoleOutputCP(CP_UTF8);
    if (!SetConsoleMode(output, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING)) {
        if (original_codepage_ != 0) SetConsoleOutputCP(original_codepage_);
        return false;
    }

    output_ = output;
    original_mode_ = mode;
    open_ = true;

    // Alternate screen buffer, cleared, cursor hidden.
    write_out(output_, std::string("\x1B[?1049h\x1B[2J\x1B[H\x1B[?25l"));
    return true;
}

void Dashboard::draw(const DashboardInfo& info, const std::vector<std::string>& lines) {
    if (!open_ || output_ == nullptr) return;

    CONSOLE_SCREEN_BUFFER_INFO buffer{};
    if (!GetConsoleScreenBufferInfo(output_, &buffer)) return;
    const int width = static_cast<int>(buffer.srWindow.Right - buffer.srWindow.Left) + 1;
    const int height = static_cast<int>(buffer.srWindow.Bottom - buffer.srWindow.Top) + 1;
    if (width < 48 || height < 11) return;

    // The box-drawing rule between the pane's corners.
    std::string rule;
    for (int i = 0; i < width - 2; ++i) rule += "\u2500";

    std::string frame;

    // Row 1: title bar: pid, client version, offsets source.
    const std::string title = " Runtime Broker  pid " + std::to_string(info.pid) + "  client " +
                              info.version + "  offsets: " +
                              (info.offsets_source.empty() ? "none" : info.offsets_source);
    frame += "\x1B[1;1H\x1B[2K\x1B[7m" + pad(title, width) + "\x1B[0m";

    // Row 2: the READ-ONLY / INJECTED badge beside the injection gate verdict.
    const std::string badge = info.injected ? " INJECTED " : " READ-ONLY ";
    const std::string verdict = info.injection_state.empty() ? "not run" : info.injection_state;
    frame += "\x1B[2;1H\x1B[2K\x1B[7m" + badge + "\x1B[0m" +
             pad("  gate: " + verdict, width - columns(badge));

    // Row 3: six fixed-column labelled counters.
    const int cell = width / 6;
    std::string counters;
    auto add_counter = [&](const char* label, std::uint64_t value) {
        counters += pad(std::string(" ") + label + " " + std::to_string(value), cell);
    };
    add_counter("syscalls", info.syscalls);
    add_counter("reads", info.reads);
    add_counter("decoys", info.decoys);
    add_counter("bursts", info.bursts);
    add_counter("opens", info.opens);
    add_counter("failed", info.failed_reads);
    frame += "\x1B[3;1H\x1B[2K" + pad(counters, width);

    // Row 4: the in-client activity: writes by the executor's thread, method
    // calls, whether a loop is running and the integrity bypass re-applies.
    std::string activity = " in-client: ";
    activity += std::to_string(static_cast<unsigned long long>(info.in_client_writes)) + " writes";
    if (info.client_thread != 0) {
        activity += " (thread " + std::to_string(info.client_thread) + ")";
    }
    activity += "  " + std::to_string(info.in_client_calls) + " calls";
    if (info.loop_running) {
        activity += "  loop: running";
    } else if (info.loops_started > 0) {
        activity += "  loop: not running";
    } else {
        activity += "  loop: none";
    }
    activity += "  " + std::to_string(static_cast<unsigned long long>(info.integrity_reapplied)) +
                " bypass re-applies";
    frame += "\x1B[4;1H\x1B[2K" + pad(activity, width);

    // Rows 5 and height-1: the output pane's borders; rows 6 to height-2: the
    // pane itself, newest output line at the bottom.
    frame += "\x1B[5;1H\x1B[2K\u250C" + rule + "\u2510";

    const int inner_rows = height - 7;
    const int inner_width = width - 4;
    const std::size_t first = lines.size() > static_cast<std::size_t>(inner_rows)
                                  ? lines.size() - static_cast<std::size_t>(inner_rows)
                                  : 0;
    for (int row = 0; row < inner_rows; ++row) {
        const std::size_t index = first + static_cast<std::size_t>(row);
        const std::string content = index < lines.size() ? lines[index] : std::string();
        frame += "\x1B[" + std::to_string(6 + row) + ";1H\x1B[2K\u2502 " +
                 pad(content, inner_width) + " \u2502";
    }

    frame += "\x1B[" + std::to_string(height - 1) + ";1H\x1B[2K\u2514" + rule + "\u2518";

    // The bottom key bar.
    frame += "\x1B[" + std::to_string(height) + ";1H\x1B[2K\x1B[7m" +
             pad(" Esc closes it", width) + "\x1B[0m";

    write_out(output_, frame);
}

void Dashboard::draw_tree(const InstanceTree& tree) {
    if (!open_ || output_ == nullptr) return;

    CONSOLE_SCREEN_BUFFER_INFO buffer{};
    if (!GetConsoleScreenBufferInfo(output_, &buffer)) return;
    const int width = static_cast<int>(buffer.srWindow.Right - buffer.srWindow.Left) + 1;
    const int height = static_cast<int>(buffer.srWindow.Bottom - buffer.srWindow.Top) + 1;
    if (width < 48 || height < 10) return;

    // The left tree pane takes two thirds, the right details pane the rest, with a
    // vertical rule between them; the bottom row is the key bar.
    const int left_width = (width * 2) / 3;
    const int right_width = width - left_width - 1;
    const int pane_rows = height - 1;

    const std::vector<InstanceTree::Row>& rows = tree.rows();
    const std::size_t selected = tree.selected();
    const std::size_t visible = static_cast<std::size_t>(pane_rows);
    const std::size_t first = selected >= visible ? selected - visible + 1 : 0;

    // The details of the selected instance.
    const InstanceTree::Details& details = tree.details();
    auto vector_line = [](const char* label, bool has, const float values[3]) {
        if (!has) return std::string(" ") + label + ": -";
        char text[128];
        std::snprintf(text, sizeof(text), " %s: %.2f, %.2f, %.2f", label, values[0], values[1],
                      values[2]);
        return std::string(text);
    };
    auto number_line = [](const char* label, bool has, float value) {
        if (!has) return std::string(" ") + label + ": -";
        char text[128];
        std::snprintf(text, sizeof(text), " %s: %.2f", label, value);
        return std::string(text);
    };

    char address_text[64];
    std::snprintf(address_text, sizeof(address_text), " Address: 0x%llX",
                  static_cast<unsigned long long>(details.address));
    std::string detail_lines[8];
    detail_lines[0] = " Name: " + (details.name.empty() ? std::string("-") : details.name);
    detail_lines[1] =
        " ClassName: " + (details.class_name.empty() ? std::string("-") : details.class_name);
    detail_lines[2] = address_text;
    detail_lines[3] = vector_line("Position", details.has_position, details.position);
    detail_lines[4] = vector_line("Size", details.has_size, details.size);
    detail_lines[5] = vector_line("Color", details.has_color, details.color);
    detail_lines[6] = number_line("Health", details.has_health, details.health);
    detail_lines[7] = number_line("MaxHealth", details.has_max_health, details.max_health);

    std::string frame;
    for (int row = 0; row < pane_rows; ++row) {
        const std::size_t index = first + static_cast<std::size_t>(row);
        const bool has_row = index < rows.size();
        const std::string left = has_row ? tree_row_text(rows, index) : std::string();
        const std::string right = row < 8 ? detail_lines[row] : std::string();

        frame += "\x1B[" + std::to_string(row + 1) + ";1H\x1B[2K";
        if (has_row && index == selected) {
            frame += "\x1B[7m" + pad(left, left_width) + "\x1B[0m";
        } else {
            frame += pad(left, left_width);
        }
        frame += "\u2502" + pad(right, right_width);
    }

    frame += "\x1B[" + std::to_string(height) + ";1H\x1B[2K\x1B[7m" +
             pad(" arrows move  Enter expand/collapse  Tab back  Esc closes", width) +
             "\x1B[0m";

    write_out(output_, frame);
}

void Dashboard::close() {
    if (!open_) return;
    write_out(output_, std::string("\x1B[?25h\x1B[?1049l"));
    if (output_ != nullptr) SetConsoleMode(output_, original_mode_);
    if (original_codepage_ != 0) SetConsoleOutputCP(original_codepage_);
    open_ = false;
    output_ = nullptr;
}

}  // namespace aether
