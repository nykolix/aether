#pragma once

#include <chrono>
#include <cstdarg>
#include <cstddef>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "scrub.hpp"

namespace aether {

// How many output lines are kept for the dashboard's output pane.
inline constexpr std::size_t kOutputHistoryLines = 256;

// The last output lines: every log line and every script print is kept here so
// the dashboard's output pane can show them, newest at the bottom.
inline std::vector<std::string>& output_history() {
    static std::vector<std::string> lines;
    return lines;
}

inline void record_output(const std::string& text) {
    std::vector<std::string>& lines = output_history();
    lines.push_back(text);
    if (lines.size() > kOutputHistoryLines) {
        const std::size_t overflow = lines.size() - kOutputHistoryLines;
        lines.erase(lines.begin(), lines.begin() + static_cast<std::ptrdiff_t>(overflow));
    }
}

// The log file: when one is open (--log), every log line and script print is
// also appended to it with a timestamp and flushed per line, so the file can be
// read back afterwards and while the loader is still going.
inline std::ofstream& log_stream() {
    static std::ofstream stream;
    return stream;
}

inline std::string log_timestamp() {
    const auto now = std::chrono::system_clock::now();
    const std::time_t seconds = std::chrono::system_clock::to_time_t(now);
    const long millis = static_cast<long>(
        std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count() %
        1000);
    std::tm parts{};
    localtime_s(&parts, &seconds);
    char date_text[64];
    std::strftime(date_text, sizeof(date_text), "%Y-%m-%d %H:%M:%S", &parts);
    char stamp[80];
    std::snprintf(stamp, sizeof(stamp), "%s.%03ld", date_text, millis);
    return stamp;
}

// Opens the log file for appending; false when it cannot be opened.
inline bool open_log_file(const std::wstring& path) {
    if (path.empty()) return false;
    std::ofstream& stream = log_stream();
    if (stream.is_open()) stream.close();
    stream.clear();
    stream.open(std::filesystem::path(path), std::ios::out | std::ios::app | std::ios::binary);
    return stream.is_open();
}

inline bool log_file_open() {
    return log_stream().is_open();
}

inline void close_log_file() {
    std::ofstream& stream = log_stream();
    if (stream.is_open()) stream.close();
}

inline void append_log_file(const std::string& line) {
    std::ofstream& stream = log_stream();
    if (!stream.is_open()) return;
    stream << log_timestamp() << ' ' << line << '\n';
    stream.flush();
}

inline void log_line(const char* tag, const char* format, ...) {
    char text[1024];
    std::va_list args;
    va_start(args, format);
    std::vsnprintf(text, sizeof(text), format, args);
    va_end(args);
    // The tag may have been scrubbed in the loader's image; decode it for use.
    const std::string line = "[" + unscrub(tag) + "] " + text;
    std::printf("%s\n", line.c_str());
    std::fflush(stdout);
    record_output(line);
    append_log_file(line);
}

inline void log_raw(const std::string& text) {
    std::printf("%s\n", text.c_str());
    std::fflush(stdout);
    record_output(text);
    append_log_file(text);
}

// The report file: when one is open (--report <path>), every line of the
// --stealth report is also appended to it with a timestamp and flushed per
// line, so the report can be read back afterwards; the report still goes to
// the console.
inline std::ofstream& report_stream() {
    static std::ofstream stream;
    return stream;
}

inline bool open_report_file(const std::wstring& path) {
    if (path.empty()) return false;
    std::ofstream& stream = report_stream();
    if (stream.is_open()) stream.close();
    stream.clear();
    stream.open(std::filesystem::path(path), std::ios::out | std::ios::app | std::ios::binary);
    return stream.is_open();
}

inline void close_report_file() {
    std::ofstream& stream = report_stream();
    if (stream.is_open()) stream.close();
}

inline void report_print(const char* format, ...) {
    char text[2048];
    std::va_list args;
    va_start(args, format);
    const int written = std::vsnprintf(text, sizeof(text), format, args);
    va_end(args);
    std::printf("%s", text);
    std::fflush(stdout);
    std::ofstream& stream = report_stream();
    if (!stream.is_open()) return;
    stream << log_timestamp() << ' ' << text;
    if (written <= 0 || static_cast<std::size_t>(written) >= sizeof(text) ||
        text[static_cast<std::size_t>(written) - 1] != '\n') {
        stream << '\n';
    }
    stream.flush();
}

}  // namespace aether

// The tag of an info line: a neutral word, so the console and any --log file do
// not say "aether" on every line.
#define LOG_INFO(fmt, ...)  ::aether::log_line("runtime", fmt, ##__VA_ARGS__)
#define LOG_WARN(fmt, ...)  ::aether::log_line("warning", fmt, ##__VA_ARGS__)
#define LOG_ERR(fmt, ...)   ::aether::log_line("error", fmt, ##__VA_ARGS__)
