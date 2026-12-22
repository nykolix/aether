#pragma once

#include "common.hpp"
#include "tree.hpp"

namespace aether {

// What the dashboard shows besides the output lines: the attached process, the
// client version and offsets source, the injection gate verdict, and the live
// session counters.
struct DashboardInfo {
    std::uint32_t pid = 0;
    std::string version;
    std::string offsets_source;
    std::string injection_state;
    bool injected = false;
    std::uint64_t syscalls = 0;
    std::uint64_t reads = 0;
    std::uint64_t decoys = 0;
    std::uint64_t bursts = 0;
    std::uint64_t opens = 0;
    std::uint64_t failed_reads = 0;
    // The in-client activity: the writes the executor's thread made, that
    // thread's id, the client method calls, the loops started and whether one
    // is running, and the integrity bypass re-applications.
    std::uint64_t in_client_writes = 0;
    std::uint32_t client_thread = 0;
    std::uint32_t in_client_calls = 0;
    std::uint32_t loops_started = 0;
    bool loop_running = false;
    std::uint64_t integrity_reapplied = 0;
};

// The full-screen console dashboard: drawn with box-drawing characters on the
// alternate screen buffer and refreshed while the loader runs. `close` restores
// the screen and the cursor, back to the prompt.
class Dashboard {
public:
    Dashboard() = default;
    ~Dashboard();
    Dashboard(const Dashboard&) = delete;
    Dashboard& operator=(const Dashboard&) = delete;

    // Switches to the full-screen view; false when no console is attached.
    bool open();
    bool is_open() const { return open_; }
    // Redraws the whole frame from `info` and the recent output lines.
    void draw(const DashboardInfo& info, const std::vector<std::string>& lines);
    // Draws the instance tree browser: the tree on the left, the selected
    // instance's details on the right.
    void draw_tree(const InstanceTree& tree);
    void close();

private:
    HANDLE output_ = nullptr;
    DWORD original_mode_ = 0;
    UINT original_codepage_ = 0;
    bool open_ = false;
};

}  // namespace aether
