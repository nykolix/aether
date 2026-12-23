#include "common.hpp"
#include "audit.hpp"
#include "dashboard.hpp"
#include "disguise.hpp"
#include "driver.hpp"
#include "entry.hpp"
#include "inject.hpp"
#include "integrity.hpp"
#include "log.hpp"
#include "lua_host.hpp"
#include "markers.hpp"
#include "process.hpp"
#include "profile.hpp"
#include "reexec.hpp"
#include "roblox.hpp"
#include "scan.hpp"
#include "scrub.hpp"
#include "self_check.hpp"
#include "stealth.hpp"
#include "tree.hpp"

#include <cwchar>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>

namespace {

struct Options {
    std::wstring process_name = L"RobloxPlayerBeta.exe";
    std::vector<std::wstring> scripts;
    std::string offsets_override;
    std::string scan_pattern;
    std::wstring profile = aether::kDefaultProfile;
    bool profile_given = false;  // --profile was given (no legacy fallback)
    std::wstring log_path;
    std::wstring hub_dir;
    std::string stealth_profile = "balanced";
    std::wstring driver_path;
    std::uint32_t wait_seconds = 120;
    bool dump = false;
    bool stealth = false;
    bool audit = false;
    bool discover = false;
    bool save = false;
    bool inject = false;
    bool inject_force = false;
    bool watch = false;
    std::vector<std::wstring> loop_paths;
    std::wstring report_path;
    bool hold = false;
    std::optional<std::uint32_t> decoys;
    std::uint32_t rate = 0;
};

void print_usage() {
    std::printf(
        "aether - external, read-only Roblox script runner\n"
        "\n"
        "usage: aether [options]\n"
        "\n"
        "  --exe <name>       process to attach to (default RobloxPlayerBeta.exe)\n"
        "  --script <path>    Lua file to run; may be given more than once\n"
        "  --loop <path>      run that script as a background loop in the in-client\n"
        "                     executor (may be given more than once: four loops at\n"
        "                     most, each with its own request slot in the mailbox):\n"
        "                     it keeps running while the loader runs, its prints and\n"
        "                     write count are shown, and it stops when the loader\n"
        "                     exits or Esc is pressed\n"
        "  --hub <dir>        run every .lua file in this folder at startup, in name\n"
        "                     order; a missing or unreadable folder is logged and skipped\n"
        "  --offsets <spec>   client offsets, e.g.\n"
        "                     name=0x48,parent=0x50,children=0x58,class=0x18,datamodel=0x2F1A4C0\n"
        "  --profile <path>   offsets profile file (default runtime.offsets, with the\n"
        "                     legacy aether.offsets still loaded when runtime.offsets\n"
        "                     does not exist); loaded before\n"
        "                     the signature scan, --offsets overrides it\n"
        "  --scan <pattern>   find an AOB pattern in the client and print its hits\n"
        "  --discover         scan the module with the AOB offset signatures, print\n"
        "                     what matched and the offsets found, and exit\n"
        "  --save              with --discover: write the offsets to the profile file\n"
        "  --dump             list the direct children of game (the services) and exit\n"
        "  --decoys <n>       decoy reads per real read (overrides the stealth profile;\n"
        "                     0 disables them)\n"
        "  --rate <n>         cap read syscalls at n per second, sleeping briefly when\n"
        "                     the cap would be crossed (0 = no cap)\n"
        "  --driver <path>    small kernel helper driver (.sys): loaded on demand with\n"
        "                     NtLoadDriver, opens the client inside the kernel and reads,\n"
        "                     queries and writes through it (no process handle in\n"
        "                     Aether's handle table), and stopped on exit; when it cannot\n"
        "                     be loaded or refuses, reads and writes fall back to the\n"
        "                     user-mode handles\n"
        "  --stealth-profile <name>  stealth preset: quiet, balanced (default) or paranoid;\n"
        "                     sets decoys, pauses, burst caps, guard pause cap and the\n"
        "                     latency back-off factor together\n"
        "  --inject           inject only if the pre-injection check finds nothing that\n"
        "                     would make it detectable (guard, guard pages, guard driver);\n"
        "                     otherwise stay external, read-only, and log why\n"
        "  --inject-force    inject even when the check finds something detectable: it\n"
        "                     logs what was found and injects anyway (may be seen;\n"
        "                     not meant to be undetectable)\n"
        "  --stealth           print a stealth read session report (handle rights, opens\n"
        "                     and closes, syscalls, chunk sizes, timing; confirms no\n"
        "                     writes or page protection changes) when the run ends;\n"
        "                     alone, probe the game, print the report and exit\n"
        "  --audit            with --stealth: print a checklist of what a scan can see at\n"
        "                     the end (open handles, the mapped image, the patched check\n"
        "                     sites and page protection changes, telltale strings, the\n"
        "                     thread's start address and name, the temp copy, the profile\n"
        "                     file on disk, the driver's device and service), each clear,\n"
        "                     visible or unknown (...)\n"
        "  --log <path>       also append every log line and script print to this file,\n"
        "                     timestamped and flushed per line\n"
        "  --report <path>    also append the --stealth report lines to this file,\n"
        "                     timestamped and flushed per line\n"
        "  --hold             after the scripts finish, keep the loader running (pumping\n"
        "                     the dashboard and re-applying the integrity bypass) until\n"
        "                     Esc is pressed\n"
        "  --watch            re-run a --script file when it changes on disk (its\n"
        "                     modification time or size changes), in the same Lua host\n"
        "  --wait <seconds>   how long to wait for the game process (default 120)\n"
        "  --cli              stay in the console version even with no other option\n"
        "                     (with no arguments aether.exe opens the window app)\n"
        "  --help             this text\n"
        "\n"
        "Without --script, Lua is read from stdin, one chunk per line\n"
        "(with --stealth alone, the loader probes the game, prints the report and exits).\n");
}

bool load_text_file(const std::wstring& path, std::string& out) {
    std::ifstream stream(std::filesystem::path(path), std::ios::binary);
    if (!stream) return false;
    out.assign(std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>());
    return true;
}

// --hub: the .lua files in a folder, in name order. Returns false when the
// folder is missing or cannot be read.
bool hub_scripts(const std::wstring& directory, std::vector<std::wstring>& out) {
    out.clear();
    if (directory.empty()) return false;
    const std::filesystem::path folder(directory);
    std::error_code error;
    if (!std::filesystem::is_directory(folder, error) || error) return false;

    std::vector<std::pair<std::wstring, std::wstring>> files;  // name, full path
    std::filesystem::directory_iterator iterator(folder, error);
    if (error) return false;
    for (const std::filesystem::directory_iterator end; iterator != end;
         iterator.increment(error)) {
        if (error) return false;
        std::error_code entry_error;
        if (!iterator->is_regular_file(entry_error) || entry_error) continue;
        const std::filesystem::path& path = iterator->path();
        if (path.extension() != L".lua") continue;
        files.emplace_back(path.filename().wstring(), path.wstring());
    }
    if (error) return false;

    std::sort(files.begin(), files.end(),
              [](const std::pair<std::wstring, std::wstring>& a,
                 const std::pair<std::wstring, std::wstring>& b) { return a.first < b.first; });
    out.reserve(files.size());
    for (const auto& file : files) out.push_back(file.second);
    return true;
}

void dump_tree(const aether::Game& game) {
    std::vector<std::uintptr_t> services;
    game.children_of(game.data_model(), services);
    LOG_INFO("game has %zu direct children", services.size());
    for (const std::uintptr_t service : services) {
        std::string name;
        std::string class_name;
        game.name_of(service, name);
        game.class_of(service, class_name);
        std::printf("  %-24s %s\n", name.c_str(), class_name.c_str());
    }
    std::fflush(stdout);
}

aether::DashboardInfo dashboard_info(const aether::Process& process, const std::string& version) {
    aether::DashboardInfo info;
    info.pid = process.pid();
    info.version = version;
    info.offsets_source = std::string(process.offsets_source());
    info.injection_state = std::string(process.injection_state());
    info.injected = process.injected();
    const auto& stats = process.stats();
    info.syscalls = stats.syscalls;
    info.reads = stats.read_syscalls;
    info.decoys = stats.decoys;
    info.bursts = stats.bursts;
    info.opens = stats.opens;
    info.failed_reads = stats.failed_reads;
    // The in-client activity for the same screen: writes, method calls, the
    // loop and the integrity bypass re-applications.
    info.in_client_writes = process.in_client_writes();
    info.client_thread = process.client_thread_id();
    info.in_client_calls = process.in_client_calls();
    info.loops_started = process.loops_started();
    info.loop_running = process.loop_running();
    info.integrity_reapplied = process.integrity_reapplied();
    return info;
}

// The modification time and size of a --script file, for --watch.
struct WatchStamp {
    std::filesystem::file_time_type time{};
    std::uintmax_t size = 0;
    bool valid = false;
};

WatchStamp file_stamp(const std::wstring& path) {
    WatchStamp stamp;
    std::error_code error;
    const std::filesystem::path file(path);
    stamp.time = std::filesystem::last_write_time(file, error);
    if (error) return {};
    stamp.size = std::filesystem::file_size(file, error);
    if (error) return {};
    stamp.valid = true;
    return stamp;
}

// --watch: re-runs a --script file whose modification time or size changed on
// disk, in the same Lua host. Returns how many files were re-run.
int poll_script_changes(aether::LuaHost& host, const std::vector<std::wstring>& paths,
                        std::vector<WatchStamp>& stamps) {
    // Look at the files at most every 200 ms.
    static std::chrono::steady_clock::time_point last_check{};
    const auto now = std::chrono::steady_clock::now();
    if (last_check != std::chrono::steady_clock::time_point{} &&
        now - last_check < std::chrono::milliseconds(200)) {
        return 0;
    }
    last_check = now;

    int reloaded = 0;
    for (std::size_t i = 0; i < paths.size() && i < stamps.size(); ++i) {
        const WatchStamp stamp = file_stamp(paths[i]);
        if (!stamp.valid) continue;
        if (stamps[i].valid && stamp.time == stamps[i].time && stamp.size == stamps[i].size) {
            continue;
        }
        stamps[i] = stamp;
        std::string source;
        if (!load_text_file(paths[i], source)) {
            LOG_ERR("watch: could not read %ls", paths[i].c_str());
            continue;
        }
        const std::string name = aether::wide_to_utf8(paths[i]);
        LOG_INFO("watch: %s changed; running it again", name.c_str());
        std::string run_error;
        if (!host.execute(name, source, run_error)) {
            LOG_ERR("%s: %s", name.c_str(), run_error.c_str());
        }
        ++reloaded;
    }
    return reloaded;
}

// One key's edge: true on the poll where it went from up to down.
struct KeyState {
    bool down = false;
};

bool key_pressed(int key, KeyState& state) {
    const bool down = (GetAsyncKeyState(key) & 0x8000) != 0;
    const bool pressed = down && !state.down;
    state.down = down;
    return pressed;
}

}  // namespace

int aether::cli_main(int argc, wchar_t** argv) {
    Options options;
    for (int i = 1; i < argc; ++i) {
        const std::wstring_view arg = argv[i];
        auto next = [&]() -> std::wstring { return i + 1 < argc ? argv[++i] : std::wstring(); };
        if (arg == L"--help" || arg == L"-h") {
            print_usage();
            return 0;
        } else if (arg == L"--exe") {
            options.process_name = next();
        } else if (arg == L"--script") {
            options.scripts.push_back(next());
        } else if (arg == L"--offsets") {
            options.offsets_override = aether::wide_to_utf8(next());
        } else if (arg == L"--scan") {
            options.scan_pattern = aether::wide_to_utf8(next());
        } else if (arg == L"--wait") {
            options.wait_seconds = static_cast<std::uint32_t>(std::wcstoul(next().c_str(), nullptr, 10));
        } else if (arg == L"--dump") {
            options.dump = true;
        } else if (arg == L"--stealth") {
            options.stealth = true;
        } else if (arg == L"--audit") {
            options.audit = true;
        } else if (arg == L"--decoys") {
            options.decoys = static_cast<std::uint32_t>(std::wcstoul(next().c_str(), nullptr, 10));
        } else if (arg == L"--rate") {
            options.rate = static_cast<std::uint32_t>(std::wcstoul(next().c_str(), nullptr, 10));
        } else if (arg == L"--driver") {
            options.driver_path = next();
        } else if (arg == L"--stealth-profile") {
            options.stealth_profile = aether::wide_to_utf8(next());
        } else if (arg == L"--discover") {
            options.discover = true;
        } else if (arg == L"--save") {
            options.save = true;
        } else if (arg == L"--profile") {
            options.profile = next();
            options.profile_given = true;
        } else if (arg == L"--log") {
            options.log_path = next();
        } else if (arg == L"--hub") {
            options.hub_dir = next();
        } else if (arg == L"--watch") {
            options.watch = true;
        } else if (arg == L"--loop") {
            options.loop_paths.push_back(next());
        } else if (arg == L"--report") {
            options.report_path = next();
        } else if (arg == L"--hold") {
            options.hold = true;
        } else if (arg == L"--inject") {
            options.inject = true;
        } else if (arg == L"--inject-force") {
            options.inject_force = true;
        } else if (arg == L"--cli") {
            // The entry point already picked the console version for it.
        } else {
            LOG_ERR("unknown option %ls (try --help)", argv[i]);
            return 2;
        }
    }

    // Scrub the loader's own telltale strings in its image with a runtime XOR.
    aether::scrub_image();

    if (!options.log_path.empty() && !aether::open_log_file(options.log_path)) {
        LOG_WARN("log: could not open %ls; logging to the console only", options.log_path.c_str());
    }

    aether::stealth::init();

    // Run from a neutral-named copy when this executable's file name says
    // "aether" or "executor": the copy is started with the same arguments and
    // this process logs the switch and exits; when the copy fails, the run goes
    // on from the original file.
    std::string reexec_report;
    if (aether::reexec_neutral(reexec_report)) {
        LOG_INFO("reexec: %s", reexec_report.c_str());
        aether::close_log_file();
        return 0;
    }
    if (!reexec_report.empty()) {
        LOG_WARN("reexec: %s", reexec_report.c_str());
    }
    // A run that exited abnormally can leave the helper driver's
    // RuntimeBrokerHelper service key behind, and possibly the driver still
    // loaded with the client open in it: at startup, before anything else,
    // stop the driver (NtUnloadDriver) and delete the service key, whether or
    // not --driver is given this time, so a service or driver scan finds
    // neither. The report says what was cleaned up, and a failed cleanup is
    // logged and the run goes on.
    const std::string driver_cleanup = aether::cleanup_leftover_driver();
    if (!driver_cleanup.empty()) LOG_INFO("driver: %s", driver_cleanup.c_str());
    // A loader started from a neutral-named copy removes the other stale
    // copies left in the temp folder; the reexec report says how many were
    // removed (a failed delete is logged).
    std::string cleanup_report;
    aether::remove_stale_copies(cleanup_report);
    if (!cleanup_report.empty()) LOG_INFO("reexec: %s", cleanup_report.c_str());

    // --report <path>: the --stealth report lines also go to this file, with a
    // timestamp and flushed per line; the report still goes to the console.
    if (!options.report_path.empty() && !aether::open_report_file(options.report_path)) {
        LOG_WARN("report: could not open %ls; the report goes to the console only",
                 options.report_path.c_str());
    }

    LOG_INFO("RuntimeBroker 0.1 - external, read-only Roblox script runner");

    // 1. Wait for the game and attach with the smallest useful access mask.
    aether::Process process;
    process.set_driver_cleanup(driver_cleanup);
    // The stealth preset tunes the decoys, pauses, burst caps, guard pause cap
    // and the latency back-off factor together (balanced when not given).
    aether::StealthProfile profile;
    if (!aether::stealth_profile(options.stealth_profile, profile)) {
        LOG_WARN("stealth profile: unknown name \"%s\"; using balanced",
                 options.stealth_profile.c_str());
    }
    process.set_profile(profile);
    if (options.decoys) process.set_decoys(*options.decoys);
    // Cap how fast read syscalls go out (0 = no cap).
    process.set_rate(options.rate);
    // The kernel helper driver: when it loads, the driver opens the client in
    // the kernel and reads through it (no process handle in Aether's pid).
    process.set_driver(options.driver_path);
    // Disguise the loader's process name and window title: the console and window
    // titles and this process's own PEB image path and command line.
    process.set_disguise(aether::apply_disguise());
    // Self-check: what an anti-cheat-like scan of the loader itself would see.
    aether::SelfCheck self_check;
    aether::run_self_check(self_check);
    process.set_self_check(aether::self_check_summary(self_check));
    if (!self_check.known) {
        LOG_WARN("self-check: %s", aether::self_check_summary(self_check).c_str());
    }
    // The loader's heaps keep the old command line, log lines and startup
    // buffers: after the disguise and the startup lines are printed, walk the
    // process heap and the C runtime's heap (the same walk the self-check
    // uses) and overwrite every whole telltale word in the busy blocks with
    // the runtime XOR, so a heap string scan finds none. The --stealth report
    // counts the heap hits scrubbed, and a heap that cannot be walked is
    // logged and the run goes on.
    aether::scrub_heap();
    aether::InjectedPayload payload;
    aether::AuditFacts audit_facts;  // sampled before the payload is removed
    aether::Dashboard dashboard;
    auto finish = [&](int code) {
        dashboard.close();  // back to the normal screen before the report
        // Running loops are stopped with the payload (their slots' stop flags
        // and the global stop flag); mark them stopped before the payload's
        // fields are cleared.
        if (payload.any_loop_running()) payload.stop_loops();
        const std::uint64_t mailbox_clears = payload.mailbox_clears();
        if (options.stealth) {
            process.set_in_client_loops(payload.loops_started(), payload.loop_writes(),
                                         payload.any_loop_running(), payload.any_loop_stopped());
            process.set_in_client_loops_report(aether::loops_summary(payload.loops()));
            process.set_in_client_calls(payload.calls(), payload.client_thread());
            // Whether the patched integrity check sites still hold the bypass,
            // read now when the report is printed (before the payload is
            // removed and its originals put back).
            const std::size_t holding = payload.integrity_holding(process);
            process.set_integrity_reapply(
                payload.integrity_reapplied(),
                aether::integrity_reapply_summary(payload.integrity(), holding));
            // The --audit checklist: the mapped image, the thread and the check
            // sites are sampled now, before the payload is removed and its
            // originals put back.
            if (options.audit) {
                audit_facts.image_path = payload.result().image_path;
                audit_facts.image_base = payload.base();
                audit_facts.image_size = payload.result().image_bytes;
                audit_facts.executable_pages = payload.result().executable_pages;
                audit_facts.headers_zeroed = payload.headers_zeroed();
                audit_facts.headers_zero_error = std::string(payload.headers_zero_error());
                audit_facts.thread_start = payload.start_address();
                audit_facts.thread_in_module = payload.start_in_module();
                audit_facts.thread_module = std::string(payload.start_module());
                audit_facts.thread_name = std::string(payload.thread_name());
                audit_facts.integrity_scanned = payload.integrity().scanned;
                audit_facts.integrity_detail = payload.integrity().detail;
                audit_facts.integrity_sites_found = payload.integrity().sites_found;
                audit_facts.integrity_sites_patched = payload.integrity().sites_patched;
                audit_facts.integrity_reapplied = payload.integrity().reapplied;
                audit_facts.integrity_holding = holding;
                process.set_audit(true, audit_facts);
            }
        }
        payload.remove();   // remove the payload before the loader exits
        if (options.stealth) {
            // The mailbox's clears and its final wipe (the whole page zeroed
            // before it was freed) are known after the removal.
            process.set_mailbox_clears(mailbox_clears, payload.mailbox_wiped(),
                                         payload.mailbox_wipe_detail());
            process.print_report();
        }
        aether::close_report_file();
        return code;
    };
    LOG_INFO("waiting for %ls ...", options.process_name.c_str());
    const ULONGLONG deadline =
        GetTickCount64() + static_cast<ULONGLONG>(options.wait_seconds) * 1000ull;
    bool reported = false;
    while (!process.attach(options.process_name.c_str())) {
        if (GetTickCount64() > deadline) {
            LOG_ERR("%ls is not running (waited %u seconds)", options.process_name.c_str(),
                    options.wait_seconds);
            return finish(1);
        }
        if (!reported) {
            LOG_INFO("still waiting; start the game and leave this window open");
            reported = true;
        }
        Sleep(aether::stealth::random_between(200, 420));
    }
    LOG_INFO("attached to pid %u", process.pid());

    // 2. Locate the main module and read the client version.
    aether::Process::ModuleInfo module;
    if (!process.module(options.process_name.c_str(), module)) {
        LOG_ERR("could not find %ls in the target's loader list", options.process_name.c_str());
        return finish(1);
    }
    const std::wstring image = process.image_path();
    const std::string version = aether::file_version(image);
    LOG_INFO("client version %s, module base 0x%llX (0x%zX bytes)", version.c_str(),
             static_cast<unsigned long long>(module.base), module.size);

    // 2a. Scan the client's module for anti-tamper markers, before any game read:
    //     what was found goes in the --stealth report.
    aether::MarkerScan markers;
    aether::scan_markers(process, module.base, module.size, markers);
    process.set_markers_report(aether::markers_summary(markers));
    if (!markers.known) {
        LOG_WARN("anti-tamper markers: %s", aether::markers_summary(markers).c_str());
    }

    // 2b. Injection gate: --inject injects only when the check finds nothing
    //     detectable; --inject-force injects anyway and logs what it found.
    if (options.inject || options.inject_force) {
        aether::InjectCheck check;
        aether::check_injection(process, check);
        if (check.detectable() && !options.inject_force) {
            LOG_WARN("injection skipped: %s (staying external, read-only)", check.verdict().c_str());
            process.set_injection_state("check: " + check.verdict() +
                                        " -> stayed external, no thread, no writes");
        } else {
            const bool forced = options.inject_force && check.detectable();
            if (forced) {
                LOG_WARN("injection forced: %s (injecting anyway; it may be seen)",
                         check.verdict().c_str());
            }
            char prefix[384];
            if (forced) {
                std::snprintf(prefix, sizeof(prefix), "check: %s -> forced, ",
                              check.verdict().c_str());
            } else {
                std::snprintf(prefix, sizeof(prefix), "check: nothing found -> ");
            }
            std::string payload_error;
            if (payload.start(process, payload_error) && payload.ready()) {
                const aether::ExecResult& exec = payload.result();
                std::string printed = exec.output;
                for (char& c : printed) {
                    if (c == '\n' || c == '\r') c = ' ';
                }
                while (!printed.empty() && printed.back() == ' ') printed.pop_back();
                LOG_INFO("injection: the executor image loaded at 0x%llX (pid %u, \"%s\", %zu "
                         "sections, %zu imports, %zu relocations): test printed \"%s\"",
                         static_cast<unsigned long long>(payload.base()), process.pid(),
                         exec.image_path.c_str(), exec.sections, exec.imports, exec.relocations,
                         printed.c_str());
                char state[768];
                if (forced) {
                    std::snprintf(state, sizeof(state),
                                  "check: %s -> forced, executor image loaded (\"%s\" at 0x%llX, "
                                  "Luau state started, test printed \"%s\"), removed before exit",
                                  check.verdict().c_str(), exec.image_path.c_str(),
                                  static_cast<unsigned long long>(payload.base()),
                                  printed.c_str());
                } else {
                    std::snprintf(state, sizeof(state),
                                  "check: nothing found -> executor image loaded (\"%s\" at 0x%llX, "
                                  "Luau state started, test printed \"%s\"), removed before exit",
                                  exec.image_path.c_str(),
                                  static_cast<unsigned long long>(payload.base()),
                                  printed.c_str());
                }
                process.set_injection_state(state, true);
                process.set_mapped_image(aether::mapped_image_summary(
                    exec.image_path, payload.base(), exec.image_bytes, payload.headers_zeroed(),
                    payload.headers_zero_error()));
                process.set_executor_start(payload.start_address(), payload.start_in_module(),
                                            payload.start_module(), payload.entry_address(),
                                            payload.thread_name());
                process.set_integrity_report(
                    aether::integrity_summary(payload.integrity()));
                process.set_in_client_writes(payload.writes(), payload.client_thread());
                process.set_in_client_calls(payload.calls(), payload.client_thread());
            } else {
                LOG_ERR("injection failed: %s", payload_error.c_str());
                payload.remove();
                process.set_injection_state(std::string(prefix) + "executor failed: " +
                                            payload_error);
            }
        }
    } else {
        process.set_injection_state("check not run (--inject not given); stayed external");
    }

    // 3. --scan: pattern-scan the module and print hits, then stop.
    if (!options.scan_pattern.empty()) {
        aether::Pattern pattern;
        if (!aether::parse_pattern(options.scan_pattern, pattern)) {
            LOG_ERR("could not parse pattern \"%s\"", options.scan_pattern.c_str());
            return finish(2);
        }
        const auto hits = aether::find_pattern(process, module.base, module.size, pattern, 32);
        for (const std::uintptr_t hit : hits) {
            std::printf("  0x%llX  (rva 0x%llX)\n", static_cast<unsigned long long>(hit),
                        static_cast<unsigned long long>(hit - module.base));
        }
        std::fflush(stdout);
        LOG_INFO("%zu hit(s)", hits.size());
        return finish(0);
    }

    // 3b. --discover: signature-scan the module for the offsets and print them.
    if (options.discover) {
        aether::Discovery discovery;
        aether::discover_offsets(process, module.base, module.size, discovery);
        aether::print_discovery(discovery, module.base);
        process.set_offsets_source("signatures (" + std::to_string(discovery.matched) + "/" +
                                    std::to_string(discovery.fields.size()) + " matched)");
        if (options.save) {
            if (aether::save_profile(options.profile, discovery.offsets, version)) {
                LOG_INFO("profile: saved the offsets for client %s to %ls", version.c_str(),
                         options.profile.c_str());
            } else {
                LOG_WARN("profile: no complete match, nothing was saved to %ls",
                         options.profile.c_str());
            }
        }
        return finish(0);
    }

    // 4. Offsets: --offsets, else the profile, else the signature scan, else the
    // version table.
    aether::Offsets offsets;
    if (!options.offsets_override.empty()) {
        if (!aether::parse_offsets(options.offsets_override, offsets)) {
            LOG_ERR("could not parse --offsets (expected all of name, parent, children, class, datamodel)");
            return finish(2);
        }
        process.set_offsets_source("--offsets");
    } else {
        // With --profile that file is loaded; without it the default neutral
        // profile (runtime.offsets) is loaded, and the legacy aether.offsets
        // when runtime.offsets does not exist.
        std::wstring profile_path = options.profile;
        bool legacy_profile = false;
        std::string profile_version;
        const bool loaded =
            options.profile_given
                ? aether::load_profile(profile_path, offsets, profile_version)
                : aether::load_default_profile(offsets, profile_version, profile_path,
                                                legacy_profile);
        if (loaded) {
            // The profile is tied to the client version it was saved for: a
            // profile from another version still loads, with a warning and a
            // note in the report. A legacy aether.offsets that was loaded is
            // noted as legacy.
            const std::string path = aether::wide_to_utf8(profile_path);
            const std::string legacy = legacy_profile ? ", legacy aether.offsets" : "";
            audit_facts.profile_loaded = true;
            audit_facts.profile_path = path;
            audit_facts.profile_legacy = legacy_profile;
            if (!version.empty() && profile_version == version) {
                process.set_offsets_source("the profile (" + path + ", client " + version +
                                            " matched" + legacy + ")");
            } else if (profile_version.empty()) {
                LOG_WARN("profile: %s has no client version; the offsets may be from another "
                         "version (this client is %s)", path.c_str(), version.c_str());
                process.set_offsets_source("the profile (" + path + ", no client version: did not "
                                            "match " + version + legacy + ")");
            } else {
                LOG_WARN("profile: the offsets in %s were saved for client %s; this client is %s, "
                         "continuing with the profile (--discover --save replaces it)",
                         path.c_str(), profile_version.c_str(), version.c_str());
                process.set_offsets_source("the profile (" + path + ", saved for " +
                                            profile_version + ", client is " + version +
                                            ": did not match" + legacy + ")");
            }
            if (legacy_profile) {
                LOG_WARN("profile: loaded the legacy aether.offsets; runtime.offsets does not "
                         "exist (--discover --save writes runtime.offsets)");
            }
        } else {
            aether::Discovery discovery;
            const bool discovered =
                aether::discover_offsets(process, module.base, module.size, discovery);
            if (discovered && discovery.offsets.complete()) {
                offsets = discovery.offsets;
                process.set_offsets_source("signatures (" + std::to_string(discovery.matched) + "/" +
                                            std::to_string(discovery.fields.size()) + " matched)");
            } else if (aether::offsets_for_version(version, offsets)) {
                process.set_offsets_source("the version table");
            } else {
                LOG_ERR("no offsets are known for client %s (no signature matched)", version.c_str());
                LOG_INFO("pass --offsets name=0x..,parent=0x..,children=0x..,class=0x..,datamodel=0x..");
                LOG_INFO("or run --discover to see which signatures matched, then --discover --save");
                return finish(2);
            }
        }
    }

    // 5. Read the DataModel and validate it.
    aether::Game game;
    std::string error;
    if (!game.attach(process, module.base, offsets, error)) {
        LOG_ERR("%s", error.c_str());
        return finish(3);
    }
    LOG_INFO("DataModel 0x%llX", static_cast<unsigned long long>(game.data_model()));

    // The write API's offsets and roots for the in-client executor: they go to
    // the executor with each script, so the Lua API inside the client finds the
    // game and writes the properties from the thread inside the client.
    const aether::ExecApi exec_api = aether::make_exec_api(
        offsets, module.base, game.data_model(),
        game.find_first_child(game.data_model(), "Workspace", 1));

    if (options.dump) {
        dump_tree(game);
        return finish(0);
    }

    // No action asked with --stealth: the startup reads are the session.
    if (options.stealth && options.scripts.empty() && options.loop_paths.empty() && !options.hold) {
        return finish(0);
    }

    // 6. Start the Lua host and run scripts.
    aether::LuaHost host(game);
    if (!host.raw()) {
        LOG_ERR("could not create a Lua state");
        return finish(4);
    }

    // 6b. The live dashboard: full screen while the loader runs. Scripts are
    //     started on it; Esc closes it back to the prompt.
    const bool dashboard_open = dashboard.open();
    if (dashboard_open) {
        dashboard.draw(dashboard_info(process, version), aether::output_history());
    }

    // --watch: remember each --script file's time and size so a change on disk
    // can be seen while the loader runs.
    std::vector<WatchStamp> stamps(options.scripts.size());
    for (std::size_t i = 0; i < options.scripts.size(); ++i) {
        stamps[i] = file_stamp(options.scripts[i]);
    }

    // --hub: run every .lua file in the folder first, in name order, each as its
    // own chunk.
    if (!options.hub_dir.empty()) {
        std::vector<std::wstring> hub;
        if (!hub_scripts(options.hub_dir, hub)) {
            LOG_WARN("hub: could not read the folder %ls; skipped", options.hub_dir.c_str());
        } else {
            LOG_INFO("hub: %zu script(s) from %ls", hub.size(), options.hub_dir.c_str());
            for (const std::wstring& path : hub) {
                std::string source;
                if (!load_text_file(path, source)) {
                    LOG_ERR("hub: could not read %ls", path.c_str());
                    continue;
                }
                const std::string name = aether::wide_to_utf8(path);
                std::string run_error;
                if (!host.execute(name, source, run_error)) {
                    LOG_ERR("%s: %s", name.c_str(), run_error.c_str());
                }
            }
        }
    }

    for (const std::wstring& path : options.scripts) {
        std::string source;
        if (!load_text_file(path, source)) {
            LOG_ERR("could not read %ls", path.c_str());
            continue;
        }
        const std::string name = aether::wide_to_utf8(path);
        if (payload.ready()) {
            // The script goes to the in-client executor instead of the local host:
            // written into its mailbox with a request id, its prints (or error)
            // come back with the same id and are shown here.
            std::string run_error;
            const bool ok = payload.run_script(process, source, exec_api, run_error);
            process.set_injected_traffic(payload.scripts_sent(), payload.bytes_sent(),
                                         payload.bytes_back(), payload.last_error());
            process.set_in_client_writes(payload.writes(), payload.client_thread());
            process.set_in_client_calls(payload.calls(), payload.client_thread());
            if (!ok) {
                LOG_ERR("%s: %s", name.c_str(), run_error.c_str());
            } else if (!payload.result().output.empty()) {
                const std::string& printed = payload.result().output;
                std::size_t start = 0;
                while (start < printed.size()) {
                    const std::size_t newline = printed.find('\n', start);
                    const std::size_t end =
                        newline == std::string::npos ? printed.size() : newline;
                    aether::log_raw(printed.substr(start, end - start));
                    start = end + 1;
                }
            }
        } else {
            std::string run_error;
            if (!host.execute(name, source, run_error)) {
                LOG_ERR("%s: %s", name.c_str(), run_error.c_str());
            }
        }
    }

    // --loop: start each script as a background loop in the in-client executor
    // (without one, as a task in the loader's own Lua host). The loops keep
    // running while the loader runs, their prints and writes are shown while
    // they run, and they are all stopped when the loader exits or the user
    // presses Esc. Each loop gets its own request slot in the mailbox (four
    // loops at most); a loop that fails is logged once without stopping the
    // other loops.
    for (const std::wstring& path : options.loop_paths) {
        std::string source;
        if (!load_text_file(path, source)) {
            LOG_ERR("loop: could not read %ls", path.c_str());
            continue;
        }
        const std::string name = aether::wide_to_utf8(path);
        if (payload.ready()) {
            std::string loop_error;
            if (payload.start_loop(process, source, exec_api, loop_error)) {
                LOG_INFO("loop: started \"%s\" inside the client", name.c_str());
            } else {
                LOG_ERR("loop: %s: %s", name.c_str(), loop_error.c_str());
            }
        } else {
            std::string run_error;
            if (!host.execute(name, source, run_error)) {
                LOG_ERR("loop: %s: %s", name.c_str(), run_error.c_str());
            } else {
                LOG_INFO("loop: started \"%s\" in the loader's own Lua host (no in-client "
                         "executor)", name.c_str());
            }
        }
    }

    // Polls every running loop: its new prints are shown, its write count goes
    // into the session for the report, and its error is reported once (without
    // stopping the other loops). A loop ends on its own (returns or fails) or
    // when the loader stops it.
    auto poll_loops = [&]() {
        // While the executor runs, re-apply the integrity bypass if the client
        // restored the patched check sites (read back at random intervals).
        payload.poll_integrity(process);
        std::vector<aether::InjectedPayload::LoopUpdate> updates;
        payload.poll_loops(process, updates);
        for (const aether::InjectedPayload::LoopUpdate& update : updates) {
            if (!update.printed.empty()) {
                std::size_t start = 0;
                while (start < update.printed.size()) {
                    const std::size_t newline = update.printed.find('\n', start);
                    const std::size_t end = newline == std::string::npos
                                                ? update.printed.size()
                                                : newline;
                    const std::string line = update.printed.substr(start, end - start);
                    if (dashboard_open) aether::record_output(line);
                    else aether::log_raw(line);
                    start = end + 1;
                }
            }
            if (update.finished) {
                if (!update.error.empty()) {
                    if (dashboard_open) aether::record_output("loop: " + update.error);
                    else LOG_ERR("loop: %s", update.error.c_str());
                } else {
                    if (dashboard_open) aether::record_output("loop: ended on its own");
                    else LOG_INFO("loop: ended on its own");
                }
            }
        }
        process.set_in_client_writes(payload.writes(), payload.client_thread());
        process.set_in_client_loops(payload.loops_started(), payload.loop_writes(),
                                     payload.any_loop_running(), payload.any_loop_stopped());
        process.set_in_client_loops_report(aether::loops_summary(payload.loops()));
        process.set_in_client_calls(payload.calls(), payload.client_thread());
    };

    if (dashboard_open) {
        aether::InstanceTree tree;
        bool tree_screen = false;
        bool tree_ready = false;
        KeyState key_escape, key_tab, key_up, key_down, key_left, key_right, key_enter;
        int frame = 0;
        bool redraw = true;
        while (true) {
            host.pump();
            process.tick();  // close the read handle once its burst goes idle
            poll_loops();
            if (options.watch) poll_script_changes(host, options.scripts, stamps);

            // Esc closes the dashboard (from either screen).
            if (key_pressed(VK_ESCAPE, key_escape)) break;

            if (tree_screen) {
                // The instance tree browser: arrows walk the tree, Enter expands
                // or collapses, Tab returns to the dashboard.
                bool changed = false;
                if (key_pressed(VK_UP, key_up)) {
                    tree.move_up();
                    changed = true;
                }
                if (key_pressed(VK_DOWN, key_down)) {
                    tree.move_down();
                    changed = true;
                }
                if (key_pressed(VK_LEFT, key_left)) {
                    tree.collapse();
                    changed = true;
                }
                if (key_pressed(VK_RIGHT, key_right)) {
                    tree.expand(game);
                    changed = true;
                }
                if (key_pressed(VK_RETURN, key_enter)) {
                    tree.toggle(game);
                    changed = true;
                }
                if (changed) tree.read_details(game);
                if (key_pressed(VK_TAB, key_tab)) {
                    tree_screen = false;
                    redraw = true;
                }
                if (changed || redraw || frame % 6 == 0) {
                    dashboard.draw_tree(tree);
                    redraw = false;
                }
            } else {
                if (key_pressed(VK_TAB, key_tab)) {
                    if (!tree_ready) {
                        tree.reset(game);
                        tree_ready = true;
                    }
                    tree_screen = true;
                    redraw = true;
                }
                if (redraw || frame % 6 == 0) {
                    dashboard.draw(dashboard_info(process, version), aether::output_history());
                    redraw = false;
                }
            }
            ++frame;
            Sleep(16);
        }
        dashboard.close();
        LOG_INFO("dashboard closed; back to the prompt");
    }

    if (options.scripts.empty() && !payload.any_loop_running() && !options.hold) {
        LOG_INFO("no --script given; reading Lua from stdin, one chunk per line (empty line quits)");
        std::string line;
        while (true) {
            if (options.watch) poll_script_changes(host, options.scripts, stamps);
            payload.poll_integrity(process);  // re-apply the bypass if restored
            std::printf("> ");
            std::fflush(stdout);
            if (!std::getline(std::cin, line)) break;
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (line.empty()) break;
            std::string run_error;
            if (!host.execute("stdin", line, run_error)) {
                LOG_ERR("%s", run_error.c_str());
            }
            host.pump();
            process.settle();  // end this line's read burst and close its handle
        }
    }

    // 7. Keep the host running while scripts have work (task.wait, task.delay ...),
    // a loop runs, or --hold asks it to stay; Esc stops them.
    while (!host.idle() || payload.any_loop_running() || options.hold) {
        host.pump();
        process.tick();  // close the read handle once its burst goes idle
        poll_loops();
        if (options.watch) poll_script_changes(host, options.scripts, stamps);
        if (GetAsyncKeyState(VK_ESCAPE) & 0x8000) break;
        Sleep(4);
    }

    LOG_INFO("done");
    return finish(0);
}
