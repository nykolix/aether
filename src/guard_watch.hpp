#pragma once

#include "common.hpp"

namespace aether {

// Watches the client's guard activity: the guard threads' CPU time and state
// from the process list (NtQuerySystemInformation), and the guard driver. A guard
// thread is one that starts outside every loaded module of the client.
class GuardWatch {
public:
    struct Module {
        std::uintptr_t base = 0;
        std::size_t size = 0;
    };

    // Starts watching: remembers the target's pid and loaded modules, notes
    // whether a guard driver is loaded and records the guard threads' CPU time.
    void attach(std::uint32_t pid, const std::vector<Module>& modules);

    // Samples the client's guard: true when it looks like the guard is running
    // its check now - a guard thread is running, or its CPU time moved since the
    // last sample. False when there is no guard thread to watch.
    bool active();

    bool watching() const { return !threads_.empty(); }
    bool driver_loaded() const { return driver_loaded_; }

private:
    struct GuardThread {
        std::uintptr_t start = 0;
        std::uint64_t cpu_time = 0;
    };

    struct ThreadSample {
        std::uintptr_t start = 0;
        std::uint64_t cpu_time = 0;
        std::uint32_t state = 0;
    };

    bool sample_threads(std::vector<ThreadSample>& out) const;
    bool in_modules(std::uintptr_t address) const;

    std::uint32_t pid_ = 0;
    std::vector<Module> modules_;
    std::vector<GuardThread> threads_;
    bool driver_loaded_ = false;
    bool sampled_ = false;
    double last_sample_ms_ = 0.0;
    bool active_ = false;
};

}  // namespace aether
