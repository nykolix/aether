#pragma once

#include "common.hpp"
#include "payload.hpp"
#include "process.hpp"

namespace aether {

// What the pre-injection check found. Every signal means "injection is
// suspected to be detectable".
struct InjectCheck {
    bool hyperion_guard = false;       // a guard module name or a thread outside the modules
    bool guard_pages = false;          // guarded or no-access pages around the modules
    bool kernel_guard_driver = false;  // a guard driver is loaded in the kernel
    bool incomplete = false;           // a check could not be carried out
    std::string hyperion_detail;
    std::string pages_detail;
    std::string driver_detail;
    std::string incomplete_detail;

    bool detectable() const {
        return hyperion_guard || guard_pages || kernel_guard_driver || incomplete;
    }
    // Short verdict, e.g. "nothing found" or "guard pages around modules;
    // kernel guard driver".
    std::string verdict() const;
    // Logs what was found.
    void print() const;
};

// Runs the check (read-only: the module list, region queries and system
// information). Logs what it finds and fills `out`.
void check_injection(const Process& process, InjectCheck& out);

// The in-client executor once the gate is clear (or forced): the executor image
// (aether-exec.dll: the Luau VM plus the small bootstrap entry) is manual-mapped
// into the client with NtAllocateVirtualMemory, its headers and sections
// written, relocations fixed, imports resolved against the client's modules and
// section permissions set with NtProtectVirtualMemory, then started in a remote
// thread with NtCreateThreadEx at its entry point with the mailbox as the
// argument. It waits until the mailbox says the Luau state started and the
// built-in test script ran, and removes the image before the loader exits.
class InjectedPayload {
public:
    InjectedPayload() = default;
    ~InjectedPayload();
    InjectedPayload(const InjectedPayload&) = delete;
    InjectedPayload& operator=(const InjectedPayload&) = delete;

    // Maps the executor image, starts it and waits until the mailbox reports
    // the test script ran (or failed, with `error` saying why).
    bool start(const Process& process, std::string& error);
    // Stops the executor's thread, waits for it and frees its image and
    // mailbox pages.
    void remove();

    bool ready() const { return ready_; }
    std::uintptr_t base() const { return remote_; }
    // What the in-client executor did (loaded, test output, error, counts).
    const ExecResult& result() const { return result_; }

    // Sends a script to the in-client executor and waits for its answer with the
    // same request id: `out.output` (in result()) gets what it printed, and
    // `error` why it failed. The Luau state inside the client is kept between
    // scripts, and task.wait works in them.
    bool run_script(const Process& process, std::string_view script, std::string& error);
    std::uint64_t scripts_sent() const { return scripts_sent_; }
    std::uint64_t bytes_sent() const { return bytes_sent_; }
    std::uint64_t bytes_back() const { return bytes_back_; }
    std::string_view last_error() const { return last_error_; }

private:
    HANDLE handle_ = nullptr;  // the injection handle: write and thread rights
    HANDLE thread_ = nullptr;
    std::uintptr_t remote_ = 0;
    std::uintptr_t image_size_ = 0;
    std::uintptr_t mailbox_ = 0;
    bool ready_ = false;
    ExecResult result_;
    std::uint32_t request_id_ = 0;
    std::uint64_t scripts_sent_ = 0;
    std::uint64_t bytes_sent_ = 0;
    std::uint64_t bytes_back_ = 0;
    std::string last_error_;
};

}  // namespace aether
