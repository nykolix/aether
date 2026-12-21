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

// The Luau host payload once the gate is clear: mapped with
// NtAllocateVirtualMemory/NtWriteVirtualMemory, started in a remote thread with
// NtCreateThreadEx, waited on until it reports ready, and removed before the
// loader exits.
class InjectedPayload {
public:
    InjectedPayload() = default;
    ~InjectedPayload();
    InjectedPayload(const InjectedPayload&) = delete;
    InjectedPayload& operator=(const InjectedPayload&) = delete;

    // Maps the payload, starts it and waits until it reports ready.
    bool start(const Process& process, std::string& error);
    // Stops the payload, waits for its thread and frees its page.
    void remove();

    bool ready() const { return ready_; }
    std::uintptr_t base() const { return remote_; }

private:
    HANDLE handle_ = nullptr;  // the injection handle: write and thread rights
    HANDLE thread_ = nullptr;
    std::uintptr_t remote_ = 0;
    bool ready_ = false;
};

}  // namespace aether
