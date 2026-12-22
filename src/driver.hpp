#pragma once

#include "common.hpp"

namespace aether {

// MEMORY_BASIC_INFORMATION, x64, as the kernel helper driver returns it.
struct DriverMemoryInfo {
    std::uintptr_t base_address = 0;       // 0x00
    std::uintptr_t allocation_base = 0;    // 0x08
    std::uint32_t allocation_protect = 0;  // 0x10
    std::uint32_t pad = 0;                 // 0x14
    std::size_t region_size = 0;           // 0x18
    std::uint32_t state = 0;               // 0x20
    std::uint32_t protect = 0;             // 0x24
    std::uint32_t type = 0;                // 0x28
    std::uint32_t pad2 = 0;                // 0x2C
};

// PROCESS_BASIC_INFORMATION, x64, as the kernel helper driver returns it.
struct DriverBasicInfo {
    std::int32_t exit_status = 0;        // 0x00
    std::uint32_t pad = 0;               // 0x04
    std::uintptr_t peb_base = 0;         // 0x08
    std::uintptr_t affinity = 0;         // 0x10
    std::int32_t base_priority = 0;      // 0x18
    std::uint32_t pad2 = 0;              // 0x1C
    std::uintptr_t unique_process_id = 0;  // 0x20
    std::uintptr_t inherited_from = 0;   // 0x28
};

// The kernel helper driver (--driver <path>): registers the .sys as a demand
// service under a neutral name, loads it on demand with NtLoadDriver, opens its
// device and asks it to open the client in the kernel (so no process handle to
// the client sits in Aether's own handle table), and stops it with
// NtUnloadDriver on exit.
class KernelHelper {
public:
    KernelHelper() = default;
    ~KernelHelper();
    KernelHelper(const KernelHelper&) = delete;
    KernelHelper& operator=(const KernelHelper&) = delete;

    // Loads the driver at `driver_path` and asks it to open `pid`. Returns true
    // when the driver took over the client; on failure returns false with
    // `report` saying why, and nothing is left loaded.
    bool load(const std::wstring& driver_path, std::uint32_t pid, std::string& report);
    // Asks the driver to let go of the client, closes the device, stops the
    // driver with NtUnloadDriver and removes its service key.
    void unload();

    // Every request returns the driver's status in `status` (negative on
    // failure).
    bool read(std::uintptr_t address, void* buffer, std::size_t size, std::size_t& got,
              std::int32_t& status);
    // Writes `size` bytes at `address` inside the kernel (the request header
    // and the bytes go in one request).
    bool write(std::uintptr_t address, const void* buffer, std::size_t size,
               std::int32_t& status);
    bool query_region(std::uintptr_t address, DriverMemoryInfo& out, std::int32_t& status);
    bool basic_information(DriverBasicInfo& out, std::int32_t& status);

    bool active() const { return device_ != nullptr && process_open_; }
    // The driver file's full path (as it was loaded), for the report.
    std::string_view path_text() const { return path_text_; }

private:
    bool register_service(const std::wstring& driver_path, std::string& report);
    void remove_service();

    HANDLE device_ = nullptr;
    bool loaded_ = false;
    bool registered_ = false;
    bool process_open_ = false;
    std::string path_text_;
};

// Cleans up the helper driver a run that exited abnormally left behind: the
// RuntimeBrokerHelper service key, and the driver itself when it is still
// loaded (its device \\.\RuntimeBrokerHelper can still be opened, with the
// client still open in it). The driver is stopped with NtUnloadDriver while
// its service key is still there, then the key is deleted, so a service or
// driver scan finds neither. Returns a report line saying what was cleaned up
// (or why it failed), or an empty string when nothing was left over; a failed
// cleanup is logged and the run goes on.
std::string cleanup_leftover_driver();

}  // namespace aether
