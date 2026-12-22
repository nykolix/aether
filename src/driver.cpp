#include "driver.hpp"

#include <winioctl.h>

#include "driver_ioctl.h"
#include "log.hpp"
#include "syscall.hpp"

#include <filesystem>

namespace aether {
namespace {

// The service the driver is registered under: a neutral Windows-looking name,
// so a service or driver list does not see "aether".
constexpr const wchar_t* kServiceKey =
    L"SYSTEM\\CurrentControlSet\\Services\\RuntimeBrokerHelper";
constexpr const wchar_t* kServiceRegistryPath =
    L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\RuntimeBrokerHelper";

std::string status_code(std::int32_t status) {
    char text[24];
    std::snprintf(text, sizeof(text), "0x%08X", static_cast<unsigned>(status));
    return text;
}

}  // namespace

KernelHelper::~KernelHelper() {
    unload();
}

bool KernelHelper::register_service(const std::wstring& driver_path, std::string& report) {
    wchar_t full[1024] = {};
    const DWORD full_length = GetFullPathNameW(driver_path.c_str(), 1024, full, nullptr);
    if (full_length == 0 || full_length >= 1024) {
        report = "the driver path could not be resolved";
        return false;
    }
    // A kernel driver's ImagePath: \??\ followed by the full path.
    std::wstring image = L"\\??\\";
    image += full;

    HKEY key = nullptr;
    const LSTATUS opened =
        RegCreateKeyExW(HKEY_LOCAL_MACHINE, kServiceKey, 0, nullptr, REG_OPTION_NON_VOLATILE,
                        KEY_SET_VALUE | KEY_CREATE_SUB_KEY, nullptr, &key, nullptr);
    if (opened != ERROR_SUCCESS) {
        char code[24];
        std::snprintf(code, sizeof(code), "%ld", static_cast<long>(opened));
        report = std::string("could not create the driver's service key (error ") + code +
                 "; administrator rights are needed)";
        return false;
    }

    auto set_value = [&](const wchar_t* name, DWORD type, const void* data, DWORD size) {
        return RegSetValueExW(key, name, 0, type, static_cast<const BYTE*>(data), size) ==
               ERROR_SUCCESS;
    };
    const DWORD driver_type = 1;    // SERVICE_KERNEL_DRIVER
    const DWORD driver_start = 3;  // SERVICE_DEMAND_START
    const DWORD error_control = 1;  // SERVICE_ERROR_NORMAL
    bool values_ok =
        set_value(L"ImagePath", REG_EXPAND_SZ, image.c_str(),
                  static_cast<DWORD>((image.size() + 1) * sizeof(wchar_t)));
    values_ok = set_value(L"Type", REG_DWORD, &driver_type, sizeof(driver_type)) && values_ok;
    values_ok = set_value(L"Start", REG_DWORD, &driver_start, sizeof(driver_start)) && values_ok;
    values_ok =
        set_value(L"ErrorControl", REG_DWORD, &error_control, sizeof(error_control)) && values_ok;
    RegCloseKey(key);

    if (!values_ok) {
        RegDeleteTreeW(HKEY_LOCAL_MACHINE, kServiceKey);
        report = "could not write the driver's service values";
        return false;
    }
    registered_ = true;
    path_text_ = wide_to_utf8(full);
    return true;
}

void KernelHelper::remove_service() {
    if (!registered_) return;
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, kServiceKey);
    registered_ = false;
}

bool KernelHelper::load(const std::wstring& driver_path, std::uint32_t pid, std::string& report) {
    report.clear();
    if (driver_path.empty()) {
        report = "no driver path";
        return false;
    }
    std::error_code error;
    if (!std::filesystem::is_regular_file(std::filesystem::path(driver_path), error) || error) {
        report = "the driver file \"" + wide_to_utf8(driver_path) + "\" was not found";
        return false;
    }
    if (!register_service(driver_path, report)) return false;

    const auto loaded = sys::load_driver(kServiceRegistryPath);
    if (loaded < 0) {
        report = "NtLoadDriver failed (" + status_code(loaded) +
                 "; administrator rights and a signed driver are needed)";
        remove_service();
        path_text_.clear();
        return false;
    }
    loaded_ = true;

    const auto opened = sys::open_device(AETHER_DEVICE_NAME, &device_);
    if (opened < 0 || device_ == nullptr) {
        device_ = nullptr;
        report = "could not open the driver's device (" + status_code(opened) + ")";
        unload();
        return false;
    }

    AETHER_OPEN_INPUT input{};
    input.pid = pid;
    std::uint32_t returned = 0;
    const auto status = sys::device_io_control(device_, IOCTL_AETHER_OPEN, &input, sizeof(input),
                                               nullptr, 0, &returned);
    if (status < 0) {
        report = "the driver refused to open client pid " + std::to_string(pid) + " (" +
                 status_code(status) + ")";
        unload();
        return false;
    }
    process_open_ = true;
    return true;
}

void KernelHelper::unload() {
    if (device_ != nullptr) {
        if (process_open_) {
            std::uint32_t returned = 0;
            sys::device_io_control(device_, IOCTL_AETHER_CLOSE, nullptr, 0, nullptr, 0, &returned);
            process_open_ = false;
        }
        sys::close(device_);
        device_ = nullptr;
    }
    if (loaded_) {
        sys::unload_driver(kServiceRegistryPath);
        loaded_ = false;
    }
    remove_service();
    path_text_.clear();
}

bool KernelHelper::read(std::uintptr_t address, void* buffer, std::size_t size, std::size_t& got,
                        std::int32_t& status) {
    got = 0;
    status = -1;
    if (device_ == nullptr || !process_open_) return false;
    if (address == 0 || buffer == nullptr || size == 0 || size > AETHER_DRIVER_MAX_READ) return false;

    AETHER_READ_INPUT input{};
    input.address = address;
    input.size = static_cast<unsigned long>(size);
    std::uint32_t returned = 0;
    status = sys::device_io_control(device_, IOCTL_AETHER_READ, &input, sizeof(input), buffer,
                                    static_cast<std::uint32_t>(size), &returned);
    if (status < 0) return false;
    got = returned;
    return got > 0;
}

bool KernelHelper::write(std::uintptr_t address, const void* buffer, std::size_t size,
                         std::int32_t& status) {
    status = -1;
    if (device_ == nullptr || !process_open_) return false;
    if (address == 0 || buffer == nullptr || size == 0 || size > AETHER_DRIVER_MAX_WRITE) {
        return false;
    }

    // The request header and the bytes to write in one system buffer
    // (METHOD_BUFFERED).
    std::vector<char> data(sizeof(AETHER_WRITE_INPUT) + size);
    AETHER_WRITE_INPUT input{};
    input.address = address;
    input.size = static_cast<unsigned long>(size);
    std::memcpy(data.data(), &input, sizeof(input));
    std::memcpy(data.data() + sizeof(AETHER_WRITE_INPUT), buffer, size);
    std::uint32_t returned = 0;
    status = sys::device_io_control(device_, IOCTL_AETHER_WRITE, data.data(),
                                    static_cast<std::uint32_t>(data.size()), nullptr, 0,
                                    &returned);
    return status >= 0;
}

bool KernelHelper::query_region(std::uintptr_t address, DriverMemoryInfo& out,
                                std::int32_t& status) {
    out = {};
    status = -1;
    if (device_ == nullptr || !process_open_) return false;

    AETHER_QUERY_INPUT input{};
    input.base = address;
    DriverMemoryInfo info{};
    std::uint32_t returned = 0;
    status = sys::device_io_control(device_, IOCTL_AETHER_QUERY, &input, sizeof(input), &info,
                                    sizeof(info), &returned);
    if (status < 0) return false;
    if (returned < sizeof(info)) return false;
    out = info;
    return true;
}

bool KernelHelper::basic_information(DriverBasicInfo& out, std::int32_t& status) {
    out = {};
    status = -1;
    if (device_ == nullptr || !process_open_) return false;

    DriverBasicInfo info{};
    std::uint32_t returned = 0;
    status = sys::device_io_control(device_, IOCTL_AETHER_BASIC, nullptr, 0, &info, sizeof(info),
                                    &returned);
    if (status < 0) return false;
    if (returned < sizeof(info)) return false;
    out = info;
    return true;
}

std::string cleanup_leftover_driver() {
    // A previous run that exited abnormally leaves the service key behind, and
    // possibly the driver still loaded (its device \\.\RuntimeBrokerHelper can
    // still be opened, the client it opened still held in the kernel).
    HKEY key = nullptr;
    const LSTATUS opened = RegOpenKeyExW(HKEY_LOCAL_MACHINE, kServiceKey, 0, KEY_READ, &key);
    bool key_found = false;
    bool key_maybe = false;
    if (opened == ERROR_SUCCESS) {
        key_found = true;
        key_maybe = true;
        RegCloseKey(key);
    } else if (opened == ERROR_FILE_NOT_FOUND) {
        key_maybe = false;
    } else {
        // The key may be there (for example, it could not be read): the
        // driver is still asked to stop and the key is still deleted.
        key_maybe = true;
        char code[24];
        std::snprintf(code, sizeof(code), "%ld", static_cast<long>(opened));
        LOG_WARN("driver: could not look for a leftover service key (error %s); the run goes on",
                 code);
    }

    // The driver itself is still loaded when its device can be opened.
    HANDLE device = nullptr;
    const auto device_status = sys::open_device(AETHER_DEVICE_NAME, &device);
    const bool loaded = device_status >= 0 && device != nullptr;
    if (loaded) sys::close(device);

    if (!key_maybe && !loaded) return {};

    // Stop the driver first, while its service key is still there
    // (NtUnloadDriver reads the driver's image from the key); its unload
    // routine lets the client go, deletes its symbolic link and its device.
    bool stopped = false;
    std::string stop_failure;
    if (loaded) {
        if (!key_maybe) {
            stop_failure = "its service key was gone";
            LOG_WARN("driver: a leftover helper driver is still loaded but its service key is "
                     "gone, so it could not be stopped; the run goes on");
        } else {
            const auto status = sys::unload_driver(kServiceRegistryPath);
            if (status >= 0) {
                stopped = true;
            } else {
                stop_failure = "NtUnloadDriver returned " + status_code(status);
                LOG_WARN("driver: the leftover helper driver could not be stopped (%s); the run "
                         "goes on",
                         stop_failure.c_str());
            }
        }
    }

    // Then remove the service key, so a service scan finds no leftover.
    bool key_removed = false;
    std::string remove_failure;
    if (key_maybe) {
        const LSTATUS deleted = RegDeleteTreeW(HKEY_LOCAL_MACHINE, kServiceKey);
        if (deleted == ERROR_SUCCESS) {
            key_removed = true;
        } else if (deleted != ERROR_FILE_NOT_FOUND && deleted != ERROR_PATH_NOT_FOUND) {
            char code[24];
            std::snprintf(code, sizeof(code), "%ld", static_cast<long>(deleted));
            remove_failure = std::string("error ") + code;
            LOG_WARN("driver: the leftover service key could not be removed (error %s); the run "
                     "goes on",
                     code);
        }
    }

    std::string report;
    if (stopped) {
        report = "stopped the leftover helper driver that was still loaded";
    } else if (loaded) {
        report = "the leftover helper driver was still loaded and could not be stopped (" +
                 stop_failure + ")";
    }
    if (key_removed) {
        if (!report.empty()) report += "; ";
        report += (key_found && !loaded)
                      ? "removed a leftover RuntimeBrokerHelper service key (the driver was not "
                        "loaded)"
                      : "removed its RuntimeBrokerHelper service key";
    } else if (key_maybe && !remove_failure.empty()) {
        if (!report.empty()) report += "; ";
        report += "the leftover RuntimeBrokerHelper service key could not be removed (" +
                  remove_failure + ")";
    }
    return report;
}

}  // namespace aether
