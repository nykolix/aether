#pragma once

#include "common.hpp"

namespace aether::sys {

using NtStatus = std::int32_t;

constexpr NtStatus kSuccess = 0;

// Resolves an export from a module by walking its export directory (no
// LoadLibrary / GetProcAddress, so nothing here is visible to user-mode API hooks).
void* export_by_name(HMODULE module, const char* name);

// ntdll base for the current process, found by walking the PEB loader list.
HMODULE ntdll();

// Number of the system call a ntdll `Nt*` stub issues.
std::uint32_t syscall_number(void* function);

// Issues a system call directly, bypassing user-mode hooks in ntdll.
// Arguments a1..a4 go in registers, a5..a11 on the stack (Windows x64 convention).
NtStatus call(std::uint32_t ssn, std::uintptr_t a1 = 0, std::uintptr_t a2 = 0,
              std::uintptr_t a3 = 0, std::uintptr_t a4 = 0, std::uintptr_t a5 = 0,
              std::uintptr_t a6 = 0, std::uintptr_t a7 = 0, std::uintptr_t a8 = 0,
              std::uintptr_t a9 = 0, std::uintptr_t a10 = 0, std::uintptr_t a11 = 0);

// Thin wrappers over the system calls the loader needs.
NtStatus open_process(std::uint32_t pid, std::uint32_t access, HANDLE* out);
NtStatus close(HANDLE handle);
NtStatus read_memory(HANDLE process, std::uintptr_t base, void* buffer, std::size_t size,
                     std::size_t* read);
NtStatus query_information_process(HANDLE process, std::uint32_t info_class, void* buffer,
                                   std::uint32_t length, std::uint32_t* returned);
NtStatus query_virtual_memory(HANDLE process, std::uintptr_t base, void* buffer, std::size_t length,
                              std::size_t* returned);
// System information (SystemProcessInformation = 5 is the process list); the
// caller grows the buffer on STATUS_INFO_LENGTH_MISMATCH (0xC0000004).
NtStatus query_system_information(std::uint32_t info_class, void* buffer, std::uint32_t length,
                                  std::uint32_t* returned);
// Opens a file for synchronous reading (NtOpenFile).
NtStatus open_file(const std::wstring& path, HANDLE* out);
// Reads a range of a synchronous file handle (NtReadFile).
NtStatus read_file(HANDLE file, std::uint64_t offset, void* buffer, std::uint32_t length,
                   std::uint32_t* read);

// Opens a device by its DOS name (NtOpenFile, read and write access).
NtStatus open_device(const std::wstring& path, HANDLE* out);
// Sends an IOCTL to a device handle (NtDeviceIoControlFile, METHOD_BUFFERED:
// the driver sees the input in the system buffer and writes the output there).
NtStatus device_io_control(HANDLE device, std::uint32_t ioctl, const void* in,
                           std::uint32_t in_size, void* out, std::uint32_t out_size,
                           std::uint32_t* returned = nullptr);
// Loads and unloads a driver by its service registry path, e.g.
// \Registry\Machine\System\CurrentControlSet\Services\<name> (NtLoadDriver /
// NtUnloadDriver).
NtStatus load_driver(const std::wstring& service_path);
NtStatus unload_driver(const std::wstring& service_path);

// The injection path: allocate, write, start a thread, wait, free.
NtStatus allocate_memory(HANDLE process, std::uintptr_t* base, std::size_t size,
                          std::uint32_t protection);
NtStatus protect_virtual_memory(HANDLE process, std::uintptr_t* base, std::size_t* size,
                                 std::uint32_t protection,
                                 std::uint32_t* old_protection = nullptr);
NtStatus write_memory(HANDLE process, std::uintptr_t base, const void* buffer, std::size_t size,
                      std::size_t* written);
NtStatus create_thread(HANDLE process, std::uintptr_t start, std::uintptr_t argument,
                       HANDLE* out);
// Waits for `object`: 0 milliseconds waits forever, otherwise a relative timeout.
NtStatus wait(HANDLE object, std::uint32_t milliseconds = 0);
NtStatus free_memory(HANDLE process, std::uintptr_t base, std::size_t size);

// A section-backed view instead of a private allocation: the pages then report
// MEM_MAPPED to a region query, not MEM_PRIVATE. NtCreateSection makes an
// unnamed pagefile-backed section (SEC_COMMIT, PAGE_EXECUTE_READWRITE) of `size`
// bytes; NtMapViewOfSection maps it into `process` at a kernel-chosen address
// (ViewUnmap, PAGE_READWRITE while it is written); NtUnmapViewOfSection removes
// the view. Close the section handle with close() once the view is unmapped.
NtStatus create_section(HANDLE* section, std::size_t size, std::uint32_t protection);
NtStatus map_view(HANDLE process, HANDLE section, std::uintptr_t* base, std::size_t* size,
                  std::uint32_t protection);
NtStatus unmap_view(HANDLE process, std::uintptr_t base);

// System call number of a named ntdll function (0 when it is not found).
std::uint32_t syscall_number_of(const char* name);

// How many syscall stub pages have been allocated: the stub page is moved to a
// fresh address after a random number of system calls.
std::uint32_t stub_page_count();

// How many NtProtectVirtualMemory calls succeeded: the mapped image's sections,
// the stub page and the patched check sites; the --audit checklist shows it.
std::uint32_t protection_changes();

}  // namespace aether::sys
