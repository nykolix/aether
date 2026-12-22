// Shared between Aether (user mode) and the kernel helper driver
// (driver/aether_driver.c). Include it after <windows.h> (and <winioctl.h>) in
// user mode, and after <ntddk.h> in the driver.
#pragma once

// The device the driver exposes and the DOS name Aether opens: a neutral name
// (no "aether" in the object namespace).
#define AETHER_DEVICE_KERNEL_NAME L"\\Device\\RuntimeBrokerHelper"
#define AETHER_DEVICE_DOS_NAME L"\\DosDevices\\RuntimeBrokerHelper"
#define AETHER_DEVICE_NAME L"\\\\.\\RuntimeBrokerHelper"

// Open the client inside the kernel: input { ULONG pid }, no output.
#define IOCTL_AETHER_OPEN CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
// Let the client go.
#define IOCTL_AETHER_CLOSE CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
// Region query (ZwQueryVirtualMemory / MemoryBasicInformation): input
// { ULONG64 base }, output MEMORY_BASIC_INFORMATION (48 bytes).
#define IOCTL_AETHER_QUERY CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)
// Read: input { ULONG64 address; ULONG size; ULONG pad }, output the bytes.
#define IOCTL_AETHER_READ CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS)
// Process basic information (ZwQueryInformationProcess / ProcessBasicInformation):
// no input, output PROCESS_BASIC_INFORMATION (48 bytes).
#define IOCTL_AETHER_BASIC CTL_CODE(FILE_DEVICE_UNKNOWN, 0x805, METHOD_BUFFERED, FILE_ANY_ACCESS)
// Write: input { ULONG64 address; ULONG size; ULONG pad }, followed by the
// bytes to write in the same buffer (sizeof(AETHER_WRITE_INPUT) + size bytes),
// no output.
#define IOCTL_AETHER_WRITE CTL_CODE(FILE_DEVICE_UNKNOWN, 0x806, METHOD_BUFFERED, FILE_ANY_ACCESS)

// The largest read one request carries (the same as the largest chunk).
#define AETHER_DRIVER_MAX_READ 0x80000u
// The largest write one request carries (the whole mailbox page).
#define AETHER_DRIVER_MAX_WRITE 0x8000u

// The requests Aether sends the driver.
typedef struct _AETHER_OPEN_INPUT {
    unsigned long pid;
    unsigned long pad;
} AETHER_OPEN_INPUT;

typedef struct _AETHER_QUERY_INPUT {
    unsigned long long base;
} AETHER_QUERY_INPUT;

typedef struct _AETHER_READ_INPUT {
    unsigned long long address;
    unsigned long size;
    unsigned long pad;
} AETHER_READ_INPUT;

typedef struct _AETHER_WRITE_INPUT {
    unsigned long long address;
    unsigned long size;
    unsigned long pad;
} AETHER_WRITE_INPUT;
