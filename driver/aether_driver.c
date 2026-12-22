// Aether's kernel helper driver. Build it with the Windows Driver Kit (test-
// signed for development, or signed for the target machine) and pass the .sys
// file to aether.exe with --driver <path>. Aether loads it on demand with
// NtLoadDriver, opens \\.\AetherHelper and asks it to open the client; the
// driver opens the client inside the kernel, so no process handle to the client
// sits in Aether's own handle table, and reads chunks, queries regions and
// writes chunks through that kernel handle. Aether unloads it with
// NtUnloadDriver on exit.
//
// The requests and IOCTL codes live in ../src/driver_ioctl.h and must match
// the user-mode side (src/driver.cpp).

#include <ntddk.h>
#include "../src/driver_ioctl.h"

// The client the driver holds, opened inside the kernel.
static PEPROCESS g_process = NULL;       // referenced by PsLookupProcessByProcessId
static HANDLE g_process_handle = NULL;   // kernel handle (OBJ_KERNEL_HANDLE)
static PDEVICE_OBJECT g_device = NULL;

static VOID AetherCloseClient(VOID) {
    if (g_process_handle != NULL) {
        ZwClose(g_process_handle);
        g_process_handle = NULL;
    }
    if (g_process != NULL) {
        ObDereferenceObject(g_process);
        g_process = NULL;
    }
}

static NTSTATUS AetherOpenClient(ULONG pid) {
    PEPROCESS process = NULL;
    HANDLE handle = NULL;
    NTSTATUS status;

    AetherCloseClient();
    if (pid == 0) return STATUS_INVALID_PARAMETER;

    status = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &process);
    if (!NT_SUCCESS(status)) return status;

    // A kernel handle in the system handle table: not one of Aether's handles.
    status = ObOpenObjectByPointer(process, OBJ_KERNEL_HANDLE, NULL,
                                   PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, *PsProcessType,
                                   KernelMode, &handle);
    if (!NT_SUCCESS(status)) {
        ObDereferenceObject(process);
        return status;
    }
    g_process = process;
    g_process_handle = handle;
    return STATUS_SUCCESS;
}

// Reads `size` bytes of the client at `address` into the IRP's system buffer.
static NTSTATUS AetherRead(PVOID buffer, ULONG in_length, ULONG out_length) {
    AETHER_READ_INPUT input;
    KAPC_STATE apc;
    NTSTATUS status = STATUS_SUCCESS;

    if (buffer == NULL || in_length < sizeof(AETHER_READ_INPUT)) return STATUS_INVALID_PARAMETER;
    RtlCopyMemory(&input, buffer, sizeof(input));
    if (g_process == NULL) return STATUS_INVALID_DEVICE_STATE;
    if (input.size == 0 || input.size > out_length || input.size > AETHER_DRIVER_MAX_READ) {
        return STATUS_INVALID_PARAMETER;
    }

    KeStackAttachProcess(g_process, &apc);
    __try {
        ProbeForRead((PVOID)(ULONG_PTR)input.address, input.size, 1);
        RtlCopyMemory(buffer, (PVOID)(ULONG_PTR)input.address, input.size);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
    }
    KeUnstackDetachProcess(&apc);
    return status;
}

// Writes `size` bytes of the client at `address` from the bytes that follow
// the request header in the IRP's system buffer.
static NTSTATUS AetherWrite(PVOID buffer, ULONG in_length) {
    AETHER_WRITE_INPUT input;
    KAPC_STATE apc;
    NTSTATUS status = STATUS_SUCCESS;

    if (buffer == NULL || in_length < sizeof(AETHER_WRITE_INPUT)) return STATUS_INVALID_PARAMETER;
    RtlCopyMemory(&input, buffer, sizeof(input));
    if (g_process == NULL) return STATUS_INVALID_DEVICE_STATE;
    if (input.size == 0 || input.size > AETHER_DRIVER_MAX_WRITE ||
        input.size > in_length - sizeof(AETHER_WRITE_INPUT)) {
        return STATUS_INVALID_PARAMETER;
    }

    KeStackAttachProcess(g_process, &apc);
    __try {
        ProbeForWrite((PVOID)(ULONG_PTR)input.address, input.size, 1);
        RtlCopyMemory((PVOID)(ULONG_PTR)input.address,
                      (PUCHAR)buffer + sizeof(AETHER_WRITE_INPUT), input.size);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
    }
    KeUnstackDetachProcess(&apc);
    return status;
}

static NTSTATUS AetherQuery(PVOID buffer, ULONG in_length, ULONG out_length, ULONG* written) {
    AETHER_QUERY_INPUT input;
    MEMORY_BASIC_INFORMATION information;
    SIZE_T returned = 0;
    NTSTATUS status;

    if (buffer == NULL || in_length < sizeof(AETHER_QUERY_INPUT) ||
        out_length < sizeof(information)) {
        return STATUS_INVALID_PARAMETER;
    }
    RtlCopyMemory(&input, buffer, sizeof(input));
    if (g_process_handle == NULL) return STATUS_INVALID_DEVICE_STATE;

    RtlZeroMemory(&information, sizeof(information));
    status = ZwQueryVirtualMemory(g_process_handle, (PVOID)(ULONG_PTR)input.base,
                                  MemoryBasicInformation, &information, sizeof(information),
                                  &returned);
    if (!NT_SUCCESS(status)) return status;
    RtlCopyMemory(buffer, &information, sizeof(information));
    *written = sizeof(information);
    return STATUS_SUCCESS;
}

static NTSTATUS AetherBasic(PVOID buffer, ULONG out_length, ULONG* written) {
    PROCESS_BASIC_INFORMATION basic;
    ULONG returned = 0;
    NTSTATUS status;

    if (buffer == NULL || out_length < sizeof(basic)) return STATUS_INVALID_PARAMETER;
    if (g_process_handle == NULL) return STATUS_INVALID_DEVICE_STATE;

    RtlZeroMemory(&basic, sizeof(basic));
    status = ZwQueryInformationProcess(g_process_handle, ProcessBasicInformation, &basic,
                                       sizeof(basic), &returned);
    if (!NT_SUCCESS(status)) return status;
    RtlCopyMemory(buffer, &basic, sizeof(basic));
    *written = sizeof(basic);
    return STATUS_SUCCESS;
}

static NTSTATUS AetherDeviceControl(PDEVICE_OBJECT device, PIRP irp) {
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(irp);
    PVOID buffer = irp->AssociatedIrp.SystemBuffer;
    const ULONG in_length = stack->Parameters.DeviceIoControl.InputBufferLength;
    const ULONG out_length = stack->Parameters.DeviceIoControl.OutputBufferLength;
    ULONG written = 0;
    NTSTATUS status = STATUS_SUCCESS;

    UNREFERENCED_PARAMETER(device);

    switch (stack->Parameters.DeviceIoControl.IoControlCode) {
    case IOCTL_AETHER_OPEN:
        if (buffer == NULL || in_length < sizeof(AETHER_OPEN_INPUT)) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        status = AetherOpenClient(((AETHER_OPEN_INPUT*)buffer)->pid);
        break;
    case IOCTL_AETHER_CLOSE:
        AetherCloseClient();
        break;
    case IOCTL_AETHER_QUERY:
        status = AetherQuery(buffer, in_length, out_length, &written);
        break;
    case IOCTL_AETHER_READ: {
        AETHER_READ_INPUT input;
        if (buffer == NULL || in_length < sizeof(input)) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        // Read the request before the read overwrites the system buffer.
        RtlCopyMemory(&input, buffer, sizeof(input));
        status = AetherRead(buffer, in_length, out_length);
        if (NT_SUCCESS(status)) written = input.size;
        break;
    }
    case IOCTL_AETHER_BASIC:
        status = AetherBasic(buffer, out_length, &written);
        break;
    case IOCTL_AETHER_WRITE:
        status = AetherWrite(buffer, in_length);
        break;
    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    irp->IoStatus.Status = status;
    irp->IoStatus.Information = NT_SUCCESS(status) ? written : 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

static NTSTATUS AetherCreateClose(PDEVICE_OBJECT device, PIRP irp) {
    UNREFERENCED_PARAMETER(device);
    irp->IoStatus.Status = STATUS_SUCCESS;
    irp->IoStatus.Information = 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static VOID AetherUnload(PDRIVER_OBJECT driver) {
    UNICODE_STRING dos_name;
    AetherCloseClient();
    RtlInitUnicodeString(&dos_name, AETHER_DEVICE_DOS_NAME);
    IoDeleteSymbolicLink(&dos_name);
    if (g_device != NULL) {
        IoDeleteDevice(g_device);
        g_device = NULL;
    }
    UNREFERENCED_PARAMETER(driver);
}

NTSTATUS DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING registry_path) {
    UNICODE_STRING device_name;
    UNICODE_STRING dos_name;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(registry_path);

    RtlInitUnicodeString(&device_name, AETHER_DEVICE_KERNEL_NAME);
    status = IoCreateDevice(driver, 0, &device_name, FILE_DEVICE_UNKNOWN,
                            FILE_DEVICE_SECURE_OPEN, FALSE, &g_device);
    if (!NT_SUCCESS(status)) return status;

    RtlInitUnicodeString(&dos_name, AETHER_DEVICE_DOS_NAME);
    status = IoCreateSymbolicLink(&dos_name, &device_name);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(g_device);
        g_device = NULL;
        return status;
    }

    driver->DriverUnload = AetherUnload;
    driver->MajorFunction[IRP_MJ_CREATE] = AetherCreateClose;
    driver->MajorFunction[IRP_MJ_CLOSE] = AetherCreateClose;
    driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = AetherDeviceControl;
    return STATUS_SUCCESS;
}
