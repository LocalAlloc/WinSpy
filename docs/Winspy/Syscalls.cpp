#include "Syscalls.h"

extern "C" {
    LPVOID SyscallGadget = NULL;
    DWORD NtCreateFileSyscallNumber = -1;
    DWORD NtQueryInformationFileSyscallNumber = -1;
    DWORD NtReadFileSyscallNumber = -1;
    DWORD NtProtectVirtualMemorySyscallNumber = -1;
}

typedef NTSTATUS(NTAPI* FnSyscallStub)(...);

static NTSTATUS ExecuteInlineSyscall(DWORD syscallNumber, PVOID arg1, ...) {
    if (!SyscallGadget) return STATUS_UNSUCCESSFUL;

    // Fixed: Standard assembly array shellcode configuration layout
    unsigned char stubCode[] = {
        0x4C, 0x8B, 0xD1,                                           // mov r10, rcx
        0xB8, 0x00, 0x00, 0x00, 0x00,                               // mov eax, [Syscall Number]
        0x49, 0xBB, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov r11, [Gadget Address]
        0x41, 0xFF, 0xE3                                            // jmp r11
    };

    *(DWORD*)(stubCode + 4) = syscallNumber;
    *(ULONG_PTR*)(stubCode + 10) = (ULONG_PTR)SyscallGadget;

    PVOID execBuffer = VirtualAlloc(NULL, sizeof(stubCode), MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!execBuffer) return STATUS_UNSUCCESSFUL;

    memcpy(execBuffer, stubCode, sizeof(stubCode));
    FnSyscallStub execute = (FnSyscallStub)execBuffer;

    va_list args;
    va_start(args, arg1);
    // Bridge the registers down across the stack parameters frame natively
    NTSTATUS status = execute(arg1, args);
    va_end(args);

    VirtualFree(execBuffer, 0, MEM_RELEASE);
    return status;
}

extern "C" NTSTATUS SyscallNtCreateFile(PHANDLE FileHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, PIO_STATUS_BLOCK IoStatusBlock, PLARGE_INTEGER AllocationSize, ULONG FileAttributes, ULONG ShareAccess, ULONG CreateDisposition, ULONG CreateOptions, PVOID EaBuffer, ULONG EaLength) {
    return ExecuteInlineSyscall(NtCreateFileSyscallNumber, FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock, AllocationSize, FileAttributes, ShareAccess, CreateDisposition, CreateOptions, EaBuffer, EaLength);
}

extern "C" NTSTATUS SyscallNtQueryInformationFile(HANDLE FileHandle, PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation, ULONG Length, FILE_INFORMATION_CLASS FileInformationClass) {
    return ExecuteInlineSyscall(NtQueryInformationFileSyscallNumber, FileHandle, IoStatusBlock, FileInformation, Length, FileInformationClass);
}

extern "C" NTSTATUS SyscallNtReadFile(HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock, PVOID Buffer, ULONG Length, PLARGE_INTEGER ByteOffset, PULONG Key) {
    return ExecuteInlineSyscall(NtReadFileSyscallNumber, FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, Buffer, Length, ByteOffset, Key);
}

extern "C" NTSTATUS SyscallNtProtectVirtualMemory(HANDLE ProcessHandle, PVOID* BaseAddress, PSIZE_T RegionSize, ULONG NewProtect, PULONG OldProtect) {
    return ExecuteInlineSyscall(NtProtectVirtualMemorySyscallNumber, ProcessHandle, BaseAddress, RegionSize, NewProtect, OldProtect);
}
