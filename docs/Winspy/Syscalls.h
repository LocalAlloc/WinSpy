#pragma once

// Stop Windows.h and Winternl.h from fighting over duplicate types
#define WIN32_NO_STATUS
#include <windows.h>
#undef WIN32_NO_STATUS
#include <winternl.h>

#ifndef STATUS_UNSUCCESSFUL
#define STATUS_UNSUCCESSFUL ((NTSTATUS)0xC0000001L)
#endif
#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS      ((NTSTATUS)0x00000000L)
#endif

// Full internal structural definitions for PEB parsing
typedef struct _INTERNAL_LDR_DATA_TABLE_ENTRY {
    LIST_ENTRY InLoadOrderLinks;
    LIST_ENTRY InMemoryOrderLinks;
    LIST_ENTRY InInitializationOrderLinks;
    PVOID      DllBase;
    PVOID      EntryPoint;
    ULONG      SizeOfImage;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;
} INTERNAL_LDR_DATA_TABLE_ENTRY, * PINTERNAL_LDR_DATA_TABLE_ENTRY;

typedef PRUNTIME_FUNCTION PNT_IMAGE_RUNTIME_FUNCTION_ENTRY;

// C Linkage Primitives
extern "C" {
    extern LPVOID SyscallGadget;
    extern DWORD NtCreateFileSyscallNumber;
    extern DWORD NtQueryInformationFileSyscallNumber;
    extern DWORD NtReadFileSyscallNumber;
    extern DWORD NtProtectVirtualMemorySyscallNumber;

    NTSTATUS SyscallNtCreateFile(PHANDLE FileHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, PIO_STATUS_BLOCK IoStatusBlock, PLARGE_INTEGER AllocationSize, ULONG FileAttributes, ULONG ShareAccess, ULONG CreateDisposition, ULONG CreateOptions, PVOID EaBuffer, ULONG EaLength);
    NTSTATUS SyscallNtQueryInformationFile(HANDLE FileHandle, PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation, ULONG Length, FILE_INFORMATION_CLASS FileInformationClass);
    NTSTATUS SyscallNtReadFile(HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock, PVOID Buffer, ULONG Length, PLARGE_INTEGER ByteOffset, PULONG Key);
    NTSTATUS SyscallNtProtectVirtualMemory(HANDLE ProcessHandle, PVOID* BaseAddress, PSIZE_T RegionSize, ULONG NewProtect, PULONG OldProtect);
}

// Global Core Telemetry Helpers
VOID Unhook();
BOOL IsAtLeastWindows10();
LPVOID PebGetModuleHandle(DWORD moduleHash);
