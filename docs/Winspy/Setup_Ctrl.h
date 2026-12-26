#include <windows.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>

typedef enum _ProtectionType {
    ProtectionTypeNone = 0,
    ProtectionTypeLight = 1,
    ProtectionTypeFull = 2
} ProtectionType;

typedef enum _ProtectionSigner {
    ProtectionSignerNone = 0,
    ProtectionSignerAuthenticode = 1,
    ProtectionSignerCodeGen = 2,
    ProtectionSignerAntimalware = 3,
    ProtectionSignerLsa = 4,
    ProtectionSignerWindows = 5,
    ProtectionSignerWinTcb = 6,
    ProtectionSignerWinSystem = 7,
    ProtectionSignerApp = 8
} ProtectionSigner;

#pragma pack(push, 1)
typedef struct _PS_PROTECTION {
    union {
        unsigned char Level;
        struct {
            unsigned char Type : 3;
            unsigned char Audit : 1;
            unsigned char Signer : 4;
        };
    };
} PS_PROTECTION;

typedef struct _CR_SET_PROTECTION_LEVEL {
    PS_PROTECTION Protection;
    HANDLE Process;
} CR_SET_PROTECTION_LEVEL;
#pragma pack(pop)

#pragma pack(push, 1)
typedef struct _FileOperation {
    int Pid;
    wchar_t Filename[260];
} FileOperation;
#pragma pack(pop)

typedef struct _DriverUnloadRequest {
    wchar_t DriverName[260];
} DriverUnloadRequest;

typedef struct _PortRequest {
    unsigned short Port;
    bool IsTcp;
} PortRequest;

typedef struct _IpRequest {
    unsigned int Ip;
    unsigned short Port;
} IpRequest;

typedef struct _HiddenPort {
    unsigned short Port;
    bool IsTcp;
} HiddenPort;

#pragma pack(push, 1)
typedef struct _SPAWN_PPID_REQUEST {
    unsigned long FakeParentPid;
    wchar_t ExecutablePath[260];
    wchar_t Arguments[260];
    unsigned char HideAfterSpawn;
} SPAWN_PPID_REQUEST;
#pragma pack(pop)

// --- Composite Wrapper Result Structs ---
typedef struct _IoctlResult {
    bool Success;
    DWORD ErrorCode;
    char Message[256];
} IoctlResult;

typedef struct _HiddenPortsResult {
    bool Success;
    HiddenPort Rules[64];
    char Message[256];
} HiddenPortsResult;


#pragma pack(push, 1)
typedef struct _HiddenProcess {
    DWORD Pid;         // Matches ULONG / DWORD ProcessId from driver
    char ImageName[16]; // Matches char ImageName[16] (ASCII) from driver
} HiddenProcess;

#define MAX_HIDDEN_PROCESSES 32

typedef struct _HIDDEN_PROCESS_DATA {
    ULONG Count;
    HiddenProcess Processes[MAX_HIDDEN_PROCESSES];
} HIDDEN_PROCESS_DATA;
#pragma pack(pop)

// Updated to match the new dynamic buffer retrieval strategy
typedef struct _HiddenProcessesResult {
    bool Success;
    DWORD ErrorCode;
    char Message[256];
} HiddenProcessesResult;
typedef struct _KillProcessResult {
    bool Success;
    char Message[256];
} KillProcessResult;

typedef struct _VISIBLE_PROCESS_ENTRY {
    ULONG Pid;
    ULONG ParentPid;
    wchar_t ImageName[64];
} VISIBLE_PROCESS_ENTRY;

typedef struct _VISIBLE_PROCESS_DATA {
    ULONG Count;
    VISIBLE_PROCESS_ENTRY Processes[512];
} VISIBLE_PROCESS_DATA;

// --- Native Kernel Object State Mapping ---
extern "C" {
    HANDLE g_DeviceHandle = INVALID_HANDLE_VALUE;
    bool g_IsConnected = false;
}

// ============================================================================
// DRIVER IOCTL DEFINITIONS
// ============================================================================
#define CHAOS_HIDE_PROC                        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x45, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define CHAOS_PRIVILEGE_ELEVATION              CTL_CODE(FILE_DEVICE_UNKNOWN, 0x90, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define CHAOS_SET_PROTECTION_LEVEL             CTL_CODE(FILE_DEVICE_UNKNOWN, 0x172, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define CHAOS_RESTRICT_ACCESS_TO_FILE          CTL_CODE(FILE_DEVICE_UNKNOWN, 0x169, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define CHAOS_PROTECT_FILE_AGAINST_AV          CTL_CODE(FILE_DEVICE_UNKNOWN, 0x173, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define CHAOS_BYPASS_INTEGRITY_FILE            CTL_CODE(FILE_DEVICE_UNKNOWN, 0x170, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define CHAOS_UNPROTECT_ALL_PROCESSES          CTL_CODE(FILE_DEVICE_UNKNOWN, 0x100, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define CHAOS_ZWSWAPCERT                       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x171, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define CHAOS_SPAWN_WITH_PPID                  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x530, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define CHAOS_LIST_HIDDEN_PROCESSES \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x501, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define CHAOS_KILL_HIDDEN_PROCESS              CTL_CODE(FILE_DEVICE_UNKNOWN, 0x502, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define CHAOS_KILL_ETW                         CTL_CODE(FILE_DEVICE_UNKNOWN, 0x200, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define CHAOS_KILL_AMSI                        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x201, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define CHAOS_KILL_PROCESS_CALLBACKS           CTL_CODE(FILE_DEVICE_UNKNOWN, 0x202, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define CHAOS_KILL_THREAD_CALLBACKS            CTL_CODE(FILE_DEVICE_UNKNOWN, 0x203, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define CHAOS_KILL_IMAGE_CALLBACKS             CTL_CODE(FILE_DEVICE_UNKNOWN, 0x204, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define CHAOS_KILL_REGISTRY_CALLBACKS          CTL_CODE(FILE_DEVICE_UNKNOWN, 0x205, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define CHAOS_KILL_ALL_CALLBACKS               CTL_CODE(FILE_DEVICE_UNKNOWN, 0x206, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define CHAOS_FORCE_UNLOAD_DRIVER              CTL_CODE(FILE_DEVICE_UNKNOWN, 0x207, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define CHAOS_UNHOOK_SSDT                      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x208, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define CHAOS_HIDE_PORT                        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x300, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define CHAOS_UNHIDE_PORT                      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x301, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define CHAOS_BLOCK_IP                         CTL_CODE(FILE_DEVICE_UNKNOWN, 0x306, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define CHAOS_UNBLOCK_IP                       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x307, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define CHAOS_GET_HIDDEN_PORTS                 CTL_CODE(FILE_DEVICE_UNKNOWN, 0x312, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define UNHIDE_PROC_CTL \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x47, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define LIST_ALL_SYSTEM_PROCESSES_CTL                    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x46, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_ADD_HIDDEN_PATH \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_REMOVE_HIDDEN_PATH \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_ENABLE_PATH_FILTER \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_DISABLE_PATH_FILTER \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define LIST_HIDDEN_FILES_CTL \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x175, METHOD_BUFFERED, FILE_ANY_ACCESS)



