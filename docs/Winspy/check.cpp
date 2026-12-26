#include <windows.h>
#include <intrin.h>
#include <stdio.h>
#include <wincrypt.h>
#include <stdlib.h>
#include <string.h>

#define Auth L"AuthHashSHA256"


enum class AuthorizationStatus {
    BypassTriggered,
    RunFullTelemetry,
    InitializationError
};

// Cryptographically hashes an input buffer using native Windows SHA-256
bool CalculateSHA256(const BYTE* pBuffer, DWORD dwBufferSize, BYTE* pOutHash) {
    HCRYPTPROV hProv = 0;
    HCRYPTHASH hHash = 0;
    DWORD dwHashLen = 32;

    if (!CryptAcquireContextW(&hProv, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
        return false;
    }
    if (!CryptCreateHash(hProv, CALG_SHA_256, 0, 0, &hHash)) {
        CryptReleaseContext(hProv, 0);
        return false;
    }
    if (!CryptHashData(hHash, pBuffer, dwBufferSize, 0)) {
        CryptDestroyHash(hHash);
        CryptReleaseContext(hProv, 0);
        return false;
    }
    if (!CryptGetHashParam(hHash, HP_HASHVAL, pOutHash, &dwHashLen, 0)) {
        CryptDestroyHash(hHash);
        CryptReleaseContext(hProv, 0);
        return false;
    }

    CryptDestroyHash(hHash);
    CryptReleaseContext(hProv, 0);
    return true;
}

// Generates a stable machine fingerprint using strict hardware boundaries
bool GetImmutableMachineHash(BYTE* pOutHash) {
    BYTE structuralBuffer[1024] = { 0 };
    DWORD dwMaxCapacity = 1024;
    DWORD dwBytesWritten = 0;
    bool bUuidRetrieved = false;

    // Anchor 1: Query maximum CPUID leaves safely & pull Vendor String + Info
    int cpuInfo[4] = { 0 };
    __cpuid(cpuInfo, 0);
    DWORD maxBasicLeaf = (DWORD)cpuInfo[0];

    // Append CPU Vendor identification strings
    if (dwBytesWritten + 12 <= dwMaxCapacity) {
        memcpy(structuralBuffer + dwBytesWritten, &cpuInfo[1], 4); // EBX
        memcpy(structuralBuffer + dwBytesWritten + 4, &cpuInfo[3], 4); // EDX
        memcpy(structuralBuffer + dwBytesWritten + 8, &cpuInfo[2], 4); // ECX
        dwBytesWritten += 12;
    }

    if (maxBasicLeaf >= 1) {
        __cpuid(cpuInfo, 1);
        if (dwBytesWritten + 8 <= dwMaxCapacity) {
            memcpy(structuralBuffer + dwBytesWritten, &cpuInfo[0], 4); // EAX: Signature
            memcpy(structuralBuffer + dwBytesWritten + 4, &cpuInfo[3], 4); // EDX: Feature flags
            dwBytesWritten += 8;
        }
    }

    // Anchor 2: Extract the physical Motherboard SMBIOS System UUID
    DWORD dwTableSize = GetSystemFirmwareTable('RSMB', 0, NULL, 0);
    // Outer buffer safety layer: require the table size to accommodate at least the 8-byte header wrapper
    if (dwTableSize >= 8 && dwTableSize < 65536) {
        BYTE* pTableBuf = (BYTE*)malloc(dwTableSize);
        if (pTableBuf) {
            if (GetSystemFirmwareTable('RSMB', 0, pTableBuf, dwTableSize) == dwTableSize) {
                BYTE* pData = pTableBuf + 8;
                BYTE* pEnd = pTableBuf + dwTableSize;

                while (pData + 4 <= pEnd) {
                    BYTE type = pData[0];
                    BYTE length = pData[1];

                    if (pData + length > pEnd || length < 4) break;

                    // Type 1 structure holds the unalterable system manufacturing UUID
                    if (type == 1 && length >= 0x1A) {
                        BYTE* pUuidSource = pData + 8;

                        // Failsafe validation check: filter out uninitialized placeholder UUID blocks (All 0x00 or All 0xFF)
                        bool bAllZeros = true;
                        bool bAllOnes = true;
                        for (int k = 0; k < 16; ++k) {
                            if (pUuidSource[k] != 0x00) bAllZeros = false;
                            if (pUuidSource[k] != 0xFF) bAllOnes = false;
                        }

                        if (!bAllZeros && !bAllOnes) {
                            if (dwBytesWritten + 16 <= dwMaxCapacity) {
                                memcpy(structuralBuffer + dwBytesWritten, pUuidSource, 16);
                                dwBytesWritten += 16;
                                bUuidRetrieved = true;
                            }
                        }
                        break;
                    }

                    // Fixed memory-safe string sequence scanning matrix to block buffer out-of-bounds reads
                    pData += length;
                    while (true) {
                        if ((SIZE_T)(pEnd - pData) < 2) {
                            pData = pEnd; // Force drop
                            break;
                        }
                        if (pData[0] == 0 && pData[1] == 0) {
                            pData += 2; // Move cleanly past string block terminator
                            break;
                        }
                        pData++;
                    }
                }
            }
            free(pTableBuf);
        }
    }

    // Critical Hardware Dependency Guard: Fail fingerprinting completely if an actual physical UUID was missing
    if (!bUuidRetrieved) {
        return false;
    }

    return CalculateSHA256(structuralBuffer, dwBytesWritten, pOutHash);
}

// Thread-safe, cross-architecture 2-Step Bypass Gate Verification Suite
AuthorizationStatus EvaluateBypassDirectives() {
    BYTE currentComputedHash[32] = { 0 };
    BYTE authorizedServerHash[32] = { 0 };

    if (!GetImmutableMachineHash(currentComputedHash)) {
        return AuthorizationStatus::InitializationError;
    }

    // Named synchronization mutex setup with a globally visible identifier footprint
    HANDLE hMutex = CreateMutexW(NULL, FALSE, L"Global\\CheckServerEnrollmentMutex");
    if (hMutex == NULL) {
        return AuthorizationStatus::InitializationError;
    }

    // Critical Fix 1: Strictly reject WAIT_FAILED or timeout failures immediately
    DWORD waitResult = WaitForSingleObject(hMutex, 5000);
    if (waitResult != WAIT_OBJECT_0 && waitResult != WAIT_ABANDONED) {
        CloseHandle(hMutex);
        return AuthorizationStatus::InitializationError;
    }

    const wchar_t* registryPath = L"Software\\ServerAgentConfig";
    HKEY hKey;
    bool bRegistrationKeyFound = false;
    bool bFatalRegistryError = false;

    // Explicitly enforce 64-bit registry architecture consistency via KEY_WOW64_64KEY tags
    LSTATUS openStat = RegOpenKeyExW(HKEY_LOCAL_MACHINE, registryPath, 0, KEY_READ | KEY_WOW64_64KEY, &hKey);

    if (openStat == ERROR_SUCCESS) {
        DWORD dwType = REG_BINARY;
        DWORD dwSize = 32;
        LSTATUS queryStat = RegQueryValueExW(hKey, Auth, NULL, &dwType, authorizedServerHash, &dwSize);

        if (queryStat == ERROR_SUCCESS) {
            if (dwType == REG_BINARY && dwSize == 32) {
                bRegistrationKeyFound = true;
            }
            else {
                bFatalRegistryError = true;
            }
        }
        else if (queryStat != ERROR_FILE_NOT_FOUND) {
            bFatalRegistryError = true;
        }
        RegCloseKey(hKey);
    }
    else if (openStat != ERROR_FILE_NOT_FOUND) {
        bFatalRegistryError = true;
    }

    if (bFatalRegistryError) {
        ReleaseMutex(hMutex);
        CloseHandle(hMutex);
        return AuthorizationStatus::InitializationError;
    }

    // Step 1: Subsequent Run Mode
    if (bRegistrationKeyFound) {
        ReleaseMutex(hMutex);
        CloseHandle(hMutex);

        if (memcmp(currentComputedHash, authorizedServerHash, 32) == 0) {
            return AuthorizationStatus::BypassTriggered;
        }
        return AuthorizationStatus::RunFullTelemetry;
    }

    // Step 2: Learning Mode Phase - Resolves verification via dynamic system path root allocations
    wchar_t systemDir[MAX_PATH] = { 0 };
    wchar_t targetFilePath[MAX_PATH] = { 0 };
    UINT dirLen = GetSystemDirectoryW(systemDir, MAX_PATH);

    if (dirLen > 0 && dirLen < MAX_PATH) {
        swprintf_s(targetFilePath, MAX_PATH, L"%c:\\Users\\x.txt", systemDir[0]);
    }
    else {
        ReleaseMutex(hMutex);
        CloseHandle(hMutex);
        return AuthorizationStatus::InitializationError;
    }

    // Critical Fix 7: Total TOCTOU Mitigation. Keep handles active and filter reparse junctions explicitly
    HANDLE hFile = CreateFileW(targetFilePath, GENERIC_READ | GENERIC_WRITE | DELETE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (hFile != INVALID_HANDLE_VALUE) {
        BY_HANDLE_FILE_INFORMATION fileInfo;
        if (GetFileInformationByHandle(hFile, &fileInfo) &&
            !(fileInfo.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
            !(fileInfo.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {

            if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, registryPath, 0, NULL, REG_OPTION_NON_VOLATILE, KEY_WRITE | KEY_WOW64_64KEY, NULL, &hKey, NULL) == ERROR_SUCCESS) {
                LSTATUS setStat = RegSetValueExW(hKey, Auth, 0, REG_BINARY, currentComputedHash, 32);
                RegCloseKey(hKey);

                if (setStat == ERROR_SUCCESS) {
                    // Critical Fix 6: Validate registry type and structure configuration boundaries cleanly during readback
                    BYTE readbackVerificationHash[32] = { 0 };
                    bool bVerificationSuccessful = false;

                    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, registryPath, 0, KEY_READ | KEY_WOW64_64KEY, &hKey) == ERROR_SUCCESS) {
                        DWORD dwVType = REG_BINARY;
                        DWORD dwVSize = 32;
                        if (RegQueryValueExW(hKey, Auth, NULL, &dwVType, readbackVerificationHash, &dwVSize) == ERROR_SUCCESS) {
                            if (dwVType == REG_BINARY && dwVSize == 32 && memcmp(currentComputedHash, readbackVerificationHash, 32) == 0) {
                                bVerificationSuccessful = true;
                            }
                        }
                        RegCloseKey(hKey);
                    }
                    if (bVerificationSuccessful) {
                        // Atomic Delete-on-Close Handle execution pipeline configuration to securely clean token assets
                        FILE_DISPOSITION_INFO dispInfo;
                        dispInfo.DeleteFile = TRUE;
                        if (SetFileInformationByHandle(hFile, FileDispositionInfo, &dispInfo, sizeof(FILE_DISPOSITION_INFO))) {
                            CloseHandle(hFile); // The file object is physically deleted here by the OS framework
                            ReleaseMutex(hMutex);
                            CloseHandle(hMutex);
                            return AuthorizationStatus::BypassTriggered;
                        }
                    }
                }
            }
        }
        CloseHandle(hFile);
    }
    ReleaseMutex(hMutex);
    CloseHandle(hMutex);
    return AuthorizationStatus::RunFullTelemetry;
}
BOOL CheckServerStatus() {
    AuthorizationStatus status = EvaluateBypassDirectives();
    if (status == AuthorizationStatus::BypassTriggered) {
        // Active Host Matches Authenticated Server Signature. Bypassing Heuristics Engine.
        return TRUE;
    }
    else {
		// No valid server signature found. Running full telemetry and diagnostics.
        return FALSE;
    }

    return TRUE;
}