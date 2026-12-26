#include <Windows.h>
#include <DbgHelp.h>
#include <exception>
#include <cstdlib>
#include "Util.h"
#include <stdio.h>

#pragma comment(lib, "Dbghelp.lib")


// --------------------------------------------------
// Global state
// --------------------------------------------------

static bool g_SymbolsInitialized = false;

static PVOID g_VectoredHandler = nullptr;

static LPTOP_LEVEL_EXCEPTION_FILTER g_PreviousFilter = nullptr;

static bool g_Initialized = false;

// --------------------------------------------------
// Forward declarations
// --------------------------------------------------

static LONG WINAPI VectoredCrashInterceptor(
    PEXCEPTION_POINTERS pExceptionInfo);

static LONG WINAPI UnhandledCrashFilter(
    PEXCEPTION_POINTERS pExceptionInfo);

static void CRTTerminateHandler();

// --------------------------------------------------
// Resolve source location
// --------------------------------------------------

static bool ResolveExceptionLocation(
    DWORD64 address,
    wchar_t* file,
    size_t fileCount,
    DWORD* line,
    wchar_t* function,
    size_t functionCount)
{
    if (!g_SymbolsInitialized)
        return false;

    HANDLE hProcess = GetCurrentProcess();

    bool resolved = false;

    IMAGEHLP_LINE64 lineInfo = {};
    lineInfo.SizeOfStruct = sizeof(lineInfo);

    DWORD displacement = 0;

    if (SymGetLineFromAddr64(
        hProcess,
        address,
        &displacement,
        &lineInfo))
    {
        swprintf_s(
            file,
            fileCount,
            L"%S",
            lineInfo.FileName
        );

        *line = lineInfo.LineNumber;
        resolved = true;
    }

    alignas(SYMBOL_INFO)
        BYTE symbolBuffer[
            sizeof(SYMBOL_INFO) + MAX_SYM_NAME
        ] = {};

            PSYMBOL_INFO symbol =
                reinterpret_cast<PSYMBOL_INFO>(symbolBuffer);

            symbol->SizeOfStruct = sizeof(SYMBOL_INFO);
            symbol->MaxNameLen = MAX_SYM_NAME;

            DWORD64 symbolDisplacement = 0;

            if (SymFromAddr(
                hProcess,
                address,
                &symbolDisplacement,
                symbol))
            {
                swprintf_s(
                    function,
                    functionCount,
                    L"%S",
                    symbol->Name
                );
            }

            return resolved;
}

// --------------------------------------------------
// Display exception information
// --------------------------------------------------

static void DisplayCrashInformation(
    PEXCEPTION_POINTERS pExceptionInfo)
{
    if (!pExceptionInfo ||
        !pExceptionInfo->ExceptionRecord)
        return;

    SetCriticalProcess(FALSE);

    DWORD exceptionCode =
        pExceptionInfo->ExceptionRecord->ExceptionCode;

    PVOID exceptionAddress =
        pExceptionInfo->ExceptionRecord->ExceptionAddress;

    DWORD64 address =
        reinterpret_cast<DWORD64>(exceptionAddress);

    DWORD threadId = GetCurrentThreadId();

    wchar_t file[MAX_PATH] = L"Unknown";
    wchar_t function[MAX_SYM_NAME] = L"Unknown";

    DWORD line = 0;

    bool resolved = ResolveExceptionLocation(
        address,
        file,
        _countof(file),
        &line,
        function,
        _countof(function)
    );

    wchar_t message[2048] = {};

    if (resolved)
    {
        swprintf_s(
            message,
            _countof(message),
            L"UNHANDLED EXCEPTION DETECTED\n\n"
            L"Source File: %s\n"
            L"Line Number: %lu\n"
            L"Function: %s\n\n"
            L"Exception Address: %p\n"
            L"Exception Code: 0x%08X\n"
            L"Thread ID: %lu",
            file,
            line,
            function,
            exceptionAddress,
            exceptionCode,
            threadId
        );
    }
    else
    {
        swprintf_s(
            message,
            _countof(message),
            L"UNHANDLED EXCEPTION DETECTED\n\n"
            L"Source location could not be resolved.\n\n"
            L"Exception Address: %p\n"
            L"Exception Code: 0x%08X\n"
            L"Thread ID: %lu",
            exceptionAddress,
            exceptionCode,
            threadId
        );
    }

    MessageBoxW(
        NULL,
        message,
        L"Application Crash",
        MB_OK | MB_ICONERROR | MB_SYSTEMMODAL
    );
}

// --------------------------------------------------
// Vectored exception handler
// --------------------------------------------------

static LONG WINAPI VectoredCrashInterceptor(
    PEXCEPTION_POINTERS pExceptionInfo)
{
    if (!pExceptionInfo ||
        !pExceptionInfo->ExceptionRecord)
        return EXCEPTION_CONTINUE_SEARCH;

    DWORD code =
        pExceptionInfo->ExceptionRecord->ExceptionCode;

    if (code == 0x406D1388 ||
        code == DBG_PRINTEXCEPTION_C)
    {
        return EXCEPTION_CONTINUE_SEARCH;
    }

    // Observe exceptions without interrupting execution.
    OutputDebugStringW(
        L"[CrashHandler] First-chance exception observed.\n"
    );

    return EXCEPTION_CONTINUE_SEARCH;
}

// --------------------------------------------------
// Windows unhandled exception handler
// --------------------------------------------------

static LONG WINAPI UnhandledCrashFilter(
    PEXCEPTION_POINTERS pExceptionInfo)
{
    OutputDebugStringW(
        L"[CrashHandler] Unhandled exception filter invoked.\n"
    );

    if (!pExceptionInfo ||
        !pExceptionInfo->ExceptionRecord)
    {
        return EXCEPTION_CONTINUE_SEARCH;
    }

    DisplayCrashInformation(pExceptionInfo);

    return EXCEPTION_EXECUTE_HANDLER;
}

// --------------------------------------------------
// C++ termination handler
// --------------------------------------------------

static void CRTTerminateHandler()
{
    OutputDebugStringW(
        L"[CrashHandler] C++ terminate handler invoked.\n"
    );

    SetCriticalProcess(FALSE);

    MessageBoxW(
        NULL,
        L"The C++ runtime terminated the application.\n\n"
        L"An unhandled C++ exception or std::terminate()\n"
        L"may have caused this termination.",
        L"C++ Runtime Crash",
        MB_OK | MB_ICONERROR | MB_SYSTEMMODAL
    );

    // Preserve normal termination.
    abort();
}

// --------------------------------------------------
// Initialization
// --------------------------------------------------

bool InitializeCrashHandler()
{
    if (g_Initialized)
        return true;

    SymSetOptions(
        SymGetOptions() |
        SYMOPT_LOAD_LINES |
        SYMOPT_UNDNAME |
        SYMOPT_DEFERRED_LOADS
    );

    g_SymbolsInitialized = SymInitialize(
        GetCurrentProcess(),
        NULL,
        TRUE
    );

    // Register C++ termination handling.
    std::set_terminate(CRTTerminateHandler);

    // Register VEH for first-chance observation.
    g_VectoredHandler =
        AddVectoredExceptionHandler(
            1,
            VectoredCrashInterceptor
        );

    // Register last-chance Windows exception handler.
    g_PreviousFilter =
        SetUnhandledExceptionFilter(
            UnhandledCrashFilter
        );

    g_Initialized = true;

    OutputDebugStringW(
        L"[CrashHandler] Initialized successfully.\n"
    );

    return true;
}

// --------------------------------------------------
// Cleanup
// --------------------------------------------------

void ShutdownCrashHandler()
{
    if (!g_Initialized)
        return;

    if (g_VectoredHandler)
    {
        RemoveVectoredExceptionHandler(
            g_VectoredHandler
        );

        g_VectoredHandler = nullptr;
    }

    SetUnhandledExceptionFilter(g_PreviousFilter);

    if (g_SymbolsInitialized)
    {
        SymCleanup(GetCurrentProcess());
        g_SymbolsInitialized = false;
    }

    g_Initialized = false;
}
