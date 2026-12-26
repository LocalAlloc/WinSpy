// Tips for Getting Started: 
//   1. Use the Solution Explorer window to add/manage files
//   2. Use the Team Explorer window to connect to source control
//   3. Use the Output window to see build output and other messages
//   4. Use the Error List window to view errors
//   5. Go to Project > Add New Item to create new code files, or Project > Add Existing Item to add existing code files to the project
//   6. In the future, to open this project again, go to File > Open > Project and select the .sln file

#ifndef PCH_H
#define PCH_H

// add headers that you want to pre-compile here



#include <string>
#include <vector>
#include <filesystem>

#include <winsock2.h>
#include <ws2tcpip.h>
#include <Windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <IPTypes.h>
#include <Iphlpapi.h>
#include <icmpapi.h>
#include <Psapi.h>
#include <Shlwapi.h>
#include <ShlObj.h>
#include <stdarg.h>
#include <strsafe.h>
#include <tchar.h>
#include <time.h>
#include <TlHelp32.h>
#include <Wbemidl.h>
#include <devguid.h>    // Device guids
#include <winioctl.h>	// IOCTL
#include <intrin.h>		// cpuid()
#include <locale.h>		// 64-bit wchar atoi
#include <powrprof.h>	// check_power_modes()
#include <SetupAPI.h>
#include <algorithm>
#include <cctype>
#include <slpublic.h> // SLIsGenuineLocal
#include <ipmib.h>

#pragma comment(lib, "Ws2_32.lib")
#pragma comment(lib, "wbemuuid.lib")
#pragma comment(lib, "Shlwapi.lib")
#pragma comment(lib, "Mpr.lib")
#pragma comment(lib, "Iphlpapi.lib")
#pragma comment(lib, "Shlwapi.lib")
#pragma comment(lib, "Psapi.lib")
#pragma comment(lib, "wbemuuid.lib")
#pragma comment(lib, "Winmm.lib")
#pragma comment(lib, "setupapi.lib")
#pragma comment(lib, "powrprof.lib")
#pragma comment(lib, "Slwga.lib")

#include "Shared/Common.h"
#include "Shared/VersionHelpers.h"
#include "Shared/log.h"
#include "Shared/Utils.h"
#include "Shared/WinStructs.h"
#include "Shared/ApiTypeDefs.h"
#include "Shared/APIs.h"
#include "Shared/winapifamily.h"

/* AntiDebugs headers */
#include "AntiDebug/CheckRemoteDebuggerPresent.h"
#include "AntiDebug/IsDebuggerPresent.h"
#include "AntiDebug/BeingDebugged.h"
#include "AntiDebug/ProcessHeap_Flags.h"
#include "AntiDebug/ProcessHeap_ForceFlags.h"
#include "AntiDebug/NtGlobalFlag.h"
#include "AntiDebug/NtQueryInformationProcess_ProcessDebugPort.h"
#include "AntiDebug/NtQueryInformationProcess_ProcessDebugFlags.h"
#include "AntiDebug/NtQueryInformationProcess_ProcessDebugObject.h"
#include "AntiDebug/NtSetInformationThread_ThreadHideFromDebugger.h"
#include "AntiDebug/CloseHandle_InvalidHandle.h"
#include "AntiDebug/NtSystemDebugControl.h"
#include "AntiDebug/UnhandledExceptionFilter_Handler.h"
#include "AntiDebug/OutputDebugStringAPI.h"
#include "AntiDebug/HardwareBreakpoints.h"
#include "AntiDebug/SoftwareBreakpoints.h"
#include "AntiDebug/Interrupt_0x2d.h"
#include "AntiDebug/Interrupt_3.h"
#include "AntiDebug/TrapFlag.h"
#include "AntiDebug/MemoryBreakpoints_PageGuard.h"
#include "AntiDebug/ParentProcess.h"
#include "AntiDebug/SeDebugPrivilege.h"
#include "AntiDebug/NtQueryObject_ObjectInformation.h"
#include "AntiDebug/NtYieldExecution.h"
#include "AntiDebug/SetHandleInformation_API.h"
#include "AntiDebug/TLS_callbacks.h"
#include "AntiDebug/NtQuerySystemInformation_SystemKernelDebuggerInformation.h"
#include "AntiDebug/SharedUserData_KernelDebugger.h"
#include "AntiDebug/ProcessJob.h"
#include "AntiDebug/WriteWatch.h"
#include "AntiDebug/PageExceptionBreakpointCheck.h"
#include "AntiDebug/ModuleBoundsHookCheck.h"
#include "AntiDebug/ScanForModules.h"
#include "AntiDebug/WUDF_IsDebuggerPresent.h"
#include "AntiDebug/LowFragmentationHeap.h"


/* Anti dumping headers */
#include "AntiDump/ErasePEHeaderFromMemory.h"
#include "AntiDump/SizeOfImage.h"

/* Anti VM headers */
#include "AntiVM/VirtualBox.h"
#include "AntiVM/VMware.h"
#include "AntiVM/Wine.h"
#include "AntiVM/Generic.h"
#include "AntiVM/VirtualPC.h"
#include "AntiVM/QEMU.h"
#include "AntiVM/Xen.h"
#include "AntiVM/KVM.h"
#include "AntiVM/Parallels.h"
#include "AntiVM/Services.h"
#include "AntiVM/HyperV.h"

/* Code Injections Headers */
#include "CodeInjection/CreateRemoteThread.h"
#include "CodeInjection/SetWindowsHooksEx.h"
#include "CodeInjection/NtCreateThreadEx.h"
#include "CodeInjection/RtlCreateUserThread.h"
#include "CodeInjection/QueueUserAPC.h"
#include "CodeInjection/GetSetThreadContext.h"

/* Delay Execution */
#include "TimingAttacks/timing.h"

/* Anti-Analysis */
#include "AntiAnalysis/process.h"

/* Anti-Disassembly */
#include "AntiDisassm/AntiDisassm.h"


// Structure to hold only the failed tests
struct FailedTest {
    std::wstring msg;
    std::wstring category; // Tracks what module category this belongs to
    int result;
    std::uint32_t ruleId = 0; // Linked metadata mapping ID
};

// The 4 distinct mathematical scoring boundaries 
enum class FindingDomain : std::uint8_t {
    Environment,       // VM, Sandbox, Hardware Emulators
    ProcessIntegrity,  // Active Debuggers, Hooks, Code manipulation
    RuntimeBehavior,   // Hooked DLLs, Timing distortions
    Configuration,     // Host traces / WMI registry indicators
    Unknown
};

enum class FindingSeverity : std::uint8_t {
    Info, Low, Medium, High, Critical, Unknown
};

enum class FindingConfidence : std::uint8_t {
    Low, Medium, High
};

struct FindingMetadata {
    std::uint32_t ruleId = 0;
    FindingDomain domain = FindingDomain::Unknown;
    FindingSeverity severity = FindingSeverity::Unknown;
    FindingConfidence confidence = FindingConfidence::Low;
    double weight = 0.0;
};

struct AssessmentResult {
    double environmentScore = 0.0;
    double processIntegrityScore = 0.0;
    double runtimeBehaviorScore = 0.0;
    double configurationScore = 0.0;

    std::size_t executedChecks = 0;
    std::size_t detectedFindings = 0;
    std::size_t uniqueFindings = 0;
    std::size_t unknownFindings = 0;
};

namespace Scoring {
    constexpr double SCORE_SCALE = 1.0;
    constexpr double MAX_SCORE = 100.0;
    constexpr double DIMINISHING_FACTOR = 0.5;
    constexpr double ELEVATED_THRESHOLD = 30.0;
    constexpr double HIGH_THRESHOLD = 60.0;
}

// ============================================================
// 3. GLOBAL VARIABLES EXTERN MARKS (Makes variables visible everywhere)
// ============================================================
extern std::vector<FailedTest> g_FailedTestsPool;
extern std::wstring g_CurrentCategory;
extern std::size_t g_TotalExecutedChecksCounter;
//extern HANDLE g_hTimingThreadCompleteEvent;

// ============================================================
// 4. CUSTOM ZERO-ALLOCATION HASHERS DECLARATION
// ============================================================
struct FastTestHasher {
    std::size_t operator()(const FailedTest* f) const noexcept;
};

struct FastTestEqual {
    bool operator()(const FailedTest* lhs, const FailedTest* rhs) const noexcept;
};

// ============================================================
// 5. ENGINE PROCESSING CLASS LAYOUT
// ============================================================
class DiagnosticEngine {
public:
    static FindingMetadata ResolveLegacyMetadata(const FailedTest& test);
    static AssessmentResult AnalyzePool(const std::vector<FailedTest>& pool, std::size_t totalExecuted);
};

#endif //PCH_H
