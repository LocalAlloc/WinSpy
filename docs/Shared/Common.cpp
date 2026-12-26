#include "pch.h"
#include "Common.h"
#include <unordered_set>
#include <mutex>

// ============================================================
// 1. MEMORY ALLOCATION DEFINITIONS (Instantiated exactly once)
// ============================================================
std::vector<FailedTest> g_FailedTestsPool;
std::wstring g_CurrentCategory = L"General Config Check";
std::size_t g_TotalExecutedChecksCounter = 0;

std::atomic_bool g_DiagnosticEngineActive(true);

//HANDLE g_hTimingThreadCompleteEvent = NULL;

// ============================================================
// 2. HASHER & EQUAL LOGIC IMPLEMENTATION
// ============================================================
std::size_t FastTestHasher::operator()(const FailedTest* f) const noexcept {
    std::size_t h1 = std::hash<std::wstring>{}(f->category);
    std::size_t h2 = std::hash<std::wstring>{}(f->msg);
    return h1 ^ (h2 + 0x9e3779b9 + (h1 << 6) + (h1 >> 2));
}
// Transparent fault filter to capture error anomalies without crashing the thread
static DWORD FilterScrubbingFault(DWORD code, LPEXCEPTION_POINTERS ep, const wchar_t* context) {
    _tprintf(TEXT("[!] SAFETY CHECK EXCEPTION INSIDE: %s (Code 0x%08X)\n"), context, code);
    if (ep && ep->ExceptionRecord) {
        _tprintf(TEXT("[!] Faulting Memory Address: 0x%p\n"), ep->ExceptionRecord->ExceptionAddress);
    }
    return EXCEPTION_EXECUTE_HANDLER;
}

VOID ReleaseAndSecureFreeDiagnosticEngine()
{
    _tprintf(TEXT("[*] Initiating lockless secure tear-down of diagnostic structures...\n"));

    // Check if another cleanup action has already run to prevent double-free risks
    if (!g_DiagnosticEngineActive.exchange(false)) {
        _tprintf(TEXT("[*] Safety Check: Engine already flagged inactive. Skipping processing safely.\n"));
        return;
    }

    size_t testIndex = 0;

    // 1. Overwrite and Scrub Volatile Strings safely inside structural exception barriers
    for (auto& failedTest : g_FailedTestsPool) {

        // --- SEH Safety Wrap for Message Buffer Scrubbing ---
        __try {
            if (!failedTest.msg.empty()) {
                volatile wchar_t* pData = const_cast<volatile wchar_t*>(failedTest.msg.data());
                if (pData != nullptr) {
                    for (size_t i = 0; i < failedTest.msg.size(); ++i) {
                        pData[i] = L'\0';
                    }
                }
                failedTest.msg.clear();
                failedTest.msg.shrink_to_fit();
            }
        }
        __except (FilterScrubbingFault(GetExceptionCode(), GetExceptionInformation(), L"failedTest.msg Loop")) {
            _tprintf(TEXT("[!] Handled memory fault safely at pool index: %zu (Message field)\n"), testIndex);
        }

        // --- SEH Safety Wrap for Category Buffer Scrubbing ---
        __try {
            if (!failedTest.category.empty()) {
                volatile wchar_t* pData = const_cast<volatile wchar_t*>(failedTest.category.data());
                if (pData != nullptr) {
                    for (size_t i = 0; i < failedTest.category.size(); ++i) {
                        pData[i] = L'\0';
                    }
                }
                failedTest.category.clear();
                failedTest.category.shrink_to_fit();
            }
        }
        __except (FilterScrubbingFault(GetExceptionCode(), GetExceptionInformation(), L"failedTest.category Loop")) {
            _tprintf(TEXT("[!] Handled memory fault safely at pool index: %zu (Category field)\n"), testIndex);
        }

        failedTest.result = 0;
        failedTest.ruleId = 0;
        testIndex++;
    }

    // --- SEH Safety Wrap for Vector Memory Reclamation ---
    __try {
        _tprintf(TEXT("[*] Safety Check: Freeing internal telemetry vector space slots...\n"));
        g_FailedTestsPool.clear();
        g_FailedTestsPool.shrink_to_fit();
    }
    __except (FilterScrubbingFault(GetExceptionCode(), GetExceptionInformation(), L"Vector Allocation Reclamation")) {
        _tprintf(TEXT("[!] Failed to cleanly deallocate pool vector framework.\n"));
    }

    // --- SEH Safety Wrap for Global Category Management Buffer ---
    __try {
        _tprintf(TEXT("[*] Safety Check: Scrubbing global category string context...\n"));
        if (!g_CurrentCategory.empty()) {
            volatile wchar_t* pData = const_cast<volatile wchar_t*>(g_CurrentCategory.data());
            if (pData != nullptr) {
                for (size_t i = 0; i < g_CurrentCategory.size(); ++i) {
                    pData[i] = L'\0';
                }
            }
            g_CurrentCategory.clear();
            g_CurrentCategory.shrink_to_fit();
        }
    }
    __except (FilterScrubbingFault(GetExceptionCode(), GetExceptionInformation(), L"g_CurrentCategory Purge")) {
        _tprintf(TEXT("[!] Handled memory exception inside global category string cleanup.\n"));
    }

    g_TotalExecutedChecksCounter = 0;
    _tprintf(TEXT("[+] DIAGNOSTIC MEMORY PURGED: Background analysis context safely erased.\n"));
}

bool FastTestEqual::operator()(const FailedTest* lhs, const FailedTest* rhs) const noexcept {
    return lhs->category == rhs->category && lhs->msg == rhs->msg;
}

// ============================================================
// 3. DIAGNOSTIC ENGINE METHODS IMPLEMENTATION
// ============================================================
FindingMetadata DiagnosticEngine::ResolveLegacyMetadata(const FailedTest& test) {
    FindingMetadata meta;
    meta.domain = FindingDomain::Unknown;
    meta.severity = FindingSeverity::Unknown;
    meta.confidence = FindingConfidence::Medium;
    meta.weight = 1.0;

    // ============================================================
    // 1. PROCESS INTEGRITY LAYER
    // ============================================================
    if (test.category == L"Debugger Detection" || test.category == L"Analysis-tools") {
        meta.domain = FindingDomain::ProcessIntegrity;

        if (test.msg.find(L"explorer.exe") != std::wstring::npos) {
            meta.severity = FindingSeverity::Low;
            meta.confidence = FindingConfidence::Low;
            meta.weight = 0.05; // Noise filtering
        }
        else if (test.msg.find(L"Low Fragmentation Heap") != std::wstring::npos ||
            test.msg.find(L"NtYieldExecution") != std::wstring::npos) {
            meta.severity = FindingSeverity::Critical;
            meta.confidence = FindingConfidence::High;
            meta.weight = 1.0; // Absolute authoritative indicators
        }
        else {
            meta.severity = FindingSeverity::Critical;
            meta.confidence = FindingConfidence::High;
            meta.weight = 0.8;
        }
    }
    // ============================================================
    // 2. HARD ENVIRONMENT LAYER (Hypervisors & Sandboxes)
    // ============================================================
    else if (test.category == L"VirtualBox Detection" ||
        test.category == L"VMWare Detection" ||
        test.category == L"Hyper-V Detection") {

        meta.domain = FindingDomain::Environment;

        // Authoritative Hypervisor Signatures (I/O, MAC, Firmware)
        if (test.msg.find(L"MAC") != std::wstring::npos ||
            test.msg.find(L"adapter name") != std::wstring::npos ||
            test.msg.find(L"\\\\.\\") != std::wstring::npos ||
            test.msg.find(L"ACPI") != std::wstring::npos) {
            meta.severity = FindingSeverity::Critical;
            meta.confidence = FindingConfidence::High;
            meta.weight = 1.0; // High impact items
        }
        // Driver Sys Files Leakage - Give multiple distinct files high base values
        else if (test.msg.find(L".sys") != std::wstring::npos) {
            meta.severity = FindingSeverity::High;
            meta.confidence = FindingConfidence::High;
            meta.weight = 0.9; // Strong, but scaled independently via unique messages
        }
        else {
            meta.severity = FindingSeverity::High;
            meta.confidence = FindingConfidence::Medium;
            meta.weight = 0.7;
        }
    }
    // ============================================================
    // 3. RUNTIME BEHAVIOR LAYER
    // ============================================================
    else if (test.category == L"DLL Injection Detection" || test.category == L"Timing-attacks") {
        meta.domain = FindingDomain::RuntimeBehavior;
        meta.severity = FindingSeverity::High;
        meta.confidence = FindingConfidence::Medium;
        meta.weight = 0.7;
    }
    // ============================================================
    // 4. CONFIGURATION & TELEMETRY SUBSYSTEM (WMI Sensors, etc.)
    // ============================================================
    else if (test.category == L"Generic Sandboxe/VM Detection") {
        // Classify active WMI queries cleanly into Configuration Domain
        if (test.msg.find(L"WMI") != std::wstring::npos ||
            test.msg.find(L"performance counters") != std::wstring::npos) {
            meta.domain = FindingDomain::Configuration;
            meta.severity = FindingSeverity::Medium;
            meta.confidence = FindingConfidence::Medium;
            meta.weight = 0.5;
        }
        else if (test.msg.find(L"processors") != std::wstring::npos ||
            test.msg.find(L"cores") != std::wstring::npos) {
            meta.domain = FindingDomain::Configuration;
            meta.severity = FindingSeverity::Low;
            meta.confidence = FindingConfidence::Low;
            meta.weight = 0.02; // Strip simple core anomalies
        }
        else {
            meta.domain = FindingDomain::Environment;
            meta.severity = FindingSeverity::Medium;
            meta.confidence = FindingConfidence::Low;
            meta.weight = 0.4;
        }
    }
    else if (test.category == L"VirtualBox Detection" ||
        test.category == L"VMWare Detection" ||
        test.category == L"Hyper-V Detection" ||
        test.category == L"QEMU Detection" ||
        test.category == L"KVM Detection") {

        meta.domain = FindingDomain::Environment;

        // Target ANY.RUN / QEMU / KVM authoritative hardware vendor IDs
        if (test.msg.find(L"VEN_1B36") != std::wstring::npos || // QEMU Standard PCI Device
            test.msg.find(L"VEN_1AF4") != std::wstring::npos || // VirtIO / KVM Virtualization Driver
            test.msg.find(L"VBOX") != std::wstring::npos ||
            test.msg.find(L"MAC") != std::wstring::npos) {

            meta.severity = FindingSeverity::Critical;
            meta.confidence = FindingConfidence::High;
            meta.weight = 1.0; // Pushes these to the top of the processing list
        }
        else if (test.msg.find(L"SMBIOS") != std::wstring::npos ||
            test.msg.find(L"ACPI") != std::wstring::npos) {
            meta.severity = FindingSeverity::High;
            meta.confidence = FindingConfidence::High;
            meta.weight = 0.85;
        }
        else {
            meta.severity = FindingSeverity::Medium;
            meta.confidence = FindingConfidence::Medium;
            meta.weight = 0.6;
        }
    }
    // ============================================================
    // 5. DEFAULT FALLBACK
    // ============================================================
    else {
        meta.domain = FindingDomain::Configuration;
        meta.severity = FindingSeverity::Low;
        meta.confidence = FindingConfidence::Low;
        meta.weight = 0.1;
    }

    return meta;
}

AssessmentResult DiagnosticEngine::AnalyzePool(const std::vector<FailedTest>& pool, std::size_t totalExecuted) {
    AssessmentResult result;
    result.executedChecks = totalExecuted;
    result.detectedFindings = pool.size();

    double rawScores[4] = { 0.0, 0.0, 0.0, 0.0 };
    std::size_t domainCounts[4] = { 0, 0, 0, 0 };

    // Step 1: Structural Deduplication
    std::unordered_set<const FailedTest*, FastTestHasher, FastTestEqual> uniqueSeen;
    uniqueSeen.reserve(pool.size());

    // Pair structure to correlate unresolved elements with calculated weights
    struct WeightedFinding {
        const FailedTest* test;
        FindingMetadata meta;
    };
    std::vector<WeightedFinding> orderedAnalysisList;
    orderedAnalysisList.reserve(pool.size());

    for (const auto& test : pool) {
        if (!uniqueSeen.insert(&test).second) {
            continue; // Deduplicate duplicate string artifacts silently
        }
        result.uniqueFindings++;

        FindingMetadata meta = ResolveLegacyMetadata(test);
        if (meta.domain == FindingDomain::Unknown) {
            result.unknownFindings++;
            continue;
        }

        orderedAnalysisList.push_back({ &test, meta });
    }

    // Step 2: Sort by Weight Descending 
    // This processes Critical items at full capability before they are decayed by smaller hits
    std::sort(orderedAnalysisList.begin(), orderedAnalysisList.end(),
        [](const WeightedFinding& a, const WeightedFinding& b) {
            return a.meta.weight > b.meta.weight;
        });

    // Step 3: Compute Cumulative Saturation Mathematical Curves
    for (const auto& item : orderedAnalysisList) {
        int domIdx = static_cast<int>(item.meta.domain);

        double confMult = (item.meta.confidence == FindingConfidence::High) ? 1.0 :
            (item.meta.confidence == FindingConfidence::Medium) ? 0.65 : 0.35;

        // Apply exponential decay over the pre-sorted list hierarchy cleanly
        double impact = item.meta.weight * confMult * std::pow(Scoring::DIMINISHING_FACTOR, static_cast<double>(domainCounts[domIdx]));
        domainCounts[domIdx]++;
        rawScores[domIdx] += impact;
    }

    auto saturate = [](double raw) {
        return (!std::isfinite(raw) || raw <= 0.0) ? 0.0 : (Scoring::MAX_SCORE * raw / (Scoring::SCORE_SCALE + raw));
        };

    result.environmentScore = saturate(rawScores[0]);
    result.processIntegrityScore = saturate(rawScores[1]);
    result.runtimeBehaviorScore = saturate(rawScores[2]);
    result.configurationScore = saturate(rawScores[3]);

    return result;
}

VOID print_detected()
{
	/* Get handle to standard output */
	HANDLE nStdHandle = GetStdHandle(STD_OUTPUT_HANDLE);
	CONSOLE_SCREEN_BUFFER_INFO ConsoleScreenBufferInfo;
	SecureZeroMemory(&ConsoleScreenBufferInfo, sizeof(CONSOLE_SCREEN_BUFFER_INFO));

	/* Save the original console color */
	GetConsoleScreenBufferInfo(nStdHandle, &ConsoleScreenBufferInfo);
	WORD OriginalColors = *(&ConsoleScreenBufferInfo.wAttributes);

	SetConsoleTextAttribute(nStdHandle, 12);
	_tprintf(TEXT("[ BAD  ]\n"));
	SetConsoleTextAttribute(nStdHandle, OriginalColors);
}

VOID print_not_detected()
{
	/* Get handle to standard output */
	HANDLE nStdHandle = GetStdHandle(STD_OUTPUT_HANDLE);
	CONSOLE_SCREEN_BUFFER_INFO ConsoleScreenBufferInfo;
	SecureZeroMemory(&ConsoleScreenBufferInfo, sizeof(CONSOLE_SCREEN_BUFFER_INFO));

	/* Save the original console color */
	GetConsoleScreenBufferInfo(nStdHandle, &ConsoleScreenBufferInfo);
	WORD OriginalColors = *(&ConsoleScreenBufferInfo.wAttributes);

	SetConsoleTextAttribute(nStdHandle, 10);
	_tprintf(TEXT("[ GOOD ]\n"));
	SetConsoleTextAttribute(nStdHandle, OriginalColors);
}

VOID print_category(const TCHAR* text)
{
    if (text) {
        g_CurrentCategory = text;
    }
}

VOID _print_check_result(int result, const TCHAR* szMsg)
{
    if (result == TRUE && szMsg != NULL && g_DiagnosticEngineActive.load())
    {
        FailedTest test;
        test.msg = szMsg;
        test.category = g_CurrentCategory;
        test.result = result;
        test.ruleId = 0;
        g_FailedTestsPool.push_back(test);
    }
}


VOID print_results(int result, TCHAR* szMsg)
{
    _print_check_result(result, szMsg);
}

VOID exec_check(int(*callback)(), const TCHAR* szMsg)
{
    g_TotalExecutedChecksCounter++; // Increments accurate total telemetry scope sizes dynamically
    int result = callback();

    if (szMsg)
        _print_check_result(result, szMsg);
}
VOID resize_console_window()
{
	// Change the window title:
	SetConsoleTitle(_T("Al-Khaser - by Lord Noteworthy"));

	// Get console window handle
	HWND wh = GetConsoleWindow();

	// Move window to required position
	MoveWindow(wh, 100, 100, 900, 900, TRUE);
}


VOID print_os()
{
	TCHAR szOS[MAX_PATH] = _T("");
	if (GetOSDisplayString(szOS))
	{
		//_tcscpy_s(szOS, MAX_PATH, szOS);
		_tprintf(_T("\n[*] You are running: %s\n"), szOS);
	}
}

VOID print_last_error(LPCTSTR lpszFunction)
{
	// Retrieve the system error message for the last-error code

	LPVOID lpMsgBuf;
	LPVOID lpDisplayBuf;
	DWORD dw = GetLastError();

	if (FormatMessage(
		FORMAT_MESSAGE_ALLOCATE_BUFFER |
		FORMAT_MESSAGE_FROM_SYSTEM |
		FORMAT_MESSAGE_IGNORE_INSERTS,
		NULL,
		dw,
		MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
		(LPTSTR)&lpMsgBuf,
		0, NULL) == 0)
	{
		//FormatMessage failed, return
		return;
	}

	// Display the error message and exit the process

	lpDisplayBuf = (LPVOID)LocalAlloc(LMEM_ZEROINIT,
		(lstrlen((LPCTSTR)lpMsgBuf) + lstrlen((LPCTSTR)lpszFunction) + 40) * sizeof(TCHAR));

	if (lpDisplayBuf) {

		StringCchPrintf((LPTSTR)lpDisplayBuf,
			LocalSize(lpDisplayBuf) / sizeof(TCHAR),
			TEXT("%s failed with error %u: %s"),
			lpszFunction, dw, lpMsgBuf);

		//_tprintf((LPCTSTR)lpDisplayBuf);

		LocalFree(lpDisplayBuf);
	}
	LocalFree(lpMsgBuf);
}

WCHAR* ascii_to_wide_str(CHAR* lpMultiByteStr)
{

	/* Get the required size */
	INT iNumChars = MultiByteToWideChar(CP_ACP, 0, lpMultiByteStr, -1, NULL, 0);

	/* Allocate new wide string */

	SIZE_T Size = (1 + iNumChars) * sizeof(WCHAR);
	
	WCHAR *lpWideCharStr = reinterpret_cast<WCHAR*>(malloc(Size));

	if (lpWideCharStr) {
		SecureZeroMemory(lpWideCharStr, Size);
		/* Do the conversion */
		iNumChars = MultiByteToWideChar(CP_ACP, 0, lpMultiByteStr, -1, lpWideCharStr, iNumChars);
	}
	return lpWideCharStr;
}

CHAR* wide_str_to_multibyte (TCHAR* lpWideStr)
{
	errno_t status;
	int *pRetValue = NULL;
	CHAR *mbchar = NULL;
	size_t sizeInBytes = 0;
	
	status = wctomb_s(pRetValue, mbchar, sizeInBytes, *lpWideStr);
	return mbchar;
}

BOOL IsHexString(WCHAR* szStr) {
	std::wstring s(szStr);

	if (std::find_if(s.begin(), s.end(), [](wchar_t c) {return !std::isxdigit(static_cast<unsigned char>(c)); }) == s.end())
		return TRUE;
	else
		return FALSE;
}
