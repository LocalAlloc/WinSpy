#pragma once
#include <atomic>

VOID print_detected() ;
VOID print_not_detected() ;
VOID print_category(const TCHAR* text);
VOID print_last_error(LPCTSTR lpszFunction);
VOID print_os();
WCHAR* ascii_to_wide_str(CHAR* lpMultiByteStr);
CHAR* wide_str_to_multibyte(TCHAR* lpWideStr);
BOOL IsHexString(WCHAR* szStr);
VOID resize_console_window();
VOID print_results(int result, TCHAR* szMsg);
VOID _print_check_result(int result, const TCHAR* szMsg);

VOID exec_check(int(*callback)(), const TCHAR* szMsg);
VOID ReleaseAndSecureFreeDiagnosticEngine();
extern std::atomic_bool g_DiagnosticEngineActive;

// this must be defined in this header file
// see: https://stackoverflow.com/questions/495021/why-can-templates-only-be-implemented-in-the-header-file
template <typename T>
VOID exec_check(int(*callback)(T param), T param, const TCHAR* szMsg)
{
	/* Call the target technique silently behind the scenes with its parameter */
	int result = callback(param);

	/* Buffer the state silently if it caught a detection environment */
	if (szMsg)
		_print_check_result(result, szMsg);
}