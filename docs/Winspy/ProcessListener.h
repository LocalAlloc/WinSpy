#include "mindef.h"
#ifndef _PROCESSLISTENER_H
#define _PROCESSLISTENER_H

/// <summary>
/// A callback that notifies about a process ID.
/// </summary>
typedef VOID(*PROCESSIDCALLBACK)(DWORD processId);

/// <summary>
/// Defines a listener, that checks for new processes in a given interval.
/// </summary>
typedef struct _NEW_PROCESS_LISTENER
{
	/// <summary>
	/// The interval, in milliseconds, between each enumeration of running processes.
	/// </summary>
	DWORD Interval;
	/// <summary>
	/// The function that is called, when a process is found that was not present in the previous enumeration.
	/// </summary>
	PROCESSIDCALLBACK Callback;
} NEW_PROCESS_LISTENER, * PNEW_PROCESS_LISTENER;

// Unique connection data payload structure shared across boundaries
typedef struct _VALIDATION_PAYLOAD {
	DWORD CommandOrType;      // REQ_THREAD_CREATION_CHECK or REQ_MEMORY_MODIFY_CHECK
	DWORD ProcessId;          // Target Process ID involved in the transaction
	ULONG_PTR TargetAddress;  // Virtual address/Start address queried for security boundaries
	ULONG NewProtection;      // Memory page target protection flags
	WCHAR ModulePath[MAX_PATH];
} VALIDATION_PAYLOAD, * PVALIDATION_PAYLOAD;

#define REQ_THREAD_CREATION_CHECK 0x101     // Matches dynamic thread injection gates
#define REQ_MEMORY_MODIFY_CHECK   0x102     // Matches code tampering / page table modifications
#define REQ_MODULE_LOAD_CHECK     0x103     // New code for DLL Hijack Verification

#define VALIDATION_PIPE_NAME L"\\\\.\\pipe\\$.$ValServ"

// Public Initialization Prototypes
VOID ValidationListener();

/// <summary>
/// Creates a new process listener, that checks for new processes in a given interval.
/// </summary>
/// <param name="interval">The interval, in milliseconds, between each enumeration of running processes.</param>
/// <param name="callback">The function that is called, when a process is found that was not present in the previous enumeration.</param>
VOID NewProcessListener(DWORD interval, PROCESSIDCALLBACK callback);
static DWORD WINAPI NewProcessListenerThread(LPVOID parameter);

/// <summary>
/// Creates a named pipe that listens for notifications about created child processes.
/// </summary>
/// <param name="callback">The function that is called, when the named pipe received a process ID.</param>
VOID ChildProcessListener(PROCESSIDCALLBACK callback);
static DWORD WINAPI ChildProcessListenerThread(LPVOID parameter);
HANDLE CreatePublicNamedPipe(LPCWSTR name);
#define CHILD_PROCESS_PIPE_NAME					L"\\\\.\\pipe\\"  L"$.$childproc"


#endif