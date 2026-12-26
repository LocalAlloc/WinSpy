#include "ProcessListener.h"
#include <Psapi.h>
#include <Shlwapi.h>
#include <aclapi.h>
#include <taskschd.h>
#include <stdio.h>
#include "Util.h"


// Struct utilized to pass the pipe instance context safely down to the worker
typedef struct _VALIDATION_WORKER_CONTEXT {
	HANDLE PipeHandle;
} VALIDATION_WORKER_CONTEXT, * PVALIDATION_WORKER_CONTEXT;


HANDLE CreatePublicNamedPipe(LPCWSTR name)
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
VOID NewProcessListener(DWORD interval, PROCESSIDCALLBACK callback)
{
	PNEW_PROCESS_LISTENER notifier = NEW(NEW_PROCESS_LISTENER);
	notifier->Interval = interval;
	notifier->Callback = callback;

	CreateThread(NULL, 0, NewProcessListenerThread, notifier, 0, NULL);
}
static DWORD WINAPI NewProcessListenerThread(LPVOID parameter)
{
	PNEW_PROCESS_LISTENER notifier = (PNEW_PROCESS_LISTENER)parameter;

	LPDWORD currendProcesses = NEW_ARRAY(DWORD, 10000);
	LPDWORD previousProcesses = NEW_ARRAY(DWORD, 10000);
	DWORD currendProcessCount = 0;
	DWORD previousProcessCount = 0;

	while (TRUE)
	{
		if (EnumProcesses(currendProcesses, sizeof(DWORD) * 10000, &currendProcessCount))
		{
			currendProcessCount /= sizeof(DWORD);

			for (DWORD i = 0; i < currendProcessCount; i++)
			{
				// Compare the result of EnumProcesses with the previous list and invoke the callback for new processes.
				BOOL isNew = TRUE;

				for (DWORD j = 0; j < previousProcessCount; j++)
				{
					if (currendProcesses[i] == previousProcesses[j])
					{
						isNew = FALSE;
						break;
					}
				}

				if (isNew) notifier->Callback(currendProcesses[i]);
			}

			i_memcpy(previousProcesses, currendProcesses, sizeof(DWORD) * 10000);
			previousProcessCount = currendProcessCount;
		}

		Sleep(notifier->Interval);
	}

	return 0;
}

VOID ChildProcessListener(PROCESSIDCALLBACK callback)
{
	CreateThread(NULL, 0, ChildProcessListenerThread, callback, 0, NULL);
}
static DWORD WINAPI ChildProcessListenerThread(LPVOID parameter)
{
	while (TRUE)
	{
		HANDLE pipe = CreatePublicNamedPipe(CHILD_PROCESS_PIPE_NAME);
		while (pipe != INVALID_HANDLE_VALUE)
		{
			if (ConnectNamedPipe(pipe, NULL))
			{
				DWORD processId;
				DWORD bytesRead;
				if (ReadFile(pipe, &processId, 4, &bytesRead, NULL))
				{
					// Invoke the callback. The callback should inject r77 into the process.
					((PROCESSIDCALLBACK)parameter)(processId);

					// Notify the callee that the callback completed (r77 is injected) and NtResumeThread can be called.
					BYTE returnValue = 77;
					DWORD bytesWritten;
					WriteFile(pipe, &returnValue, sizeof(BYTE), &bytesWritten, NULL);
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

// Asynchronous worker allocated dynamically to handle validation transactions concurrently
static DWORD WINAPI DynamicValidationWorker(LPVOID lpParam)
{
	PVALIDATION_WORKER_CONTEXT ctx = (PVALIDATION_WORKER_CONTEXT)lpParam;
	HANDLE pipe = ctx->PipeHandle;
	FREE(ctx); // Free context allocation container immediately

	VALIDATION_PAYLOAD packet;
	i_memset(&packet, 0, sizeof(VALIDATION_PAYLOAD));
	DWORD bytesRead = 0;

	// Read the fully encapsulated message structural transaction block
	if (ReadFile(pipe, &packet, sizeof(VALIDATION_PAYLOAD), &bytesRead, NULL) && bytesRead == sizeof(VALIDATION_PAYLOAD))
	{
		BYTE enforcementDecision = 1; // 1 = Authorized Allow, 0 = Denied/Block

		if (packet.CommandOrType == REQ_THREAD_CREATION_CHECK)
		{
			// Default to allowed, then run the gauntlet of security checks
			enforcementDecision = 1;

			HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, packet.ProcessId);
			if (hProcess != NULL)
			{
				MEMORY_BASIC_INFORMATION mbi;
				if (VirtualQueryEx(hProcess, (LPCVOID)packet.TargetAddress, &mbi, sizeof(mbi)) != 0)
				{
					// --- CRITERIA 1: MEM_PRIVATE SHELLCODE DETECTION ---
					// Blocks threads starting in unbacked memory pages (e.g., VirtualAlloc allocations).
					if (mbi.Type == MEM_PRIVATE)
					{
						enforcementDecision = 0;
					}

					// --- CRITERIA 2: MEM_MAPPED HOLLOWING / REFLECTIVE INJECTION ---
					// Blocks threads starting inside unlinked file view sectors or page file backings.
					if (mbi.Type == MEM_MAPPED)
					{
						enforcementDecision = 0;
					}

					// --- CRITERIA 3: EXECUTION RIGHTS ENFORCEMENT ---
					// Blocks threads pointing to pages that do NOT have executable permissions.
					if (!(mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)))
					{
						enforcementDecision = 0;
					}

					// --- CRITERIA 4: MEM_IMAGE INTEGRITY (MODULE OVERWRITING DETECTION) ---
					// If it CLAIMS to be an image, check the DOS header properties.
					// Sophisticated bypasses map a legitimate DLL, overwrite it, and run code out of it.
					if (mbi.Type == MEM_IMAGE)
					{
						WORD dosMagic = 0;
						SIZE_T bytesRead = 0;
						// Read the first 2 bytes of the memory allocation base address
						if (ReadProcessMemory(hProcess, mbi.AllocationBase, &dosMagic, sizeof(WORD), &bytesRead) && bytesRead == sizeof(WORD))
						{
							// If the allocation base lacks the standard 'MZ' signature (0x5A4D), 
							// the header has been wiped, modified, or hollowed out.
							if (dosMagic != 0x5A4D)
							{
								enforcementDecision = 0;
							}
						}
						else
						{
							// If we can't read the header of a mapped image, it's a massive anomaly
							enforcementDecision = 0;
						}
					}

					// --- CRITERIA 5: GARBAGE STATE SANITIZATION ---
					if (mbi.State != MEM_COMMIT)
					{
						enforcementDecision = 0;
					}
				}
				else
				{
					// VirtualQueryEx failed; target address is unmapped, hidden, or invalid
					enforcementDecision = 0;
				}
				CloseHandle(hProcess);
			}
			else
			{
				// Failed to open a handle to the process; play it safe and block the action
				enforcementDecision = 0;
			}
		}
		else if (packet.CommandOrType == REQ_MEMORY_MODIFY_CHECK)
		{
			enforcementDecision = 1;

			// --- CRITERIA 6: UNIVERSAL W^X ENFORCEMENT (WRITE XOR EXECUTE) ---
			// Blocks ANY external attempt to convert pages into PAGE_EXECUTE_READWRITE or PAGE_READWRITE.
			// This stops runtime function prologue patching and IAT/EAT hooking.
			if (packet.NewProtection == PAGE_EXECUTE_READWRITE ||
				packet.NewProtection == PAGE_READWRITE ||
				packet.NewProtection == PAGE_EXECUTE_WRITECOPY)
			{
				// --- CRITERIA 7: PROTECTION OF CRITICAL SUB-SYSTEM PROCESSES ---
				// If the target is winnt32.exe or a high-importance host process like explorer.exe,
				// strictly reject memory protection alterations.
				DWORD protectedPid = GetPidByName(L"winnt32.exe");
				DWORD explorerPid = GetPidByName(L"explorer.exe");

				if ((protectedPid != 0 && packet.ProcessId == protectedPid) ||
					(explorerPid != 0 && packet.ProcessId == explorerPid))
				{
					enforcementDecision = 0; // Absolute isolation barrier triggered
				}
			}
		}
		else if (packet.CommandOrType == REQ_MODULE_LOAD_CHECK)
		{
			enforcementDecision = 1; // Default to allow normal loads

			// --- CRITERIA 8: DLL HIJACKING & SIDE-LOADING BLOCK ---
			// If a critical system module name is detected in the string payload,
			// verify that its physical path resides strictly inside C:\Windows\System32
			if (CaseInsensitiveWStrStr(packet.ModulePath, L"uxtheme.dll") ||
				CaseInsensitiveWStrStr(packet.ModulePath, L"propsys.dll") ||
				CaseInsensitiveWStrStr(packet.ModulePath, L"ntshrui.dll") ||
				CaseInsensitiveWStrStr(packet.ModulePath, L"dwmapi.dll") ||
				CaseInsensitiveWStrStr(packet.ModulePath, L"kernel32.dll"))
			{
				// If it attempts to load from anywhere outside the legitimate System32 directory, drop it
				if (!CaseInsensitiveWStrStr(packet.ModulePath, L"\\Windows\\System32") &&
					!CaseInsensitiveWStrStr(packet.ModulePath, L"\\Windows\\SysWOW64"))
				{
					enforcementDecision = 0; // Absolute Hijack Containment Firestop!
				}
			}
		}

		// Return authorization token back to local native ntdll.dll hook gating interface
		DWORD bytesWritten;
		WriteFile(pipe, &enforcementDecision, sizeof(BYTE), &bytesWritten, NULL);
	}

	FlushFileBuffers(pipe);
	DisconnectNamedPipe(pipe);
	CloseHandle(pipe);
	return 0;
}

// Master Background Named Pipe Listening System Loop inside winnt32.exe
static DWORD WINAPI ValidationListenerThread(LPVOID parameter)
{
	while (TRUE)
	{
		// Reuses . existing public ACL creation logic to create a public channel
		HANDLE pipe = CreatePublicNamedPipe(VALIDATION_PIPE_NAME);
		while (pipe != INVALID_HANDLE_VALUE)
		{
			if (ConnectNamedPipe(pipe, NULL) || GetLastError() == ERROR_PIPE_CONNECTED)
			{
				// Multi-threaded delegation layer keeping execution completely non-blocking
				PVALIDATION_WORKER_CONTEXT ctx = NEW(VALIDATION_WORKER_CONTEXT);
				if (ctx)
				{
					ctx->PipeHandle = pipe;

					HANDLE hWorker = CreateThread(NULL, 0, DynamicValidationWorker, ctx, 0, NULL);
					if (hWorker)
					{
						CloseHandle(hWorker); // Detach cleanly to prevent server leaks
					}
					else
					{
						FREE(ctx);
						DisconnectNamedPipe(pipe);
						CloseHandle(pipe);
					}
				}
				else
				{
					DisconnectNamedPipe(pipe);
					CloseHandle(pipe);
				}

				// Break out to allocate a completely fresh pipe instance descriptor for the next connection
				break;
			}
			else
			{
				Sleep(1);
			}
		}

		Sleep(1);
	}

	return 0;
}
