#include "EfiDSEFix.h"
#include "EfiCompat.h"
#include "hde64.h"
#include <ntstatus.h>


#include "EfiGuard.h"
#include <stdio.h>

EFI_GUID gEfiGlobalVariableGuid = EFI_GLOBAL_VARIABLE;

// Add this definition near other NTSTATUS codes if not already present
#ifndef STATUS_INVALID_ENVIRONMENT
#define STATUS_INVALID_ENVIRONMENT ((NTSTATUS)0xC000018AL)
#endif

static
NTSTATUS
FindKernelModule(
	_In_ PCCH ModuleName,
	_Out_ PULONG_PTR ModuleBase
)
{
	*ModuleBase = 0;

	ULONG Size = 0;
	NTSTATUS Status;
	if ((Status = NtQuerySystemInformation(SystemModuleInformation, nullptr, 0, &Size)) != STATUS_INFO_LENGTH_MISMATCH)
		return Status;

	const PRTL_PROCESS_MODULES Modules = static_cast<PRTL_PROCESS_MODULES>(RtlAllocateHeap(RtlProcessHeap(), HEAP_ZERO_MEMORY, 2 * static_cast<SIZE_T>(Size)));
	Status = NtQuerySystemInformation(SystemModuleInformation,
		Modules,
		2 * Size,
		nullptr);
	if (!NT_SUCCESS(Status))
		goto Exit;

	for (ULONG i = 0; i < Modules->NumberOfModules; ++i)
	{
		const PRTL_PROCESS_MODULE_INFORMATION Module = &Modules->Modules[i];
		if (_stricmp(ModuleName, reinterpret_cast<PCHAR>(Module->FullPathName) + Module->OffsetToFileName) == 0)
		{
			*ModuleBase = reinterpret_cast<ULONG_PTR>(Module->ImageBase);
			Status = Module->ImageBase == nullptr ? STATUS_NOT_FOUND : STATUS_SUCCESS;
			break;
		}
	}

Exit:
	RtlFreeHeap(RtlProcessHeap(), 0, Modules);
	return Status;
}


// For Windows Vista/7. Credits: DSEFix by hfiref0x
static
LONG
FindCiEnabled(
	_In_ PVOID MappedBase,
	_In_ SIZE_T SizeOfImage,
	_In_ ULONG_PTR KernelBase,
	_Out_ PULONG_PTR gCiEnabledAddress
)
{
	*gCiEnabledAddress = 0;

	LONG Relative = 0;
	for (SIZE_T i = 0; i < SizeOfImage - sizeof(ULONG); ++i)
	{
		if (*reinterpret_cast<PULONG>(static_cast<PUCHAR>(MappedBase) + i) == 0x1d8806eb)
		{
			Relative = *reinterpret_cast<PLONG>(static_cast<PUCHAR>(MappedBase) + i + 4);
			*gCiEnabledAddress = KernelBase + i + 8 + Relative;
			break;
		}
	}
	return Relative;
}

// For Windows 8 and worse. Credits: DSEFix by hfiref0x
// TODO: consider switching to Zydis for this? At this point, this code is both verbose and brittle.
// https://github.com/hfiref0x/KDU has a more robust scan using HDE, but it still fundamentally suffers from the same issues.
static
LONG
FindCiOptions(
	_In_ PVOID MappedBase,
	_In_ ULONG_PTR CiDllBase,
	_Out_ PULONG_PTR gCiOptionsAddress
)
{
	*gCiOptionsAddress = 0;

	ULONG i;
	LONG Relative = 0;
	hde64s hs;

	const PIMAGE_NT_HEADERS NtHeaders = RtlImageNtHeader(MappedBase);
	if (NtHeaders == nullptr)
		return 0;

	const PUCHAR CiInitialize = static_cast<PUCHAR>(GetProcedureAddress(reinterpret_cast<ULONG_PTR>(MappedBase), "CiInitialize"));
	if (CiInitialize == nullptr)
		return 0;

	if (NtCurrentPeb()->OSBuildNumber >= 16299)
	{
		i = 0;
		ULONG j = 0;
		do
		{
			hde64_disasm(CiInitialize + i, &hs);
			if (hs.flags & F_ERROR)
				break;

			// call CipInitialize
			const BOOLEAN IsCall = hs.len == 5 && CiInitialize[i] == 0xE8;
			if (IsCall)
				j++;

			if (IsCall && j > 1)
			{
				Relative = *reinterpret_cast<PLONG>(CiInitialize + i + 1);

				// Check the call target to skip calls to __security_init_cookie, wil_InitializeFeatureStaging, and other stuff in INIT. CipInitialize is in PAGE.
				const PUCHAR CallTarget = CiInitialize + i + hs.len + Relative;
				if (AddressIsInSection(static_cast<PUCHAR>(MappedBase), CallTarget, NtHeaders, "PAGE"))
				{
					break;
				}
				Relative = 0;
			}

			i += hs.len;

		} while (i < 256);
	}
	else
	{
		i = 0;
		do
		{
			hde64_disasm(CiInitialize + i, &hs);
			if (hs.flags & F_ERROR)
				break;

			// jmp CipInitialize
			if (hs.len == 5 && CiInitialize[i] == 0xE9)
			{
				Relative = *reinterpret_cast<PLONG>(CiInitialize + i + 1);
				break;
			}

			i += hs.len;

		} while (i < 256);
	}

	if (Relative == 0)
		return 0;

	const PUCHAR CipInitialize = CiInitialize + i + hs.len + Relative;
	if (!AddressIsInSection(static_cast<PUCHAR>(MappedBase), CipInitialize, NtHeaders, "PAGE"))
		return 0;

	i = 0;
	do
	{
		hde64_disasm(CipInitialize + i, &hs);
		if (hs.flags & F_ERROR)
			break;

		UCHAR PrefixSkip = ((hs.flags & F_PREFIX_ANY) != 0) ? 1 : 0; // Expected to only ever be F_PREFIX_REX
		UCHAR ExpectedLength = 6 + PrefixSkip;

		if (hs.len == ExpectedLength &&
			CipInitialize[i + PrefixSkip] == 0x89) // mov g_CiOptions, r32
		{
			UCHAR ModRM = CipInitialize[i + PrefixSkip + 1];
			UCHAR Mod = (ModRM >> 6) & 0x3;
			UCHAR Rm = ModRM & 0x7;

			if (Mod == 0 && Rm == 5) // mov [rip+disp32], r32 // mod = 0, R/M = 101
			{
				Relative = *reinterpret_cast<PLONG>(CipInitialize + i + PrefixSkip + 2);
				break;
			}
		}

		i += hs.len;

	} while (i < 256);

	const PUCHAR MappedCiOptions = CipInitialize + i + hs.len + Relative;

	// g_CiOptions is in .data or (newer builds) "CiPolicy"
	if (!AddressIsInSection(static_cast<PUCHAR>(MappedBase), MappedCiOptions, NtHeaders, ".data") &&
		!AddressIsInSection(static_cast<PUCHAR>(MappedBase), MappedCiOptions, NtHeaders, "CiPolicy"))
		return 0;

	*gCiOptionsAddress = CiDllBase + MappedCiOptions - static_cast<PUCHAR>(MappedBase);

	return Relative;
}

static
NTSTATUS
FindCiOptionsVariable(
	_Out_ PVOID* CiOptionsAddress
)
{
	*CiOptionsAddress = nullptr;

	// Map file as SEC_IMAGE
	WCHAR Path[MAX_PATH];
	constexpr CHAR NtoskrnlExe[] = "ntoskrnl.exe";
	constexpr CHAR CiDll[] = "CI.dll";

	_snwprintf(Path, MAX_PATH / sizeof(WCHAR), L"%ls\\System32\\%hs",
		SharedUserData->NtSystemRoot,
		NtCurrentPeb()->OSBuildNumber >= 9200 ? CiDll : NtoskrnlExe);

	PVOID MappedBase;
	SIZE_T ViewSize;
	NTSTATUS Status = MapFileSectionViewDSE(Path, &MappedBase, &ViewSize);
	if (!NT_SUCCESS(Status))
	{
		return Status;
	}

	if (NtCurrentPeb()->OSBuildNumber >= 9200)
	{
		// Find CI.dll!g_CiOptions
		ULONG_PTR CiDllBase;
		Status = FindKernelModule(CiDll, &CiDllBase);
		if (!NT_SUCCESS(Status))
			goto Exit;

		ULONG_PTR gCiOptionsAddress;
		const LONG Relative = FindCiOptions(MappedBase, CiDllBase, &gCiOptionsAddress);
		if (Relative != 0)
		{
			*CiOptionsAddress = reinterpret_cast<PVOID>(gCiOptionsAddress);
			Status = STATUS_SUCCESS;
		}
		else
		{
			Status = STATUS_NOT_FOUND;
		}
	}
	else
	{
		// Find ntoskrnl.exe!g_CiEnabled
		ULONG_PTR KernelBase;
		Status = FindKernelModule(NtoskrnlExe, &KernelBase);
		if (!NT_SUCCESS(Status))
			goto Exit;

		ULONG_PTR gCiEnabledAddress;
		const LONG Relative = FindCiEnabled(MappedBase, ViewSize, KernelBase, &gCiEnabledAddress);
		if (Relative != 0)
		{
			*CiOptionsAddress = reinterpret_cast<PVOID>(gCiEnabledAddress);
			Status = STATUS_SUCCESS;
		}
		else
		{
			Status = STATUS_NOT_FOUND;
		}
	}

Exit:
	NtUnmapViewOfSection(NtCurrentProcess, MappedBase);
	return Status;
}



BOOLEAN
IsVbsEnabled(
)
{
	SYSTEM_CODEINTEGRITY_INFORMATION CodeIntegrityInfo = { sizeof(SYSTEM_CODEINTEGRITY_INFORMATION) };
	NTSTATUS Status = NtQuerySystemInformation(SystemCodeIntegrityInformation,
		&CodeIntegrityInfo,
		sizeof(CodeIntegrityInfo),
		nullptr);
	if (NT_SUCCESS(Status) &&
		(CodeIntegrityInfo.CodeIntegrityOptions & (CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED | CODEINTEGRITY_OPTION_HVCI_IUM_ENABLED)) != 0)
		return TRUE;

	SYSTEM_ISOLATED_USER_MODE_INFORMATION IumInfo = { 0 };
	Status = NtQuerySystemInformation(SystemIsolatedUserModeInformation,
		&IumInfo,
		sizeof(IumInfo),
		nullptr);
	if (NT_SUCCESS(Status) &&
		(IumInfo.SecureKernelRunning || IumInfo.HvciEnabled))
		return TRUE;

	return FALSE;
}

NTSTATUS
TestSetVariableHook(
)
{
	UINT16 Mz;

	if (IsVbsEnabled())
	{
		return STATUS_NOT_SUPPORTED;
	}

	// Find some kernel address to read
	ULONG_PTR HalBase;
	NTSTATUS Status = FindKernelModule("hal.dll", &HalBase);
	if (!NT_SUCCESS(Status))
		return Status;

	// Set up the struct for a backdoor kernel mode read. See WriteToCiOptions for explanations
	EFIGUARD_BACKDOOR_DATA BackdoorData;
	RtlZeroMemory(&BackdoorData, sizeof(BackdoorData));
	BackdoorData.CookieValue = EFIGUARD_BACKDOOR_COOKIE_VALUE;
	BackdoorData.KernelAddress = reinterpret_cast<PVOID>(HalBase);
	BackdoorData.u.Qword = UINT64_MAX; // Bogus value to verify write-back after the read operation
	BackdoorData.Size = sizeof(UINT16);
	BackdoorData.ReadOnly = TRUE;

	// Call SetVariable()
	UNICODE_STRING VariableName = RTL_CONSTANT_STRING(EFIGUARD_BACKDOOR_VARIABLE_NAME);
	Status = NtSetSystemEnvironmentValueEx(&VariableName,
		EFIGUARD_BACKDOOR_VARIABLE_GUID,
		&BackdoorData,
		EFIGUARD_BACKDOOR_VARIABLE_DATASIZE,
		EFIGUARD_BACKDOOR_VARIABLE_ATTRIBUTES);
	if (!NT_SUCCESS(Status))
	{
		// Clean up, since we actually wrote a variable to NVRAM here...
	}
	else if (BackdoorData.u.Qword == UINT64_MAX)
	{

		// Clean up, since we actually wrote a variable to NVRAM here...
		NtSetSystemEnvironmentValueEx(&VariableName,
			EFIGUARD_BACKDOOR_VARIABLE_GUID,
			nullptr,
			0,
			EFIGUARD_BACKDOOR_VARIABLE_ATTRIBUTES);
		Status = STATUS_NO_SUCH_DEVICE;
	}

	if (!NT_SUCCESS(Status))
	{
		return Status;
	}

	// Check if hal.dll still starts with "MZ"
	Mz = static_cast<UINT16>(BackdoorData.u.s.Word);
	if (Mz != 0x5A4D)
	{
		Status = STATUS_INVALID_IMAGE_NOT_MZ; // Literally
	}

	return Status;
}

static
NTSTATUS
WriteToCiOptions(
	_In_ PVOID CiVariableAddress,
	_In_ ULONG CiOptionsValue,
	_Out_opt_ PULONG OldCiOptionsValue,
	_In_ BOOLEAN ReadOnly
)
{
	if (OldCiOptionsValue != nullptr)
		*OldCiOptionsValue = CODEINTEGRITY_OPTION_ENABLED;

	// First check if the hook is enabled and working
	NTSTATUS Status = TestSetVariableHook();
	if (!NT_SUCCESS(Status))
		return Status;

	// Number of bytes to write: 1 on Windows 7, 4 on lesser OSes
	const UINT32 CiPatchSize = NtCurrentPeb()->OSBuildNumber >= 9200
		? sizeof(UINT32)
		: sizeof(UINT8);

	// Set up the struct for a backdoor kernel mode R/W
	EFIGUARD_BACKDOOR_DATA BackdoorData;
	RtlZeroMemory(&BackdoorData, sizeof(BackdoorData));
	BackdoorData.CookieValue = EFIGUARD_BACKDOOR_COOKIE_VALUE;	// Authentication cookie
	BackdoorData.KernelAddress = CiVariableAddress;				// Address to write to
	if (CiPatchSize == sizeof(UINT32))							// Set the appropriate field to our desired value (e.g. 0 to disable DSE)
		BackdoorData.u.s.Dword = static_cast<UINT32>(CiOptionsValue);
	else if (CiPatchSize == sizeof(UINT8))
		BackdoorData.u.s.Byte = static_cast<UINT8>(CiOptionsValue);
	BackdoorData.Size = CiPatchSize;							// Determines which field the value will be read/written from/to
	BackdoorData.ReadOnly = ReadOnly;							// Whether this is a read or read + write

	// Call NtSetSystemEnvironmentValueEx -> [...] -> hal!HalSetEnvironmentVariableEx -> hal!HalEfiSetEnvironmentVariable -> EfiRT->SetVariable.
	// On Windows >= 8 it is possible to use SetFirmwareEnvironmentVariableExW. We use the syscall directly because it exists on Windows 7 and Vista.
	UNICODE_STRING VariableName = RTL_CONSTANT_STRING(EFIGUARD_BACKDOOR_VARIABLE_NAME);
	Status = NtSetSystemEnvironmentValueEx(&VariableName,
		EFIGUARD_BACKDOOR_VARIABLE_GUID,
		&BackdoorData,
		EFIGUARD_BACKDOOR_VARIABLE_DATASIZE,
		EFIGUARD_BACKDOOR_VARIABLE_ATTRIBUTES);
	if (!NT_SUCCESS(Status))
	{
		return Status;
	}

	const ULONG OldCiOptions = CiPatchSize == sizeof(UINT32)
		? static_cast<ULONG>(BackdoorData.u.s.Dword)
		: static_cast<ULONG>(BackdoorData.u.s.Byte);

	if (OldCiOptionsValue != nullptr)
	{
		// Return the previous value of g_CiOptions/g_CiEnabled
		*OldCiOptionsValue = OldCiOptions;
	}

	return STATUS_SUCCESS;
}

NTSTATUS
AdjustCiOptionsDebug(
	_In_ ULONG CiOptionsValue,
	_Out_opt_ PULONG OldCiOptionsValue,
	_In_ BOOLEAN ReadOnly
)
{
	PVOID CiOptionsAddress = nullptr;
	NTSTATUS Status = STATUS_SUCCESS;
	PEXCEPTION_POINTERS Ep = NULL;

	// 1. Run the Variable Scanner inside an isolated block
	__try
	{
		Status = FindCiOptionsVariable(&CiOptionsAddress);
	}
	__except (Ep = GetExceptionInformation(), EXCEPTION_EXECUTE_HANDLER)
	{
		//char Msg[512];
		//sprintf_s(Msg, sizeof(Msg),
		//	"--- CRASH INSIDE SIGNATURE SCANNER ---\n\n"
		//	"Exception Code   : 0x%08X\n"
		//	"Faulting Offset  : 0x%p\n"
		//	"Description      : FindCiOptionsVariable() completely collapsed parsing PE headers or internal system module tables.",
		//	Ep->ExceptionRecord->ExceptionCode,
		//	Ep->ExceptionRecord->ExceptionAddress);

		//MessageBoxA(NULL, Msg, "AdjustCiOptions Diagnostic", MB_OK | MB_ICONERROR);
		return STATUS_UNSUCCESSFUL;
	}

	// Display current address scanning metrics via Message Box before writing
	//char ScanLog[512];
	//sprintf_s(ScanLog, sizeof(ScanLog),
	//	"--- VARIABLE SCANNER METRICS ---\n\n"
	//	"FindCiOptionsVariable Return Status : 0x%08X\n"
	//	"Resolved Kernel Address Target    : 0x%p\n\n"
	//	"Analysis:\n"
	//	"If Target Address is NULL (00000000), the signature scanner failed to locate the pattern within system module maps.",
	//	Status, CiOptionsAddress);

	//MessageBoxA(NULL, ScanLog, "Scanner Diagnostics Output", MB_OK | MB_ICONINFORMATION);

	if (!NT_SUCCESS(Status))
	{
		return Status;
	}

	// 2. Run the kernel mode firmware write routine inside a dedicated diagnostic block
	__try
	{
		Status = WriteToCiOptions(CiOptionsAddress,
			CiOptionsValue,
			OldCiOptionsValue,
			ReadOnly);
	}
	__except (Ep = GetExceptionInformation(), EXCEPTION_EXECUTE_HANDLER)
	{
		//DWORD Code = Ep->ExceptionRecord->ExceptionCode;
		//PVOID Address = Ep->ExceptionRecord->ExceptionAddress;
		//ULONG_PTR Mode = Ep->ExceptionRecord->ExceptionInformation[0]; // 0 = Read, 1 = Write
		//ULONG_PTR Target = Ep->ExceptionRecord->ExceptionInformation[1]; // Crashing Target Address

		//char WriteLog[512];
		//sprintf_s(WriteLog, sizeof(WriteLog),
		//	"--- CRASH INSIDE KERNEL WRITE TRANSITION ---\n\n"
		//	"Exception Code   : 0x%08X\n"
		//	"Faulting EIP/RIP : 0x%p\n"
		//	"Attempted Action : %s\n"
		//	"Target Memory    : 0x%p\n\n"
		//	"Analysis Hint:\n"
		//	"If target memory is 0x7, the WriteToCiOptions structure macro math or union initialization fields contain corrupted structural alignments.",
		//	Code, Address, (Mode == 1) ? "WRITE" : "READ", (PVOID)Target);

		//MessageBoxA(NULL, WriteLog, "WriteToCiOptions Diagnostic", MB_OK | MB_ICONERROR);
		return STATUS_UNSUCCESSFUL;
	}

	return Status;
}

NTSTATUS
AdjustCiOptions(
	_In_ ULONG CiOptionsValue,
	_Out_opt_ PULONG OldCiOptionsValue,
	_In_ BOOLEAN ReadOnly
)
{
	if (OldCiOptionsValue != nullptr)
		*OldCiOptionsValue = CODEINTEGRITY_OPTION_ENABLED;

	// Find CI!g_CiOptions/nt!g_CiEnabled
	PVOID CiOptionsAddress;
	NTSTATUS Status = FindCiOptionsVariable(&CiOptionsAddress);
	if (!NT_SUCCESS(Status))
	{
		return Status;
	}

	// Enable/disable CI
	Status = WriteToCiOptions(CiOptionsAddress,
		CiOptionsValue,
		OldCiOptionsValue,
		ReadOnly);
	return Status;
}


BOOLEAN
AddressIsInSection(
	_In_ PUCHAR ImageBase,
	_In_ PUCHAR Address,
	_In_ PIMAGE_NT_HEADERS NtHeaders,
	_In_ PCCH SectionName
)
{
	if (ImageBase > Address)
		return FALSE;
	if (Address >= ImageBase + NtHeaders->OptionalHeader.SizeOfImage)
		return FALSE;

	const ULONG Rva = static_cast<ULONG>(static_cast<ULONG_PTR>(Address - ImageBase));
	PIMAGE_SECTION_HEADER Section = IMAGE_FIRST_SECTION(NtHeaders);
	const USHORT NumberOfSections = NtHeaders->FileHeader.NumberOfSections;
	for (USHORT i = 0; i < NumberOfSections; ++i)
	{
		if (Section->VirtualAddress <= Rva &&
			Section->VirtualAddress + Section->Misc.VirtualSize > Rva)
		{
			if (strncmp(reinterpret_cast<PCCH>(Section->Name), SectionName, IMAGE_SIZEOF_SHORT_NAME) == 0)
				return TRUE;
		}
		Section++;
	}
	return FALSE;
}