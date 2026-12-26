#include "EfiDSEFix.h"
#include <ntstatus.h>



#define SE_SYSTEM_ENVIRONMENT_PRIVILEGE (22L)
#define SE_DEBUG_PRIVILEGE (20L)



#include <windows.h>
#include <stdio.h>

BOOL DISABLE_DSE()
{
	BOOLEAN SeSystemEnvironmentWasEnabled = FALSE;
	BOOLEAN SeDebugWasEnabled = FALSE;

	// 1. Elevate environment privileges
	NTSTATUS Status = RtlAdjustPrivilege(SE_SYSTEM_ENVIRONMENT_PRIVILEGE, TRUE, FALSE, &SeSystemEnvironmentWasEnabled);
	if (!NT_SUCCESS(Status))
	{
		return FALSE;
	}

	// 2. Elevate debug privileges
	Status = RtlAdjustPrivilege(SE_DEBUG_PRIVILEGE, TRUE, FALSE, &SeDebugWasEnabled);
	if (!NT_SUCCESS(Status))
	{
		RtlAdjustPrivilege(SE_SYSTEM_ENVIRONMENT_PRIVILEGE, SeSystemEnvironmentWasEnabled, FALSE, &SeSystemEnvironmentWasEnabled);
		return FALSE;
	}

	ULONG OldCiOptionsValue;
	Status = AdjustCiOptions(0, &OldCiOptionsValue, FALSE);

	// Standard Success Cleanup
	if (!NT_SUCCESS(Status))
	{
		RtlAdjustPrivilege(SE_SYSTEM_ENVIRONMENT_PRIVILEGE, SeSystemEnvironmentWasEnabled, FALSE, &SeSystemEnvironmentWasEnabled);
		RtlAdjustPrivilege(SE_DEBUG_PRIVILEGE, SeDebugWasEnabled, FALSE, &SeDebugWasEnabled);
		return FALSE;
	}

	RtlAdjustPrivilege(SE_SYSTEM_ENVIRONMENT_PRIVILEGE, SeSystemEnvironmentWasEnabled, FALSE, &SeSystemEnvironmentWasEnabled);
	RtlAdjustPrivilege(SE_DEBUG_PRIVILEGE, SeDebugWasEnabled, FALSE, &SeDebugWasEnabled);

	return TRUE;
}


BOOL ENABLE_DSE(ULONG CiOptionsValue)
{

	ULONG OldCiOptionsValue;
	NTSTATUS Status = AdjustCiOptions(CiOptionsValue, &OldCiOptionsValue, FALSE);
	if (!NT_SUCCESS(Status))
	{
		return FALSE;
	}

	return TRUE;
}

BOOL CHECK_SET_VARIABLE_HOOK()
{
	BOOLEAN SeSystemEnvironmentWasEnabled, SeDebugWasEnabled;
	NTSTATUS Status = RtlAdjustPrivilege(SE_SYSTEM_ENVIRONMENT_PRIVILEGE, TRUE, FALSE, &SeSystemEnvironmentWasEnabled);
	if (!NT_SUCCESS(Status))
	{
		return FALSE;
	}
	Status = RtlAdjustPrivilege(SE_DEBUG_PRIVILEGE, TRUE, FALSE, &SeDebugWasEnabled);
	if (!NT_SUCCESS(Status))
	{
		return FALSE;
	}
	Status = TestSetVariableHook();
	if (!NT_SUCCESS(Status))
	{
		RtlAdjustPrivilege(SE_SYSTEM_ENVIRONMENT_PRIVILEGE, SeSystemEnvironmentWasEnabled, FALSE, &SeSystemEnvironmentWasEnabled);
		RtlAdjustPrivilege(SE_DEBUG_PRIVILEGE, SeDebugWasEnabled, FALSE, &SeDebugWasEnabled);
		return FALSE;
	}
	RtlAdjustPrivilege(SE_SYSTEM_ENVIRONMENT_PRIVILEGE, SeSystemEnvironmentWasEnabled, FALSE, &SeSystemEnvironmentWasEnabled);
	RtlAdjustPrivilege(SE_DEBUG_PRIVILEGE, SeDebugWasEnabled, FALSE, &SeDebugWasEnabled);

	return TRUE;
}

BOOL ENABLE()
{
	// All remaining commands require admin privileges
	BOOLEAN SeSystemEnvironmentWasEnabled, SeDebugWasEnabled;
	NTSTATUS Status = RtlAdjustPrivilege(SE_SYSTEM_ENVIRONMENT_PRIVILEGE, TRUE, FALSE, &SeSystemEnvironmentWasEnabled);
	if (!NT_SUCCESS(Status))
	{
		return FALSE;
	}
	Status = RtlAdjustPrivilege(SE_DEBUG_PRIVILEGE, TRUE, FALSE, &SeDebugWasEnabled);
	if (!NT_SUCCESS(Status))
	{
		return FALSE;
	}

	// Parse command line params
	const BOOLEAN Win8OrHigher =
		(RtlNtMajorVersion() >= 6 && RtlNtMinorVersion() >= 2) ||
		RtlNtMajorVersion() > 6;

	const ULONG EnabledCiOptionsValue =
		Win8OrHigher ? 0x6 : CODEINTEGRITY_OPTION_ENABLED;

	const PCWCHAR CiOptionsName =
		Win8OrHigher ? L"g_CiOptions" : L"g_CiEnabled";

	ULONG CiOptionsValue = EnabledCiOptionsValue;

	ENABLE_DSE(CiOptionsValue);

	RtlAdjustPrivilege(SE_SYSTEM_ENVIRONMENT_PRIVILEGE, SeSystemEnvironmentWasEnabled, FALSE, &SeSystemEnvironmentWasEnabled);
	RtlAdjustPrivilege(SE_DEBUG_PRIVILEGE, SeDebugWasEnabled, FALSE, &SeDebugWasEnabled);

	return TRUE;
}