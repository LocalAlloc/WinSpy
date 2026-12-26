#include "ssdt.h"

/* Support functions. */
/// <summary>
/// Disable Memory Write Protection
/// CR0 (Control Register 0) contains a few flags, one of them checks if there's write protection. This function will set it to false.
/// </summary>
void deprotect_mem()
{
	UINT_PTR cr0 = __readcr0();
	cr0 &= ~((UINT_PTR)0x10000); // Clear the WP (Write Protect) bit field flag
	__writecr0(cr0);
}

/// <summary>
/// Enables Memory Write Protection
/// CR0 (Control Register 0) contains a few flags, one of them checks if there's write protection. This function will set it to true.
/// </summary>
void protect_mem()
{
	UINT_PTR cr0 = __readcr0();
	cr0 |= ((UINT_PTR)0x10000); // Set the WP bit back to active state
	__writecr0(cr0);
}

//long ssdtHookk(long sysServiceFunction, long hookAddr)
//{
//	deprotect_mem(); // Disable memory write protections.
//	long originalSysServiceFunction = InterlockedExchange((PLONG)&SYSTEMSERVICE(sysServiceFunction), hookAddr); // Switches the left value with the right one, returns the original left side value.
//	protect_mem(); // Re-enable memory write protections.
//
//	return originalSysServiceFunction;
//}



//ULONG_PTR ssdtHook(ULONG_PTR sysServiceFunction, ULONG_PTR hookAddr)
//{
//	if (G_KeServiceDescriptorTable == NULL) return 0;
//
//
//	deprotect_mem(); // Disable memory write protections.
//
//	// FIXED: Swapped out InterlockedExchange for InterlockedExchangePointer 
//	// and cast the target variables to PVOID volatile* to handle 64-bit pointer swaps safely.
//	ULONG_PTR originalSysServiceFunction = (ULONG_PTR)InterlockedExchangePointer(
//		(PVOID volatile*)&SYSTEMSERVICE_X64(sysServiceFunction),
//		(PVOID)hookAddr
//	);
//
//
//	protect_mem(); // Re-enable memory write protections.
//
//	return originalSysServiceFunction;
//}