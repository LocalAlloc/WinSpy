// hooks.h
#pragma once

#include <ntddk.h>
#include "filehidehooks.h" // Ensures the original function pointers (e.g., ZwQueryDirectoryFilePtr) are visible

typedef struct _INLINE_HOOK {
    PVOID TargetAddress;
    UCHAR OriginalBytes[14];
    BOOLEAN IsHooked;
} INLINE_HOOK, * PINLINE_HOOK;

/* Engine Interfaces */
void InitializeHooks(void);
void DeinitializeHooks(void);
