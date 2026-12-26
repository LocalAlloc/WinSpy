#pragma once
#include <Windows.h>


int InstallBootkit();
extern BOOL CheckEfiFileExists(
    const wchar_t* filePath);
bool NormalizeDriverImagePath(
    const wchar_t* serviceName);

BOOLEAN
IsVbsEnabled(
);