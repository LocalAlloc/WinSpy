#pragma once
#include <Windows.h>
#include <iostream>
#include <string>



#define CONTROL_PIPE_NAME L"\\\\.\\pipe\\$.$xcx"

#define CONTROL_UNINSTALL       0x4005
#define CONTROL_SYSTEM_REBOOT   0x4006
#define CONTROL_RUN_WATCHDOG    0x4007
#define CONTROL_SYSTEM_BSOD				        0x4002
#define CONTROL_SYSTEM_MBR                               0x4003
#define CONTROL_SELFDESTRUCT 						  0x4004

enum class ControlCommand
{
    Watchdog,
    Uninstall,
    Reboot,
    SelfDestruct,
    OverWriteMbr,
	TriggerBSOD
};



extern bool g_ControlPipeConnected;
bool CheckControlPipe();
bool DispatchControlCommand(ControlCommand command);