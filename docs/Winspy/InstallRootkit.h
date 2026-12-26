#include <windows.h>
#include <winsvc.h>
#include <string>


//bool InstallEmbeddedBootDriver(
//    HINSTANCE hInstance,
//    const wchar_t* driverName);

bool DeleteExistingDriverService(
    SC_HANDLE hSCM,
    const wchar_t* driverName);