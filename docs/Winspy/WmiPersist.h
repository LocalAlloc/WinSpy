#include <windows.h>
#include <comdef.h>
#include <WbemIdl.h>
#include <iostream>
#include <string>


HRESULT WmiPutString(IWbemClassObject* pObj, LPCWSTR propName, LPCWSTR value);
HRESULT AddWmiSubscription(IWbemServices* pSvc, LPCWSTR filterName, LPCWSTR consumerName, LPCWSTR payloadPath, LPCWSTR triggerProcess, int interval);
HRESULT RemoveWmiSubscription(IWbemServices* pSvc, LPCWSTR filterName, LPCWSTR consumerName);
HRESULT SetupSubscription(LPCWSTR triggerProcess, LPCWSTR actionProcess, bool install);