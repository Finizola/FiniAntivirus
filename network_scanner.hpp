#pragma once
#include <windows.h>
#include <string>
#include <vector>

struct NetworkEntry {
    std::wstring protocol;      // TCP / UDP
    std::wstring localAddr;
    USHORT       localPort;
    std::wstring remoteAddr;
    USHORT       remotePort;
    std::wstring state;         // LISTENING, ESTABLISHED, TIME_WAIT...
    DWORD        pid;
    std::wstring processName;
    std::wstring processPath;
    bool         suspicious = false;
    std::vector<std::wstring> suspicionReasons;
};

std::vector<NetworkEntry> ScanNetworkConnections();
