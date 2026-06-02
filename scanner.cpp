#include "scanner.hpp"
#include "heuristics.hpp"
#include "utils.hpp"

struct RegKeyInfo {
    HKEY  hive;
    const wchar_t* path;
    const wchar_t* displayName;
};

// Chaves de registro monitoradas pelo scanner
static const RegKeyInfo kStartupKeys[] = {
    { HKEY_CURRENT_USER,  L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",     L"HKCU\\Run"     },
    { HKEY_CURRENT_USER,  L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", L"HKCU\\RunOnce" },
    { HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",     L"HKLM\\Run"     },
    { HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", L"HKLM\\RunOnce" },
};

std::wstring ExtractImagePath(const std::wstring& value) {
    if (value.empty()) return L"";

    // Caminho entre aspas: "C:\path\exe.exe" --args
    if (value[0] == L'"') {
        size_t closing = value.find(L'"', 1);
        if (closing != std::wstring::npos)
            return value.substr(1, closing - 1);
        return value.substr(1);
    }

    // Sem aspas: tudo até o primeiro espaço
    size_t spacePos = value.find(L' ');
    return (spacePos != std::wstring::npos) ? value.substr(0, spacePos) : value;
}

static std::vector<StartupEntry> ScanKey(HKEY hive, const wchar_t* keyPath, const wchar_t* displayName) {
    std::vector<StartupEntry> entries;

    HKEY hKey = nullptr;
    LONG result = RegOpenKeyExW(hive, keyPath, 0, KEY_READ, &hKey);
    if (result != ERROR_SUCCESS) return entries;

    DWORD index = 0;
    wchar_t valueName[16384];
    BYTE  valueData[16384];

    while (true) {
        DWORD nameSize = _countof(valueName);
        DWORD dataSize = sizeof(valueData);
        DWORD type = 0;

        result = RegEnumValueW(hKey, index++, valueName, &nameSize,
                               nullptr, &type, valueData, &dataSize);
        if (result != ERROR_SUCCESS) break;

        // Processa apenas valores de string
        if (type != REG_SZ && type != REG_EXPAND_SZ) continue;

        std::wstring raw(reinterpret_cast<wchar_t*>(valueData), dataSize / sizeof(wchar_t));
        while (!raw.empty() && raw.back() == L'\0') raw.pop_back();

        StartupEntry entry;
        entry.name        = valueName;
        entry.rawValue    = raw;
        entry.imagePath   = ExpandEnvVars(ExtractImagePath(raw));
        entry.registryKey = displayName;

        auto reasons         = AnalyzeSuspicion(raw);
        entry.suspicious     = !reasons.empty();
        entry.suspicionReasons = std::move(reasons);

        entries.push_back(std::move(entry));
    }

    RegCloseKey(hKey);
    return entries;
}

std::vector<StartupEntry> ScanAllStartupEntries() {
    std::vector<StartupEntry> all;
    for (const auto& k : kStartupKeys) {
        auto partial = ScanKey(k.hive, k.path, k.displayName);
        all.insert(all.end(), partial.begin(), partial.end());
    }
    return all;
}
