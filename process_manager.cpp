#include "process_manager.hpp"
#include "utils.hpp"
#include <tlhelp32.h>

DWORD FindProcessByPath(const std::wstring& imagePath) {
    std::wstring targetLower = ToLower(imagePath);

    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return 0;

    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    DWORD foundPID = 0;

    if (Process32FirstW(snapshot, &entry)) {
        do {
            HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, entry.th32ProcessID);
            if (!hProc) continue;
            wchar_t fullPath[MAX_PATH];
            DWORD sz = MAX_PATH;
            if (QueryFullProcessImageNameW(hProc, 0, fullPath, &sz))
                if (ToLower(fullPath) == targetLower) { foundPID = entry.th32ProcessID; CloseHandle(hProc); break; }
            CloseHandle(hProc);
        } while (Process32NextW(snapshot, &entry));
    }

    CloseHandle(snapshot);
    return foundPID;
}

bool TerminateProcessByPID(DWORD pid) {
    HANDLE hProc = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
    if (!hProc) return false;
    bool ok = TerminateProcess(hProc, 1) != FALSE;
    CloseHandle(hProc);
    return ok;
}

// ── [MELHORIA 1] Eliminação simultânea ───────────────────────────────────────
// Estratégia: um único snapshot → abre TODOS os handles de uma vez → termina
// todos de uma vez. Isso fecha a janela de tempo em que o watchdog poderia
// perceber que o payload foi morto e relançá-lo antes de ser morto também.
int TerminateAllByPaths(const std::vector<std::wstring>& imagePaths) {
    // Normaliza os alvos para comparação case-insensitive
    std::vector<std::wstring> targets;
    for (const auto& p : imagePaths)
        targets.push_back(ToLower(p));

    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return 0;

    // Fase 1: coleta todos os handles antes de terminar qualquer processo
    std::vector<HANDLE> toKill;

    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);

    if (Process32FirstW(snapshot, &entry)) {
        do {
            HANDLE hProc = OpenProcess(
                PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, entry.th32ProcessID);
            if (!hProc) continue;

            wchar_t fullPath[MAX_PATH];
            DWORD sz = MAX_PATH;
            if (QueryFullProcessImageNameW(hProc, 0, fullPath, &sz)) {
                std::wstring lower = ToLower(fullPath);
                for (const auto& t : targets) {
                    if (lower == t) { toKill.push_back(hProc); hProc = nullptr; break; }
                }
            }
            if (hProc) CloseHandle(hProc);
        } while (Process32NextW(snapshot, &entry));
    }
    CloseHandle(snapshot);

    // Fase 2: termina todos simultaneamente
    for (HANDLE h : toKill) {
        TerminateProcess(h, 1);
        CloseHandle(h);
    }

    return static_cast<int>(toKill.size());
}

// ── [MELHORIA 3] Deleção do executável ───────────────────────────────────────
// Após matar o processo, o SO pode levar alguns milissegundos para liberar
// os handles do arquivo — daí a necessidade de retry com espera.
bool DeleteExecutable(const std::wstring& imagePath) {
    for (int attempt = 0; attempt < 5; attempt++) {
        if (DeleteFileW(imagePath.c_str())) return true;
        DWORD err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND) return false; // já não existe
        Sleep(400);
    }
    // Fallback: agenda deleção no próximo boot se o arquivo estiver bloqueado
    return MoveFileExW(imagePath.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT) != FALSE;
}

bool RemoveRegistryEntry(const std::wstring& keyDisplayName, const std::wstring& valueName) {
    struct KeyMap { const wchar_t* display; HKEY hive; const wchar_t* subkey; };

    static const KeyMap kMap[] = {
        { L"HKCU\\Run",     HKEY_CURRENT_USER,  L"Software\\Microsoft\\Windows\\CurrentVersion\\Run"     },
        { L"HKCU\\RunOnce", HKEY_CURRENT_USER,  L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce" },
        { L"HKLM\\Run",     HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run"     },
        { L"HKLM\\RunOnce", HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce" },
    };

    HKEY hive = nullptr; const wchar_t* subkey = nullptr;
    for (const auto& km : kMap)
        if (keyDisplayName == km.display) { hive = km.hive; subkey = km.subkey; break; }
    if (!hive) return false;

    HKEY hKey = nullptr;
    if (RegOpenKeyExW(hive, subkey, 0, KEY_SET_VALUE, &hKey) != ERROR_SUCCESS) return false;
    bool ok = RegDeleteValueW(hKey, valueName.c_str()) == ERROR_SUCCESS;
    RegCloseKey(hKey);
    return ok;
}
