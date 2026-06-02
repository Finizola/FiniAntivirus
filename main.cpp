#include <windows.h>
#include <shellapi.h>
#include <io.h>
#include <fcntl.h>
#include <iostream>
#include <fstream>
#include <string>
#include <vector>

#include "scanner.hpp"
#include "heuristics.hpp"
#include "process_manager.hpp"
#include "network_scanner.hpp"
#include "utils.hpp"

// ── Log em arquivo ────────────────────────────────────────────────────────────

static std::wofstream gLogFile;
static std::wstring   gLogPath;
static bool           gBackground = false; // true após FreeConsole()

static void InitLog() {
    wchar_t exePath[MAX_PATH];
    GetModuleFileNameW(nullptr, exePath, MAX_PATH);
    gLogPath = exePath;
    size_t sep = gLogPath.find_last_of(L"\\/");
    if (sep != std::wstring::npos) gLogPath = gLogPath.substr(0, sep);
    gLogPath += L"\\fini_antivirus.log";
    gLogFile.open(gLogPath, std::ios::app);
}

static void Log(const std::wstring& msg) {
    std::wstring line = L"[" + Timestamp() + L"] " + msg;
    if (!gBackground)
        std::wcout << line << L"\n";
    if (gLogFile.is_open())
        gLogFile << line << L"\n" << std::flush;
}

// ── Ícone na bandeja ──────────────────────────────────────────────────────────

#define TRAY_MSG (WM_APP + 1)

static NOTIFYICONDATAW gNID{};
static bool gTrayAdded = false;

static void InitTray(HWND hwnd) {
    gNID.cbSize           = sizeof(gNID);
    gNID.hWnd             = hwnd;
    gNID.uID              = 1;
    gNID.uFlags           = NIF_ICON | NIF_TIP | NIF_MESSAGE;
    gNID.uCallbackMessage = TRAY_MSG;
    gNID.hIcon            = LoadIconW(nullptr, IDI_SHIELD);
    wcscpy_s(gNID.szTip, L"FiniSCANNER - Monitorando\nClique para abrir o log");
    gTrayAdded = Shell_NotifyIconW(NIM_ADD, &gNID) != FALSE;
}

static void ShowTrayAlert(const std::wstring& title, const std::wstring& msg) {
    if (!gTrayAdded) return;
    gNID.uFlags      = NIF_ICON | NIF_TIP | NIF_MESSAGE | NIF_INFO;
    gNID.dwInfoFlags = NIIF_WARNING;
    gNID.uTimeout    = 8000;
    wcscpy_s(gNID.szInfoTitle, title.c_str());
    wcscpy_s(gNID.szInfo,      msg.c_str());
    Shell_NotifyIconW(NIM_MODIFY, &gNID);
}

static void RemoveTray() {
    if (gTrayAdded) Shell_NotifyIconW(NIM_DELETE, &gNID);
}

// ── Janela oculta — recebe mensagens da bandeja ───────────────────────────────

static LRESULT CALLBACK TrayWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == TRAY_MSG && (lp == WM_LBUTTONUP || lp == WM_LBUTTONDBLCLK)) {
        // Abre o log no editor padrão ao clicar no escudo
        ShellExecuteW(nullptr, L"open", gLogPath.c_str(), nullptr, nullptr, SW_SHOW);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static HWND CreateHiddenWindow() {
    WNDCLASSW wc{};
    wc.lpfnWndProc   = TrayWndProc;
    wc.hInstance     = GetModuleHandleW(nullptr);
    wc.lpszClassName = L"FiniSCANNERHidden";
    RegisterClassW(&wc);
    return CreateWindowExW(0, L"FiniSCANNERHidden", L"", 0,
                           0, 0, 0, 0, HWND_MESSAGE, nullptr, wc.hInstance, nullptr);
}

// ── Utilitários de console ────────────────────────────────────────────────────

static void PrintBanner() {
    std::wcout << L"=======================================================\n";
    std::wcout << L"   FiniSCANNER  |  Detector de Persistencia\n";
    std::wcout << L"=======================================================\n\n";
}

static void PrintEntry(const StartupEntry& entry) {
    const wchar_t* tag = entry.suspicious ? L"[!] SUSPEITO" : L"[+] OK      ";
    std::wcout << tag << L"  " << entry.name << L"\n";
    std::wcout << L"             Path : " << entry.imagePath   << L"\n";
    std::wcout << L"             Key  : " << entry.registryKey << L"\n";
    for (const auto& r : entry.suspicionReasons)
        std::wcout << L"             -> " << r << L"\n";
    std::wcout << L"\n";
}

static bool PromptYesNo(const wchar_t* msg) {
    std::wcout << msg << L" [s/n]: ";
    std::wstring line;
    std::getline(std::wcin, line);
    return (!line.empty() && (line[0] == L's' || line[0] == L'S'));
}

static void Pause() {
    std::wcout << L"\nPressione Enter para sair...";
    std::wcin.ignore(1000, L'\n');
    std::wcin.get();
}

// ── Scanner de rede ───────────────────────────────────────────────────────────

static void PrintNetworkEntry(const NetworkEntry& e) {
    const wchar_t* tag = e.suspicious ? L"[!] SUSPEITO" : L"[+] OK      ";
    std::wcout << tag << L"  " << e.protocol << L"  "
               << e.localAddr << L":" << e.localPort;
    if (!e.remoteAddr.empty() && e.remoteAddr != L"0.0.0.0")
        std::wcout << L" -> " << e.remoteAddr << L":" << e.remotePort;
    std::wcout << L"  [" << e.state << L"]\n";
    std::wcout << L"             PID  : " << e.pid << L"  " << e.processName << L"\n";
    if (!e.processPath.empty())
        std::wcout << L"             Path : " << e.processPath << L"\n";
    for (const auto& r : e.suspicionReasons)
        std::wcout << L"             -> " << r << L"\n";
    std::wcout << L"\n";
}

static void RunNetworkScan() {
    std::wcout << L"\n=======================================================\n";
    std::wcout << L"   SCAN DE REDE — Portas e Conexoes\n";
    std::wcout << L"=======================================================\n\n";

    auto connections = ScanNetworkConnections();

    int suspicious = 0;
    for (const auto& c : connections) if (c.suspicious) suspicious++;

    if (connections.empty()) {
        std::wcout << L"Nenhuma conexao encontrada.\n";
        return;
    }

    // Exibe apenas suspeitas por padrão; mostra todas se o usuário quiser
    std::wcout << L"Conexoes suspeitas: " << suspicious
               << L" / Total: " << connections.size() << L"\n\n";

    if (suspicious == 0) {
        std::wcout << L"[+] Nenhuma conexao ou porta suspeita detectada.\n";
        return;
    }

    for (const auto& c : connections)
        if (c.suspicious) PrintNetworkEntry(c);

    if (PromptYesNo(L"Exibir todas as conexoes (inclusive as OK)?")) {
        std::wcout << L"\n--- Todas as conexoes ---\n\n";
        for (const auto& c : connections)
            if (!c.suspicious) PrintNetworkEntry(c);
    }

    // Remediação: oferece matar processos com conexões suspeitas
    std::wcout << L"\n--- Remediacao de rede ---\n";
    for (const auto& c : connections) {
        if (!c.suspicious || c.processPath.empty()) continue;
        std::wstring prompt = L"Finalizar processo suspeito? PID " +
                              std::to_wstring(c.pid) + L" (" + c.processName + L")";
        if (PromptYesNo(prompt.c_str())) {
            if (TerminateProcessByPID(c.pid))
                std::wcout << L"[OK] Processo " << c.pid << L" finalizado.\n";
            else
                std::wcout << L"[ERRO] Falha. Tente como Administrador.\n";
        }
    }
}

// ── Remediação em lote ────────────────────────────────────────────────────────

static void BatchRemediate(const std::vector<StartupEntry>& entries) {
    std::vector<std::wstring> paths;
    for (const auto& e : entries)
        if (e.suspicious && !e.imagePath.empty()) paths.push_back(e.imagePath);

    std::wcout << L"\n--- FASE 1: Eliminando processos suspeitos ---\n";
    int killed = TerminateAllByPaths(paths);
    if (killed > 0)
        std::wcout << L"[OK] " << killed << L" processo(s) finalizado(s) simultaneamente.\n";
    else
        std::wcout << L"[INFO] Nenhum processo suspeito em execucao.\n";

    std::wcout << L"\n--- FASE 2: Removendo entradas do registro ---\n";
    for (const auto& e : entries) {
        if (!e.suspicious) continue;
        if (RemoveRegistryEntry(e.registryKey, e.name))
            std::wcout << L"[OK] Removido: " << e.name << L"\n";
        else
            std::wcout << L"[ERRO] Falha: " << e.name << L" (requer Administrador?)\n";
    }

    std::wcout << L"\n--- FASE 3: Deletar arquivos do disco? ---\n";
    for (const auto& e : entries) {
        if (!e.suspicious) continue;
        if (PromptYesNo((L"Deletar: " + e.imagePath + L"?").c_str())) {
            if (DeleteExecutable(e.imagePath))
                std::wcout << L"[OK] Arquivo deletado (ou agendado para proximo boot).\n";
            else
                std::wcout << L"[ERRO] Nao foi possivel deletar o arquivo.\n";
        }
    }
}

// ── Monitoramento contínuo ────────────────────────────────────────────────────

static void AutoRemediate(const StartupEntry& entry) {
    Log(L"[ALERTA] Nova entrada suspeita: " + entry.name + L" -> " + entry.imagePath);
    ShowTrayAlert(L"FiniSCANNER - Ameaca detectada!", entry.name + L"\n" + entry.imagePath);

    int killed = TerminateAllByPaths({ entry.imagePath });
    if (killed > 0) Log(L"[AUTO] Processo finalizado.");
    if (RemoveRegistryEntry(entry.registryKey, entry.name)) Log(L"[AUTO] Entrada removida do registro.");
    if (DeleteExecutable(entry.imagePath))                  Log(L"[AUTO] Arquivo deletado do disco.");
}

static void MonitorStartupKeys(std::vector<StartupEntry> knownEntries, HWND hwnd) {
    struct KeyDef { HKEY hive; const wchar_t* path; const wchar_t* display; };
    static const KeyDef kKeys[] = {
        { HKEY_CURRENT_USER,  L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",     L"HKCU\\Run"     },
        { HKEY_CURRENT_USER,  L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", L"HKCU\\RunOnce" },
        { HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",     L"HKLM\\Run"     },
        { HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", L"HKLM\\RunOnce" },
    };
    const int N = 4;

    HKEY   hKeys[N]   = {};
    HANDLE hEvents[N] = {};

    for (int i = 0; i < N; i++) {
        hEvents[i] = CreateEventW(nullptr, FALSE, FALSE, nullptr);
        if (RegOpenKeyExW(kKeys[i].hive, kKeys[i].path, 0, KEY_NOTIFY, &hKeys[i]) == ERROR_SUCCESS)
            RegNotifyChangeKeyValue(hKeys[i], FALSE,
                REG_NOTIFY_CHANGE_LAST_SET | REG_NOTIFY_CHANGE_NAME,
                hEvents[i], TRUE);
    }

    InitTray(hwnd);
    Log(L"[Monitor] FiniSCANNER iniciado. Clique no escudo na bandeja para ver o log.");

    // Desvincula completamente do console — a janela some da barra de tarefas
    gBackground = true;
    FreeConsole();

    while (true) {
        // MsgWaitForMultipleObjects processa tanto eventos de registro quanto cliques na bandeja
        DWORD result = MsgWaitForMultipleObjects(N, hEvents, FALSE, 500, QS_ALLINPUT);

        if (result == WAIT_OBJECT_0 + N) {
            MSG msg{};
            while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            continue;
        }

        if (result == WAIT_TIMEOUT) continue;

        if (result >= WAIT_OBJECT_0 && result < WAIT_OBJECT_0 + N) {
            int idx = result - WAIT_OBJECT_0;
            Log(L"[Monitor] Mudanca detectada em " + std::wstring(kKeys[idx].display));

            auto current = ScanAllStartupEntries();
            for (const auto& entry : current) {
                if (!entry.suspicious) continue;
                bool isNew = true;
                for (const auto& known : knownEntries)
                    if (known.name == entry.name && known.registryKey == entry.registryKey)
                        { isNew = false; break; }
                if (isNew) AutoRemediate(entry);
            }

            knownEntries = current;
            RegNotifyChangeKeyValue(hKeys[idx], FALSE,
                REG_NOTIFY_CHANGE_LAST_SET | REG_NOTIFY_CHANGE_NAME,
                hEvents[idx], TRUE);
        }
    }

    RemoveTray();
    for (int i = 0; i < N; i++) { CloseHandle(hEvents[i]); RegCloseKey(hKeys[i]); }
}

// ── Ponto de entrada ─────────────────────────────────────────────────────────

int wmain() {
    _setmode(_fileno(stdout), _O_U16TEXT);
    _setmode(_fileno(stdin),  _O_U16TEXT);

    InitLog();
    PrintBanner();

    if (!IsRunningAsAdmin())
        std::wcout << L"[AVISO] Sem privilegios de Administrador.\n"
                      L"        Chaves HKLM e processos protegidos podem ser ignorados.\n\n";

    std::wcout << L"Escaneando entradas de startup...\n\n";
    auto entries = ScanAllStartupEntries();

    if (entries.empty()) {
        std::wcout << L"Nenhuma entrada de startup encontrada.\n";
        Pause(); return 0;
    }

    for (const auto& e : entries) PrintEntry(e);

    int suspicious = 0;
    for (const auto& e : entries) if (e.suspicious) suspicious++;

    std::wcout << L"=======================================================\n";
    std::wcout << L"Total de entradas : " << entries.size() << L"\n";
    std::wcout << L"Suspeitas         : " << suspicious     << L"\n";
    std::wcout << L"=======================================================\n";

    if (suspicious > 0 && PromptYesNo(L"\nRemediar todas as entradas suspeitas?"))
        BatchRemediate(entries);

    RunNetworkScan();

    if (PromptYesNo(L"\nAtivar monitoramento continuo em background?")) {
        std::wcout << L"\nO console sera fechado. Um escudo aparecera na bandeja do sistema.\n";
        std::wcout << L"Clique no escudo para abrir o log de eventos.\n";
        std::wcout << L"Para encerrar: Gerenciador de Tarefas -> startup_scanner.exe\n\n";
        std::wcout << L"Pressione Enter para iniciar...";
        std::wcin.ignore(1000, L'\n'); std::wcin.get();

        HWND hwnd = CreateHiddenWindow();
        MonitorStartupKeys(entries, hwnd);
        return 0;
    }

    std::wcout << L"\nConcluido.\n";
    Pause();
    return 0;
}
