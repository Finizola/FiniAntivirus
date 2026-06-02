// Winsock2 deve vir antes de windows.h para evitar conflitos
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <tlhelp32.h>

#include "network_scanner.hpp"
#include "utils.hpp"
#include <vector>
#include <map>

// ── Conversão de endereço IP para string ──────────────────────────────────────

static std::wstring IPv4ToString(DWORD addr) {
    in_addr a;
    a.s_addr = addr;
    char buf[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &a, buf, sizeof(buf));
    int len = MultiByteToWideChar(CP_ACP, 0, buf, -1, nullptr, 0);
    std::wstring result(len, L'\0');
    MultiByteToWideChar(CP_ACP, 0, buf, -1, result.data(), len);
    result.resize(wcslen(result.c_str()));
    return result;
}

static std::wstring IPv6ToString(const UCHAR addr[16]) {
    in6_addr a{};
    memcpy(a.s6_addr, addr, 16);
    char buf[INET6_ADDRSTRLEN];
    inet_ntop(AF_INET6, &a, buf, sizeof(buf));
    int len = MultiByteToWideChar(CP_ACP, 0, buf, -1, nullptr, 0);
    std::wstring result(len, L'\0');
    MultiByteToWideChar(CP_ACP, 0, buf, -1, result.data(), len);
    result.resize(wcslen(result.c_str()));
    return result;
}

static std::wstring TcpStateToString(DWORD state) {
    switch (state) {
        case MIB_TCP_STATE_CLOSED:     return L"CLOSED";
        case MIB_TCP_STATE_LISTEN:     return L"LISTENING";
        case MIB_TCP_STATE_SYN_SENT:   return L"SYN_SENT";
        case MIB_TCP_STATE_SYN_RCVD:   return L"SYN_RCVD";
        case MIB_TCP_STATE_ESTAB:      return L"ESTABLISHED";
        case MIB_TCP_STATE_FIN_WAIT1:  return L"FIN_WAIT1";
        case MIB_TCP_STATE_FIN_WAIT2:  return L"FIN_WAIT2";
        case MIB_TCP_STATE_CLOSE_WAIT: return L"CLOSE_WAIT";
        case MIB_TCP_STATE_CLOSING:    return L"CLOSING";
        case MIB_TCP_STATE_LAST_ACK:   return L"LAST_ACK";
        case MIB_TCP_STATE_TIME_WAIT:  return L"TIME_WAIT";
        case MIB_TCP_STATE_DELETE_TCB: return L"DELETE_TCB";
        default:                       return L"UNKNOWN";
    }
}

// ── Informações de processo por PID ──────────────────────────────────────────

static void FillProcessInfo(NetworkEntry& entry) {
    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, entry.pid);
    if (!hProc) { entry.processName = L"[Acesso negado]"; return; }

    wchar_t fullPath[MAX_PATH];
    DWORD sz = MAX_PATH;
    if (QueryFullProcessImageNameW(hProc, 0, fullPath, &sz)) {
        entry.processPath = fullPath;
        size_t sep = entry.processPath.find_last_of(L"\\/");
        entry.processName = (sep != std::wstring::npos)
            ? entry.processPath.substr(sep + 1)
            : entry.processPath;
    } else {
        entry.processName = L"[Desconhecido]";
    }
    CloseHandle(hProc);
}

// ── Heurísticas de rede ───────────────────────────────────────────────────────

// Portas associadas a backdoors e ferramentas de acesso remoto não autorizadas
static const USHORT kBackdoorPorts[] = {
    1234, 1337, 1338, 2222, 3333, 4444, 4445,
    5554, 5555, 6666, 6667, 7777, 8686, 8888,
    9090, 9999, 10000, 12345, 31337, 65535,
};

// Portas legítimas muito comuns — reduz falsos positivos
static const USHORT kLegitPorts[] = {
    80, 443, 8080, 8443,            // HTTP/HTTPS
    53,                              // DNS
    135, 139, 445,                  // Windows/SMB
    3389,                           // RDP
    5900,                           // VNC (pode ser suspeito em alguns contextos)
    1433, 3306, 5432, 27017,        // bancos de dados
    5040, 7680,                     // Windows Update / BranchCache
    49152, 49153, 49154, 49155,     // portas efêmeras do Windows (RPC dinâmico)
};

static bool IsBackdoorPort(USHORT port) {
    for (USHORT p : kBackdoorPorts) if (port == p) return true;
    return false;
}

static bool IsLegitPort(USHORT port) {
    if (port < 1024) return true; // portas bem conhecidas são geralmente legítimas
    for (USHORT p : kLegitPorts) if (port == p) return true;
    return false;
}

static bool IsInSuspiciousPath(const std::wstring& path) {
    std::wstring lower = ToLower(path);
    std::wstring suspDirs[] = {
        GetEnvVar(L"TEMP"), GetEnvVar(L"TMP"),
        GetEnvVar(L"LOCALAPPDATA") + L"\\temp",
        ToLower(L"C:\\Users\\Public\\"),
        ToLower(L"C:\\Temp\\"),
    };
    for (const auto& d : suspDirs)
        if (!d.empty() && lower.find(d) == 0) return true;
    return false;
}

static std::vector<std::wstring> AnalyzeNetworkSuspicion(const NetworkEntry& e) {
    std::vector<std::wstring> reasons;

    if (IsBackdoorPort(e.localPort))
        reasons.push_back(L"Porta local associada a backdoor: " + std::to_wstring(e.localPort));

    if (e.state == L"LISTENING" && e.localAddr == L"0.0.0.0" && !IsLegitPort(e.localPort))
        reasons.push_back(L"Escutando em todas as interfaces (0.0.0.0) em porta nao padrao");

    if (!e.processPath.empty() && IsInSuspiciousPath(e.processPath))
        reasons.push_back(L"Processo em diretorio suspeito: " + e.processPath);

    // Conexão de saída de processo desconhecido para porta não padrão
    if (e.state == L"ESTABLISHED" && e.remotePort != 80 && e.remotePort != 443
        && !e.processPath.empty() && IsInSuspiciousPath(e.processPath))
        reasons.push_back(L"Conexao de saida para porta incomum (" +
                          std::to_wstring(e.remotePort) + L") de processo suspeito");

    return reasons;
}

// ── Coleta de tabelas TCP/UDP ─────────────────────────────────────────────────

static void CollectTcpV4(std::vector<NetworkEntry>& out) {
    DWORD size = 0;
    GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    std::vector<BYTE> buf(size);
    if (GetExtendedTcpTable(buf.data(), &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) != NO_ERROR)
        return;

    auto* table = reinterpret_cast<MIB_TCPTABLE_OWNER_PID*>(buf.data());
    for (DWORD i = 0; i < table->dwNumEntries; i++) {
        auto& row = table->table[i];

        NetworkEntry e;
        e.protocol   = L"TCP";
        e.localAddr  = IPv4ToString(row.dwLocalAddr);
        e.localPort  = ntohs(static_cast<USHORT>(row.dwLocalPort));
        e.remoteAddr = IPv4ToString(row.dwRemoteAddr);
        e.remotePort = ntohs(static_cast<USHORT>(row.dwRemotePort));
        e.state      = TcpStateToString(row.dwState);
        e.pid        = row.dwOwningPid;
        FillProcessInfo(e);

        auto reasons    = AnalyzeNetworkSuspicion(e);
        e.suspicious    = !reasons.empty();
        e.suspicionReasons = std::move(reasons);
        out.push_back(std::move(e));
    }
}

static void CollectTcpV6(std::vector<NetworkEntry>& out) {
    DWORD size = 0;
    GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0);
    std::vector<BYTE> buf(size);
    if (GetExtendedTcpTable(buf.data(), &size, FALSE, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0) != NO_ERROR)
        return;

    auto* table = reinterpret_cast<MIB_TCP6TABLE_OWNER_PID*>(buf.data());
    for (DWORD i = 0; i < table->dwNumEntries; i++) {
        auto& row = table->table[i];

        NetworkEntry e;
        e.protocol   = L"TCP6";
        e.localAddr  = IPv6ToString(row.ucLocalAddr);
        e.localPort  = ntohs(static_cast<USHORT>(row.dwLocalPort));
        e.remoteAddr = IPv6ToString(row.ucRemoteAddr);
        e.remotePort = ntohs(static_cast<USHORT>(row.dwRemotePort));
        e.state      = TcpStateToString(row.dwState);
        e.pid        = row.dwOwningPid;
        FillProcessInfo(e);

        auto reasons    = AnalyzeNetworkSuspicion(e);
        e.suspicious    = !reasons.empty();
        e.suspicionReasons = std::move(reasons);
        out.push_back(std::move(e));
    }
}

static void CollectUdpV4(std::vector<NetworkEntry>& out) {
    DWORD size = 0;
    GetExtendedUdpTable(nullptr, &size, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0);
    std::vector<BYTE> buf(size);
    if (GetExtendedUdpTable(buf.data(), &size, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0) != NO_ERROR)
        return;

    auto* table = reinterpret_cast<MIB_UDPTABLE_OWNER_PID*>(buf.data());
    for (DWORD i = 0; i < table->dwNumEntries; i++) {
        auto& row = table->table[i];

        NetworkEntry e;
        e.protocol  = L"UDP";
        e.localAddr = IPv4ToString(row.dwLocalAddr);
        e.localPort = ntohs(static_cast<USHORT>(row.dwLocalPort));
        e.state     = L"LISTENING";
        e.pid       = row.dwOwningPid;
        FillProcessInfo(e);

        // UDP não tem estado — só checa a porta
        if (IsBackdoorPort(e.localPort)) {
            e.suspicious = true;
            e.suspicionReasons.push_back(
                L"Porta UDP associada a backdoor: " + std::to_wstring(e.localPort));
        }
        out.push_back(std::move(e));
    }
}

// ── Ponto de entrada público ──────────────────────────────────────────────────

std::vector<NetworkEntry> ScanNetworkConnections() {
    std::vector<NetworkEntry> all;
    CollectTcpV4(all);
    CollectTcpV6(all);
    CollectUdpV4(all);
    return all;
}
