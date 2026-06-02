#include "heuristics.hpp"
#include "utils.hpp"
#include <windows.h>
#include <map>
#include <cmath>

// ── Heurística 1: localização suspeita ───────────────────────────────────────

static bool IsInSuspiciousLocation(const std::wstring& imagePath) {
    std::wstring lower = ToLower(imagePath);

    // Diretórios temporários são locais clássicos de drop de malware
    std::wstring suspicious[] = {
        GetEnvVar(L"TEMP"),
        GetEnvVar(L"TMP"),
        GetEnvVar(L"LOCALAPPDATA") + L"\\temp",
        ToLower(L"C:\\Users\\Public\\"),
        ToLower(L"C:\\Temp\\"),
        ToLower(L"C:\\Windows\\Temp\\"),
    };

    for (const auto& dir : suspicious)
        if (!dir.empty() && lower.find(dir) == 0)
            return true;

    return false;
}

// ── Heurística 2: nome que imita processo do sistema ─────────────────────────

static const wchar_t* kSystemProcesses[] = {
    L"svchost.exe", L"explorer.exe", L"lsass.exe",   L"csrss.exe",
    L"winlogon.exe", L"services.exe", L"smss.exe",   L"wininit.exe",
    L"spoolsv.exe",  L"taskhost.exe", L"conhost.exe", L"dllhost.exe",
    L"taskhostw.exe", L"runtimebroker.exe",
};

static bool MimicsSystemProcess(const std::wstring& imagePath) {
    std::wstring lower = ToLower(imagePath);

    size_t sep = lower.find_last_of(L"\\/");
    std::wstring filename = (sep != std::wstring::npos) ? lower.substr(sep + 1) : lower;
    std::wstring dir      = (sep != std::wstring::npos) ? lower.substr(0, sep)  : L"";

    for (const auto* sp : kSystemProcesses) {
        if (filename == ToLower(sp)) {
            // Processos legítimos vivem em System32 ou SysWOW64
            bool inSystem32  = dir.find(L"\\windows\\system32")  != std::wstring::npos;
            bool inSysWOW64  = dir.find(L"\\windows\\syswow64")  != std::wstring::npos;
            bool inSysNative = dir.find(L"\\windows\\sysnative") != std::wstring::npos;
            if (!inSystem32 && !inSysWOW64 && !inSysNative)
                return true;
        }
    }
    return false;
}

// ── Heurística 3: arquivo inexistente ────────────────────────────────────────

static bool FileExists(const std::wstring& path) {
    DWORD attrs = GetFileAttributesW(path.c_str());
    return (attrs != INVALID_FILE_ATTRIBUTES);
}

// ── Heurística 4: entropia alta no nome (nome gerado aleatoriamente) ──────────
// Malware frequentemente usa nomes aleatórios como "aB3xKp9.exe"

static double ShannonEntropy(const std::wstring& s) {
    if (s.empty()) return 0.0;
    std::map<wchar_t, int> freq;
    for (wchar_t c : s) freq[c]++;
    double e = 0.0, len = static_cast<double>(s.size());
    for (auto& [ch, cnt] : freq) {
        double p = cnt / len;
        e -= p * std::log2(p);
    }
    return e;
}

static bool HasHighEntropyFilename(const std::wstring& imagePath) {
    size_t sep = imagePath.find_last_of(L"\\/");
    std::wstring filename = (sep != std::wstring::npos) ? imagePath.substr(sep + 1) : imagePath;

    // Remove extensão antes de calcular entropia
    size_t dot = filename.rfind(L'.');
    if (dot != std::wstring::npos) filename = filename.substr(0, dot);

    // Nomes entre 5 e 20 chars com entropia alta são suspeitos
    if (filename.size() >= 5 && filename.size() <= 20)
        if (ShannonEntropy(filename) > 3.8)
            return true;

    return false;
}

// ── Ponto de entrada público ──────────────────────────────────────────────────

std::vector<std::wstring> AnalyzeSuspicion(const std::wstring& rawValue) {
    std::vector<std::wstring> reasons;

    // Extrai caminho do executável do valor bruto do registro
    std::wstring imagePath;
    if (!rawValue.empty() && rawValue[0] == L'"') {
        size_t closing = rawValue.find(L'"', 1);
        imagePath = (closing != std::wstring::npos)
            ? rawValue.substr(1, closing - 1)
            : rawValue.substr(1);
    } else {
        size_t sp = rawValue.find(L' ');
        imagePath = (sp != std::wstring::npos) ? rawValue.substr(0, sp) : rawValue;
    }

    imagePath = ExpandEnvVars(imagePath);

    if (!FileExists(imagePath))
        reasons.push_back(L"Arquivo nao encontrado: " + imagePath);

    if (IsInSuspiciousLocation(imagePath))
        reasons.push_back(L"Executavel em diretorio suspeito: " + imagePath);

    if (MimicsSystemProcess(imagePath))
        reasons.push_back(L"Nome imita processo do sistema mas esta em local incorreto");

    if (HasHighEntropyFilename(imagePath))
        reasons.push_back(L"Nome do arquivo com alta entropia (possivel nome gerado aleatoriamente)");

    return reasons;
}
