#pragma once
#include <windows.h>
#include <string>
#include <vector>

struct StartupEntry {
    std::wstring name;            // Nome do valor no registro
    std::wstring rawValue;        // Valor bruto (pode ter argumentos)
    std::wstring imagePath;       // Caminho do executável extraído
    std::wstring registryKey;     // Chave de origem (ex: HKCU\Run)
    bool suspicious = false;
    std::vector<std::wstring> suspicionReasons;
};

// Extrai o caminho do executável de um valor de registro (remove argumentos)
std::wstring ExtractImagePath(const std::wstring& registryValue);

// Escaneia todas as chaves de startup conhecidas
std::vector<StartupEntry> ScanAllStartupEntries();
