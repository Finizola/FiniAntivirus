#pragma once
#include <windows.h>
#include <string>
#include <vector>

// Retorna o PID do processo rodando a partir de imagePath, ou 0 se não encontrado
DWORD FindProcessByPath(const std::wstring& imagePath);

// Termina o processo com o PID informado
bool TerminateProcessByPID(DWORD pid);

// [MELHORIA 1] Localiza todos os PIDs de uma lista de caminhos em um único snapshot
// e os termina simultaneamente — fecha a janela de reação do watchdog
int TerminateAllByPaths(const std::vector<std::wstring>& imagePaths);

// [MELHORIA 3] Deleta o executável do disco (com retry — processo pode ainda ter handles abertos)
bool DeleteExecutable(const std::wstring& imagePath);

// Remove um valor de uma chave de registro de startup
bool RemoveRegistryEntry(const std::wstring& keyDisplayName, const std::wstring& valueName);
