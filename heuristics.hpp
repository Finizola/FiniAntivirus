#pragma once
#include <string>
#include <vector>

// Analisa um valor de registro e retorna lista de motivos de suspeita.
// Retorno vazio significa entrada limpa.
std::vector<std::wstring> AnalyzeSuspicion(const std::wstring& rawValue);
