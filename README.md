# FiniSCANNER — Detector de Malware para Windows

Ferramenta educacional em C++ que combina três módulos de detecção: **persistência no registro**, **portas e conexões de rede**, e **monitoramento contínuo em background** com notificação na bandeja do sistema.

---

## Estrutura do projeto

```
Fini Antivirus/
├── main.cpp                  # Ponto de entrada, UI e fluxo principal
├── scanner.hpp/cpp           # Leitura das chaves de registro de startup
├── heuristics.hpp/cpp        # Heurísticas de análise de executáveis
├── process_manager.hpp/cpp   # Eliminação de processos e remediação
├── network_scanner.hpp/cpp   # Scan de portas e conexões TCP/UDP
├── utils.hpp                 # Utilitários compartilhados (ToLower, Timestamp...)
├── CMakeLists.txt            # Build com CMake
└── README.md                 # Este arquivo
```

---

## Compilação

### Opção A — CMake (recomendado)

```powershell
cd "Fini Antivirus"
cmake -B build -G "NMake Makefiles" -DCMAKE_BUILD_TYPE=Release
cmake --build build
.\build\FiniSCANNER.exe
```

### Opção B — MSVC direto (Developer Command Prompt)

```cmd
cl /std:c++17 /W4 /DUNICODE /D_UNICODE ^
   main.cpp scanner.cpp heuristics.cpp process_manager.cpp network_scanner.cpp ^
   /link /SUBSYSTEM:CONSOLE /ENTRY:wmainCRTStartup ^
   advapi32.lib kernel32.lib shell32.lib iphlpapi.lib ws2_32.lib ^
   /out:FiniSCANNER.exe
```

> Execute como **Administrador** para acesso completo a chaves `HKLM`, processos protegidos e tabelas de rede do sistema.

---

## Fluxo de execução

```
1. Scan de startup (registro)
   └── Lê 4 chaves Run/RunOnce (HKCU + HKLM)
   └── Aplica 4 heurísticas por entrada
   └── Exibe [+] OK / [!] SUSPEITO
   └── Oferece remediação em 3 fases se houver suspeitos

2. Remediação de startup (se confirmado)
   └── FASE 1: elimina todos os processos suspeitos simultaneamente
   └── FASE 2: remove entradas do registro
   └── FASE 3: deleta executáveis do disco (com confirmação por arquivo)

3. Scan de rede
   └── Lista todas as conexões TCP (IPv4 + IPv6) e UDP abertas
   └── Correlaciona cada conexão com seu processo via PID
   └── Aplica 4 heurísticas de rede
   └── Oferece finalizar processos com conexões suspeitas

4. Monitoramento contínuo em background (opcional)
   └── FreeConsole() — janela do console desaparece da barra de tarefas
   └── Ícone FiniSCANNER aparece na bandeja do sistema
   └── RegNotifyChangeKeyValue observa as 4 chaves de startup
   └── Qualquer nova entrada suspeita é auto-remediada
   └── Notificação balloon exibida ao detectar ameaça
   └── Clique no escudo → abre fini_antivirus.log no editor padrão
```

---

## Módulo 1 — Heurísticas de registro (`heuristics.cpp`)

Aplicadas a cada executável encontrado nas Run keys:

| # | Nome | O que detecta |
|---|------|--------------|
| H1 | Localização suspeita | Executável em `%TEMP%`, `%TMP%`, `C:\Users\Public\`, etc. |
| H2 | Process masquerading | `svchost.exe` fora de `System32` — nome imita processo do sistema |
| H3 | Arquivo inexistente | Entrada aponta para executável que não existe no disco |
| H4 | Alta entropia | Nome com aparência aleatória (`aB3xKp9.exe`) via entropia de Shannon > 3.8 |

---

## Módulo 2 — Scanner de rede (`network_scanner.cpp`)

Usa `GetExtendedTcpTable` e `GetExtendedUdpTable` da WinAPI para obter todas as conexões ativas com seus PIDs, depois aplica heurísticas:

| # | Nome | O que detecta |
|---|------|--------------|
| N1 | Porta de backdoor | Porta local na lista de portas conhecidas de acesso remoto não autorizado |
| N2 | Escuta em todas as interfaces | Processo em `0.0.0.0` em porta não padrão (acesso externo irrestrito) |
| N3 | Processo suspeito com rede | Executável em `%TEMP%` / `Public` com qualquer conexão ativa |
| N4 | Saída para porta incomum | Conexão estabelecida para porta não padrão a partir de processo suspeito |

**Portas monitoradas como backdoor:**
```
1234, 1337, 1338, 2222, 3333, 4444, 5554, 5555,
6666, 6667, 7777, 8686, 8888, 9090, 9999, 10000,
12345, 31337, 65535
```

**Protocolos cobertos:** TCP IPv4, TCP IPv6, UDP IPv4

**Exemplo de saída:**
```
[!] SUSPEITO  TCP  0.0.0.0:4444  [LISTENING]
              PID  : 1234  evil.exe
              Path : C:\Temp\evil.exe
              -> Porta local associada a backdoor: 4444
              -> Processo em diretorio suspeito
```

---

## Módulo 3 — Anti-watchdog (`process_manager.cpp`)

### Eliminação simultânea

Matar processos um a um dá ao watchdog tempo de reagir. A solução:

```
Snapshot único → abre TODOS os handles PROCESS_TERMINATE de uma vez
              → termina TODOS de uma vez (delta de milissegundos)
```

### Deleção do executável

- Tenta deletar imediatamente após matar o processo
- Até 5 tentativas com 400ms de intervalo
- Fallback: `MoveFileExW(MOVEFILE_DELAY_UNTIL_REBOOT)` — deleta no próximo boot

---

## Módulo 4 — Monitor em background (`main.cpp`)

```
FreeConsole()  →  processo desvincula do console completamente
               →  janela some da barra de tarefas e do Alt+Tab
               →  ícone FiniSCANNER aparece na bandeja

RegNotifyChangeKeyValue (assíncrono, por evento)
  + MsgWaitForMultipleObjects
  →  Windows notifica imediatamente quando Run keys mudam
  →  re-escaneia, compara com baseline
  →  nova entrada suspeita → auto-remedia (kill + registro + disco)
  →  balloon notification na área de notificação
```

**Log:** todos os eventos são gravados em `build\fini_antivirus.log` (acumulativo entre sessões).

---

## Chaves de registro monitoradas

| Chave | Escopo |
|-------|--------|
| `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` | Usuário atual, toda vez |
| `HKCU\...\RunOnce` | Usuário atual, uma vez |
| `HKLM\Software\Microsoft\Windows\CurrentVersion\Run` | Todos os usuários, toda vez |
| `HKLM\...\RunOnce` | Todos os usuários, uma vez |

---

## Limitações conhecidas

| Limitação | Motivo |
|-----------|--------|
| Não cobre Scheduled Tasks / Services / WMI | Vetores de persistência além do escopo atual |
| Falsos positivos possíveis | Apps legítimos em APPDATA ou com nomes curtos podem ser sinalizados |
| Sem análise de conteúdo | Não faz análise estática do binário (seções PE, imports) |
| Rootkits / kernel-mode | Drivers maliciosos estão além do escopo desta ferramenta |
| Scan de rede é snapshot | Não monitora novas conexões em tempo real (apenas no scan inicial) |

---

## Próximos passos sugeridos

- [ ] Monitoramento de rede em tempo real (complementar ao monitor de registro)
- [ ] Escanear `HKLM\SYSTEM\CurrentControlSet\Services` (serviços do Windows)
- [ ] Verificar assinatura digital dos executáveis com `WinVerifyTrust`
- [ ] Analisar cabeçalho PE (seções com alta entropia = binário empacotado)
- [ ] Exportar relatório em JSON
- [ ] Menu de contexto no ícone da bandeja (Abrir log / Encerrar)
- [ ] Interface gráfica com Win32 API ou Qt

---

## Referências

- [MITRE ATT&CK T1547.001 — Registry Run Keys](https://attack.mitre.org/techniques/T1547/001/)
- [MITRE ATT&CK T1036 — Masquerading](https://attack.mitre.org/techniques/T1036/)
- [MITRE ATT&CK T1049 — System Network Connections Discovery](https://attack.mitre.org/techniques/T1049/)
- [Sysinternals Autoruns](https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns)
- [WinAPI: GetExtendedTcpTable](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedtcptable)
- [WinAPI: RegNotifyChangeKeyValue](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regnotifychangekeyvalue)
- [WinAPI: CreateToolhelp32Snapshot](https://learn.microsoft.com/en-us/windows/win32/api/tlhelp32/nf-tlhelp32-createtoolhelp32snapshot)
