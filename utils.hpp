#pragma once
#include <windows.h>
#include <string>
#include <algorithm>

inline std::wstring ToLower(std::wstring s) {
    std::transform(s.begin(), s.end(), s.begin(), ::towlower);
    return s;
}

inline std::wstring ExpandEnvVars(const std::wstring& path) {
    wchar_t expanded[MAX_PATH * 2];
    DWORD result = ExpandEnvironmentStringsW(path.c_str(), expanded, _countof(expanded));
    if (result > 0 && result < _countof(expanded))
        return std::wstring(expanded);
    return path;
}

inline std::wstring GetEnvVar(const wchar_t* name) {
    wchar_t buf[MAX_PATH * 2];
    DWORD size = GetEnvironmentVariableW(name, buf, _countof(buf));
    if (size == 0 || size >= _countof(buf)) return L"";
    return ToLower(std::wstring(buf, size));
}

inline std::wstring Timestamp() {
    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t buf[16];
    swprintf_s(buf, L"%02d:%02d:%02d", st.wHour, st.wMinute, st.wSecond);
    return buf;
}

inline bool IsRunningAsAdmin() {
    BOOL isAdmin = FALSE;
    PSID adminGroup = nullptr;
    SID_IDENTIFIER_AUTHORITY ntAuthority = SECURITY_NT_AUTHORITY;
    if (AllocateAndInitializeSid(&ntAuthority, 2,
        SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
        0, 0, 0, 0, 0, 0, &adminGroup)) {
        CheckTokenMembership(nullptr, adminGroup, &isAdmin);
        FreeSid(adminGroup);
    }
    return isAdmin == TRUE;
}
