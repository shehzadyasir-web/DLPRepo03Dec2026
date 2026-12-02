// dlp-clipguard.exe - native Windows desktop-clipboard and RDP-clipboard channel for the DLP endpoint agent.
//
// Runs in the signed-in user's session. Started at logon from HKLM\...\Run "DLPClipGuard", and also
// by the DLPAgent service (CreateProcessAsUser) after install or a signed update so a user who is
// already signed in does not wait until the next logon. One instance per session (named mutex).
//
//   trigger      WM_CLIPBOARDUPDATE (AddClipboardFormatListener) - any app puts text on the clipboard
//   context      source app (clipboard owner process), remote-desktop session + client name + whether rdpclip
//                (clipboard redirection) is active, Windows clipboard-history setting
//   inspection   delegated to the agent's own verified engine: `dlp-agent.exe native-host --client clipguard`
//                is started as a child and spoken to over a pipe with the browser native-messaging protocol
//                (4-byte little-endian length + JSON). The child verifies the signed policy bundle (DLPP1,
//                Ed25519), runs the same detectors as every other channel (works offline) and records the
//                incident in the inbox; the SYSTEM service delivers it with the device credential.
//   enforcement  in the clipboard, before a paste: block = the text is replaced by a notice; warn / justify /
//                block_override = the text is taken off the clipboard first, the user is asked (native dialog
//                with a justification or IT override-code box) and it is put back only if allowed.
//   outcome      blocked | removed_after_write (clipboard history on: Windows may keep a copy) | allowed_override |
//                completed, with the measured copy-to-decision latency.
//
// Pure Win32 + C++17 standard library. No hooks, no injection, no kernel component.
// Build: agent/native/build.ps1 (LLVM-MinGW, static) - see docs/AGENT.md "Clipboard and RDP".

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <shlobj.h>                               // DROPFILES
#include <tlhelp32.h>
#include <wtsapi32.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <map>
#include <string>
#include <vector>

#define CG_STR2(x) #x
#define CG_STR(x) CG_STR2(x)
#ifdef CLIPGUARD_VERSION_RAW                     // build.ps1: -DCLIPGUARD_VERSION_RAW=1.2.0
#define CLIPGUARD_VERSION CG_STR(CLIPGUARD_VERSION_RAW)
#else
#define CLIPGUARD_VERSION "1.0.0"
#endif

namespace {

constexpr size_t kMaxChars = 1u << 20;          // 1 Mi UTF-16 units read from the clipboard (agent caps at 2 MB text)
constexpr size_t kMaxFiles = 10;                // files inspected per RDP clipboard copy
constexpr size_t kMaxFileBytes = 5u << 20;      // per file (base64 over the pipe; the agent extracts like an upload)
constexpr DWORD kHostTimeoutMs = 10000;         // inspection timeout: fail open after this (logged)
constexpr DWORD kDialogTimeoutMs = 120000;      // coaching dialog: no answer = the text stays off the clipboard
constexpr UINT kPingTimer = 1;
constexpr wchar_t kListenerClass[] = L"DLPClipGuardListener";
constexpr wchar_t kDialogClass[] = L"DLPClipGuardDialog";
constexpr wchar_t kNotice[] = L"[Removed by the company data loss prevention policy - see the DLP notice]";

// ------------------------------------------------------------------------------------------- strings / utf-8
std::string utf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), s.data(), n, nullptr, nullptr);
    return s;
}

std::wstring wide(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring w(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), w.data(), n);
    return w;
}

std::wstring lower(std::wstring s) {
    if (!s.empty()) CharLowerBuffW(s.data(), (DWORD)s.size());
    return s;
}

std::wstring envw(const wchar_t* name) {
    wchar_t buf[1024];
    DWORD n = GetEnvironmentVariableW(name, buf, 1024);
    return (n > 0 && n < 1024) ? std::wstring(buf, n) : std::wstring();
}

// ------------------------------------------------------------------------------------------- minimal JSON
std::string jesc(const std::string& s) {           // s is UTF-8; output is a quoted JSON string
    std::string o = "\"";
    for (unsigned char c : s) {
        switch (c) {
            case '"': o += "\\\""; break;
            case '\\': o += "\\\\"; break;
            case '\n': o += "\\n"; break;
            case '\r': o += "\\r"; break;
            case '\t': o += "\\t"; break;
            default:
                if (c < 0x20) { char b[8]; snprintf(b, sizeof b, "\\u%04x", c); o += b; }
                else o += (char)c;
        }
    }
    return o + "\"";
}

struct JObj {                                     // top-level fields of a flat JSON object
    std::map<std::string, std::string> str;
    std::map<std::string, std::string> integers;
    std::map<std::string, bool> boolean;
    bool valid = false;
    std::string s(const std::string& k) const { auto i = str.find(k); return i == str.end() ? "" : i->second; }
    std::string integer(const std::string& k) const {
        auto i = integers.find(k);
        return i == integers.end() ? "" : i->second;
    }
    bool b(const std::string& k) const { auto i = boolean.find(k); return i != boolean.end() && i->second; }
};

void put_utf8(std::string& o, uint32_t cp) {
    if (cp < 0x80) o += (char)cp;
    else if (cp < 0x800) { o += (char)(0xC0 | (cp >> 6)); o += (char)(0x80 | (cp & 0x3F)); }
    else if (cp < 0x10000) { o += (char)(0xE0 | (cp >> 12)); o += (char)(0x80 | ((cp >> 6) & 0x3F)); o += (char)(0x80 | (cp & 0x3F)); }
    else { o += (char)(0xF0 | (cp >> 18)); o += (char)(0x80 | ((cp >> 12) & 0x3F)); o += (char)(0x80 | ((cp >> 6) & 0x3F)); o += (char)(0x80 | (cp & 0x3F)); }
}

struct JParser {
    const std::string& t;
    size_t i = 0;
    explicit JParser(const std::string& s) : t(s) {}
    void ws() { while (i < t.size() && (t[i] == ' ' || t[i] == '\n' || t[i] == '\r' || t[i] == '\t')) i++; }
    bool hex4(uint32_t& v) {
        if (i + 4 > t.size()) return false;
        v = 0;
        for (int k = 0; k < 4; k++) {
            char c = t[i++];
            v <<= 4;
            if (c >= '0' && c <= '9') v |= c - '0';
            else if (c >= 'a' && c <= 'f') v |= c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') v |= c - 'A' + 10;
            else return false;
        }
        return true;
    }
    bool str(std::string& o) {
        if (i >= t.size() || t[i] != '"') return false;
        i++;
        while (i < t.size()) {
            char c = t[i++];
            if (c == '"') return true;
            if (c != '\\') { o += c; continue; }
            if (i >= t.size()) return false;
            char e = t[i++];
            switch (e) {
                case '"': o += '"'; break; case '\\': o += '\\'; break; case '/': o += '/'; break;
                case 'b': o += '\b'; break; case 'f': o += '\f'; break; case 'n': o += '\n'; break;
                case 'r': o += '\r'; break; case 't': o += '\t'; break;
                case 'u': {
                    uint32_t cp;
                    if (!hex4(cp)) return false;
                    if (cp >= 0xD800 && cp < 0xDC00 && i + 6 <= t.size() && t[i] == '\\' && t[i + 1] == 'u') {
                        i += 2;
                        uint32_t lo;
                        if (!hex4(lo)) return false;
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                    }
                    put_utf8(o, cp);
                    break;
                }
                default: return false;
            }
        }
        return false;
    }
    bool skip() {                                 // any value
        ws();
        if (i >= t.size()) return false;
        char c = t[i];
        if (c == '"') { std::string d; return str(d); }
        if (c == '{' || c == '[') {
            int depth = 0;
            while (i < t.size()) {
                char x = t[i];
                if (x == '"') { std::string d; if (!str(d)) return false; continue; }
                if (x == '{' || x == '[') depth++;
                if (x == '}' || x == ']') { depth--; if (depth == 0) { i++; return true; } }
                i++;
            }
            return false;
        }
        while (i < t.size() && t[i] != ',' && t[i] != '}' && t[i] != ']') i++;
        return true;
    }
};

JObj parse_obj(const std::string& text) {
    JObj o;
    JParser p(text);
    p.ws();
    if (p.i >= text.size() || text[p.i] != '{') return o;
    p.i++;
    for (;;) {
        p.ws();
        if (p.i < text.size() && text[p.i] == '}') { o.valid = true; return o; }
        std::string k;
        if (!p.str(k)) return o;
        p.ws();
        if (p.i >= text.size() || text[p.i] != ':') return o;
        p.i++;
        p.ws();
        if (p.i < text.size() && text[p.i] == '"') {
            std::string v;
            if (!p.str(v)) return o;
            o.str[k] = v;
        } else if (text.compare(p.i, 4, "true") == 0) { o.boolean[k] = true; p.i += 4; }
        else if (text.compare(p.i, 5, "false") == 0) { o.boolean[k] = false; p.i += 5; }
        else {
            const size_t start = p.i;
            if (!p.skip()) return o;
            const std::string value = text.substr(start, p.i - start);
            const size_t last = value.find_last_not_of(" \t\r\n");
            if (last != std::string::npos &&
                value.find_first_not_of("0123456789") > last)
                o.integers[k] = value.substr(0, last + 1);
        }
        p.ws();
        if (p.i < text.size() && text[p.i] == ',') { p.i++; continue; }
        if (p.i < text.size() && text[p.i] == '}') { o.valid = true; return o; }
        return o;
    }
}

// ------------------------------------------------------------------------------------------- log
std::wstring g_logPath;

void logf(const char* fmt, ...) {
    if (g_logPath.empty()) return;
    char msg[2048];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    WIN32_FILE_ATTRIBUTE_DATA fa;
    if (GetFileAttributesExW(g_logPath.c_str(), GetFileExInfoStandard, &fa) && fa.nFileSizeLow > (1u << 20)) {
        std::wstring old = g_logPath + L".1";
        MoveFileExW(g_logPath.c_str(), old.c_str(), MOVEFILE_REPLACE_EXISTING);
    }
    HANDLE h = CreateFileW(g_logPath.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    SYSTEMTIME st;
    GetSystemTime(&st);
    char line[2200];
    int n = snprintf(line, sizeof line, "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ %s\r\n", st.wYear, st.wMonth, st.wDay,
                     st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, msg);
    DWORD w;
    WriteFile(h, line, (DWORD)n, &w, nullptr);
    CloseHandle(h);
}

// ------------------------------------------------------------------------------------------- agent child process
class AgentHost {
public:
    std::wstring exe;
    ~AgentHost() { stop(); }

    bool call(const std::string& req, std::string& resp, DWORD timeoutMs) {
        if (!proc_ && !start()) return false;
        uint32_t n = (uint32_t)req.size();
        DWORD w = 0;
        if (!WriteFile(in_, &n, 4, &w, nullptr) || w != 4 || !WriteFile(in_, req.data(), n, &w, nullptr) || w != n) {
            logf("agent host write failed (%lu) - restarting it", GetLastError());
            stop();
            return false;
        }
        ULONGLONG deadline = GetTickCount64() + timeoutMs;
        uint32_t len = 0;
        if (!readExact(&len, 4, deadline) || len > (64u << 20)) { stop(); return false; }
        resp.assign(len, '\0');
        if (len && !readExact(resp.data(), len, deadline)) { stop(); return false; }
        return true;
    }

    void stop() {
        if (in_) { CloseHandle(in_); in_ = nullptr; }
        if (proc_) {
            if (WaitForSingleObject(proc_, 2000) == WAIT_TIMEOUT) TerminateProcess(proc_, 1);
            CloseHandle(proc_);
            proc_ = nullptr;
        }
        if (out_) { CloseHandle(out_); out_ = nullptr; }
    }

private:
    HANDLE proc_ = nullptr, in_ = nullptr, out_ = nullptr;
    ULONGLONG nextStart_ = 0;

    bool start() {
        if (GetTickCount64() < nextStart_) return false;      // back off after a failed start
        nextStart_ = GetTickCount64() + 5000;
        SECURITY_ATTRIBUTES sa{sizeof sa, nullptr, TRUE};
        HANDLE inR, inW, outR, outW;
        if (!CreatePipe(&inR, &inW, &sa, 0)) return false;
        if (!CreatePipe(&outR, &outW, &sa, 0)) { CloseHandle(inR); CloseHandle(inW); return false; }
        SetHandleInformation(inW, HANDLE_FLAG_INHERIT, 0);
        SetHandleInformation(outR, HANDLE_FLAG_INHERIT, 0);
        STARTUPINFOW si{};
        si.cb = sizeof si;
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = inR;
        si.hStdOutput = outW;
        si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
        PROCESS_INFORMATION pi{};
        std::wstring cmd = L"\"" + exe + L"\" native-host --client clipguard";
        BOOL ok = CreateProcessW(exe.c_str(), cmd.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
        CloseHandle(inR);
        CloseHandle(outW);
        if (!ok) {
            logf("cannot start the agent host %s (error %lu)", utf8(exe).c_str(), GetLastError());
            CloseHandle(inW);
            CloseHandle(outR);
            return false;
        }
        CloseHandle(pi.hThread);
        proc_ = pi.hProcess;
        in_ = inW;
        out_ = outR;
        logf("agent host started (pid %lu)", pi.dwProcessId);
        return true;
    }

    bool readExact(void* buf, DWORD n, ULONGLONG deadline) {
        auto* p = static_cast<char*>(buf);
        while (n) {
            DWORD avail = 0;
            if (!PeekNamedPipe(out_, nullptr, 0, nullptr, &avail, nullptr)) {
                logf("agent host pipe closed");
                return false;
            }
            if (!avail) {
                if (GetTickCount64() > deadline) { logf("agent host did not answer in time"); return false; }
                Sleep(2);
                continue;
            }
            DWORD got = 0;
            if (!ReadFile(out_, p, n < avail ? n : avail, &got, nullptr) || !got) return false;
            p += got;
            n -= got;
        }
        return true;
    }
};

// ------------------------------------------------------------------------------------------- context
struct Session {
    bool remote = false;        // this logon session is a remote-desktop session
    bool redirect = false;      // clipboard redirection is active (rdpclip.exe running in this session)
    std::wstring client;        // RDP client computer name
    bool simulated = false;
};

bool processRunningInSession(const wchar_t* image, DWORD session) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return false;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof pe;
    bool found = false;
    for (BOOL ok = Process32FirstW(snap, &pe); ok && !found; ok = Process32NextW(snap, &pe)) {
        DWORD s = 0;
        if (_wcsicmp(pe.szExeFile, image) == 0 && ProcessIdToSessionId(pe.th32ProcessID, &s) && s == session) found = true;
    }
    CloseHandle(snap);
    return found;
}

Session currentSession() {
    Session s;
    std::wstring sim = envw(L"DLPCLIP_SIM_RDP_CLIENT");      // test hook (Linux-style simulation twin)
    if (!sim.empty()) {
        s.remote = s.redirect = s.simulated = true;
        s.client = sim;
        return s;
    }
    LPWSTR buf = nullptr;
    DWORD bytes = 0;
    if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTSClientProtocolType, &buf, &bytes) && buf) {
        s.remote = bytes >= sizeof(USHORT) && *reinterpret_cast<USHORT*>(buf) == 2;   // 2 = RDP
        WTSFreeMemory(buf);
    }
    s.remote = s.remote || GetSystemMetrics(SM_REMOTESESSION) != 0;
    if (s.remote) {
        buf = nullptr;
        if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTSClientName, &buf, &bytes) && buf) {
            s.client = buf;
            WTSFreeMemory(buf);
        }
        DWORD sid = 0;
        ProcessIdToSessionId(GetCurrentProcessId(), &sid);
        s.redirect = processRunningInSession(L"rdpclip.exe", sid);
    }
    if (s.client.empty()) s.client = L"unknown";
    return s;
}

std::wstring processImage(DWORD pid) {
    std::wstring name = L"unknown";
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return name;
    wchar_t buf[MAX_PATH * 2];
    DWORD n = MAX_PATH * 2;
    if (QueryFullProcessImageNameW(h, 0, buf, &n)) {
        std::wstring full(buf, n);
        size_t k = full.find_last_of(L"\\/");
        name = lower(k == std::wstring::npos ? full : full.substr(k + 1));
    }
    CloseHandle(h);
    return name;
}

std::wstring windowApp(HWND w) {
    if (!w) return L"unknown";
    DWORD pid = 0;
    GetWindowThreadProcessId(w, &pid);
    return pid ? processImage(pid) : L"unknown";
}

DWORD regDword(HKEY root, const wchar_t* key, const wchar_t* name, DWORD dflt) {
    DWORD v = 0, sz = sizeof v;
    return RegGetValueW(root, key, name, RRF_RT_REG_DWORD, nullptr, &v, &sz) == ERROR_SUCCESS ? v : dflt;
}

// Windows clipboard history (Win+V) and cloud clipboard keep their own copy of what was copied.
bool clipboardHistoryOn() {
    std::wstring sim = envw(L"DLPCLIP_SIM_HISTORY");
    if (!sim.empty()) return sim == L"1";
    if (regDword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Windows\\System", L"AllowClipboardHistory", 1) == 0)
        return false;
    return regDword(HKEY_CURRENT_USER, L"Software\\Microsoft\\Clipboard", L"EnableClipboardHistory", 0) == 1 ||
           regDword(HKEY_CURRENT_USER, L"Software\\Microsoft\\Clipboard", L"EnableCloudClipboard", 0) == 1;
}

// ------------------------------------------------------------------------------------------- clipboard
HWND g_listener = nullptr;

bool openClipboard() {
    for (int i = 0; i < 20; i++) {                // another app may hold it for a moment
        if (OpenClipboard(g_listener)) return true;
        Sleep(10);
    }
    return false;
}

struct ClipText {
    bool has = false;                             // text present
    bool privateMark = false;                     // source asked monitors to skip it (password managers)
    bool truncated = false;
    bool image = false;                           // bitmap on the clipboard (not inspected: no OCR on the PC)
    std::wstring text;
    std::vector<std::wstring> files;              // CF_HDROP: files copied in Explorer (paths)
};

ClipText readClipboard() {
    ClipText c;
    static UINT exclude = RegisterClipboardFormatW(L"ExcludeClipboardContentFromMonitorProcessing");
    static UINT viewerIgnore = RegisterClipboardFormatW(L"Clipboard Viewer Ignore");
    bool text = IsClipboardFormatAvailable(CF_UNICODETEXT), drop = IsClipboardFormatAvailable(CF_HDROP);
    c.image = IsClipboardFormatAvailable(CF_DIB) || IsClipboardFormatAvailable(CF_BITMAP);
    if (!text && !drop) return c;
    c.privateMark = IsClipboardFormatAvailable(exclude) || IsClipboardFormatAvailable(viewerIgnore);
    if (!openClipboard()) { logf("clipboard busy - copy not inspected"); return c; }
    if (HANDLE h = text ? GetClipboardData(CF_UNICODETEXT) : nullptr) {
        if (auto* p = static_cast<const wchar_t*>(GlobalLock(h))) {
            size_t cap = GlobalSize(h) / sizeof(wchar_t);
            size_t n = 0;
            while (n < cap && n < kMaxChars && p[n]) n++;
            c.truncated = n == kMaxChars;
            c.text.assign(p, n);
            c.has = true;
            GlobalUnlock(h);
        }
    }
    if (HANDLE h = drop ? GetClipboardData(CF_HDROP) : nullptr) {
        auto hd = static_cast<HDROP>(h);
        UINT n = DragQueryFileW(hd, 0xFFFFFFFF, nullptr, 0);
        for (UINT i = 0; i < n && i < 100; i++) {
            UINT len = DragQueryFileW(hd, i, nullptr, 0);
            std::wstring p(len, L'\0');
            DragQueryFileW(hd, i, p.data(), len + 1);
            c.files.push_back(p);
        }
    }
    CloseClipboard();
    return c;
}

// Puts a file list back (CF_HDROP with wide paths), e.g. after a valid override.
bool setClipboardFiles(const std::vector<std::wstring>& files) {
    size_t chars = 1;
    for (auto& f : files) chars += f.size() + 1;
    if (!openClipboard()) return false;
    EmptyClipboard();
    bool ok = false;
    if (HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, sizeof(DROPFILES) + chars * sizeof(wchar_t))) {
        auto* df = static_cast<DROPFILES*>(GlobalLock(g));
        df->pFiles = sizeof(DROPFILES);
        df->fWide = TRUE;
        auto* p = reinterpret_cast<wchar_t*>(reinterpret_cast<char*>(df) + sizeof(DROPFILES));
        for (auto& f : files) { memcpy(p, f.c_str(), f.size() * sizeof(wchar_t)); p += f.size() + 1; }
        GlobalUnlock(g);
        ok = SetClipboardData(CF_HDROP, g) != nullptr;
        if (!ok) GlobalFree(g);
    }
    CloseClipboard();
    return ok;
}

std::string base64(const std::string& in) {
    static const char* T = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve((in.size() + 2) / 3 * 4);
    size_t i = 0;
    for (; i + 2 < in.size(); i += 3) {
        uint32_t v = (uint8_t)in[i] << 16 | (uint8_t)in[i + 1] << 8 | (uint8_t)in[i + 2];
        out += T[v >> 18]; out += T[(v >> 12) & 63]; out += T[(v >> 6) & 63]; out += T[v & 63];
    }
    if (i < in.size()) {
        uint32_t v = (uint8_t)in[i] << 16 | (i + 1 < in.size() ? (uint8_t)in[i + 1] << 8 : 0);
        out += T[v >> 18]; out += T[(v >> 12) & 63];
        out += i + 1 < in.size() ? T[(v >> 6) & 63] : '=';
        out += '=';
    }
    return out;
}

// Reads a whole file if it is no larger than max bytes (directories and unreadable files: false).
bool readFileCapped(const std::wstring& path, size_t max, std::string& out, long long& size) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    bool ok = GetFileSizeEx(h, &sz) != 0;
    size = sz.QuadPart;
    if (ok && (unsigned long long)sz.QuadPart <= max) {
        out.resize((size_t)sz.QuadPart);
        DWORD got = 0;
        ok = out.empty() || (ReadFile(h, out.data(), (DWORD)out.size(), &got, nullptr) && got == out.size());
    } else {
        ok = false;
    }
    CloseHandle(h);
    return ok;
}

bool setClipboardText(const std::wstring& text) {
    if (!openClipboard()) return false;
    EmptyClipboard();                             // we become the owner: our own update is ignored
    bool ok = false;
    if (HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, (text.size() + 1) * sizeof(wchar_t))) {
        memcpy(GlobalLock(g), text.c_str(), (text.size() + 1) * sizeof(wchar_t));
        GlobalUnlock(g);
        ok = SetClipboardData(CF_UNICODETEXT, g) != nullptr;
        if (!ok) GlobalFree(g);
    }
    CloseClipboard();
    return ok;
}

// ------------------------------------------------------------------------------------------- coaching dialog
// A small native dialog (no resource file). Control ids are stable so the Windows tests can drive it:
// 100 = input box, 101 = message, 103 = error line, IDOK = continue, IDCANCEL = cancel.
struct DialogSpec {
    std::wstring title = L"Data Loss Prevention", message, label, ok = L"Continue", cancel = L"Cancel", error;
    bool input = false;
};
struct DialogState {
    bool done = false, accepted = false;
    std::wstring text;
};

LRESULT CALLBACK dialogProc(HWND w, UINT m, WPARAM wp, LPARAM lp) {
    auto* st = reinterpret_cast<DialogState*>(GetWindowLongPtrW(w, GWLP_USERDATA));
    switch (m) {
        case WM_COMMAND:
            if (st && (LOWORD(wp) == IDOK || LOWORD(wp) == IDCANCEL)) {
                st->accepted = LOWORD(wp) == IDOK;
                if (HWND e = GetDlgItem(w, 100)) {
                    int n = GetWindowTextLengthW(e);
                    std::wstring t(n, L'\0');
                    GetWindowTextW(e, t.data(), n + 1);
                    st->text = t;
                }
                st->done = true;
            }
            return 0;
        case WM_TIMER:
            if (st) { st->accepted = false; st->done = true; }
            return 0;
        case WM_CLOSE:
            if (st) { st->accepted = false; st->done = true; }
            return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}

bool runDialog(const DialogSpec& d, std::wstring* text) {
    static bool registered = false;
    if (!registered) {
        WNDCLASSW wc{};
        wc.lpfnWndProc = dialogProc;
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.lpszClassName = kDialogClass;
        wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hIcon = LoadIconW(nullptr, IDI_WARNING);
        RegisterClassW(&wc);
        registered = true;
    }
    NONCLIENTMETRICSW ncm{};
    ncm.cbSize = sizeof ncm;
    SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof ncm, &ncm, 0);
    HFONT font = CreateFontIndirectW(&ncm.lfMessageFont);
    const int W = 520, H = d.input ? 300 : 230;
    RECT wa;
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0);
    HWND w = CreateWindowExW(WS_EX_TOPMOST | WS_EX_DLGMODALFRAME, kDialogClass, d.title.c_str(),
                             WS_POPUP | WS_CAPTION | WS_SYSMENU, wa.left + (wa.right - wa.left - W) / 2,
                             wa.top + (wa.bottom - wa.top - H) / 2, W, H, nullptr, nullptr, GetModuleHandleW(nullptr), nullptr);
    if (!w) return false;
    DialogState st;
    SetWindowLongPtrW(w, GWLP_USERDATA, (LONG_PTR)&st);
    auto add = [&](const wchar_t* cls, const std::wstring& txt, DWORD style, int x, int y, int cw, int ch, int id) {
        HWND c = CreateWindowExW(cls == std::wstring(L"EDIT") ? WS_EX_CLIENTEDGE : 0, cls, txt.c_str(), WS_CHILD | WS_VISIBLE | style,
                                 x, y, cw, ch, w, (HMENU)(INT_PTR)id, GetModuleHandleW(nullptr), nullptr);
        SendMessageW(c, WM_SETFONT, (WPARAM)font, TRUE);
        return c;
    };
    add(L"STATIC", d.message, SS_LEFT, 16, 14, W - 48, 110, 101);
    int y = 130;
    if (d.input) {
        add(L"STATIC", d.label, SS_LEFT, 16, y, W - 48, 20, 102);
        HWND e = add(L"EDIT", L"", WS_TABSTOP | ES_AUTOHSCROLL, 16, y + 22, W - 48, 26, 100);
        SetFocus(e);
        y += 58;
    }
    add(L"STATIC", d.error, SS_LEFT, 16, y, W - 48, 20, 103);
    add(L"BUTTON", d.ok, WS_TABSTOP | BS_DEFPUSHBUTTON, W - 270, H - 84, 120, 30, IDOK);
    add(L"BUTTON", d.cancel, WS_TABSTOP, W - 142, H - 84, 110, 30, IDCANCEL);
    SetTimer(w, 1, kDialogTimeoutMs, nullptr);
    ShowWindow(w, SW_SHOW);
    SetForegroundWindow(w);
    MSG msg;
    // Only pump this dialog. GetMessage(NULL) nested inside WM_CLIPBOARDUPDATE ate the next copy
    // (test_live_override_code_dialog) and could leave AddClipboardFormatListener silent.
    while (!st.done && GetMessageW(&msg, w, 0, 0) > 0) {
        if (!IsDialogMessageW(w, &msg)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    }
    DestroyWindow(w);
    DeleteObject(font);
    if (text) *text = st.text;
    return st.accepted;
}

DWORD WINAPI noticeThread(LPVOID p) {
    auto* s = static_cast<std::wstring*>(p);
    MessageBoxW(nullptr, s->c_str(), L"Data Loss Prevention", MB_OK | MB_ICONWARNING | MB_TOPMOST | MB_SETFOREGROUND);
    delete s;
    return 0;
}

void notify(const std::wstring& text) {
    if (envw(L"DLPCLIP_NO_NOTIFY") == L"1") { logf("notice: %s", utf8(text).c_str()); return; }
    if (HANDLE t = CreateThread(nullptr, 0, noticeThread, new std::wstring(text), 0, nullptr)) CloseHandle(t);
}

// ------------------------------------------------------------------------------------------- the channel
AgentHost g_host;
DWORD g_lastSeq = 0;
bool g_busy = false, g_recheck = false;
unsigned g_counter = 0;
size_t g_lastHash = 0;
ULONGLONG g_lastTick = 0;

std::wstring agentDataDir() {
    std::wstring d = envw(L"DLPAGENT_DIR");
    if (!d.empty()) return d;
    wchar_t buf[MAX_PATH];
    DWORD n = GetEnvironmentVariableW(L"PROGRAMDATA", buf, MAX_PATH);
    if (n > 0 && n < MAX_PATH) return std::wstring(buf, n) + L"\\DLPAgent";
    return {};
}

DWORD hostTimeoutMs() {
    std::wstring v = envw(L"DLPCLIP_HOST_TIMEOUT_MS");
    if (!v.empty()) {
        int n = _wtoi(v.c_str());
        if (n > 0) return (DWORD)n;
    }
    return kHostTimeoutMs;
}

void reportMissed(const std::string& kind, const std::string& dest, const std::string& app, const char* reason) {
    const char* why = (reason && *reason) ? reason : "host_timeout";
    logf("coverage gap: inspection_missed kind=%s dest=%s reason=%s", kind.c_str(), dest.c_str(), why);
    std::wstring root = agentDataDir();
    if (root.empty()) return;
    std::wstring pub = root + L"\\public";
    std::wstring dir = pub + L"\\inbox";
    CreateDirectoryW(pub.c_str(), nullptr);
    CreateDirectoryW(dir.c_str(), nullptr);
    SYSTEMTIME st;
    GetSystemTime(&st);
    char ts[40];
    snprintf(ts, sizeof ts, "%04d-%02d-%02dT%02d:%02d:%02dZ", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute,
             st.wSecond);
    std::wstring path = dir + L"\\" + std::to_wstring(((ULONGLONG)st.wSecond << 16) | GetTickCount64()) + L"-miss.evt";
    std::string body = std::string("{\"type\":\"inspection_missed\",\"missed_kind\":") + jesc(kind) +
                       ",\"miss_reason\":" + jesc(why) + ",\"destination\":" + jesc(dest) +
                       ",\"app\":" + jesc(std::string("clipguard:") + app) +
                       ",\"content_note\":" + jesc(std::string("inspection missed: ") + why) +
                       ",\"outcome\":\"completed\",\"outcome_detail\":" +
                       jesc(std::string("fail-open: ") + why + " (transfer allowed without inspection)") +
                       ",\"ts\":" + jesc(ts) + ",\"size\":0}";
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL,
                           nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        logf("cannot write inspection_missed to inbox (error %lu)", GetLastError());
        return;
    }
    DWORD w = 0;
    WriteFile(h, body.data(), (DWORD)body.size(), &w, nullptr);
    CloseHandle(h);
}

void rearmClipboardListener() {
    g_lastHash = 0;
    if (!g_listener) return;
    RemoveClipboardFormatListener(g_listener);
    if (!AddClipboardFormatListener(g_listener))
        logf("could not re-arm clipboard listener after coaching (error %lu)", GetLastError());
}

bool hostCall(const std::string& req, JObj& out) {
    std::string resp;
    if (!g_host.call(req, resp, hostTimeoutMs())) return false;
    out = parse_obj(resp);
    return out.valid;
}

bool sendOutcome(const std::string& id, const char* outcome, const std::wstring& detail, long long ms,
                 const std::wstring& justification = L"", const std::wstring& code = L"", std::string* err = nullptr) {
    std::string req = "{\"type\":\"outcome\",\"id\":" + jesc(id) + ",\"outcome\":" + jesc(outcome) +
                      ",\"detail\":" + jesc(utf8(detail)) + ",\"latency_ms\":" + std::to_string(ms);
    if (!justification.empty()) req += ",\"justification\":" + jesc(utf8(justification));
    if (!code.empty()) req += ",\"override_code\":" + jesc(utf8(code));
    req += "}";
    JObj r;
    if (!hostCall(req, r)) { logf("outcome for %s not recorded: agent host unavailable", id.c_str()); return false; }
    if (!r.b("ok")) {
        if (err) *err = r.s("error");
        return false;
    }
    return true;
}

long long msSince(LARGE_INTEGER t0) {
    LARGE_INTEGER t1, f;
    QueryPerformanceCounter(&t1);
    QueryPerformanceFrequency(&f);
    return (t1.QuadPart - t0.QuadPart) * 1000 / f.QuadPart;
}

void handleCopy() {
    DWORD seq = GetClipboardSequenceNumber();
    if (seq == g_lastSeq) return;
    g_lastSeq = seq;
    HWND owner = GetClipboardOwner();
    if (owner && owner == g_listener) return;     // our own notice / restored text
    LARGE_INTEGER t0;
    QueryPerformanceCounter(&t0);
    ClipText clip = readClipboard();
    std::wstring app = owner ? windowApp(owner) : windowApp(GetForegroundWindow());
    if (clip.privateMark) {                       // password managers: content marked private by its source
        logf("copy from %s marked private by the source app - not inspected", utf8(app).c_str());
        return;
    }
    // Pilot finding: some apps (PowerShell Set-Clipboard among them) put the same content on the clipboard in two
    // updates; without this one copy produced two incidents. Same content from the same app within 3 s = one copy.
    // Hash is file-scope so a cancelled coaching dialog can reset it (otherwise the next copy was dropped).
    {
        std::wstring key = app + L"\x1f" + clip.text;
        for (auto& f : clip.files) key += L"\x1f" + f;
        size_t h = std::hash<std::wstring>{}(key);
        ULONGLONG now = GetTickCount64();
        if (h == g_lastHash && now - g_lastTick < 3000) return;
        g_lastHash = h;
        g_lastTick = now;
    }
    Session s = currentSession();
    bool rdp = s.remote && s.redirect;
    if (clip.image && !clip.has && clip.files.empty()) {
        logf("image copied from %s%s - not inspected (no OCR on the PC)", utf8(app).c_str(), rdp ? " in an RDP session" : "");
        return;
    }
    std::string kind = rdp ? "rdp_clipboard" : "clipboard_copy";
    std::wstring dest = rdp ? L"rdp-client:" + lower(s.client) : L"clipboard:" + app;
    // what is inspected: the text, and - in an RDP session, where pasting on the client transfers them - the files
    struct Item { std::string id, verdict; std::wstring rules, label; };
    std::vector<Item> items;
    std::wstring skipped;
    auto inspect = [&](const std::string& content, const std::wstring& label) -> bool {
        Item it{"c" + std::to_string(GetCurrentProcessId()) + "-" + std::to_string(++g_counter), "", L"", label};
        std::string req = "{\"type\":\"inspect\",\"id\":" + jesc(it.id) + ",\"kind\":" + jesc(kind) + ",\"destination\":" +
                          jesc(utf8(dest)) + ",\"app\":" + jesc(utf8(app)) + "," + content + "}";
        JObj r;
        if (!hostCall(req, r)) {
            logf("copy from %s NOT inspected (agent host unavailable or timed out after %lu ms) - allowed (fail open)",
                 utf8(app).c_str(), hostTimeoutMs());
            reportMissed(kind, utf8(dest), utf8(app), "host_timeout");
            return false;
        }
        if (!r.b("ok")) {
            logf("copy from %s not inspected: %s - allowed", utf8(app).c_str(), r.s("error").c_str());
            return false;
        }
        it.verdict = r.s("verdict");
        it.rules = wide(r.s("message"));
        if (!it.verdict.empty() && it.verdict != "allow") items.push_back(it);
        return true;
    };
    if (clip.has && !clip.text.empty() && !inspect("\"text\":" + jesc(utf8(clip.text)), L"text")) return;
    if (rdp && !clip.files.empty()) {
        size_t n = 0;
        for (auto& f : clip.files) {
            std::wstring base = f.substr(f.find_last_of(L"\\/") + 1);
            std::string data;
            long long size = 0;
            if (n >= kMaxFiles) { skipped += L"; " + base + L" (more than " + std::to_wstring(kMaxFiles) + L" files)"; continue; }
            if (GetFileAttributesW(f.c_str()) & FILE_ATTRIBUTE_DIRECTORY) { skipped += L"; " + base + L" (folder)"; continue; }
            if (!readFileCapped(f, kMaxFileBytes, data, size)) {
                skipped += L"; " + base + (size > (long long)kMaxFileBytes ? L" (larger than 5 MB)" : L" (unreadable)");
                continue;
            }
            n++;
            if (!inspect("\"file_name\":" + jesc(utf8(base)) + ",\"file_b64\":" + jesc(base64(data)), L"file " + base)) return;
        }
        if (!skipped.empty()) logf("RDP file copy: not inspected%s", utf8(skipped).c_str());
    } else if (!clip.files.empty()) {
        logf("%u file(s) copied locally from %s - not inspected here (the destination channels cover them)",
             (unsigned)clip.files.size(), utf8(app).c_str());
    }
    if (items.empty()) return;                    // nothing sensitive: no event
    static const char* rank[] = {"allow", "alert", "warn", "justify", "block_override", "quarantine", "block"};
    auto r_of = [](const std::string& v) { for (int i = 0; i < 7; i++) if (v == rank[i]) return i; return 1; };
    std::string verdict = "alert";
    std::wstring rules, what;
    for (auto& it : items) {
        if (r_of(it.verdict) > r_of(verdict)) verdict = it.verdict;
        rules += (rules.empty() ? L"" : L"\n") + it.label + L": " + it.rules;
        what += (what.empty() ? L"" : L", ") + it.label;
    }
    long long ms = msSince(t0);
    std::wstring where = rdp ? L"to the remote-desktop client \"" + s.client + L"\"" : L"from " + app;
    std::wstring sim = (s.simulated ? L" [simulated RDP session]" : L"") +
                       (skipped.empty() ? L"" : L"; not inspected:" + skipped.substr(1));
    logf("copy %s matched [%s]: verdict %s (%lld ms)", utf8(where).c_str(), utf8(rules).c_str(), verdict.c_str(), ms);
    // every item gets an outcome; lower-verdict items in a stronger decision follow that decision
    auto outcomeAll = [&](const char* outcome, const std::wstring& detail, const std::wstring& just = L"",
                          const std::wstring& code = L"", std::string* err = nullptr) {
        bool ok = true;
        for (auto& it : items) {
            const char* o = (std::string(outcome) == "allowed_override" && it.verdict == "alert") ? "completed" : outcome;
            ok = sendOutcome(it.id, o, detail, ms, just, code, err) && ok;
            if (!ok && err && !err->empty()) return false;   // refused answer: ask again, nothing else recorded
        }
        return ok;
    };
    if (verdict == "alert") {
        outcomeAll("completed", L"copied " + where + L"; audit only (verdict alert)" + sim);
        return;
    }
    // every stronger verdict: take the content off the clipboard first, so nothing can be pasted while deciding
    bool history = clipboardHistoryOn();
    bool removed = setClipboardText(kNotice);
    long long removedMs = msSince(t0);
    const char* stopped = history ? "removed_after_write" : "blocked";
    std::wstring how = removed ? what + L" taken off the clipboard " + std::to_wstring(removedMs) + L" ms after the copy " + where +
                                     L" (a paste faster than that is not stopped)" +
                                     (history ? L"; Windows clipboard history / cloud clipboard is on and may keep a copy" : L"")
                               : L"could not open the clipboard to remove the content";
    if (!removed) stopped = "completed";
    std::wstring header = L"What you copied contains data protected by company policy:\n\n" + rules + L"\n\n";
    auto restore = [&]() { return clip.files.empty() || !rdp ? setClipboardText(clip.text) : setClipboardFiles(clip.files); };
    if (verdict == "block" || verdict == "quarantine") {
        outcomeAll(stopped, how + sim);
        notify(header + L"It was removed from the clipboard and cannot be pasted.");
        return;
    }
    DialogSpec d;
    if (verdict == "warn") {
        d.message = header + L"Keep it on the clipboard? Your decision is recorded.";
        d.ok = L"Keep";
        d.cancel = L"Remove";
    } else if (verdict == "justify") {
        d.message = header + L"To keep it on the clipboard, enter a business justification (recorded).";
        d.input = true;
        d.label = L"Business justification (at least 10 characters):";
    } else {                                      // block_override
        d.message = header + L"This copy is blocked. If IT approved it, enter the override code IT gave you.";
        d.input = true;
        d.label = L"IT override code (DLPO1...):";
        d.ok = L"Use code";
    }
    for (int attempt = 0; attempt < 3; attempt++) {
        std::wstring input;
        bool accepted = runDialog(d, &input);
        logf("coaching dialog %d (%s): %s, %d characters entered", attempt + 1, verdict.c_str(),
             accepted ? "continue" : "cancel / timeout", (int)input.size());
        if (!accepted) {
            outcomeAll(stopped, how + L"; user chose not to continue (" + wide(verdict) + L")" + sim);
            return;
        }
        std::string err;
        std::wstring just = verdict == "justify" ? input : L"";
        std::wstring code = verdict == "block_override" ? input : L"";
        if (outcomeAll("allowed_override", L"user continued after " + wide(verdict) + L"; " + what + L" put back on the clipboard" + sim,
                       just, code, &err)) {
            restore();
            return;
        }
        logf("agent refused the answer: %s", err.empty() ? "agent host unavailable" : err.c_str());
        if (err.empty()) break;                  // host gone: keep it removed
        d.error = wide(err);
    }
    outcomeAll(stopped, how + L"; no valid justification / override code" + sim);
}

void onClipboardUpdate() {
    if (g_busy) { g_recheck = true; return; }    // a dialog is open: look again when it closes
    g_busy = true;
    do {
        g_recheck = false;
        handleCopy();
    } while (g_recheck);
    g_busy = false;
    rearmClipboardListener();
}

void ping() {
    JObj r;
    if (!hostCall("{\"type\":\"ping\",\"id\":\"p\"}", r)) return;
    if (!r.b("ok")) {
        logf("ping: policy unavailable: %s", r.s("error").c_str());
        return;
    }
    std::string version = r.integer("policy_version");
    if (version.empty()) version = r.s("policy_version");
    logf("ping: policy %s, endpoint mode %s", version.empty() ? "unknown" : version.c_str(), r.s("mode").c_str());
}

LRESULT CALLBACK listenerProc(HWND w, UINT m, WPARAM wp, LPARAM lp) {
    switch (m) {
        case WM_CLIPBOARDUPDATE: onClipboardUpdate(); return 0;
        case WM_TIMER: if (wp == kPingTimer && !g_busy) ping(); return 0;
        case WM_CLOSE: PostQuitMessage(0); return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}

std::wstring exeDir() {
    wchar_t buf[MAX_PATH * 2];
    DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH * 2);
    std::wstring p(buf, n);
    size_t k = p.find_last_of(L"\\/");
    return k == std::wstring::npos ? L"." : p.substr(0, k);
}

int run(const std::wstring& agent) {
    HANDLE mutex = CreateMutexW(nullptr, TRUE, L"Local\\DLPClipGuard");
    if (GetLastError() == ERROR_ALREADY_EXISTS) { logf("already running in this session"); return 0; }
    g_host.exe = agent;
    WNDCLASSW wc{};
    wc.lpfnWndProc = listenerProc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = kListenerClass;
    RegisterClassW(&wc);
    g_listener = CreateWindowExW(0, kListenerClass, L"DLP clipboard listener", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr,
                                 wc.hInstance, nullptr);
    if (!g_listener || !AddClipboardFormatListener(g_listener)) {
        logf("cannot listen to the clipboard (error %lu)", GetLastError());
        return 1;
    }
    g_lastSeq = GetClipboardSequenceNumber();     // what is already on the clipboard is not a new copy
    Session s = currentSession();
    logf("dlp-clipguard %s started: agent %s, remote session %d, clipboard redirection %d, client %s, history %d",
         CLIPGUARD_VERSION, utf8(agent).c_str(), s.remote, s.redirect, utf8(s.client).c_str(), clipboardHistoryOn());
    ping();
    SetTimer(g_listener, kPingTimer, 60000, nullptr);
    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    RemoveClipboardFormatListener(g_listener);
    g_host.stop();
    logf("stopped");
    if (mutex) CloseHandle(mutex);
    return 0;
}

// ------------------------------------------------------------------------------------------- self-test
int fails = 0;
void check(bool ok, const char* what) {
    printf("%s %s\n", ok ? "ok  " : "FAIL", what);
    if (!ok) fails++;
}

int selftest() {
    // JSON: escaping round trip incl. quotes, control chars, non-BMP, and the shape Go's encoding/json emits
    std::string tricky = utf8(L"a\"b\\c\n\x01 \x00e9t\x00e9 \xD83D\xDE00");
    JObj o = parse_obj("{\"x\":" + jesc(tricky) + ",\"ok\":true,\"n\":12,\"rules\":[{\"id\":\"R-1\",\"name\":\"}\"}],\"z\":null}");
    check(o.valid && o.s("x") == tricky, "json string round trip (quotes, control, UTF-16 surrogates)");
    check(o.b("ok") && o.str.count("n") == 0, "json bool field and skipped number");
    check(parse_obj("{\"ok\":true,\"policy_version\":12 }").integer("policy_version") == "12",
          "native host integer policy version");
    check(parse_obj("{\"verdict\":\"block\",\"rules\":[{\"id\":\"a\"}],\"ok\":false}").s("verdict") == "block", "json nested skip");
    check(!parse_obj("{\"a\":\"unterminated}").valid, "json rejects malformed input");
    check(parse_obj("{\"e\":\"\\u00e9\\ud83d\\ude00\"}").s("e") == utf8(L"\x00e9\xD83D\xDE00"), "json \\u escapes -> UTF-8");
    check(utf8(wide("x\xC3\xA9y")) == "x\xC3\xA9y", "utf-8 <-> utf-16");
    check(base64("") == "" && base64("f") == "Zg==" && base64("fo") == "Zm8=" && base64("foo") == "Zm9v" &&
              base64("foobar") == "Zm9vYmFy" && base64(std::string("\xff\x00\x10", 3)) == "/wAQ",
          "base64 (RFC 4648 vectors, binary)");
    // live Windows APIs this component depends on
    Session s = currentSession();
    printf("info remote_session=%d redirect=%d client=%s simulated=%d history=%d\n", s.remote, s.redirect,
           utf8(s.client).c_str(), s.simulated, clipboardHistoryOn());
    WNDCLASSW wc{};
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = L"DLPClipGuardSelftest";
    RegisterClassW(&wc);
    HWND w = CreateWindowExW(0, wc.lpszClassName, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, wc.hInstance, nullptr);
    check(w && AddClipboardFormatListener(w), "AddClipboardFormatListener");
    if (w) { RemoveClipboardFormatListener(w); DestroyWindow(w); }
    check(GetClipboardSequenceNumber() != 0, "GetClipboardSequenceNumber");
    printf("%s\n", fails ? "selftest FAILED" : "selftest ok");
    return fails ? 1 : 0;
}

}  // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    std::wstring cmd = argc > 1 ? argv[1] : L"";
    std::wstring agent = exeDir() + L"\\dlp-agent.exe";
    for (int i = 2; i + 1 < argc; i++)
        if (std::wstring(argv[i]) == L"--agent") agent = argv[++i];
    std::wstring logp = envw(L"DLPCLIP_LOG");
    if (logp.empty()) {
        std::wstring base = envw(L"LOCALAPPDATA");
        if (!base.empty()) {
            CreateDirectoryW((base + L"\\DLP").c_str(), nullptr);
            logp = base + L"\\DLP\\clipguard.log";
        }
    }
    g_logPath = logp;
    if (cmd == L"run") return run(agent);
    if (cmd == L"selftest") return selftest();
    if (cmd == L"version") { printf("dlp-clipguard %s\n", CLIPGUARD_VERSION); return 0; }
    printf("usage: dlp-clipguard run [--agent PATH\\dlp-agent.exe] | selftest | version\n");
    return 2;
}
