#pragma once
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <string>

struct PipeUnlockResult {
    std::string status; // "waiting", "unlocked", "denied", "error", "not_configured"
    std::string message;
    std::wstring domain;
    std::wstring username;
    std::wstring password;

    ~PipeUnlockResult() {
        if (!password.empty()) {
            SecureZeroMemory(&password[0], password.size() * sizeof(wchar_t));
        }
    }
};

inline std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return L"";
    int len = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    if (len <= 0) return L"";
    std::wstring w(len, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], len);
    return w;
}

inline std::string ExtractJsonString(const std::string& json, const std::string& key) {
    std::string pat = "\"" + key + "\":";
    size_t pos = json.find(pat);
    if (pos == std::string::npos) return "";
    pos += pat.size();
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t')) pos++;
    if (pos >= json.size() || json[pos] != '"') return "";
    pos++;
    std::string out;
    while (pos < json.size()) {
        char c = json[pos++];
        if (c == '\\' && pos < json.size()) {
            char next = json[pos++];
            if (next == '"' || next == '\\' || next == '/') out.push_back(next);
            else if (next == 'n') out.push_back('\n');
            else if (next == 'r') out.push_back('\r');
            else if (next == 't') out.push_back('\t');
            else out.push_back(next);
        } else if (c == '"') {
            break;
        } else {
            out.push_back(c);
        }
    }
    return out;
}

class HelloBridgePipeClient {
public:
    bool Connect() {
        Close();
        hPipe_ = CreateFileW(
            L"\\\\.\\pipe\\HelloBridgeService",
            GENERIC_READ | GENERIC_WRITE,
            0,
            nullptr,
            OPEN_EXISTING,
            0,
            nullptr
        );
        return hPipe_ != INVALID_HANDLE_VALUE;
    }

    void Close() {
        if (hPipe_ != INVALID_HANDLE_VALUE) {
            CloseHandle(hPipe_);
            hPipe_ = INVALID_HANDLE_VALUE;
        }
    }

    ~HelloBridgePipeClient() { Close(); }

    bool SendAndRecv(const std::string& reqJson, PipeUnlockResult& out) {
        if (hPipe_ == INVALID_HANDLE_VALUE && !Connect()) {
            out.status = "error";
            out.message = "HelloBridgeService is not running";
            return false;
        }
        std::string line = reqJson + "\n";
        DWORD written = 0;
        if (!WriteFile(hPipe_, line.data(), (DWORD)line.size(), &written, nullptr)) {
            Close();
            out.status = "error";
            out.message = "Pipe write failed";
            return false;
        }

        std::string resp;
        char buf[1024];
        DWORD readBytes = 0;
        while (ReadFile(hPipe_, buf, sizeof(buf), &readBytes, nullptr) && readBytes > 0) {
            resp.append(buf, readBytes);
            if (resp.find('\n') != std::string::npos) break;
        }
        if (resp.empty()) {
            Close();
            out.status = "error";
            out.message = "Pipe read failed";
            return false;
        }

        out.status = ExtractJsonString(resp, "status");
        out.message = ExtractJsonString(resp, "message");
        out.domain = Utf8ToWide(ExtractJsonString(resp, "domain"));
        out.username = Utf8ToWide(ExtractJsonString(resp, "username"));
        std::string pwUtf8 = ExtractJsonString(resp, "password");
        out.password = Utf8ToWide(pwUtf8);
        if (!pwUtf8.empty()) {
            SecureZeroMemory(&pwUtf8[0], pwUtf8.size());
        }
        if (!resp.empty()) {
            SecureZeroMemory(&resp[0], resp.size());
        }
        return true;
    }

private:
    HANDLE hPipe_ = INVALID_HANDLE_VALUE;
};
