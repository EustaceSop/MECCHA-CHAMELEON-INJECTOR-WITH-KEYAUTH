#include <Windows.h>
#include <TlHelp32.h>
#include <Psapi.h>
#include <ShlObj.h>
#include <wincrypt.h>

#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

#include "auth.hpp"
#include "skStr.h"
#include "xor.hpp"

#pragma comment(lib, "Psapi.lib")
#pragma comment(lib, "Shell32.lib")

using namespace KeyAuth;

#define APP_NAME            xorstr_("")
#define APP_OWNER_ID        xorstr_("")
#define APP_VERSION         xorstr_("")
#define APP_URL             xorstr_("https://keyauth.win/api/1.3/")
#define APP_PAYLOAD_FILE_ID xorstr_("")

#define TARGET_PROCESS      L"PenguinHotel-Win64-Shipping.exe"
#define READY_GATE_MODULE   L"d3d11.dll"

#define GRACE_MS              3000
#define POST_WINDOW_DELAY_MS  8000

static api g_auth(APP_NAME, APP_OWNER_ID, APP_VERSION, APP_URL, std::string{});


static std::wstring Widen(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring w(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), w.data(), n);
    return w;
}

static std::string Narrow(const std::wstring& s) {
    if (s.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0, nullptr, nullptr);
    std::string r(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.c_str(), (int)s.size(), r.data(), n, nullptr, nullptr);
    return r;
}

static std::filesystem::path GetTempDir() {
    wchar_t buf[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, buf);
    return std::filesystem::path(buf);
}

static std::filesystem::path GetLicenseStorePath() {
    return GetTempDir() / xorstr_(L"nvses.dat");
}

static std::wstring RandomToken(size_t len) {
    static const wchar_t alphabet[] = L"abcdefghijklmnopqrstuvwxyz0123456789";
    constexpr size_t kAlphaLen = (sizeof(alphabet) / sizeof(wchar_t)) - 1;

    std::wstring out;
    out.reserve(len);

    std::vector<unsigned char> bytes(len);
    HCRYPTPROV prov = 0;
    if (CryptAcquireContextW(&prov, nullptr, nullptr, PROV_RSA_FULL,
                             CRYPT_VERIFYCONTEXT | CRYPT_SILENT)) {
        CryptGenRandom(prov, (DWORD)bytes.size(), bytes.data());
        CryptReleaseContext(prov, 0);
    } else {
        LARGE_INTEGER q{}; QueryPerformanceCounter(&q);
        DWORD seed = GetTickCount() ^ (DWORD)q.QuadPart ^ GetCurrentProcessId();
        for (size_t i = 0; i < bytes.size(); ++i) {
            seed = seed * 1664525u + 1013904223u;
            bytes[i] = (unsigned char)(seed >> 8);
        }
    }
    for (size_t i = 0; i < len; ++i) {
        out.push_back(alphabet[bytes[i] % kAlphaLen]);
    }
    return out;
}

static std::filesystem::path GetPayloadStorePath() {
    static std::filesystem::path cached;
    if (!cached.empty()) return cached;
    cached = GetTempDir() / (RandomToken(8) + L".dll");
    return cached;
}

static bool WriteAllBytes(const std::filesystem::path& path,
                          const std::vector<unsigned char>& data) {
    HANDLE h = CreateFileW(path.wstring().c_str(),
                           GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH,
                           nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;

    const unsigned char* p = data.data();
    SIZE_T remaining = data.size();
    while (remaining > 0) {
        DWORD chunk = (remaining > (1u << 20)) ? (1u << 20) : (DWORD)remaining;
        DWORD written = 0;
        if (!WriteFile(h, p, chunk, &written, nullptr) || written != chunk) {
            CloseHandle(h);
            return false;
        }
        p += written;
        remaining -= written;
    }
    FlushFileBuffers(h);

    LARGE_INTEGER fileSize{};
    bool ok = GetFileSizeEx(h, &fileSize) &&
              (uint64_t)fileSize.QuadPart == data.size();

    CloseHandle(h);
    return ok;
}

static void SecureDelete(const std::filesystem::path& path) {
    std::error_code ec;
    if (!std::filesystem::exists(path, ec)) return;

    try {
        auto size = std::filesystem::file_size(path, ec);
        if (!ec && size > 0) {
            std::ofstream f(path, std::ios::binary | std::ios::in | std::ios::out);
            if (f.is_open()) {
                std::vector<char> zero(4096, 0);
                std::uintmax_t left = size;
                while (left > 0) {
                    auto chunk = (std::streamsize)((left > zero.size()) ? zero.size() : left);
                    f.write(zero.data(), chunk);
                    left -= chunk;
                }
            }
        }
    } catch (...) {}

    std::filesystem::remove(path, ec);
}

static DWORD FindProcessId(const std::wstring& name) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;

    PROCESSENTRY32W pe{ sizeof(pe) };
    DWORD pid = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, name.c_str()) == 0) {
                pid = pe.th32ProcessID;
                break;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

static bool IsProcess64Bit(HANDLE hProc) {
    USHORT processMachine = 0, nativeMachine = 0;
    if (IsWow64Process2(hProc, &processMachine, &nativeMachine)) {
        if (processMachine == IMAGE_FILE_MACHINE_UNKNOWN) {
            return nativeMachine == IMAGE_FILE_MACHINE_AMD64 ||
                   nativeMachine == IMAGE_FILE_MACHINE_ARM64;
        }
        return false;
    }
    BOOL wow = FALSE;
    IsWow64Process(hProc, &wow);
    return !wow;
}

static bool IsModuleLoaded(DWORD pid, const std::wstring& moduleName) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return false;

    MODULEENTRY32W me{ sizeof(me) };
    bool found = false;
    if (Module32FirstW(snap, &me)) {
        do {
            if (_wcsicmp(me.szModule, moduleName.c_str()) == 0) { found = true; break; }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return found;
}

static bool IsProcessAlive(DWORD pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return false;
    DWORD code = 0;
    BOOL ok = GetExitCodeProcess(h, &code);
    CloseHandle(h);
    return ok && code == STILL_ACTIVE;
}

struct FindWindowCtx {
    DWORD pid;
    HWND  hwnd;
};

static BOOL CALLBACK EnumProcWindow(HWND hwnd, LPARAM lp) {
    auto* ctx = reinterpret_cast<FindWindowCtx*>(lp);
    DWORD wndPid = 0;
    GetWindowThreadProcessId(hwnd, &wndPid);
    if (wndPid == ctx->pid && IsWindowVisible(hwnd) && GetWindow(hwnd, GW_OWNER) == nullptr) {
        wchar_t title[256] = {};
        GetWindowTextW(hwnd, title, 255);
        if (title[0] != L'\0') {
            ctx->hwnd = hwnd;
            return FALSE;
        }
    }
    return TRUE;
}

static bool HasMainWindow(DWORD pid) {
    FindWindowCtx ctx{ pid, nullptr };
    EnumWindows(EnumProcWindow, reinterpret_cast<LPARAM>(&ctx));
    return ctx.hwnd != nullptr;
}

static bool InjectDll(DWORD pid, const std::wstring& dllPath, std::string& errOut) {
    HANDLE hProc = OpenProcess(
        PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION |
        PROCESS_VM_WRITE | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION,
        FALSE, pid);
    if (!hProc) {
        errOut = xorstr_("OpenProcess failed");
        return false;
    }

    if (!IsProcess64Bit(hProc)) {
        errOut = xorstr_("Target is not 64-bit");
        CloseHandle(hProc);
        return false;
    }

    if (IsModuleLoaded(pid, std::filesystem::path(dllPath).filename().wstring())) {
        errOut = xorstr_("Payload already injected");
        CloseHandle(hProc);
        return false;
    }

    SIZE_T bytes = (dllPath.size() + 1) * sizeof(wchar_t);
    LPVOID remote = VirtualAllocEx(hProc, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote) {
        errOut = xorstr_("VirtualAllocEx failed");
        CloseHandle(hProc);
        return false;
    }

    SIZE_T written = 0;
    if (!WriteProcessMemory(hProc, remote, dllPath.c_str(), bytes, &written) || written != bytes) {
        errOut = xorstr_("WriteProcessMemory failed");
        VirtualFreeEx(hProc, remote, 0, MEM_RELEASE);
        CloseHandle(hProc);
        return false;
    }

    auto loadLib = (LPTHREAD_START_ROUTINE)GetProcAddress(
        GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");
    if (!loadLib) {
        errOut = xorstr_("LoadLibraryW not resolvable");
        VirtualFreeEx(hProc, remote, 0, MEM_RELEASE);
        CloseHandle(hProc);
        return false;
    }

    HANDLE hThread = CreateRemoteThread(hProc, nullptr, 0, loadLib, remote, 0, nullptr);
    if (!hThread) {
        errOut = xorstr_("CreateRemoteThread failed");
        VirtualFreeEx(hProc, remote, 0, MEM_RELEASE);
        CloseHandle(hProc);
        return false;
    }

    WaitForSingleObject(hThread, 10000);
    DWORD exitCode = 0;
    GetExitCodeThread(hThread, &exitCode);

    CloseHandle(hThread);
    VirtualFreeEx(hProc, remote, 0, MEM_RELEASE);
    CloseHandle(hProc);

    if (exitCode == 0) {
        errOut = xorstr_("LoadLibraryW returned NULL in target");
        return false;
    }
    return true;
}

static void Pause(int ms) { Sleep(ms); }

static void HideSelf() {
    HWND hwnd = GetConsoleWindow();
    if (hwnd) ShowWindow(hwnd, SW_HIDE);
}

int main() {
    SetConsoleTitleA(xorstr_("NVIDIA updater"));

    std::cout << xorstr_("[+] Connecting...\n");
    g_auth.init();
    if (!g_auth.response.success) {
        std::cout << xorstr_("[-] Init failed: ") << g_auth.response.message << "\n";
        Pause(3000);
        return 1;
    }

    const auto licensePath = GetLicenseStorePath();
    std::string licenseKey;
    bool loggedIn = false;

    if (std::filesystem::exists(licensePath)) {
        bool cacheUsable = false;
        HANDLE h = CreateFileW(licensePath.wstring().c_str(),
                               GENERIC_READ, FILE_SHARE_READ, nullptr,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            LARGE_INTEGER fs{};
            GetFileSizeEx(h, &fs);
            if (fs.QuadPart > 0 && fs.QuadPart < (1 << 20)) {
                std::vector<char> buf((size_t)fs.QuadPart);
                DWORD read = 0;
                if (ReadFile(h, buf.data(), (DWORD)buf.size(), &read, nullptr) && read > 0) {
                    licenseKey.assign(buf.data(), buf.data() + read);
                    while (!licenseKey.empty() &&
                           (licenseKey.back() == '\r' || licenseKey.back() == '\n' ||
                            licenseKey.back() == ' '  || licenseKey.back() == '\t')) {
                        licenseKey.pop_back();
                    }
                    cacheUsable = !licenseKey.empty();
                }
            }
            CloseHandle(h);
        }

        if (!cacheUsable) {
            std::cout << xorstr_("[-] Cache file unreadable, removing.\n");
            std::error_code ec;
            std::filesystem::remove(licensePath, ec);
            licenseKey.clear();
        } else {
            std::cout << xorstr_("[+] Cache found, trying auto-login...\n");
            g_auth.license(licenseKey);
            if (g_auth.response.success) {
                loggedIn = true;
                std::cout << xorstr_("[+] Auto-login successful.\n");
            } else {
                std::cout << xorstr_("[-] Auto-login failed: ")
                          << g_auth.response.message
                          << xorstr_(" -- clearing cache.\n");
                std::error_code ec;
                std::filesystem::remove(licensePath, ec);
                licenseKey.clear();
            }
        }
    }

    if (!loggedIn) {
        std::cout << xorstr_("[?] License key: ");
        std::cin >> licenseKey;
        g_auth.license(licenseKey);
        if (!g_auth.response.success) {
            std::cout << xorstr_("[-] Login failed: ") << g_auth.response.message << "\n";
            Pause(3000);
            return 1;
        }
        std::vector<unsigned char> keyBytes(licenseKey.begin(), licenseKey.end());
        if (!WriteAllBytes(licensePath, keyBytes)) {
            std::cout << xorstr_("[!] Warning: could not persist license key.\n");
        } else {
            std::cout << xorstr_("[+] Login OK, key saved.\n");
        }
    }

    std::cout << xorstr_("[%] Fetching payload...\n");
    auto fileData = g_auth.download(APP_PAYLOAD_FILE_ID);
    if (!g_auth.response.success || fileData.empty()) {
        std::cout << xorstr_("[-] Download failed: ") << g_auth.response.message << "\n";
        Pause(4000);
        return 1;
    }
    std::cout << xorstr_("[+] Received ") << fileData.size() << xorstr_(" bytes.\n");

    const auto payloadPath = GetPayloadStorePath();
    if (!WriteAllBytes(payloadPath, fileData)) {
        std::cout << xorstr_("[-] Could not write payload.\n");
        Pause(4000);
        return 1;
    }
    std::fill(fileData.begin(), fileData.end(), (unsigned char)0);
    fileData.clear();
    fileData.shrink_to_fit();

    const std::wstring targetExe = TARGET_PROCESS;
    std::cout << xorstr_("[%] Waiting for ") << Narrow(targetExe) << "...\n";

    DWORD pid = 0;
    while (!(pid = FindProcessId(targetExe))) {
        Sleep(1000);
    }
    std::cout << xorstr_("[+] Found PID ") << pid << "\n";

    std::cout << xorstr_("[%] Waiting for engine readiness...\n");
    while (IsProcessAlive(pid) && !IsModuleLoaded(pid, READY_GATE_MODULE)) {
        Sleep(500);
    }
    if (!IsProcessAlive(pid)) {
        std::cout << xorstr_("[-] Target died before injection.\n");
        SecureDelete(payloadPath);
        Pause(2000);
        return 1;
    }
    Sleep(GRACE_MS);

    std::cout << xorstr_("[%] Waiting for main window...\n");
    while (IsProcessAlive(pid) && !HasMainWindow(pid)) {
        Sleep(500);
    }
    if (!IsProcessAlive(pid)) {
        std::cout << xorstr_("[-] Target died before injection.\n");
        SecureDelete(payloadPath);
        Pause(2000);
        return 1;
    }
    Sleep(POST_WINDOW_DELAY_MS);

    std::cout << xorstr_("[%] Injecting...\n");
    std::string err;
    if (!InjectDll(pid, payloadPath.wstring(), err)) {
        std::cout << xorstr_("[-] Inject failed: ") << err << "\n";
        SecureDelete(payloadPath);
        Pause(4000);
        return 1;
    }
    std::cout << xorstr_("[+] Injected. Going dark.\n");
    Sleep(800);

    HideSelf();

    while (IsProcessAlive(pid)) {
        Sleep(2000);
    }

    SecureDelete(payloadPath);
    return 0;
}
