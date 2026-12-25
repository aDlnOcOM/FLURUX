#pragma once
#include "admin_location.h"
#include "ordinary_token.h"
#include "setup_inventory.h"
#include <commctrl.h>
#include <tlhelp32.h>
#include <string>
#include <vector>

// Only for an already-admin desktop without a linked UAC token. The launcher
// lives exactly as long as its ordinary UI. No service, saved grant or token
// transfer. Every operation requires a new decision in the high-integrity UI.
namespace flurux::consent {
using std::wstring;
constexpr wchar_t variable[] = L"FLURUX_CONSENT_SESSION";
constexpr wchar_t prefix[] = L"\\\\.\\pipe\\FLURUX-Consent-";
constexpr DWORD capacity = 4096;
struct Reply { ULONGLONG error = 0, handle = 0; };

// Windows errors occupy only the low DWORD. Preserve the exact check for
// installation failures without giving a failed request any process handle.
inline constexpr Reply install_failure(InstallStatus status) {
    return {(static_cast<ULONGLONG>(status) << 32) | install_code(status), 0};
}

inline bool nonce(const wstring& value) {
    return value.size() == 32 && value.find_first_not_of(L"0123456789abcdef") == wstring::npos;
}

struct Request {
    bool components = false;
    const wchar_t* question = nullptr;
    wstring parameters;
};

// Reject empty fields, quoting, paths, switches and control characters before
// constructing a command. Guard performs its full semantic validation as usual.
inline Request parse(std::string_view data, DWORD pid) {
    if (data.empty() || data.size() > capacity) return {};
    std::vector<wstring> fields(1);
    for (const char c : data) {
        if (c == '|') {
            if (fields.back().empty() || fields.size() == 10) return {};
            fields.emplace_back();
        } else {
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                (!fields.back().empty() && (c == '-' || c == '_' || c == ',')))) return {};
            fields.back() += static_cast<wchar_t>(c);
        }
    }
    if (fields.back().empty()) return {};
    const auto& mode = fields.front();
    if (mode == L"components" && fields.size() == 2) {
        const auto& arg = fields[1];
        const wchar_t* action = nullptr;
        if (nonce(arg)) action = L"Установить или обновить основной пакет Zapret?";
        else if (arg.rfind(L"chat-", 0) == 0 && nonce(arg.substr(5)))
            action = L"Установить или восстановить базу Zapret-FLURUX?";
        else if (arg == L"remove") action = L"Удалить основной пакет Zapret?";
        else if (arg == L"chat-remove") action = L"Удалить базу Zapret-FLURUX?";
        else if (arg == L"rollback") action = L"Вернуть предыдущую версию пакета Zapret?";
        if (!action) return {};
        return {true, action, L"/flowseal " + arg};
    }
    if (fields.size() < 4 || fields[1] != std::to_wstring(pid) || !nonce(fields[2])) return {};
    const wchar_t* question = nullptr;
    if (mode == L"benchmark" && fields.size() == 4 && nonce(fields[3]))
        question = L"Разрешить тестирование профилей Zapret в этом сеансе проверки?";
    if (mode == L"adaptive-v2" && fields.size() == 9 && nonce(fields[3]))
        question = L"Разрешить запуск Zapret-FLURUX и подбор профиля для этого подключения?";
    if (mode == L"zapret" && fields.size() >= 8 && nonce(fields[4]))
        question = L"Разрешить запуск Zapret для этого подключения?";
    if (!question) return {};
    wstring args = mode;
    for (size_t i = 1; i < fields.size(); ++i) args += L" " + fields[i];
    return {false, question, args};
}

struct Identity {
    TOKEN_USER user{};
    BYTE extra[SECURITY_MAX_SID_SIZE]{};
    DWORD session = 0;

    bool read(HANDLE process) {
        OwnedHandle token;
        DWORD size = 0;
        return OpenProcessToken(process, TOKEN_QUERY, &token.value) &&
            GetTokenInformation(token.value, TokenUser, &user, sizeof(user) + sizeof(extra), &size) &&
            GetTokenInformation(token.value, TokenSessionId, &session, sizeof(session), &size);
    }
};

inline bool child_of(DWORD pid, DWORD parent) {
    OwnedHandle processes;
    processes.value = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W row{};
    row.dwSize = sizeof(row);
    if (!Process32FirstW(processes.value, &row)) return false;
    do {
        if (row.th32ProcessID == pid) return row.th32ParentProcessID == parent;
    } while (Process32NextW(processes.value, &row));
    return false;
}

struct Prompt {
    HANDLE desktop, requester;
    bool active() const {
        return WaitForSingleObject(desktop, 0) == WAIT_TIMEOUT &&
               WaitForSingleObject(requester, 0) == WAIT_TIMEOUT;
    }
    static HRESULT CALLBACK timer(HWND window, UINT msg, WPARAM elapsed, LPARAM, LONG_PTR data) {
        if (msg == TDN_TIMER && (elapsed >= 90000 || !reinterpret_cast<Prompt*>(data)->active()))
            SendMessageW(window, TDM_CLICK_BUTTON, IDCANCEL, 0);
        return S_OK;
    }
    bool approve(const Request& request) {
        TASKDIALOGCONFIG dialog{};
        dialog.cbSize = sizeof(dialog);
        dialog.dwFlags = TDF_ALLOW_DIALOG_CANCELLATION | TDF_CALLBACK_TIMER;
        dialog.dwCommonButtons = TDCBF_YES_BUTTON | TDCBF_CANCEL_BUTTON;
        dialog.nDefaultButton = IDCANCEL;
        dialog.pszWindowTitle = L"FLURUX · Подтверждение";
        dialog.pszMainIcon = TD_SHIELD_ICON;
        dialog.pszMainInstruction = request.question;
        dialog.pszContent = request.components
            ? L"FLURUX-Components.exe изменит файлы в папке установки с правами администратора. Если вы не запрашивали это действие, нажмите «Отмена»."
            : L"FluruxGuard.exe запустит сетевой движок с правами администратора. Если вы не запрашивали это действие, нажмите «Отмена».";
        dialog.pfCallback = timer;
        dialog.lpCallbackData = reinterpret_cast<LONG_PTR>(this);
        int choice = IDCANCEL;
        return active() && SUCCEEDED(TaskDialogIndirect(&dialog, &choice, nullptr, nullptr)) &&
               choice == IDYES && active();
    }
};

class Session {
    Identity owner;
    OwnedHandle pipe, event;
    wstring name;

    // Cancel outstanding overlapped operations before releasing stack storage.
    bool complete(BOOL ok, OVERLAPPED& op, HANDLE desktop, DWORD& count, DWORD timeout) const {
        if (ok) return true;
        if (GetLastError() != ERROR_IO_PENDING) return false;
        HANDLE waits[]{desktop, op.hEvent};
        if (WaitForMultipleObjects(2, waits, FALSE, timeout) != WAIT_OBJECT_0 + 1) {
            CancelIoEx(pipe.value, &op);
            GetOverlappedResult(pipe.value, &op, &count, TRUE);
            return false;
        }
        return GetOverlappedResult(pipe.value, &op, &count, FALSE) != FALSE;
    }

    bool io(bool write, void* data, DWORD size, DWORD& count, HANDLE desktop) const {
        OVERLAPPED op{};
        op.hEvent = event.value;
        ResetEvent(op.hEvent);
        const auto ok = write ? WriteFile(pipe.value, data, size, &count, &op)
                              : ReadFile(pipe.value, data, size, &count, &op);
        return complete(ok, op, desktop, count, 5000);
    }

public:
    bool open() {
        if (!owner.read(GetCurrentProcess())) return false;
        BYTE random[16]{};
        if (BCryptGenRandom(nullptr, random, sizeof(random), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) return false;
        name = std::to_wstring(GetCurrentProcessId()) + L"-";
        for (auto byte : random) {
            constexpr wchar_t hex[] = L"0123456789abcdef";
            name += hex[byte >> 4];
            name += hex[byte & 15];
        }
        PWSTR sid = nullptr;
        if (!ConvertSidToStringSidW(owner.user.User.Sid, &sid)) return false;
        // CreateFile also requests FILE_READ_ATTRIBUTES. No CREATE_PIPE_INSTANCE.
        const wstring acl = wstring(L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x100083;;;") +
            sid + L")S:(ML;;NW;;;ME)";
        LocalFree(sid);
        PSECURITY_DESCRIPTOR descriptor = nullptr;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(acl.c_str(), SDDL_REVISION_1,
                &descriptor, nullptr)) return false;
        SECURITY_ATTRIBUTES attrs{sizeof(attrs), descriptor, FALSE};
        pipe.value = CreateNamedPipeW((prefix + name).c_str(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1, sizeof(Reply), capacity, 1000, &attrs);
        LocalFree(descriptor);
        if (pipe.value == INVALID_HANDLE_VALUE) return false;
        event.value = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        return event.value && SetEnvironmentVariableW(variable, name.c_str());
    }

    template<class Handler>
    void serve(HANDLE desktop, Handler handle) const {
        while (WaitForSingleObject(desktop, 0) == WAIT_TIMEOUT) {
            OVERLAPPED op{};
            op.hEvent = event.value;
            ResetEvent(op.hEvent);
            DWORD count = 0;
            const BOOL connected = ConnectNamedPipe(pipe.value, &op);
            if (!connected && GetLastError() != ERROR_PIPE_CONNECTED &&
                !complete(connected, op, desktop, count, INFINITE)) {
                if (GetLastError() != ERROR_NO_DATA) break;
            } else {
                char data[capacity]{};
                ULONG pid = 0;
                if (GetNamedPipeClientProcessId(pipe.value, &pid) &&
                    io(false, data, sizeof(data), count, desktop)) {
                    Reply reply = handle(pid, parse({data, count}, pid));
                    if (io(true, &reply, sizeof(reply), count, desktop)) {
                        // Wait for the reader before DisconnectNamedPipe discards the response.
                        char ack{};
                        io(false, &ack, 1, count, desktop);
                    }
                }
            }
            DisconnectNamedPipe(pipe.value);
        }
    }

    bool requester(HANDLE client, const PROCESS_INFORMATION& ui, const fs::path& expected) const {
        const DWORD pid = GetProcessId(client);
        Identity who;
        wchar_t image[32768]{};
        DWORD chars = ARRAYSIZE(image);
        if (!pid || !who.read(client) || who.session != owner.session ||
            !EqualSid(who.user.User.Sid, owner.user.User.Sid) ||
            !QueryFullProcessImageNameW(client, 0, image, &chars)) return false;
        const bool direct = pid == ui.dwProcessId;
        return (direct || child_of(pid, ui.dwProcessId)) &&
            CompareStringOrdinal(image, -1, expected.c_str(), -1, TRUE) == CSTR_EQUAL;
    }
};
} // namespace flurux::consent
