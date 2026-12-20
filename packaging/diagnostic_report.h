#pragma once
#include "diagnostic_trace.h"
#include "installer_events.h"
#include "setup_ids.h"
#include <future>
#include <string>
#include <thread>

namespace diagnostic {
inline const wchar_t* step_name(Step value) {
    switch (value) {
    case Step::Prepare: return L"Подготовка";
    case Step::Payload: return L"Запись и проверка пакета";
    case Step::Begin: return L"Начало транзакции";
    case Step::Registration: return L"Исходная регистрация";
    case Step::Remove: return L"Удаление установленной версии";
    case Step::RemoveSource: return L"Удаление с исходным пакетом";
    case Step::CheckRemoved: return L"Снятие регистрации";
    case Step::Install: return L"Установка пакета";
    case Step::CheckRegistration: return L"Проверка новой регистрации";
    case Step::Verify: return L"Проверка установки и ярлыков";
    case Step::Cleanup: return L"Очистка восстановленной установки";
    case Step::CheckCleanup: return L"Проверка удаления";
    case Step::Commit: return L"Фиксация изменений";
    case Step::Rollback: return L"Откат изменений";
    case Step::RollbackCheck: return L"Проверка прежней регистрации MSI";
    case Step::Shortcuts: return L"Обновление ярлыков";
    case Step::FinalCheck: return L"Проверка после фиксации";
    case Step::Result: return L"Итог установщика";
    case Step::Location: return L"Определение папки запуска";
    case Step::Trust: return L"Проверка защиты файлов";
    case Step::Elevation: return L"Запрос прав Windows";
    case Step::Create: return L"Запуск среды Python";
    case Step::ChildExit: return L"Завершение процесса";
    case Step::Python: return L"Загрузка приложения";
    case Step::Instance: return L"Проверка уже открытого окна";
    case Step::GuiImport: return L"Загрузка модулей интерфейса";
    case Step::Tk: return L"Создание окна";
    case Step::Settings: return L"Чтение настроек";
    case Step::Widgets: return L"Подготовка элементов управления";
    case Step::Ready: return L"Главное окно готово";
    case Step::Callback: return L"Ошибка обработчика окна";
    case Step::Thread: return L"Ошибка фонового потока";
    case Step::Exit: return L"Закрытие окна";
    default: return nullptr;
    }
}
inline const wchar_t* python_error(DWORD code) {
    constexpr const wchar_t* names[]={L"", L"ошибка загрузки модуля", L"нет доступа",
        L"файл отсутствует", L"ошибка ввода-вывода", L"ошибка Tk", L"ошибка данных",
        L"недостаточно памяти", L"необработанное исключение", L"настройки недоступны"};
    return code<ARRAYSIZE(names) ? names[code] : L"неизвестная ошибка";
}

inline std::wstring describe(const Snapshot& value, DWORD size, DWORD now) {
    constexpr const wchar_t* names[]={L"", L"Установка", L"Восстановление", L"Обновление",
        L"Удаление", L"Удаление остатков", L"Основное окно", L"Системный VPN"};
    constexpr const wchar_t* kinds[]={L"начато", L"проверка", L"MSI", L"Windows", L"код процесса", L"Python", L"FLURUX"};
    if (!valid(value,size,now)) return L"Запись неполная, устарела или имеет другой формат.\r\n";
    std::wstring out=names[value.action];
    out+=L" · "+std::to_wstring(value.major)+L"."+std::to_wstring(value.minor)+L"."+std::to_wstring(value.patch);
    const auto age=now-value.seconds;
    if (age<60) out+=L" · менее минуты назад";
    else if (age<3600) out+=L" · "+std::to_wstring(age/60)+L" мин назад";
    else out+=L" · "+std::to_wstring(age/3600)+L" ч назад";
    out+=L"\r\n";
    const wchar_t* last=nullptr;
    for (DWORD i=0;i<value.count;++i) {
        const auto& line=value.entries[i];
        const auto name=step_name(static_cast<Step>(line.step));
        if (!name || line.kind>=ARRAYSIZE(kinds)) return L"Неизвестный формат этапа.\r\n";
        out+=L"+"+std::to_wstring(line.ms)+L" мс · "+name+L" · ";
        const auto kind=static_cast<Kind>(line.kind);
        if (kind==Kind::Started) {
            out+=L"завершение не записано";
            if (last) out+=std::wstring(L". Последний успешный шаг — ")+last;
        } else if (kind==Kind::Python) {
            out+=python_error(line.code);
        } else {
            if (kind!=Kind::Check || line.code)
                out+=std::wstring(kinds[line.kind])+L" "+std::to_wstring(line.code)+L" · ";
            if (!line.code) {
                out+=line.step==static_cast<DWORD>(Step::Rollback)
                    ? L"Windows завершила запрос отката" : L"успешно";
                last=name;
            } else if ((kind==Kind::MSI || kind==Kind::Internal) && line.code==ERROR_SUCCESS_REBOOT_REQUIRED)
                out+=L"шаг выполнен, требуется перезагрузка";
            else if (line.code==ERROR_INSTALL_SUSPEND && line.step==static_cast<DWORD>(Step::Result))
                out+=L"установка приостановлена";
            else if (((kind==Kind::MSI || kind==Kind::Internal) && line.code==ERROR_INSTALL_USEREXIT) ||
                     (kind==Kind::Windows && line.code==ERROR_CANCELLED))
                out+=L"отменено";
            else out+=L"ошибка";
        }
        out+=L"\r\n";
    }
    const auto& tail=value.entries[value.count-1];
    for (DWORD i=0;i<value.count;++i) {
        const auto& line=value.entries[i];
        if (line.step==static_cast<DWORD>(Step::RollbackCheck) && line.code) {
            out+=L"Прежняя регистрация MSI не подтверждена. Версия файлов может отличаться. "
                 L"Закройте приложение и снова откройте установщик. Если запись исчезла, "
                 L"укажите прежнюю папку для восстановления.\r\n";
        }
    }
    if (tail.step==static_cast<DWORD>(Step::Ready) && tail.kind==static_cast<DWORD>(Kind::Check))
        out+=L"Завершение сеанса не записано. Окно ещё может быть открыто.\r\n";
    if (tail.step==static_cast<DWORD>(Step::Create) && tail.kind==static_cast<DWORD>(Kind::Windows) && !tail.code)
        out+=L"Запуск процесса подтверждён. Открытие окна проверяется отдельно.\r\n";
    return out;
}

inline std::wstring previous() {
    if (!enabled()) return L"Хранение истории отключено или недоступно.\r\n";
    constexpr const wchar_t* labels[]={L"Установщик",L"Запуск",L"Запуск VPN",L"Сеанс",L"Сеанс VPN",
        L"Последняя ошибка приложения",L"Последняя ошибка VPN"};
    const auto now=static_cast<DWORD>(std::time(nullptr));
    std::wstring out;
    for (size_t i=0;i<ARRAYSIZE(slots);++i) {
        Snapshot value{};
        DWORD size=sizeof(value);
        const auto rc=RegGetValueW(HKEY_CURRENT_USER,key,slots[i],RRF_RT_REG_BINARY,nullptr,&value,&size);
        if (rc==ERROR_FILE_NOT_FOUND || rc==ERROR_PATH_NOT_FOUND) continue;
        out+=std::wstring(L"\r\n")+labels[i]+L" · ";
        out+=rc==ERROR_SUCCESS ? describe(value,size,now) : L"запись недоступна\r\n";
    }
    if (out.empty()) return L"\r\nНет записей о запуске или установке в этом профиле Windows.\r\n";
    return L"\r\nПоследние записи по категориям. Они могут относиться к разным запускам.\r\n"+out;
}

struct Report {
    std::wstring base;
    std::future<std::wstring> pending;
    ULONGLONG deadline=0;
    std::wstring (*read)()=installer_events::query;
    explicit Report(const std::wstring& text) : base(text) {}
};
inline void events_text(HWND window,const Report& report,const std::wstring& result) {
    const auto text=report.base+L"\r\n\r\nWindows Installer · FLURUX · последние 15 минут\r\n"+
        L"Записи могут относиться к другой операции с FLURUX.\r\n"+result;
    const auto edit=GetDlgItem(window,IDC_REPORT);
    SetWindowTextW(edit,text.c_str());
    SendMessageW(edit,EM_SETSEL,text.size(),text.size());
    SendMessageW(edit,EM_SCROLLCARET,0,0);
}
inline INT_PTR CALLBACK dialog(HWND window, UINT msg, WPARAM param, LPARAM data) {
    constexpr UINT_PTR timer=1;
    if (msg==WM_INITDIALOG) {
        SetWindowLongPtrW(window,DWLP_USER,data);
        SetDlgItemTextW(window,IDC_REPORT,reinterpret_cast<Report*>(data)->base.c_str());
        return TRUE;
    }
    auto* state=reinterpret_cast<Report*>(GetWindowLongPtrW(window,DWLP_USER));
    if (msg==WM_CLOSE || (msg==WM_COMMAND && (LOWORD(param)==IDCANCEL || LOWORD(param)==IDOK))) {
        KillTimer(window,timer);
        EndDialog(window,IDOK);
        return TRUE;
    }
    if (state && msg==WM_COMMAND && LOWORD(param)==IDC_MSI_LOG && !state->pending.valid()) {
        try {
            // The worker owns only the query function. Closing the dialog never waits for it.
            std::packaged_task<std::wstring()> task(state->read);
            state->pending=task.get_future();
            state->deadline=GetTickCount64()+10000;
            if (!SetTimer(window,timer,100,nullptr)) {
                state->pending={};
                events_text(window,*state,L"Не удалось начать проверку.\r\n");
                return TRUE;
            }
            std::thread(std::move(task)).detach();
            EnableWindow(GetDlgItem(window,IDC_MSI_LOG),FALSE);
            events_text(window,*state,L"Чтение журнала Application…\r\n");
        } catch (...) {
            KillTimer(window,timer);
            state->pending={};
            EnableWindow(GetDlgItem(window,IDC_MSI_LOG),TRUE);
            events_text(window,*state,L"Не удалось начать проверку.\r\n");
        }
        return TRUE;
    }
    if (state && msg==WM_TIMER && param==timer && state->pending.valid()) {
        const bool ready=state->pending.wait_for(std::chrono::seconds(0))==std::future_status::ready;
        if (!ready && GetTickCount64()<state->deadline) return TRUE;
        KillTimer(window,timer);
        try {
            events_text(window,*state,ready ? state->pending.get() : L"Время проверки истекло.\r\n");
        } catch (...) {
            events_text(window,*state,L"Проверка журнала не завершена.\r\n");
        }
        EnableWindow(GetDlgItem(window,IDC_MSI_LOG),ready);
        return TRUE;
    }
    if (msg==WM_COMMAND && LOWORD(param)==IDC_COPY_REPORT) {
        const auto edit=GetDlgItem(window,IDC_REPORT);
        SendMessageW(edit,EM_SETSEL,0,-1);
        SendMessageW(edit,WM_COPY,0,0);
        SetFocus(edit);
        return TRUE;
    }
    return FALSE;
}
inline void show(HWND owner,const std::wstring& report) {
    Report state(report);
    if (DialogBoxParamW(GetModuleHandleW(nullptr),MAKEINTRESOURCEW(IDD_DIAGNOSTICS),owner,dialog,
                        reinterpret_cast<LPARAM>(&state))==-1)
        MessageBoxW(owner,report.c_str(),L"FLURUX · Диагностика",MB_OK|MB_ICONINFORMATION);
}
} // namespace diagnostic
