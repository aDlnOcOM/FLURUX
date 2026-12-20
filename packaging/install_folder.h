#pragma once
#include "setup_inventory.h"

// Identify an unregistered desktop only by a matched pair from one release.
// Neither a folder name nor a shortcut alone authorizes taking over a directory.
static bool known_flurux_desktop(const fs::path& folder) {
    std::set<fs::path> dirs;
    if (!inventory::ordinary_tree(folder, dirs)) return false;
    inventory::Algorithm alg;
    if (BCryptOpenAlgorithmProvider(&alg.value, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0)
        return false;
    const auto known = [&](const wchar_t* name, ULONGLONG size, const char* hex) {
        BYTE hash[32]{};
        auto digit = [](char c) { return c <= '9' ? c - '0' : c - 'A' + 10; };
        for (size_t i = 0; i < sizeof(hash); ++i)
            hash[i] = static_cast<BYTE>(16 * digit(hex[2*i]) + digit(hex[2*i+1]));
        return inventory::matches(folder / name, alg.value, size, hash);
    };
    const bool legacy =
        known(L"run.pyw", 2335, "E11E2D80CFA4B63DB20266359FB218F870025492E155D9ED22C31BA896F49974") &&
        (known(L"FLURUX.exe", 174592, "B4DBBB746B2F4C727EF400A7A80893298F87361182C6B62355C0721DEFD9A00E") ||
         known(L"FLURUX.exe", 174592, "F39E3F264634397710453BDA82D772CC82D8C54E9924C395F0B76D5CFEE6AFD7"));
    const bool release081 =
        known(L"run.pyw", 2642, "9E4B868FFE11AC72DC2AF6F9009960D03928F5F73C974491C646D61451F0CBF7") &&
        known(L"FLURUX.exe", 176128, "17F7438A459C0AD8E3D91E519576EB3559A50040C94C9868EAF64AE584FA521C");
    const bool release082 =
        known(L"run.pyw", 3304, "70DF586F28DA542B74F252A11F39DEC750E920F887B8DAD1865F6DF5F691729D") &&
        known(L"FLURUX.exe", 179200, "0C901F991079F8D160769B2AE314AB5424F279FF00317EFB22E0E8A9B3CED71A");
    if (!legacy && !release081 && !release082) return false;
    for (const auto& item : fs::recursive_directory_iterator(folder)) {
        WIN32_FILE_ATTRIBUTE_DATA data{};
        if (!GetFileAttributesExW(item.path().c_str(), GetFileExInfoStandard, &data) ||
            (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) return false;
    }
    return true;
}

static fs::path known_folder(REFKNOWNFOLDERID id) {
    PWSTR raw = nullptr;
    if (FAILED(SHGetKnownFolderPath(id, 0, nullptr, &raw))) throw std::runtime_error("known folder");
    fs::path folder(raw);
    CoTaskMemFree(raw);
    return folder;
}

static bool valid_folder(const fs::path& folder, std::wstring& problem, bool recover = false) {
    problem.clear();
    const auto reject = [&problem](const std::wstring& message) {
        problem = message;
        return false;
    };
    const auto inaccessible = L"Нет доступа к папке. Проверьте права или выберите другую папку.";
    const auto occupied = L"В этой папке уже есть файлы. Выберите новую или пустую папку.";
    const auto linked = L"Путь содержит ссылку или точку подключения. Выберите папку без ссылок.";
    const auto value = folder.native();
    if (value.size() > FLURUX_MAX_FOLDER)
        return reject(L"Сократите путь до " + std::to_wstring(FLURUX_MAX_FOLDER) + L" символов. Сейчас в нём " +
                      std::to_wstring(value.size()) + L".");
    if (value.size() < 4 || !iswalpha(value[0]) || value[1] != L':' ||
        value[2] != L'\\' || value.find_first_of(L"\"*/<>?|", 3) != std::wstring::npos ||
        value.find(L':', 2) != std::wstring::npos)
        return reject(L"Укажите полный путь к папке на локальном диске, например C:\\Apps\\FLURUX.");
    if (GetDriveTypeW(folder.root_path().c_str()) != DRIVE_FIXED)
        return reject(L"Диск недоступен или не подходит для установки. Выберите локальный несъёмный диск.");
    fs::path current = folder.root_path();
    for (const auto& part : folder.relative_path()) {
        const auto name = part.native();
        if (name.empty() || name.back() == L'.' || name.back() == L' ' ||
            std::any_of(name.begin(), name.end(), [](wchar_t c){return c < 32;}))
            return reject(L"Проверьте имена папок. Уберите управляющие символы, точки и пробелы в конце имени.");
        wchar_t device[256]{};
        if (QueryDosDeviceW(part.stem().c_str(), device, ARRAYSIZE(device)))
            return reject(L"Имя папки зарезервировано Windows. Выберите другое имя.");
        current /= part;
        DWORD attr = GetFileAttributesW(current.c_str());
        if (attr == INVALID_FILE_ATTRIBUTES) {
            auto error = GetLastError();
            if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND) return reject(inaccessible);
        } else if (attr & FILE_ATTRIBUTE_REPARSE_POINT) {
            return reject(linked);
        } else if (!(attr & FILE_ATTRIBUTE_DIRECTORY)) {
            return reject(L"На пути к папке уже есть файл с таким именем. Выберите другой путь.");
        }
    }
    std::error_code error;
    if (!fs::exists(folder, error)) return error ? reject(inaccessible) : true;
    if (fs::is_empty(folder, error)) return true;
    if (error) return reject(inaccessible);
    if (recover && known_flurux_desktop(folder)) return true;
    if (_wcsicmp(folder.c_str(), (known_folder(FOLDERID_ProgramFilesX64) / L"FLURUX").c_str()))
        return reject(occupied);
    // Uninstall leaves manually added engines and administrator profiles in place.
    for (const auto& item : fs::directory_iterator(folder)) {
        const auto name=item.path().filename().native();
        if (name!=L"Security" && name!=L"engines" && name!=L"AdminData") return reject(occupied);
        const auto attributes=GetFileAttributesW(item.path().c_str());
        if (attributes==INVALID_FILE_ATTRIBUTES) return reject(inaccessible);
        if (attributes&FILE_ATTRIBUTE_REPARSE_POINT) return reject(linked);
        if (!(attributes&FILE_ATTRIBUTE_DIRECTORY)) return reject(occupied);
    }
    return true;
}
