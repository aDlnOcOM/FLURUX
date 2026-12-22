#pragma once
#include "setup_inventory.h"

#ifdef FLURUX_PREVIOUS_STANDALONE
static bool previous_standalone(const fs::path& folder, BCRYPT_ALG_HANDLE alg) {
    return inventory::matches(folder / L"FLURUX.exe", alg, oldLauncherSize, oldLauncherDigest) &&
           inventory::matches(folder / L"FLURUX.Desktop.exe", alg, oldDesktopSize, oldDesktopDigest) &&
           inventory::matches(folder / L"FLURUX-files.bin", alg, oldInventorySize, oldInventoryDigest);
}
#endif

// Setup and the MSI validator accept the same pinned sets, never a mixture.
static bool known_flurux_desktop(const fs::path& folder) {
    std::set<fs::path> dirs;
    if (!inventory::ordinary_tree(folder, dirs)) return false;
#ifdef FLURUX_DEV_PAIR
    inventory::Algorithm alg;
    if (BCryptOpenAlgorithmProvider(&alg.value, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0) return false;
    const bool current = inventory::matches(folder / L"FLURUX.exe", alg.value, launcherSize, launcherDigest) &&
        inventory::matches(folder / L"FLURUX.Desktop.exe", alg.value, desktopSize, desktopDigest);
#ifdef FLURUX_PREVIOUS_STANDALONE
    if (!current && !previous_standalone(folder, alg.value)) return false;
#else
    if (!current) return false;
#endif
#else
    return false;
#endif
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

static bool valid_folder(const fs::path& folder, std::wstring& problem, bool recover = false,
                         bool* desktopFound = nullptr) {
    if (desktopFound) *desktopFound = false;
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
    if (recover && known_flurux_desktop(folder)) {
        if (desktopFound) *desktopFound = true;
        return true;
    }
    if (_wcsicmp(folder.c_str(), (known_folder(FOLDERID_ProgramFilesX64) / L"FLURUX Dev").c_str()))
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

// Cleanup can re-register files with MSI before removal. Never offer it on
// the strength of a shortcut, an unrelated file or an unreadable directory.
inline bool cleanup_available(const fs::path& folder) noexcept {
    try {
        bool desktop = false;
        std::wstring problem;
        if (!valid_folder(folder, problem, true, &desktop)) return false;
        if (desktop) return true;
#ifdef FLURUX_DEV_PAIR
        if (_wcsicmp(folder.c_str(), (known_folder(FOLDERID_ProgramFilesX64) / L"FLURUX Dev").c_str()))
            return false;
        const auto security = folder / L"Security";
        std::set<fs::path> checked;
        if (!inventory::ordinary_tree(security, checked)) return false;
        inventory::Algorithm alg;
        return BCryptOpenAlgorithmProvider(&alg.value, BCRYPT_SHA256_ALGORITHM, nullptr, 0) >= 0 &&
               inventory::matches(security / L"FluruxGuard.exe", alg.value, devGuardSize, devGuardDigest);
#else
        return false;
#endif
    } catch (...) {
        return false;
    }
}
