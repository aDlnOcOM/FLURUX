#pragma once
#include <windows.h>
#include <bcrypt.h>
#include <array>
#include <cstring>
#include <filesystem>
#include <set>
#include <stdexcept>
#include <string_view>

namespace inventory {
namespace fs = std::filesystem;

struct Result {
    DWORD checked = 0;
    DWORD different = 0;
    fs::path first;
};

struct Algorithm {
    BCRYPT_ALG_HANDLE value = nullptr;
    ~Algorithm() { if (value) BCryptCloseAlgorithmProvider(value, 0); }
};

inline bool matches(const fs::path& path, BCRYPT_ALG_HANDLE algorithm, ULONGLONG expectedSize,
                    const BYTE* digest) {
    struct Input {
        HANDLE value;
        ~Input() { if (value != INVALID_HANDLE_VALUE) CloseHandle(value); }
    } file{CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                       FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN, nullptr)};
    BY_HANDLE_FILE_INFORMATION info{};
    if (file.value == INVALID_HANDLE_VALUE || !GetFileInformationByHandle(file.value, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) ||
        ((ULONGLONG(info.nFileSizeHigh) << 32) | info.nFileSizeLow) != expectedSize) return false;
    struct Hash {
        BCRYPT_HASH_HANDLE value = nullptr;
        ~Hash() { if (value) BCryptDestroyHash(value); }
    } hash;
    if (BCryptCreateHash(algorithm, &hash.value, nullptr, 0, nullptr, 0, 0) < 0) return false;
    std::array<BYTE, 65536> data;
    DWORD read = 0;
    do {
        if (!ReadFile(file.value, data.data(), static_cast<DWORD>(data.size()), &read, nullptr))
            return false;
        if (read && BCryptHashData(hash.value, data.data(), read, 0) < 0) return false;
    } while (read);
    BYTE actual[32]{};
    return BCryptFinishHash(hash.value, actual, sizeof(actual), 0) >= 0 &&
           std::memcmp(actual, digest, sizeof(actual)) == 0;
}

// Inspect only local directories, including the ancestors of a custom installation.
inline bool ordinary_tree(const fs::path& folder, std::set<fs::path>& checked) {
    if (checked.count(folder)) return true;
    if (!folder.is_absolute() || GetDriveTypeW(folder.root_path().c_str()) != DRIVE_FIXED)
        return false;
    fs::path current = folder.root_path();
    for (const auto& part : folder.relative_path()) {
        current /= part;
        if (checked.count(current)) continue;
        const DWORD attr = GetFileAttributesW(current.c_str());
        if (attr == INVALID_FILE_ATTRIBUTES || !(attr & FILE_ATTRIBUTE_DIRECTORY) ||
            (attr & FILE_ATTRIBUTE_REPARSE_POINT)) return false;
        checked.insert(current);
    }
    return true;
}

// Resource 202 is written by security/build_msi.py before the temporary release pins disappear.
inline bool absent(const fs::path& path) {
    if (GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES) return false;
    const DWORD error = GetLastError();
    return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND;
}

inline Result inspect(HMODULE module, const fs::path& application, const fs::path& system,
                      bool removed = false) {
    const auto src = FindResourceW(module, MAKEINTRESOURCEW(202), RT_RCDATA);
    const auto loaded = src ? LoadResource(module, src) : nullptr;
    const auto bytes = loaded ? static_cast<const BYTE*>(LockResource(loaded)) : nullptr;
    const auto length = src ? SizeofResource(module, src) : 0;
    if (!bytes || length < sizeof(DWORD)) throw std::runtime_error("inventory");
    DWORD count = 0;
    std::memcpy(&count, bytes, sizeof(count));
    if (!count) throw std::runtime_error("empty inventory");
    Algorithm algorithm;
    if (BCryptOpenAlgorithmProvider(&algorithm.value, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0)
        throw std::runtime_error("SHA-256");
    Result result;
    std::set<fs::path> directories;
    const BYTE* cursor = bytes + sizeof(count);
    const BYTE* end = bytes + length;
    for (; result.checked < count; ++result.checked) {
        // Little-endian size, SHA-256, length and UTF-8 relative file name.
        ULONGLONG size = 0;
        WORD chars = 0;
        if (end - cursor < 42) throw std::runtime_error("truncated inventory");
        std::memcpy(&size, cursor, sizeof(size));
        const auto digest = cursor + sizeof(size);
        std::memcpy(&chars, digest + 32, sizeof(chars));
        cursor += 42;
        if (!chars || end - cursor < chars) throw std::runtime_error("truncated name");
        const std::string_view name(reinterpret_cast<const char*>(cursor), chars);
        cursor += chars;
        const auto relative = fs::u8path(name);
        if (name.find('\0') != name.npos || name.find(':') != name.npos ||
            relative.has_root_path() || !relative.has_filename()) throw std::runtime_error("name");
        for (const auto& part : relative)
            if (part == L".." || part == L".") throw std::runtime_error("name");
        const auto path = (*relative.begin() == L"Security" ? system : application) / relative;
        if (removed ? !absent(path) :
            (!ordinary_tree(path.parent_path(), directories) || !matches(path, algorithm.value, size, digest))) {
            if (!result.different) result.first = relative;
            ++result.different;
        }
    }
    if (cursor != end) throw std::runtime_error("extra inventory data");
    return result;
}
} // namespace inventory
