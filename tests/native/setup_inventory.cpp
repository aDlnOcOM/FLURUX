// cl /std:c++17 /EHsc /W4 /DUNICODE /D_UNICODE setup_inventory.cpp bcrypt.lib
// Read-only. Pass the setup EXE, app root, system FLURUX root and expected mismatch count.
#define WIN32_LEAN_AND_MEAN
#include "../../packaging/setup_inventory.h"
#include <cstdio>
#include <string>

int wmain(int argc, wchar_t** argv) {
    if (argc != 5) return 2;
    const auto module = LoadLibraryExW(argv[1], nullptr, LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE |
                                                       LOAD_LIBRARY_AS_IMAGE_RESOURCE);
    if (!module) return 3;
    int status = 1;
    try {
        const auto result = inventory::inspect(module, argv[2], argv[3]);
        std::wprintf(L"Checked %lu, mismatched %lu\n", result.checked, result.different);
        if (result.checked && result.different == std::stoul(argv[4]) &&
            result.first.empty() == (result.different == 0)) status = 0;
    } catch (const std::exception& error) {
        std::fprintf(stderr, "%s\n", error.what());
    }
    FreeLibrary(module);
    return status;
}
