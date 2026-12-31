#pragma once
#include <Windows.h>
#include <bcrypt.h>
#include <array>
#include <cstdint>
#include <string>
#pragma comment(lib, "bcrypt.lib")

namespace ks::winapi_monitor {
// Separate handoff payload: the 320-character API summary never carries a truncated path.
struct WindowHookModule {
    DWORD size = sizeof(WindowHookModule), hookId = 0, rva = 0, machine = 0;
    std::uint64_t sourceModule = 0, sourceProcedure = 0;
    std::uint64_t volume = 0, fileIndex = 0, fileBytes = 0, lastWrite = 0;
    char sha256[65]{};
    wchar_t path[32768]{};
};
inline bool WindowHookFileIdentity(HANDLE file, const WindowHookModule& module) noexcept
{
    BY_HANDLE_FILE_INFORMATION info{};
    return GetFileInformationByHandle(file, &info) && info.dwVolumeSerialNumber == module.volume &&
        ((std::uint64_t(info.nFileIndexHigh) << 32) | info.nFileIndexLow) == module.fileIndex &&
        ((std::uint64_t(info.nFileSizeHigh) << 32) | info.nFileSizeLow) == module.fileBytes &&
        ((std::uint64_t(info.ftLastWriteTime.dwHighDateTime) << 32) | info.ftLastWriteTime.dwLowDateTime) == module.lastWrite;
}
inline DWORD HashWindowHookFile(HANDLE file, char (&text)[65]) noexcept
{
    LARGE_INTEGER length{}, origin{};
    if (GetFileType(file) != FILE_TYPE_DISK || !GetFileSizeEx(file, &length) || length.QuadPart <= 0 ||
        !SetFilePointerEx(file, origin, nullptr, FILE_BEGIN)) return ERROR_FILE_INVALID;
    BCRYPT_HASH_HANDLE hash = nullptr;
    if (BCryptCreateHash(BCRYPT_SHA256_ALG_HANDLE, &hash, nullptr, 0, nullptr, 0, 0) < 0) return ERROR_GEN_FAILURE;
    std::array<unsigned char, 16384> bytes{};
    auto remaining = static_cast<std::uint64_t>(length.QuadPart);
    DWORD error = ERROR_SUCCESS;
    while (remaining) {
        const auto wanted = static_cast<DWORD>(remaining < bytes.size() ? remaining : bytes.size());
        DWORD read = 0;
        if (!ReadFile(file, bytes.data(), wanted, &read, nullptr)) { error = GetLastError(); break; }
        if (read != wanted) { error = ERROR_HANDLE_EOF; break; }
        if (BCryptHashData(hash, bytes.data(), read, 0) < 0) { error = ERROR_GEN_FAILURE; break; }
        remaining -= read;
    }
    std::array<unsigned char, 32> digest{};
    if (!error && BCryptFinishHash(hash, digest.data(), static_cast<ULONG>(digest.size()), 0) < 0) error = ERROR_GEN_FAILURE;
    BCryptDestroyHash(hash);
    if (error) return error;
    constexpr char hex[] = "0123456789abcdef";
    for (std::size_t i = 0; i != digest.size(); ++i) { text[i*2] = hex[digest[i] >> 4]; text[i*2+1] = hex[digest[i] & 15]; }
    text[64] = 0;
    return ERROR_SUCCESS;
}
} // namespace ks::winapi_monitor
