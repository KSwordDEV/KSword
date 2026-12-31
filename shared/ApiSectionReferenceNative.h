#pragma once

#include "ApiSectionReferenceProtocol.h"
#include <winternl.h>
#include <cstring>
#include <new>
#include <vector>

namespace ks::winapi_monitor {

// 源端与转交端共用真实类型查询；不改已Freeze的本地registry及其比较实现。
struct SectionReferenceTypeResult {
    DWORD section = 0; // 0 Unknown / 1 Section / 2 NotSection
    bool attempted = false;
    LONG ntStatus = 0;
    DWORD error = ERROR_SUCCESS, returnedBytes = 0, bufferBytes = 0;
};

inline SectionReferenceTypeResult QuerySectionReferenceType(HANDLE pin) noexcept
{
    SectionReferenceTypeResult result;
    const auto saved = GetLastError();
    try {
        using Query = NTSTATUS(NTAPI*)(HANDLE, OBJECT_INFORMATION_CLASS, PVOID, ULONG, PULONG);
        SetLastError(ERROR_SUCCESS);
        const auto module = GetModuleHandleW(L"ntdll.dll");
        const auto moduleError = GetLastError();
        SetLastError(ERROR_SUCCESS);
        const auto query = module ? reinterpret_cast<Query>(GetProcAddress(module, "NtQueryObject")) : nullptr;
        if (!query) {
            result.error = module ? GetLastError() : moduleError; // 两级解析错误保留实际原值，不补造。
        } else {
            std::vector<unsigned char> buffer(sizeof(PUBLIC_OBJECT_TYPE_INFORMATION));
            for (;;) {
                result.bufferBytes = static_cast<DWORD>(buffer.size());
                result.returnedBytes = 0;
                result.attempted = true;
                result.ntStatus = query(pin, ObjectTypeInformation, buffer.data(), result.bufferBytes,
                    &result.returnedBytes);
                if (result.ntStatus >= 0) {
                    PUBLIC_OBJECT_TYPE_INFORMATION info{};
                    if (result.returnedBytes < sizeof(info) || result.returnedBytes > buffer.size()) {
                        result.error = ERROR_INVALID_DATA;
                        break;
                    }
                    std::memcpy(&info, buffer.data(), sizeof(info));
                    const auto begin = reinterpret_cast<std::uintptr_t>(buffer.data());
                    const auto name = reinterpret_cast<std::uintptr_t>(info.TypeName.Buffer);
                    if ((info.TypeName.Length % sizeof(wchar_t)) || info.TypeName.Length > info.TypeName.MaximumLength ||
                        name < begin || name - begin > result.returnedBytes ||
                        info.TypeName.Length > result.returnedBytes - (name - begin) ||
                        name % alignof(wchar_t)) {
                        result.error = ERROR_INVALID_DATA;
                        break;
                    }
                    constexpr wchar_t section[] = L"Section";
                    result.section = info.TypeName.Length == sizeof(section) - sizeof(wchar_t) &&
                        !std::memcmp(info.TypeName.Buffer, section, sizeof(section) - sizeof(wchar_t)) ? 1 : 2;
                    break;
                }
                // 只按内核实际要求扩容；非长度状态或无进展都保留原NTSTATUS为Unknown。
                if ((static_cast<ULONG>(result.ntStatus) != 0xc0000004u &&
                    static_cast<ULONG>(result.ntStatus) != 0xc0000023u &&
                    static_cast<ULONG>(result.ntStatus) != 0x80000005u) ||
                    result.returnedBytes <= buffer.size()) break;
                buffer.resize(result.returnedBytes);
            }
        }
    } catch (const std::bad_alloc&) {
        result.error = ERROR_NOT_ENOUGH_MEMORY;
    } catch (...) {
        result.error = ERROR_INVALID_DATA;
    }
    SetLastError(saved);
    return result;
}

inline std::uint64_t SectionReferenceProcessCreation(HANDLE process) noexcept
{
    FILETIME creation{}, exit{}, kernel{}, user{};
    if (!GetProcessTimes(process, &creation, &exit, &kernel, &user)) return 0;
    return (std::uint64_t(creation.dwHighDateTime) << 32) | creation.dwLowDateTime;
}

inline void CopySectionReferenceType(const SectionReferenceTypeResult& type,
    SectionReferenceResponse& response) noexcept
{
    response.typeNtStatus = type.ntStatus;
    response.typeError = type.error;
    response.typeReturnedBytes = type.returnedBytes;
    response.typeBufferBytes = type.bufferBytes;
    response.typeAttempted = type.attempted ? 1 : 0;
    response.sectionType = type.section;
}

// 所有源端入口恢复调用方LastError；原wrapper继续独立保存/恢复WSA快照。
struct SectionReferenceLastError final {
    DWORD value = GetLastError();
    ~SectionReferenceLastError() { SetLastError(value); }
};

} // namespace ks::winapi_monitor
