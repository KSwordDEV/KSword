#pragma once

#include "../../shared/evidence/ApiMemoryReadFields.h"

namespace apimon {

// Observe one read without opening another process or reading the user's data buffer.
// Calls remain inside the existing hook guard. The original process handle is borrowed.
class ApiMemoryReadObservation final {
public:
    ApiMemoryReadObservation(HANDLE process, std::uint64_t address, std::uint64_t buffer,
        std::uint64_t requestedBytes) noexcept : process_(process)
    {
        const DWORD saved = ::GetLastError();
        fields_.pointerBits = sizeof(void*) * 8;
        fields_.address = address;
        fields_.buffer = buffer;
        fields_.requestedBytes = requestedBytes;
        fields_.inputProcessHandle = reinterpret_cast<std::uintptr_t>(process);
        DWORD pid = 0;
        std::uint64_t creation = 0;
        if (ProcessIdentity(::GetCurrentProcess(), pid, creation)) {
            fields_.actorCreationFileTime = creation;
            fields_.flags |= Ksword::Evidence::ApiMemoryReadActorIdentity;
        }
        if (ProcessIdentity(process_, pid, creation)) {
            fields_.targetPid = pid;
            fields_.targetCreationFileTime = creation;
            fields_.flags |= Ksword::Evidence::ApiMemoryReadTargetIdentity;
        }
        ::SetLastError(saved);
    }

    void MarkEntry() noexcept { fields_.enterQpc = ReadQpc(); }
    void MarkReturn() noexcept { fields_.returnQpc = ReadQpc(); }

    // Failed APIs leave their output count untrusted, even if a stale value is readable.
    // Null, inaccessible and contradictory successful outputs stay explicitly unknown.
    void Complete(bool success, const SIZE_T* completed) noexcept
    {
        using namespace Ksword::Evidence;
        const DWORD saved = ::GetLastError();
        fields_.completedBytes = 0;
        fields_.flags &= ~static_cast<std::uint64_t>(ApiMemoryReadTargetStable);
        SIZE_T value = 0;
        if (!success) fields_.lengthState = ApiMemoryReadLengthState::CallFailed;
        else if (!completed) fields_.lengthState = ApiMemoryReadLengthState::NullOutput;
        else if (!ReadOutput(completed, value)) fields_.lengthState = ApiMemoryReadLengthState::UnreadableOutput;
        else if (value > fields_.requestedBytes) fields_.lengthState = ApiMemoryReadLengthState::ExceedsRequest;
        else {
            fields_.completedBytes = value;
            fields_.lengthState = ApiMemoryReadLengthState::Known;
        }
        DWORD pid = 0;
        std::uint64_t creation = 0;
        if ((fields_.flags & ApiMemoryReadTargetIdentity) && ProcessIdentity(process_, pid, creation) &&
            pid == fields_.targetPid && creation == fields_.targetCreationFileTime) {
            fields_.flags |= ApiMemoryReadTargetStable;
        }
        ::SetLastError(saved);
    }

    const Ksword::Evidence::ApiMemoryReadFieldsV1& fields() const noexcept { return fields_; }

private:
    static bool ProcessIdentity(HANDLE process, DWORD& pid, std::uint64_t& creation) noexcept
    {
        FILETIME a{}, b{}, c{}, d{};
        const DWORD resolved = ::GetProcessId(process);
        if (!resolved || !::GetProcessTimes(process, &a, &b, &c, &d)) return false;
        const auto time = (static_cast<std::uint64_t>(a.dwHighDateTime) << 32) | a.dwLowDateTime;
        if (!time) return false;
        pid = resolved;
        creation = time;
        return true;
    }

    static std::uint64_t ReadQpc() noexcept
    {
        const DWORD saved = ::GetLastError();
        LARGE_INTEGER qpc{};
        const auto value = ::QueryPerformanceCounter(&qpc) && qpc.QuadPart > 0 ?
            static_cast<std::uint64_t>(qpc.QuadPart) : 0;
        ::SetLastError(saved);
        return value;
    }

    // ReadOutput：从原调用方的长度输出地址读取一个SIZE_T，成功时写入value并返回true。
    // 已有guard、未提交、不可访问或跨查询区间的字段保留未知，不更改页属性。
    // VirtualQuery之后的并发改页仍由SEH处理；本函数不保证原子快照。
    static bool ReadOutput(const SIZE_T* pointer, SIZE_T& value) noexcept
    {
        MEMORY_BASIC_INFORMATION region{}; // 原调用方长度输出所在的现有内存区间。
        if (!pointer || ::VirtualQuery(pointer, &region, sizeof(region)) != sizeof(region) ||
            region.State != MEM_COMMIT || (region.Protect & (PAGE_GUARD | PAGE_NOACCESS))) {
            return false;
        }

        // 在解引用前检查整个SIZE_T均位于同一区间，避免额外触碰相邻guard页。
        const auto address = reinterpret_cast<std::uintptr_t>(pointer); // 本次唯一待读字段地址。
        const auto regionBase = reinterpret_cast<std::uintptr_t>(region.BaseAddress); // 查询区间起点。
        if (region.RegionSize < sizeof(SIZE_T) || address < regionBase ||
            address - regionBase > region.RegionSize - sizeof(SIZE_T)) {
            return false;
        }
        __try {
            value = *pointer;
            return true;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            return false;
        }
    }

    HANDLE process_ = nullptr;
    Ksword::Evidence::ApiMemoryReadFieldsV1 fields_{};
};
} // namespace apimon
