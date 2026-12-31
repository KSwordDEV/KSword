#pragma once

#include "ApiThreadTargetObservation.h"
#include "../../shared/evidence/ApiThreadSuspendFields.h"

namespace apimon {
namespace thread_suspend_detail {
// 仅在原NT挂起调用成功后读取可选ULONG，已知guard/不可访问或跨查询区间时留未知。
// 查询后并发改页仍由SEH收口，不声称原子快照，也不消费查询时已有的guard。
inline bool ReadPreviousCountSafely(const ULONG* pointer, ULONG* value) noexcept
{
    MEMORY_BASIC_INFORMATION region{}; // 原调用方输出缓冲的现有页属性，不读取缓冲内容。
    if (!pointer || ::VirtualQuery(pointer, &region, sizeof(region)) != sizeof(region) ||
        region.State != MEM_COMMIT || (region.Protect & (PAGE_GUARD | PAGE_NOACCESS))) {
        return false;
    }
    const auto address = reinterpret_cast<std::uintptr_t>(pointer); // 唯一待读ULONG地址。
    const auto regionBase = reinterpret_cast<std::uintptr_t>(region.BaseAddress); // 查询区间起点。
    if (region.RegionSize < sizeof(ULONG) || address < regionBase ||
        address - regionBase > region.RegionSize - sizeof(ULONG)) {
        return false;
    }
    __try {
        *value = *pointer;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}
}

// 本观察器只借用原句柄；不会挂起、恢复、打开目标或创建后代会话。
class ApiThreadSuspendObservation final {
public:
    // Win32没有输出指针，使用默认null；NT传入原可选输出地址。
    explicit ApiThreadSuspendObservation(HANDLE thread, const ULONG* previous = nullptr) noexcept
        : identity_(thread), previous_(previous)
    {
        fields_.pointerBits = sizeof(void*) * 8;
        fields_.inputPreviousCountAddress = reinterpret_cast<std::uintptr_t>(previous);
        CopyIdentity();
    }
    // 两个时点围住原trampoline，目标身份查询不计入原调用耗时。
    void MarkEntry() noexcept { identity_.MarkEntry(); CopyIdentity(); }
    void MarkReturn() noexcept { identity_.MarkReturn(); CopyIdentity(); }

    // Win32旧计数直接来自原DWORD返回，成功零值不能丢弃。
    void CompleteWin32(DWORD result) noexcept
    {
        const DWORD savedError = ::GetLastError();
        fields_.previousSuspendCount = result != MAXDWORD ? result : 0;
        fields_.outputState = result != MAXDWORD ? Ksword::Evidence::ApiThreadSuspendOutputState::Known :
            Ksword::Evidence::ApiThreadSuspendOutputState::CallFailed;
        identity_.Complete();
        CopyIdentity();
        ::SetLastError(savedError);
    }
    // 原NT失败时不碰旧缓冲；成功时区分null、不可读和已知计数。
    void CompleteNative(bool success) noexcept
    {
        using S = Ksword::Evidence::ApiThreadSuspendOutputState;
        const DWORD savedError = ::GetLastError();
        fields_.previousSuspendCount = 0;
        if (!success) fields_.outputState = S::CallFailed;
        else if (!previous_) fields_.outputState = S::NullOutput;
        else {
            ULONG count = 0;
            if (thread_suspend_detail::ReadPreviousCountSafely(previous_, &count)) {
                fields_.previousSuspendCount = count;
                fields_.outputState = S::Known;
            } else fields_.outputState = S::UnreadableOutput;
        }
        identity_.Complete();
        CopyIdentity();
        ::SetLastError(savedError);
    }
    const Ksword::Evidence::ApiThreadSuspendFieldsV1& fields() const noexcept { return fields_; }

private:
    // 通用Stable是bit4；AATS1 Stable是bit3，显式转换各有效位。
    void CopyIdentity() noexcept
    {
        using namespace Ksword::Evidence;
        const auto& source = identity_.fields();
        if (source.flags & ThreadTargetActor) {
            fields_.flags |= ApiThreadSuspendActorIdentity;
            fields_.actorCreationFileTime = source.actorCreationFileTime;
        }
        if (source.flags & ThreadTargetProcess) {
            fields_.flags |= ApiThreadSuspendTargetIdentity;
            fields_.targetPid = source.targetPid;
            fields_.targetCreationFileTime = source.targetCreationFileTime;
        }
        if (source.flags & ThreadTargetThread) {
            fields_.flags |= ApiThreadSuspendThreadIdentity;
            fields_.targetTid = source.targetTid;
            fields_.targetThreadCreationFileTime = source.targetThreadCreationFileTime;
        }
        if (source.flags & ThreadTargetStable) fields_.flags |= ApiThreadSuspendTargetStable;
        fields_.inputThreadHandle = source.inputThreadHandle;
        fields_.enterQpc = source.enterQpc;
        fields_.returnQpc = source.returnQpc;
    }
    ApiThreadTargetObservation identity_;
    const ULONG* previous_ = nullptr;
    Ksword::Evidence::ApiThreadSuspendFieldsV1 fields_{};
};
} // namespace apimon
