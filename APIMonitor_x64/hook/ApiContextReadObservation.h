#pragma once

#include "ApiThreadTargetObservation.h"
#include "../../shared/evidence/ApiContextReadFields.h"
#include <cstddef>
#include <limits>

namespace apimon {

namespace context_read_detail {

// ReadContextFlagsSafely：只读当前 wrapper ABI 的 ContextFlags，异常时保留未知。
// 查询时已有的guard不由观察器消费；查询后的并发改页仍由SEH收口，不声称原子快照。
// 参数 context 为原 CONTEXT 地址；参数 value 接收安全读到的 DWORD；返回是否读取成功。
inline bool ReadContextFlagsSafely(const CONTEXT* context, DWORD* value) noexcept
{
    const auto address = reinterpret_cast<std::uintptr_t>(context); // 原缓冲地址，不构造目标句柄。
    constexpr auto offset = offsetof(CONTEXT, ContextFlags); // 当前wrapper ABI的唯一待读字段偏移。
    if (!context || address > (std::numeric_limits<std::uintptr_t>::max)() - offset) {
        return false;
    }
    const auto flagsAddress = address + offset; // 已排除偏移溢出的原字段地址。
    MEMORY_BASIC_INFORMATION region{}; // 当前调用方缓冲的既有内存属性，不触碰缓冲内容。
    if (::VirtualQuery(reinterpret_cast<const void*>(flagsAddress), &region, sizeof(region)) != sizeof(region) ||
        region.State != MEM_COMMIT || (region.Protect & (PAGE_GUARD | PAGE_NOACCESS))) {
        return false;
    }

    // 字段跨查询区间时保守留未知，避免预读另一页并消耗其guard或触发额外异常。
    const auto regionBase = reinterpret_cast<std::uintptr_t>(region.BaseAddress); // 查询区间起点。
    if (region.RegionSize < sizeof(DWORD) || flagsAddress < regionBase ||
        flagsAddress - regionBase > region.RegionSize - sizeof(DWORD)) {
        return false;
    }
    __try {
        *value = context->ContextFlags;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

} // namespace context_read_detail

// ApiContextReadObservation：观察一次 GetThreadContext 调用，不解释寄存器或执行。
class ApiContextReadObservation final {
public:
    // 参数 thread/context 均借用原调用输入；构造时安全冻结请求 flags 和目标身份。
    ApiContextReadObservation(HANDLE thread, const CONTEXT* context) noexcept
        : identity_(thread), context_(context)
    {
        const DWORD savedError = ::GetLastError(); // 保存观察前的 Win32 错误状态。
        fields_.pointerBits = static_cast<std::uint64_t>(sizeof(void*) * 8);
        fields_.inputContextAddress = reinterpret_cast<std::uintptr_t>(context);

        DWORD requestedFlags = 0; // 接收安全读取到的调用前请求 flags。
        if (context && context_read_detail::ReadContextFlagsSafely(context, &requestedFlags)) {
            fields_.requestedFlags = requestedFlags;
            fields_.flags |= Ksword::Evidence::ApiContextReadRequestFlagsKnown;
        }

        CopyIdentity(); // 显式映射通用身份位，AACQ1 不复用其位编号。
        ::SetLastError(savedError);
    }

    // MarkEntry：代理通用身份观察器的调用前 QPC 标记。
    void MarkEntry() noexcept
    {
        identity_.MarkEntry();
        CopyIdentity();
    }

    // MarkReturn：代理通用身份观察器的调用返回 QPC 标记。
    void MarkReturn() noexcept
    {
        identity_.MarkReturn();
        CopyIdentity();
    }

    // Complete：失败不读输出；成功仅安全读 ContextFlags，随后复核强身份。
    void Complete(bool success) noexcept
    {
        const DWORD savedError = ::GetLastError(); // 保存原 API 返回后的 LastError。
        fields_.outputFlags = 0;

        if (!success) {
            fields_.outputState = Ksword::Evidence::ApiContextReadOutputState::CallFailed;
        } else if (!context_) {
            fields_.outputState = Ksword::Evidence::ApiContextReadOutputState::NullOutput;
        } else {
            DWORD returnedFlags = 0; // 接收成功原调用后安全读到的返回 flags。
            if (context_read_detail::ReadContextFlagsSafely(context_, &returnedFlags)) {
                fields_.outputFlags = returnedFlags;
                fields_.outputState = Ksword::Evidence::ApiContextReadOutputState::Known;
            } else {
                fields_.outputState = Ksword::Evidence::ApiContextReadOutputState::UnreadableOutput;
            }
        }

        identity_.Complete(); // 复核调用前冻结的同一线程/进程代次。
        CopyIdentity();
        ::SetLastError(savedError);
    }

    // fields：返回本次 AACQ1 观察字段的只读引用。
    const Ksword::Evidence::ApiContextReadFieldsV1& fields() const noexcept
    {
        return fields_;
    }

private:
    // CopyIdentity：把原通用采集器结果映射到 AACQ1 专属有效位和字段。
    void CopyIdentity() noexcept
    {
        using namespace Ksword::Evidence;
        const auto& source = identity_.fields(); // 通用采集器中的原线程身份及时点。

        if (source.flags & ThreadTargetActor) {
            fields_.flags |= ApiContextReadActorIdentity;
            fields_.actorCreationFileTime = source.actorCreationFileTime;
        }
        if (source.flags & ThreadTargetProcess) {
            fields_.flags |= ApiContextReadTargetIdentity;
            fields_.targetPid = source.targetPid;
            fields_.targetCreationFileTime = source.targetCreationFileTime;
        }
        if (source.flags & ThreadTargetThread) {
            fields_.flags |= ApiContextReadThreadIdentity;
            fields_.targetTid = source.targetTid;
            fields_.targetThreadCreationFileTime = source.targetThreadCreationFileTime;
        }
        if (source.flags & ThreadTargetStable) {
            fields_.flags |= ApiContextReadTargetStable;
        }

        fields_.inputThreadHandle = source.inputThreadHandle;
        fields_.enterQpc = source.enterQpc;
        fields_.returnQpc = source.returnQpc;
    }

    ApiThreadTargetObservation identity_; // 复用的强身份及 QPC 采集器。
    const CONTEXT* context_ = nullptr; // 借用原输出地址，仅在成功返回后安全读一个 DWORD。
    Ksword::Evidence::ApiContextReadFieldsV1 fields_{}; // AACQ1 本次只读观察字段。
};

} // namespace apimon
