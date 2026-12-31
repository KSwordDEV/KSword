#pragma once

#include "../../shared/evidence/ApiInjectionFields.h"

namespace apimon
{
    // 旧版 NtCreateThread 没有独立 start routine；仅从本 ABI 的 CONTROL 请求安全读取初始 IP。
    // context 是借用的原输入；不可读、异构或缺 CONTROL 时返回未知零值，不修改原结构。
    inline std::uintptr_t ReadLegacyThreadInitialIp(const CONTEXT* context) noexcept
    {
        if (!context) return 0;
        __try
        {
            const DWORD flags = context->ContextFlags; // 原请求的架构和寄存器分组。
            if ((flags & 0x00ff0000u) != (CONTEXT_CONTROL & 0x00ff0000u) ||
                (flags & CONTEXT_CONTROL) != CONTEXT_CONTROL)
            {
                return 0;
            }
#if defined(_M_X64)
            return static_cast<std::uintptr_t>(context->Rip); // 请求初始 IP，不证明实际取指。
#else
            return static_cast<std::uintptr_t>(context->Eip); // x86 仍读取自己的 CONTEXT ABI。
#endif
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            return 0; // 让原 API 按原参数处理无效输入，不在采集器中制造异常。
        }
    }

    // ApiInjectionObservation：所有方法在 ScopedHookGuard 内执行，仅查询调用方原句柄。
    // 不另开目标句柄，不替换原参数，不改变既有 AAIP1 字段和操作语义。
    class ApiInjectionObservation
    {
    public:
        // operation 为写入/创建线程；process 为原进程句柄；address/requestedBytes 为原请求。
        ApiInjectionObservation(Ksword::Evidence::ApiInjectionOperation operation,
            HANDLE process, std::uint64_t address, std::uint64_t requestedBytes) noexcept;
        void MarkEntry() noexcept; // 记录原调用前的 QPC，保留 LastError。
        void MarkReturn() noexcept; // 记录原调用返回的 QPC，保留 LastError。
        // success 为原调用成功判定；仅成功后安全读取实际长度，并在原句柄上观察最多12字节写后前缀。
        void CompleteWrite(bool success, const SIZE_T* completedBytes) noexcept;
        // success 为原调用成功判定；thread 为原返回句柄，仅读取线程身份。
        void CompleteThread(bool success, HANDLE thread) noexcept;
        // success 为 NT 原调用成功判定；thread 为返回句柄地址，仅成功后安全解引用。
        void CompleteThreadOutput(bool success, const HANDLE* thread) noexcept;
        // fields：提供当前调用的只读 AAIP1 字段，不转移任何资源所有权。
        const Ksword::Evidence::ApiInjectionFieldsV1& fields() const noexcept
        {
            return fields_;
        }

    private:
        void RecheckTarget() noexcept; // 原调用返回后核对目标进程创建代次。
        HANDLE process_ = nullptr; // 借用的原输入进程句柄。
        Ksword::Evidence::ApiInjectionFieldsV1 fields_{}; // 当前调用的身份、范围与计时结果。
    };
}
