#include "NativeProcessMitigations.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

namespace ks::cli::behavior_analysis::control {
namespace {

// 输入Win32 FILETIME，返回无损100ns值；只转换实际读回，不生成采样时刻。
std::uint64_t Ticks(const FILETIME& time) noexcept
{
    return (std::uint64_t(time.dwHighDateTime) << 32) | time.dwLowDateTime;
}

// 输入本次实际频率，输出当前UTC/QPC；QPC失败不使策略查询失败。
NativeMitigationTime Now(const std::optional<std::uint64_t>& frequency) noexcept
{
    FILETIME utc{}; // 当前真实系统UTC，精度沿用系统API。
    GetSystemTimeAsFileTime(&utc);
    NativeMitigationTime result; // 当前读取端时间，与DEBUG_EVENT观测时间分开。
    result.fileTime = Ticks(utc);
    LARGE_INTEGER qpc{}; // 仅在实际成功且频率已知时保存。
    if (frequency && QueryPerformanceCounter(&qpc) && qpc.QuadPart > 0)
    {
        result.qpc = static_cast<std::uint64_t>(qpc.QuadPart);
    }
    return result;
}

// 输入同一原句柄，输出实际PID/创建时间及原错误；无OpenProcess或按PID重取对象。
NativeMitigationIdentityRead ReadIdentity(HANDLE process) noexcept
{
    NativeMitigationIdentityRead result; // 失败保留本次已取得的字段。
    result.attempted = true;
    result.pid = GetProcessId(process);
    if (!result.pid)
    {
        result.win32Error = GetLastError();
        return result;
    }
    FILETIME created{}, exited{}, kernel{}, user{}; // 仅created进入快照，其他为API必需输出。
    if (!GetProcessTimes(process, &created, &exited, &kernel, &user))
    {
        result.win32Error = GetLastError();
        return result;
    }
    result.creationFileTime = Ticks(created);
    result.succeeded = true;
    return result;
}

// 输入实际错误，输出受限分类；INVALID_PARAMETER不武断归为旧OS不支持。
NativeMitigationQueryState FailureState(DWORD error) noexcept
{
    return error == ERROR_NOT_SUPPORTED || error == ERROR_CALL_NOT_IMPLEMENTED
        ? NativeMitigationQueryState::Unsupported : NativeMitigationQueryState::Failed;
}

} // namespace

bool NativeMitigationIdentityVerified(const NativeProcessMitigationSnapshot& snapshot) noexcept
{
    // 前后实际强身份都必须等于原准入对象；不能以一次成功或散列充来源认证。
    const auto matches = [&](const NativeMitigationIdentityRead& read) {
        return read.attempted && read.succeeded && !read.win32Error && read.pid == snapshot.pid && read.pid &&
            read.creationFileTime == snapshot.creationFileTime && read.creationFileTime;
    };
    return matches(snapshot.before) && matches(snapshot.after);
}

NativeProcessMitigationSnapshot QueryNativeProcessMitigations(std::uintptr_t processHandle,
    const OwnerIdentity& owner, std::string_view processInstanceId,
    std::uint32_t pid, std::uint64_t creationFileTime)
{
    NativeProcessMitigationSnapshot result; // 唯一查询批次，调用方冻结后只共享const视图。
    result.owner = owner;
    result.processInstanceId = processInstanceId;
    result.pid = pid;
    result.creationFileTime = creationFileTime;
    LARGE_INTEGER frequency{}; // 不借用事件频率或默认硬件能力。
    if (QueryPerformanceFrequency(&frequency) && frequency.QuadPart > 0)
    {
        result.qpcFrequency = static_cast<std::uint64_t>(frequency.QuadPart);
    }
    result.started = Now(result.qpcFrequency);
    const auto process = reinterpret_cast<HANDLE>(processHandle); // 只借原owner句柄，不获得关闭权。
    result.before = ReadIdentity(process);
    if (result.before.succeeded && result.before.pid == pid && pid &&
        result.before.creationFileTime == creationFileTime && creationFileTime)
    {
        // 复用项目既有动态解析方式；旧系统无API时分别保留未调用及解析错误。
        using Query = BOOL(WINAPI*)(HANDLE, PROCESS_MITIGATION_POLICY, PVOID, SIZE_T);
        const auto module = GetModuleHandleW(L"kernel32.dll"); // 已加载系统模块，不新增加载依赖。
        const auto query = module ? reinterpret_cast<Query>(GetProcAddress(module, "GetProcessMitigationPolicy")) : nullptr;
        const auto resolveError = query ? ERROR_SUCCESS : GetLastError(); // 必须紧接解析失败读取。
        constexpr PROCESS_MITIGATION_POLICY kinds[] = {ProcessDEPPolicy, ProcessASLRPolicy,
            ProcessControlFlowGuardPolicy, ProcessUserShadowStackPolicy}; // 固定API枚举，不按OS版本猜结果。
        static_assert(sizeof(PROCESS_MITIGATION_ASLR_POLICY) == sizeof(DWORD));
        static_assert(sizeof(PROCESS_MITIGATION_CONTROL_FLOW_GUARD_POLICY) == sizeof(DWORD));
        static_assert(sizeof(PROCESS_MITIGATION_USER_SHADOW_STACK_POLICY) == sizeof(DWORD));
        for (std::size_t index = 0; index < result.policies.size(); ++index)
        {
            auto& observed = result.policies[index]; // 本项唯一原返回，不在读侧补采。
            if (!query)
            {
                observed.state = NativeMitigationQueryState::ApiUnavailable;
                observed.win32Error = resolveError;
                continue;
            }
            PROCESS_MITIGATION_DEP_POLICY dep{}; // DEP还含独立BOOLEAN Permanent，不能缩成DWORD。
            DWORD flags = 0; // 其余三种策略的公开ABI均为一个DWORD Flags。
            observed.started = Now(result.qpcFrequency);
            const auto ok = query(process, kinds[index], index == 0 ? static_cast<void*>(&dep) : &flags,
                index == 0 ? sizeof(dep) : sizeof(flags));
            const auto error = ok ? ERROR_SUCCESS : GetLastError(); // 不让取时间覆盖原查询错误。
            observed.finished = Now(result.qpcFrequency);
            observed.apiReturn = ok; // 原BOOL整数及其成功语义分别归档。
            observed.apiResult = ok != FALSE;
            observed.win32Error = error;
            observed.state = ok ? NativeMitigationQueryState::Succeeded : FailureState(error);
            if (ok)
            {
                observed.flags = index == 0 ? dep.Flags : flags;
                if (index == 0) observed.permanent = dep.Permanent != FALSE;
            }
        }
        result.after = ReadIdentity(process); // 后验失败仍保留原返回，但不授予有效配置值。
    }
    result.finished = Now(result.qpcFrequency);
    return result;
}

} // namespace ks::cli::behavior_analysis::control
