#pragma once

#include "StopLedger.h"

#include <array>
#include <memory>

namespace ks::cli::behavior_analysis::control {

// 固定四项实际进程策略；顺序同时供查询、格式化和严格解码使用，不代表保护覆盖率。
enum class NativeMitigationQueryState { NotCollected, Succeeded, Failed, Unsupported, ApiUnavailable };

// 每个读窗口使用真实UTC FILETIME和可空QPC；UTC可被系统校时，不用于跨来源排序。
struct NativeMitigationTime {
    std::uint64_t fileTime = 0; // 实际GetSystemTimeAsFileTime返回值。
    std::optional<std::uint64_t> qpc; // 时钟失败保持空，不使用事件时间替代。
};

// 原句柄的实际身份读回；失败时保留已读PID及原Win32错误，不补齐创建时间。
struct NativeMitigationIdentityRead {
    bool attempted = false; // 是否真的调用身份API，区别未采与失败返回。
    bool succeeded = false; // 两个身份API是否均成功。
    std::uint32_t pid = 0; // GetProcessId实际返回。
    std::uint64_t creationFileTime = 0; // GetProcessTimes实际返回。
    std::uint32_t win32Error = 0; // 紧接失败API取得的原错误，成功为0。
};

// 单次API返回；失败没有flags/permanent，未调用没有apiResult及调用时间。
struct NativeMitigationQuery {
    NativeMitigationQueryState state = NativeMitigationQueryState::NotCollected;
    std::optional<std::int32_t> apiReturn; // 实际BOOL整数返回，未调用为空；不把任意非零规范成1。
    std::optional<bool> apiResult; // 原BOOL按成功/失败保存，未调用保持空。
    std::optional<std::uint32_t> win32Error; // 失败API或动态解析的原错误。
    std::optional<std::uint32_t> flags; // 实际返回DWORD，不以PE标志替代。
    std::optional<bool> permanent; // 仅DEP成功返回的Permanent字段。
    std::optional<NativeMitigationTime> started, finished; // 该项真实调用时间窗。
};

// 原owner初次强绑定快照；后续事件仅共享它，不能解释成事件时策略始终未变。
struct NativeProcessMitigationSnapshot {
    OwnerIdentity owner; // 冻结原sample/session/epoch/backend，strict核对外层来源。
    std::string processInstanceId; // 原owner准入实例键，不由PID生成新身份。
    std::uint32_t pid = 0; // 调用方已准入的预期PID。
    std::uint64_t creationFileTime = 0; // 调用方已准入的预期创建时间。
    NativeMitigationTime started, finished; // 包含前后身份核验的真实窗口。
    std::optional<std::uint64_t> qpcFrequency; // 实际频率读取失败时为空。
    NativeMitigationIdentityRead before, after; // 同一借用句柄的两次身份读回。
    std::array<NativeMitigationQuery, 4> policies; // DEP/ASLR/CFG/用户影子栈原查询。
};

// 输入原owner已有进程句柄及强身份，输出只读快照；不打开进程、不改策略、不创建任务。
// 调用方在首次绑定时调用一次；分配失败由owner保留未采，不能中断原异常分析。
NativeProcessMitigationSnapshot QueryNativeProcessMitigations(std::uintptr_t processHandle,
    const OwnerIdentity& owner, std::string_view processInstanceId,
    std::uint32_t pid, std::uint64_t creationFileTime);

// 纯值身份资格；只说明这次句柄核对成功，绝不认证外来归档生产者。
bool NativeMitigationIdentityVerified(const NativeProcessMitigationSnapshot& snapshot) noexcept;

} // namespace ks::cli::behavior_analysis::control
