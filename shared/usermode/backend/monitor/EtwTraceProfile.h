#pragma once

#include "../Win32.h"
#include <evntrace.h>
#include <evntcons.h>
#include <cstdint>
#include <string_view>

namespace ks::r3::monitor {

// 显式选择的来源模式；普通Provider默认不变，不隐式启用高频内核事件。
enum class EtwTraceProfile { Providers, KernelSyscallV1 };
inline constexpr std::string_view kKernelSyscallEtwProfile = "kernel-syscall-v1";
inline constexpr GUID kSystemPerfInfoGuid{0xce1dbfb4, 0x137e, 0x4da6, {0x87, 0xb0, 0x3f, 0x59, 0xaa, 0x10, 0x2c, 0xbc}};
inline constexpr GUID kSystemThreadGuid{0x3d6fa8d1, 0xfe05, 0x11d0, {0x9d, 0xda, 0x00, 0xc0, 0x4f, 0xd7, 0xba, 0x7c}};
inline constexpr GUID kSystemProcessGuid{0x3d6fa8d0, 0xfe05, 0x11d0, {0x9d, 0xda, 0x00, 0xc0, 0x4f, 0xd7, 0xba, 0x7c}};
inline constexpr ULONG kKernelSyscallEnableFlags =
    EVENT_TRACE_FLAG_SYSTEMCALL | EVENT_TRACE_FLAG_CSWITCH | EVENT_TRACE_FLAG_PROCESS | EVENT_TRACE_FLAG_THREAD;

// 只识别本profile必须完整保留的经典事件类别；版本/负载是否支持由独立strict decoder判断。
// 未知版本也要保留原文，不能在归属前按报头PID或显示规则删除。
inline bool IsKernelSyscallEventCategory(const GUID& provider, std::uint8_t opcode) noexcept
{
    if (IsEqualGUID(provider, kSystemPerfInfoGuid)) return opcode == 51 || opcode == 52;
    if (IsEqualGUID(provider, kSystemThreadGuid)) return opcode == 36 || (opcode >= 1 && opcode <= 4);
    return IsEqualGUID(provider, kSystemProcessGuid) && opcode >= 1 && opcode <= 4;
}

// 既有自有logger的启动属性；使用独立会话GUID，绝不接管/停止系统保留的NT Kernel Logger。
// 显式system profile选用原始QPC，保留系统事件精度与原时间域。
// 普通provider仍沿用原ClientContext=2；原QPC与接收QPC分别保存，不把到达顺序冒充来源时序。
inline void ApplyEtwTraceProfile(EVENT_TRACE_PROPERTIES& properties, EtwTraceProfile profile, const GUID& sessionGuid)
{
    if (profile != EtwTraceProfile::KernelSyscallV1) return;
    properties.Wnode.Guid = sessionGuid;
    properties.Wnode.ClientContext = 1;
    properties.LogFileMode |= EVENT_TRACE_SYSTEM_LOGGER_MODE;
    properties.EnableFlags = kKernelSyscallEnableFlags;
}

} // namespace ks::r3::monitor
