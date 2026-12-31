#pragma once

#include "../../shared/ApiMonitorCallStack.h"
#include "ApiCallerObservation.h"

namespace apimon
{
    inline thread_local ks::winapi_monitor::CallStackSnapshot g_currentHookStack{}; // 每线程一份固定地址快照，不随断点复制。

    // Called only after the re-entry guard is set. CaptureStackBackTrace may
    // include internal hook frames; consumers must not call them the caller.
    inline void CaptureHookCallStack() noexcept
    {
        namespace monitor = ks::winapi_monitor;
        g_currentHookStack = {};
        g_currentHookStack.flags = monitor::kStackCaptureAttempted;
        const DWORD lastError = ::GetLastError(); // 栈采集不得改变被监控API调用方的LastError。
        void* addresses[monitor::kCallStackCaptureFrameLimit + 1]{}; // 多取一帧只用于识别预算截断。
        USHORT count = 0; // 采集器实际返回数，不执行模块或PDB符号解析。
        bool failed = false; // SEH失败与正常到达预算分别报告。
        __try {
            count = ::CaptureStackBackTrace(0, static_cast<DWORD>(std::size(addresses)), addresses, nullptr);
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            failed = true;
        }
        if (failed || !count) {
            g_currentHookStack.flags |= monitor::kStackCaptureFailed;
        } else {
            g_currentHookStack.flags |= monitor::kStackCaptureBudgetKnown;
            if (count > monitor::kCallStackCaptureFrameLimit) {
                g_currentHookStack.flags |= monitor::kStackCaptureTruncated;
            }
            const auto stored = count > monitor::kCallStackCaptureFrameLimit
                ? static_cast<USHORT>(monitor::kCallStackCaptureFrameLimit) : count; // 有界前缀，不写第33帧。
            for (USHORT index = 0; index < stored; ++index) {
                g_currentHookStack.frames[index] =
                    static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(addresses[index]));
            }
            g_currentHookStack.count = stored;
        }
        ::SetLastError(lastError);
    }
    // 关闭采栈或退出当前Hook时清除状态，后续调用不能复用上一次地址或完整性标志。
    inline void ClearHookCallStack() noexcept
    {
        g_currentHookStack = {};
        g_currentHookCaller = {}; // 原guard退出即清退，别的API不能继承上一调用点。
    }
    // 发包时只复制固定快照到原包尾部；输出原包，返回值由协议写入器内部处理。
    inline void StoreHookCallStack(ks::winapi_monitor::ApiMonitorEventPacket& packet,
        bool legacyOnly = false) noexcept
    {
        if (legacyOnly)
        {
            // APC1占据KST2后半段；保留独立KST1前8帧，不让短摘要触发KST2覆盖创建身份。
            namespace monitor = ks::winapi_monitor;
            if (!monitor::ValidCallStackSnapshot(g_currentHookStack)) return;
            monitor::CallStackTrailer trailer;
            trailer.count = g_currentHookStack.count < monitor::kCallStackFrameLimit
                ? g_currentHookStack.count : static_cast<std::uint16_t>(monitor::kCallStackFrameLimit);
            for (std::size_t index = 0; index < trailer.count; ++index)
                trailer.frames[index] = g_currentHookStack.frames[index];
            (void)monitor::WriteCallStackTrailer(packet, trailer);
            return; // KST1不声明完整深度或已知预算，读侧继续原旧格式语义。
        }
        (void)ks::winapi_monitor::WriteCallStackSnapshot(packet, g_currentHookStack);
        (void)Ksword::Evidence::StoreApiCallerSnapshot(packet, g_currentHookCaller);
    }
}
