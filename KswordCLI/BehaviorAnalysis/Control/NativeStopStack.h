#pragma once

#include "NativeDebugOwner.h"
#include "../../../shared/evidence/ApiStackNames.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

namespace ks::cli::behavior_analysis::control {

// 一个owner只拥有一个本地DbgHelp会话；释放顺序必须早于借用的进程强句柄关闭。
class NativeStopStackSession final {
public:
    NativeStopStackSession();
    ~NativeStopStackSession();
    NativeStopStackSession(const NativeStopStackSession&) = delete;
    NativeStopStackSession& operator=(const NativeStopStackSession&) = delete;

    // 输入事件内已冻结的CONTEXT和已核对强句柄；不Suspend/Resume、不GetThreadContext。
    std::shared_ptr<const NativeStopStack> Capture(HANDLE process, HANDLE thread,
        const CONTEXT& context, const NativeFrozenThread& identity, const NativeEventKey& event);
    // 只解析已采地址，不展开或挂起；调用方在同一采集所有者中长期保存本会话和强句柄。
    Ksword::Evidence::ApiStackNamesPtr ResolveApiAddresses(HANDLE process,
        const ks::winapi_monitor::ApiMonitorEventPacket& packet, std::uint64_t creation);
    void Reset(); // loader变动及owner清退时清空会话、模块和名称缓存。

private:
    class Impl;
    std::unique_ptr<Impl> impl_; // 隐藏DbgHelp/模块缓存，控制头不扩散Windows类型。
};

} // namespace ks::cli::behavior_analysis::control
