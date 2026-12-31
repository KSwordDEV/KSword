#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include "NativeDebugOwner.h"
#include <atomic>

namespace ks::cli::behavior_analysis::control {

// 从当前仍冻结的同一异常事件展开AMD64栈；调用者负责强句柄核验及保持事件未Continue。
// process/thread为借用句柄，context/identity/event为原事件快照；返回独立不可变地址栈。
// 256帧/目标RPM 256KiB/50ms协作检查；不阻塞等待DbgHelp锁。
// WOW64缺映像FPO时仅加载CodeView精确匹配的既有本地PE/PDB；本地文件IO不能计作目标RPM，
// 与StackWalk相同，单次系统调用不可强制中断，调用前后检查原取消/时间预算；不联网找符号。
// 读取/格式/能力/资源失败保留已采前缀并标failed；最初结果对象分配失败仍可能抛bad_alloc。
// AMD64仅向目标实际可执行MEM_IMAGE页授予叶函数展开资格，并在接纳caller及零返回结束前核验其PC。
// 原CONTEXT首帧照常保真；不可执行/未映射的故障IP不被抹去，也不据此宣判返回地址破坏。
std::shared_ptr<const NativeStopStack> CaptureNativeExceptionStack(HANDLE process, HANDLE thread,
    const CONTEXT& context, const NativeFrozenThread& identity, const NativeEventKey& event,
    const NativePendingEvent& observed, const std::atomic_bool* cancel);

#if defined(_M_X64)
// 在同一未Continue事件读取WOW64上下文、FS描述符及NT_TIB32；失败只保存Unknown及原错误。
// nativeContext为本事件GetThreadContext结果，wow64为成功时交给I386展开的原始副本。
bool CaptureWow64Exception(HANDLE process, HANDLE thread, const CONTEXT& nativeContext,
    WOW64_CONTEXT& wow64, NativePendingEvent& observed);
// WOW64常规帧只接受目标映像或精确匹配本地PDB明确NONFPO、原EBP双DWORD与DbgHelp一致的边。
// 原始耗尽首帧另可按NativeWow64StackProbe的严格代码/映射/精确返回槽契约恢复一条控制栈边；
// 此边不伪造FPO或认证CALL已实际执行；紧邻caller仅在真实NONFPO元数据和精确13字节已建EBP
// 前缀、原始EBP槽共同证明时，允许附callerProlog恢复一条序言边。其它帧仍按原元数据/DbgHelp规则。
// 当前元数据和原返回槽支持的边不依赖下一caller的函数表预取；下一轮仍单独核查caller来源。
std::shared_ptr<const NativeStopStack> CaptureWow64ExceptionStack(HANDLE process, HANDLE thread,
    const WOW64_CONTEXT& context, const NativeFrozenThread& identity, const NativeEventKey& event,
    const NativePendingEvent& observed, const std::atomic_bool* cancel);
#endif

} // namespace ks::cli::behavior_analysis::control
