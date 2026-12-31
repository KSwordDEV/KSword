#pragma once

#include "ArkDriverClient.h"

#include "../../../shared/driver/KswordArkHvmNoAttachIoctl.h"
#include "../../../shared/driver/KswordArkKernelNoAttachIoctl.h"

namespace ksword::ark
{
// 通信成功与驱动语义 NTSTATUS 独立保留。
struct HvmNoAttachResult
{
    IoResult io;
    KSWORD_ARK_HVM_NOATTACH_RESPONSE response{};
};

// QUERY 只读；OPEN 才能明确取得独占 HVM 生命周期。
// 非 QUERY 请求必须传持续持有的独立 DriverHandle；临时句柄关闭会撤销会话。
// 同 owner 的 QUERY 恢复也须使用原句柄；STEP/CONTINUE 另消费当前 stopId。
HvmNoAttachResult controlHvmNoAttach(KSWORD_ARK_HVM_NOATTACH_REQUEST request,
                                      DriverHandle *existingHandle = nullptr);
// 输入驱动响应，输出本次会话是否显式选择进程用户执行门控；不表示屏障已完成。
bool hvmNoAttachHasProcessUserGate(const HvmNoAttachResult &result) noexcept;
// 输入同一实际响应，仅在完整传输、成功状态及全核同步位同时成立时返回 true。
// 主线程处于 STEPPING 时只有该线程的一条指令是明确例外，不代表内核写入已拦截。
bool hvmNoAttachProcessUserGateSynchronized(const HvmNoAttachResult &result) noexcept;
// 普通内核异常通道共享规范停止文档，使用自己的版本与 IOCTL。
HvmNoAttachResult controlKernelNoAttach(KSWORD_ARK_KERNEL_NOATTACH_REQUEST request,
                                        DriverHandle *existingHandle = nullptr);
} // namespace ksword::ark
