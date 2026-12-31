#pragma once

// 模块只拥有自有挂起计数；不替代原线程事实来源或原生调试owner。
#include "callback_internal.h"
#include "../../../../shared/driver/KswordArkThreadGateIoctl.h"

// 私有ABI只允许完整PE/RSDS和机器码核验后的当前内核例程。
typedef NTSTATUS(NTAPI* KSW_THREAD_GATE_COUNT_ROUTINE)(PETHREAD Thread, PULONG PreviousCount);

// 每次注册原创建者通知前初始化第二通知与内部锁；失败仍保留原来源。
VOID KswThreadGateInitialize(VOID);
// 卸载先撤销会话、归还计数并注销第二通知，再允许销毁原callback运行时。
VOID KswThreadGateUninitialize(VOID);
// 原创建者通知提供原事实；本函数不在回调内等待用户态或工作项。
VOID KswThreadGateCreated(const KSWORD_ARK_THREAD_NOTIFY_FACT* Fact);
// 文件Cleanup同步撤销本文件的持有，不等待用户态或目标执行。
VOID KswThreadGateFileCleanup(WDFFILEOBJECT File);
// 控制只接受原IRP的owner对象；输入已由模块IO适配复制。
VOID KswThreadGateControl(const KSWORD_ARK_THREAD_GATE_REQUEST* Input,
    KSWORD_ARK_THREAD_GATE_RESPONSE* Output, PEPROCESS Owner, WDFFILEOBJECT File);
// IO适配从原IRP取得owner和文件，不信任用户上传owner身份。
NTSTATUS KswThreadGateIoctl(WDFDEVICE Device, WDFREQUEST Request, size_t InputBytes, size_t OutputBytes, size_t* Returned);
// 精确映像检查只返回已核对的两参原生计数例程，任何不匹配均返回FALSE。
BOOLEAN KswThreadGateResolve(KSW_THREAD_GATE_COUNT_ROUTINE* Suspend, KSW_THREAD_GATE_COUNT_ROUTINE* Resume);
