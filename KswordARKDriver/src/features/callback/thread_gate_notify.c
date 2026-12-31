// 创建者与目标两种系统通知分工；没有用户态提供的目的身份或私有地址。
#include "thread_gate_internal.h"

NTKERNELAPI LONGLONG NTAPI PsGetProcessCreateTimeQuadPart(PEPROCESS Process); // 原对象代次导出。

// 原创建者通知内调用，只接受它已经冻结的四个强身份。
VOID KswThreadGateCreated(const KSWORD_ARK_THREAD_NOTIFY_FACT* Fact)
{
    ULONG index; // 已准入来源槽和新槽的有界游标。
    BOOLEAN allowed = FALSE; // 不能凭句柄权限或目标相同推定来源资格。
    PETHREAD thread = NULL; // 本次lookup引用，成功转给固定槽。
    KSW_GATE_SLOT* slot; // 只在同锁内使用的目标槽。
    if (Fact->operation != KSWORD_ARK_THREAD_NOTIFY_CREATE || Fact->sourcePid <= 4UL || Fact->targetPid <= 4UL ||
        Fact->sourcePid == Fact->targetPid || Fact->sourceStatus != STATUS_SUCCESS || Fact->targetStatus != STATUS_SUCCESS ||
        Fact->flags != (KSWORD_ARK_THREAD_NOTIFY_SOURCE_STRONG | KSWORD_ARK_THREAD_NOTIFY_TARGET_STRONG)) { // 不扩大原事实。
        return; // 弱身份与本进程创建只保留原遥测。
    }
    if (InterlockedCompareExchange(&g_KswGate.Initialized, 0L, 0L) == 0L) { // 部分启动没有锁。
        return; // 不触碰候选全局状态。
    }
    KswGateLock(); // 与OPEN、撤权及超时统一操作顺序。
    if (!g_KswGate.Active || g_KswGate.Stopping || !g_KswGate.Supported || !KswGateSourceLive()) { // 只对实际活跃会话持有。
        KswGateUnlock(); // 回调不等待用户启动来源。
        return; // 原遥测照常发布。
    }
    allowed = g_KswGate.RootAllowed && PsGetThreadProcess(PsGetCurrentThread()) == g_KswGate.Root &&
        (ULONGLONG)PsGetProcessCreateTimeQuadPart(g_KswGate.Root) == Fact->sourceProcessCreation; // 根对象真实匹配。
    for (index = 0UL; !allowed && index < g_KswGate.Created; ++index) { // 递归只允许实际Ready后的精确线程。
        slot = &g_KswGate.Slots[index]; // 不将整个B进程扩大为来源。
        allowed = slot->SourceAllowed && slot->Thread == PsGetCurrentThread() &&
            slot->Record.fact.targetPid == Fact->sourcePid && slot->Record.fact.targetTid == Fact->sourceTid &&
            slot->Record.fact.targetProcessCreation == Fact->sourceProcessCreation &&
            slot->Record.fact.targetThreadCreation == Fact->sourceThreadCreation; // 双强身份与实际对象同时匹配。
    }
    if (!allowed) { // 包括CLI自己的Agent加载helper创建，不借其扩源。
        KswGateUnlock(); // 不持有不在原范围的目标。
        return; // 普通源仍可按既有产品逻辑观察。
    }
    if (g_KswGate.Created >= KSWORD_ARK_THREAD_GATE_CAPACITY) { // 整次会话容量不覆盖旧引用。
        ++g_KswGate.CapacityMisses; // 明确记缺口，不声称首次屏障。
        KswGateUnlock(); // 快速放过未能预约的目标。
        return; // 不在回调分配内存或等待容量。
    }
    if (!NT_SUCCESS(PsLookupThreadByThreadId(ULongToHandle(Fact->targetTid), &thread))) { // 必须引用原目标。
        ++g_KswGate.CapacityMisses; // 实际预约失败也保留为缺口。
        KswGateUnlock(); // 不按裸TID留预约。
        return; // 原事实仍然会正式归档。
    }
    if (PsGetThreadProcessId(thread) != ULongToHandle(Fact->targetPid) ||
        (ULONGLONG)PsGetThreadCreateTime(thread) != Fact->targetThreadCreation ||
        (ULONGLONG)PsGetProcessCreateTimeQuadPart(PsGetThreadProcess(thread)) != Fact->targetProcessCreation) { // 复核同原对象。
        ObDereferenceObject(thread); // 不把错误引用存入槽。
        ++g_KswGate.CapacityMisses; // 强身份矛盾不能冒成功预约。
        KswGateUnlock(); // 回调结束前归还锁。
        return; // 不尝试其它线程。
    }
    slot = &g_KswGate.Slots[g_KswGate.Created++]; // 认领从未使用的新槽。
    slot->Thread = thread; // 接管lookup引用直到文件退休。
    slot->Record.fact = *Fact; // 原强身份及时钟不改写；seq由原遥测环另行分配。
    slot->Record.state = KSWORD_ARK_THREAD_GATE_CREATED; // 尚未执行任何挂起。
    slot->Record.acquireStatus = STATUS_PENDING; // 第二通知未进入不能冒HELD。
    slot->Record.releaseStatus = STATUS_PENDING; // 尚未发生归还。
    slot->Deadline = KeQueryInterruptTime() + KSW_GATE_HOLD_100NS; // 从原创建预约起固定3秒。
    KswGateUnlock(); // 原创建者可继续完成系统创建路径。
    (VOID)KeSetEvent(&g_KswGate.Wake, IO_NO_INCREMENT, FALSE); // 唤醒唯一期限恢复线程。
}

// 精确Win10的系统guarded region使增加计数先返回，实际挂起发生在通知全部返回之后。
VOID KswGateNotify(HANDLE ProcessId, HANDLE ThreadId, BOOLEAN Create)
{
    ULONG index; // 最多64个固定槽匹配游标。
    if (!Create || KeGetCurrentIrql() != PASSIVE_LEVEL || PsGetCurrentThreadId() != ThreadId ||
        PsGetThreadProcessId(PsGetCurrentThread()) != ProcessId) { // 禁止在退出或错误上下文调用私有例程。
        return; // 非创建不参与持有。
    }
    KswGateLock(); // 与提前取消/文件关闭串行，不能取消后又新持有。
    for (index = 0UL; index < g_KswGate.Created; ++index) { // 精确对象而非TID模糊匹配。
        KSW_GATE_SLOT* slot = &g_KswGate.Slots[index]; // 仅短锁内借槽。
        if (slot->Thread != PsGetCurrentThread() || slot->Record.state != KSWORD_ARK_THREAD_GATE_CREATED) { // 只持有一次。
            continue; // 已取消或已完成均不得重新增加计数。
        }
        slot->Record.enteredQpc = KeQueryPerformanceCounter(NULL).QuadPart; // 第二通知实际进入时间。
        if (!g_KswGate.Active || g_KswGate.Stopping || !KswGateSourceLive() ||
            KeQueryInterruptTime() >= slot->Deadline) { // 来源退出或期限先到直接不持有。
            KswGateRelease(slot, KSWORD_ARK_THREAD_GATE_SOURCE_ENDED); // CREATED只转BYPASSED。
            break; // 本目标唯一槽已结清。
        }
        if (!KeAreAllApcsDisabled()) { // 精确路径的guarded region前提若失效，禁止在短锁中挂起自身。
            slot->Record.acquireStatus = STATUS_INVALID_DEVICE_STATE; // 不把单次APC读值作为屏障证据。
            slot->Record.state = KSWORD_ARK_THREAD_GATE_BYPASSED; // 本次没有增加任何计数。
            break; // 保留实际不可用，继续原通知返回。
        }
        slot->Record.state = KSWORD_ARK_THREAD_GATE_ACQUIRING; // 短锁内独占本次真实调用。
        slot->Record.acquireStatus = g_KswGate.Suspend(slot->Thread, &slot->Record.acquirePreviousCount); // 精确两参ABI。
        slot->Record.acquiredQpc = KeQueryPerformanceCounter(NULL).QuadPart; // 原生例程实际已返回。
        slot->Record.state = NT_SUCCESS(slot->Record.acquireStatus) ?
            KSWORD_ARK_THREAD_GATE_HELD : KSWORD_ARK_THREAD_GATE_BYPASSED; // 仅真实成功承担归还责任。
        break; // 不对同线程叠加第二次挂起。
    }
    KswGateUnlock(); // 立即返回系统，绝不在guarded region内等用户态。
}
