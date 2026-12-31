// 双通知持有及恢复生命周期；不在系统通知内等待用户态或执行调试附加。
#include "thread_gate_internal.h"

KSW_GATE_RUNTIME g_KswGate; // 静态非分页唯一运行时，不能与同名新会话并存。

// 调用前IRQL必须为PASSIVE；所有调用者只进行有界计数与引用操作。
VOID KswGateLock(VOID)
{
    KeEnterCriticalRegion(); // 避免等待短锁时被普通APC重入。
    ExAcquirePushLockExclusive(&g_KswGate.Lock); // 不持有callback遥测writer锁。
}

// 与上面的唯一短锁成对使用，不跨用户态执行。
VOID KswGateUnlock(VOID)
{
    ExReleasePushLockExclusive(&g_KswGate.Lock); // 完成内核状态发布。
    KeLeaveCriticalRegion(); // 恢复调用方原Normal APC计数。
}

// 不取得原writer锁；版本前后相同且偶数才接受其epoch快照。
BOOLEAN KswGateSourceLive(VOID)
{
    KSWORD_ARK_CALLBACK_RUNTIME* runtime = KswordArkCallbackGetRuntime(); // 原来源唯一所有者。
    LONG64 before; // 控制修改前版本。
    LONG64 after; // 控制修改后版本。
    UCHAR epoch[16]; // 本次有界代次快照。
    BOOLEAN enabled; // 对应快照所见真实类别和停止状态。
    if (runtime == NULL) { // 注册期未发布不允许持有。
        return FALSE; // 保留原只读通知能力。
    }
    before = InterlockedCompareExchange64(&runtime->MonitorControlSequence, 0LL, 0LL); // 读取发布屏障。
    RtlCopyMemory(epoch, runtime->MonitorProcessEpoch, sizeof(epoch)); // 不保留原runtime内指针。
    enabled = (InterlockedCompareExchange(&runtime->MonitorCategoryMask, 0L, 0L) &
        KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_THREAD) != 0L &&
        InterlockedCompareExchange(&runtime->Stopping, 0L, 0L) == 0L; // STOP或卸载立即失效。
    after = InterlockedCompareExchange64(&runtime->MonitorControlSequence, 0LL, 0LL); // 完整快照复核。
    return enabled && before == after && (before & 1LL) == 0LL &&
        RtlCompareMemory(epoch, g_KswGate.Epoch, sizeof(epoch)) == sizeof(epoch); // 禁止跨START代次。
}

// 仅HELD证明本方成功加过一次计数；RELEASED和BYPASSED不能再次Resume。
VOID KswGateRelease(KSW_GATE_SLOT* Slot, ULONG Reason)
{
    if (Slot->Record.state == KSWORD_ARK_THREAD_GATE_CREATED) { // 目标尚未进入第二通知。
        Slot->Record.state = KSWORD_ARK_THREAD_GATE_BYPASSED; // 后续通知不得重新持有。
        Slot->Record.reason = Reason; // 保留实际取消来源。
        Slot->Record.acquireStatus = STATUS_CANCELLED; // 未发生成功增加。
    }
    if (Slot->Record.state != KSWORD_ARK_THREAD_GATE_HELD) { // 重复请求及未持有都只读返回。
        return; // 不消费外部挂起计数。
    }
    Slot->Record.state = KSWORD_ARK_THREAD_GATE_RELEASING; // 短锁内认领唯一归还责任。
    Slot->Record.reason = Reason; // 后续重复取消不能覆盖真实原因。
    Slot->Record.releaseStatus = g_KswGate.Resume(Slot->Thread, &Slot->Record.releasePreviousCount); // 只调用一次。
    Slot->Record.releasedQpc = KeQueryPerformanceCounter(NULL).QuadPart; // 保存实际归还完成时刻。
    Slot->Record.state = KSWORD_ARK_THREAD_GATE_RELEASED; // 真实结果仍保留NTSTATUS及原计数。
}

// 不删除原记录；STOP后仍可按原文件与session回读终态。
VOID KswGateStop(ULONG Reason)
{
    ULONG index; // 已创建固定槽游标。
    g_KswGate.Active = FALSE; // 先禁止创建者继续预约。
    for (index = 0UL; index < g_KswGate.Created; ++index) { // 固定最多64条，不等待目标。
        KswGateRelease(&g_KswGate.Slots[index], Reason); // 只归还本会话自有一次计数。
    }
}

// 调用前已STOP且所有通知与控制操作通过同一短锁互斥。
VOID KswGateClear(VOID)
{
    ULONG index; // 当前已引用槽游标。
    for (index = 0UL; index < g_KswGate.Created; ++index) { // 只释放确已引用的对象。
        if (g_KswGate.Slots[index].Thread != NULL) { // 创建失败槽没有引用。
            ObDereferenceObject(g_KswGate.Slots[index].Thread); // 归还原lookup唯一引用。
        }
    }
    RtlZeroMemory(g_KswGate.Slots, sizeof(g_KswGate.Slots)); // 不把旧记录留给下一会话。
    g_KswGate.Created = 0UL; // 下次OPEN重新计数，Session不复位。
    g_KswGate.CapacityMisses = 0UL; // 下一会话独立累计。
    if (g_KswGate.Root != NULL) { // OPEN可能尚未成功。
        ObDereferenceObject(g_KswGate.Root); // 精确来源引用仅在整个会话结束时释放。
        g_KswGate.Root = NULL; // 禁止后续借用。
    }
    if (g_KswGate.Owner != NULL) { // owner引用与文件会话一同建立。
        ObDereferenceObject(g_KswGate.Owner); // 归还原IRP对象引用。
        g_KswGate.Owner = NULL; // 不借用下一次请求owner。
    }
    g_KswGate.File = WDF_NO_HANDLE; // Cleanup后不保留可悬空文件指针。
}

// 原生恢复线程只等自身Wake和固定期限，不等待被持有线程或用户态完成。
static VOID KswGateWorker(PVOID Context)
{
    LARGE_INTEGER interval; // 活跃会话50ms检查取消/到期；空闲无限等待Wake。
    PLARGE_INTEGER wait; // 下一次真实等待策略。
    ULONG index; // 固定容量记录游标。
    BOOLEAN stopping; // 锁内冻结退出意图。
    LARGE_INTEGER zero = { 0 }; // 只读对象signal探测，绝不等待目标退出。
    UNREFERENCED_PARAMETER(Context); // 唯一运行时为静态对象，不传外部地址。
    interval.QuadPart = -500000LL; // 最多50ms恢复调度粒度，READ不能延期。
    wait = NULL; // 初始没有会话，不做空转轮询。
    for (;;) { // 直到卸载明确唤醒并封闭新持有。
        (VOID)KeWaitForSingleObject(&g_KswGate.Wake, Executive, KernelMode, FALSE, wait); // 不受用户APC干扰。
        KswGateLock(); // 与通知、IO和Cleanup统一计数归还责任。
        stopping = g_KswGate.Stopping; // 不在锁外读取可变普通字段。
        if (stopping || (g_KswGate.Active && (!KswGateSourceLive() ||
            PsGetProcessExitStatus(g_KswGate.Owner) != STATUS_PENDING))) { // owner退出或来源STOP必须恢复。
            KswGateStop(stopping ? KSWORD_ARK_THREAD_GATE_UNLOADING : KSWORD_ARK_THREAD_GATE_SOURCE_ENDED); // 真实原因。
        }
        for (index = 0UL; index < g_KswGate.Created; ++index) { // 槽不可在会话内复用。
            KSW_GATE_SLOT* slot = &g_KswGate.Slots[index]; // 仅短锁内借当前槽。
            if (slot->Record.state != KSWORD_ARK_THREAD_GATE_CREATED &&
                slot->Record.state != KSWORD_ARK_THREAD_GATE_HELD) { // 其它均已结清或未取得持有。
                continue; // 不重复恢复外部挂起。
            }
            if (KeWaitForSingleObject(slot->Thread, Executive, KernelMode, FALSE, &zero) == STATUS_SUCCESS ||
                PsGetProcessExitStatus(PsGetThreadProcess(slot->Thread)) != STATUS_PENDING) { // 精确目标已退出。
                KswGateRelease(slot, KSWORD_ARK_THREAD_GATE_SOURCE_ENDED); // 仍只归还一次本方计数。
            }
            else if (KeQueryInterruptTime() >= slot->Deadline) { // 固定单调期限，不随查询或Ready续期。
                KswGateRelease(slot, KSWORD_ARK_THREAD_GATE_TIMEOUT); // 到期保持partial，不冒准入成功。
            }
        }
        wait = g_KswGate.Active ? &interval : NULL; // 没有活动文件时仅等Wake。
        KswGateUnlock(); // 不将锁带入等待或退出。
        if (stopping) { // 真实卸载已归还全部计数。
            break; // 系统线程由卸载所有者等待完成。
        }
    }
    PsTerminateSystemThread(STATUS_SUCCESS); // 最后调用后不再访问本模块任何内存。
}

// 原thread注册所有者调用；可选候选失败绝不撤销原创建者遥测。
VOID KswThreadGateInitialize(VOID)
{
    OBJECT_ATTRIBUTES attributes; // 内核专用系统线程句柄属性。
    NTSTATUS status; // 精确保留线程和通知注册结果。
    ExInitializePushLock(&g_KswGate.Lock); // 第一次发布前建立锁。
    g_KswGate.Stopping = FALSE; // 原运行时重新初始化不继承上次卸载意图。
    g_KswGate.Supported = FALSE; // 全部能力重新实际注册成功前不可用。
    KeInitializeEvent(&g_KswGate.Wake, SynchronizationEvent, FALSE); // 无丢失停止唤醒。
    (VOID)InterlockedExchange(&g_KswGate.Initialized, 1L); // Cleanup现在可安全进入。
    if (!KswThreadGateResolve(&g_KswGate.Suspend, &g_KswGate.Resume)) { // 缺精确归还能力禁止持有。
        return; // 原系统通知继续工作。
    }
    InitializeObjectAttributes(&attributes, NULL, OBJ_KERNEL_HANDLE, NULL, NULL); // 句柄不暴露给用户态。
    status = PsCreateSystemThread(&g_KswGate.Worker, SYNCHRONIZE, &attributes, NULL, NULL, KswGateWorker, NULL); // 独立恢复所有者。
    if (!NT_SUCCESS(status)) { // 没有期限恢复线程不注册第二通知。
        g_KswGate.Worker = NULL; // 卸载不等待无效句柄。
        return; // 来源仍然可只读采集。
    }
    status = PsSetCreateThreadNotifyRoutineEx(PsCreateThreadNotifyNonSystem, (PVOID)KswGateNotify); // 保留原legacy通知。
    if (NT_SUCCESS(status)) { // 三个实际条件全部成功才公开supported。
        g_KswGate.Supported = TRUE; // 尚未OPEN，不持有任意系统线程。
    }
}

// 卸载先恢复计数，再注销第二通知；guarded region内回调不等待本worker。
VOID KswThreadGateUninitialize(VOID)
{
    if (InterlockedCompareExchange(&g_KswGate.Initialized, 0L, 0L) == 0L) { // 部分启动未建立锁。
        return; // 无恢复责任。
    }
    KswGateLock(); // 封闭所有新OPEN与预约。
    g_KswGate.Stopping = TRUE; // 控制与通知均在同锁内检查。
    KswGateStop(KSWORD_ARK_THREAD_GATE_UNLOADING); // 先归还自有计数再等通知排空。
    KswGateUnlock(); // 系统注销不能持此锁等待回调。
    if (g_KswGate.Supported) { // 只注销实际成功注册的第二通知。
        (VOID)PsRemoveCreateThreadNotifyRoutine(KswGateNotify); // 等在途通知真实返回。
    }
    if (g_KswGate.Worker != NULL) { // 部分启动成功的worker也须退出。
        (VOID)KeSetEvent(&g_KswGate.Wake, IO_NO_INCREMENT, FALSE); // 唤醒无限空闲等待。
        (VOID)ZwWaitForSingleObject(g_KswGate.Worker, FALSE, NULL); // 等实际线程退出而非尾部自报事件。
        (VOID)ZwClose(g_KswGate.Worker); // 归还唯一内核句柄。
        g_KswGate.Worker = NULL; // 避免重复关闭。
    }
    KswGateLock(); // 此时第二通知和worker均已排空。
    KswGateClear(); // 释放所有强对象引用。
    g_KswGate.Supported = FALSE; // 不再提供控制能力。
    KswGateUnlock(); // 原callback runtime此后可安全销毁。
}

// 由主控制设备原Cleanup同步调用，不能等文件对象最终Destroy才恢复。
VOID KswThreadGateFileCleanup(WDFFILEOBJECT File)
{
    if (InterlockedCompareExchange(&g_KswGate.Initialized, 0L, 0L) == 0L) { // 设备早于callback初始化。
        return; // 无持有资源。
    }
    KswGateLock(); // 与最后一个OPEN发布串行。
    if (g_KswGate.File == File) { // 别的文件关闭不能撤销本会话。
        KswGateStop(KSWORD_ARK_THREAD_GATE_FILE_CLOSED); // 所有自有计数同步归还。
        KswGateClear(); // Cleanup返回后不留文件悬空引用。
    }
    KswGateUnlock(); // 不持锁进入其它模块的Cleanup。
    (VOID)KeSetEvent(&g_KswGate.Wake, IO_NO_INCREMENT, FALSE); // 更新worker空闲等待策略。
}
