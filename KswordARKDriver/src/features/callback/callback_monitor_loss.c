#include "callback_internal.h" // 共用唯一运行时与shared/driver协议，不增加采集旁路。

C_ASSERT(sizeof(KSWORD_ARK_CALLBACK_MONITOR_LOSS_RESPONSE) == 208U); // 旧56字节头加完整可选尾部ABI。

// 输入真实失败原因与对象发布标记；输出原采集累计及不随START回退的原因账。
VOID KswordArkCallbackMonitorRecordLoss(_Inout_ KSWORD_ARK_CALLBACK_RUNTIME* Runtime,
    _In_ ULONG Reason, _In_ BOOLEAN ObjectPublish)
{
    (VOID)InterlockedIncrement64(&Runtime->MonitorLifetimeLoss[Reason]); // 原因只来自固定内部失败分支。
    if (ObjectPublish && Reason < KSWORD_ARK_CALLBACK_LOSS_LOCK_REASON_COUNT) { // 对象争用为总原因的子集。
        (VOID)InterlockedIncrement64(&Runtime->MonitorObjectBusyLoss[Reason]); // 不能与总原因再次求和。
    }
    (VOID)InterlockedIncrement64(&Runtime->MonitorDroppedCount); // 保留原loss及partial判定。
}

// 输入原类别、原Pre代次/修订及是否对象Post；TRUE表示已取得原发布锁，调用方必须释放。
BOOLEAN KswordArkCallbackMonitorBeginPublish(_Inout_ KSWORD_ARK_CALLBACK_RUNTIME* Runtime,
    _In_ ULONG Category, _In_ BOOLEAN ObjectPublish, _In_reads_opt_(16) const UCHAR* ObjectEpoch,
    _In_ ULONGLONG ObjectRevision)
{
    LONG owner = 0L; // 同次CAS返回的持锁者，不读取另一个可能过期的owner字段。
    ULONG reason = KSWORD_ARK_CALLBACK_LOSS_UNKNOWN_OWNER; // 非本版锁值保留未知。
    if (((ULONG)InterlockedCompareExchange(&Runtime->MonitorCategoryMask, 0L, 0L) & Category) == 0UL ||
        InterlockedCompareExchange(&Runtime->Stopping, 0L, 0L) != 0L) { // 原无锁关闭早拒绝。
        return FALSE; // 停采不制造业务失败或伪事实。
    }
    owner = InterlockedCompareExchange(&Runtime->MonitorWriterLock, KSWORD_ARK_MONITOR_LOCK_PUBLISHER, 0L); // 原锁一次try，不等用户态。
    if (owner != 0L) { // 真实发布锁争用。
        if (owner >= KSWORD_ARK_MONITOR_LOCK_PUBLISHER && owner <= KSWORD_ARK_MONITOR_LOCK_THREAD_READ) { // 四个真实持锁入口。
            reason = (ULONG)(owner - KSWORD_ARK_MONITOR_LOCK_PUBLISHER); // 原子观察值映射共享原因索引。
        }
        KswordArkCallbackMonitorRecordLoss(Runtime, reason, ObjectPublish); // 保留总账及对象Post子集。
        return FALSE; // 不延迟系统回调。
    }
    if (((ULONG)InterlockedCompareExchange(&Runtime->MonitorCategoryMask, 0L, 0L) & Category) == 0UL ||
        InterlockedCompareExchange(&Runtime->Stopping, 0L, 0L) != 0L) { // 持锁后复核真实STOP状态。
        (VOID)InterlockedExchange(&Runtime->MonitorWriterLock, 0L); // 不让早退持有原锁。
        return FALSE; // 关闭期间没有新发布。
    }
    if (ObjectPublish && (ObjectEpoch == NULL ||
        RtlCompareMemory(ObjectEpoch, Runtime->MonitorProcessEpoch, 16U) != 16U ||
        ObjectRevision != (ULONGLONG)InterlockedCompareExchange64(&Runtime->MonitorObjectRevision, 0LL, 0LL))) { // 拒绝旧Pre混入新代次。
        KswordArkCallbackMonitorRecordLoss(Runtime, KSWORD_ARK_CALLBACK_LOSS_POST_GENERATION, FALSE); // 代次原因不冒锁争用。
        (VOID)InterlockedExchange(&Runtime->MonitorWriterLock, 0L); // 跨代拒绝同样释放原锁。
        return FALSE; // 不提交旧事实。
    }
    return TRUE; // 仅此路径把持锁责任交回真实发布正文。
}

// QUERY大缓冲尾部；各计数独立原子读取，活动期间不声称事务一致性。
VOID KswordArkCallbackMonitorQueryLoss(_Inout_ KSWORD_ARK_CALLBACK_MONITOR_LOSS_RESPONSE* Response)
{
    KSWORD_ARK_CALLBACK_RUNTIME* runtime = KswordArkCallbackGetRuntime(); // 与原QUERY使用同一生命周期。
    ULONG index = 0UL; // 固定原因及对象子集的只读索引。
    Response->lossVersion = KSWORD_ARK_CALLBACK_MONITOR_LOSS_VERSION; // 明确诊断尾部版本。
    Response->lossSize = (ULONG)sizeof(*Response); // 完整208字节。
    Response->controlBefore = (ULONGLONG)InterlockedCompareExchange64(&runtime->MonitorControlSequence, 0LL, 0LL); // 先读控制版本。
    RtlCopyMemory(Response->captureEpoch, runtime->MonitorProcessEpoch, sizeof(Response->captureEpoch)); // 原监控代次，不新建会话。
    for (index = 0UL; index < KSWORD_ARK_CALLBACK_LOSS_REASON_COUNT; ++index) { // 各原因只返回实际计数。
        Response->lifetimeLoss[index] = (ULONGLONG)InterlockedCompareExchange64(&runtime->MonitorLifetimeLoss[index], 0LL, 0LL); // START不清零。
    }
    for (index = 0UL; index < KSWORD_ARK_CALLBACK_LOSS_LOCK_REASON_COUNT; ++index) { // 对象争用仅为总原因子集。
        Response->objectBusyLoss[index] = (ULONGLONG)InterlockedCompareExchange64(&runtime->MonitorObjectBusyLoss[index], 0LL, 0LL); // 不重复记总数。
    }
    KeMemoryBarrier(); // 完成读取再复核控制，避免代次撕裂被当稳定。
    Response->controlAfter = (ULONGLONG)InterlockedCompareExchange64(&runtime->MonitorControlSequence, 0LL, 0LL); // 相同偶数才可关联epoch。
}
