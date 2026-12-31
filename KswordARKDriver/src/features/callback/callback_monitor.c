/*++

Module Name:

    callback_monitor.c

Abstract:

    Non-blocking structured telemetry ring for kernel callback events.

Environment:

    Kernel-mode Driver Framework

--*/

#include "callback_internal.h"
#include "../file_monitor/file_monitor_internal.h"

C_ASSERT(sizeof(KSWORD_ARK_CALLBACK_MONITOR_CONTROL_REQUEST) == 24U);
C_ASSERT(sizeof(KSWORD_ARK_CALLBACK_MONITOR_STATUS_RESPONSE) == 56U);
C_ASSERT(sizeof(KSWORD_ARK_CALLBACK_MONITOR_EVENT) == 1264U);
C_ASSERT(sizeof(KSWORD_ARK_CALLBACK_MONITOR_READ_REQUEST) == 24U);
C_ASSERT(FIELD_OFFSET(KSWORD_ARK_CALLBACK_MONITOR_READ_RESPONSE, records) == 72U);

#define KSWORD_ARK_CALLBACK_MONITOR_CONTROL_SPIN_LIMIT 65536UL

BOOLEAN
KswordArkCallbackMonitorTryAcquireWriterLockBounded(
    _Inout_ KSWORD_ARK_CALLBACK_RUNTIME* Runtime, // 原共享发布锁所属运行时。
    _In_ LONG Owner // CAS直接发布持锁责任，释放仍统一写零。
    )
{
    ULONG spinIndex = 0UL;

    // 控制 IOCTL 允许等待正在提交的短记录，但必须有界，避免单核或优先级反转时无限占用 CPU。
    for (spinIndex = 0UL;
         spinIndex < KSWORD_ARK_CALLBACK_MONITOR_CONTROL_SPIN_LIMIT;
         ++spinIndex) {
        if (InterlockedCompareExchange(&Runtime->MonitorWriterLock, Owner, 0L) == 0L) { // 失败方可从CAS返回值准确区分本次阻挡者。
            return TRUE;
        }
        YieldProcessor();
    }
    return FALSE;
}

static ULONG
KswordArkCallbackMonitorRegisteredMask(
    _In_ const KSWORD_ARK_CALLBACK_RUNTIME* Runtime
    )
{
    ULONG categoryMask = 0UL;

    // 每一位都只反映对应系统回调是否实际注册成功。
    if ((Runtime->RegisteredCallbacksMask & KSWORD_ARK_CALLBACK_REGISTERED_PROCESS) != 0UL) {
        categoryMask |= KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_PROCESS;
    }
    if ((Runtime->RegisteredCallbacksMask & KSWORD_ARK_CALLBACK_REGISTERED_THREAD) != 0UL) {
        categoryMask |= KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_THREAD;
    }
    if ((Runtime->RegisteredCallbacksMask & KSWORD_ARK_CALLBACK_REGISTERED_IMAGE) != 0UL) {
        categoryMask |= KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_IMAGE;
    }
    if ((Runtime->RegisteredCallbacksMask & KSWORD_ARK_CALLBACK_REGISTERED_REGISTRY) != 0UL) {
        categoryMask |= KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_REGISTRY;
    }
    if ((Runtime->RegisteredCallbacksMask & KSWORD_ARK_CALLBACK_REGISTERED_OBJECT) != 0UL) {
        categoryMask |= KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_OBJECT;
    }
    if ((Runtime->RegisteredCallbacksMask & KSWORD_ARK_CALLBACK_REGISTERED_MINIFILTER) != 0UL) {
        categoryMask |= KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_MINIFILTER;
    }
    return categoryMask;
}

static VOID
KswordArkCallbackMonitorFillStatus(
    _In_ KSWORD_ARK_CALLBACK_RUNTIME* Runtime,
    _Out_ KSWORD_ARK_CALLBACK_MONITOR_STATUS_RESPONSE* Response
    )
{
    ULONG categoryMask = 0UL;
    ULONGLONG latestSequence = 0ULL;
    ULONGLONG droppedCount = 0ULL;

    // 固定头字段允许 R3 在后续协议扩展时安全判断响应版本。
    RtlZeroMemory(Response, sizeof(*Response));
    Response->version = KSWORD_ARK_CALLBACK_MONITOR_PROTOCOL_VERSION;
    Response->size = sizeof(*Response);
    Response->ringCapacity = KSWORD_ARK_CALLBACK_MONITOR_RING_CAPACITY;
    Response->registeredCategoryMask = KswordArkCallbackMonitorRegisteredMask(Runtime);

    // 原子读取热路径状态，避免查询 IOCTL 获取任何会阻塞回调的锁。
    categoryMask = (ULONG)InterlockedCompareExchange(&Runtime->MonitorCategoryMask, 0L, 0L);
    latestSequence = (ULONGLONG)InterlockedCompareExchange64(
        &Runtime->MonitorLatestSequence,
        0LL,
        0LL);
    droppedCount = (ULONGLONG)InterlockedCompareExchange64(
        &Runtime->MonitorDroppedCount,
        0LL,
        0LL);
    Response->categoryMask = categoryMask;
    Response->latestSequence = latestSequence;
    Response->droppedCount = droppedCount;
    Response->queuedCount = (ULONG)min(
        latestSequence,
        (ULONGLONG)KSWORD_ARK_CALLBACK_MONITOR_RING_CAPACITY);
    Response->lastStatus = Runtime->MonitorLastStatus;
    Response->minifilterStartStatus = Runtime->MiniFilterStartStatus;
    Response->runtimeFlags |= KSWORD_ARK_CALLBACK_MONITOR_RUNTIME_PROCESS_FACTS; // 仅本版本声明独立事实读取能力。
    if (Runtime->SubsystemNotifyRegistration != NULL) {
        Response->runtimeFlags |= KSWORD_ARK_CALLBACK_MONITOR_RUNTIME_SUBSYSTEM_NOTIFY; // 仅在真实 Ex2 注册完成后报告。
    }
    if (categoryMask != 0UL) {
        Response->runtimeFlags |= KSWORD_ARK_CALLBACK_MONITOR_RUNTIME_CAPTURING;
    }
    if (droppedCount != 0ULL) {
        Response->runtimeFlags |= KSWORD_ARK_CALLBACK_MONITOR_RUNTIME_DROPPED;
    }
    if (InterlockedCompareExchange(&Runtime->Stopping, 0L, 0L) != 0L) {
        Response->runtimeFlags |= KSWORD_ARK_CALLBACK_MONITOR_RUNTIME_STOPPING;
    }
}

BOOLEAN
KswordArkCallbackMonitorIsEnabled(
    _In_ ULONG Category
    )
{
    KSWORD_ARK_CALLBACK_RUNTIME* runtime = KswordArkCallbackGetRuntime();
    ULONG categoryMask = 0UL;

    // 未发布或正在卸载的 runtime 不允许产生新的遥测记录。
    if (runtime == NULL || InterlockedCompareExchange(&runtime->Stopping, 0L, 0L) != 0L) {
        return FALSE;
    }
    categoryMask = (ULONG)InterlockedCompareExchange(&runtime->MonitorCategoryMask, 0L, 0L);
    return ((categoryMask & Category) != 0UL) ? TRUE : FALSE;
}

NTSTATUS
KswordArkCallbackMonitorControl(
    _In_ const KSWORD_ARK_CALLBACK_MONITOR_CONTROL_REQUEST* Request,
    _Out_ KSWORD_ARK_CALLBACK_MONITOR_STATUS_RESPONSE* Response
    )
{
    KSWORD_ARK_CALLBACK_RUNTIME* runtime = KswordArkCallbackGetRuntime();
    ULONG requestedMask = 0UL;
    LONG previousMask = 0L;
    BOOLEAN writerLockHeld = FALSE;
    NTSTATUS status = STATUS_SUCCESS;
    UUID processEpoch = { 0 }; // 新START代次由系统生成，失败保留零并明确不可关联。

    // 所有控制响应都返回完整状态，便于 R3 解释失败原因。
    if (runtime == NULL || Request == NULL || Response == NULL) {
        return STATUS_INVALID_DEVICE_STATE;
    }
    if (Request->version != KSWORD_ARK_CALLBACK_MONITOR_PROTOCOL_VERSION ||
        Request->size < sizeof(*Request)) {
        runtime->MonitorLastStatus = STATUS_REVISION_MISMATCH;
        KswordArkCallbackMonitorFillStatus(runtime, Response);
        return STATUS_REVISION_MISMATCH;
    }

    // START 只接受共享协议声明的六类类别位。
    if (Request->action == KSWORD_ARK_CALLBACK_MONITOR_ACTION_START) {
        requestedMask = Request->categoryMask & KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_ALL;
        if (requestedMask == 0UL) {
            status = STATUS_INVALID_PARAMETER;
        }
        if (NT_SUCCESS(status) &&
            (requestedMask & KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_MINIFILTER) != 0UL) {
            status = KswordARKFileMonitorEnsureFilteringStarted();
        }
        if (NT_SUCCESS(status)) {
            if (KeGetCurrentIrql() == PASSIVE_LEVEL) { // 系统UUID仅允许PASSIVE_LEVEL，不假设WDF调度层级。
                if (!NT_SUCCESS(ExUuidCreate(&processEpoch))) { // 不在系统回调或writer锁中调用。
                    RtlZeroMemory(&processEpoch, sizeof(processEpoch)); // 系统失败不伪造代次，v2明确NO_EPOCH。
                }
            }
            // 控制线程可以等待短暂的单写者临界区；系统回调仍只做 try-lock。
            writerLockHeld = KswordArkCallbackMonitorTryAcquireWriterLockBounded(runtime, KSWORD_ARK_MONITOR_LOCK_CONTROL); // 原锁直接标记控制责任。
            if (!writerLockHeld) {
                status = STATUS_DEVICE_BUSY;
            }
            else {
                (VOID)InterlockedIncrement64(&runtime->MonitorControlSequence); // 先标记控制修改在途，拒绝撕裂的无锁代次快照。
                previousMask = InterlockedCompareExchange(&runtime->MonitorCategoryMask, 0L, 0L);
                if (previousMask == 0L) {
                    // 没有回调可写时才能安全重置整个大 ring。
                    KswordArkCallbackProcessEvidenceReset(runtime); // 先释放实际分配再清空原ring。
                    RtlZeroMemory(runtime->MonitorSlots, sizeof(runtime->MonitorSlots));
                    RtlCopyMemory(runtime->MonitorProcessEpoch, &processEpoch, sizeof(processEpoch)); // 零代次按Unknown处理。
                    (VOID)InterlockedExchange64(&runtime->MonitorLatestSequence, 0LL);
                    (VOID)InterlockedExchange64(&runtime->MonitorDroppedCount, 0LL);
                }
                (VOID)InterlockedExchange(&runtime->MonitorCategoryMask, (LONG)requestedMask);
                if (((ULONG)previousMask ^ requestedMask) & KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_THREAD) { // 原线程类别实际变化才递增。
                    (VOID)InterlockedIncrement64(&runtime->MonitorThreadRevision); // 同原writer锁内发布，读取不会漏掉停启。
                }
                if (((ULONG)previousMask ^ requestedMask) & KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_OBJECT) { // 对象类别实际变化才修改修订。
                    (VOID)InterlockedIncrement64(&runtime->MonitorObjectRevision); // 绑定Pre/Post和独立R3读游标。
                }
                (VOID)InterlockedIncrement64(&runtime->MonitorControlSequence); // 全部代次、环重置及类别修订完成才发布稳定版本。
            }
        }
    }
    else if (Request->action == KSWORD_ARK_CALLBACK_MONITOR_ACTION_STOP) {
        // 与已进入提交临界区的回调同步，STOP 返回后不会再有尾部记录。
        writerLockHeld = KswordArkCallbackMonitorTryAcquireWriterLockBounded(runtime, KSWORD_ARK_MONITOR_LOCK_CONTROL); // 与START使用同一真实锁值。
        if (!writerLockHeld) {
            status = STATUS_DEVICE_BUSY;
        }
        else {
            (VOID)InterlockedIncrement64(&runtime->MonitorControlSequence); // STOP也覆盖类别及修订的同次修改。
            previousMask = InterlockedExchange(&runtime->MonitorCategoryMask, 0L); // 原STOP真正生效前的类别。
            if (((ULONG)previousMask & KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_THREAD) != 0UL) { // 重复STOP不制造修订。
                (VOID)InterlockedIncrement64(&runtime->MonitorThreadRevision); // 原开关变化，不伪造事件丢失计数。
            }
            if (((ULONG)previousMask & KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_OBJECT) != 0UL) { // 原对象来源停止。
                (VOID)InterlockedIncrement64(&runtime->MonitorObjectRevision); // 在途Post不得混入重新启用的来源。
            }
            (VOID)InterlockedIncrement64(&runtime->MonitorControlSequence); // 与START使用同一不回退版本，防止停启ABA。
            status = STATUS_SUCCESS;
        }
    }
    else {
        status = STATUS_INVALID_PARAMETER;
    }

    if (writerLockHeld) {
        (VOID)InterlockedExchange(&runtime->MonitorWriterLock, 0L);
    }
    runtime->MonitorLastStatus = status;
    KswordArkCallbackMonitorFillStatus(runtime, Response);
    return status;
}

NTSTATUS
KswordArkCallbackMonitorQuery(
    _Out_ KSWORD_ARK_CALLBACK_MONITOR_STATUS_RESPONSE* Response
    )
{
    KSWORD_ARK_CALLBACK_RUNTIME* runtime = KswordArkCallbackGetRuntime();

    // 查询是只读快照，不改变类别或游标状态。
    if (runtime == NULL || Response == NULL) {
        return STATUS_INVALID_DEVICE_STATE;
    }
    KswordArkCallbackMonitorFillStatus(runtime, Response);
    return STATUS_SUCCESS;
}

NTSTATUS
KswordArkCallbackMonitorRead(
    _In_ const KSWORD_ARK_CALLBACK_MONITOR_READ_REQUEST* Request,
    _Out_writes_bytes_(OutputBufferLength) KSWORD_ARK_CALLBACK_MONITOR_READ_RESPONSE* Response,
    _In_ size_t OutputBufferLength,
    _Out_ size_t* BytesWrittenOut
    )
{
    KSWORD_ARK_CALLBACK_RUNTIME* runtime = KswordArkCallbackGetRuntime();
    KSWORD_ARK_CALLBACK_MONITOR_SLOT* slot = NULL;
    const size_t responseHeaderSize = FIELD_OFFSET(KSWORD_ARK_CALLBACK_MONITOR_READ_RESPONSE, records);
    ULONGLONG latestSequence = 0ULL;
    ULONGLONG earliestSequence = 0ULL;
    ULONGLONG afterSequence = 0ULL;
    ULONGLONG nextSequence = 0ULL;
    ULONGLONG sequence = 0ULL;
    ULONG outputCapacity = 0UL;
    ULONG requestedCount = 0UL;
    ULONG recordCount = 0UL;
    LONG64 commitBefore = 0LL;
    LONG64 commitAfter = 0LL;

    // 先验证固定协议头和变长输出区边界。
    if (runtime == NULL || Request == NULL || Response == NULL || BytesWrittenOut == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    *BytesWrittenOut = 0U;
    if (Request->version != KSWORD_ARK_CALLBACK_MONITOR_PROTOCOL_VERSION ||
        Request->size < sizeof(*Request)) {
        return STATUS_REVISION_MISMATCH;
    }
    if (OutputBufferLength < responseHeaderSize) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    // 按调用方缓冲、协议默认值和硬上限共同裁剪本次记录数。
    outputCapacity = (ULONG)((OutputBufferLength - responseHeaderSize) /
        sizeof(KSWORD_ARK_CALLBACK_MONITOR_EVENT));
    requestedCount = Request->maxRecords;
    if (requestedCount == 0UL) {
        requestedCount = KSWORD_ARK_CALLBACK_MONITOR_DEFAULT_READ_RECORDS;
    }
    requestedCount = min(requestedCount, KSWORD_ARK_CALLBACK_MONITOR_MAX_READ_RECORDS);
    requestedCount = min(requestedCount, outputCapacity);

    // 只清零真实可写长度，避免大输出缓冲携带旧内核数据。
    RtlZeroMemory(
        Response,
        responseHeaderSize + ((SIZE_T)requestedCount * sizeof(KSWORD_ARK_CALLBACK_MONITOR_EVENT)));
    Response->version = KSWORD_ARK_CALLBACK_MONITOR_PROTOCOL_VERSION;
    Response->size = (ULONG)responseHeaderSize;
    Response->entrySize = sizeof(KSWORD_ARK_CALLBACK_MONITOR_EVENT);
    Response->ringCapacity = KSWORD_ARK_CALLBACK_MONITOR_RING_CAPACITY;
    Response->categoryMask = (ULONG)InterlockedCompareExchange(
        &runtime->MonitorCategoryMask,
        0L,
        0L);
    if (Response->categoryMask != 0UL) {
        Response->runtimeFlags |= KSWORD_ARK_CALLBACK_MONITOR_RUNTIME_CAPTURING;
    }
    Response->droppedCount = (ULONGLONG)InterlockedCompareExchange64(
        &runtime->MonitorDroppedCount,
        0LL,
        0LL);
    if (Response->droppedCount != 0ULL) {
        Response->runtimeFlags |= KSWORD_ARK_CALLBACK_MONITOR_RUNTIME_DROPPED;
    }

    // 快照最新和最早序号，落后调用方按 lostBeforeFirst 精确补账。
    latestSequence = (ULONGLONG)InterlockedCompareExchange64(
        &runtime->MonitorLatestSequence,
        0LL,
        0LL);
    earliestSequence = latestSequence > KSWORD_ARK_CALLBACK_MONITOR_RING_CAPACITY
        ? latestSequence - KSWORD_ARK_CALLBACK_MONITOR_RING_CAPACITY + 1ULL
        : (latestSequence == 0ULL ? 0ULL : 1ULL);
    Response->latestSequence = latestSequence;
    Response->firstAvailableSequence = earliestSequence;
    afterSequence = Request->afterSequence;
    if (afterSequence > latestSequence) {
        afterSequence = 0ULL;
        Response->responseFlags |= KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_OVERFLOW;
    }
    nextSequence = afterSequence;
    if (earliestSequence != 0ULL && afterSequence + 1ULL < earliestSequence) {
        Response->lostBeforeFirst = earliestSequence - (afterSequence + 1ULL);
        Response->responseFlags |= KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_OVERFLOW;
        nextSequence = earliestSequence - 1ULL;
    }

    // 每个槽复制前后核对提交序号；覆盖竞态保留游标，下一次读取再重试或补账。
    sequence = nextSequence + 1ULL;
    while (sequence != 0ULL && sequence <= latestSequence && recordCount < requestedCount) {
        slot = &runtime->MonitorSlots[(sequence - 1ULL) % KSWORD_ARK_CALLBACK_MONITOR_RING_CAPACITY];
        commitBefore = InterlockedCompareExchange64(&slot->CommitSequence, 0LL, 0LL);
        if (commitBefore == (LONG64)sequence) {
            RtlCopyMemory(
                &Response->records[recordCount],
                &slot->Event,
                sizeof(KSWORD_ARK_CALLBACK_MONITOR_EVENT));
            KeMemoryBarrier();
            commitAfter = InterlockedCompareExchange64(&slot->CommitSequence, 0LL, 0LL);
            if (commitAfter == commitBefore && Response->records[recordCount].sequence == sequence) {
                ++recordCount;
            }
            else {
                RtlZeroMemory(
                    &Response->records[recordCount],
                    sizeof(KSWORD_ARK_CALLBACK_MONITOR_EVENT));
                Response->responseFlags |= KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_SNAPSHOT_RACE;
                break;
            }
        }
        else {
            Response->responseFlags |= KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_SNAPSHOT_RACE;
            break;
        }
        nextSequence = sequence;
        ++sequence;
    }

    // 最终长度只包含验证成功的记录。
    Response->returnedCount = recordCount;
    Response->nextSequence = nextSequence;
    if (nextSequence < latestSequence) {
        Response->responseFlags |= KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_MORE_AVAILABLE;
    }
    Response->size = (ULONG)(responseHeaderSize +
        ((SIZE_T)recordCount * sizeof(KSWORD_ARK_CALLBACK_MONITOR_EVENT)));
    *BytesWrittenOut = Response->size;
    return STATUS_SUCCESS;
}
