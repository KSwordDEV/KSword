#include "callback_internal.h" // 原callback运行时；本文件不创建回调、队列、设备或执行原语。

NTKERNELAPI LONGLONG NTAPI PsGetProcessCreateTimeQuadPart(_In_ PEPROCESS Process); // 沿用原对象创建时间导出。

C_ASSERT(sizeof(KSWORD_ARK_THREAD_NOTIFY_FACT) == 96U); // 固定跨R0/R3事实ABI。
C_ASSERT(sizeof(KSWORD_ARK_THREAD_NOTIFY_REQUEST) == 40U); // 固定原READ的v3请求ABI。
C_ASSERT(sizeof(KSWORD_ARK_THREAD_NOTIFY_HEADER) == 120U); // 固定来源覆盖头ABI。
C_ASSERT(sizeof(KSWORD_ARK_THREAD_NOTIFY_RESPONSE) == 6264U); // 完整有界响应ABI。

// 原线程系统回调同步调用；输入原参数，输出拥有型事实，无回调外对象指针。
VOID KswordArkCallbackThreadEvidenceCapture(
    _In_ HANDLE ProcessId, _In_ HANDLE ThreadId, _In_ BOOLEAN Create,
    _Out_ KSWORD_ARK_THREAD_NOTIFY_FACT* Fact)
{
    PETHREAD target = NULL; // 仅本次lookup持有的目标线程引用。
    PETHREAD source = PsGetCurrentThread(); // 原系统回调实际当前线程。
    PEPROCESS sourceProcess = PsGetThreadProcess(source); // 使用真实线程所有者，不将attach上下文冒创建者。
    LARGE_INTEGER frequency = { 0 }; // 同次QPC频率。
    LARGE_INTEGER qpc = KeQueryPerformanceCounter(&frequency); // 原通知时钟，非后续轮询时钟。
    RtlZeroMemory(Fact, sizeof(*Fact)); // 所有未知字段保持零且无strong位。
    KeQuerySystemTimePrecise((PLARGE_INTEGER)&Fact->timeUtc100ns); // 通知采样UTC。
    Fact->receiveQpc = qpc.QuadPart; // 保存原QPC。
    Fact->qpcFrequency = frequency.QuadPart; // 保存原频率。
    Fact->sourcePid = HandleToULong(PsGetProcessId(sourceProcess)); // 原当前线程的真实进程。
    Fact->sourceTid = HandleToULong(PsGetThreadId(source)); // 原当前线程编号。
    Fact->targetPid = HandleToULong(ProcessId); // 原系统通知目标PID。
    Fact->targetTid = HandleToULong(ThreadId); // 原系统通知目标TID。
    Fact->operation = Create ? KSWORD_ARK_THREAD_NOTIFY_CREATE : KSWORD_ARK_THREAD_NOTIFY_EXIT; // 保留原通知类型。
    Fact->sourceProcessCreation = (ULONGLONG)PsGetProcessCreateTimeQuadPart(sourceProcess); // 原对象代次。
    Fact->sourceThreadCreation = (ULONGLONG)PsGetThreadCreateTime(source); // 沿用工程已有的线程时间导出。
    Fact->sourceStatus = STATUS_NOT_FOUND; // 缺代次不能冒已知身份。
    if (Fact->sourceProcessCreation != 0ULL && Fact->sourceThreadCreation != 0ULL) { // 两者均实际取得才置位。
        Fact->flags |= KSWORD_ARK_THREAD_NOTIFY_SOURCE_STRONG; // 来源双强身份。
        Fact->sourceStatus = STATUS_SUCCESS; // 原对象读取成功。
    }
    Fact->targetStatus = PsLookupThreadByThreadId(ThreadId, &target); // 回调内冻结原目标，不在R3按当前TID补代。
    if (NT_SUCCESS(Fact->targetStatus)) { // lookup失败保存原status和弱编号。
        if (PsGetThreadProcessId(target) == ProcessId && PsGetThreadId(target) == ThreadId) { // 核对原通知对象归属。
            Fact->targetProcessCreation = (ULONGLONG)PsGetProcessCreateTimeQuadPart(PsGetThreadProcess(target)); // 原PEPROCESS代次。
            Fact->targetThreadCreation = (ULONGLONG)PsGetThreadCreateTime(target); // 原PETHREAD代次。
            if (Fact->targetProcessCreation != 0ULL && Fact->targetThreadCreation != 0ULL) { // 缺任何代次不授strong。
                Fact->flags |= KSWORD_ARK_THREAD_NOTIFY_TARGET_STRONG; // 精确目标双强身份。
            }
            else { // 零不是合法强实例。
                Fact->targetStatus = STATUS_NOT_FOUND; // 原事实明确身份不完整。
            }
        }
        else { // 原参数与对象不相符时拒绝关联。
            Fact->targetStatus = STATUS_INVALID_CID; // 不发布错误目标代次。
        }
        ObDereferenceObject(target); // 本次唯一lookup引用在回调内归还。
    }
}

// 原READ v3业务；复用原writer锁和原环，不能暂停/恢复/创建任何目标线程。
NTSTATUS KswordArkCallbackThreadEvidenceRead(
    _In_ const KSWORD_ARK_THREAD_NOTIFY_REQUEST* Request,
    _Out_ KSWORD_ARK_THREAD_NOTIFY_RESPONSE* Response,
    _Out_ size_t* BytesReturned)
{
    KSWORD_ARK_CALLBACK_RUNTIME* runtime = KswordArkCallbackGetRuntime(); // 原运行时，由既有IOCTL寿命保护。
    KSWORD_ARK_THREAD_NOTIFY_HEADER* header = &Response->header; // 已由模块WDF适配验证的系统输出缓冲。
    static const UCHAR empty[16] = { 0 }; // 零只表示未绑定代次。
    ULONGLONG index = 0ULL; // 原环下一检查序号。
    ULONG examined = 0UL; // 本次检查额度，不以过滤后记录数无限排空全环。
    BOOLEAN probe = FALSE; // 零额度仅返回真实源状态。
    *BytesReturned = 0U; // 失败不发布半条响应。
    if (runtime == NULL || Request->version != KSWORD_ARK_THREAD_NOTIFY_VERSION ||
        Request->size != sizeof(*Request) || Request->flags != 0UL ||
        Request->maxRecords > KSWORD_ARK_THREAD_NOTIFY_MAX_RECORDS) { // 核验原请求ABI及固定额度。
        return STATUS_INVALID_PARAMETER; // 不回退v1或猜测调用者意图。
    }
    probe = Request->maxRecords == 0UL ? TRUE : FALSE; // 明确探测与消费资格分离。
    if ((probe && Request->afterSequence != 0ULL) ||
        (!probe && RtlCompareMemory(Request->expectedEpoch, empty, sizeof(empty)) == sizeof(empty))) { // 正式读取必须绑定实际代次。
        return STATUS_INVALID_PARAMETER; // 不允许裸序号跨重启读取。
    }
    if (!KswordArkCallbackMonitorTryAcquireWriterLockBounded(runtime, KSWORD_ARK_MONITOR_LOCK_THREAD_READ)) { // 原CAS同时发布实际v3读者身份。
        return STATUS_DEVICE_BUSY; // 争用不解释为成功空结果。
    }
    RtlZeroMemory(Response, sizeof(*Response)); // 所有未用记录为零，不泄漏系统缓冲内容。
    header->version = KSWORD_ARK_THREAD_NOTIFY_VERSION; // 标明v3完整响应。
    header->size = (ULONG)sizeof(*Response); // 显式有界转换。
    header->requestedAfter = Request->afterSequence; // 绑定原请求游标。
    header->nextSequence = Request->afterSequence; // 诊断失败不推进消费水位。
    header->categoryMask = (ULONG)InterlockedCompareExchange(&runtime->MonitorCategoryMask, 0L, 0L); // 原实际启用类别。
    header->registeredMask = (runtime->RegisteredCallbacksMask & KSWORD_ARK_CALLBACK_REGISTERED_THREAD) != 0UL
        ? KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_THREAD : 0UL; // 仅声明已成功注册的线程通知。
    header->latestSequence = (ULONGLONG)InterlockedCompareExchange64(&runtime->MonitorLatestSequence, 0LL, 0LL); // 原锁内固定上界。
    header->droppedCount = (ULONGLONG)InterlockedCompareExchange64(&runtime->MonitorDroppedCount, 0LL, 0LL); // 原争用累计。
    header->categoryRevision = (ULONGLONG)InterlockedCompareExchange64(&runtime->MonitorThreadRevision, 0LL, 0LL); // 原线程类别实际开关修订。
    header->firstAvailableSequence = header->latestSequence == 0ULL ? 0ULL :
        header->latestSequence >= KSWORD_ARK_CALLBACK_MONITOR_RING_CAPACITY
        ? header->latestSequence - KSWORD_ARK_CALLBACK_MONITOR_RING_CAPACITY + 1ULL : 1ULL; // 原环保留范围。
    RtlCopyMemory(header->captureEpoch, runtime->MonitorProcessEpoch, sizeof(header->captureEpoch)); // 沿用原START代次。
    RtlCopyMemory(header->requestedEpoch, Request->expectedEpoch, sizeof(header->requestedEpoch)); // 请求原代次完整回显。
    if (RtlCompareMemory(header->captureEpoch, empty, sizeof(empty)) == sizeof(empty)) { // 没有真实代次不能消费。
        header->state = KSWORD_ARK_THREAD_NOTIFY_NO_EPOCH; // 明确不可用。
    }
    else if (!probe && RtlCompareMemory(header->captureEpoch, Request->expectedEpoch, sizeof(header->captureEpoch)) != sizeof(header->captureEpoch)) { // 原监控重开。
        header->state = KSWORD_ARK_THREAD_NOTIFY_EPOCH_CHANGED; // 不拼接另一代次。
    }
    else if ((header->categoryMask & KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_THREAD) == 0UL ||
        header->registeredMask == 0UL || InterlockedCompareExchange(&runtime->Stopping, 0L, 0L) != 0L) { // 原监控停采或注册失败。
        header->state = KSWORD_ARK_THREAD_NOTIFY_DISABLED; // 不把停采冒作零事件。
    }
    else if (!probe) { // 仅正式已绑定读取检查实际原环。
        if (Request->afterSequence > header->latestSequence) { // 同代倒退属于异常。
            header->responseFlags |= KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_SNAPSHOT_RACE; // 让R3终止自动发现。
        }
        else {
            if (header->firstAvailableSequence != 0ULL && header->nextSequence < header->firstAvailableSequence - 1ULL) { // 原游标被覆盖。
                header->lostBeforeFirst = header->firstAvailableSequence - 1ULL - header->nextSequence; // 精确丢失前缀。
                header->nextSequence = header->firstAvailableSequence - 1ULL; // 仅报告被覆盖的原前缀，不伪造记录。
                header->responseFlags |= KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_OVERFLOW; // 覆盖独立于争用累计。
            }
            while (header->nextSequence < header->latestSequence && examined < Request->maxRecords) { // 有界检查原槽。
                KSWORD_ARK_CALLBACK_MONITOR_SLOT* slot = NULL; // 仅锁内借原槽。
                index = header->nextSequence + 1ULL; // 原序号递增。
                slot = &runtime->MonitorSlots[(ULONG)((index - 1ULL) % KSWORD_ARK_CALLBACK_MONITOR_RING_CAPACITY)]; // 原环映射。
                if ((ULONGLONG)slot->CommitSequence != index) { // 不跳过未核验槽。
                    header->responseFlags |= KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_SNAPSHOT_RACE; // 显式断连续性。
                    break; // 保留最后已检查游标。
                }
                if (slot->Event.category == KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_THREAD) { // 只返回原线程通知事实。
                    Response->records[header->returnedCount] = slot->ThreadFact; // 原事实同槽提交，无R3补写。
                    ++header->returnedCount; // 不超过本次检查额度64。
                }
                header->nextSequence = index; // 其它类别也消耗原环序号。
                ++examined; // 每槽消耗一次额度。
            }
            if (header->nextSequence < header->latestSequence) { // 尚有原生待检查前缀。
                header->responseFlags |= KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_MORE_AVAILABLE; // 原worker下轮继续，不在本次阻塞。
            }
        }
    }
    *BytesReturned = sizeof(*Response); // 完整有界响应才发布。
    (VOID)InterlockedExchange(&runtime->MonitorWriterLock, 0L); // 所有成功持锁路径共用唯一归还点。
    return STATUS_SUCCESS; // state与loss独立解释，不冒采集覆盖成功。
}
