#include "callback_internal.h" // 复用原callback运行时和分配器，不建立第二采集器。

NTKERNELAPI LONGLONG NTAPI PsGetProcessCreateTimeQuadPart(_In_ PEPROCESS Process); // 原对象创建时间，不按PID重新查询。

#define KSWORD_ARK_CALLBACK_TAG_COMMAND 'cCbK' // 命令行正文单独标签，按真实长度分配与释放。
C_ASSERT(sizeof(KSWORD_ARK_PROCESS_CREATE_FACT_REQUEST) == 40U); // 固定v2请求ABI。
C_ASSERT(sizeof(KSWORD_ARK_PROCESS_CREATE_FACT_HEADER) == 144U); // 小头不内嵌64KiB字符串。

// 清除一槽的实际正文；调用方持原writer锁或已经注销所有回调。
VOID KswordArkCallbackProcessEvidenceClear(_Inout_ KSWORD_ARK_CALLBACK_MONITOR_SLOT* Slot)
{
    if (Slot->ProcessCommandLine != NULL) { // 只有真实分配的进程正文才需释放。
        ExFreePoolWithTag(Slot->ProcessCommandLine, KSWORD_ARK_CALLBACK_TAG_COMMAND); // 先释放旧分配再覆盖槽。
        Slot->ProcessCommandLine = NULL; // 防止重置或卸载再次释放。
    }
    RtlZeroMemory(&Slot->ProcessFact, sizeof(Slot->ProcessFact)); // 非创建槽保持没有独立事实。
    RtlZeroMemory(&Slot->ThreadFact, sizeof(Slot->ThreadFact)); // 任意覆盖/重置/卸载同时清原线程事实。
    RtlZeroMemory(&Slot->ObjectFact, sizeof(Slot->ObjectFact)); // 任意覆盖后不得把旧完成事实绑定新序号。
}

// 原监控重置和卸载共用清理；不修改旧控制协议或线程记录。
VOID KswordArkCallbackProcessEvidenceReset(_Inout_ KSWORD_ARK_CALLBACK_RUNTIME* Runtime)
{
    ULONG index = 0UL; // 原固定环槽索引，不创建额外队列。
    for (index = 0UL; index < KSWORD_ARK_CALLBACK_MONITOR_RING_CAPACITY; ++index) { // 只在重置或卸载遍历。
        KswordArkCallbackProcessEvidenceClear(&Runtime->MonitorSlots[index]); // 逐槽释放实际分配。
    }
}

// 系统创建回调内同步冻结；原PEPROCESS和CreateInfo只在本调用使用。
VOID KswordArkCallbackProcessEvidenceCapture(_Inout_ KSWORD_ARK_CALLBACK_MONITOR_SLOT* Slot,
    _In_ KSWORD_ARK_CALLBACK_RUNTIME* Runtime, _In_ PEPROCESS Process, _In_ PPS_CREATE_NOTIFY_INFO CreateInfo)
{
    KSWORD_ARK_PROCESS_CREATE_FACT_HEADER* fact = &Slot->ProcessFact; // 原槽的小型事实头。
    PCUNICODE_STRING command = CreateInfo->CommandLine; // 系统提供的原命令行，不读PEB或API请求。
    LARGE_INTEGER frequency = { 0 }; // 同次QPC频率，显式归档时间基准。
    LARGE_INTEGER qpc = KeQueryPerformanceCounter(&frequency); // 原创建回调时间，不挪到后续查询时。
    fact->version = KSWORD_ARK_PROCESS_CREATE_FACT_VERSION; // 标明独立v2事实能力。
    fact->size = (ULONG)sizeof(*fact); // 失败和真实空命令行均有完整事实头。
    fact->availability = KSWORD_ARK_PROCESS_CREATE_FOUND; // 原回调事实已留存，正文状态另行判断。
    RtlCopyMemory(fact->captureEpoch, Runtime->MonitorProcessEpoch, sizeof(fact->captureEpoch)); // 原监控代次随事实冻结。
    fact->sequence = Slot->Event.sequence; // 与本次原环事件使用同一序号。
    fact->timeUtc100ns = Slot->Event.timeUtc100ns; // 同一次原发布的UTC采样值。
    fact->receiveQpc = qpc.QuadPart; // 原回调QPC值。
    fact->qpcFrequency = frequency.QuadPart; // 原回调QPC频率。
    fact->processCreationTime = (ULONGLONG)PsGetProcessCreateTimeQuadPart(Process); // 直接取原对象创建代次。
    if (fact->processCreationTime != 0ULL) { // 时间未知时不宣称强身份已知。
        fact->flags |= KSWORD_ARK_PROCESS_CREATE_IDENTITY_PRESENT; // 保留真实取得的强身份资格。
    }
    fact->targetProcessId = Slot->Event.targetProcessId; // 目标来自原系统回调参数。
    fact->parentProcessId = Slot->Event.parentProcessId; // 父PID和创建者分别记录。
    fact->originatingProcessId = Slot->Event.originatingProcessId; // 原创建者PID。
    fact->originatingThreadId = Slot->Event.originatingThreadId; // 原创建者TID。
    fact->creationStatusAtNotify = CreateInfo->CreationStatus; // 仅当前回调所见，后续仍可能否决创建。
    if (command == NULL) { // 系统未提供命令行，不冒完整空字符串。
        fact->commandLineState = KSWORD_ARK_PROCESS_COMMAND_MISSING; // 显式缺字段。
        fact->copyStatus = STATUS_NOT_FOUND; // 缺字段与成功空命令行分离。
        return; // 不进行旁路查询或默认补值。
    }
    fact->originalBytes = command->Length; // 即使格式错误也保留原长度。
    if ((command->Length % sizeof(WCHAR)) != 0U || command->Length > command->MaximumLength ||
        (command->Length != 0U && command->Buffer == NULL)) { // 只拒绝原结构错误，不增加分析裁剪门槛。
        fact->commandLineState = KSWORD_ARK_PROCESS_COMMAND_INVALID; // 原字段格式错误保持可诊断。
        fact->copyStatus = STATUS_INVALID_BUFFER_SIZE; // 保存真实复制前拒绝原因。
        return; // 不从错误字段推导空正文。
    }
    if (command->Length != 0U) { // 真实空字段允许完整且无需分配。
        Slot->ProcessCommandLine = (PWCHAR)KswordArkAllocateNonPaged(command->Length, KSWORD_ARK_CALLBACK_TAG_COMMAND); // 只分配原长度。
        if (Slot->ProcessCommandLine == NULL) { // 实际池资源失败，不静默裁剪。
            fact->commandLineState = KSWORD_ARK_PROCESS_COMMAND_NO_MEMORY; // 保存资源失败事实。
            fact->copyStatus = STATUS_INSUFFICIENT_RESOURCES; // 与缺失和空值区分。
            return; // 原事件仍提交，其命令行保持Unknown。
        }
        __try { // 源指针仅在当前系统回调内读取，异常明确落事实头。
            RtlCopyMemory(Slot->ProcessCommandLine, command->Buffer, command->Length); // 同步原始UTF-16LE字节，不加终止符。
        }
        __except (EXCEPTION_EXECUTE_HANDLER) { // 不让取证读取故障逃出系统回调。
            fact->commandLineState = KSWORD_ARK_PROCESS_COMMAND_READ_FAILED; // 不发布部分或未初始化正文。
            fact->copyStatus = (NTSTATUS)GetExceptionCode(); // 显式保留原异常位模式，避免unsigned到NTSTATUS隐式转换告警。
            ExFreePoolWithTag(Slot->ProcessCommandLine, KSWORD_ARK_CALLBACK_TAG_COMMAND); // 失败立即释放本次实际分配。
            Slot->ProcessCommandLine = NULL; // 原槽后续清理不重复释放。
            return; // capturedBytes保持零，不能冒成功空值。
        }
    }
    fact->commandLineState = KSWORD_ARK_PROCESS_COMMAND_COMPLETE; // 仅完整复制或真实零长度到达。
    fact->copyStatus = STATUS_SUCCESS; // 成功语义来自实际复制路径。
    fact->capturedBytes = command->Length; // 不按固定字符门槛截短。
    fact->size += fact->capturedBytes; // wire正文实际长度，不含虚构终止符。
}

// 判断原生代次是否不可得；零代次永不用于精确关联。
static BOOLEAN KswordArkCallbackProcessEpochEmpty(_In_reads_(16) const UCHAR* Epoch)
{
    static const UCHAR empty[16] = { 0 }; // 全零只表示Unknown，不作为合法源代次。
    return RtlCompareMemory(Epoch, empty, sizeof(empty)) == sizeof(empty) ? TRUE : FALSE; // 显式BOOLEAN，避免比较表达式隐式收窄告警。
}

// 原READ v2精确读取；原writer锁同时保护槽覆盖和字符串生命周期。
NTSTATUS KswordArkCallbackProcessEvidenceRead(_In_ const KSWORD_ARK_PROCESS_CREATE_FACT_REQUEST* Request,
    _Out_writes_bytes_(OutputBufferLength) KSWORD_ARK_PROCESS_CREATE_FACT_HEADER* Response,
    _In_ size_t OutputBufferLength, _Out_ size_t* BytesWrittenOut)
{
    KSWORD_ARK_CALLBACK_RUNTIME* runtime = KswordArkCallbackGetRuntime(); // 复用原监控运行时。
    KSWORD_ARK_CALLBACK_MONITOR_SLOT* slot = NULL; // 只在原锁内引用实际槽。
    ULONGLONG latest = 0ULL; // 本次读取时的原环上界。
    NTSTATUS status = STATUS_SUCCESS; // 缓冲不足或锁忙明确失败，不返回成功空事实。
    *BytesWrittenOut = 0U; // 所有失败路径不发布未完成正文。
    if (runtime == NULL) { // 未初始化能力不是空采集。
        return STATUS_INVALID_DEVICE_STATE; // 交原调用方保存真实IO失败。
    }
    if (Request->version != KSWORD_ARK_PROCESS_CREATE_FACT_VERSION || Request->size != sizeof(*Request) ||
        Request->flags != 0UL || Request->reserved0 != 0UL ||
        (Request->sequence != 0ULL && KswordArkCallbackProcessEpochEmpty(Request->expectedEpoch))) { // 精确序号必须绑定真实原生代次。
        return STATUS_INVALID_PARAMETER; // 不允许按同PID/同序号猜测另一代次。
    }
    if (OutputBufferLength < sizeof(*Response)) { // 固定头也不足时不写任何输出。
        return STATUS_BUFFER_TOO_SMALL; // 调用方须使用协议完整容量。
    }
    if (!KswordArkCallbackMonitorTryAcquireWriterLockBounded(runtime, KSWORD_ARK_MONITOR_LOCK_PROCESS_READ)) { // 原CAS同时发布实际v2读者身份。
        return STATUS_DEVICE_BUSY; // 真实资源争用不是缺失或空命令行。
    }
    RtlZeroMemory(Response, sizeof(*Response)); // 诊断响应没有遗留字段或池内容。
    latest = (ULONGLONG)InterlockedCompareExchange64(&runtime->MonitorLatestSequence, 0LL, 0LL); // 在原锁内冻结上界。
    Response->availability = KSWORD_ARK_PROCESS_CREATE_STATUS_ONLY; // 零序号只查询源代次。
    if (KswordArkCallbackProcessEpochEmpty(runtime->MonitorProcessEpoch)) { // 系统未产生有效代次。
        Response->availability = KSWORD_ARK_PROCESS_CREATE_NO_EPOCH; // 明确Unknown，不凭序号关联。
    }
    else if (Request->sequence != 0ULL) { // 非零请求必须精确匹配当前代次及原槽。
        if (RtlCompareMemory(Request->expectedEpoch, runtime->MonitorProcessEpoch, sizeof(Request->expectedEpoch)) != sizeof(Request->expectedEpoch)) { // 先拒绝跨代。
            Response->availability = KSWORD_ARK_PROCESS_CREATE_EPOCH_CHANGED; // 不能把同序号新事实当旧事实。
        }
        else if (Request->sequence > latest || latest - Request->sequence >= KSWORD_ARK_CALLBACK_MONITOR_RING_CAPACITY) { // 明确不在保留区间。
            Response->availability = KSWORD_ARK_PROCESS_CREATE_NOT_RETAINED; // 覆盖/尚未提交保持缺失语义。
        }
        else { // 只有原代次保留区间中的确切序号才访问槽。
            slot = &runtime->MonitorSlots[(ULONG)((Request->sequence - 1ULL) % KSWORD_ARK_CALLBACK_MONITOR_RING_CAPACITY)]; // 与原ring同一映射。
            if ((ULONGLONG)slot->CommitSequence != Request->sequence) { // 避免未提交或已复用槽。
                Response->availability = KSWORD_ARK_PROCESS_CREATE_NOT_RETAINED; // 不返回其它对象事实。
            }
            else if (slot->ProcessFact.version != KSWORD_ARK_PROCESS_CREATE_FACT_VERSION) { // 原槽是线程/退出/其它类别。
                Response->availability = KSWORD_ARK_PROCESS_CREATE_NOT_PROCESS; // 不把普通callback冒作创建事实。
            }
            else if (OutputBufferLength < slot->ProcessFact.size) { // 不按调用方小缓冲截断命令行。
                status = STATUS_BUFFER_TOO_SMALL; // 保持完整或明确失败。
            }
            else { // 原锁内复制小头和真实正文，期间覆盖方只能记真实丢失。
                *Response = slot->ProcessFact; // 原采样时间/身份/状态保持不变。
                if (Response->capturedBytes != 0UL) { // 只有实际完整正文才有分配。
                    RtlCopyMemory((PUCHAR)Response + sizeof(*Response), slot->ProcessCommandLine, Response->capturedBytes); // 不补终止符或替换非法Unicode。
                }
            }
        }
    }
    Response->version = KSWORD_ARK_PROCESS_CREATE_FACT_VERSION; // 所有成功诊断响应都可严格识别。
    Response->size = (ULONG)sizeof(*Response) + Response->capturedBytes; // 仅实际正文计入wire长度。
    RtlCopyMemory(Response->requestedEpoch, Request->expectedEpoch, sizeof(Response->requestedEpoch)); // 保留请求原代次，包括跨代失败。
    RtlCopyMemory(Response->captureEpoch, runtime->MonitorProcessEpoch, sizeof(Response->captureEpoch)); // 本次实际监控代次。
    Response->sequence = Request->sequence; // 失败也保留精确请求序号。
    Response->latestSequence = latest; // 独立查询上界，不伪装回调时间。
    Response->droppedCount = (ULONGLONG)InterlockedCompareExchange64(&runtime->MonitorDroppedCount, 0LL, 0LL); // 原争用累计单独保留。
    if (NT_SUCCESS(status)) { // 只有完整响应才公开字节数。
        *BytesWrittenOut = Response->size; // 一次IO完整返回头及实际正文。
    }
    (VOID)InterlockedExchange(&runtime->MonitorWriterLock, 0L); // 所有持锁路径在此释放原锁。
    return status; // 保留缓冲等实际失败。
}
