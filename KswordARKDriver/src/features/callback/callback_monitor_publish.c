#include "callback_internal.h" // 同一环/原锁/原事实协议，不增加队列或采集来源。

// 输入回调内仍有效的Unicode字段；输出有界、NUL结尾的旧v1字段及实际存在/截断标志。
static VOID KswordArkCallbackMonitorCopyUnicode(_In_opt_ PCUNICODE_STRING Source,
    _Out_writes_(DestinationChars) PWCHAR Destination, _In_ ULONG DestinationChars,
    _In_ ULONG PresentFlag, _In_ ULONG TruncatedFlag, _Inout_ ULONG* EventFlags)
{
    ULONG sourceChars = 0UL; // 原Unicode字节长度换算字符数。
    ULONG copyChars = 0UL; // 只复制固定wire实际可容纳的字符。
    Destination[0] = L'\0'; // 调用方固定数组始终非空，空字段仍NUL结尾。
    if (Source == NULL || Source->Buffer == NULL || Source->Length == 0U) { // 与原v1缺字段语义一致。
        return; // 不为缺失字段增加存在位。
    }
    sourceChars = (ULONG)(Source->Length / sizeof(WCHAR)); // 原UNICODE_STRING长度以字节计。
    copyChars = min(sourceChars, DestinationChars - 1UL); // 留出真实终止符位置。
    if (copyChars != 0UL) { // 非空正文仅在当前回调内复制。
        RtlCopyMemory(Destination, Source->Buffer, (SIZE_T)copyChars * sizeof(WCHAR)); // 源指针不跨回调存活。
    }
    Destination[copyChars] = L'\0'; // 完整及截断结果都安全终止。
    *EventFlags |= PresentFlag; // 仅原字段真实存在才置位。
    if (copyChars < sourceChars) { // 保留旧v1固定显示截断事实。
        *EventFlags |= TruncatedFlag; // 不外推到独立v2完整命令行。
    }
}

// 输入原回调值和可选完成事实；输出局部1264字节事件，不接触原环/锁/对象生命周期。
static VOID KswordArkCallbackMonitorPrepareEvent(_In_ const KSWORD_ARK_CALLBACK_MONITOR_EVENT_INPUT* Input,
    _In_opt_ const KSWORD_ARK_OBJECT_HANDLE_FACT* ObjectFact, _Out_ KSWORD_ARK_CALLBACK_MONITOR_EVENT* Event)
{
    RtlZeroMemory(Event, sizeof(*Event)); // 在持锁前清零全部wire字节，不增加池分配。
    Event->version = KSWORD_ARK_CALLBACK_MONITOR_PROTOCOL_VERSION; // 旧v1协议及尺寸保持。
    Event->size = (ULONG)sizeof(*Event); // 固定有界转换。
    if (ObjectFact != NULL) { // Post已采集完成UTC，不在发布临界区再次采样。
        Event->timeUtc100ns = ObjectFact->timeUtc100ns; // 与同槽原完成事实共享原采样时刻。
    }
    else { // 其它旧类别仍在本回调中取得真实UTC。
        KeQuerySystemTimePrecise((PLARGE_INTEGER)&Event->timeUtc100ns); // 时钟查询不再占用发布锁。
    }
    Event->category = Input->Category; // 保留原类别。
    Event->operation = Input->Operation; // 保留原操作。
    Event->flags = Input->Flags; // 保留原状态资格。
    Event->resultStatus = Input->ResultStatus; // 原调用结果不重解释。
    Event->originatingProcessId = Input->OriginatingProcessId; // 原发起者PID。
    Event->originatingThreadId = Input->OriginatingThreadId; // 原发起者TID。
    Event->targetProcessId = Input->TargetProcessId; // 原目标PID。
    Event->targetThreadId = Input->TargetThreadId; // 原目标TID。
    Event->parentProcessId = Input->ParentProcessId; // 声明父与创建者保持分离。
    Event->sessionId = Input->SessionId; // 原会话编号。
    Event->originalAccess = Input->OriginalAccess; // 原请求权限。
    Event->desiredAccess = Input->DesiredAccess; // 原有效权限，Post时为实际授予。
    Event->objectType = Input->ObjectType; // 原对象类型。
    Event->detailCode = Input->DetailCode; // 原细分码。
    Event->address = Input->Address; // 原地址字段不获执行资格。
    Event->regionSize = Input->RegionSize; // 原范围字段。
    if (Event->originatingProcessId <= 4UL) { // 沿用旧系统进程标志。
        Event->flags |= KSWORD_ARK_CALLBACK_MONITOR_EVENT_FLAG_SYSTEM_PROCESS; // 不授强代次身份。
    }
    KswordArkCallbackMonitorCopyUnicode(Input->ProcessName, Event->processName, RTL_NUMBER_OF(Event->processName),
        KSWORD_ARK_CALLBACK_MONITOR_EVENT_FLAG_PROCESS_NAME_PRESENT,
        KSWORD_ARK_CALLBACK_MONITOR_EVENT_FLAG_PROCESS_NAME_TRUNCATED, &Event->flags); // 字符串复制在锁外完成。
    KswordArkCallbackMonitorCopyUnicode(Input->Path, Event->path, RTL_NUMBER_OF(Event->path),
        KSWORD_ARK_CALLBACK_MONITOR_EVENT_FLAG_PATH_PRESENT,
        KSWORD_ARK_CALLBACK_MONITOR_EVENT_FLAG_PATH_TRUNCATED, &Event->flags); // 仍使用当前回调有效的原字段。
}

// 全类别唯一发布正文；准备在锁外，原槽释放/事实绑定/序号提交仍在一次try-lock保护下。
static VOID KswordArkCallbackMonitorPublishCore(_In_ const KSWORD_ARK_CALLBACK_MONITOR_EVENT_INPUT* Input,
    _In_opt_ PEPROCESS Process, _In_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo,
    _In_opt_ const KSWORD_ARK_THREAD_NOTIFY_FACT* ThreadFact, _In_opt_ const KSWORD_ARK_OBJECT_HANDLE_FACT* ObjectFact,
    _In_reads_opt_(16) const UCHAR* ObjectEpoch, _In_ ULONGLONG ObjectRevision)
{
    KSWORD_ARK_CALLBACK_RUNTIME* runtime = KswordArkCallbackGetRuntime(); // 原回调生命周期保护的运行时。
    KSWORD_ARK_CALLBACK_MONITOR_EVENT prepared; // 单个1264字节局部拥有型事件，无新分配/等待。
    KSWORD_ARK_CALLBACK_MONITOR_SLOT* slot = NULL; // 只在取得原锁后引用被替换槽。
    ULONGLONG sequence = 0ULL; // 仅持锁后分配原环连续序号。
    if (runtime == NULL || Input == NULL || !KswordArkCallbackMonitorIsEnabled(Input->Category)) { // 关闭类别仍锁外早拒绝。
        return; // 不复制关闭来源的字符串。
    }
    KswordArkCallbackMonitorPrepareEvent(Input, ObjectFact, &prepared); // 不持原锁的耗时准备，不冻结原环状态。
    if (!KswordArkCallbackMonitorBeginPublish(runtime, Input->Category, ObjectFact != NULL ? TRUE : FALSE,
        ObjectEpoch, ObjectRevision)) { // 准入仍执行原控制复核及Pre/Post代次核验。
        return; // 原因记账已完成，未持锁也不发布半条事实。
    }
    sequence = (ULONGLONG)InterlockedCompareExchange64(&runtime->MonitorLatestSequence, 0LL, 0LL) + 1ULL; // 原环唯一序号。
    slot = &runtime->MonitorSlots[(ULONG)((sequence - 1ULL) % KSWORD_ARK_CALLBACK_MONITOR_RING_CAPACITY)]; // 原固定环映射。
    (VOID)InterlockedExchange64(&slot->CommitSequence, -((LONG64)sequence)); // 更新槽先标记未提交。
    KswordArkCallbackProcessEvidenceClear(slot); // 原v2指针及其读取仍由原锁保护，不移出生命周期边界。
    slot->Event = prepared; // 临界区只复制已经准备好的固定wire。
    slot->Event.sequence = sequence; // 真实序号必须在原锁内绑定，不能预分配或跳号。
    if (Process != NULL && CreateInfo != NULL) { // 原进程创建独立命令行能力仍完整保留。
        KswordArkCallbackProcessEvidenceCapture(slot, runtime, Process, CreateInfo); // 仅该来源需要的指针及分配仍在原生命周期内。
    }
    if (ThreadFact != NULL && Input->Category == KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_THREAD) { // 同槽原线程事实。
        slot->ThreadFact = *ThreadFact; // 原强身份及时钟不改写。
        slot->ThreadFact.sequence = sequence; // 绑定同一次原环提交。
    }
    if (ObjectFact != NULL && Input->Category == KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_OBJECT) { // 同槽原完成事实。
        slot->ObjectFact = *ObjectFact; // 原Pre身份/Post状态保持。
        slot->ObjectFact.sequence = sequence; // 不由R3补原序号。
    }
    KeMemoryBarrier(); // 完整正文先于提交序号公开。
    (VOID)InterlockedExchange64(&slot->CommitSequence, (LONG64)sequence); // 原槽完成提交。
    (VOID)InterlockedExchange64(&runtime->MonitorLatestSequence, (LONG64)sequence); // 只公开连续已提交上界。
    (VOID)InterlockedExchange(&runtime->MonitorWriterLock, 0L); // 归还原唯一发布锁。
}

// 旧v1类别发布入口；输入原回调字段，输出仍是同一原环事件。
VOID KswordArkCallbackMonitorPublish(_In_ const KSWORD_ARK_CALLBACK_MONITOR_EVENT_INPUT* Input)
{
    KswordArkCallbackMonitorPublishCore(Input, NULL, NULL, NULL, NULL, NULL, 0ULL); // 不构造其它独立事实。
}

// 原进程创建入口；原Process/CreateInfo不跨本次同步回调存活。
VOID KswordArkCallbackMonitorPublishProcessCreate(_In_ const KSWORD_ARK_CALLBACK_MONITOR_EVENT_INPUT* Input,
    _In_ PEPROCESS Process, _In_ PPS_CREATE_NOTIFY_INFO CreateInfo)
{
    KswordArkCallbackMonitorPublishCore(Input, Process, CreateInfo, NULL, NULL, NULL, 0ULL); // 沿用原v2捕获生命周期。
}

// 原线程通知入口；输入已取得的强事实，输出同槽绑定的原序号。
VOID KswordArkCallbackMonitorPublishThread(_In_ const KSWORD_ARK_CALLBACK_MONITOR_EVENT_INPUT* Input,
    _In_ const KSWORD_ARK_THREAD_NOTIFY_FACT* Fact)
{
    KswordArkCallbackMonitorPublishCore(Input, NULL, NULL, Fact, NULL, NULL, 0ULL); // 不新增通知来源。
}

// 原对象Post入口；只有同代次/修订准入成功才输出完成事实。
VOID KswordArkCallbackMonitorPublishObject(_In_ const KSWORD_ARK_CALLBACK_MONITOR_EVENT_INPUT* Input,
    _In_ const KSWORD_ARK_OBJECT_HANDLE_FACT* Fact, _In_reads_(16) const UCHAR* Epoch, _In_ ULONGLONG Revision)
{
    KswordArkCallbackMonitorPublishCore(Input, NULL, NULL, NULL, Fact, Epoch, Revision); // 与旧v1及其他类别共用原提交链。
}
