#include "callback_internal.h" // 复用唯一callback运行时，不建立旁路回调或设备。

NTKERNELAPI LONGLONG NTAPI PsGetProcessCreateTimeQuadPart(_In_ PEPROCESS Process); // 原对象代次导出。
#define KSWORD_ARK_CALLBACK_TAG_OBJECT 'oCbK' // 单次Pre/Post配对上下文标签。

C_ASSERT(sizeof(KSWORD_ARK_OBJECT_HANDLE_FACT) == 136U); // 固定R0/R3完成事实ABI。
C_ASSERT(sizeof(KSWORD_ARK_OBJECT_HANDLE_REQUEST) == 40U); // 固定有界请求ABI。
C_ASSERT(sizeof(KSWORD_ARK_OBJECT_HANDLE_HEADER) == 120U); // 独立对象类别状态头ABI。
C_ASSERT(sizeof(KSWORD_ARK_OBJECT_HANDLE_RESPONSE) == 4472U); // 完整响应不超过固定上限。

typedef struct _KSWORD_ARK_OBJECT_PENDING
{
    KSWORD_ARK_OBJECT_HANDLE_FACT Fact; // 原PreOperation冻结的纯值，不持有PEPROCESS/PETHREAD。
    UCHAR Epoch[16]; // 原监控代次，完成时不得切到新START。
    ULONGLONG Revision; // 原对象类别修订，停启间隙不可穿越。
} KSWORD_ARK_OBJECT_PENDING;

// 原PreOperation末端调用；输入系统对象及参数，输出本次CallContext供对应Post消费。
VOID KswordArkCallbackObjectEvidenceBegin(_Inout_ POB_PRE_OPERATION_INFORMATION Information)
{
    KSWORD_ARK_CALLBACK_RUNTIME* runtime = KswordArkCallbackGetRuntime(); // 原回调注册所保护的运行时。
    KSWORD_ARK_OBJECT_PENDING* pending = NULL; // 本次唯一池分配，仅成功配对后交给Post释放。
    KSWORD_ARK_OBJECT_HANDLE_FACT* fact = NULL; // pending内的拥有型事实，不指向原对象。
    PETHREAD actor = PsGetCurrentThread(); // 发起操作的原线程。
    PEPROCESS actorProcess = PsGetThreadProcess(actor); // 线程实际归属，不用attach上下文冒充。
    PEPROCESS targetProcess = NULL; // 仅本次回调内借用的目标进程。
    PEPROCESS recipient = NULL; // 接收句柄的原进程对象。
    PEPROCESS duplicateSource = NULL; // 复制来源句柄表的原进程。
    LARGE_INTEGER frequency = { 0 }; // 原QPC频率。
    LARGE_INTEGER qpc = KeQueryPerformanceCounter(&frequency); // 原请求时间，不在读取端补采。
    LONG64 controlSequence = 0LL; // 原控制修改版本，不为只读代次冻结占用发布锁。
    if (runtime == NULL || Information == NULL || Information->CallContext != NULL ||
        !KswordArkCallbackMonitorIsEnabled(KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_OBJECT)) { // 未选来源时不增加分配。
        return; // 不接管已有CallContext，也不改原句柄操作。
    }
    pending = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*pending), KSWORD_ARK_CALLBACK_TAG_OBJECT); // 内核小型零初始化上下文。
    if (pending == NULL) { // 分配失败必须留下缺口，不能声称事件完整。
        KswordArkCallbackMonitorRecordLoss(runtime, KSWORD_ARK_CALLBACK_LOSS_PRE_NO_MEMORY, FALSE); // 原累计及真实分配失败原因同时保留。
        return; // 原句柄操作继续，不返回采集错误给应用。
    }
    controlSequence = InterlockedCompareExchange64(&runtime->MonitorControlSequence, 0LL, 0LL); // 原控制发布的稳定偶数版本。
    if ((controlSequence & 1LL) != 0LL) { // START/STOP尚在修改原代次或类别。
        KswordArkCallbackMonitorRecordLoss(runtime, KSWORD_ARK_CALLBACK_LOSS_PRE_CONTROL_BUSY, FALSE); // 奇数控制版本造成的实际缺口。
        ExFreePoolWithTag(pending, KSWORD_ARK_CALLBACK_TAG_OBJECT); // 只有本次分配在这里归还。
        return; // 不创建跨代不明的Post事实。
    }
    if (((ULONG)InterlockedCompareExchange(&runtime->MonitorCategoryMask, 0L, 0L) &
        KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_OBJECT) == 0UL ||
        InterlockedCompareExchange(&runtime->Stopping, 0L, 0L) != 0L) { // 读取稳定控制版本后复核实际采集状态。
        ExFreePoolWithTag(pending, KSWORD_ARK_CALLBACK_TAG_OBJECT); // 未交给Post的内存由Pre归还。
        return; // 不冻结停采期间身份。
    }
    RtlCopyMemory(pending->Epoch, runtime->MonitorProcessEpoch, sizeof(pending->Epoch)); // 纯值复制，不读取槽指针或命令行。
    pending->Revision = (ULONGLONG)InterlockedCompareExchange64(&runtime->MonitorObjectRevision, 0LL, 0LL); // 原修订快照。
    KeMemoryBarrier(); // 先完成epoch与修订读取，再复核控制版本。
    if (InterlockedCompareExchange64(&runtime->MonitorControlSequence, 0LL, 0LL) != controlSequence) { // 拒绝跨停启或环重置的混合快照。
        KswordArkCallbackMonitorRecordLoss(runtime, KSWORD_ARK_CALLBACK_LOSS_PRE_CONTROL_CHANGED, FALSE); // 稳定版本变化单独计数。
        ExFreePoolWithTag(pending, KSWORD_ARK_CALLBACK_TAG_OBJECT); // 未交给Post的分配只在本次释放。
        return; // 不等待控制或用户态，也不重试原业务。
    }
    fact = &pending->Fact; // 以下只写本次分配。
    fact->requestQpc = qpc.QuadPart; // 真实PreOperation时间。
    fact->qpcFrequency = frequency.QuadPart; // 同次频率。
    fact->sourcePid = HandleToULong(PsGetProcessId(actorProcess)); // 原实际发起者进程编号。
    fact->sourceTid = HandleToULong(PsGetThreadId(actor)); // 原实际发起者线程编号。
    fact->sourceProcessCreation = (ULONGLONG)PsGetProcessCreateTimeQuadPart(actorProcess); // 来源进程强代次。
    fact->sourceThreadCreation = (ULONGLONG)PsGetThreadCreateTime(actor); // 来源线程强代次。
    if (fact->sourceProcessCreation != 0ULL && fact->sourceThreadCreation != 0ULL) { // 两者真实取得才授强身份位。
        fact->flags |= KSWORD_ARK_OBJECT_HANDLE_ACTOR_STRONG; // 缺代次不得补当前PID重新查。
    }
    if (Information->ObjectType == *PsThreadType) { // 原线程对象同时冻结所属进程。
        PETHREAD targetThread = (PETHREAD)Information->Object; // 只在回调内借原对象。
        fact->objectType = KSWORD_ARK_OBJECT_HANDLE_THREAD; // 不把线程访问写为进程访问。
        fact->targetTid = HandleToULong(PsGetThreadId(targetThread)); // 原目标线程编号。
        fact->targetThreadCreation = (ULONGLONG)PsGetThreadCreateTime(targetThread); // 原目标线程代次。
        targetProcess = PsGetThreadProcess(targetThread); // 原目标线程所有者。
    }
    else { // 调用入口已限定为Process或Thread。
        fact->objectType = KSWORD_ARK_OBJECT_HANDLE_PROCESS; // 进程对象无目标线程。
        targetProcess = (PEPROCESS)Information->Object; // 原系统对象，非按PID重开。
    }
    fact->targetPid = HandleToULong(PsGetProcessId(targetProcess)); // 原目标所属进程。
    fact->targetProcessCreation = (ULONGLONG)PsGetProcessCreateTimeQuadPart(targetProcess); // 原目标进程强代次。
    if (fact->targetProcessCreation != 0ULL &&
        (fact->objectType == KSWORD_ARK_OBJECT_HANDLE_PROCESS || fact->targetThreadCreation != 0ULL)) { // 按对象类型核完整身份。
        fact->flags |= KSWORD_ARK_OBJECT_HANDLE_TARGET_STRONG; // 只证明原对象身份，不授执行资格。
    }
    if (Information->Operation == OB_OPERATION_HANDLE_DUPLICATE) { // 复制须区分发起者、原表和接收表。
        fact->operation = KSWORD_ARK_OBJECT_HANDLE_DUPLICATE; // 原系统操作类型。
        fact->originalAccess = Information->Parameters->DuplicateHandleInformation.OriginalDesiredAccess; // 系统原请求。
        recipient = Information->Parameters->DuplicateHandleInformation.TargetProcess; // 原新句柄接收者。
        duplicateSource = Information->Parameters->DuplicateHandleInformation.SourceProcess; // 原来源句柄表。
        fact->duplicateSourcePid = HandleToULong(PsGetProcessId(duplicateSource)); // 不把它误作被访问对象PID。
        fact->duplicateSourceCreation = (ULONGLONG)PsGetProcessCreateTimeQuadPart(duplicateSource); // 来源表进程代次。
        if (fact->duplicateSourceCreation != 0ULL) { // 缺代次时字段保持弱事实。
            fact->flags |= KSWORD_ARK_OBJECT_HANDLE_DUPLICATE_SOURCE_STRONG; // 单独保存原表身份资格。
        }
    }
    else { // CREATE接收表是操作时当前进程；与线程归属在attach时可能不同。
        fact->operation = KSWORD_ARK_OBJECT_HANDLE_CREATE; // 原创建句柄操作。
        fact->originalAccess = Information->Parameters->CreateHandleInformation.OriginalDesiredAccess; // 原系统请求权限。
        recipient = PsGetCurrentProcess(); // 实际当前句柄表，而非假设actorProcess。
    }
    fact->recipientPid = HandleToULong(PsGetProcessId(recipient)); // 原句柄接收表进程编号。
    fact->recipientCreation = (ULONGLONG)PsGetProcessCreateTimeQuadPart(recipient); // 原表强代次。
    if (fact->recipientCreation != 0ULL) { // 缺代次不认证接收表。
        fact->flags |= KSWORD_ARK_OBJECT_HANDLE_RECIPIENT_STRONG; // 与发起者身份分别表示。
    }
    Information->CallContext = pending; // 仅本次PostOperation接管池内存。
}

// 同一注册的PostOperation；输入真实ReturnStatus及GrantedAccess，始终释放原配对上下文。
VOID KswordArkCallbackObjectEvidenceEnd(_In_ PVOID RegistrationContext, _In_ POB_POST_OPERATION_INFORMATION Information)
{
    KSWORD_ARK_OBJECT_PENDING* pending = (KSWORD_ARK_OBJECT_PENDING*)Information->CallContext; // 原Pre传来的拥有型小块。
    KSWORD_ARK_CALLBACK_MONITOR_EVENT_INPUT input; // 旧v1同时保留明确的POST/STATUS标记。
    LARGE_INTEGER qpc = KeQueryPerformanceCounter(NULL); // 原完成QPC，不在发布后改时间。
    UNREFERENCED_PARAMETER(RegistrationContext); // 不用回调参数绕过唯一runtime入口。
    if (pending == NULL) { // 未启用或Pre捕获失败不构造伪完成事实。
        return; // 原句柄操作完全不变。
    }
    pending->Fact.completionQpc = qpc.QuadPart; // 原完成时刻。
    KeQuerySystemTimePrecise((PLARGE_INTEGER)&pending->Fact.timeUtc100ns); // 同次UTC。
    pending->Fact.resultStatus = Information->ReturnStatus; // 原完成状态，失败也保存。
    if (NT_SUCCESS(Information->ReturnStatus)) { // 失败时GrantedAccess按系统契约不可读。
        pending->Fact.grantedAccess = Information->Operation == OB_OPERATION_HANDLE_CREATE ?
            Information->Parameters->CreateHandleInformation.GrantedAccess :
            Information->Parameters->DuplicateHandleInformation.GrantedAccess; // 仅保存实际成功授予权限。
    }
    RtlZeroMemory(&input, sizeof(input)); // 不泄漏未使用旧协议字段。
    input.Category = KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_OBJECT; // 原对象类别。
    input.Operation = pending->Fact.operation | (pending->Fact.objectType == KSWORD_ARK_OBJECT_HANDLE_THREAD ?
        KSWORD_ARK_OBJECT_OP_TYPE_THREAD : KSWORD_ARK_OBJECT_OP_TYPE_PROCESS); // 保持旧类型位兼容。
    input.Flags = KSWORD_ARK_CALLBACK_MONITOR_EVENT_FLAG_POST_OPERATION | KSWORD_ARK_CALLBACK_MONITOR_EVENT_FLAG_STATUS_PRESENT; // 不冒旧预操作为成功。
    if (NT_SUCCESS(Information->ReturnStatus)) { // 只有成功才声明实际授予权限可用。
        input.Flags |= KSWORD_ARK_CALLBACK_MONITOR_EVENT_FLAG_ACCESS_PRESENT; // 失败保留零与状态字段。
    }
    if (pending->Fact.objectType == KSWORD_ARK_OBJECT_HANDLE_THREAD) { // 旧v1显示明确对象类型。
        input.Flags |= KSWORD_ARK_CALLBACK_MONITOR_EVENT_FLAG_OBJECT_THREAD; // 不推断线程执行。
    }
    input.OriginatingProcessId = pending->Fact.sourcePid; // 原Pre发起者。
    input.OriginatingThreadId = pending->Fact.sourceTid; // 原Pre线程。
    input.TargetProcessId = pending->Fact.targetPid; // 原目标对象所有者。
    input.TargetThreadId = pending->Fact.targetTid; // 进程对象仍为零。
    input.ObjectType = pending->Fact.objectType; // 原对象种类。
    input.OriginalAccess = pending->Fact.originalAccess; // 系统原请求权限。
    input.DesiredAccess = pending->Fact.grantedAccess; // POST语义下为最终实际GrantedAccess。
    input.ResultStatus = Information->ReturnStatus; // 真正句柄操作结果。
    KswordArkCallbackMonitorPublishObject(&input, &pending->Fact, pending->Epoch, pending->Revision); // 原锁内核代次后同槽提交。
    ExFreePoolWithTag(pending, KSWORD_ARK_CALLBACK_TAG_OBJECT); // 成功/失败/停采/跨代均归还唯一分配。
}
