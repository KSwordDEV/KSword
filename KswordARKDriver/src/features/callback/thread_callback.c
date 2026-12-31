/*++

Module Name:

    thread_callback.c

Abstract:

    Thread create callback registration and log-only dispatch.

Environment:

    Kernel-mode Driver Framework

--*/

#include "callback_internal.h"
#include "thread_gate.h" // 双通知候选与原创建者事实分工，不替换legacy注册。

VOID
KswordArkThreadCreateNotify(
    _In_ HANDLE ProcessId,
    _In_ HANDLE ThreadId,
    _In_ BOOLEAN Create
    )
{
    KSWORD_ARK_CALLBACK_MATCH_RESULT matchResult;
    UNICODE_STRING initiatorPath = { 0 };
    UNICODE_STRING targetPath = { 0 };
    WCHAR initiatorPathBuffer[KSWORD_ARK_CALLBACK_EVENT_MAX_INITIATOR_CHARS] = { 0 };
    WCHAR targetPathBuffer[KSWORD_ARK_CALLBACK_EVENT_MAX_TARGET_CHARS] = { 0 };
    PEPROCESS targetProcess = NULL;
    ULONG targetSessionId = 0UL;
    ULONG operationType = Create ? KSWORD_ARK_THREAD_OP_CREATE : KSWORD_ARK_THREAD_OP_EXIT;
    NTSTATUS matchStatus = STATUS_SUCCESS;

    (VOID)KswordArkResolveProcessImagePath(
        PsGetCurrentProcess(),
        initiatorPathBuffer,
        RTL_NUMBER_OF(initiatorPathBuffer),
        NULL);
    RtlInitUnicodeString(&initiatorPath, initiatorPathBuffer);

    if (NT_SUCCESS(PsLookupProcessByProcessId(ProcessId, &targetProcess))) {
        (VOID)KswordArkResolveProcessImagePath(
            targetProcess,
            targetPathBuffer,
            RTL_NUMBER_OF(targetPathBuffer),
            NULL);
        targetSessionId = KswordArkGetProcessSessionIdSafe(targetProcess);
        ObDereferenceObject(targetProcess);
    }

    if (targetPathBuffer[0] == L'\0') {
        (VOID)RtlStringCbPrintfW(
            targetPathBuffer,
            sizeof(targetPathBuffer),
            L"PID=%lu,TID=%lu",
            (unsigned long)HandleToULong(ProcessId),
            (unsigned long)HandleToULong(ThreadId));
    }
    RtlInitUnicodeString(&targetPath, targetPathBuffer);

    // 线程遥测在规则匹配前发布，保证无规则配置时仍能完整监控。
    if (KswordArkCallbackMonitorIsEnabled(KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_THREAD)) {
        KSWORD_ARK_CALLBACK_MONITOR_EVENT_INPUT monitorInput;
        KSWORD_ARK_THREAD_NOTIFY_FACT threadFact; // 仅在原线程遥测已启用时冻结原对象身份。
        KswordArkCallbackThreadEvidenceCapture(ProcessId, ThreadId, Create, &threadFact); // 无阻塞等待或目标执行操作。
        KswThreadGateCreated(&threadFact); // 原创建者在系统Ready目标之前预约；此处不挂起、不等R3。
        RtlZeroMemory(&monitorInput, sizeof(monitorInput));
        monitorInput.Category = KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_THREAD;
        monitorInput.Operation = operationType;
        monitorInput.OriginatingProcessId = HandleToULong(PsGetCurrentProcessId());
        monitorInput.OriginatingThreadId = HandleToULong(PsGetCurrentThreadId());
        monitorInput.TargetProcessId = HandleToULong(ProcessId);
        monitorInput.TargetThreadId = HandleToULong(ThreadId);
        monitorInput.SessionId = targetSessionId;
        monitorInput.ProcessName = &initiatorPath;
        monitorInput.Path = &targetPath;
        KswordArkCallbackMonitorPublishThread(&monitorInput, &threadFact); // 原环同槽提交，不新增采集旁路。
    }

    matchStatus = KswordArkCallbackMatchRule(
        KSWORD_ARK_CALLBACK_TYPE_THREAD_CREATE,
        operationType,
        &initiatorPath,
        &targetPath,
        &matchResult);
    if (!NT_SUCCESS(matchStatus) || !matchResult.Matched) {
        return;
    }

    KswordArkCallbackLogFormat(
        "Info",
        "Thread callback log rule hit, processId=%lu, threadId=%lu, create=%lu, groupId=%lu, ruleId=%lu.",
        (unsigned long)HandleToULong(ProcessId),
        (unsigned long)HandleToULong(ThreadId),
        (unsigned long)(Create ? 1UL : 0UL),
        (unsigned long)matchResult.GroupId,
        (unsigned long)matchResult.RuleId);
}

NTSTATUS
KswordArkThreadCallbackRegister(
    _In_ KSWORD_ARK_CALLBACK_RUNTIME* runtime
    )
{
    NTSTATUS status = STATUS_SUCCESS;

    status = PsSetCreateThreadNotifyRoutine(KswordArkThreadCreateNotify);
    if (NT_SUCCESS(status)) {
        KswThreadGateInitialize(); // 可选第二通知失败仍保留原创建者来源。
        // 注册期全局 runtime 尚未发布，必须用显式 runtime 版本写日志。
        KswordArkCallbackLogFrameForRuntime(runtime, "Info", "Thread create callback registered.");
    }
    return status;
}

VOID
KswordArkThreadCallbackUnregister(
    _In_ KSWORD_ARK_CALLBACK_RUNTIME* runtime
    )
{
    NTSTATUS status = STATUS_SUCCESS;
    UNREFERENCED_PARAMETER(runtime);

    KswThreadGateUninitialize(); // 先归还自有计数、排空第二通知和恢复线程，再注销创建者。
    status = PsRemoveCreateThreadNotifyRoutine(KswordArkThreadCreateNotify);
    if (NT_SUCCESS(status)) {
        KswordArkCallbackLogFrame("Info", "Thread create callback unregistered.");
    }
}
