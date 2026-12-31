/*++

Module Name:

    callback_monitor_ioctl.c

Abstract:

    WDF IOCTL adapters for the callback telemetry monitor.

Environment:

    Kernel-mode Driver Framework

--*/

#include "callback_internal.h" // 先由fltKernel/ntifs建立内核类型，再复用WDF及原READ的v2声明；不先引入ark_driver的ntddk/wdm。

NTSTATUS
KswordARKCallbackMonitorIoctlControl(
    _In_ WDFDEVICE Device,
    _In_ WDFREQUEST Request,
    _In_ size_t InputBufferLength,
    _In_ size_t OutputBufferLength,
    _Out_ size_t* BytesReturned
    )
{
    KSWORD_ARK_CALLBACK_MONITOR_CONTROL_REQUEST* input = NULL;
    KSWORD_ARK_CALLBACK_MONITOR_CONTROL_REQUEST requestSnapshot;
    KSWORD_ARK_CALLBACK_MONITOR_STATUS_RESPONSE* output = NULL;
    NTSTATUS status = STATUS_SUCCESS;

    // Device 只用于统一 handler 签名，业务状态归 callback runtime 所有。
    UNREFERENCED_PARAMETER(Device);
    if (BytesReturned == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    *BytesReturned = 0U;

    // METHOD_BUFFERED 输入输出共享系统缓冲，写响应前先保存请求。
    status = WdfRequestRetrieveInputBuffer(
        Request,
        sizeof(KSWORD_ARK_CALLBACK_MONITOR_CONTROL_REQUEST),
        (PVOID*)&input,
        NULL);
    if (!NT_SUCCESS(status) || InputBufferLength < sizeof(*input)) {
        return NT_SUCCESS(status) ? STATUS_BUFFER_TOO_SMALL : status;
    }
    requestSnapshot = *input;
    status = WdfRequestRetrieveOutputBuffer(
        Request,
        sizeof(KSWORD_ARK_CALLBACK_MONITOR_STATUS_RESPONSE),
        (PVOID*)&output,
        NULL);
    if (!NT_SUCCESS(status) || OutputBufferLength < sizeof(*output)) {
        return NT_SUCCESS(status) ? STATUS_BUFFER_TOO_SMALL : status;
    }

    // 业务层验证版本、类别和 Minifilter 启动状态。
    status = KswordArkCallbackMonitorControl(&requestSnapshot, output);
    *BytesReturned = sizeof(*output);
    return status;
}

NTSTATUS
KswordARKCallbackMonitorIoctlQuery(
    _In_ WDFDEVICE Device,
    _In_ WDFREQUEST Request,
    _In_ size_t InputBufferLength,
    _In_ size_t OutputBufferLength,
    _Out_ size_t* BytesReturned
    )
{
    KSWORD_ARK_CALLBACK_MONITOR_STATUS_RESPONSE* output = NULL;
    KSWORD_ARK_CALLBACK_MONITOR_LOSS_RESPONSE* extended = NULL; // 仅调用者提供完整扩展容量才追加原因账。
    NTSTATUS status = STATUS_SUCCESS;

    // Query 没有输入缓冲，也不依赖 WDFDEVICE。
    UNREFERENCED_PARAMETER(Device);
    UNREFERENCED_PARAMETER(InputBufferLength);
    if (BytesReturned == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    *BytesReturned = 0U;
    status = WdfRequestRetrieveOutputBuffer(
        Request,
        sizeof(KSWORD_ARK_CALLBACK_MONITOR_STATUS_RESPONSE),
        (PVOID*)&output,
        NULL);
    if (!NT_SUCCESS(status) || OutputBufferLength < sizeof(*output)) {
        return NT_SUCCESS(status) ? STATUS_BUFFER_TOO_SMALL : status;
    }

    // 状态响应为固定尺寸，读取成功后完整返回。
    status = KswordArkCallbackMonitorQuery(output);
    if (NT_SUCCESS(status)) {
        *BytesReturned = sizeof(*output);
        if (OutputBufferLength >= sizeof(*extended)) { // 旧调用者继续精确返回56字节，不写越容量尾部。
            extended = (KSWORD_ARK_CALLBACK_MONITOR_LOSS_RESPONSE*)output; // 同一METHOD_BUFFERED系统缓冲。
            KswordArkCallbackMonitorQueryLoss(extended); // 只追加实际原因，不取得发布锁。
            *BytesReturned = sizeof(*extended); // 仅完整尾部才公开208字节。
        }
    }
    return status;
}

// 原READ handler识别v2后转入；缓冲适配保留在模块_ioctl.c，不进入dispatcher。
NTSTATUS KswordArkCallbackProcessEvidenceIoctlRead(_In_ WDFREQUEST Request,
    _In_ size_t InputBufferLength, _In_ size_t OutputBufferLength, _Out_ size_t* BytesReturned)
{
    KSWORD_ARK_PROCESS_CREATE_FACT_REQUEST* input = NULL; // 系统共享缓冲中的原请求。
    KSWORD_ARK_PROCESS_CREATE_FACT_REQUEST snapshot; // 输出覆盖之前冻结完整请求。
    KSWORD_ARK_PROCESS_CREATE_FACT_HEADER* output = NULL; // 系统验证过的输出缓冲。
    NTSTATUS status = STATUS_SUCCESS; // 保留WDF原始错误。
    status = WdfRequestRetrieveInputBuffer(Request, sizeof(snapshot), (PVOID*)&input, NULL); // 先验证完整v2输入。
    if (!NT_SUCCESS(status) || InputBufferLength != sizeof(snapshot)) { // 拒绝截短或不明尾部。
        return NT_SUCCESS(status) ? STATUS_INFO_LENGTH_MISMATCH : status; // 不回退v1或猜测请求。
    }
    snapshot = *input; // 保存后才允许写共享输出区域。
    status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*output), (PVOID*)&output, NULL); // 让WDF验证系统输出区域。
    if (!NT_SUCCESS(status)) { // 缓冲失败不成为空事实。
        return status; // 交原调用方显示真实IO失败。
    }
    return KswordArkCallbackProcessEvidenceRead(&snapshot, output, OutputBufferLength, BytesReturned); // 业务留在callback事实模块。
}

NTSTATUS
KswordARKCallbackMonitorIoctlRead(
    _In_ WDFDEVICE Device,
    _In_ WDFREQUEST Request,
    _In_ size_t InputBufferLength,
    _In_ size_t OutputBufferLength,
    _Out_ size_t* BytesReturned
    )
{
    KSWORD_ARK_CALLBACK_MONITOR_READ_REQUEST* input = NULL;
    KSWORD_ARK_CALLBACK_MONITOR_READ_REQUEST requestSnapshot;
    KSWORD_ARK_CALLBACK_MONITOR_READ_RESPONSE* output = NULL;
    const size_t responseHeaderSize = FIELD_OFFSET(KSWORD_ARK_CALLBACK_MONITOR_READ_RESPONSE, records);
    NTSTATUS status = STATUS_SUCCESS;

    // Device 只用于统一 handler 签名，读取直接访问 callback runtime。
    UNREFERENCED_PARAMETER(Device);
    if (BytesReturned == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    *BytesReturned = 0U;

    // 保存游标后再取得共享的 METHOD_BUFFERED 输出区域。
    status = WdfRequestRetrieveInputBuffer(
        Request,
        sizeof(KSWORD_ARK_CALLBACK_MONITOR_READ_REQUEST),
        (PVOID*)&input,
        NULL);
    if (!NT_SUCCESS(status) || InputBufferLength < sizeof(*input)) {
        return NT_SUCCESS(status) ? STATUS_BUFFER_TOO_SMALL : status;
    }
    requestSnapshot = *input;
    if (requestSnapshot.version == KSWORD_ARK_OBJECT_HANDLE_VERSION) { // 仅原READ识别v4；CONTROL仍拒绝不明版本。
        KSWORD_ARK_OBJECT_HANDLE_REQUEST* objectInput = NULL; // 系统完整输入指针。
        KSWORD_ARK_OBJECT_HANDLE_REQUEST objectRequest; // 输出覆盖之前保存的原请求。
        KSWORD_ARK_OBJECT_HANDLE_RESPONSE* objectOutput = NULL; // 固定4472B系统输出。
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(objectRequest), (PVOID*)&objectInput, NULL); // 核完整输入。
        if (!NT_SUCCESS(status) || InputBufferLength != sizeof(objectRequest)) { // 拒绝不明尾部或截断。
            return NT_SUCCESS(status) ? STATUS_INFO_LENGTH_MISMATCH : status; // 不回退其它版本。
        }
        objectRequest = *objectInput; // METHOD_BUFFERED原输入独立冻结。
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*objectOutput), (PVOID*)&objectOutput, NULL); // 核完整容量。
        if (!NT_SUCCESS(status) || OutputBufferLength < sizeof(*objectOutput)) { // 不输出部分事实。
            return NT_SUCCESS(status) ? STATUS_BUFFER_TOO_SMALL : status; // 保留真实缓冲错误。
        }
        return KswordArkCallbackObjectEvidenceRead(&objectRequest, objectOutput, BytesReturned); // 模块负责业务读取。
    }
    if (requestSnapshot.version == KSWORD_ARK_THREAD_NOTIFY_VERSION) { // 同一已注册READ的显式v3，不新增IOCTL或dispatcher业务。
        KSWORD_ARK_THREAD_NOTIFY_REQUEST* threadInput = NULL; // 完整系统输入指针，仅本调用使用。
        KSWORD_ARK_THREAD_NOTIFY_REQUEST threadRequest; // METHOD_BUFFERED输出覆盖前保存原请求。
        KSWORD_ARK_THREAD_NOTIFY_RESPONSE* threadOutput = NULL; // 完整6264B有界系统输出。
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(threadRequest), (PVOID*)&threadInput, NULL); // 核完整v3输入。
        if (!NT_SUCCESS(status) || InputBufferLength != sizeof(threadRequest)) { // 不接受短头或不明尾部。
            return NT_SUCCESS(status) ? STATUS_INFO_LENGTH_MISMATCH : status; // 保留实际失败。
        }
        threadRequest = *threadInput; // 保存后才允许取得并覆盖同一系统缓冲。
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*threadOutput), (PVOID*)&threadOutput, NULL); // WDF核完整输出。
        if (!NT_SUCCESS(status) || OutputBufferLength < sizeof(*threadOutput)) { // 明确容量不足。
            return NT_SUCCESS(status) ? STATUS_BUFFER_TOO_SMALL : status; // 失败不返回部分事实。
        }
        return KswordArkCallbackThreadEvidenceRead(&threadRequest, threadOutput, BytesReturned); // 业务只在callback模块。
    }
    if (requestSnapshot.version == KSWORD_ARK_PROCESS_CREATE_FACT_VERSION) { // 显式v2才转创建事实读取，v1原路不变。
        return KswordArkCallbackProcessEvidenceIoctlRead(Request, InputBufferLength, OutputBufferLength, BytesReturned); // 转交模块缓冲适配。
    }
    status = WdfRequestRetrieveOutputBuffer(
        Request,
        responseHeaderSize,
        (PVOID*)&output,
        NULL);
    if (!NT_SUCCESS(status) || OutputBufferLength < responseHeaderSize) {
        return NT_SUCCESS(status) ? STATUS_BUFFER_TOO_SMALL : status;
    }

    // 高频轮询路径不写日志，避免自身形成事件和通知风暴。
    return KswordArkCallbackMonitorRead(
        &requestSnapshot,
        output,
        OutputBufferLength,
        BytesReturned);
}
