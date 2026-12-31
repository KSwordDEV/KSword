/*++

Module Name:

    registry_query.c

Abstract:

    R0 registry read helpers for KswordARK.

Environment:

    Kernel-mode Driver Framework

--*/

#include "ark/ark_driver.h"

#include <ntstrsafe.h>

#ifndef STATUS_NO_MORE_ENTRIES
#define STATUS_NO_MORE_ENTRIES ((NTSTATUS)0x8000001AL)
#endif

#ifndef STATUS_OBJECT_NAME_COLLISION
#define STATUS_OBJECT_NAME_COLLISION ((NTSTATUS)0xC0000035L)
#endif

#define KSWORD_ARK_REGISTRY_QUERY_TAG 'gRsK'

NTKERNELAPI
NTSTATUS
ZwRenameKey(
    _In_ HANDLE KeyHandle,
    _In_ PUNICODE_STRING NewName
    );

static USHORT
KswordARKRegistryBoundedWideLength(
    _In_reads_(MaxChars) const WCHAR* Text,
    _In_ USHORT MaxChars
    )
/*++

Routine Description:

    计算共享协议定长 WCHAR 字符串的实际长度。中文说明：R3 传入的是固定数组，
    不能假设一定 NUL 结尾，因此必须显式限制扫描范围。

Arguments:

    Text - 固定数组首地址。
    MaxChars - 最多允许扫描的字符数。

Return Value:

    不包含 NUL 的字符数；空指针或空容量返回 0。

--*/
{
    USHORT index = 0U;

    if (Text == NULL || MaxChars == 0U) {
        return 0U;
    }

    for (index = 0U; index < MaxChars; ++index) {
        if (Text[index] == L'\0') {
            break;
        }
    }
    return index;
}

static BOOLEAN
KswordARKRegistryValidateKernelPath(
    _In_ const UNICODE_STRING* KeyPath
    )
/*++

Routine Description:

    校验注册表路径是否是 NT 内核命名空间路径。中文说明：驱动只接受
    \REGISTRY\...，避免 R3 把 HKLM/HKCU 这种 UI 路径直接传入导致歧义。

Arguments:

    KeyPath - 待检查键路径。

Return Value:

    TRUE 表示可继续 ZwOpenKey；FALSE 表示路径非法。

--*/
{
    UNICODE_STRING prefix;

    if (KeyPath == NULL || KeyPath->Buffer == NULL || KeyPath->Length == 0U) {
        return FALSE;
    }

    RtlInitUnicodeString(&prefix, L"\\REGISTRY\\");
    return RtlPrefixUnicodeString(&prefix, KeyPath, TRUE);
}

static VOID
KswordARKRegistryPrepareResponse(
    _Out_writes_bytes_(OutputBufferLength) PVOID OutputBuffer,
    _In_ size_t OutputBufferLength,
    _Outptr_ KSWORD_ARK_READ_REGISTRY_VALUE_RESPONSE** ResponseOut
    )
/*++

Routine Description:

    初始化固定响应包。中文说明：所有失败路径也尽量返回结构化响应，R3 可以
    展示 lastStatus 和状态枚举，而不是只看到 DeviceIoControl 失败。

Arguments:

    OutputBuffer - WDF 输出缓冲。
    OutputBufferLength - 输出缓冲长度。
    ResponseOut - 返回响应结构指针。

Return Value:

    None. 本函数没有返回值。

--*/
{
    KSWORD_ARK_READ_REGISTRY_VALUE_RESPONSE* response = NULL;

    if (ResponseOut == NULL) {
        return;
    }
    *ResponseOut = NULL;

    if (OutputBuffer == NULL ||
        OutputBufferLength < sizeof(KSWORD_ARK_READ_REGISTRY_VALUE_RESPONSE)) {
        return;
    }

    RtlZeroMemory(OutputBuffer, OutputBufferLength);
    response = (KSWORD_ARK_READ_REGISTRY_VALUE_RESPONSE*)OutputBuffer;
    response->version = KSWORD_ARK_REGISTRY_PROTOCOL_VERSION;
    response->status = KSWORD_ARK_REGISTRY_READ_STATUS_UNKNOWN;
    response->lastStatus = STATUS_UNSUCCESSFUL;
    *ResponseOut = response;
}

static NTSTATUS
KswordARKRegistryBuildKernelPath(
    _In_reads_(KSWORD_ARK_REGISTRY_PATH_CHARS) const WCHAR* SourcePath,
    _Out_ UNICODE_STRING* PathOut
    )
/*++

Routine Description:

    从共享协议固定路径数组构造 UNICODE_STRING。中文说明：所有 R0 注册表
    操作都必须先经过这里，统一检查 NUL、长度和 \REGISTRY\ 前缀，避免各个
    Zw* 调用点重复散落路径校验逻辑。

Arguments:

    SourcePath - 请求中的固定 WCHAR 路径数组。
    PathOut - 输出 UNICODE_STRING，Buffer 指向 SourcePath，不分配内存。

Return Value:

    STATUS_SUCCESS 或路径参数错误状态。

--*/
{
    USHORT pathChars = 0U;

    if (SourcePath == NULL || PathOut == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    RtlZeroMemory(PathOut, sizeof(*PathOut));
    pathChars = KswordARKRegistryBoundedWideLength(
        SourcePath,
        (USHORT)KSWORD_ARK_REGISTRY_PATH_CHARS);
    if (pathChars == 0U || pathChars >= KSWORD_ARK_REGISTRY_PATH_CHARS) {
        return STATUS_INVALID_PARAMETER;
    }

    PathOut->Buffer = (PWSTR)SourcePath;
    PathOut->Length = (USHORT)(pathChars * sizeof(WCHAR));
    PathOut->MaximumLength = PathOut->Length;
    if (!KswordARKRegistryValidateKernelPath(PathOut)) {
        return STATUS_OBJECT_PATH_SYNTAX_BAD;
    }

    return STATUS_SUCCESS;
}

static VOID
KswordARKRegistryBuildValueName(
    _In_reads_(KSWORD_ARK_REGISTRY_VALUE_NAME_CHARS) const WCHAR* SourceName,
    _In_ BOOLEAN NamePresent,
    _Out_ UNICODE_STRING* NameOut
    )
/*++

Routine Description:

    从共享协议固定值名数组构造 UNICODE_STRING。中文说明：默认值用空
    UNICODE_STRING 表示，ZwQueryValueKey/ZwSetValueKey/ZwDeleteValueKey 都
    接受这种形式。

Arguments:

    SourceName - 请求中的值名数组。
    NamePresent - TRUE 表示数组内是命名值；FALSE 表示默认值。
    NameOut - 输出值名 UNICODE_STRING。

Return Value:

    None. 本函数没有返回值。

--*/
{
    USHORT nameChars = 0U;

    RtlZeroMemory(NameOut, sizeof(*NameOut));
    if (!NamePresent || SourceName == NULL) {
        return;
    }

    nameChars = KswordARKRegistryBoundedWideLength(
        SourceName,
        (USHORT)KSWORD_ARK_REGISTRY_VALUE_NAME_CHARS);
    NameOut->Buffer = (PWSTR)SourceName;
    NameOut->Length = (USHORT)(nameChars * sizeof(WCHAR));
    NameOut->MaximumLength = NameOut->Length;
}

static VOID
KswordARKRegistryPrepareOperationResponse(
    _Out_writes_bytes_(OutputBufferLength) PVOID OutputBuffer,
    _In_ size_t OutputBufferLength,
    _Outptr_ KSWORD_ARK_REGISTRY_OPERATION_RESPONSE** ResponseOut
    )
/*++

Routine Description:

    初始化通用写操作响应。中文说明：创建/删除/重命名等动作都只需要
    聚合状态和底层 NTSTATUS，因此共用此响应结构。

Arguments:

    OutputBuffer - 输出缓冲。
    OutputBufferLength - 输出缓冲长度。
    ResponseOut - 输出响应指针。

Return Value:

    None. 本函数没有返回值。

--*/
{
    KSWORD_ARK_REGISTRY_OPERATION_RESPONSE* response = NULL;

    if (ResponseOut == NULL) {
        return;
    }
    *ResponseOut = NULL;

    if (OutputBuffer == NULL ||
        OutputBufferLength < sizeof(KSWORD_ARK_REGISTRY_OPERATION_RESPONSE)) {
        return;
    }

    RtlZeroMemory(OutputBuffer, OutputBufferLength);
    response = (KSWORD_ARK_REGISTRY_OPERATION_RESPONSE*)OutputBuffer;
    response->version = KSWORD_ARK_REGISTRY_PROTOCOL_VERSION;
    response->status = KSWORD_ARK_REGISTRY_OPERATION_STATUS_UNKNOWN;
    response->lastStatus = STATUS_UNSUCCESSFUL;
    *ResponseOut = response;
}

static ULONG
KswordARKRegistryMapOperationStatus(
    _In_ NTSTATUS Status
    )
/*++

Routine Description:

    把 NTSTATUS 转换为 R3 易展示的注册表操作状态。中文说明：IOCTL 本身尽量
    返回 STATUS_SUCCESS，实际成败放在结构化响应内。

Arguments:

    Status - 底层 Zw* 返回状态。

Return Value:

    KSWORD_ARK_REGISTRY_OPERATION_STATUS_*。

--*/
{
    if (NT_SUCCESS(Status)) {
        return KSWORD_ARK_REGISTRY_OPERATION_STATUS_SUCCESS;
    }
    if (Status == STATUS_OBJECT_NAME_NOT_FOUND ||
        Status == STATUS_OBJECT_PATH_NOT_FOUND) {
        return KSWORD_ARK_REGISTRY_OPERATION_STATUS_NOT_FOUND;
    }
    if (Status == STATUS_OBJECT_NAME_COLLISION) {
        return KSWORD_ARK_REGISTRY_OPERATION_STATUS_ALREADY_EXISTS;
    }
    return KSWORD_ARK_REGISTRY_OPERATION_STATUS_FAILED;
}

NTSTATUS
KswordARKDriverReadRegistryValue(
    _Out_writes_bytes_to_(OutputBufferLength, *BytesWrittenOut) PVOID OutputBuffer,
    _In_ size_t OutputBufferLength,
    _In_ const KSWORD_ARK_READ_REGISTRY_VALUE_REQUEST* Request,
    _Out_ size_t* BytesWrittenOut
    )
/*++

Routine Description:

    读取指定注册表值。中文说明：该函数只做只读 ZwOpenKey/ZwQueryValueKey，
    数据最多复制 KSWORD_ARK_REGISTRY_DATA_MAX_BYTES，超出时返回截断状态。

Arguments:

    OutputBuffer - 输出响应缓冲。
    OutputBufferLength - 输出缓冲长度。
    Request - 共享协议请求。
    BytesWrittenOut - 返回写入字节数。

Return Value:

    STATUS_SUCCESS 表示已写入结构化响应；参数/输出缓冲错误返回失败。

--*/
{
    KSWORD_ARK_READ_REGISTRY_VALUE_RESPONSE* response = NULL;
    OBJECT_ATTRIBUTES objectAttributes;
    UNICODE_STRING keyPath;
    UNICODE_STRING valueName;
    HANDLE keyHandle = NULL;
    ULONG resultLength = 0UL;
    ULONG queryLength = 0UL;
    ULONG maxDataBytes = KSWORD_ARK_REGISTRY_DATA_MAX_BYTES;
    ULONG boundedQueryLength = 0UL;
    ULONG availableDataBytes = 0UL; // 第二次查询实际缓冲中可读取的数据窗口。
    PKEY_VALUE_PARTIAL_INFORMATION valueInformation = NULL;
    NTSTATUS status = STATUS_SUCCESS;
    USHORT valueNameChars = 0U;

    if (OutputBuffer == NULL || Request == NULL || BytesWrittenOut == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    *BytesWrittenOut = 0U;
    if (OutputBufferLength < sizeof(KSWORD_ARK_READ_REGISTRY_VALUE_RESPONSE)) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    KswordARKRegistryPrepareResponse(OutputBuffer, OutputBufferLength, &response);
    if (response == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    *BytesWrittenOut = sizeof(*response);

    if (Request->version != KSWORD_ARK_REGISTRY_PROTOCOL_VERSION) {
        response->status = KSWORD_ARK_REGISTRY_READ_STATUS_FAILED;
        response->lastStatus = STATUS_REVISION_MISMATCH;
        return STATUS_SUCCESS;
    }

    status = KswordARKRegistryBuildKernelPath(Request->keyPath, &keyPath);
    if (!NT_SUCCESS(status)) {
        response->status = KSWORD_ARK_REGISTRY_READ_STATUS_FAILED;
        response->lastStatus = status;
        return STATUS_SUCCESS;
    }

    if ((Request->flags & KSWORD_ARK_REGISTRY_READ_FLAG_VALUE_NAME_PRESENT) != 0UL) {
        valueNameChars = KswordARKRegistryBoundedWideLength(
            Request->valueName,
            (USHORT)KSWORD_ARK_REGISTRY_VALUE_NAME_CHARS);
        if (valueNameChars >= KSWORD_ARK_REGISTRY_VALUE_NAME_CHARS) {
            response->status = KSWORD_ARK_REGISTRY_READ_STATUS_FAILED;
            response->lastStatus = STATUS_INVALID_PARAMETER;
            return STATUS_SUCCESS;
        }
    }
    else {
        valueNameChars = 0U;
    }

    valueName.Buffer = (PWSTR)Request->valueName;
    valueName.Length = (USHORT)(valueNameChars * sizeof(WCHAR));
    valueName.MaximumLength = valueName.Length;

    InitializeObjectAttributes(
        &objectAttributes,
        &keyPath,
        OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE,
        NULL,
        NULL);

    status = ZwOpenKey(&keyHandle, KEY_QUERY_VALUE, &objectAttributes);
    if (!NT_SUCCESS(status)) {
        response->status = (status == STATUS_OBJECT_NAME_NOT_FOUND ||
            status == STATUS_OBJECT_PATH_NOT_FOUND) ?
            KSWORD_ARK_REGISTRY_READ_STATUS_NOT_FOUND :
            KSWORD_ARK_REGISTRY_READ_STATUS_FAILED;
        response->lastStatus = status;
        return STATUS_SUCCESS;
    }

    status = ZwQueryValueKey(
        keyHandle,
        &valueName,
        KeyValuePartialInformation,
        NULL,
        0UL,
        &resultLength);
    if (resultLength == 0UL &&
        status != STATUS_BUFFER_TOO_SMALL &&
        status != STATUS_BUFFER_OVERFLOW) {
        response->status = (status == STATUS_OBJECT_NAME_NOT_FOUND) ?
            KSWORD_ARK_REGISTRY_READ_STATUS_NOT_FOUND :
            KSWORD_ARK_REGISTRY_READ_STATUS_FAILED;
        response->lastStatus = status;
        ZwClose(keyHandle);
        return STATUS_SUCCESS;
    }

    if (resultLength < (ULONG)FIELD_OFFSET(KEY_VALUE_PARTIAL_INFORMATION, Data)) {
        response->status = KSWORD_ARK_REGISTRY_READ_STATUS_FAILED;
        response->lastStatus = STATUS_INFO_LENGTH_MISMATCH;
        ZwClose(keyHandle);
        return STATUS_SUCCESS;
    }

    if (Request->maxDataBytes != 0UL &&
        Request->maxDataBytes < maxDataBytes) {
        maxDataBytes = Request->maxDataBytes;
    }
    if (maxDataBytes > KSWORD_ARK_REGISTRY_DATA_MAX_BYTES) {
        maxDataBytes = KSWORD_ARK_REGISTRY_DATA_MAX_BYTES;
    }

    boundedQueryLength =
        (ULONG)FIELD_OFFSET(KEY_VALUE_PARTIAL_INFORMATION, Data) +
        maxDataBytes;
    if (boundedQueryLength < (ULONG)FIELD_OFFSET(KEY_VALUE_PARTIAL_INFORMATION, Data)) {
        response->status = KSWORD_ARK_REGISTRY_READ_STATUS_FAILED;
        response->lastStatus = STATUS_INTEGER_OVERFLOW;
        ZwClose(keyHandle);
        return STATUS_SUCCESS;
    }
    if (boundedQueryLength > resultLength) {
        boundedQueryLength = resultLength;
    }
    if (boundedQueryLength < (ULONG)sizeof(KEY_VALUE_PARTIAL_INFORMATION)) {
        boundedQueryLength = (ULONG)sizeof(KEY_VALUE_PARTIAL_INFORMATION);
    }

#pragma warning(push)
#pragma warning(disable:4996)
    valueInformation = (PKEY_VALUE_PARTIAL_INFORMATION)ExAllocatePoolWithTag(
        NonPagedPoolNx,
        boundedQueryLength,
        KSWORD_ARK_REGISTRY_QUERY_TAG);
#pragma warning(pop)
    if (valueInformation == NULL) {
        response->status = KSWORD_ARK_REGISTRY_READ_STATUS_FAILED;
        response->lastStatus = STATUS_INSUFFICIENT_RESOURCES;
        ZwClose(keyHandle);
        return STATUS_SUCCESS;
    }
    RtlZeroMemory(valueInformation, boundedQueryLength);

    queryLength = boundedQueryLength;
    status = ZwQueryValueKey(
        keyHandle,
        &valueName,
        KeyValuePartialInformation,
        valueInformation,
        queryLength,
        &resultLength);
    ZwClose(keyHandle);

    if (!NT_SUCCESS(status) &&
        status != STATUS_BUFFER_TOO_SMALL &&
        status != STATUS_BUFFER_OVERFLOW) {
        response->status = (status == STATUS_OBJECT_NAME_NOT_FOUND) ?
            KSWORD_ARK_REGISTRY_READ_STATUS_NOT_FOUND :
            KSWORD_ARK_REGISTRY_READ_STATUS_FAILED;
        response->lastStatus = status;
        ExFreePoolWithTag(valueInformation, KSWORD_ARK_REGISTRY_QUERY_TAG);
        return STATUS_SUCCESS;
    }

    if (status == STATUS_BUFFER_TOO_SMALL) {
        response->requiredBytes = (resultLength > (ULONG)FIELD_OFFSET(KEY_VALUE_PARTIAL_INFORMATION, Data)) ?
            (resultLength - (ULONG)FIELD_OFFSET(KEY_VALUE_PARTIAL_INFORMATION, Data)) :
            0UL;
        response->dataBytes = 0UL;
        response->status = KSWORD_ARK_REGISTRY_READ_STATUS_BUFFER_TOO_SMALL;
        response->lastStatus = STATUS_BUFFER_TOO_SMALL;
        ExFreePoolWithTag(valueInformation, KSWORD_ARK_REGISTRY_QUERY_TAG);
        return STATUS_SUCCESS;
    }

    if (resultLength < (ULONG)FIELD_OFFSET(KEY_VALUE_PARTIAL_INFORMATION, Data)) { // 不完整固定头不能提供有效的 Type/DataLength。
        response->status = KSWORD_ARK_REGISTRY_READ_STATUS_FAILED; // 拒绝损坏或不完整的查询结果。
        response->lastStatus = STATUS_INFO_LENGTH_MISMATCH; // 保留结构长度错误供 R3 诊断。
        ExFreePoolWithTag(valueInformation, KSWORD_ARK_REGISTRY_QUERY_TAG); // 释放此次查询的所有临时内存。
        return STATUS_SUCCESS; // 已写入完整的结构化失败响应。
    }

    availableDataBytes = queryLength - (ULONG)FIELD_OFFSET(KEY_VALUE_PARTIAL_INFORMATION, Data); // 分配长度已至少容纳固定头，减法不会下溢。
    if (availableDataBytes > resultLength - (ULONG)FIELD_OFFSET(KEY_VALUE_PARTIAL_INFORMATION, Data)) { // 成功查询可能只写入分配窗口的一部分。
        availableDataBytes = resultLength - (ULONG)FIELD_OFFSET(KEY_VALUE_PARTIAL_INFORMATION, Data); // 不读取返回结果长度以后的未使用字节。
    }
    response->valueType = valueInformation->Type; // 只有固定头完整时才读取类型。
    response->requiredBytes = valueInformation->DataLength; // 保留并发增长后完整值的长度，不以分配窗口替代。

    response->dataBytes = valueInformation->DataLength; // 从当前完整值长度开始分别应用协议与物理缓冲上限。
    if (response->dataBytes > maxDataBytes) { // 尊重调用者指定的数据容量。
        response->dataBytes = maxDataBytes; // 先限制为协议可返回的字节数。
    }
    if (response->dataBytes > availableDataBytes) { // BUFFER_OVERFLOW 的 DataLength 可以大于第一次查询所确定的分配窗口。
        response->dataBytes = availableDataBytes; // 只复制本次查询缓冲内真实存在的前缀。
    }
    if (response->dataBytes < response->requiredBytes) { // 任一上限造成前缀截断时都通知调用者重读。
        response->status = KSWORD_ARK_REGISTRY_READ_STATUS_BUFFER_TOO_SMALL; // 保持原有截断响应的协议语义。
        response->lastStatus = STATUS_BUFFER_TOO_SMALL; // 请求容量足够但值并发增长时也必须报告截断。
    }
    else {
        response->status = KSWORD_ARK_REGISTRY_READ_STATUS_SUCCESS; // 仅当完整值全部复制时报告成功。
        response->lastStatus = STATUS_SUCCESS; // 完整数据回执不包含查询阶段的临时状态。
    }

    if (response->dataBytes != 0UL) {
        RtlCopyMemory(response->data, valueInformation->Data, response->dataBytes);
    }

    ExFreePoolWithTag(valueInformation, KSWORD_ARK_REGISTRY_QUERY_TAG);
    return STATUS_SUCCESS;
}

NTSTATUS
KswordARKDriverEnumRegistryKey(
    _Out_writes_bytes_to_(OutputBufferLength, *BytesWrittenOut) PVOID OutputBuffer,
    _In_ size_t OutputBufferLength,
    _In_ const KSWORD_ARK_ENUM_REGISTRY_KEY_REQUEST* Request,
    _Out_ size_t* BytesWrittenOut
    )
/*++

Routine Description:

    枚举指定注册表键的子键和值。中文说明：R3 树展开和值列表刷新在 R0 在线
    时通过该函数完成，避免同一 UI 页面混用 Win32 与 R0 读路径。

Arguments:

    OutputBuffer - 输出枚举响应。
    OutputBufferLength - 输出缓冲长度。
    Request - 枚举请求。
    BytesWrittenOut - 返回写入字节数。

Return Value:

    STATUS_SUCCESS 表示结构化响应已写入；参数错误返回失败。

--*/
{
    KSWORD_ARK_ENUM_REGISTRY_KEY_RESPONSE* response = NULL;
    OBJECT_ATTRIBUTES objectAttributes;
    UNICODE_STRING keyPath;
    HANDLE keyHandle = NULL;
    ULONG subKeyIndex = 0UL;
    ULONG valueIndex = 0UL;
    ULONG maxSubKeys = KSWORD_ARK_REGISTRY_ENUM_MAX_SUBKEYS;
    ULONG maxValues = KSWORD_ARK_REGISTRY_ENUM_MAX_VALUES;
    ULONG maxValueDataBytes = KSWORD_ARK_REGISTRY_ENUM_VALUE_DATA_MAX_BYTES;
    NTSTATUS status = STATUS_SUCCESS;

    if (OutputBuffer == NULL || Request == NULL || BytesWrittenOut == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    *BytesWrittenOut = 0U;
    if (OutputBufferLength < sizeof(KSWORD_ARK_ENUM_REGISTRY_KEY_RESPONSE)) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    RtlZeroMemory(OutputBuffer, OutputBufferLength);
    response = (KSWORD_ARK_ENUM_REGISTRY_KEY_RESPONSE*)OutputBuffer;
    response->version = KSWORD_ARK_REGISTRY_PROTOCOL_VERSION;
    response->status = KSWORD_ARK_REGISTRY_ENUM_STATUS_UNKNOWN;
    response->lastStatus = STATUS_UNSUCCESSFUL;
    *BytesWrittenOut = sizeof(*response);

    if (Request->version != KSWORD_ARK_REGISTRY_PROTOCOL_VERSION) {
        response->status = KSWORD_ARK_REGISTRY_ENUM_STATUS_FAILED;
        response->lastStatus = STATUS_REVISION_MISMATCH;
        return STATUS_SUCCESS;
    }

    status = KswordARKRegistryBuildKernelPath(Request->keyPath, &keyPath);
    if (!NT_SUCCESS(status)) {
        response->status = KSWORD_ARK_REGISTRY_ENUM_STATUS_FAILED;
        response->lastStatus = status;
        return STATUS_SUCCESS;
    }

    InitializeObjectAttributes(
        &objectAttributes,
        &keyPath,
        OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE,
        NULL,
        NULL);

    status = ZwOpenKey(&keyHandle, KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS, &objectAttributes);
    if (!NT_SUCCESS(status)) {
        response->status = (status == STATUS_OBJECT_NAME_NOT_FOUND ||
            status == STATUS_OBJECT_PATH_NOT_FOUND) ?
            KSWORD_ARK_REGISTRY_ENUM_STATUS_NOT_FOUND :
            KSWORD_ARK_REGISTRY_ENUM_STATUS_FAILED;
        response->lastStatus = status;
        return STATUS_SUCCESS;
    }

    if (Request->maxSubKeys != 0UL && Request->maxSubKeys < maxSubKeys) {
        maxSubKeys = Request->maxSubKeys;
    }
    if (Request->maxValues != 0UL && Request->maxValues < maxValues) {
        maxValues = Request->maxValues;
    }
    if (Request->maxValueDataBytes != 0UL && Request->maxValueDataBytes < maxValueDataBytes) {
        maxValueDataBytes = Request->maxValueDataBytes;
    }

    if ((Request->flags & KSWORD_ARK_REGISTRY_ENUM_FLAG_INCLUDE_SUBKEYS) != 0UL) {
        for (subKeyIndex = 0UL; ; ++subKeyIndex) {
            UCHAR informationBuffer[sizeof(KEY_BASIC_INFORMATION) + (KSWORD_ARK_REGISTRY_ENUM_KEY_NAME_CHARS * sizeof(WCHAR))] = { 0 };
            PKEY_BASIC_INFORMATION keyInformation = (PKEY_BASIC_INFORMATION)informationBuffer;
            ULONG resultLength = 0UL;
            ULONG copyBytes = 0UL;

            status = ZwEnumerateKey(
                keyHandle,
                subKeyIndex,
                KeyBasicInformation,
                keyInformation,
                sizeof(informationBuffer),
                &resultLength);
            if (status == STATUS_NO_MORE_ENTRIES) {
                break;
            }
            if (!NT_SUCCESS(status) && status != STATUS_BUFFER_OVERFLOW) {
                response->lastStatus = status;
                break;
            }

            response->subKeyCount += 1UL;
            if (response->returnedSubKeyCount >= maxSubKeys ||
                response->returnedSubKeyCount >= KSWORD_ARK_REGISTRY_ENUM_MAX_SUBKEYS) {
                response->status = KSWORD_ARK_REGISTRY_ENUM_STATUS_PARTIAL;
                continue;
            }

            copyBytes = keyInformation->NameLength;
            if (copyBytes > ((KSWORD_ARK_REGISTRY_ENUM_KEY_NAME_CHARS - 1U) * sizeof(WCHAR))) {
                copyBytes = (KSWORD_ARK_REGISTRY_ENUM_KEY_NAME_CHARS - 1U) * sizeof(WCHAR);
                response->status = KSWORD_ARK_REGISTRY_ENUM_STATUS_PARTIAL;
            }
            if (copyBytes != 0UL) {
                RtlCopyMemory(
                    response->subKeys[response->returnedSubKeyCount].name,
                    keyInformation->Name,
                    copyBytes);
            }
            response->returnedSubKeyCount += 1UL;
        }
    }

    if ((Request->flags & KSWORD_ARK_REGISTRY_ENUM_FLAG_INCLUDE_VALUES) != 0UL) {
        for (valueIndex = 0UL; ; ++valueIndex) {
            UCHAR informationBuffer[sizeof(KEY_VALUE_FULL_INFORMATION) +
                (KSWORD_ARK_REGISTRY_VALUE_NAME_CHARS * sizeof(WCHAR)) +
                KSWORD_ARK_REGISTRY_ENUM_VALUE_DATA_MAX_BYTES] = { 0 };
            PKEY_VALUE_FULL_INFORMATION valueInformation = (PKEY_VALUE_FULL_INFORMATION)informationBuffer;
            ULONG resultLength = 0UL;
            ULONG nameBytes = 0UL;
            ULONG dataBytes = 0UL;

            status = ZwEnumerateValueKey(
                keyHandle,
                valueIndex,
                KeyValueFullInformation,
                valueInformation,
                sizeof(informationBuffer),
                &resultLength);
            if (status == STATUS_NO_MORE_ENTRIES) {
                break;
            }
            if (!NT_SUCCESS(status) && status != STATUS_BUFFER_OVERFLOW) {
                response->lastStatus = status;
                break;
            }

            response->valueCount += 1UL;
            if (response->returnedValueCount >= maxValues ||
                response->returnedValueCount >= KSWORD_ARK_REGISTRY_ENUM_MAX_VALUES) {
                response->status = KSWORD_ARK_REGISTRY_ENUM_STATUS_PARTIAL;
                continue;
            }

            nameBytes = valueInformation->NameLength;
            if (nameBytes > ((KSWORD_ARK_REGISTRY_VALUE_NAME_CHARS - 1U) * sizeof(WCHAR))) {
                nameBytes = (KSWORD_ARK_REGISTRY_VALUE_NAME_CHARS - 1U) * sizeof(WCHAR);
                response->status = KSWORD_ARK_REGISTRY_ENUM_STATUS_PARTIAL;
            }
            if (nameBytes != 0UL) {
                RtlCopyMemory(
                    response->values[response->returnedValueCount].name,
                    valueInformation->Name,
                    nameBytes);
                response->values[response->returnedValueCount].flags |=
                    KSWORD_ARK_REGISTRY_ENUM_VALUE_FLAG_NAME_PRESENT;
            }

            response->values[response->returnedValueCount].valueType = valueInformation->Type;
            response->values[response->returnedValueCount].requiredBytes = valueInformation->DataLength;
            dataBytes = valueInformation->DataLength;
            if (dataBytes > maxValueDataBytes) {
                dataBytes = maxValueDataBytes;
                response->status = KSWORD_ARK_REGISTRY_ENUM_STATUS_PARTIAL;
            }
            if (dataBytes > KSWORD_ARK_REGISTRY_ENUM_VALUE_DATA_MAX_BYTES) {
                dataBytes = KSWORD_ARK_REGISTRY_ENUM_VALUE_DATA_MAX_BYTES;
                response->status = KSWORD_ARK_REGISTRY_ENUM_STATUS_PARTIAL;
            }
            if (dataBytes != 0UL &&
                valueInformation->DataOffset != 0UL &&
                valueInformation->DataOffset < sizeof(informationBuffer) &&
                dataBytes <= (sizeof(informationBuffer) - valueInformation->DataOffset)) {
                RtlCopyMemory(
                    response->values[response->returnedValueCount].data,
                    ((PUCHAR)valueInformation) + valueInformation->DataOffset,
                    dataBytes);
                response->values[response->returnedValueCount].dataBytes = dataBytes;
            }
            response->returnedValueCount += 1UL;
        }
    }

    ZwClose(keyHandle);
    if (response->status == KSWORD_ARK_REGISTRY_ENUM_STATUS_UNKNOWN) {
        response->status = KSWORD_ARK_REGISTRY_ENUM_STATUS_SUCCESS;
    }
    if (response->lastStatus == STATUS_UNSUCCESSFUL) {
        response->lastStatus = STATUS_SUCCESS;
    }
    return STATUS_SUCCESS;
}

NTSTATUS
KswordARKDriverSetRegistryValue(
    _Out_writes_bytes_to_(OutputBufferLength, *BytesWrittenOut) PVOID OutputBuffer,
    _In_ size_t OutputBufferLength,
    _In_ const KSWORD_ARK_SET_REGISTRY_VALUE_REQUEST* Request,
    _Out_ size_t* BytesWrittenOut
    )
{
    KSWORD_ARK_REGISTRY_OPERATION_RESPONSE* response = NULL;
    OBJECT_ATTRIBUTES objectAttributes;
    UNICODE_STRING keyPath;
    UNICODE_STRING valueName;
    HANDLE keyHandle = NULL;
    NTSTATUS status = STATUS_SUCCESS;

    if (OutputBuffer == NULL || Request == NULL || BytesWrittenOut == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    *BytesWrittenOut = 0U;
    if (OutputBufferLength < sizeof(KSWORD_ARK_REGISTRY_OPERATION_RESPONSE)) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    KswordARKRegistryPrepareOperationResponse(OutputBuffer, OutputBufferLength, &response);
    *BytesWrittenOut = sizeof(*response);

    if (Request->version != KSWORD_ARK_REGISTRY_PROTOCOL_VERSION ||
        Request->dataBytes > KSWORD_ARK_REGISTRY_DATA_MAX_BYTES) {
        response->status = KSWORD_ARK_REGISTRY_OPERATION_STATUS_FAILED;
        response->lastStatus = STATUS_INVALID_PARAMETER;
        return STATUS_SUCCESS;
    }

    status = KswordARKRegistryBuildKernelPath(Request->keyPath, &keyPath);
    if (NT_SUCCESS(status)) {
        KswordARKRegistryBuildValueName(
            Request->valueName,
            ((Request->flags & KSWORD_ARK_REGISTRY_SET_FLAG_VALUE_NAME_PRESENT) != 0UL),
            &valueName);
        InitializeObjectAttributes(&objectAttributes, &keyPath, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
        status = ZwOpenKey(&keyHandle, KEY_SET_VALUE, &objectAttributes);
        if (NT_SUCCESS(status)) {
            status = ZwSetValueKey(
                keyHandle,
                &valueName,
                0UL,
                Request->valueType,
                (PVOID)Request->data,
                Request->dataBytes);
            ZwClose(keyHandle);
        }
    }

    response->status = KswordARKRegistryMapOperationStatus(status);
    response->lastStatus = status;
    return STATUS_SUCCESS;
}

NTSTATUS
KswordARKDriverDeleteRegistryValue(
    _Out_writes_bytes_to_(OutputBufferLength, *BytesWrittenOut) PVOID OutputBuffer,
    _In_ size_t OutputBufferLength,
    _In_ const KSWORD_ARK_REGISTRY_VALUE_NAME_REQUEST* Request,
    _Out_ size_t* BytesWrittenOut
    )
{
    KSWORD_ARK_REGISTRY_OPERATION_RESPONSE* response = NULL;
    OBJECT_ATTRIBUTES objectAttributes;
    UNICODE_STRING keyPath;
    UNICODE_STRING valueName;
    HANDLE keyHandle = NULL;
    NTSTATUS status = STATUS_SUCCESS;

    if (OutputBuffer == NULL || Request == NULL || BytesWrittenOut == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    *BytesWrittenOut = 0U;
    if (OutputBufferLength < sizeof(KSWORD_ARK_REGISTRY_OPERATION_RESPONSE)) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    KswordARKRegistryPrepareOperationResponse(OutputBuffer, OutputBufferLength, &response);
    *BytesWrittenOut = sizeof(*response);

    if (Request->version != KSWORD_ARK_REGISTRY_PROTOCOL_VERSION) {
        response->status = KSWORD_ARK_REGISTRY_OPERATION_STATUS_FAILED;
        response->lastStatus = STATUS_REVISION_MISMATCH;
        return STATUS_SUCCESS;
    }

    status = KswordARKRegistryBuildKernelPath(Request->keyPath, &keyPath);
    if (NT_SUCCESS(status)) {
        KswordARKRegistryBuildValueName(
            Request->valueName,
            ((Request->flags & KSWORD_ARK_REGISTRY_DELETE_VALUE_FLAG_NAME_PRESENT) != 0UL),
            &valueName);
        InitializeObjectAttributes(&objectAttributes, &keyPath, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
        status = ZwOpenKey(&keyHandle, KEY_SET_VALUE, &objectAttributes);
        if (NT_SUCCESS(status)) {
            status = ZwDeleteValueKey(keyHandle, &valueName);
            ZwClose(keyHandle);
        }
    }

    response->status = KswordARKRegistryMapOperationStatus(status);
    response->lastStatus = status;
    return STATUS_SUCCESS;
}

NTSTATUS
KswordARKDriverCreateRegistryKey(
    _Out_writes_bytes_to_(OutputBufferLength, *BytesWrittenOut) PVOID OutputBuffer,
    _In_ size_t OutputBufferLength,
    _In_ const KSWORD_ARK_REGISTRY_KEY_PATH_REQUEST* Request,
    _Out_ size_t* BytesWrittenOut
    )
{
    KSWORD_ARK_REGISTRY_OPERATION_RESPONSE* response = NULL;
    OBJECT_ATTRIBUTES objectAttributes;
    UNICODE_STRING keyPath;
    HANDLE keyHandle = NULL;
    ULONG disposition = 0UL;
    NTSTATUS status = STATUS_SUCCESS;

    if (OutputBuffer == NULL || Request == NULL || BytesWrittenOut == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    *BytesWrittenOut = 0U;
    if (OutputBufferLength < sizeof(KSWORD_ARK_REGISTRY_OPERATION_RESPONSE)) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    KswordARKRegistryPrepareOperationResponse(OutputBuffer, OutputBufferLength, &response);
    *BytesWrittenOut = sizeof(*response);

    if (Request->version != KSWORD_ARK_REGISTRY_PROTOCOL_VERSION) {
        response->status = KSWORD_ARK_REGISTRY_OPERATION_STATUS_FAILED;
        response->lastStatus = STATUS_REVISION_MISMATCH;
        return STATUS_SUCCESS;
    }

    status = KswordARKRegistryBuildKernelPath(Request->keyPath, &keyPath);
    if (NT_SUCCESS(status)) {
        InitializeObjectAttributes(&objectAttributes, &keyPath, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
        status = ZwCreateKey(
            &keyHandle,
            KEY_READ | KEY_WRITE,
            &objectAttributes,
            0UL,
            NULL,
            REG_OPTION_NON_VOLATILE,
            &disposition);
        if (NT_SUCCESS(status)) {
            ZwClose(keyHandle);
        }
    }

    response->status = KswordARKRegistryMapOperationStatus(status);
    response->lastStatus = status;
    return STATUS_SUCCESS;
}

NTSTATUS
KswordARKDriverDeleteRegistryKey(
    _Out_writes_bytes_to_(OutputBufferLength, *BytesWrittenOut) PVOID OutputBuffer,
    _In_ size_t OutputBufferLength,
    _In_ const KSWORD_ARK_REGISTRY_KEY_PATH_REQUEST* Request,
    _Out_ size_t* BytesWrittenOut
    )
{
    KSWORD_ARK_REGISTRY_OPERATION_RESPONSE* response = NULL;
    OBJECT_ATTRIBUTES objectAttributes;
    UNICODE_STRING keyPath;
    HANDLE keyHandle = NULL;
    NTSTATUS status = STATUS_SUCCESS;

    if (OutputBuffer == NULL || Request == NULL || BytesWrittenOut == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    *BytesWrittenOut = 0U;
    if (OutputBufferLength < sizeof(KSWORD_ARK_REGISTRY_OPERATION_RESPONSE)) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    KswordARKRegistryPrepareOperationResponse(OutputBuffer, OutputBufferLength, &response);
    *BytesWrittenOut = sizeof(*response);

    if (Request->version != KSWORD_ARK_REGISTRY_PROTOCOL_VERSION) {
        response->status = KSWORD_ARK_REGISTRY_OPERATION_STATUS_FAILED;
        response->lastStatus = STATUS_REVISION_MISMATCH;
        return STATUS_SUCCESS;
    }

    status = KswordARKRegistryBuildKernelPath(Request->keyPath, &keyPath);
    if (NT_SUCCESS(status)) {
        InitializeObjectAttributes(&objectAttributes, &keyPath, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
        status = ZwOpenKey(&keyHandle, DELETE, &objectAttributes);
        if (NT_SUCCESS(status)) {
            status = ZwDeleteKey(keyHandle);
            ZwClose(keyHandle);
        }
    }

    response->status = KswordARKRegistryMapOperationStatus(status);
    response->lastStatus = status;
    return STATUS_SUCCESS;
}

static NTSTATUS
KswordARKRegistryRequireValueAbsent(
    _In_ HANDLE KeyHandle,
    _In_ PUNICODE_STRING ValueName
    )
/*++

Routine Description:

    确认键下不存在指定名称的值。中文说明：重命名会用 ZwSetValueKey 写新名称，
    该调用会直接覆盖同名的已有值，所以写入前必须先经过这里。

Arguments:

    KeyHandle - 已用 KEY_QUERY_VALUE 打开的键句柄。
    ValueName - 待检查的值名；空名称表示默认值。

Return Value:

    STATUS_SUCCESS 表示不存在，可以写入；STATUS_OBJECT_NAME_COLLISION 表示已存在；
    其它状态表示无法确认是否存在，调用者不得写入。

--*/
{
    // 接收系统报告的所需字节数；这里只判断是否存在，不使用该数值。
    ULONG resultLength = 0UL;
    // 保存查询返回的状态，下面据此区分“不存在”“已存在”和“无法确认”。
    NTSTATUS status = STATUS_SUCCESS;

    // 只查询是否存在，不读取数据：已有值因缓冲为空返回 BUFFER_TOO_SMALL。
    status = ZwQueryValueKey(KeyHandle, ValueName, KeyValuePartialInformation, NULL, 0UL, &resultLength);
    // 系统明确报告没有这个值，这是唯一允许写入的情况。
    if (status == STATUS_OBJECT_NAME_NOT_FOUND) {
        // 把“不存在”转换为成功，调用者可以继续写入。
        return STATUS_SUCCESS;
    }
    // 查询成功或只是缓冲不足，都说明这个值已经存在。
    if (NT_SUCCESS(status) || status == STATUS_BUFFER_TOO_SMALL || status == STATUS_BUFFER_OVERFLOW) {
        // 返回名称冲突，经状态映射后 R3 收到“已存在”。
        return STATUS_OBJECT_NAME_COLLISION;
    }
    // 其它错误（例如拒绝访问）无法说明是否存在，原样返回，调用者据此停止写入。
    return status;
}

NTSTATUS
KswordARKDriverRenameRegistryValue(
    _Out_writes_bytes_to_(OutputBufferLength, *BytesWrittenOut) PVOID OutputBuffer,
    _In_ size_t OutputBufferLength,
    _In_ const KSWORD_ARK_RENAME_REGISTRY_VALUE_REQUEST* Request,
    _Out_ size_t* BytesWrittenOut
    )
{
    KSWORD_ARK_REGISTRY_OPERATION_RESPONSE* response = NULL;
    OBJECT_ATTRIBUTES objectAttributes;
    UNICODE_STRING keyPath;
    UNICODE_STRING oldValueName;
    UNICODE_STRING newValueName;
    HANDLE keyHandle = NULL;
    ULONG resultLength = 0UL;
    PKEY_VALUE_PARTIAL_INFORMATION valueInformation = NULL;
    NTSTATUS status = STATUS_SUCCESS;

    if (OutputBuffer == NULL || Request == NULL || BytesWrittenOut == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    *BytesWrittenOut = 0U;
    if (OutputBufferLength < sizeof(KSWORD_ARK_REGISTRY_OPERATION_RESPONSE)) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    KswordARKRegistryPrepareOperationResponse(OutputBuffer, OutputBufferLength, &response);
    *BytesWrittenOut = sizeof(*response);

    if (Request->version != KSWORD_ARK_REGISTRY_PROTOCOL_VERSION) {
        response->status = KSWORD_ARK_REGISTRY_OPERATION_STATUS_FAILED;
        response->lastStatus = STATUS_REVISION_MISMATCH;
        return STATUS_SUCCESS;
    }

    status = KswordARKRegistryBuildKernelPath(Request->keyPath, &keyPath);
    if (NT_SUCCESS(status)) {
        KswordARKRegistryBuildValueName(Request->oldValueName, TRUE, &oldValueName);
        KswordARKRegistryBuildValueName(Request->newValueName, TRUE, &newValueName);
        // 注册表值名不区分大小写：两个名称相同（含只改大小写）时，下面的“写新名、删旧名”
        // 操作的是同一个值，会把它删掉。这里在打开键之前明确拒绝，不写入也不删除；
        // 只改大小写也按同名拒绝，因为 ZwSetValueKey 覆盖已有值时不会改变名称的大小写。
        if (RtlEqualUnicodeString(&oldValueName, &newValueName, TRUE)) {
            // 记为名称冲突，后面的打开、写入和删除都会因此跳过。
            status = STATUS_OBJECT_NAME_COLLISION;
        }
    }
    // 只有路径有效且两个名称不同时才打开键。
    if (NT_SUCCESS(status)) {
        // 用内核句柄打开目标键，路径不区分大小写。
        InitializeObjectAttributes(&objectAttributes, &keyPath, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
        status = ZwOpenKey(&keyHandle, KEY_QUERY_VALUE | KEY_SET_VALUE, &objectAttributes);
    }
    if (NT_SUCCESS(status)) {
        status = ZwQueryValueKey(keyHandle, &oldValueName, KeyValuePartialInformation, NULL, 0UL, &resultLength);
        if (status == STATUS_BUFFER_TOO_SMALL || status == STATUS_BUFFER_OVERFLOW) {
#pragma warning(push)
#pragma warning(disable:4996)
            valueInformation = (PKEY_VALUE_PARTIAL_INFORMATION)ExAllocatePoolWithTag(
                NonPagedPoolNx,
                resultLength,
                KSWORD_ARK_REGISTRY_QUERY_TAG);
#pragma warning(pop)
            if (valueInformation == NULL) {
                status = STATUS_INSUFFICIENT_RESOURCES;
            }
            else {
                RtlZeroMemory(valueInformation, resultLength);
                status = ZwQueryValueKey(keyHandle, &oldValueName, KeyValuePartialInformation, valueInformation, resultLength, &resultLength);
            }
        }
        // 新名称已被另一个值占用时拒绝，不写入也不删除。检查紧挨着写入，但两步不是原子的：
        // 其它程序在这中间新建同名值时仍会被覆盖。本版本没有使用注册表事务来消除这个窗口。
        if (NT_SUCCESS(status) && valueInformation != NULL) {
            // 失败状态会让下面的写入和删除一起跳过，并原样返回给 R3。
            status = KswordARKRegistryRequireValueAbsent(keyHandle, &newValueName);
        }
        // 旧值已读出且新名称未被占用，才写入新名称。
        if (NT_SUCCESS(status) && valueInformation != NULL) {
            // 类型和数据都取自旧值，保持不变。
            status = ZwSetValueKey(
                keyHandle,
                &newValueName,
                0UL,
                valueInformation->Type,
                valueInformation->Data,
                valueInformation->DataLength);
            if (NT_SUCCESS(status)) {
                status = ZwDeleteValueKey(keyHandle, &oldValueName);
            }
        }
        if (valueInformation != NULL) {
            ExFreePoolWithTag(valueInformation, KSWORD_ARK_REGISTRY_QUERY_TAG);
        }
        ZwClose(keyHandle);
    }

    response->status = KswordARKRegistryMapOperationStatus(status);
    response->lastStatus = status;
    return STATUS_SUCCESS;
}

NTSTATUS
KswordARKDriverRenameRegistryKey(
    _Out_writes_bytes_to_(OutputBufferLength, *BytesWrittenOut) PVOID OutputBuffer,
    _In_ size_t OutputBufferLength,
    _In_ const KSWORD_ARK_RENAME_REGISTRY_KEY_REQUEST* Request,
    _Out_ size_t* BytesWrittenOut
    )
{
    KSWORD_ARK_REGISTRY_OPERATION_RESPONSE* response = NULL;
    OBJECT_ATTRIBUTES objectAttributes;
    UNICODE_STRING keyPath;
    UNICODE_STRING newKeyName;
    HANDLE keyHandle = NULL;
    USHORT newNameChars = 0U;
    NTSTATUS status = STATUS_SUCCESS;

    if (OutputBuffer == NULL || Request == NULL || BytesWrittenOut == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    *BytesWrittenOut = 0U;
    if (OutputBufferLength < sizeof(KSWORD_ARK_REGISTRY_OPERATION_RESPONSE)) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    KswordARKRegistryPrepareOperationResponse(OutputBuffer, OutputBufferLength, &response);
    *BytesWrittenOut = sizeof(*response);

    if (Request->version != KSWORD_ARK_REGISTRY_PROTOCOL_VERSION) {
        response->status = KSWORD_ARK_REGISTRY_OPERATION_STATUS_FAILED;
        response->lastStatus = STATUS_REVISION_MISMATCH;
        return STATUS_SUCCESS;
    }

    newNameChars = KswordARKRegistryBoundedWideLength(
        Request->newKeyName,
        (USHORT)KSWORD_ARK_REGISTRY_ENUM_KEY_NAME_CHARS);
    if (newNameChars == 0U || newNameChars >= KSWORD_ARK_REGISTRY_ENUM_KEY_NAME_CHARS) {
        response->status = KSWORD_ARK_REGISTRY_OPERATION_STATUS_FAILED;
        response->lastStatus = STATUS_INVALID_PARAMETER;
        return STATUS_SUCCESS;
    }
    newKeyName.Buffer = (PWSTR)Request->newKeyName;
    newKeyName.Length = (USHORT)(newNameChars * sizeof(WCHAR));
    newKeyName.MaximumLength = newKeyName.Length;

    status = KswordARKRegistryBuildKernelPath(Request->keyPath, &keyPath);
    if (NT_SUCCESS(status)) {
        InitializeObjectAttributes(&objectAttributes, &keyPath, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
        status = ZwOpenKey(&keyHandle, KEY_WRITE, &objectAttributes);
        if (NT_SUCCESS(status)) {
            status = ZwRenameKey(keyHandle, &newKeyName);
            ZwClose(keyHandle);
        }
    }

    response->status = KswordARKRegistryMapOperationStatus(status);
    response->lastStatus = status;
    return STATUS_SUCCESS;
}
