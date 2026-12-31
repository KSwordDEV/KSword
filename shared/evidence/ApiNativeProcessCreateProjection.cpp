#include "ApiNativeProcessCreateProjection.h"

// 将已核验 ANPC1 投影为唯一来源文档；64 位值使用十进制字符串保存，未知事实使用 null。
// 文档不提供现场对象资格，亦不由创建成功推导接续、授权或执行成功。
namespace Ksword::Evidence {
namespace {
// 输入 64 位原值，输出无损十进制字符串，避免消费者经浮点数损失精度。
JsonValue Number(std::uint64_t value)
{
    return JsonValue::makeString(std::to_string(value));
}

// 输入已核验的输出读取状态，返回稳定的规范文档标识。
const char* OutputName(ApiNativeProcessCreateOutputState state) noexcept
{
    switch (state) {
    case ApiNativeProcessCreateOutputState::NullPointer:
        return "null-pointer";
    case ApiNativeProcessCreateOutputState::Unreadable:
        return "unreadable";
    case ApiNativeProcessCreateOutputState::Read:
        return "read";
    default:
        return "not-read";
    }
}

// 输入原请求 parent 来源，输出规范标识；不将请求来源解释为内核继承关系。
const char* ParentName(ApiNativeProcessCreateParentSource source) noexcept
{
    switch (source) {
    case ApiNativeProcessCreateParentSource::ImplicitCreator:
        return "implicit-creator-input";
    case ApiNativeProcessCreateParentSource::AttributeHandle:
        return "parent-attribute-handle-input";
    case ApiNativeProcessCreateParentSource::ExplicitHandle:
        return "explicit-parent-handle-input";
    default:
        return "unknown";
    }
}

// 输入输出槽的原地址、读取状态、句柄位模式和 SEH 码，输出读取事实文档。
// applicable=false 表示该 API 没有此输出，返回 null；句柄已读不等于强身份有效。
JsonValue Output(ApiNativeProcessCreateOutputState state, std::uint64_t address,
    std::uint64_t handle, std::uint32_t exception, bool applicable)
{
    if (!applicable) {
        return {};
    }
    return JsonValue::makeObject({
        {"address", Number(address)},
        {"readState", JsonValue::makeString(OutputName(state))},
        {"handle", state == ApiNativeProcessCreateOutputState::Read ? Number(handle) : JsonValue{}},
        {"readException", state == ApiNativeProcessCreateOutputState::Unreadable
            ? JsonValue::makeUInt(exception) : JsonValue{}}
    });
}
} // namespace

JsonValue ApiNativeProcessCreateSourceDocument(const ApiNativeProcessCreateFieldsV1& f)
{
    if (!ValidApiNativeProcessCreateFields(f)) {
        return {};
    }
    // 有效位决定事实是否已知；已知零值与未知 null 保持区分。
    const auto has = [&](std::uint32_t bit) {
        return (f.flags & bit) != 0;
    };
    const auto time = [&](std::uint32_t bit, std::uint64_t value) {
        return has(bit) ? Number(value) : JsonValue{};
    };
    const auto id = [&](std::uint32_t bit, std::uint32_t value) {
        return has(bit) ? JsonValue::makeUInt(value) : JsonValue{};
    };
    const bool user = f.operation == ApiNativeProcessCreateOperation::NtCreateUserProcess; // 是否有线程参数／输出。
    const bool legacy = f.operation == ApiNativeProcessCreateOperation::NtCreateProcess; // BOOLEAN 输入不作 Flags。
    const auto outcome = ApiNativeProcessCreateCallOutcome(f); // 原调用结果，与输出查询成功分开。
    const auto cold = ApiNativeProcessCreateColdFlags(f); // 仅明确挂起条件才有转换结果。
    return JsonValue::makeObject({
        {"schemaVersion", JsonValue::makeUInt(1)},
        {"format", JsonValue::makeString("ANPC1")},
        {"operation", JsonValue::makeString(user ? "NtCreateUserProcess" : legacy ? "NtCreateProcess" : "NtCreateProcessEx")},
        {"architecture", JsonValue::makeUInt(f.architecture)},
        {"operationId", Number(f.operationId)},
        {"observationFlags", JsonValue::makeUInt(f.flags)},
        {"requestedUtc", time(NativeCreateRequestedUtc, f.requestedUtc)},
        {"enterQpc", time(NativeCreateEnterQpc, f.enterQpc)},
        {"returnQpc", time(NativeCreateReturnQpc, f.returnQpc)},
        {"ntStatus", has(NativeCreateReturned) ? JsonValue::makeInt(f.ntStatus) : JsonValue{}},
        {"ntStatusBits", has(NativeCreateReturned)
            ? JsonValue::makeUInt(static_cast<std::uint32_t>(f.ntStatus)) : JsonValue{}},
        {"outcome", JsonValue::makeString(outcome == ApiNativeProcessCreateOutcome::Succeeded ? "succeeded" :
            outcome == ApiNativeProcessCreateOutcome::Failed ? "failed" : "unknown")},
        {"succeeded", outcome == ApiNativeProcessCreateOutcome::Unknown ? JsonValue{} :
            JsonValue::makeBool(outcome == ApiNativeProcessCreateOutcome::Succeeded)},
        {"processFlags", legacy ? JsonValue{} : JsonValue::makeUInt(f.processFlags)},
        {"inheritObjectTableRaw", legacy ? JsonValue::makeUInt(f.inheritObjectTable) : JsonValue{}},
        {"inheritObjectTable", legacy ? JsonValue::makeBool(f.inheritObjectTable != 0) : JsonValue{}},
        {"threadFlags", user ? JsonValue::makeUInt(f.threadFlags) : JsonValue{}},
        {"monitorStartupSuspendRequested", JsonValue::makeBool(has(NativeCreateMonitorSuspended))},
        {"processDesiredAccess", JsonValue::makeUInt(f.processDesiredAccess)},
        {"threadDesiredAccess", user ? JsonValue::makeUInt(f.threadDesiredAccess) : JsonValue{}},
        {"creator", JsonValue::makeObject({
            {"pid", JsonValue::makeUInt(f.creatorPid)},
            {"creationFileTime", time(NativeCreateCreatorProcess, f.creatorCreationFileTime)},
            {"tid", JsonValue::makeUInt(f.creatorTid)},
            {"threadCreationFileTime", time(NativeCreateCreatorThread, f.creatorThreadCreationFileTime)}
        })},
        {"requestedParent", JsonValue::makeObject({
            {"source", JsonValue::makeString(ParentName(f.parentSource))},
            {"inputHandle", f.parentSource == ApiNativeProcessCreateParentSource::AttributeHandle ||
                f.parentSource == ApiNativeProcessCreateParentSource::ExplicitHandle
                    ? Number(f.inputParentHandle) : JsonValue{}},
            {"pid", id(NativeCreateParentProcess, f.parentPid)},
            {"creationFileTime", time(NativeCreateParentProcess, f.parentCreationFileTime)},
            {"readError", f.parentReadError ? JsonValue::makeUInt(f.parentReadError) : JsonValue{}},
            {"attributeListAddress", user ? Number(f.attributeListAddress) : JsonValue{}}
        })},
        {"inheritedParent", JsonValue::makeObject({
            {"pid", id(NativeCreateInheritedParentPid, f.inheritedParentPid)},
            {"creationFileTime", JsonValue{}},
            {"queryStatus", has(NativeCreateParentQueryAttempted)
                ? JsonValue::makeInt(f.inheritedParentQueryStatus) : JsonValue{}}
        })},
        {"target", JsonValue::makeObject({
            {"pid", id(NativeCreateTargetProcess, f.targetPid)},
            {"creationFileTime", time(NativeCreateTargetProcess, f.targetCreationFileTime)},
            {"initialTid", id(NativeCreateTargetThread, f.targetTid)},
            {"initialThreadCreationFileTime", time(NativeCreateTargetThread, f.targetThreadCreationFileTime)}
        })},
        {"processOutput", Output(f.processOutputState, f.processOutputAddress,
            f.outputProcessHandle, f.processOutputException, true)},
        {"threadOutput", Output(f.threadOutputState, f.threadOutputAddress,
            f.outputThreadHandle, f.threadOutputException, user)},
        {"coldCreationFlags", cold ? JsonValue::makeUInt(*cold) : JsonValue{}},
        {"coldCreateSuspended", cold ? JsonValue::makeBool(true) : JsonValue{}},
        {"handoffQueued", JsonValue{}},
        {"ready", JsonValue{}},
        {"execution", JsonValue{}},
        {"causalityConfirmed", JsonValue::makeBool(false)}
    });
}

JsonValue ApiNativeProcessCreateSourceDocument(const ks::winapi_monitor::ApiMonitorEventPacket& packet)
{
    const auto fields = ReadApiNativeProcessCreateFields(packet); // 仅接受同包严格读取成功的 ANPC1。
    return fields ? ApiNativeProcessCreateSourceDocument(*fields) : JsonValue{};
}
} // namespace Ksword::Evidence
