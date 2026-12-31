#pragma once

#include "ApiSectionMapReturnFields.h"
#include "ApiHandoffReceiptView.h"

namespace Ksword::Evidence {

// 输入严格解析后的单槽读取状态，输出稳定机器标识；不从数值零推断读取成功。
inline const char* ApiSectionMapOutputName(ApiSectionMapReturnOutputState state) noexcept
{
    switch (state) {
    case ApiSectionMapReturnOutputState::Read:
        return "read";
    case ApiSectionMapReturnOutputState::NullPointer:
        return "null-pointer";
    case ApiSectionMapReturnOutputState::Unreadable:
        return "unreadable";
    default:
        return "not-read";
    }
}

// 三端原包详情和历史候选调用此函数取得唯一节映射文档。
// common为旧原值或新公共投影，returned只允许严格V2，outcome为旧读侧结果，packet为同包拥有型元数据。
// 返回无损JSON；旧档不生成实际offset/源位宽/读取状态，不访问任何历史地址。
inline JsonValue ApiSectionMapSourceDocument(const ApiSectionMapFieldsV1& common,
    const std::optional<ApiSectionMapReturnFieldsV2>& returned, ApiSectionMapOutcome outcome,
    const std::optional<ApiSectionMapReturnPacketMetadata>& packet = {})
{
    if (returned && !ValidApiSectionMapReturnFields(*returned)) {
        return {};
    }
    const auto fields = returned ? ProjectApiSectionMapReturnCommon(*returned) : common; // V2是自己的权威源。
    const auto number = [](std::uint64_t value) { // value为原64位数，返回十进制字符串以免浮点截断。
        return JsonValue::makeString(std::to_string(value));
    };
    const auto optional = [&](std::uint64_t flag, std::uint64_t value) { // flag为所需有效位，value为其原值。
        return fields.flags & flag ? number(value) : JsonValue{};
    };
    const auto time = [&](std::uint64_t flag, std::uint64_t value) { // 原时点按各自有效位返回；旧档沿原解释。
        return !returned || (returned->flags & flag) ? number(value) : JsonValue{};
    };
    // 旧AASM1结果保留调用方的原解释；V2结果只能来自它自身已核验的原NTSTATUS。
    if (returned) {
        outcome = returned->ntStatus >= 0 ? ApiSectionMapOutcome::Accepted : ApiSectionMapOutcome::Failed;
    }
    const auto state = [&](ApiSectionMapReturnOutputState value) { // value为独立读取状态，旧档没有此项。
        return returned ? JsonValue::makeString(ApiSectionMapOutputName(value)) : JsonValue{};
    };
    JsonValue source; // 仅来自同一原包的元数据；旧行没有V2快照时保持null，不从活采集环境补值。
    if (returned && packet) {
        const auto& original = *packet; // 本行冻结的原包元数据，不借当前会话或其它候选。
        const auto hashEnd = std::find(original.definitionSha256.begin(), original.definitionSha256.end(), '\0'); // 定长摘要的真实结尾。
        source = JsonValue::makeObject({
            {"pid", JsonValue::makeUInt(original.pid)},
            {"tid", JsonValue::makeUInt(original.tid)},
            {"apiId", JsonValue::makeUInt(original.apiId)},
            {"sessionIdentity", number(original.sessionIdentity)},
            {"operationId", number(original.operationId)},
            {"timestamp100ns", number(original.timestamp100ns)},
            {"duration100ns", original.hasDuration ? number(original.duration100ns) : JsonValue{}},
            {"definitionSha256", JsonValue::makeString(std::string(original.definitionSha256.begin(), hashEnd))}
        });
    }
    return JsonValue::makeObject({
        {"schema", JsonValue::makeString(returned ? "api-section-map-return-fields-v2" : "api-section-map-fields-v1")},
        {"format", JsonValue::makeString(returned ? "AASM2" : "AASM1")},
        {"operation", number(returned ? static_cast<std::uint64_t>(returned->operation) : static_cast<std::uint64_t>(fields.operation))},
        {"flags", number(returned ? returned->flags : fields.flags)},
        {"pointerBits", returned ? number(ApiSectionMapReturnPointerBits(*returned)) : JsonValue{}},
        {"packetSource", std::move(source)},
        {"actorCreationFileTime", optional(ApiSectionMapActorIdentity, fields.actorCreationFileTime)},
        {"targetPid", optional(ApiSectionMapTargetIdentity, fields.targetPid)},
        {"targetCreationFileTime", optional(ApiSectionMapTargetIdentity, fields.targetCreationFileTime)},
        {"targetStable", fields.flags & ApiSectionMapTargetIdentity
            ? JsonValue::makeBool((fields.flags & ApiSectionMapTargetStable) != 0) : JsonValue{}},
        {"requestedBase", optional(ApiSectionMapRequestedBase, fields.requestedBase)},
        {"requestedBytes", optional(ApiSectionMapRequestedBytes, fields.requestedBytes)},
        {"mappedBase", optional(ApiSectionMapMappedBase, fields.mappedBase)},
        {"mappedBytes", optional(ApiSectionMapMappedBytes, fields.mappedBytes)},
        {"sectionOffset", optional(ApiSectionMapSectionOffset, fields.sectionOffset)},
        {"actualSectionOffset", returned && (returned->flags & ApiSectionMapReturnActualOffset)
            ? number(returned->actualSectionOffset) : JsonValue{}},
        {"baseReadState", state(returned ? ApiSectionMapReturnBaseState(*returned) : ApiSectionMapReturnOutputState::NotRead)},
        {"bytesReadState", state(returned ? ApiSectionMapReturnBytesState(*returned) : ApiSectionMapReturnOutputState::NotRead)},
        {"offsetReadState", state(returned ? ApiSectionMapReturnOffsetState(*returned) : ApiSectionMapReturnOutputState::NotRead)},
        {"inputSectionHandle", number(fields.inputSectionHandle)},
        {"inputProcessHandle", number(fields.inputProcessHandle)},
        {"requestedProtection", number(fields.requestedProtection)},
        {"enterQpc", time(ApiSectionMapReturnEnterQpc, fields.enterQpc)},
        {"returnQpc", time(ApiSectionMapReturnReturnQpc, fields.returnQpc)},
        {"ntStatus", returned ? JsonValue::makeInt(returned->ntStatus) : JsonValue{}},
        {"ntStatusBits", returned ? JsonValue::makeUInt(static_cast<std::uint32_t>(returned->ntStatus)) : JsonValue{}},
        {"mapOutcome", JsonValue::makeString(outcome == ApiSectionMapOutcome::Accepted ? "accepted" :
            outcome == ApiSectionMapOutcome::Failed ? "failed" : "unknown")},
        // 原裸句柄及成功返回不能补充下列独立证明。
        {"sectionIdentity", JsonValue{}},
        {"sectionPin", JsonValue{}},
        {"viewBinding", JsonValue{}},
        {"aliasPropagation", JsonValue{}},
        {"execution", JsonValue{}}
    });
}

// 输入上面的唯一文档，输出Qt/Light共用可搜索字段。界面只渲染这些值，不另维护旧协议副本。
inline HandoffReceiptSection BuildApiSectionMapSourceView(const JsonValue& source)
{
    HandoffReceiptSection section{L"节映射参数"}; // 继续使用既有字段详情分区与布局。
    using HandoffReceiptView::Field;
    // 输入固定状态字段的标签/键，追加可翻译状态词；机器文档中的英文标识保持原样。
    const auto status = [&](const wchar_t* label, const char* key) {
        auto value = HandoffReceiptView::Scalar(source, key); // 仅转换已知状态，不猜测缺失值。
        if (value == "accepted") {
            value = "接受请求";
        } else if (value == "failed") {
            value = "失败";
        } else if (value == "read") {
            value = "已读取";
        } else if (value == "null-pointer") {
            value = "空指针";
        } else if (value == "unreadable") {
            value = "不可读";
        } else if (value == "not-read") {
            value = "未读取";
        } else {
            value = "未知";
        }
        section.fields.push_back({label, std::move(value), true});
    };
    Field(section, source, L"节映射协议", "format");
    status(L"节映射调用结果", "mapOutcome");
    Field(section, source, L"节映射操作类型", "operation");
    Field(section, source, L"节映射字段有效位", "flags");
    Field(section, source, L"源调用 ABI（位）", "pointerBits");
    const auto* packet = source.find("packetSource"); // 元数据随原行保存，不与当前选择或当前会话合并。
    if (packet && packet->asObject()) {
        Field(section, *packet, L"来源会话 ID", "sessionIdentity");
        Field(section, *packet, L"映射原操作 ID", "operationId");
        Field(section, *packet, L"映射原包 FILETIME", "timestamp100ns");
    }
    Field(section, source, L"API 输入节句柄", "inputSectionHandle");
    Field(section, source, L"API 输入进程句柄", "inputProcessHandle");
    Field(section, source, L"源进程创建 FILETIME", "actorCreationFileTime");
    Field(section, source, L"API 目标 PID", "targetPid");
    Field(section, source, L"目标进程创建 FILETIME", "targetCreationFileTime");
    Field(section, source, L"目标身份前后稳定", "targetStable");
    Field(section, source, L"请求映射基址", "requestedBase");
    Field(section, source, L"请求映射字节数", "requestedBytes");
    Field(section, source, L"实际映射基址（返回）", "mappedBase");
    Field(section, source, L"实际映射字节数（返回）", "mappedBytes");
    Field(section, source, L"节内偏移（原输入位模式）", "sectionOffset");
    Field(section, source, L"实际节内偏移（返回位模式）", "actualSectionOffset");
    status(L"映射基址读取状态", "baseReadState");
    status(L"映射长度读取状态", "bytesReadState");
    status(L"映射偏移读取状态", "offsetReadState");
    Field(section, source, L"请求映射保护", "requestedProtection");
    Field(section, source, L"调用进入 QPC", "enterQpc");
    Field(section, source, L"调用返回 QPC", "returnQpc");
    Field(section, source, L"原 NTSTATUS", "ntStatus");
    Field(section, source, L"节对象身份", "sectionIdentity");
    Field(section, source, L"映射视图绑定", "viewBinding");
    // 缺对象/绑定证明始终未知；数据文档不因裸句柄相同而建立别名关系。
    Field(section, source, L"别名传播", "aliasPropagation");
    Field(section, source, L"执行", "execution");
    return section;
}

} // namespace Ksword::Evidence
