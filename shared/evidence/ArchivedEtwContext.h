#pragma once

#include "EvidenceJson.h"
#include <charconv>
#include <cstdint>
#include <optional>
#include <string>

namespace Ksword::Evidence {

// EVENT_BUFFER_CONTEXT四字节的完整原值。ProcessorIndex与BYTE ProcessorNumber是互斥解释。
struct EtwBufferContext {
    std::uint16_t processorData = 0; // 原union两字节，含旧布局Alignment，不能只保留BYTE CPU。
    std::uint16_t loggerId = 0;
    bool processorIndexLayout = false;
    bool operator==(const EtwBufferContext&) const = default;
};

// 本端接纳序号不冒充ETW内核序号；source loss只由来源回执给出，不以本地零丢失代替。
struct EtwCaptureContext {
    std::uint64_t sourceSequence = 0;
    std::uint64_t queueDroppedBefore = 0;
    std::uint64_t sourceTimestamp = 0; // ClientContext=1且RAW_TIMESTAMP，保留头部QPC原64位模式。
    std::optional<std::uint64_t> sourceQpcFrequencyHz; // 启动时实测；不可得保持null，不猜单位或换算FILETIME。
    bool operator==(const EtwCaptureContext&) const = default;
};

inline JsonValue EtwBufferContextDocument(const EtwBufferContext& context)
{
    return JsonValue::makeObject({{"layout", JsonValue::makeString(context.processorIndexLayout ? "index16" : "number8")},
        {"processorData", JsonValue::makeUInt(context.processorData)}, {"loggerId", JsonValue::makeUInt(context.loggerId)},
        {"processorIndex", context.processorIndexLayout ? JsonValue::makeUInt(context.processorData) : JsonValue::makeNull()},
        {"processorNumber", context.processorIndexLayout ? JsonValue::makeNull() : JsonValue::makeUInt(context.processorData & 255u)},
        {"alignment", context.processorIndexLayout ? JsonValue::makeNull() : JsonValue::makeUInt(context.processorData >> 8)}});
}

inline JsonValue EtwCaptureContextDocument(const EtwCaptureContext& context)
{
    return JsonValue::makeObject({{"profile", JsonValue::makeString("kernel-syscall-v1")},
        {"clientContext", JsonValue::makeUInt(1)}, {"timestampDomain", JsonValue::makeString("qpc")},
        {"rawTimestamp", JsonValue::makeBool(true)},
        {"sourceTimestamp", JsonValue::makeString(std::to_string(context.sourceTimestamp))},
        {"sourceQpcFrequencyHz", context.sourceQpcFrequencyHz ?
            JsonValue::makeString(std::to_string(*context.sourceQpcFrequencyHz)) : JsonValue::makeNull()},
        {"sourceSequence", JsonValue::makeString(std::to_string(context.sourceSequence))},
        {"queueDroppedBefore", JsonValue::makeString(std::to_string(context.queueDroppedBefore))}});
}

// 两个可选组均整组读取：旧档缺组保持nullopt，部分字段/类型/布局矛盾必须拒绝。
inline bool ReadArchivedEtwContext(const JsonValue& metadata, std::optional<EtwBufferContext>& buffer,
    std::optional<EtwCaptureContext>& capture)
{
    buffer.reset();
    capture.reset();
    std::optional<EtwBufferContext> parsedBuffer;
    std::optional<EtwCaptureContext> parsedCapture;
    const auto narrow = [](const JsonValue* value, std::uint64_t maximum) -> std::optional<std::uint64_t> {
        std::uint64_t number = 0;
        return value && value->type() == JsonType::UInt && value->tryGetU64(number) && number <= maximum ?
            std::optional{number} : std::nullopt;
    };
    const auto textIs = [](const JsonValue* value, const char* expected) {
        std::string text;
        return value && value->tryGetString(text) && text == expected;
    };
    const auto decimal = [](const JsonValue* value) -> std::optional<std::uint64_t> {
        std::string text;
        if (!value || !value->tryGetString(text) || text.empty() || text.size() > 20 ||
            (text.size() > 1 && text.front() == '0')) return {};
        std::uint64_t number = 0;
        const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), number);
        return error == std::errc{} && end == text.data() + text.size() ? std::optional{number} : std::nullopt;
    };
    if (const auto* group = metadata.find("bufferContext"))
    {
        const auto* members = group->asObject();
        const auto flags = narrow(metadata.find("headerFlags"), UINT16_MAX);
        const auto word = narrow(group->find("processorData"), UINT16_MAX);
        const auto logger = narrow(group->find("loggerId"), UINT16_MAX);
        const auto* index = group->find("processorIndex");
        const auto* number = group->find("processorNumber");
        const auto* alignment = group->find("alignment");
        if (!members || members->size() != 6 || !flags || !word || !logger || !index || !number || !alignment) return false;
        const bool indexLayout = (*flags & 0x0200u) != 0; // EVENT_HEADER_FLAG_PROCESSOR_INDEX原位。
        if (indexLayout ? (!textIs(group->find("layout"), "index16") || narrow(index, UINT16_MAX) != word ||
                !number->isNull() || !alignment->isNull()) :
            (!textIs(group->find("layout"), "number8") || !index->isNull() ||
                narrow(number, UINT8_MAX) != std::optional<std::uint64_t>(*word & 255u) ||
                narrow(alignment, UINT8_MAX) != std::optional<std::uint64_t>(*word >> 8))) return false;
        parsedBuffer = EtwBufferContext{static_cast<std::uint16_t>(*word), static_cast<std::uint16_t>(*logger), indexLayout};
    }
    if (const auto* group = metadata.find("captureContext"))
    {
        const auto* members = group->asObject();
        const auto sequence = decimal(group->find("sourceSequence"));
        const auto dropped = decimal(group->find("queueDroppedBefore"));
        const auto clock = narrow(group->find("clientContext"), UINT32_MAX);
        const auto timestamp = decimal(group->find("sourceTimestamp"));
        const auto* frequency = group->find("sourceQpcFrequencyHz");
        const auto hz = decimal(frequency);
        const auto* fileTime = metadata.find("sourceFileTime100ns");
        const auto* raw = group->find("rawTimestamp");
        bool isRaw = false;
        if (!members || members->size() != 8 || !parsedBuffer || !sequence || !*sequence || !dropped || clock != 1 ||
            !timestamp || !frequency || (!frequency->isNull() && (!hz || !*hz)) || !fileTime || !fileTime->isNull() ||
            !textIs(group->find("profile"), "kernel-syscall-v1") ||
            !textIs(group->find("timestampDomain"), "qpc") || !raw || !raw->tryGetBool(isRaw) || !isRaw) return false;
        parsedCapture = EtwCaptureContext{*sequence, *dropped, *timestamp, hz};
    }
    buffer = parsedBuffer;
    capture = parsedCapture;
    return true;
}

} // namespace Ksword::Evidence
