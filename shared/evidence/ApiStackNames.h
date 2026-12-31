#pragma once

#include "EvidenceJson.h"
#include "../ApiMonitorCallStack.h"
#include <optional>
#include <span>

namespace Ksword::Evidence {

// EXE侧对同包地址的解析观察；原包不改写，旧档缺失时不查询当前PID。
struct ApiStackNames final {
    ApiStackNames() = default;
    ApiStackNames(const ApiStackNames&) = delete;
    ApiStackNames& operator=(const ApiStackNames&) = delete;
    std::uint32_t pid = 0;
    std::uint64_t creation = 0, session = 0, packetTime = 0, resolvedTime = 0;
    std::size_t count = 0;
    struct Frame {
        std::uint64_t address = 0, moduleBase = 0, moduleBytes = 0;
        std::optional<std::string> module, symbol;
    };
    std::array<Frame, ks::winapi_monitor::kCallStackCaptureFrameLimit> frames{};
    std::array<std::string_view, ks::winapi_monitor::kCallStackCaptureFrameLimit> modules{}, symbols{};

    void Index() noexcept
    {
        for (std::size_t index = 0; index < count; ++index)
        {
            modules[index] = frames[index].module ? *frames[index].module : std::string_view{};
            symbols[index] = frames[index].symbol ? *frames[index].symbol : std::string_view{};
        }
    }
};
using ApiStackNamesPtr = std::shared_ptr<const ApiStackNames>;

// 名称只有与原包每个地址和来源强实例一致才可进入规则；null/缺项保持逐帧Unknown。
inline bool MatchesApiStackNames(const ApiStackNames& names,
    const ks::winapi_monitor::ApiMonitorEventPacket& packet, std::uint64_t creation)
{
    ks::winapi_monitor::CallStackSnapshot stack;
    if (!creation || names.pid != packet.pid || names.creation != creation ||
        names.session != packet.sessionIdentity || names.packetTime != packet.timestamp100ns ||
        names.packetTime < creation || names.resolvedTime < names.packetTime ||
        !ks::winapi_monitor::ReadCallStackSnapshot(packet, stack) || names.count > names.frames.size() ||
        names.count != stack.count)
        return false;
    for (std::size_t index = 0; index < names.count; ++index)
    {
        const auto& frame = names.frames[index];
        if (frame.address != stack.frames[index] ||
            ((frame.module || frame.symbol) && (!frame.moduleBase || !frame.moduleBytes ||
                frame.address < frame.moduleBase || frame.address - frame.moduleBase >= frame.moduleBytes)))
            return false;
    }
    return true;
}

inline JsonValue ApiStackNamesDocument(const ApiStackNamesPtr& names)
{
    if (!names) return JsonValue::makeNull();
    const auto number = [](std::uint64_t value) { return JsonValue::makeU64Text(value, U64Format::Decimal); };
    JsonArray frames;
    for (std::size_t index = 0; index < names->count; ++index)
    {
        const auto& frame = names->frames[index];
        frames.push_back(JsonValue::makeObject({{"address", number(frame.address)},
            {"moduleBase", number(frame.moduleBase)}, {"moduleBytes", number(frame.moduleBytes)},
            {"module", frame.module ? JsonValue::makeString(*frame.module) : JsonValue::makeNull()},
            {"symbol", frame.symbol ? JsonValue::makeString(*frame.symbol) : JsonValue::makeNull()}}));
    }
    return JsonValue::makeObject({{"kind", JsonValue::makeString("api-stack-names-v1")},
        {"pid", JsonValue::makeUInt(names->pid)}, {"creation", number(names->creation)},
        {"session", number(names->session)}, {"packetTime", number(names->packetTime)},
        {"resolvedTime", number(names->resolvedTime)}, {"frames", JsonValue::makeArray(std::move(frames))}});
}

inline ApiStackNamesPtr ReadApiStackNames(const JsonValue& metadata,
    const ks::winapi_monitor::ApiMonitorEventPacket& packet, std::uint64_t creation)
{
    const auto* value = metadata.find("stackNames");
    if (!value || value->isNull()) return {};
    const auto number = [](const JsonValue& object, std::string_view key, std::uint64_t& result) {
        const auto* field = object.find(key);
        return field && field->tryGetU64(result);
    };
    std::string kind;
    std::uint64_t pid = 0;
    auto names = std::make_shared<ApiStackNames>();
    const auto* kindValue = value->find("kind");
    const auto* framesValue = value->find("frames");
    const auto* frames = framesValue ? framesValue->asArray() : nullptr;
    if (!kindValue || !kindValue->tryGetString(kind) || kind != "api-stack-names-v1" ||
        !number(*value, "pid", pid) || pid > UINT32_MAX || !number(*value, "creation", names->creation) ||
        !number(*value, "session", names->session) || !number(*value, "packetTime", names->packetTime) ||
        !number(*value, "resolvedTime", names->resolvedTime) || !frames || frames->size() > names->frames.size())
        return {};
    names->pid = static_cast<std::uint32_t>(pid);
    names->count = frames->size();
    const auto name = [](const JsonValue& object, std::string_view key, std::optional<std::string>& output) {
        const auto* field = object.find(key);
        if (!field) return false;
        if (field->isNull()) return true;
        std::string text;
        if (!field->tryGetString(text) || text.empty() || text.size() > 512 ||
            text.find_first_of(std::string_view{"\0\r\n\t", 4}) != std::string::npos) return false;
        output = std::move(text);
        return true;
    };
    for (std::size_t index = 0; index < names->count; ++index)
    {
        auto& frame = names->frames[index];
        const auto& record = (*frames)[index];
        if (!number(record, "address", frame.address) || !number(record, "moduleBase", frame.moduleBase) ||
            !number(record, "moduleBytes", frame.moduleBytes) || !name(record, "module", frame.module) ||
            !name(record, "symbol", frame.symbol)) return {};
    }
    if (!MatchesApiStackNames(*names, packet, creation)) return {};
    names->Index();
    return names;
}

} // namespace Ksword::Evidence
