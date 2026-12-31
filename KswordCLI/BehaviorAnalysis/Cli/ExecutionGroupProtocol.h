#pragma once

#include "Protocol.h"
#include "../Control/OwnedExecutionGroup.h"

namespace ks::cli::behavior_analysis::execution_group {

// 小型 UTF-8 配置仅承载明确站点，不读取历史项目来授予控制权。
[[nodiscard]] std::vector<control::ExecutionGroupSite> ReadSites(const std::wstring& path);
// 同一完整快照形状服务pause/continue/step；含活绑定requestId、clean、stopReason、armedPause和stepState。
[[nodiscard]] JsonValue StopToken(const control::NativeControlResult& state);
[[nodiscard]] bool ParseStopToken(const JsonValue& token, control::NativeControlResult& state);
// 完整成员表冻结原owner与同一完整快照，供混合Held/Armed批量动作直接回传。
[[nodiscard]] JsonValue SessionToken(const control::ExecutionGroupMember& member);
[[nodiscard]] JsonValue SessionToken(const control::ExecutionGroupSessionEntry& entry);
[[nodiscard]] bool ParseSessionToken(const JsonValue& token, control::ExecutionGroupSessionEntry& entry);
[[nodiscard]] JsonValue Report(const control::ExecutionGroupResult& result, bool repl = false);
[[nodiscard]] JsonValue ControlReport(const control::NativeControlResult& state);
// 同一纯值文档供CLI与两个桌面宿主使用，不依赖CLI命令实现或查询现场。
[[nodiscard]] inline JsonValue NativePageMappingFailureDocument(const std::optional<control::NativePageMappingFailure>& failure)
{
    using V = JsonValue;
    if (!failure) return V::makeNull();
    const auto& value = *failure;
    const auto count = [](std::uint64_t number) { return V::makeString(std::to_string(number)); };
    return V::makeObject({
        {"event", value.event ? V::makeObject({{"backendInstanceId", V::makeString(value.event->backendInstanceId)},
            {"serial", count(value.event->serial)}}) : V::makeNull()}, {"pageBase", count(value.address)},
        {"verificationError", V::makeUInt(value.verificationError)},
        {"registered", V::makeObject({{"allocationBase", count(value.allocationBase)},
            {"mappingGeneration", count(value.mappingGeneration)}, {"regionBase", count(value.registeredRegionBase)},
            {"regionBytes", count(value.registeredRegionBytes)}, {"memoryType", V::makeUInt(value.memoryType)},
            {"allocationProtection", V::makeUInt(value.allocationProtection)},
            {"originalProtection", V::makeUInt(value.originalProtection)}, {"expectedProtection", V::makeUInt(value.expectedProtection)},
            {"imageExecution", V::makeBool(value.imageExecution)}, {"imageWrites", V::makeBool(value.imageWrites)}})},
        {"queryReturnedBytes", count(value.queryReturnedBytes)}, {"queryError", V::makeUInt(value.queryError)},
        {"actual", value.actualKnown ? V::makeObject({{"base", count(value.actualBase)}, {"bytes", count(value.actualBytes)},
            {"allocationBase", count(value.actualAllocationBase)}, {"state", V::makeUInt(value.actualState)},
            {"type", V::makeUInt(value.actualType)}, {"protection", V::makeUInt(value.actualProtection)},
            {"allocationProtection", V::makeUInt(value.actualAllocationProtection)}}) : V::makeNull()}});
}
// 同次原寄存器调用诊断；缺失读取或未调用API始终为null，不生成默认现场。
[[nodiscard]] inline JsonValue NativeRegisterWriteDiagnosticDocument(const std::optional<control::NativeRegisterWriteDiagnostic>& diagnostic)
{
    using V = JsonValue;
    if (!diagnostic) return V::makeNull();
    const auto number = [](std::uint64_t value) { return V::makeString(std::to_string(value)); };
    const auto context = [&](const std::optional<control::NativeRegisterContextSnapshot>& value) {
        if (!value) return V::makeNull();
        return V::makeObject({{"ip", value->ip ? number(*value->ip) : V::makeNull()},
            {"flags", value->flags ? V::makeUInt(*value->flags) : V::makeNull()},
            {"dr0", number(value->addresses[0])}, {"dr1", number(value->addresses[1])},
            {"dr2", number(value->addresses[2])}, {"dr3", number(value->addresses[3])},
            {"dr6", number(value->dr6)}, {"dr7", number(value->dr7)}, {"wow64", V::makeBool(value->wow64)}});
    };
    const auto call = [](const std::optional<control::NativeRegisterCallResult>& value) {
        if (!value) return V::makeNull();
        return V::makeObject({{"requestedContextFlags", V::makeUInt(value->requestedContextFlags)},
            {"returnedContextFlags", value->returnedContextFlags ? V::makeUInt(*value->returnedContextFlags) : V::makeNull()},
            {"succeeded", V::makeBool(value->succeeded)}, {"error", V::makeUInt(value->error)}});
    };
    V restore = V::makeNull();
    if (diagnostic->threadRestore) {
        const auto& value = *diagnostic->threadRestore;
        const auto result = [](const std::optional<std::uint32_t>& value) {
            return value ? V::makeUInt(*value) : V::makeNull();
        };
        restore = V::makeObject({{"pid", V::makeUInt(value.pid)}, {"tid", V::makeUInt(value.tid)},
            {"creationFileTime", number(value.creationFileTime)}, {"address", number(value.address)},
            {"freeze", V::makeString(value.freeze == control::NativeImageBreakpointFreeze::OwnedEntryDebugEvent ? "owned-entry-event" :
                value.freeze == control::NativeImageBreakpointFreeze::CoveredByOriginalDebugEvent ? "covered-by-original-debug-event" : "none")},
            {"frozenBy", value.frozenBy ? V::makeObject({{"backendInstanceId", V::makeString(value.frozenBy->backendInstanceId)},
                {"serial", number(value.frozenBy->serial)}}) : V::makeNull()},
            {"lifetimeWait", result(value.lifetimeWait)}, {"suspendCalled", V::makeBool(value.suspendCalled)},
            {"suspendReturn", result(value.suspendReturn)}, {"suspendError", result(value.suspendError)},
            {"afterFailureLifetimeWait", result(value.afterFailureLifetimeWait)},
            {"exitFileTime", value.exitFileTime ? number(*value.exitFileTime) : V::makeNull()}});
    }
    return V::makeObject({{"before", context(diagnostic->before)}, {"submitted", context(diagnostic->submitted)},
        {"readback", context(diagnostic->readback)}, {"beforeRead", call(diagnostic->beforeRead)},
        {"controlReadBeforeWrite", call(diagnostic->controlReadBeforeWrite)}, {"write", call(diagnostic->write)},
        {"readbackRead", call(diagnostic->readbackRead)}, {"threadRestore", std::move(restore)}});
}
[[nodiscard]] std::string Utf8(std::wstring_view text);
[[nodiscard]] std::wstring Wide(std::string_view text);

// REPL 显式复制 token 的 UTF-8 JSON 十六进制字节；不存索引、不按停点 ID 补现场字段。
[[nodiscard]] std::string TokenText(const JsonValue& token);
[[nodiscard]] bool ParseTokenText(std::string_view text, JsonValue& token);

} // namespace ks::cli::behavior_analysis::execution_group
