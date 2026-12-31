#pragma once

#include "ApiContextReadFields.h"
#include "EvidenceJson.h"

#include <string>

namespace Ksword::Evidence {

// ApiContextReadDocument：把严格核验后的 AACQ1 同包字段投影为只读 JSON。
inline JsonValue ApiContextReadDocument(const ks::winapi_monitor::ApiMonitorEventPacket& packet)
{
    using V = JsonValue;
    const auto fields = ReadApiContextReadFields(packet); // 共享 AACQ1 严格解码结果。
    if (!fields) {
        return V::makeNull();
    }

    const auto& f = *fields; // 已通过严格 codec 的独立读取观察。
    const auto number = [](std::uint64_t value) { // 以十进制字符串保留完整 64 位值。
        return V::makeString(std::to_string(value));
    };
    const auto optional = [&](std::uint64_t flag, std::uint64_t value) { // 按有效位投影字段或 null。
        return (f.flags & flag) ? number(value) : V::makeNull();
    };
    const bool requestKnown = (f.flags & ApiContextReadRequestFlagsKnown) != 0; // 请求 flags 是否安全采到。
    const bool outputKnown = f.outputState == ApiContextReadOutputState::Known; // 返回 flags 是否安全采到。
    const bool succeeded = ApiContextReadSucceeded(packet); // 精确 API 返回约定所得结果。
    constexpr auto targetIdentity = ApiContextReadTargetIdentity | ApiContextReadThreadIdentity; // 完整强目标的两类有效位。

    return V::makeObject({
        {"flags", number(f.flags)},
        {"pointerBits", V::makeUInt(f.pointerBits)},
        {"actorCreationFileTime", optional(ApiContextReadActorIdentity, f.actorCreationFileTime)},
        {"targetPid", optional(ApiContextReadTargetIdentity, f.targetPid)},
        {"targetCreationFileTime", optional(ApiContextReadTargetIdentity, f.targetCreationFileTime)},
        {"targetTid", optional(ApiContextReadThreadIdentity, f.targetTid)},
        {"targetThreadCreationFileTime", optional(ApiContextReadThreadIdentity, f.targetThreadCreationFileTime)},
        {"targetStable", (f.flags & targetIdentity) == targetIdentity ?
            V::makeBool((f.flags & ApiContextReadTargetStable) != 0) : V::makeNull()},
        {"inputThreadHandle", number(f.inputThreadHandle)},
        {"inputContextAddress", number(f.inputContextAddress)},
        {"requestedFlags", requestKnown ? number(f.requestedFlags) : V::makeNull()},
        {"outputFlags", outputKnown ? number(f.outputFlags) : V::makeNull()},
        {"enterQpc", f.enterQpc ? number(f.enterQpc) : V::makeNull()},
        {"returnQpc", f.returnQpc ? number(f.returnQpc) : V::makeNull()},
        {"outputState", V::makeString(ApiContextReadOutputStateName(f.outputState))},
        {"outputKnown", V::makeBool(outputKnown)},
        {"succeeded", V::makeBool(succeeded)},
        {"resultCode", V::makeInt(packet.resultCode)},
        {"returnBits", number(packet.hookAddress)},
        {"statusDomain", V::makeString(std::wstring_view(packet.apiName) == L"NtGetContextThread"
            ? "ntstatus" : "win32")},
        {"observationOnly", V::makeBool(true)},
        {"executionClaimed", V::makeBool(false)}});
}

} // namespace Ksword::Evidence
