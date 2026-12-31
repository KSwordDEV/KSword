#pragma once
#include "ApiMemoryReadFields.h"
#include "EvidenceJson.h"
#include <string>

namespace Ksword::Evidence {
// 从完整原包构造无损读取观察；无合法字段时返回 null。
inline JsonValue ApiMemoryReadDocument(const ks::winapi_monitor::ApiMonitorEventPacket& packet)
{
    using V = JsonValue;
    const auto fields = ReadApiMemoryReadFields(packet); // 严格核验后的同包字段。
    if (!fields) return V::makeNull();
    const auto& f = *fields;
    const auto number = [](std::uint64_t value) { return V::makeString(std::to_string(value)); };
    const auto optional = [&](std::uint64_t flag, std::uint64_t value) {
        return f.flags & flag ? number(value) : V::makeNull();
    };
    const bool known = f.lengthState == ApiMemoryReadLengthState::Known;
    return V::makeObject({
        {"flags", number(f.flags)}, {"pointerBits", V::makeUInt(f.pointerBits)},
        {"actorCreationFileTime", optional(ApiMemoryReadActorIdentity, f.actorCreationFileTime)},
        {"targetPid", optional(ApiMemoryReadTargetIdentity, f.targetPid)},
        {"targetCreationFileTime", optional(ApiMemoryReadTargetIdentity, f.targetCreationFileTime)},
        {"targetStable", V::makeBool((f.flags & ApiMemoryReadTargetStable) != 0)},
        {"address", number(f.address)}, {"buffer", number(f.buffer)},
        {"requestedBytes", number(f.requestedBytes)}, {"inputProcessHandle", number(f.inputProcessHandle)},
        {"enterQpc", f.enterQpc ? number(f.enterQpc) : V::makeNull()},
        {"returnQpc", f.returnQpc ? number(f.returnQpc) : V::makeNull()},
        {"lengthState", V::makeString(ApiMemoryReadLengthStateName(f.lengthState))},
        {"lengthKnown", V::makeBool(known)}, {"completedBytes", known ? number(f.completedBytes) : V::makeNull()},
        {"succeeded", V::makeBool(ApiMemoryReadSucceeded(packet))},
        {"observationOnly", V::makeBool(true)}, {"executionClaimed", V::makeBool(false)}});
}
}
