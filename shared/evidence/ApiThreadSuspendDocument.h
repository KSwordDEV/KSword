#pragma once

#include "ApiThreadSuspendFields.h"
#include "EvidenceJson.h"
#include <string>

namespace Ksword::Evidence {

// 共享AATS1投影只使用同一严格原包，不通过当前PID或句柄重新查询目标。
inline JsonValue ApiThreadSuspendDocument(const ks::winapi_monitor::ApiMonitorEventPacket& packet)
{
    using V = JsonValue;
    const auto fields = ReadApiThreadSuspendFields(packet);
    if (!fields) return V::makeNull();
    const auto& f = *fields;
    const auto number = [](std::uint64_t value) { return V::makeString(std::to_string(value)); };
    const auto optional = [&](std::uint64_t flag, std::uint64_t value) {
        return (f.flags & flag) ? number(value) : V::makeNull();
    };
    constexpr auto strongTarget = ApiThreadSuspendTargetIdentity | ApiThreadSuspendThreadIdentity;
    const bool known = f.outputState == ApiThreadSuspendOutputState::Known;
    return V::makeObject({
        {"flags", number(f.flags)},
        {"pointerBits", V::makeUInt(f.pointerBits)},
        {"actorCreationFileTime", optional(ApiThreadSuspendActorIdentity, f.actorCreationFileTime)},
        {"targetPid", optional(ApiThreadSuspendTargetIdentity, f.targetPid)},
        {"targetCreationFileTime", optional(ApiThreadSuspendTargetIdentity, f.targetCreationFileTime)},
        {"targetTid", optional(ApiThreadSuspendThreadIdentity, f.targetTid)},
        {"targetThreadCreationFileTime", optional(ApiThreadSuspendThreadIdentity, f.targetThreadCreationFileTime)},
        {"targetStable", (f.flags & strongTarget) == strongTarget ?
            V::makeBool((f.flags & ApiThreadSuspendTargetStable) != 0) : V::makeNull()},
        {"inputThreadHandle", number(f.inputThreadHandle)},
        {"inputPreviousCountAddress", number(f.inputPreviousCountAddress)},
        {"previousSuspendCount", known ? number(f.previousSuspendCount) : V::makeNull()},
        {"enterQpc", f.enterQpc ? number(f.enterQpc) : V::makeNull()},
        {"returnQpc", f.returnQpc ? number(f.returnQpc) : V::makeNull()},
        {"outputState", V::makeString(ApiThreadSuspendOutputStateName(f.outputState))},
        {"outputKnown", V::makeBool(known)},
        {"succeeded", V::makeBool(ApiThreadSuspendSucceeded(packet))},
        {"resultCode", V::makeInt(packet.resultCode)},
        {"returnBits", number(packet.hookAddress)},
        {"statusDomain", V::makeString(std::wstring_view(packet.apiName) == L"NtSuspendThread" ? "ntstatus" : "win32")},
        {"observationOnly", V::makeBool(true)},
        {"executionClaimed", V::makeBool(false)}});
}
} // namespace Ksword::Evidence
