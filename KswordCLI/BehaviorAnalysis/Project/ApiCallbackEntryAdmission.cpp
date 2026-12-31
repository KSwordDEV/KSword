#include "ApiCallbackEntryAdmission.h"
#include <utility>

namespace Ksword::BehaviorAnalysis {

bool ApiCallbackEntryAdmissions::Observe(const ks::winapi_monitor::ApiMonitorEventPacket& packet,
    std::uint32_t sourcePid, std::uint64_t processCreation, std::uint64_t sessionIdentity)
{
    const auto history = Evidence::ReadApiCallbackEntryHistory(packet); // 正式解析器唯一决定正文合法性。
    if (!history || !sourcePid || packet.pid != sourcePid || !processCreation || !sessionIdentity ||
        history->sessionIdentity != sessionIdentity ||
        history->fields.currentProcessCreationFileTime != processCreation) {
        return false;
    }
    const auto& fields = history->fields;
    const Key key{packet.pid, processCreation, fields.operationId}; // 当前entry来源，不用注册线程充当key。
    std::wstring body(packet.detailText, Evidence::kApiCallbackEntryTextLength);
    const auto previous = observations_.find(key);
    if (previous != observations_.end()) {
        if (previous->second.body != body || previous->second.history.sessionIdentity != sessionIdentity)
            previous->second.conflict = true;
        return !previous->second.conflict; // 已冲突的原项不会因后来重发原值而恢复准入。
    }
    observations_.emplace(key, ApiCallbackEntryObservation{*history, std::move(body), false});
    return true;
}

const ApiCallbackEntryObservation* ApiCallbackEntryAdmissions::Find(std::uint32_t pid,
    std::uint64_t processCreation, std::uint64_t operationId) const noexcept
{
    const auto found = observations_.find(Key{pid, processCreation, operationId});
    return found == observations_.end() ? nullptr : &found->second;
}

bool ApiCallbackEntryRequestMatches(const ApiCallbackEntryObservation& observation,
    std::uint32_t sourcePid, const ks::winapi_monitor::TransferHandoffRequest& request) noexcept
{
    const auto& fields = observation.history.fields; // 只比较严格解码的原值；注册资格由原scope账核验。
    return sourcePid && request.operationId && request.address && request.sourceCreation &&
        request.sourceTid && request.sourceThreadCreation && observation.history.sessionIdentity &&
        !observation.conflict && (request.version == ks::winapi_monitor::kTransferHandoffVersion || request.version == 10 || request.version == 6) &&
        request.size == sizeof(request) && !request.reserved && !request.reservedV6 &&
        !request.creationFlagsKnown && !request.creationFlags &&
        request.kind == static_cast<DWORD>(ks::winapi_monitor::TransferHandoffKind::CallbackEntry) &&
        fields.currentPid == sourcePid && request.targetPid == sourcePid &&
        fields.currentProcessCreationFileTime == request.sourceCreation &&
        request.targetCreation == request.sourceCreation &&
        fields.currentTid == request.sourceTid && request.targetTid == request.sourceTid &&
        fields.currentThreadCreationFileTime == request.sourceThreadCreation &&
        request.targetThreadCreation == request.sourceThreadCreation &&
        fields.callbackAddress == request.address && fields.operationId == request.operationId &&
        fields.requestedUtc == request.requestedUtc;
}

}
