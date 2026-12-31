#include "ApiTransferEvidence.h"
#include "../../../shared/evidence/ApiApcFields.h"
#include "../../../shared/evidence/ApiContextFields.h"
#include "../../../shared/evidence/ApiThreadResumeFields.h"
#include "../../../shared/evidence/ApiSectionMapReturnFields.h"

namespace Ksword::BehaviorAnalysis {

std::optional<ApiTransferThreadReturn> ReadApiTransferThreadReturn(
    const ks::winapi_monitor::ApiMonitorEventPacket& packet) noexcept
{
    // 先按已核验的模块族、导出名和类别区分原API与交接诊断，再解码返回字段。
    // 不能先把同operationId的任意包设为observed，否则先到的诊断会污染随后真实返回。
    const auto* clue = Evidence::ClassifyApiMonitorClue(packet);
    if (!clue) return std::nullopt;

    namespace monitor = ks::winapi_monitor;
    using namespace Evidence;
    ApiTransferThreadReturn returned; // 只保存本次解码，不从相同地址的其它原包借身份。
    // 输入各既有协议和精确地址，输出共同投影；required仍由各协议独立给出。
    const auto project = [&](const auto& fields, std::uint64_t address, std::uint64_t required,
        std::uint64_t identityRequired) {
        returned.enterQpc = fields.enterQpc;
        returned.returnQpc = fields.returnQpc; // 复用原调用计时；不以接包/归档时刻代替API返回时刻。
        returned.fields = ApiTransferTargetThread{fields.actorCreationFileTime, fields.targetPid,
            fields.targetCreationFileTime, fields.targetTid, fields.targetThreadCreationFileTime,
            address, (fields.flags & required) == required,
            (fields.flags & identityRequired) == identityRequired};
    };
    if (clue->family == "thread-create")
    {
        const auto fields = ReadApiInjectionFields(packet); // AAIP1原线程创建返回。
        if (fields && fields->operation == ApiInjectionOperation::ThreadCreate)
        {
            project(*fields, fields->startAddress, ApiInjectionActorIdentity | ApiInjectionTargetIdentity |
                ApiInjectionTargetStable | ApiInjectionThreadIdentity | ApiInjectionStartAddress,
                ApiInjectionActorIdentity | ApiInjectionTargetIdentity | ApiInjectionTargetStable | ApiInjectionThreadIdentity);
            returned.outcome = ApiInjectionCallOutcome(packet, *fields);
            returned.executionEligible = true;
        }
    }
    else if (clue->family == "apc-queue")
    {
        returned.kind = monitor::TransferHandoffKind::Apc;
        const auto fields = ReadApiApcFields(packet); // AAAP1入队接受不代表已经投递。
        if (fields && fields->operation == ApiApcOperation::Queue)
        {
            project(*fields, fields->routineAddress, ApiApcActorIdentity | ApiApcTargetIdentity |
                ApiApcThreadIdentity | ApiApcRoutineAddress | ApiApcTargetStable,
                ApiApcActorIdentity | ApiApcTargetIdentity | ApiApcThreadIdentity | ApiApcTargetStable);
            const auto outcome = ApiApcCallOutcome(packet); // 原BOOL/NTSTATUS独立核验。
            returned.outcome = outcome == ApiApcQueueOutcome::Accepted ? ApiInjectionOutcome::Succeeded :
                outcome == ApiApcQueueOutcome::Failed ? ApiInjectionOutcome::Failed : ApiInjectionOutcome::Unknown;
            returned.executionEligible = true;
        }
    }
    else if (clue->family == "thread-context")
    {
        returned.kind = monitor::TransferHandoffKind::Context;
        const auto fields = ReadApiContextFields(packet); // AACT1保留原CONTROL请求及ABI。
        if (fields && fields->operation == ApiContextOperation::Set)
        {
            project(*fields, fields->requestedIp, ApiContextActorIdentity | ApiContextTargetIdentity |
                ApiContextThreadIdentity | ApiContextFlags | ApiContextControlRegisters | ApiContextTargetStable,
                ApiContextActorIdentity | ApiContextTargetIdentity | ApiContextThreadIdentity | ApiContextTargetStable);
            const auto outcome = ApiContextCallOutcome(packet); // 接受请求不证明已应用或执行。
            returned.outcome = outcome == ApiContextOutcome::Accepted ? ApiInjectionOutcome::Succeeded :
                outcome == ApiContextOutcome::Failed ? ApiInjectionOutcome::Failed : ApiInjectionOutcome::Unknown;
            returned.executionEligible = ApiContextHasMatchedControlRequest(*fields) &&
                fields->contextArchitecture == 64 && (fields->flags & ApiContextTargetStable);
            // 保留旧包及不匹配请求的成功返回/强线程观察；请求ABI不能替代实际目标machine。
        }
    }
    else if (clue->family == "thread-resume")
    {
        returned.kind = monitor::TransferHandoffKind::ThreadResume;
        const auto fields = ReadApiThreadResumeFields(packet); // AATR1恢复前IP与成功输出分别有效。
        if (fields)
        {
            project(*fields, fields->observedIp, ApiThreadResumeActorIdentity | ApiThreadResumeTargetIdentity |
                ApiThreadResumeThreadIdentity | ApiThreadResumeTargetStable | ApiThreadResumeControlIp | ApiThreadResumeContextTargetMatched,
                ApiThreadResumeActorIdentity | ApiThreadResumeTargetIdentity | ApiThreadResumeThreadIdentity | ApiThreadResumeTargetStable);
            const auto outcome = ApiThreadResumeCallOutcome(packet); // 0/>1不等于释放最后一次挂起。
            returned.outcome = outcome == ApiThreadResumeOutcome::Succeeded ? ApiInjectionOutcome::Succeeded :
                outcome == ApiThreadResumeOutcome::Failed ? ApiInjectionOutcome::Failed : ApiInjectionOutcome::Unknown;
            returned.executionEligible = ApiThreadResumeHasMatchedControlIp(*fields) && fields->contextArchitecture == 64 &&
                (fields->flags & ApiThreadResumePreviousSuspendCount) && fields->previousSuspendCount == 1;
        }
    }
    else return std::nullopt;
    return returned; // 原返回包未知不能变成“未观察”，更不能作为API失败放行。
}

std::optional<ApiTransferTargetThread> ReadApiTransferObservationTarget(
    const ks::winapi_monitor::ApiMonitorEventPacket& packet, std::uint64_t sourceCreation) noexcept
{
    const auto returned = ReadApiTransferThreadReturn(packet);
    if (!packet.pid || !packet.tid || !packet.sessionIdentity || !packet.timestamp100ns || !sourceCreation ||
        !returned || returned->outcome != Evidence::ApiInjectionOutcome::Succeeded || !returned->fields)
        return std::nullopt;
    const auto& fields = *returned->fields;
    if (!fields.identityComplete || fields.actorCreationFileTime != sourceCreation ||
        fields.targetPid <= 4 || fields.targetPid > MAXDWORD || fields.targetPid == packet.pid ||
        !fields.targetCreationFileTime || !fields.targetTid || fields.targetTid > MAXDWORD ||
        !fields.targetThreadCreationFileTime || fields.targetThreadCreationFileTime < fields.targetCreationFileTime)
        return std::nullopt;
    return fields;
}

std::optional<ApiProcessObservationTarget> ReadApiProcessObservationTarget(
    const ks::winapi_monitor::ApiMonitorEventPacket& packet, std::uint64_t sourceCreation) noexcept
{
    using namespace Evidence;
    if (!packet.pid || !packet.tid || !packet.sessionIdentity || !packet.timestamp100ns || !sourceCreation)
        return std::nullopt;
    std::uint64_t pid = 0, creation = 0;
    auto kind = ApiProcessObservationKind::SectionMap;
    if (const auto mapping = ReadApiSectionMapEvidence(packet); mapping.returned) {
        constexpr auto required = ApiSectionMapReturnActorIdentity | ApiSectionMapReturnTargetIdentity |
            ApiSectionMapReturnTargetStable;
        const auto& fields = *mapping.returned;
        if (mapping.outcome != ApiSectionMapOutcome::Accepted || (fields.flags & required) != required ||
            fields.actorCreationFileTime != sourceCreation) return std::nullopt;
        pid = fields.targetPid;
        creation = fields.targetCreationFileTime;
    } else {
        const auto write = ReadApiInjectionFields(packet);
        constexpr auto required = ApiInjectionActorIdentity | ApiInjectionTargetIdentity | ApiInjectionTargetStable |
            ApiInjectionAddress | ApiInjectionCompletedLength;
        if (!write || write->operation != ApiInjectionOperation::MemoryWrite ||
            (write->flags & required) != required || write->actorCreationFileTime != sourceCreation ||
            !write->address || !write->completedBytes || write->completedBytes > write->requestedBytes ||
            write->completedBytes > UINT64_MAX - write->address) return std::nullopt;
        const auto outcome = ApiInjectionCallOutcome(packet, *write);
        if (outcome != ApiInjectionOutcome::Succeeded && outcome != ApiInjectionOutcome::Partial)
            return std::nullopt;
        pid = write->targetPid;
        creation = write->targetCreationFileTime;
        kind = ApiProcessObservationKind::MemoryWrite;
    }
    if (pid <= 4 || pid > MAXDWORD || pid == packet.pid || !creation) return std::nullopt;
    return ApiProcessObservationTarget{static_cast<DWORD>(pid), creation, kind};
}

bool ApiTransferThreadIdentityMatches(DWORD sourcePid, std::uint64_t sourceCreation,
    const ks::winapi_monitor::TransferHandoffRequest& request,
    const ks::winapi_monitor::ApiMonitorEventPacket& packet,
    const ApiTransferThreadReturn& returned) noexcept
{
    if (request.kind != static_cast<DWORD>(returned.kind) ||
        !sourcePid || !sourceCreation || request.sourceCreation != sourceCreation ||
        !request.operationId || packet.operationId != request.operationId ||
        packet.pid != sourcePid || !request.sourceTid || packet.tid != request.sourceTid ||
        !packet.sessionIdentity || !returned.fields)
        return false;

    const auto& fields = *returned.fields;
    return fields.complete && fields.actorCreationFileTime == sourceCreation &&
        request.targetPid && fields.targetPid == request.targetPid &&
        request.targetCreation && fields.targetCreationFileTime == request.targetCreation &&
        request.address && fields.address == request.address &&
        fields.targetTid && fields.targetTid <= MAXDWORD && fields.targetThreadCreationFileTime &&
        fields.targetThreadCreationFileTime >= fields.targetCreationFileTime &&
        (!request.targetTid || fields.targetTid == request.targetTid) &&
        (!request.targetThreadCreation || fields.targetThreadCreationFileTime == request.targetThreadCreation);
}

} // namespace Ksword::BehaviorAnalysis
