#include "pch.h"
#include "ApiCallbackTransferObservation.h"
#include "ApiThreadTargetObservation.h"
#include "HookEngine.h"
#include <algorithm>
#include <iterator>

namespace apimon {
namespace {
struct RestoreCallbackLastError final {
    DWORD value;
    ~RestoreCallbackLastError() noexcept { ::SetLastError(value); }
};

// ApiThreadTargetObservation已有夹取当前线程对象的身份查询；不调用Complete/MarkReturn，
// 调用前复核不能发布调用后Stable、callback成功或真实取指。
ApiCallbackTransferObservation ReadCurrentIdentity() noexcept
{
    ApiCallbackTransferObservation result{};
    result.currentPid = ::GetCurrentProcessId();
    result.currentTid = ::GetCurrentThreadId();
    const ApiThreadTargetObservation identity(::GetCurrentThread());
    const auto& fields = identity.fields();
    constexpr auto required = ThreadTargetActor | ThreadTargetProcess | ThreadTargetThread;
    if ((fields.flags & required) == required &&
        fields.targetPid == result.currentPid && fields.targetTid == result.currentTid &&
        fields.actorCreationFileTime && fields.actorCreationFileTime == fields.targetCreationFileTime &&
        fields.targetThreadCreationFileTime >= fields.targetCreationFileTime) {
        result.currentProcessCreation = fields.targetCreationFileTime;
        result.currentThreadCreation = fields.targetThreadCreationFileTime;
    }
    return result;
}
}

ApiCallbackTransferObservation ObserveApiCallbackTransfer(const ApiCallbackTransferInput& input) noexcept
{
    const RestoreCallbackLastError restore{input.entryLastError};
    const ScopedInlineHookInternalBypass bypass; // 只覆盖本函数查询；不会跨原用户callback保留TLS层。
    auto result = ReadCurrentIdentity();
    result.callbackAddress = input.callbackAddress;
    result.operationId = input.operationId;
    result.requestedUtc = input.requestedUtc;
    result.enterQpc = input.enterQpc;
    return result; // 原地址和缺失值均保留，不补造注册关系或执行结果。
}

bool TryBuildApiCallbackPreEntryHandoffInput(const ApiCallbackTransferObservation& observation,
    ApiCallbackPreEntryHandoffInput& out) noexcept
{
    const RestoreCallbackLastError restore{::GetLastError()};
    const ScopedInlineHookInternalBypass bypass;
    out = {};
    if (!observation.callbackAddress || observation.callbackAddress > UINTPTR_MAX ||
        !observation.operationId || !observation.requestedUtc ||
        !observation.currentPid || !observation.currentTid || !observation.currentProcessCreation ||
        !observation.currentThreadCreation || observation.requestedUtc < observation.currentThreadCreation) {
        return false;
    }
    const auto current = ReadCurrentIdentity(); // 拒绝跨池线程、同TID新代次或跨进程复用观察。
    if (observation.currentPid != current.currentPid || observation.currentTid != current.currentTid ||
        observation.currentProcessCreation != current.currentProcessCreation ||
        observation.currentThreadCreation != current.currentThreadCreation) {
        return false;
    }
    out.pid = current.currentPid;
    out.creation = current.currentProcessCreation;
    out.address = observation.callbackAddress;
    out.originalThread = ::GetCurrentThread();
    out.targetTid = current.currentTid;
    out.targetThreadCreation = current.currentThreadCreation;
    out.requestOperationId = observation.operationId;
    out.requestedUtc = observation.requestedUtc;
    out.enterQpc = observation.enterQpc;
    return true; // 未调用PrepareTransferExecution，不声明ACK、执行、返回或scope生效。
}

bool TryBuildApiCallbackEntryPacket(const ApiCallbackRegistrationIdentity& registration,
    const ApiCallbackTransferObservation& entry, const ApiCallbackEntryPacketMetadata& metadata,
    ks::winapi_monitor::ApiMonitorEventPacket& out) noexcept
{
    const RestoreCallbackLastError restore{::GetLastError()};
    ApiCallbackPreEntryHandoffInput handoff{};
    if (!TryBuildApiCallbackPreEntryHandoffInput(entry, handoff) ||
        metadata.definitionSha256.size() != 64 ||
        !std::all_of(metadata.definitionSha256.begin(), metadata.definitionSha256.end(), [](char value) {
            return (value >= '0' && value <= '9') || (value >= 'a' && value <= 'f');
        })) return false;
    namespace m = ks::winapi_monitor;
    m::ApiMonitorEventPacket packet{};
    packet.eventKind = static_cast<std::uint32_t>(m::EventKind::ApiCall);
    packet.category = static_cast<std::uint32_t>(m::EventCategory::Thread);
    packet.hookKind = static_cast<std::uint32_t>(m::HookKind::Strong);
    packet.resultKind = static_cast<std::uint32_t>(m::EventResultKind::EntryOnly);
    packet.timestamp100ns = metadata.timestamp100ns;
    packet.sessionIdentity = metadata.sessionIdentity;
    packet.pid = entry.currentPid;
    packet.tid = entry.currentTid;
    packet.operationId = entry.operationId;
    constexpr wchar_t module[] = L"BehaviorAnalysis", api[] = L"CallbackPreEntry";
    std::copy(std::begin(module), std::end(module), std::begin(packet.moduleName));
    std::copy(std::begin(api), std::end(api), std::begin(packet.apiName));
    std::copy(metadata.definitionSha256.begin(), metadata.definitionSha256.end(), packet.definitionSha256);
    Ksword::Evidence::ApiCallbackEntryFieldsV1 fields{};
    fields.mechanism = registration.mechanism;
    fields.architecture = sizeof(void*) * 8;
    fields.currentPid = entry.currentPid;
    fields.currentProcessCreationFileTime = entry.currentProcessCreation;
    fields.currentTid = entry.currentTid;
    fields.currentThreadCreationFileTime = entry.currentThreadCreation;
    fields.callbackAddress = entry.callbackAddress;
    fields.requestedUtc = entry.requestedUtc;
    fields.enterQpc = entry.enterQpc;
    fields.operationId = entry.operationId;
    fields.registrationOperationId = registration.source.operationId;
    fields.registrationUtc = registration.source.requestedUtc;
    fields.instanceId = registration.instanceId;
    fields.registrationSessionIdentity = registration.sessionIdentity;
    fields.registeringPid = registration.source.currentPid;
    fields.registeringProcessCreationFileTime = registration.source.currentProcessCreation;
    fields.registeringTid = registration.source.currentTid;
    fields.registeringThreadCreationFileTime = registration.source.currentThreadCreation;
    if (registration.source.callbackAddress != entry.callbackAddress ||
        !Ksword::Evidence::StoreApiCallbackEntryFields(packet, fields)) return false;
    out = packet;
    return true;
}
}
