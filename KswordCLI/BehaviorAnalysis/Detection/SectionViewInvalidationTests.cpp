// 最少新纯值fixture，随OfflineFull独立新flag调用；不调用Map/Unmap/Free/进程/线程API。
#include "SectionViewInvalidation.h"

#include <algorithm>
#include <cstdio>
#include <cwchar>
#include <stdexcept>

namespace {
namespace d = Ksword::BehaviorAnalysis::Detection;
namespace e = Ksword::Evidence;
namespace m = ks::winapi_monitor;
namespace c = d::SectionViewControl;
const d::SampleScope scope{"synthetic-project", "synthetic-sample", "synthetic-machine", "synthetic-boot"};

void Require(bool condition, const char* detail)
{
    if (!condition) throw std::runtime_error(detail);
}

d::EvidenceRef Ref(std::uint64_t sequence)
{
    return {scope.projectId, scope.sampleId, "synthetic-api-session", "synthetic-epoch", {},
        d::RawLocator{1, sequence}, sequence, "api-monitor"};
}

m::ApiMonitorEventPacket Packet(const wchar_t* api, std::uint64_t operation)
{
    m::ApiMonitorEventPacket packet{};
    packet.size = sizeof(packet);
    packet.version = m::kProtocolVersion;
    packet.pid = 50;
    packet.tid = 51;
    packet.sessionIdentity = 7;
    packet.operationId = operation;
    packet.eventKind = static_cast<std::uint32_t>(m::EventKind::ApiCall);
    packet.category = static_cast<std::uint32_t>(m::EventCategory::Memory);
    packet.hookKind = static_cast<std::uint32_t>(m::HookKind::Strong);
    packet.resultKind = static_cast<std::uint32_t>(m::EventResultKind::StatusCode);
    packet.snapshotIndex = m::kApiCallReturnValueMarker;
    std::copy_n(L"ntdll", std::size(L"ntdll"), packet.moduleName);
    std::copy_n(api, std::wcslen(api) + 1, packet.apiName);
    return packet;
}

d::SectionViewMapObservation Mapping()
{
    d::SectionViewMapObservation value;
    value.map.key = {50, 100, 7, 1};
    value.map.evidence = Ref(1);
    value.trust = d::InputTrust::Validated;
    value.packet = Packet(L"NtMapViewOfSection", 1);
    e::ApiSectionMapReturnFieldsV2 fields;
    fields.flags = e::ApiSectionMapReturnActorIdentity | e::ApiSectionMapReturnTargetIdentity |
        e::ApiSectionMapReturnTargetStable | e::ApiSectionMapReturnMappedBase | e::ApiSectionMapReturnMappedBytes |
        e::ApiSectionMapReturnActualOffset | e::ApiSectionMapReturnPointer64 |
        e::ApiSectionMapReturnEnterQpc | e::ApiSectionMapReturnReturnQpc;
    fields.actorCreationFileTime = 100;
    fields.targetPid = 70;
    fields.targetCreationFileTime = 700;
    fields.mappedBase = 0x10000;
    fields.mappedBytes = 0x4000;
    fields.actualSectionOffset = 0x2000;
    fields.inputSectionHandle = 0x44;
    fields.inputProcessHandle = 0x80;
    fields.requestedProtection = PAGE_READWRITE;
    fields.enterQpc = 10;
    fields.returnQpc = 20;
    fields.returnValid = true;
    Require(e::StoreApiSectionMapReturnFields(value.packet, fields), "synthetic map fields");
    return value;
}

d::SectionViewInvalidationApi Unmap()
{
    d::SectionViewInvalidationApi value;
    value.evidence = Ref(2);
    value.trust = d::InputTrust::Validated;
    value.packet = Packet(L"NtUnmapViewOfSection", 2);
    e::ApiMemoryLifecycleFieldsV1 fields;
    fields.operation = e::ApiMemoryOperation::Unmap;
    fields.flags = e::ApiMemoryActorIdentity | e::ApiMemoryTargetIdentity | e::ApiMemoryTargetStable |
        e::ApiMemoryRequestedBase;
    fields.pointerBits = 64;
    fields.actorCreationFileTime = 100;
    fields.targetPid = 70;
    fields.targetCreationFileTime = 700;
    fields.requestedBase = 0x11000; // 原view内部地址合法；不要求恰为base，不制造实际释放长度。
    fields.inputProcessHandle = 0x80;
    fields.enterQpc = 30;
    fields.returnQpc = 40;
    e::StoreApiMemoryLifecycleFields(value.packet, fields);
    return value;
}

void Cases()
{
    const auto mapping = Mapping();
    const auto unmap = Unmap();
    const auto project = [&](const auto& maps, const auto& rows, const auto& exits) {
        return d::ProjectSectionViewInvalidation(scope, mapping.map.key, maps, rows, exits);
    };
    const std::vector<d::SectionViewMapObservation> maps{mapping};
    const std::vector<d::SectionViewInvalidationExit> none;
    auto result = project(maps, std::vector{unmap}, none);
    Require(result.status == d::SectionViewInvalidationStatus::Projected && result.laterUseDisqualified &&
        result.impacts[0].reason == d::SectionViewInvalidationReason::UnmapReturned &&
        result.impacts[0].withdrawnReturnedRange->base == 0x10000 &&
        result.impacts[0].effectiveAfterReturnQpc == 40 &&
        result.impacts[0].evidence == unmap.evidence && result.mapping.mapHistory[0].map == mapping.map &&
        result.mapping.apiSucceeded == d::SectionViewTruth::Yes &&
        result.currentBinding == d::SectionViewTruth::Unknown && result.continuity == d::SectionViewTruth::Unknown &&
        result.sharedBacking == d::SectionViewTruth::Unknown && result.contentVersion == d::SectionViewTruth::Unknown &&
        result.execution == d::SectionViewTruth::Unknown, "success unmap only disqualifies later use; history stays");
    auto changed = unmap;
    changed.packet.resultCode = static_cast<std::int32_t>(0xc0000001u);
    changed.packet.hookAddress = static_cast<std::uint32_t>(changed.packet.resultCode);
    Require(!project(maps, std::vector{changed}, none).laterUseDisqualified, "failed unmap cannot revoke");
    changed = unmap;
    changed.packet.sessionIdentity = 8;
    Require(!project(maps, std::vector{changed}, none).laterUseDisqualified, "cross session cannot revoke");
    changed = unmap;
    changed.evidence.sampleId = "another-sample";
    Require(!project(maps, std::vector{changed}, none).laterUseDisqualified, "cross scope cannot revoke");
    changed = unmap;
    changed.trust = d::InputTrust::RawOnly;
    Require(!project(maps, std::vector{changed}, none).laterUseDisqualified, "raw-only packet cannot authenticate itself");
    auto fields = *e::ReadApiMemoryLifecycleFields(unmap.packet);
    const auto checkChanged = [&](const auto& value, d::SectionViewInvalidationReason reason) {
        auto row = unmap;
        e::StoreApiMemoryLifecycleFields(row.packet, value);
        auto output = project(maps, std::vector{row}, none);
        Require(!output.laterUseDisqualified && output.impacts[0].reason == reason, "negative lifecycle reason");
    };
    fields.targetCreationFileTime = 701;
    checkChanged(fields, d::SectionViewInvalidationReason::DifferentTarget);
    fields = *e::ReadApiMemoryLifecycleFields(unmap.packet);
    fields.enterQpc = 20; // equal/overlapping is not strictly after。
    checkChanged(fields, d::SectionViewInvalidationReason::BeforeOrOverlappingMap);
    fields.enterQpc = 0;
    checkChanged(fields, d::SectionViewInvalidationReason::OrderUnknown);
    fields = *e::ReadApiMemoryLifecycleFields(unmap.packet);
    fields.requestedBase = 0x14000;
    checkChanged(fields, d::SectionViewInvalidationReason::OutsideReturnedView);
    changed = unmap;
    changed.packet.tid = 52; // 同raw槽异文不能选择那个看似成功的版本。
    Require(!project(maps, std::vector{unmap, changed}, none).laterUseDisqualified, "conflicting raw cannot revoke");
    changed.evidence = Ref(4);
    Require(!project(maps, std::vector{unmap, changed}, none).laterUseDisqualified, "same operation conflicting body cannot evade by new raw slot");
    changed = unmap;
    changed.packet = Packet(L"NtFreeVirtualMemory", 2);
    fields = *e::ReadApiMemoryLifecycleFields(unmap.packet);
    fields.operation = e::ApiMemoryOperation::Free;
    fields.flags |= e::ApiMemoryRequestedBytes;
    fields.requestedBytes = 0x4000;
    fields.freeType = MEM_RELEASE;
    e::StoreApiMemoryLifecycleFields(changed.packet, fields);
    result = project(maps, std::vector{changed}, none);
    Require(!result.laterUseDisqualified && result.impacts[0].reason ==
        d::SectionViewInvalidationReason::FreeActualRangeUnavailable, "Free input not actual output range");

    d::SectionViewInvalidationExit ended;
    ended.evidence = Ref(3);
    ended.evidence.sourceId = "synthetic-native";
    ended.evidence.sourceGroup = "native-debug";
    ended.trust = d::InputTrust::Validated;
    ended.observation.source.identity.owner = {scope.sampleId, "native-session", "native-epoch", "native-backend"};
    ended.observation.source.identity.pid = 70;
    ended.observation.source.identity.creationFileTime = 700;
    ended.observation.source.trust = c::NativeMappingOwnerLocalTrust::Verified;
    ended.observation.source.event = {"native-backend", 5};
    ended.observation.kind = c::NativeImageLoadKind::ProcessExit;
    ended.observation.debugEventCode = EXIT_PROCESS_DEBUG_EVENT;
    ended.observation.exitCode = 0;
    const std::vector<d::SectionViewInvalidationApi> noApi;
    Require(!project(maps, noApi, std::vector{ended}).laterUseDisqualified, "native event serial is not API clock");
    auto timed = mapping;
    timed.returnedAt = d::SectionViewMoment{{"synthetic-proven-clock", 10, 20}, Ref(1), d::InputTrust::Validated};
    ended.at = d::SectionViewMoment{{"synthetic-proven-clock", 30, 40}, ended.evidence, d::InputTrust::Validated};
    Require(project(std::vector{timed}, noApi, std::vector{ended}).laterUseDisqualified,
        "actual strong process exit with independent ordered proof");
    ended.observation.source.identity.creationFileTime = 701;
    Require(!project(std::vector{timed}, noApi, std::vector{ended}).laterUseDisqualified, "exit PID reuse cannot revoke");
    Require(!project(maps, noApi, none).laterUseDisqualified, "absence of end never grants continuity");
}
} // namespace

// OfflineFull新flag调用；输入由本函数构造的纯值，输出0通过/1首错，不创建任何运行对象。
int RunSectionViewInvalidationValueTests()
{
    try {
        Cases();
        std::puts("SECTION_VIEW_INVALIDATION_SOURCE_TEST_PASS");
        return 0;
    }
    catch (const std::exception& error) {
        std::fprintf(stderr, "SECTION_VIEW_INVALIDATION_SOURCE_TEST_FAIL %s\n", error.what());
        return 1;
    }
}
