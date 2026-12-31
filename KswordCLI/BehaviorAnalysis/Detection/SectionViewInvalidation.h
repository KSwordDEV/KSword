#pragma once

#include "SectionViewContinuity.h"
#include "../Control/NativeImageLoadEvidence.h"
#include "../../../shared/evidence/ApiMemoryLifecycleFields.h"

namespace Ksword::BehaviorAnalysis::Detection {

// 消费原事实；不查询目标、不改变原map/Compare发生历史或原恢复账。
struct SectionViewInvalidationApi {
    EvidenceRef evidence;
    ks::winapi_monitor::ApiMonitorEventPacket packet{};
    InputTrust trust = InputTrust::RawOnly; // 必须由原认证reader给出，字段自称strong不算认证。
};

// 只接受原生来源桥严格回读的实际EXIT_PROCESS_DEBUG_EVENT，不把owner.Close/来源EOF当进程退出。
struct SectionViewInvalidationExit {
    EvidenceRef evidence;
    SectionViewControl::NativeImageLoadObservation observation;
    InputTrust trust = InputTrust::RawOnly;
    std::optional<SectionViewMoment> at; // 原有证共同钟；debug event序号不能和API operation/raw序号比较。
};

enum class SectionViewInvalidationReason {
    UnmapReturned, ProcessExited, FreeActualRangeUnavailable, NotAnEndOperation,
    FailedOperation, UnverifiedSource, InvalidEvidence, DifferentTarget, DifferentSourceSession,
    OrderUnknown, BeforeOrOverlappingMap, OutsideReturnedView, ConflictingEvidence, MapUnavailable,
    FreeDoesNotUnmapView, UnmapFlagsUnsupported
};

struct SectionViewInvalidationImpact {
    EvidenceRef evidence; // 始终保本次原生命周期坐标；不能用map坐标代替它。
    SectionViewInvalidationReason reason = SectionViewInvalidationReason::InvalidEvidence;
    std::optional<std::uint64_t> operationId; // API原operation，native退出没有API operation。
    std::optional<std::uint64_t> effectiveAfterReturnQpc; // 仅同原actor/session可比；不把失效提前到Unmap进入时。
    std::optional<SectionViewMoment> effectiveAfter; // 退出原有证时间窗；使用方必须严格晚于其latest。
    std::optional<SectionViewRange> withdrawnReturnedRange; // 只撤旧返回范围的后续复用资格，不冒实际释放字节数。
};

enum class SectionViewInvalidationStatus { Projected, MapUnavailable, ConflictingEvidence, ResourceFailure };
struct SectionViewInvalidationResult {
    SectionViewInvalidationStatus status = SectionViewInvalidationStatus::MapUnavailable;
    SectionViewProjection mapping; // 原map历史/ASR ref及正文保持，不修改原pair；历史API成功仍为Yes。
    std::vector<SectionViewInvalidationImpact> impacts;
    bool laterUseDisqualified = false; // 仅存在明确且有序的负向事实时true；false绝不表示当前绑定或连续性。
    SectionViewTruth currentBinding = SectionViewTruth::Unknown;
    SectionViewTruth continuity = SectionViewTruth::Unknown;
    SectionViewTruth sharedBacking = SectionViewTruth::Unknown;
    SectionViewTruth contentVersion = SectionViewTruth::Unknown;
    SectionViewTruth execution = SectionViewTruth::Unknown;
};

// 沿唯一Observe收AAIM1原包、Finish已有map历史后调用；不扫描档案、拼JSON或建立第二匹配/采集器。
// API顺序仅同认证actor/session/epoch/来源内用原QPC返回<进入；不以raw、operation大小或收包顺序授先后。
[[nodiscard]] SectionViewInvalidationResult ProjectSectionViewInvalidation(const SampleScope& scope,
    const ApiSectionAliasMapKey& key, std::span<const SectionViewMapObservation> mappings,
    std::span<const SectionViewInvalidationApi> lifecycle,
    std::span<const SectionViewInvalidationExit> exits = {}) noexcept;

} // namespace Ksword::BehaviorAnalysis::Detection
