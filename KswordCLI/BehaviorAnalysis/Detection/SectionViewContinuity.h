#pragma once

#include "NativeSectionAliasAssociation.h"
#include "../Project/ApiSectionReferenceReceiver.h"
#include "../Control/NativeMappingAdmissionLedger.h"
#include "../../../shared/evidence/ApiSectionMapReturnFields.h"

#include <optional>
#include <span>
#include <vector>

namespace Ksword::BehaviorAnalysis::Detection {

namespace SectionViewControl = ks::cli::behavior_analysis::control;

// 纯值分析：输入只能来自原认证/严格读侧和已提交writer坐标；本模块不重新认证或查询目标。
using SectionViewTruth = NativeSectionAliasTruth;
using SectionViewRange = NativeSectionAliasRange;
using SectionViewProcess = SectionViewControl::NativeMappingProcessIdentity;
using SectionViewLifecycle = SectionViewControl::NativeMappingLifecycleFact;

enum class SectionViewStatus { Projected, NotFound, InvalidInput, Conflict, ResourceFailure };
enum class SectionViewOrder {
    Unknown, BeforeMap, OverlapsMap, AfterMap, BetweenMapAndCheckpoint,
    OverlapsCheckpoint, AfterCheckpoint
};
enum class SectionViewLifecycleDisposition {
    PotentialInvalidation, OutsideReturnedRange, DifferentTarget, FailedOperation,
    Unverified, InvalidEvidence, OwnerLocalOnly, Conflict
};
enum class SectionViewGapKind { SourceLoss, DirectSyscallCoverageUnknown, IncompleteHistory, LateLifecycle };

enum SectionViewGap : std::uint64_t {
    SectionViewNoGap = 0,
    SectionViewMapUnavailable = 1ull << 0,
    SectionViewUnverifiedSource = 1ull << 1,
    SectionViewMapConflict = 1ull << 2,
    SectionViewLegacyOffsetUnknown = 1ull << 3,
    SectionViewReturnRangeUnknown = 1ull << 4,
    SectionViewActualOffsetUnknown = 1ull << 5,
    SectionViewReferenceUnavailable = 1ull << 6,
    SectionViewReferenceConflict = 1ull << 7,
    SectionViewTargetUnknown = 1ull << 8,
    SectionViewClockUnknown = 1ull << 9,
    SectionViewLifecyclePossible = 1ull << 10,
    SectionViewLifecycleConflict = 1ull << 11,
    SectionViewOverlappingMap = 1ull << 12,
    SectionViewObservedGap = 1ull << 13,
    SectionViewAtomicBindingUnknown = 1ull << 14,
    SectionViewSystemGenerationUnknown = 1ull << 15,
    SectionViewHookContinuityUnknown = 1ull << 16,
    SectionViewContentUnknown = 1ull << 17,
    SectionViewExecutionUnknown = 1ull << 18,
    SectionViewComparisonUnavailable = 1ull << 19,
    SectionViewInvalidRange = 1ull << 20,
    SectionViewCheckpointUnknown = 1ull << 21,
    SectionViewHistoryResourceFailure = 1ull << 22
};

// 时钟证明由原生产者提供；仅域名相同、包头UTC或两包QPC数值相近不能自行生成本值。
struct SectionViewMoment {
    FactTime interval; // 已独立归一的共同事实时钟闭区间，允许真实零值。
    EvidenceRef proof; // 原时钟/换算依据的实际归档坐标，不能补造。
    InputTrust trust = InputTrust::RawOnly;
};

struct SectionViewMapObservation {
    ApiSectionAliasMapReference map; // 原writer持有的来源路由键与已提交坐标。
    ks::winapi_monitor::ApiMonitorEventPacket packet{}; // 保留最终AASM2及KST1；AASM1只作历史观察。
    InputTrust trust = InputTrust::RawOnly;
    std::optional<SectionViewMoment> returnedAt; // 缺共同钟时不借收包顺序推断生命周期先后。
    std::optional<ApiSectionReferenceAssociation> reference; // 原receiver.Lookup/BindArchived的拥有型回执。
};

struct SectionViewGapObservation {
    EvidenceRef evidence;
    InputTrust trust = InputTrust::RawOnly;
    SectionViewGapKind kind = SectionViewGapKind::IncompleteHistory;
    std::optional<SectionViewProcess> process; // 无强进程时为采样级缺口，不以裸PID缩小影响。
};

struct SectionViewCheckpoint {
    SectionViewProcess process; // 本次问题所指的强目标实例。
    SectionViewMoment at; // 分析截至此事实点；不是声称此时观察到了同一个系统view。
};

struct SectionViewLifecycleImpact {
    SectionViewLifecycle fact; // 保留原归档/owner-local坐标分支、结果、实际范围与请求提示。
    SectionViewLifecycleDisposition disposition = SectionViewLifecycleDisposition::Unverified;
    SectionViewOrder order = SectionViewOrder::Unknown;
    std::optional<SectionViewRange> returnedRangeIntersection; // 仅与旧返回数值范围的交集，不是已知释放范围。
};

struct SectionViewRemapImpact {
    SectionViewMapObservation observation; // 包到达早晚不改变这条原文。
    SectionViewRange returnedRangeIntersection;
    SectionViewOrder order = SectionViewOrder::Unknown;
};

struct SectionViewProjection {
    SectionViewStatus status = SectionViewStatus::NotFound;
    ApiSectionAliasMapKey key;
    std::vector<SectionViewMapObservation> mapHistory; // 同键或同原坐标的完整版本，包括冲突和引用状态变化。
    std::optional<Evidence::ApiSectionMapReturnFieldsV2> returned;
    std::optional<Evidence::ApiSectionMapFieldsV1> legacy; // 原AASM1输入offset绝不升级为实际offset。
    std::optional<SectionViewProcess> target;
    std::optional<SectionViewRange> returnedView, sectionSpan;
    std::optional<SectionViewMoment> returnedAt;
    std::optional<SectionViewCheckpoint> checkpoint;
    std::optional<ApiSectionAliasObjectValue> reference; // 仅原Associated且与map/evidence严格一致时给值。
    SectionViewTruth apiSucceeded = SectionViewTruth::Unknown; // 仅API所见返回，不是当前存活或绑定。
    SectionViewTruth referenceAssociated = SectionViewTruth::Unknown; // 所供原回执的关联事实，不声称当前仍持pin。
    SectionViewTruth viewBinding = SectionViewTruth::Unknown;
    SectionViewTruth viewContinuity = SectionViewTruth::Unknown;
    std::vector<SectionViewLifecycleImpact> lifecycles;
    std::vector<SectionViewRemapImpact> overlappingMaps;
    std::vector<SectionViewGapObservation> observationGaps;
    std::uint64_t gaps = SectionViewNoGap;
};

struct SectionViewPairProjection {
    SectionViewStatus status = SectionViewStatus::InvalidInput;
    SectionViewProjection first, second;
    std::optional<ApiSectionReferencePair> comparison; // 实际Compare返回原值，不以opaque ID相等替代。
    SectionViewTruth sameObject = SectionViewTruth::Unknown;
    SectionViewTruth offsetsOverlap = SectionViewTruth::Unknown; // 单纯数值投影，与对象关系独立。
    std::optional<SectionViewRange> sectionIntersection, firstVirtualIntersection, secondVirtualIntersection;
    SectionViewTruth viewBinding = SectionViewTruth::Unknown;
    SectionViewTruth viewContinuity = SectionViewTruth::Unknown;
    SectionViewTruth sourceToTargetContent = SectionViewTruth::Unknown;
    SectionViewTruth execution = SectionViewTruth::Unknown;
    std::uint64_t gaps = SectionViewNoGap;
};

// 输入已完成身份/真实Compare判断的pair，重算原返回数值交集；不恢复引用或当前view资格。
// 历史回放恢复已发生的Compare后复用此入口，避免退休把历史范围对应一起抹去。
void ProjectSectionViewPairIntersections(SectionViewPairProjection& pair) noexcept;

// 原worker提供截至本次问题的完整可用历史；本函数无缓存/计数代次/固定容量，不修改输入。
// 缺原子对象绑定、系统view代次及全路径生命周期观察时，viewBinding/Continuity始终Unknown。
// 所有返回拥有原文；分配失败只返回ResourceFailure和空投影，不能沿用上次positive。
[[nodiscard]] SectionViewProjection ProjectSectionView(const SampleScope& scope,
    const ApiSectionAliasMapKey& key,
    std::span<const SectionViewMapObservation> mappings,
    std::span<const SectionViewLifecycle> lifecycles,
    std::span<const SectionViewGapObservation> gaps = {},
    const std::optional<SectionViewCheckpoint>& checkpoint = {}) noexcept;

// comparison必须是原receiver对这两条仍Associated引用的真实Compare回执；没有独立比较则Unknown。
// 相同对象及实际offset重叠只能提供带条件的数值区间，不能证明内容传播、COW共享或执行。
[[nodiscard]] SectionViewPairProjection ProjectSectionViewPair(const SampleScope& scope,
    const ApiSectionAliasMapKey& first, const ApiSectionAliasMapKey& second,
    std::span<const SectionViewMapObservation> mappings,
    std::span<const SectionViewLifecycle> lifecycles,
    std::span<const SectionViewGapObservation> gaps = {},
    const std::optional<ApiSectionReferencePair>& comparison = {}) noexcept;

} // namespace Ksword::BehaviorAnalysis::Detection
