#pragma once

#include "NativeExecutionEvidence.h"

namespace ks::cli::behavior_analysis::control {

// 只消费原owner冻结的值，不解析指令/PE、不访问目标、不改变控制或恢复责任。
enum class NativeImageStoreGap {
    SourceUnavailable, IdentityMismatch, CompletionUnproven, LayoutUnavailable,
    LayoutInvalid, SectionAmbiguous, PermissionsUnavailable, PermissionsConflict,
    ImageInstanceUnavailable, ContentVersionUnavailable, ResourceFailure
};
enum class NativeImageStoreArea { Unknown, Headers, Section, ImageGap, Ambiguous };

struct NativeImageStoreIntersection {
    NativeMappingSpan range; // 精确交集；所有片段恰好覆盖完整operand，不扩成整页。
    NativeImageStoreArea area = NativeImageStoreArea::Unknown;
    std::optional<std::size_t> sectionIndex;
    std::string sectionName;
    std::optional<std::uint32_t> sectionCharacteristics;
    std::optional<bool> sectionExecutable, sectionWritable;
    // 原rearm后立即回读的权限，不称为CPU store瞬间或随后执行时的权限。
    std::optional<std::uint32_t> observedRearmedProtection;
    // 原页账的owner本地准入流水；不是OS装载/映射生命周期或内容版本。
    std::optional<std::uint64_t> ownerLocalMappingGeneration;
    std::vector<std::uint8_t> before, after;
};
struct NativeImageStoreByteChange {
    std::size_t offset = 0;
    std::uint8_t before = 0, after = 0;
};
struct NativeImageStoreChangedRange {
    NativeMappingSpan range; // Actual changed bytes, split at section/page boundaries.
    NativeImageStoreArea area = NativeImageStoreArea::Unknown;
    std::optional<std::size_t> sectionIndex;
    std::optional<bool> sectionExecutable;
};
struct NativeImageStoreAnalysis {
    bool completedStoreObserved = false;
    NativeMappingSpan range;
    std::vector<std::uint8_t> before, after;
    std::vector<NativeImageStoreByteChange> changes;
    std::vector<NativeImageStoreIntersection> intersections;
    std::vector<NativeImageStoreChangedRange> changedRanges;
    std::uint32_t changedExecutableSectionBytes = 0, changedNonExecutableSectionBytes = 0;
    std::uint32_t changedHeaderBytes = 0, changedUnclassifiedBytes = 0;
    std::optional<std::uint64_t> observedAllocationBase;
    // 当前producer没有此两类证据；不从SHA、地址、准入代或同值字节拼造。
    std::optional<std::string> imageInstanceId;
    std::optional<std::uint64_t> contentVersion;
    Ksword::BehaviorAnalysis::Detection::ExecutionState destinationExecution =
        Ksword::BehaviorAnalysis::Detection::ExecutionState::Unknown;
    std::vector<NativeImageStoreGap> gaps;
};

// 纯值投影不认证来源；仅供同owner活适配器或原严格reader完成来源核验后调用。
// completed与全宽before/after来自原单指令TF链，缺布局/权限不会抹掉已证store。
[[nodiscard]] NativeImageStoreAnalysis AnalyzeNativeImageStoreValues(
    const NativeImageWriteObservation& observation) noexcept;

// 原Query/Step回执入口，继续复用NativeImageWriteFromOwnedStop，不接外来JSON。
[[nodiscard]] inline NativeImageStoreAnalysis AnalyzeNativeImageStore(const OwnerIdentity& owner,
    const NativeControlResult& state) noexcept
{
    try {
        const auto write = NativeImageWriteFromOwnedStop(state);
        if (!write) { NativeImageStoreAnalysis out; out.gaps = {NativeImageStoreGap::SourceUnavailable}; return out; }
        if (owner.sampleId.empty() || owner.sessionId.empty() || owner.epoch.empty() || owner.backendInstanceId.empty() ||
            !state.group || state.group->sampleId != owner.sampleId || state.group->sessionId != owner.sessionId ||
            state.group->epoch != owner.epoch || write->event.backendInstanceId != owner.backendInstanceId) {
            NativeImageStoreAnalysis out; out.gaps = {NativeImageStoreGap::IdentityMismatch}; return out;
        }
        return AnalyzeNativeImageStoreValues(write->write);
    } catch (...) {
        NativeImageStoreAnalysis out;
        try { out.gaps = {NativeImageStoreGap::ResourceFailure}; } catch (...) {}
        return out;
    }
}

const char* NativeImageStoreGapName(NativeImageStoreGap value) noexcept;
const char* NativeImageStoreAreaName(NativeImageStoreArea value) noexcept;

} // namespace ks::cli::behavior_analysis::control
