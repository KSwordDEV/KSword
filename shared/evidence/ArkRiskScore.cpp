// ARK 风险评分与判定实现（声明与规则说明见 ArkRiskScore.h）。
//
// 计分函数是 MonitorDock.ArkRiskCenter.cpp 原公式的逐字移植：
// - 各风险位的分值、加法顺序保持原样；
// - 置信度加成始终最后加，写法同为 min<double>(15.0, confidence / 10.0)；
// - 最后统一截断到 0..100。
// 因此同一输入得到逐位相同的 double，风险中心排序和首页计数都不会变化。
//
// C++20、Qt-free、Win32-free，只用标准库。

#include "ArkRiskScore.h"

#include <algorithm>

namespace Ksword::Evidence {

namespace {

// ConfidenceBonus：置信度加成，最多 15 分。
// 调用：入参 confidence 为驱动给出的置信度；返回 min(15, confidence / 10.0)。
// 写法与原 risk center 完全一致，保证分数逐位相同。
double ConfidenceBonus(const std::uint32_t confidence) noexcept {
    return std::min<double>(15.0, static_cast<double>(confidence) / 10.0);
}

// HasAnyBit：判断 flags 是否含 bits 中任意一位。
// 调用：入参 flags 为行的标志位，bits 为要检查的位掩码；返回 true 表示至少命中一位。
bool HasAnyBit(const std::uint32_t flags, const std::uint32_t bits) noexcept {
    return (flags & bits) != 0U;
}

// kCallbackTrustedMask：回调行“有可信来源”的位集合；三位都没有时加 12 分。
constexpr std::uint32_t kCallbackTrustedMask =
    ArkRiskBits::kCallbackTrustRevalidated |
    ArkRiskBits::kCallbackTrustPublicApi |
    ArkRiskBits::kCallbackTrustPdbProfile;

// kIdtBaselineMask：三条 IDT 基线偏离位；任意命中只加一次 50 分。
constexpr std::uint32_t kIdtBaselineMask =
    ArkRiskBits::kDriverIdtBaselineChanged |
    ArkRiskBits::kDriverIdtTableDiverged |
    ArkRiskBits::kDriverIdtTableRelocated;

// kMemoryNoticeMask：内存行的提示位（不加分）。
constexpr std::uint32_t kMemoryNoticeMask =
    ArkRiskBits::kMemoryRxPrivate |
    ArkRiskBits::kMemoryImageLikeMemory;

// kCrossViewNoticeMask：交叉视图行的提示位（不加分）。
constexpr std::uint32_t kCrossViewNoticeMask = ArkRiskBits::kCrossViewPidFieldMismatch;

// kGroupsWithFilterId：拥有筛选 id 的五个分组，按页签顺序排列；Other 不在其中。
constexpr ArkRiskSourceGroup kGroupsWithFilterId[] = {
    ArkRiskSourceGroup::CrossView,
    ArkRiskSourceGroup::Hooks,
    ArkRiskSourceGroup::Callbacks,
    ArkRiskSourceGroup::DriverIntegrity,
    ArkRiskSourceGroup::Memory,
};

}  // namespace

double ClampArkRiskScore(const double score) noexcept {
    // 与原 clampScore 相同的写法：先压上限再压下限。
    return std::max(0.0, std::min(100.0, score));
}

double ArkMemoryRiskScore(const std::uint32_t riskFlags, const std::uint32_t confidence) noexcept {
    // score：逐位累加的原始分；RX_PRIVATE / IMAGE_LIKE_MEMORY 是提示位，这里故意不加分。
    double score = 0.0;
    if (HasAnyBit(riskFlags, ArkRiskBits::kMemoryRwx)) {
        score += 35.0;
    }
    if (HasAnyBit(riskFlags, ArkRiskBits::kMemoryNonModuleExecutable)) {
        score += 35.0;
    }
    if (HasAnyBit(riskFlags, ArkRiskBits::kMemoryModuleNonTextExecutable)) {
        score += 25.0;
    }
    if (HasAnyBit(riskFlags, ArkRiskBits::kMemoryExecutablePool)) {
        score += 25.0;
    }
    if (HasAnyBit(riskFlags, ArkRiskBits::kMemoryLargeExecutable)) {
        score += 12.0;
    }
    if (HasAnyBit(riskFlags, ArkRiskBits::kMemoryOwnerMissing)) {
        score += 12.0;
    }

    // 置信度加成最后加，然后截断。
    score += ConfidenceBonus(confidence);
    return ClampArkRiskScore(score);
}

double ArkCrossViewRiskScore(const std::uint32_t anomalyFlags, const std::uint32_t confidence) noexcept {
    // score：DKOM 类不一致的原始分；PID_FIELD_MISMATCH 是提示位，这里故意不加分。
    double score = 0.0;
    if (HasAnyBit(anomalyFlags, ArkRiskBits::kCrossViewMissingFromActiveList)) {
        score += 40.0;
    }
    if (HasAnyBit(anomalyFlags, ArkRiskBits::kCrossViewMissingFromCidTable)) {
        score += 35.0;
    }
    if (HasAnyBit(anomalyFlags, ArkRiskBits::kCrossViewThreadOrphan)) {
        score += 35.0;
    }
    if (HasAnyBit(anomalyFlags, ArkRiskBits::kCrossViewCidOnly)) {
        score += 30.0;
    }

    // 入口出模块、悬空对象、线程进程缺失、Active-only 四项。
    if (HasAnyBit(anomalyFlags, ArkRiskBits::kCrossViewStartAddressOutsideModule)) {
        score += 30.0;
    }
    if (HasAnyBit(anomalyFlags, ArkRiskBits::kCrossViewDanglingObject)) {
        score += 30.0;
    }
    if (HasAnyBit(anomalyFlags, ArkRiskBits::kCrossViewThreadNotInProcessList)) {
        score += 28.0;
    }
    if (HasAnyBit(anomalyFlags, ArkRiskBits::kCrossViewActiveOnly)) {
        score += 20.0;
    }

    // 置信度加成最后加，然后截断。
    score += ConfidenceBonus(confidence);
    return ClampArkRiskScore(score);
}

double ArkDriverIntegrityRiskScore(const std::uint32_t riskFlags, const std::uint32_t confidence) noexcept {
    // score：CPU / IDT / 归属 / 分发表风险的原始分，顺序与原 driverScore 一致。
    double score = 0.0;
    if (HasAnyBit(riskFlags, ArkRiskBits::kDriverIdtNonCoreOwner)) {
        score += 40.0;
    }
    if (HasAnyBit(riskFlags, ArkRiskBits::kDriverOwnerMismatch)) {
        score += 35.0;
    }
    if (HasAnyBit(riskFlags, ArkRiskBits::kDriverOutsideDriverImage)) {
        score += 35.0;
    }
    if (HasAnyBit(riskFlags, ArkRiskBits::kDriverCpuWpDisabled)) {
        score += 35.0;
    }

    // 描述符异常与 NXE / SMEP / SMAP 关闭、节或挂接异常。
    if (HasAnyBit(riskFlags, ArkRiskBits::kDriverDescriptorInvalid)) {
        score += 25.0;
    }
    if (HasAnyBit(riskFlags, ArkRiskBits::kDriverCpuNxeDisabled)) {
        score += 25.0;
    }
    if (HasAnyBit(riskFlags, ArkRiskBits::kDriverCpuSmepDisabled)) {
        score += 22.0;
    }
    if (HasAnyBit(riskFlags, ArkRiskBits::kDriverSectionMismatch)) {
        score += 18.0;
    }
    if (HasAnyBit(riskFlags, ArkRiskBits::kDriverCrossDriverAttach)) {
        score += 18.0;
    }
    if (HasAnyBit(riskFlags, ArkRiskBits::kDriverCpuSmapDisabled)) {
        score += 18.0;
    }

    // 以下几位与驱动侧 KswordARKDriverIntegrityScoreRisk 的分值一致；
    // HIDDEN_HOOK 单独一位即顶到 100，三条 IDT 基线位合计只加一次。
    if (HasAnyBit(riskFlags, kIdtBaselineMask)) {
        score += 50.0;
    }
    if (HasAnyBit(riskFlags, ArkRiskBits::kDriverTargetNonExec)) {
        score += 45.0;
    }
    if (HasAnyBit(riskFlags, ArkRiskBits::kDriverObjTypeProcNonCore)) {
        score += 50.0;
    }
    if (HasAnyBit(riskFlags, ArkRiskBits::kDriverProcDetour)) {
        score += 60.0;
    }
    if (HasAnyBit(riskFlags, ArkRiskBits::kDriverHiddenHook)) {
        score += 100.0;
    }
    if (HasAnyBit(riskFlags, ArkRiskBits::kDriverLayoutUnverified)) {
        score += 5.0;
    }

    // 置信度加成最后加，然后截断。
    score += ConfidenceBonus(confidence);
    return ClampArkRiskScore(score);
}

double ArkKernelHookRiskScore(const std::uint32_t status, const bool hasPatchOrDiff) noexcept {
    // score：检测到补丁或指针差异先得 25 分，再按状态加分；各状态互斥，最多命中一项。
    double score = hasPatchOrDiff ? 25.0 : 0.0;
    if (status == ArkRiskBits::kHookStatusSuspicious) {
        score += 60.0;
    }
    if (status == ArkRiskBits::kHookStatusForceRequired) {
        score += 55.0;
    }
    if (status == ArkRiskBits::kHookStatusReadFailed) {
        score += 15.0;
    }
    if (status == ArkRiskBits::kHookStatusParseFailed) {
        score += 15.0;
    }
    if (status == ArkRiskBits::kHookStatusInternalBranch) {
        score += 8.0;
    }
    return ClampArkRiskScore(score);
}

double ArkStatusRowRiskScore(const bool unsupported) noexcept {
    // 不支持的来源不扣用户注意力（0 分）；查询失败给 5 分，排在正常结果之后。
    return unsupported ? 0.0 : 5.0;
}

double ArkCallbackRiskScore(const ArkCallbackScoreInput& input) noexcept {
    // score：回调行原始分。privateSource 表示来源是 3..7 五种私有遍历方式之一。
    double score = 0.0;
    if (input.status == ArkRiskBits::kCallbackStatusQueryFailed) {
        score += 20.0;
    }
    const bool privateSource =
        input.source == ArkRiskBits::kCallbackSourcePrivateUnsupported ||
        input.source == ArkRiskBits::kCallbackSourcePrivatePatternScan ||
        input.source == ArkRiskBits::kCallbackSourcePrivateNotifyArray ||
        input.source == ArkRiskBits::kCallbackSourcePrivateRegistryList ||
        input.source == ArkRiskBits::kCallbackSourcePrivateObjectTypeList;
    if (privateSource) {
        score += 25.0;
    }

    // 有回调地址却解析不出模块、模块字段缺失、没有任何可信来源。
    if (input.moduleBase == 0U && input.callbackAddress != 0U) {
        score += 30.0;
    }
    if ((input.fieldFlags & ArkRiskBits::kCallbackFieldModule) == 0U) {
        score += 15.0;
    }
    if ((input.trustFlags & kCallbackTrustedMask) == 0U) {
        score += 12.0;
    }
    return ClampArkRiskScore(score);
}

double ArkMutationRiskScore(const ArkMutationScoreInput& input) noexcept {
    // score：写入审计行原始分；提交、写入失败、目标被改等加分，演练减分。
    double score = 0.0;
    if (input.operation == ArkRiskBits::kMutationOperationCommit) {
        score += 45.0;
    }
    if (input.status == ArkRiskBits::kMutationStatusCommitted) {
        score += 30.0;
    }
    if (input.status == ArkRiskBits::kMutationStatusWriteFailed) {
        score += 25.0;
    }
    if (input.status == ArkRiskBits::kMutationStatusRejectedTargetChanged) {
        score += 18.0;
    }
    if (input.status == ArkRiskBits::kMutationStatusRejectedBeforeMismatch) {
        score += 16.0;
    }

    // 回滚、驱动风险位与演练标志；演练可能把分数压到负数，由截断收回 0。
    if (input.operation == ArkRiskBits::kMutationOperationRollback) {
        score += 12.0;
    }
    if (input.riskFlags != 0U) {
        score += 20.0;
    }
    if ((input.flags & ArkRiskBits::kMutationFlagDryRun) != 0U) {
        score -= 20.0;
    }
    return ClampArkRiskScore(score);
}

std::uint32_t ArkMemoryNoticeFlags(const std::uint32_t riskFlags) noexcept {
    // 只保留 RX_PRIVATE 与 IMAGE_LIKE_MEMORY；DELETED_FILE_MAPPED_HINT 仍不参与判定。
    return riskFlags & kMemoryNoticeMask;
}

std::uint32_t ArkCrossViewNoticeFlags(const std::uint32_t anomalyFlags) noexcept {
    // 只保留 PID_FIELD_MISMATCH。
    return anomalyFlags & kCrossViewNoticeMask;
}

ArkRiskVerdict ClassifyArkRiskVerdict(const double score, const bool statusRow, const std::uint32_t noticeFlags) noexcept {
    // 判定顺序固定：状态行优先，其次两条分数线，最后才看提示位。
    if (statusRow) {
        return ArkRiskVerdict::Unavailable;
    }
    if (score >= kArkRiskDangerScore) {
        return ArkRiskVerdict::Danger;
    }
    if (score >= kArkRiskAttentionScore) {
        return ArkRiskVerdict::Suspicious;
    }
    if (noticeFlags != 0U) {
        return ArkRiskVerdict::Notice;
    }
    return ArkRiskVerdict::LowRisk;
}

bool ArkRiskVerdictNeedsAttention(const ArkRiskVerdict v) noexcept {
    // 需关注 = 可疑或高危，与旧“riskScore >= 50”同一集合。
    return v == ArkRiskVerdict::Suspicious || v == ArkRiskVerdict::Danger;
}

bool ArkRiskVerdictIsFlagged(const ArkRiskVerdict v) noexcept {
    // 被标出 = 提示、可疑或高危；这些行显示原因 / 建议说明条。
    return v == ArkRiskVerdict::Notice || v == ArkRiskVerdict::Suspicious || v == ArkRiskVerdict::Danger;
}

const char* ArkRiskVerdictName(const ArkRiskVerdict v) noexcept {
    // 稳定英文名，导出 JSON 依赖这些字符串，不得随意改名。
    switch (v) {
    case ArkRiskVerdict::Unavailable:
        return "Unavailable";
    case ArkRiskVerdict::LowRisk:
        return "LowRisk";
    case ArkRiskVerdict::Notice:
        return "Notice";
    case ArkRiskVerdict::Suspicious:
        return "Suspicious";
    case ArkRiskVerdict::Danger:
        return "Danger";
    }
    // 超出范围的值按“无法检查”处理。
    return "Unavailable";
}

bool ArkRiskRowRanksBefore(const ArkRiskVerdict leftVerdict, const double leftScore,
    const ArkRiskVerdict rightVerdict, const double rightScore) noexcept {
    // leftLevel / rightLevel：两行判定的数值（枚举数值即严重程度，数值大的排在前面）。
    const int leftLevel = static_cast<int>(leftVerdict);
    const int rightLevel = static_cast<int>(rightVerdict);
    if (leftLevel != rightLevel) {
        return leftLevel > rightLevel;
    }
    // 同一判定按分数降序；分数相等时两行不分先后（稳定排序保留原有顺序）。
    return leftScore > rightScore;
}

ArkRiskSourceGroup ArkRiskSourceGroupForSource(const std::string_view sourceName) noexcept {
    // 来源名逐字匹配（大小写敏感），与风险中心 makeEntry 写入的 sourceName 相同。
    if (sourceName == kArkSourceProcessCrossView || sourceName == kArkSourceThreadCrossView) {
        return ArkRiskSourceGroup::CrossView;
    }
    if (sourceName == kArkSourceInlineHook || sourceName == kArkSourceIatEatHook) {
        return ArkRiskSourceGroup::Hooks;
    }
    if (sourceName == kArkSourceCallback) {
        return ArkRiskSourceGroup::Callbacks;
    }
    if (sourceName == kArkSourceDriverIntegrity || sourceName == kArkSourceCpuIntegrity) {
        return ArkRiskSourceGroup::DriverIntegrity;
    }
    if (sourceName == kArkSourceMemoryEvidence) {
        return ArkRiskSourceGroup::Memory;
    }
    // 写入审计与任何未知名字都归入 Other。
    return ArkRiskSourceGroup::Other;
}

int ArkRiskSourceGroupExpectedSources(const ArkRiskSourceGroup g) noexcept {
    // 每个分组在一次完整采集中查询的来源个数，与 ArkRiskSourceGroupForSource 的映射一致。
    switch (g) {
    case ArkRiskSourceGroup::CrossView:
        return 2;
    case ArkRiskSourceGroup::Hooks:
        return 2;
    case ArkRiskSourceGroup::Callbacks:
        return 1;
    case ArkRiskSourceGroup::DriverIntegrity:
        return 2;
    case ArkRiskSourceGroup::Memory:
        return 1;
    case ArkRiskSourceGroup::Other:
        return 1;
    }
    // 超出范围的值没有任何来源。
    return 0;
}

const char* ArkRiskSourceGroupFilterId(const ArkRiskSourceGroup g) noexcept {
    // 筛选 id 同时是首页跳转参数，改名会让首页跳转落空。
    switch (g) {
    case ArkRiskSourceGroup::CrossView:
        return "cross_view";
    case ArkRiskSourceGroup::Hooks:
        return "hooks";
    case ArkRiskSourceGroup::Callbacks:
        return "callbacks";
    case ArkRiskSourceGroup::DriverIntegrity:
        return "driver_integrity";
    case ArkRiskSourceGroup::Memory:
        return "memory";
    case ArkRiskSourceGroup::Other:
        return "";
    }
    // 超出范围的值没有筛选 id。
    return "";
}

bool ArkRiskSourceGroupFromFilterId(const std::string_view filterId, ArkRiskSourceGroup& groupOut) noexcept {
    // 只在五个有 id 的分组里查找；空串、"all"、"attention"、"other" 都不会命中。
    for (const ArkRiskSourceGroup group : kGroupsWithFilterId) {
        if (filterId == std::string_view(ArkRiskSourceGroupFilterId(group))) {
            groupOut = group;
            return true;
        }
    }
    // 未命中时保持 groupOut 原值。
    return false;
}

bool ArkRiskRowCountsInGroup(const ArkRiskRowFacts& row, const ArkRiskSourceGroup group) noexcept {
    // 状态行不是检查结果，不计入任何分组。
    return !row.statusRow && row.group == group;
}

bool ArkRiskRowMatchesFilter(const ArkRiskRowFacts& row, const std::string_view filterId) noexcept {
    // 空串与 "all"：所有行都显示，包括状态行。
    if (filterId.empty() || filterId == kArkRiskFilterAll) {
        return true;
    }
    // "attention"：只显示需关注的非状态行（状态行即使判定被误写也不显示）。
    if (filterId == kArkRiskFilterAttention) {
        return !row.statusRow && ArkRiskVerdictNeedsAttention(row.verdict);
    }
    // 分组 id：只显示该分组的非状态行；未知 id 不显示任何行。
    ArkRiskSourceGroup group = ArkRiskSourceGroup::Other;
    if (!ArkRiskSourceGroupFromFilterId(filterId, group)) {
        return false;
    }
    return ArkRiskRowCountsInGroup(row, group);
}

void AccumulateArkRiskTally(ArkRiskTally& tally, const ArkRiskVerdict v) noexcept {
    // 每个判定只进一个细分桶；高危与可疑同时计入需关注。
    switch (v) {
    case ArkRiskVerdict::Danger:
        ++tally.total;
        ++tally.attention;
        ++tally.danger;
        break;
    case ArkRiskVerdict::Suspicious:
        ++tally.total;
        ++tally.attention;
        ++tally.suspicious;
        break;
    case ArkRiskVerdict::Notice:
        ++tally.total;
        ++tally.notice;
        break;
    case ArkRiskVerdict::LowRisk:
        ++tally.total;
        ++tally.lowRisk;
        break;
    case ArkRiskVerdict::Unavailable:
        // 非状态行的“无法检查”：这一项检查没做成，单独计数，不算进 total 与四个细分桶（状态行由调用方跳过）。
        ++tally.unverifiable;
        break;
    }
}

bool ArkRiskGroupRetainedOnMerge(const bool incomingCanceled, const int incomingRecordedSources, const bool previousAvailable) noexcept {
    // 与首页 mergeCategoryResult 同一规则：只要该分组记录了任一来源（成功或失败）就覆盖，
    // 只有被取消且一个来源都没记录、并且有可用的上一份快照时才沿用。
    return incomingCanceled && incomingRecordedSources <= 0 && previousAvailable;
}

}  // namespace Ksword::Evidence
