#pragma once

#include "NativeImageWriteExecutionAssociation.h"

namespace Ksword::BehaviorAnalysis::Detection {

// 原typed读取的唯一格式入口；strict核历史自洽，不认证采集者或当前映射。
Evidence::JsonValue NativeImageEntryReadDocument(
    const ks::cli::behavior_analysis::control::NativeImageEntryRead& read);
bool ReadNativeImageEntryReadDocument(const Evidence::JsonValue& document,
    ks::cli::behavior_analysis::control::NativeImageEntryRead& output);
bool ValidateNativeImageEntryReadExtension(const Evidence::JsonValue& execution);

// The two actual queries bracket this RPM only. Equal attributes do not certify
// an uninterrupted mapping instance or the bytes fetched by the CPU.
const char* NativeImageEntryMappingGap(
    const ks::cli::behavior_analysis::control::NativeImageEntryRead& read,
    std::uint64_t expectedAllocation = 0) noexcept;

struct NativeImageEntryByteComparison {
    const char* status = "association-missing";
    const char* readState = "missing";
    const char* coveredComparison = "unavailable";
    const char* mappingGap = "entry-mapping-queries-missing";
    std::uint64_t overlapAddress = 0, comparedBytes = 0, matchedBytes = 0, mismatchedBytes = 0;
    std::uint64_t changedBytes = 0, changedCovered = 0, changedMatched = 0, changedMismatched = 0;
    bool fullWriteCovered = false;
};

// 只用已核原控制来源链和同事件读取；撤资格仍保交集，不重新匹配来源或解码指令。
NativeImageEntryByteComparison CompareNativeImageEntryBytes(const NativeImageWriteExecutionAssociation& association);
Evidence::JsonValue DescribeNativeImageEntryByteComparison(const NativeImageWriteExecutionAssociation& association);

} // namespace Ksword::BehaviorAnalysis::Detection
