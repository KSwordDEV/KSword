#pragma once

#include "../Control/NativeImageWriteContinuity.h"
#include "../../../shared/evidence/EvidenceJson.h"

namespace Ksword::BehaviorAnalysis {
Evidence::JsonValue NativeImageWriteWatchDocument(const std::shared_ptr<const ks::cli::behavior_analysis::control::NativeImageWriteWatch>& watch);
bool ReadNativeImageWriteWatchDocument(const Evidence::JsonValue& value,
    std::shared_ptr<const ks::cli::behavior_analysis::control::NativeImageWriteWatch>& output);
Evidence::JsonValue NativeImageWriteContinuityDocument(std::string_view projectId,
    const ks::cli::behavior_analysis::control::NativeExceptionRecord& record);
bool ReadNativeImageWriteContinuityDocument(const Evidence::JsonValue& document,
    std::string_view projectId, std::string_view sampleId,
    ks::cli::behavior_analysis::control::NativeImageWriteContinuity& output);
bool ValidateNativeImageWriteContinuityDocument(const Evidence::JsonValue& document,
    std::string_view projectId, std::string_view sampleId);
Evidence::JsonValue NativeImageExecutionEndDocument(std::string_view projectId,
    const ks::cli::behavior_analysis::control::NativeExceptionRecord& record);
bool ReadNativeImageExecutionEndDocument(const Evidence::JsonValue& document,
    std::string_view projectId, std::string_view sampleId,
    ks::cli::behavior_analysis::control::NativeImageExecutionEnd& output);
} // namespace Ksword::BehaviorAnalysis
