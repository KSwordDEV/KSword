#pragma once

#include "../Control/NativeImageWriteContinuity.h"
#include "../../../shared/evidence/EvidenceJson.h"

namespace Ksword::ActionAnalyze {
Evidence::JsonValue NativeImageWriteWatchDocument(const std::shared_ptr<const ks::cli::action_analyze::control::NativeImageWriteWatch>& watch);
bool ReadNativeImageWriteWatchDocument(const Evidence::JsonValue& value,
    std::shared_ptr<const ks::cli::action_analyze::control::NativeImageWriteWatch>& output);
Evidence::JsonValue NativeImageWriteContinuityDocument(std::string_view projectId,
    const ks::cli::action_analyze::control::NativeExceptionRecord& record);
bool ReadNativeImageWriteContinuityDocument(const Evidence::JsonValue& document,
    std::string_view projectId, std::string_view sampleId,
    ks::cli::action_analyze::control::NativeImageWriteContinuity& output);
bool ValidateNativeImageWriteContinuityDocument(const Evidence::JsonValue& document,
    std::string_view projectId, std::string_view sampleId);
Evidence::JsonValue NativeImageExecutionEndDocument(std::string_view projectId,
    const ks::cli::action_analyze::control::NativeExceptionRecord& record);
bool ReadNativeImageExecutionEndDocument(const Evidence::JsonValue& document,
    std::string_view projectId, std::string_view sampleId,
    ks::cli::action_analyze::control::NativeImageExecutionEnd& output);
} // namespace Ksword::ActionAnalyze
