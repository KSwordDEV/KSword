#pragma once
// Install in KswordCLI/BehaviorAnalysis/Detection/. No collector or session owner.
#include "ProtectionEventProjection.h"

namespace Ksword::BehaviorAnalysis::Detection {
inline constexpr GUID ProcessMitigationProviderGuid{
    0xfae10392, 0xf0af, 0x4ac0, {0xb8, 0xff, 0x9f, 0x4d, 0x92, 0x0c, 0x3c, 0xdf}};
inline constexpr std::string_view ProcessMitigationProviderId = "fae10392-f0af-4ac0-b8ff-9f4d920c3cdf";
inline constexpr std::string_view LegacyProcessMitigationProfile = "security-mitigations-process-v1";
inline constexpr std::string_view LegacyProcessMitigationDocumentKind = "process-mitigation-report-v1";
inline constexpr std::string_view ProcessMitigationProfile = "security-mitigations-payload-thread-v2";
inline constexpr std::string_view ProcessMitigationDocumentKind = "process-mitigation-report-v2";

struct ProcessMitigationDecode {
    std::string_view status = "unrelated", category, outcome, policyItem;
    bool schemaChecked = false, decoded = false;
    std::uint32_t pid = 0;
    std::uint64_t processCreation = 0;
    std::optional<std::uint32_t> reportedTid; // Payload value only; never a strong thread.
    std::optional<bool> strictMode;
    std::string failedField;
    std::optional<std::size_t> payloadOffset;
    Evidence::JsonValue payload;
};

// Pure decode. Same-event frozen TDH only; unknown descriptors/templates remain raw.
ProcessMitigationDecode DecodeProcessMitigation(const ks::r3::monitor::PassiveEtwRecord& record);
// Only configures an ALREADY explicitly selected provider in the original options.
// Does not add it to a default directory or start/stop any session.
bool ConfigureSelectedProcessMitigation(ks::r3::monitor::PassiveEtwOptions& options);
// v1显式保留原进程级路由；缺marker不启用。threadRouting仅由v2计划开启。
bool ReadProcessMitigationPlan(const Evidence::JsonValue& plan, bool& enabled, bool* threadRouting = nullptr);
bool HasProcessMitigationProvider(const Evidence::JsonValue& plan);
CaptureScopeDecision EvaluateProcessMitigationScope(const ks::r3::monitor::PassiveEtwRecord& record,
    const CaptureScopeSnapshot& scope, bool threadRouting = true);
// Caller supplies coordinates only AFTER the original archive strict/SHA succeeds.
Evidence::JsonValue ProjectProcessMitigation(const ks::r3::monitor::PassiveEtwRecord& record,
    const CaptureScopeSnapshot& scope, const ProtectionRawReference& raw,
    const Evidence::JsonValue& archivedSource = Evidence::JsonValue::makeNull(), bool threadRouting = true);
}
