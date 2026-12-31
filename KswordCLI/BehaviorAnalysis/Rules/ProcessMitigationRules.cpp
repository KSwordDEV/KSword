#include "ProcessMitigationRules.h"
#include "BehaviorPresets.h"
#include "../Detection/ProcessMitigationEvent.h"

namespace Ksword::BehaviorAnalysis::Rules {
namespace {
using V = Evidence::JsonValue;
using Text = SandboxEventProjection::Text;
std::string String(const V* v) { std::string out; if (v) v->tryGetString(out); return out; }
bool Flag(const V* v) { bool out = false; return v && v->tryGetBool(out) && out; }
Text Scalar(const V& v) {
    if (v.isNull()) return {{}, Quality::Null};
    std::string text;
    if (v.tryGetString(text)) return {std::move(text), Quality::Known};
    bool boolean = false;
    if (v.type() == Evidence::JsonType::Bool && v.tryGetBool(boolean)) return {boolean ? "true" : "false", Quality::Known};
    std::uint64_t number = 0;
    if (v.type() == Evidence::JsonType::UInt && v.tryGetU64(number)) return {std::to_string(number), Quality::Known};
    return {{}, Quality::Unsupported};
}
}
bool IsProcessMitigationReport(const V& report) {
    const auto kind = String(report.find("kind")), profile = String(report.find("profile"));
    return (kind == Detection::LegacyProcessMitigationDocumentKind && profile == Detection::LegacyProcessMitigationProfile) ||
        (kind == Detection::ProcessMitigationDocumentKind && profile == Detection::ProcessMitigationProfile);
}
SandboxEventProjection ProjectProcessMitigationRuleEvent(const V& report) {
    SandboxEventProjection out;
    if (!IsProcessMitigationReport(report)) return out;
    out.source = {"etw-security-mitigations", Quality::Known};
    out.eventType = {"protection.mitigation-report", Quality::Known};
    out.eligible = Flag(report.find("reported")); out.eligibleQuality = Quality::Known;
    out.sourceEvidence = report;
    for (const auto key : {"category", "reportedOutcome", "mode", "scope", "decodeStatus", "sourceEpoch"})
        if (const auto* value = report.find(key)) out.data.emplace(std::string("mitigation.") + key, Scalar(*value));
    if (const auto* value = report.find("scopeAuthorized")) out.data.emplace("mitigation.scopeAuthorized", Scalar(*value));
    if (const auto* association = report.find("threadAssociation"); association && association->asObject()) {
        for (const auto key : {"source", "snapshotRevision", "sourceFileTime100ns", "resolution100ns"})
            if (const auto* value = association->find(key)) out.data.emplace(std::string("mitigation.threadAssociation.") + key, Scalar(*value));
        if (const auto* window = association->find("window"); window && window->asObject())
            for (const auto& [key, value] : *window->asObject())
                out.data.emplace("mitigation.threadAssociation.window." + key, Scalar(value));
    }
    for (const auto group : {"affected", "reporter", "policy", "descriptor"}) {
        const auto* value = report.find(group);
        if (!value || !value->asObject()) continue;
        for (const auto& [key, field] : *value->asObject())
            out.data.emplace(std::string("mitigation.") + group + "." + key, Scalar(field));
    }
    if (const auto* payload = report.find("payload"); payload && payload->asObject()) {
        for (const auto& [name, value] : *payload->asObject()) out.data.emplace("mitigation.payload." + name, Scalar(value));
        if (const auto* path = payload->find("ProcessPath")) {
            out.path = Scalar(*path);
            out.processName = out.path;
            if (out.processName.quality == Quality::Known) {
                const auto separator = out.processName.value.find_last_of("\\/");
                if (separator != std::string::npos) out.processName.value.erase(0, separator + 1);
            }
        }
        if (const auto* command = payload->find("ProcessCommandLine")) out.commandLine = Scalar(*command);
    }
    // No generic ProcessId alias: reporter and affected remain separate in all rule fields.
    return out;
}
void AppendProcessMitigationBehaviors(const SandboxRuleEvent& event, SandboxOriginalAnalysis& analysis) {
    if (event.sourceQuality != Quality::Known || event.eventTypeQuality != Quality::Known ||
        event.eligibleQuality != Quality::Known || !event.eligible || event.source != "etw-security-mitigations" ||
        event.eventType != "protection.mitigation-report" || !event.sourceEvidence) return;
    const auto& report = *event.sourceEvidence;
    if (!IsProcessMitigationReport(report) || !Flag(report.find("reported")) ||
        !Flag(report.find("schemaChecked")) || String(report.find("decodeStatus")) != "decoded" ||
        String(report.find("providerId")) != "fae10392-f0af-4ac0-b8ff-9f4d920c3cdf" ||
        !report.find("raw") || report.find("raw")->isNull()) return;
    const auto category = String(report.find("category")), outcome = String(report.find("reportedOutcome"));
    std::string title, titleZh;
    if ((category == "rop-stack-pivot" || category == "rop-caller-check" || category == "rop-simulated-execution") &&
        (outcome == "would-block-api" || outcome == "blocked-api")) {
        title = "ROP mitigation report"; titleZh = "ROP 防御报告";
    } else if (category == "shadow-stack-return-mismatch" &&
        (outcome == "allowed-continue" || outcome == "termination-intended")) {
        title = "Shadow stack return mismatch report"; titleZh = "影子栈返回不匹配报告";
    } else if (category == "set-context-ip-validation" &&
        (outcome == "would-block-context" || outcome == "blocked-context")) {
        title = "Set-context IP validation report"; titleZh = "设置上下文 IP 校验报告";
    } else return;
    ApiPresetBehavior behavior;
    const bool version2 = String(report.find("kind")) == Detection::ProcessMitigationDocumentKind;
    const auto profile = String(report.find("profile"));
    behavior.ruleId = "ks.etw.mitigation." + category + (version2 ? ".v2" : ".v1");
    behavior.title = std::move(title); behavior.titleZh = std::move(titleZh);
    behavior.evidence = "schema-checked-provider-report";
    behavior.summary = "Windows reported " + category + ": " + outcome + ".";
    behavior.summaryZh = "Windows 防御报告：" + category + "；原报告结果：" + outcome + "。";
    behavior.sourceId = "ksword-security-mitigations";
    behavior.sourceVersion = version2 ? "2" : "1"; behavior.sourceRuleId = behavior.ruleId;
    behavior.sourceScope = "event/" + String(report.find("scope")) + "/" + profile;
    behavior.basis = report; // Original coordinates/loss/epoch accompany the positive fact, including partial source.
    behavior.sourceMetadata = V::makeObject({{"profile", V::makeString(profile)},
        {"basis", V::makeString("installed-schema-profile; same-event TDH; original archive strict")}});
    analysis.behaviors.push_back(std::move(behavior));
    // Neither unknown thread identity nor a final/partial source receipt cancels this observed report.
    // The source fields in basis continue to describe gaps; no all-thread or exploit claim is made.
}
}
