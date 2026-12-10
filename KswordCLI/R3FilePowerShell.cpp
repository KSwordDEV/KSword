#include "R3FileShared.h"
#include "../shared/evidence/PowerShellScriptAnalysis.h"

#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

namespace ks::cli {
namespace {

namespace ps = Ksword::Evidence;

std::wstring WidenUtf8(const std::string& text) {
    if (text.empty()) {
        return std::wstring();
    }
    const int needed = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(),
                                             static_cast<int>(text.size()), nullptr, 0);
    if (needed <= 0) {
        // 证据字符串由判据层按 UTF-8 生成；走到这里说明上游违反了约定。
        return std::wstring(text.begin(), text.end());
    }
    std::wstring wide(static_cast<std::size_t>(needed), L'\0');
    (void)::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(),
                                static_cast<int>(text.size()), wide.data(), needed);
    return wide;
}

Json iocArray(const ps::ScriptAnalysisResult& result, const ps::ScriptIocKind kind) {
    std::vector<Json> rows;
    for (const ps::ScriptIoc& ioc : result.iocs) {
        if (ioc.kind != kind) {
            continue;
        }
        rows.push_back(Json::object({
            {L"value", Json::string(WidenUtf8(ioc.value))},
            {L"layer", Json::number(ioc.layer)},
            {L"offset", Json::number(ioc.offset)},
        }));
    }
    return Json::array(rows);
}

Json buildAnalysisJson(const std::wstring& path, const ps::ScriptAnalysisResult& result) {
    std::vector<Json> layers;
    for (const ps::ScriptDecodedLayer& layer : result.layers) {
        layers.push_back(Json::object({
            {L"kind", Json::string(WidenUtf8(ps::ScriptDecodeKindName(layer.kind)))},
            {L"depth", Json::number(layer.depth)},
            {L"originOffset", Json::number(layer.originOffset)},
            {L"originLength", Json::number(layer.originLength)},
            {L"textUnits", Json::count(layer.textUnits)},
            {L"preview", Json::string(WidenUtf8(layer.preview))},
        }));
    }
    std::vector<Json> findings;
    for (const ps::ScriptFinding& finding : result.findings) {
        const ps::ScriptRuleInfo* rule = ps::FindScriptRule(finding.ruleId);
        findings.push_back(Json::object({
            {L"ruleId", Json::string(WidenUtf8(finding.ruleId))},
            {L"title", rule != nullptr ? Json::string(WidenUtf8(std::string(rule->title))) : Json{}},
            {L"category", Json::string(WidenUtf8(ps::ScriptBehaviorCategoryName(finding.category)))},
            {L"class", Json::string(WidenUtf8(ps::ScriptBehaviorClassName(finding.classification)))},
            {L"basis", Json::string(WidenUtf8(ps::ScriptFindingBasisName(finding.basis)))},
            {L"layer", Json::number(finding.layer)},
            {L"offset", Json::number(finding.offset)},
            {L"length", Json::number(finding.length)},
            {L"evidence", Json::string(WidenUtf8(finding.evidence))},
        }));
    }
    std::vector<Json> indicators;
    for (const ps::ScriptIndicator& indicator : result.indicators) {
        indicators.push_back(Json::object({
            {L"kind", Json::string(WidenUtf8(indicator.kind))},
            {L"value", Json::string(WidenUtf8(indicator.value))},
            {L"layer", Json::number(indicator.layer)},
            {L"offset", Json::number(indicator.offset)},
            {L"length", Json::number(indicator.length)},
        }));
    }
    return Json::object({
        {L"path", Json::string(path)},
        {L"ruleSetVersion", Json::number(ps::kPowerShellRuleSetVersion)},
        {L"conclusion", Json::string(WidenUtf8(ps::AnalysisConclusionName(result.conclusion)))},
        {L"collection", Json::object({
            {L"status", Json::string(WidenUtf8(ps::CollectionStatusName(result.collection.status)))},
            {L"nativeCodeDomain", Json::string(WidenUtf8(result.collection.nativeCodeDomain))},
            {L"nativeCode", result.collection.nativeCode.present
                ? Json::count(result.collection.nativeCode.value) : Json{}},
            {L"message", Json::string(WidenUtf8(result.collection.message))},
        })},
        {L"source", Json::object({
            {L"encoding", Json::string(WidenUtf8(ps::ScriptTextEncodingName(result.source.encoding)))},
            {L"sizeBytes", Json::count(result.source.sourceBytes)},
            {L"textUnits", Json::count(result.source.text.size())},
            {L"truncated", Json::boolean(result.source.truncated)},
            {L"hadBom", Json::boolean(result.source.hadBom)},
            {L"replacementUnits", Json::number(result.source.replacementCount)},
            {L"oddTrailingByte", Json::boolean(result.source.oddTrailingByte)},
        })},
        {L"coverage", Json::object({
            {L"complete", Json::boolean(result.coverage.complete())},
            {L"textComplete", Json::boolean(result.coverage.textComplete)},
            {L"tokenLimited", Json::boolean(result.coverage.tokenLimited)},
            {L"decodeLimited", Json::boolean(result.coverage.decodeLimited)},
            {L"findingsLimited", Json::boolean(result.coverage.findingsLimited)},
            {L"indicatorsLimited", Json::boolean(result.coverage.indicatorsLimited)},
            {L"iocsLimited", Json::boolean(result.coverage.iocsLimited)},
            {L"tokenCount", Json::count(result.coverage.tokenCount)},
            {L"unterminatedConstructs", Json::number(result.coverage.unterminatedConstructs)},
            {L"decodeFailures", Json::number(result.coverage.decodeFailures)},
            {L"layers", Json::number(result.coverage.layers)},
        })},
        {L"layers", Json::array(layers)},
        {L"findings", Json::array(findings)},
        {L"indicators", Json::array(indicators)},
        {L"iocs", Json::object({
            {L"urls", iocArray(result, ps::ScriptIocKind::Url)},
            {L"ipv4", iocArray(result, ps::ScriptIocKind::Ipv4)},
            {L"domains", iocArray(result, ps::ScriptIocKind::Domain)},
            {L"registryPaths", iocArray(result, ps::ScriptIocKind::RegistryPath)},
            {L"filePaths", iocArray(result, ps::ScriptIocKind::FilePath)},
            {L"hashes", iocArray(result, ps::ScriptIocKind::Hash)},
        })},
    });
}

Result scan(const Args& args) {
    const std::wstring path = file::path(args, L"--path");
    const std::uint32_t maxBytes = args.u32(L"--max-bytes", static_cast<std::uint32_t>(ps::kPowerShellDefaultMaxInputBytes));
    if (maxBytes == 0U || maxBytes > 64U * 1024U * 1024U) {
        throw std::invalid_argument("--max-bytes must be 1..67108864");
    }

    ps::ScriptAnalysisOptions options;
    options.maxInputBytes = maxBytes;

    const Payload payload = readPayloadFile(path);
    if (payload.win32Error != 0U) {
        return {3, Json::object({
            {L"path", Json::string(path)},
            {L"win32Error", Json::number(payload.win32Error)},
            {L"analyzed", Json::boolean(false)},
        }), {L"The script was not read; no analysis was performed."}};
    }

    const ps::ScriptAnalysisResult result = ps::AnalyzePowerShellScript(
        std::span<const std::uint8_t>(payload.bytes.data(), payload.bytes.size()), options);
    const int code = result.coverage.complete() ? 0 : 6;
    return {code, buildAnalysisJson(path, result), {
        L"Static analysis only: the script is never executed, PowerShell is not invoked, and no network access is made.",
        L"Offsets and lengths are UTF-16 code units in the analysed layer; layer 0 is the decoded source text.",
        L"Finding classes are rule metadata (informational/suspicious/high-risk), not a score or a verdict.",
        L"An empty finding list is not proof of safety; read coverage.complete and the decode/inspection limits.",
    }};
}

Result rules(const Args&) {
    std::vector<Json> rows;
    for (const ps::ScriptRuleInfo& rule : ps::ScriptRuleCatalog()) {
        rows.push_back(Json::object({
            {L"id", Json::string(WidenUtf8(std::string(rule.id)))},
            {L"category", Json::string(WidenUtf8(ps::ScriptBehaviorCategoryName(rule.category)))},
            {L"class", Json::string(WidenUtf8(ps::ScriptBehaviorClassName(rule.classification)))},
            {L"title", Json::string(WidenUtf8(std::string(rule.title)))},
            {L"explanation", Json::string(WidenUtf8(std::string(rule.explanation)))},
        }));
    }
    return {0, Json::object({
        {L"ruleSetVersion", Json::number(ps::kPowerShellRuleSetVersion)},
        {L"rules", Json::array(rows)},
    }), {L"Stable rule ids are part of the export contract; titles and explanations may be localized by callers."}};
}

} // namespace

void registerFilePowerShell() {
    addCommand({L"file powershell scan",
        L"KswordCLI.exe file powershell scan --path PATH [--max-bytes N] [--backend r3] [--json]",
        L"Statically analyze one PowerShell script: decoding, obfuscation, behavior rules, IOCs.",
        L"Required: --path. Optional: --max-bytes 1..67108864 (4194304), --backend r3, --json.",
        L"Reads at most --max-bytes and reports truncation. EncodedCommand, constant folding and nested decoded scripts are analyzed as bounded layers. No execution, no PowerShell host, no network.",
        [](const Args& a) { return scan(a); }});
    addCommand({L"file powershell rules",
        L"KswordCLI.exe file powershell rules [--backend r3] [--json]",
        L"List the stable PowerShell analysis rule catalog.",
        L"Optional: --backend r3, --json.",
        L"Rule ids, categories and classes are the same values emitted by file powershell scan.",
        [](const Args& a) { return rules(a); }});
}

} // namespace ks::cli
