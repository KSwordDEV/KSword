#pragma once

#include "../../../shared/evidence/EvidenceJson.h"

#include <map>
#include <string>
#include <string_view>
#include <utility>

namespace ks::cli::behavior_analysis::capture_progress {
using Value = Ksword::Evidence::JsonValue;
using Array = Ksword::Evidence::JsonArray;
using Object = Ksword::Evidence::JsonObject;

inline Value Count(std::uint64_t value) { return Value::makeString(std::to_string(value)); }

// 只省略可从原坐标重放的展示正文；不用于控制票据、错误、状态或来源计数。
inline Value Detail(const Value& value, const std::string& path, std::size_t limit = 384)
{
    const auto bytes = Ksword::Evidence::WriteJson(value).size();
    if (bytes <= limit) return value;
    const auto* array = value.asArray();
    const auto* object = value.asObject();
    std::string text;
    const auto count = array ? array->size() : object ? object->size() : value.tryGetString(text) ? text.size() : 1;
    return Value::makeObject({{"progressPreviewOmitted", Value::makeBool(true)},
        {"valueType", Value::makeString(array ? "array" : object ? "object" : "string")},
        {"countUnit", Value::makeString(array ? "items" : object ? "members" : "utf8-bytes")},
        {"availableCount", Count(count)}, {"omittedCount", Count(count)},
        {"jsonBytes", Count(bytes)}, {"details", Value::makeString(path)}});
}

inline Value WindowInfo(std::size_t available, std::size_t shown, const std::string& path)
{
    return Value::makeObject({{"availableCount", Count(available)}, {"previewCount", Count(shown)},
        {"omittedCount", Count(available - shown)}, {"details", Value::makeString(path)}});
}

// 原行的标量状态和错误不改；大原始证据、规则IR及载荷索引只在进度中改为明确的详情定位。
inline Value DetailRow(const Value& row, const std::string& path)
{
    const auto* source = row.asObject();
    if (!source) return Detail(row, path);
    Object fields;
    for (const auto& [key, value] : *source)
    {
        const bool body = key == "originalThreadApiEvidence" || key == "originalThreadExecutionEvidence" ||
            key == "entryObservation" || key == "rangeObservation" || key == "createContinue" ||
            key == "entryEvidence" || key == "execution" || key == "chunks" || key == "source" ||
            key == "basis" || key == "imageConversion" || key == "coldAdmission" ||
            key == "originalNativeProcessCreateEvidence" || key == "coldCreateResumeReturn";
        fields.emplace_back(key, body ? Detail(value, path + "." + key) : value);
    }
    return Value::makeObject(std::move(fields));
}

inline void Window(Object& output, const std::string& key, const Value& value,
    const std::string& path, std::size_t limit = 2, bool keepActiveAdmissions = false)
{
    const auto* rows = value.asArray();
    if (!rows) { output.emplace_back(key, Detail(value, path)); return; }
    Array preview;
    const auto first = rows->size() > limit ? rows->size() - limit : 0;
    for (std::size_t index = 0; index < rows->size(); ++index)
    {
        const auto& row = (*rows)[index];
        bool complete = true;
        std::uint64_t error = 0, ownerError = 0, recoveryError = 0, providerError = 0, filterError = 0;
        if (const auto* field = row.find("completed")) field->tryGetBool(complete);
        if (const auto* field = row.find("error")) field->tryGetU64(error);
        if (const auto* field = row.find("nativeOwnerError")) field->tryGetU64(ownerError);
        if (const auto* field = row.find("nativeRecoveryFailureError")) field->tryGetU64(recoveryError);
        if (const auto* field = row.find("enableWin32Error")) field->tryGetU64(providerError);
        if (const auto* field = row.find("headerPidFilterWin32Error")) field->tryGetU64(filterError);
        if (index >= first || error || ownerError || recoveryError || providerError || filterError ||
            (keepActiveAdmissions && !complete))
            preview.push_back(DetailRow(row, path + "[" + std::to_string(index) + "]"));
    }
    const auto shown = preview.size();
    output.emplace_back(key, Value::makeArray(std::move(preview)));
    output.emplace_back(key + "ProgressPreview", WindowInfo(rows->size(), shown, path));
}

inline Value History(const Value& value, const std::string& path)
{
    const auto* source = value.asObject();
    if (!source) return Detail(value, path);
    Object fields;
    for (const auto& [key, field] : *source)
        fields.emplace_back(key, field.asArray() || field.asObject() ? Detail(field, path + "." + key) : field);
    return Value::makeObject(std::move(fields));
}

// 此函数仅在CLI stderr使用；current target、owner票据和所有控制/清退集合原样保留。
inline Value Handoff(const Value& value)
{
    const auto* source = value.asObject();
    if (!source) return value;
    Object fields;
    for (const auto& [key, item] : *source)
    {
        const auto path = "final.transferHandoff." + key;
        if (key == "admissions") Window(fields, key, item, path, 2, true);
        else if (key == "memoryPayloads" || key == "debugThreadEntries" ||
            key == "sectionReferenceHistory") Window(fields, key, item, path);
        else if (key == "sectionReferenceObservedHistory" || key == "sectionReferenceLastDetail")
            fields.emplace_back(key, History(item, path));
        else fields.emplace_back(key, item);
    }
    fields.emplace_back("progressDetails", Value::makeString(
        "final.transferHandoff; archived raw-native/raw-memory/raw-api coordinates and strict replay"));
    return Value::makeObject(std::move(fields));
}

inline Value Etw(const Value& value)
{
    const auto* root = value.asObject();
    if (!root) return value;
    Object fields;
    for (const auto& [key, item] : *root)
    {
        const auto* source = key == "source" ? item.asObject() : nullptr;
        if (!source) { fields.emplace_back(key, item); continue; }
        Object status;
        for (const auto& [name, field] : *source)
        {
            const auto* providers = name == "providers" ? field.asArray() : nullptr;
            if (!providers) { status.emplace_back(name, field); continue; }
            // 保留全部返回码分布及每项失败；正常项预览最后两项，不把省略项冒成功或未请求。
            std::map<std::uint64_t, std::uint64_t> enableErrors, filterErrors;
            for (const auto& provider : *providers)
            {
                std::uint64_t error = 0;
                if (const auto* code = provider.find("enableWin32Error"); code && code->tryGetU64(error))
                    ++enableErrors[error];
                if (const auto* code = provider.find("headerPidFilterWin32Error"); code && code->tryGetU64(error))
                    ++filterErrors[error];
            }
            const auto codes = [](const auto& counts) {
                Array result;
                for (const auto& [code, count] : counts) result.push_back(Value::makeObject({
                    {"win32Error", Value::makeUInt(code)}, {"count", Count(count)}}));
                return Value::makeArray(std::move(result));
            };
            Window(status, name, field, "final.agentEtw.source.providers");
            status.emplace_back("providerEnableResults", codes(enableErrors));
            status.emplace_back("providerHeaderFilterResults", codes(filterErrors));
        }
        fields.emplace_back(key, Value::makeObject(std::move(status)));
    }
    return Value::makeObject(std::move(fields));
}

inline Value Diagnostics(const Value& value, const std::string& path)
{
    const auto* source = value.asObject();
    if (!source) return value;
    Object fields;
    for (const auto& [key, item] : *source)
    {
        if (key == "sourceRules") fields.emplace_back(key, Diagnostics(item, path + "." + key));
        else if (key == "release") fields.emplace_back(key, Detail(item, path + "." + key));
        else fields.emplace_back(key, item); // Unknown、预算、原因、错误和三值统计都保留原义。
    }
    return Value::makeObject(std::move(fields));
}

inline Value Rule(const Value& value, const std::string& path)
{
    const auto* source = value.asObject();
    if (!source) return value;
    Object fields;
    for (const auto& [key, item] : *source)
    {
        if (key == "behaviors") Window(fields, key, item, path + "." + key);
        else if (key == "ruleDiagnostics") fields.emplace_back(key, Diagnostics(item, path + "." + key));
        else fields.emplace_back(key, item);
    }
    return Value::makeObject(std::move(fields));
}

// 原8条输入的水位/计费不变；显示窗口另计，并保留全部实际坐标和诊断累计。
inline Value SourceWindow(const Value& value, const std::string& path)
{
    const auto* source = value.asObject();
    const auto* member = value.find("rows");
    const auto* rows = member ? member->asArray() : nullptr;
    if (!source || !rows) return value;
    Array preview, coordinates;
    std::map<std::string, std::uint64_t> diagnostics, sourceDiagnostics;
    std::uint64_t behaviors = 0, diagnosticRows = 0;
    constexpr std::size_t limit = 2;
    for (std::size_t index = 0; index < rows->size(); ++index)
    {
        const auto& row = (*rows)[index];
        if (const auto* sequence = row.find("rawSequence")) coordinates.push_back(*sequence);
        if (const auto* matches = row.find("behaviors"); matches && matches->asArray()) behaviors += matches->asArray()->size();
        const auto* report = row.find("ruleDiagnostics");
        bool exceptional = false;
        if (report && report->asObject())
        {
            ++diagnosticRows;
            const auto* original = report->find("sourceRules");
            std::string loadError;
            if (const auto* item = original ? original->find("loadError") : nullptr;
                item && item->tryGetString(loadError) && !loadError.empty()) exceptional = true;
            for (const auto* name : {"trueRules", "falseRules", "unknownRules", "unsupportedRules", "budgetRules"})
            {
                std::uint64_t count = 0;
                if (const auto* item = report->find(name); item && item->tryGetU64(count))
                {
                    diagnostics[name] += count;
                    if ((std::string_view(name) == "unknownRules" || std::string_view(name) == "budgetRules") && count)
                        exceptional = true;
                }
                if (const auto* item = original ? original->find(name) : nullptr; item && item->tryGetU64(count))
                {
                    sourceDiagnostics[name] += count;
                    if ((std::string_view(name) == "unknownRules" || std::string_view(name) == "budgetRules") && count)
                        exceptional = true;
                }
            }
        }
        std::string status;
        if (const auto* item = row.find("status"); item && item->tryGetString(status) && status != "evaluated") exceptional = true;
        if (index < limit || exceptional)
            preview.push_back(Rule(row, path + ".rows[" + std::to_string(index) + "]"));
    }
    const auto totals = [](const auto& counts) {
        Object fields;
        for (const auto& [key, count] : counts) fields.emplace_back(key, Count(count));
        return Value::makeObject(std::move(fields));
    };
    Object fields;
    for (const auto& [key, item] : *source) if (key != "rows") fields.emplace_back(key, item);
    fields.emplace_back("rowsProgressPreview", WindowInfo(rows->size(), preview.size(), path));
    fields.emplace_back("ordinaryPreviewRowLimit", Value::makeUInt(limit));
    fields.emplace_back("previewSelection", Value::makeString("first-rows; all-input-unavailable-unknown-or-budget-rows-retained"));
    fields.emplace_back("inputRawSequences", Value::makeArray(std::move(coordinates)));
    fields.emplace_back("windowBehaviorMatches", Count(behaviors));
    fields.emplace_back("windowDiagnosticRows", Count(diagnosticRows));
    fields.emplace_back("windowRuleDiagnostics", totals(diagnostics));
    fields.emplace_back("windowSourceRuleDiagnostics", totals(sourceDiagnostics));
    fields.emplace_back("rows", Value::makeArray(std::move(preview)));
    return Value::makeObject(std::move(fields));
}

// 仍输出原32项recentBehaviors窗口，只裁各行的重复来源正文；最终规则函数完全不经过此投影。
inline Value Rules(const Value& value)
{
    const auto* source = value.asObject();
    if (!source) return value;
    Object fields;
    for (const auto& [key, item] : *source)
    {
        if (key == "latest") fields.emplace_back(key, Rule(item, "final.rules.latest"));
        else if (const auto* rows = key == "recentBehaviors" ? item.asArray() : nullptr)
        {
            Array preview;
            for (std::size_t index = 0; index < rows->size(); ++index)
                preview.push_back(Rule((*rows)[index], "final.rules.recentBehaviors[" + std::to_string(index) + "]"));
            fields.emplace_back(key, Value::makeArray(std::move(preview)));
        }
        else fields.emplace_back(key, item);
    }
    return Value::makeObject(std::move(fields));
}
} // namespace ks::cli::behavior_analysis::capture_progress
