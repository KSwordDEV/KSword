#include "BehaviorPresets.h"
#include "ProcessMitigationRules.h"
#include "RuleSelection.h"
#include "SandboxEventProjection.h"
#include "SandboxSemanticEvents.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <filesystem>
#include <fstream>
#include <limits>
#include <new>
#include <ranges>
#include <set>
#include <stdexcept>
#include <utility>

#pragma comment(lib, "bcrypt.lib")

namespace Ksword::BehaviorAnalysis::Rules {
namespace {

constexpr FieldBinding Catalog[] = {{"api.family", FieldType::Text, Phase::Observation}};

// 对解析器使用的完整原字节分块求摘要，单次更新长度遵守CNG的ULONG字段宽度。
std::string SourceSha256(std::string_view bytes)
{
    BCRYPT_ALG_HANDLE algorithm = nullptr; // 本次摘要独占的算法句柄。
    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0) {
        return {};
    }
    BCRYPT_HASH_HANDLE hash = nullptr; // 分块累积状态，避免把大输入长度截为32位。
    auto status = BCryptCreateHash(algorithm, &hash, nullptr, 0, nullptr, 0, 0);
    std::size_t offset = 0; // 已经参与摘要的完整原字节前缀。
    while (status >= 0 && offset < bytes.size())
    {
        const auto count = static_cast<ULONG>((std::min)(bytes.size() - offset,
            static_cast<std::size_t>((std::numeric_limits<ULONG>::max)()))); // 每块的真实可表示长度。
        status = BCryptHashData(hash, reinterpret_cast<PUCHAR>(const_cast<char*>(bytes.data() + offset)), count, 0);
        offset += count;
    }
    std::array<UCHAR, 32> digest{}; // SHA256固定输出宽度，不限制输入大小。
    if (status >= 0)
    {
        status = BCryptFinishHash(hash, digest.data(), static_cast<ULONG>(digest.size()), 0);
    }
    if (hash)
    {
        BCryptDestroyHash(hash);
    }
    BCryptCloseAlgorithmProvider(algorithm, 0);
    if (status < 0) {
        return {};
    }
    constexpr std::string_view hex = "0123456789abcdef";
    std::string result;
    result.reserve(digest.size() * 2);
    for (const auto byte : digest) {
        result.push_back(hex[byte >> 4]);
        result.push_back(hex[byte & 15]);
    }
    return result;
}

// 从 JSON 对象读取必填且非空的文本。
bool ReadText(const Evidence::JsonValue& object, std::string_view field, std::string& output)
{
    const auto* value = object.find(field); // 当前规则对象中指定的键。
    return value && value->tryGetString(output) && !output.empty() && output.find('\0') == output.npos;
}

// 样本计划、目录和回放共用同一版本及规则 ID 字符集。
bool ValidId(std::string_view value)
{
    return !value.empty() && value.size() <= 128 && value.find_first_not_of(
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._") == value.npos;
}

// EntryError：拼出可定位的条目诊断码 <code>/<分组>/<第几条，从 1 开始>[/<附加>]。
// 分组名来自源码常量，附加部分只允许已通过 ValidId 的规则 ID 或固定字段名，保证码里不出现 “/”。
std::string EntryError(std::string_view code, std::string_view group, std::size_t position, std::string_view extra = {})
{
    std::string result(code); // 诊断码。
    result += '/';
    result += group;
    result += '/';
    result += std::to_string(position);
    if (!extra.empty()) {
        result += '/';
        result += extra;
    }
    return result;
}

// 校验数组及表达式，任一错误均由调用方丢弃整份数据库。
// 入参 group：分组名（grouped / by-category / behaviorRules / sandboxRules），只用于拼诊断码，
// 让界面与 CLI 能直接指出是哪个分组的第几条、缺哪个字段或哪个规则 ID 重复。
std::string ReadPresets(const Evidence::JsonValue* value, bool behavior,
    std::set<std::string>& ids, std::vector<ApiPresetDefinition>& definitions, std::string_view profile,
    std::string_view group)
{
    const auto* rows = value ? value->asArray() : nullptr; // 文件顺序用于选择行为释义。
    if (!rows || (!behavior && rows->empty())) {
        return "rules-profile-invalid-list/" + std::string(group);
    }
    std::size_t position = 0; // 当前条目在分组里的序号（从 1 开始，与 JSON 编辑器里数出来的一致）。
    for (const auto& row : *rows) {
        ++position;
        ApiPresetDefinition rule; // 完整解析和类型校验后才进入数据库。
        auto& text = rule.description;
        // 1) 规则 ID：缺失、含非法字符、与已读规则重复分别报告。
        if (!ReadText(row, "ruleId", text.ruleId)) {
            return EntryError("rules-profile-invalid-entry", group, position, "ruleId");
        }
        if (!ValidId(text.ruleId)) {
            return EntryError("rules-profile-invalid-rule-id", group, position);
        }
        if (!ids.insert(text.ruleId).second) {
            return EntryError("rules-profile-duplicate-rule-id", group, position, text.ruleId);
        }
        // 2) 条件与说明：缺哪个字段就报哪个。
        if (!ReadText(row, "predicate", rule.predicate)) {
            return EntryError("rules-profile-invalid-entry", group, position, "predicate");
        }
        if (!ReadText(row, "summary", text.summary)) {
            return EntryError("rules-profile-invalid-entry", group, position, "summary");
        }
        if (row.find("summaryZh") && !ReadText(row, "summaryZh", text.summaryZh)) {
            return EntryError("rules-profile-invalid-entry", group, position, "summaryZh");
        }
        if (const auto* source = row.find("source"))
        {
            if (!ReadText(*source, "id", text.sourceId) || text.sourceId != "ksword-sandbox" ||
                !ReadText(*source, "version", text.sourceVersion) ||
                !ReadText(*source, "ruleId", text.sourceRuleId) || !ValidId(text.sourceRuleId) ||
                !ReadText(*source, "fileSha256", text.sourceFileSha256) || text.sourceFileSha256.size() != 64 ||
                text.sourceFileSha256.find_first_not_of("0123456789abcdef") != std::string::npos ||
                !ReadText(*source, "scope", text.sourceScope) || text.sourceScope != "api.call/ksword-api-call-v1")
            {
                return "rules-profile-invalid-source/" + text.ruleId;
            }
            text.sourceMetadata = *source; // 原摘要、事件选择和未支持分支随目录及每条命中一同保留。
        }
        else if (row.find("severity") || row.find("mitreTechniqueId"))
        {
            // 自有规则的级别与 ATT&CK 编号：与导入规则放在同一位置，界面和报告用同一段代码读取。
            std::string severity; // 级别原文：high / medium / low / info。
            std::string technique; // ATT&CK 技术编号，可以没有。
            if (!behavior || !ReadText(row, "severity", severity) ||
                (severity != "high" && severity != "medium" && severity != "low" && severity != "info")) {
                return EntryError("rules-profile-invalid-entry", group, position, "severity");
            }
            if (row.find("mitreTechniqueId") && (!ReadText(row, "mitreTechniqueId", technique) || technique.size() < 5 || technique.front() != 'T')) {
                return EntryError("rules-profile-invalid-entry", group, position, "mitreTechniqueId");
            }
            Evidence::JsonObject original{{"severity", Evidence::JsonValue::makeString(severity)}}; // 规则原文里的说明字段。
            if (!technique.empty()) {
                original.emplace_back("mitreTechniqueId", Evidence::JsonValue::makeString(technique));
            }
            text.sourceMetadata = Evidence::JsonValue::makeObject({{"originalRule", Evidence::JsonValue::makeObject(std::move(original))}});
        }
        text.evidence = behavior ? "reported-api-return" : "classified-api-observation";
        if (row.find("evidence")) {
            // 外置数据只可选择已登记的证据层级，不开放“注入成功”等效果声明。
            if (!behavior || !ReadText(row, "evidence", text.evidence) ||
                (text.evidence != "reported-api-return" && text.evidence != "reported-executable-memory-candidate" &&
                 text.evidence != "reported-cross-process-request")) {
                return "rules-profile-invalid-evidence/" + text.ruleId;
            }
        }
        auto result = PreparePredicateExpression(rule.predicate, Phase::Observation, behavior ?
            ApiPresetBehaviorFields() : std::span<const FieldBinding>(Catalog), profile);
        if (result.error != ExpressionError::None) {
            return std::string("rules-profile-invalid-predicate/") + text.ruleId + "/" + std::string(ExpressionErrorId(result.error));
        }
        rule.prepared = std::move(result.predicate);
        definitions.push_back(std::move(rule));
    }
    return {};
}

// CheckAmbiguousFamilies：
// - 作用：找出“同一个分类被本组多条分类规则同时匹配”的情况，记成提示，不拒绝加载；
//   求值时这类调用按文件里先出现的那条分类规则处理（见 AnalyzePresetRows）；
// - 做法：从本组谓词里收集出现过的 api.family 字面量，逐个代入全部规则求值，命中超过一条即记一条提示；
// - 传入 definitions：已解析并准备好谓词的本组规则；group：分组名，只用于拼诊断码；
// - 传出 warnings：追加 rules-profile-ambiguous-family/<分组>/<分类名>，每个分类一条。
void CheckAmbiguousFamilies(const std::vector<ApiPresetDefinition>& definitions, std::string_view group,
    std::vector<std::string>& warnings)
{
    constexpr std::string_view marker = "api.family == \""; // 谓词里分类字面量的前缀。
    std::set<std::string> families; // 本组出现过的分类名（去重、有序，诊断稳定）。
    for (const auto& definition : definitions) {
        std::size_t cursor = 0; // 在谓词文本中的查找位置。
        while ((cursor = definition.predicate.find(marker, cursor)) != std::string::npos) {
            cursor += marker.size();
            const auto end = definition.predicate.find('"', cursor); // 字面量结束引号。
            if (end == std::string::npos) {
                break;
            }
            const auto family = definition.predicate.substr(cursor, end - cursor); // 分类名。
            if (!family.empty() && ValidId(family)) {
                families.insert(family);
            }
            cursor = end + 1;
        }
    }
    for (const auto& family : families) {
        const FieldSample field{"api.family", Quality::Known, std::string_view(family)}; // 单字段输入。
        const PredicateInput input{std::span(&field, 1)};
        std::size_t matched = 0; // 命中的规则数。
        for (const auto& definition : definitions) {
            const auto evaluation = EvaluatePredicate(definition.prepared, Phase::Observation, input);
            if (evaluation.fault == EvaluationFault::None && evaluation.truth == Truth::True) {
                ++matched;
            }
        }
        if (matched > 1) {
            warnings.push_back("rules-profile-ambiguous-family/" + std::string(group) + "/" + family);
        }
    }
}

// 丢弃任何部分解析的规则，同时返回可定位失败原因的诊断。
ApiPresetDatabase ProfileError(std::string detail)
{
    ApiPresetDatabase database;
    database.error = std::move(detail);
    return database;
}

// 原文组只校验来源和唯一身份，条件直接交给原JSON引擎准备；不翻译、不跳过有诊断的规则。
std::string ReadOriginalRules(const Evidence::JsonValue& group, ApiPresetDatabase& database,
    std::set<std::string>& ids)
{
    std::string sourceId, version, sha;
    const auto* document = group.find("document"); // 整个来源文档，包含原version/rules及未知原字段。
    const auto* rulesValue = document ? document->find("rules") : nullptr;
    const auto* rows = rulesValue ? rulesValue->asArray() : nullptr;
    std::string documentVersion;
    if (!ReadText(group, "sourceId", sourceId) || sourceId != "ksword-sandbox" ||
        !ReadText(group, "version", version) || !ReadText(group, "fileSha256", sha) || sha.size() != 64 ||
        sha.find_first_not_of("0123456789abcdef") != sha.npos || !document ||
        !ReadText(*document, "version", documentVersion) || version != documentVersion ||
        !rows || rows->empty() || rows->size() > 1024)
    {
        return "rules-profile-invalid-sandbox-original-source";
    }
    Evidence::JsonObject source; // 只共享来源身份/许可说明，完整原文由各已准备规则持有。
    const auto* members = group.asObject();
    if (!members)
    {
        return "rules-profile-invalid-sandbox-original-source";
    }
    for (const auto& [key, value] : *members)
    {
        if (key != "document" && key != "displayText" && key != "severityOverrides")
        {
            source.emplace_back(key, value);
        }
    }
    database.sandboxOriginalSource = Evidence::JsonValue::makeObject(std::move(source));
    auto prepared = std::make_shared<std::vector<SandboxBehaviorRulePtr>>();
    prepared->reserve(rows->size());
    std::size_t position = 0; // 当前原规则在 document.rules 里的序号（从 1 开始）。
    for (const auto& row : *rows)
    {
        ++position;
        std::string id;
        // 缺失或含非法字符时只能报序号；重复时报出重复的编号，便于在 JSON 里直接搜到。
        if (!ReadText(row, "id", id) || !ValidId(id))
        {
            return EntryError("rules-profile-invalid-sandbox-original-id", "sandboxOriginalRules", position);
        }
        if (!database.sandboxOriginalRuleIds.insert(id).second ||
            !ids.insert("ksword.sandbox.original." + id).second)
        {
            return EntryError("rules-profile-invalid-sandbox-original-id", "sandboxOriginalRules", position, id);
        }
        auto rule = PrepareSandboxBehaviorRule(row); // 不支持的条件留在单条准备诊断，不令整库静默缺规则。
        if (!rule)
        {
            return "rules-profile-sandbox-original-prepare-failed/" + id;
        }
        prepared->push_back(std::move(rule));
    }
    database.sandboxOriginalRules = std::move(prepared);
    // 显示覆盖属于本地产品文案，不混入来源摘要或交给条件引擎。
    if (const auto* display = group.find("displayText"))
    {
        const auto* entries = display->asObject(); // 原ID到双语文本的映射；无配置的规则沿用原文。
        if (!entries)
        {
            database.warnings.push_back("rules-profile-invalid-sandbox-display-text");
        }
        for (const auto& [id, value] : entries ? *entries : Evidence::JsonObject{})
        {
            // 四项同时有效后才采用；多出来或写错的一条只记提示，这条规则沿用来源原文，其余规则照常运行。
            SandboxRuleDisplayText text;
            if (!database.sandboxOriginalRuleIds.contains(id) || !value.asObject() ||
                !ReadText(value, "title", text.title) || !ReadText(value, "titleZh", text.titleZh) ||
                !ReadText(value, "summary", text.summary) || !ReadText(value, "summaryZh", text.summaryZh))
            {
                database.warnings.push_back("rules-profile-invalid-sandbox-display-text/" + id);
                continue;
            }
            database.sandboxDisplayText.emplace(id, std::move(text));
        }
    }
    // 产品级别：只接受已有规则与四个级别原文；写错或规则已被删掉时只记提示，沿用来源级别，不拒绝整份文件。
    if (const auto* overrides = group.find("severityOverrides"))
    {
        const auto* entries = overrides->asObject(); // 原 ID 到级别的映射。
        if (!entries)
        {
            database.warnings.push_back("rules-profile-invalid-sandbox-severity");
        }
        for (const auto& [id, value] : entries ? *entries : Evidence::JsonObject{})
        {
            std::string severity; // 产品采用的级别。
            if (!database.sandboxOriginalRuleIds.contains(id) || !value.tryGetString(severity) ||
                (severity != "high" && severity != "medium" && severity != "low" && severity != "info"))
            {
                database.warnings.push_back("rules-profile-invalid-sandbox-severity/" + id);
                continue;
            }
            database.sandboxSeverity.emplace(id, std::move(severity));
        }
    }
    return {};
}

// RuleWithProductSeverity：返回命中说明里的规则原文；规则文件调整过级别时写入产品级别，原级别另存为 sourceSeverity。
Evidence::JsonValue RuleWithProductSeverity(const ApiPresetDatabase& database, const SandboxBehaviorRule& rule)
{
    const auto found = database.sandboxSeverity.find(rule.identity().id); // 产品级别。
    const auto* fields = rule.originalRule().asObject(); // 原规则全部字段。
    if (found == database.sandboxSeverity.end() || !fields)
    {
        return rule.originalRule();
    }
    Evidence::JsonObject adjusted; // 改过级别的副本，其余字段逐项保留。
    for (const auto& [key, value] : *fields)
    {
        adjusted.emplace_back(key, key == "severity" ? Evidence::JsonValue::makeString(found->second) : value);
    }
    adjusted.emplace_back("sourceSeverity", Evidence::JsonValue::makeString(rule.identity().severity));
    return Evidence::JsonValue::makeObject(std::move(adjusted));
}

// 只有True才构造行为说明，原名称/释义/条件依据与source沿共享文档发布，Unknown不进入命中列表。
ApiPresetBehavior OriginalBehavior(const ApiPresetDatabase& database, const SandboxRuleMatch& match)
{
    using V = Evidence::JsonValue;
    const auto& identity = match.rule->identity();
    const auto text = SandboxOriginalDisplayText(database, identity); // 目录与命中共享同一冻结显示文案。
    ApiPresetBehavior behavior;
    behavior.ruleId = "ksword.sandbox.original." + identity.id;
    behavior.evidence = "sandbox-rule-signal";
    behavior.title = text.title;
    behavior.titleZh = text.titleZh;
    behavior.summary = text.summary;
    behavior.summaryZh = text.summaryZh;
    ReadText(database.sandboxOriginalSource, "sourceId", behavior.sourceId);
    ReadText(database.sandboxOriginalSource, "version", behavior.sourceVersion);
    ReadText(database.sandboxOriginalSource, "fileSha256", behavior.sourceFileSha256);
    behavior.sourceRuleId = identity.id;
    behavior.sourceScope = "single-event/ksword-observed-v1";
    auto source = *database.sandboxOriginalSource.asObject();
    source.emplace_back("id", V::makeString(behavior.sourceId));
    source.emplace_back("ruleId", V::makeString(identity.id));
    source.emplace_back("scope", V::makeString(behavior.sourceScope));
    source.emplace_back("originalRule", RuleWithProductSeverity(database, *match.rule));
    behavior.sourceMetadata = V::makeObject(std::move(source));
    Evidence::JsonArray basis;
    basis.reserve(match.basis.size());
    for (const auto& item : match.basis)
    {
        basis.push_back(V::makeObject({{"condition", V::makeString(item.condition)},
            {"field", V::makeString(item.field)}, {"value", V::makeString(std::string(item.value))},
            {"quality", V::makeUInt(static_cast<std::uint64_t>(item.quality))},
            {"truth", V::makeString(item.truth == Truth::True ? "true" : item.truth == Truth::False ? "false" : "unknown")}}));
    }
    behavior.basis = V::makeArray(std::move(basis));
    return behavior;
}

// 原来源规则保留原条件及原truth。仅这三条API名字宽条件的产品行为发布另核同包typed资格；
// 不修改原引擎、不查询现场，也不将普通映射升级为手动映像映射或执行证据。
struct ApiTypedQualification {
    Truth truth = Truth::Unknown;
    std::string_view reason;
    Evidence::JsonArray basis;
};

class ApiTypedInput {
public:
    explicit ApiTypedInput(const SandboxRuleEvent& event) : event_(event) {}
    Evidence::JsonArray basis;

    std::optional<std::uint64_t> Integer(std::string_view name)
    {
        const auto field = Read(name);
        if (field.quality != Quality::Known || field.value.empty()) return std::nullopt;
        std::uint64_t value = 0;
        const auto parsed = std::from_chars(field.value.data(), field.value.data() + field.value.size(), value);
        if (parsed.ec != std::errc{} ||
            parsed.ptr != field.value.data() + field.value.size()) return std::nullopt;
        return value;
    }

    std::optional<bool> Boolean(std::string_view name)
    {
        const auto field = Read(name);
        if (field.quality != Quality::Known) return std::nullopt;
        if (field.value == "true") return true;
        if (field.value == "false") return false;
        return std::nullopt;
    }

    std::optional<std::string_view> Text(std::string_view name)
    {
        const auto field = Read(name);
        return field.quality == Quality::Known ? std::optional{field.value} : std::nullopt;
    }

private:
    const SandboxRuleEvent& event_;

    SandboxRuleField Read(std::string_view name)
    {
        SandboxRuleField result{name, {}, Quality::NotCollected};
        bool found = false;
        for (const auto& field : event_.fields) {
            if (field.name != name) continue;
            if (found) {
                result = {name, {}, Quality::Unsupported}; // 重复canonical字段不能任选一项。
                break;
            }
            result = field;
            found = true;
        }
        using V = Evidence::JsonValue;
        basis.push_back(V::makeObject({{"condition", V::makeString("api-typed-qualification")},
            {"field", V::makeString(std::string(name))}, {"value", V::makeString(std::string(result.value))},
            {"quality", V::makeUInt(static_cast<std::uint64_t>(result.quality))}}));
        return result;
    }
};

// NeedsTypedQualification：只按 API 名字匹配、必须再核对同包身份与返回值的三条宽规则。
bool NeedsTypedQualification(const std::string_view id)
{
    return id == "process-injection-memory-primitive" || id == "portable-executable-manual-map-injection" ||
        id == "rwx-memory-protection-change";
}

// QualifyCrossProcess：注入类规则的资格核对。
// 传入 event：api.call 事件。传出：以进程、线程、内存为目标的调用返回核对结论；其它调用返回空，按原规则发布。
std::optional<ApiTypedQualification> QualifyCrossProcess(const SandboxRuleEvent& event)
{
    ApiTypedInput input(event); // 读取字段并记录依据。
    const auto family = input.Text("api.family").value_or(""); // API 分类。
    if (family == "module-load")
    {
        // LoadLibrary 只能加载到调用方自己的进程，单凭它不能说明 DLL 注入。
        return ApiTypedQualification{Truth::False, "module-load-into-own-process", std::move(input.basis)};
    }
    const bool targeted = family.starts_with("memory-") || family.starts_with("thread-") || family == "section-map" ||
        family == "apc-queue" || family == "context-read" || family == "context-restore-request"; // 以进程或线程为目标。
    if (!targeted)
    {
        return std::nullopt;
    }
    const auto actorPid = input.Integer("actor.pid"); // 调用方。
    const auto actorCreation = input.Integer("actor.creationFileTime");
    const auto targetPid = input.Integer("target.pid"); // 目标。
    const auto targetCreation = input.Integer("target.creationFileTime");
    if (!actorPid || !actorCreation || !targetPid || !targetCreation)
    {
        return ApiTypedQualification{Truth::Unknown, "caller-and-target-instances-not-collected", std::move(input.basis)};
    }
    const bool other = *actorPid != *targetPid; // PID 相同而创建时间不同说明身份矛盾，同样不发布。
    return ApiTypedQualification{other ? Truth::True : Truth::False,
        other ? "distinct-caller-and-target-processes" : "same-process-or-inconsistent-identity", std::move(input.basis)};
}

// QualifyDebugRegisterRead：调试寄存器检查规则的资格核对。
// 传入 event：api.call 事件。传出：读取线程上下文的调用按请求标志给出结论；其它调用返回空，按原规则发布。
std::optional<ApiTypedQualification> QualifyDebugRegisterRead(const SandboxRuleEvent& event)
{
    ApiTypedInput input(event); // 读取字段并记录依据。
    if (input.Text("api.family").value_or("") != "context-read")
    {
        return std::nullopt;
    }
    // .NET 等运行时会用控制寄存器标志反复读取自身线程，只有请求 DR0–DR7 才属于断点检查。
    constexpr std::uint64_t debugRegisters = 0x10; // CONTEXT_DEBUG_REGISTERS 去掉架构位后的标志，x86 与 x64 相同。
    const auto flags = input.Integer("context.requestedFlags"); // 调用前读到的请求标志。
    if (!flags)
    {
        return ApiTypedQualification{Truth::Unknown, "requested-context-flags-not-collected", std::move(input.basis)};
    }
    const bool requested = (*flags & debugRegisters) != 0; // 是否请求调试寄存器。
    return ApiTypedQualification{requested ? Truth::True : Truth::False,
        requested ? "debug-registers-requested" : "debug-registers-not-requested", std::move(input.basis)};
}

// QualifyPrivilege：敏感特权规则的资格核对。来源规则只看接口名，而启用无关特权也会调用同一个接口。
// 传入 event：api.call 事件。传出：调整令牌特权的调用按确认启用的特权给出结论；其它调用返回空，按原规则发布。
std::optional<ApiTypedQualification> QualifyPrivilege(const SandboxRuleEvent& event)
{
    ApiTypedInput input(event); // 读取字段并记录依据。
    if (input.Text("api.family").value_or("") != "token-privilege")
    {
        return std::nullopt;
    }
    auto enabled = input.Text("token.enabledPrivileges"); // 确认启用的特权编号，逗号分隔。
    if (!enabled)
    {
        return ApiTypedQualification{Truth::Unknown, "privilege-assignment-not-confirmed", std::move(input.basis)};
    }
    // 与来源规则列出的特权一致：指派主令牌、取得所有权、备份、还原、调试、模拟。编号见 winnt.h。
    constexpr std::array<std::string_view, 6> sensitive{"3", "9", "17", "18", "20", "29"};
    for (auto rest = *enabled; !rest.empty();)
    {
        const auto comma = (std::min)(rest.find(','), rest.size()); // 当前编号的结尾。
        if (std::find(sensitive.begin(), sensitive.end(), rest.substr(0, comma)) != sensitive.end())
        {
            return ApiTypedQualification{Truth::True, "sensitive-privilege-enabled", std::move(input.basis)};
        }
        rest.remove_prefix((std::min)(comma + 1, rest.size()));
    }
    return ApiTypedQualification{Truth::False, "no-sensitive-privilege-enabled", std::move(input.basis)};
}

std::optional<ApiTypedQualification> QualifyApiSourceMatch(const SandboxRuleMatch& match,
    const SandboxRuleEvent& event)
{
    if (event.sourceQuality != Quality::Known || event.source != "ksword-api-call-v1" ||
        event.eventTypeQuality != Quality::Known || event.eventType != "api.call") return std::nullopt;
    const auto& id = match.rule->identity().id;
    // 注入类规则（T1055 及子技术）多按 API 名字匹配，而系统加载器和线程库会对自身进程做同样的调用：
    // 映射、解除映射、建线程、恢复上下文。只有确认目标是另一个进程实例才发布。
    if (match.rule->identity().mitreTechniqueId.starts_with("T1055") && !NeedsTypedQualification(id))
    {
        return QualifyCrossProcess(event);
    }
    if (id == "anti-analysis-debug-register-check-api")
    {
        return QualifyDebugRegisterRead(event);
    }
    if (id == "privilege-debug-backup-restore-enabled")
    {
        return QualifyPrivilege(event);
    }
    const bool memory = id == "process-injection-memory-primitive";
    const bool manualMap = id == "portable-executable-manual-map-injection";
    if (!NeedsTypedQualification(id)) return std::nullopt;

    ApiTypedInput input(event);
    const auto finish = [&](Truth truth, std::string_view reason) {
        return ApiTypedQualification{truth, reason, std::move(input.basis)};
    };
    const auto format = input.Text("evidence.format");
    const auto phase = input.Text("evidence.phase");
    if (!format || !phase || *phase != "return")
        return finish(Truth::Unknown, "same-packet-typed-return-not-collected");

    if (memory || manualMap) {
        if (*format != "AAIP1" && *format != "AAIM1" && *format != "AAIM2" &&
            *format != "AAIM3" && *format != "AAIM4" && *format != "AASM1" && *format != "AASM2")
            return finish(Truth::Unknown, "same-packet-process-identity-protocol-not-collected");
        const auto actorPid = input.Integer("actor.pid");
        const auto actorCreation = input.Integer("actor.creationFileTime");
        const auto targetPid = input.Integer("target.pid");
        const auto targetCreation = input.Integer("target.creationFileTime");
        const auto stable = input.Boolean("target.stable");
        if (!actorPid || !*actorPid || !actorCreation || !*actorCreation || !targetPid || !*targetPid ||
            !targetCreation || !*targetCreation || !stable || !*stable)
            return finish(Truth::Unknown, "stable-caller-and-target-instances-not-collected");
        if (*actorPid == *targetPid && *actorCreation == *targetCreation)
            return finish(Truth::False, "same-strong-process-instance");
        if (*actorPid == *targetPid)
            return finish(Truth::Unknown, "same-pid-with-inconsistent-process-generations");
        if (manualMap)
            return finish(Truth::Unknown, "single-map-call-does-not-establish-manual-image-mapping");
        if (*format != "AAIP1") {
            const auto operation = input.Integer("memory.operation");
            if (!operation)
                return finish(Truth::Unknown, "same-packet-memory-operation-not-collected");
            if (*operation == static_cast<std::uint64_t>(Evidence::ApiMemoryOperation::AllocateWin32))
                return finish(Truth::Unknown, "win32-allocation-output-length-not-collected");
            const bool supportedAllocation = *operation == static_cast<std::uint64_t>(Evidence::ApiMemoryOperation::Allocate);
            const bool supportedProtection = *operation == static_cast<std::uint64_t>(Evidence::ApiMemoryOperation::Protect) ||
                *operation == static_cast<std::uint64_t>(Evidence::ApiMemoryOperation::ProtectWin32);
            if (!supportedAllocation && !supportedProtection)
                return finish(Truth::Unknown, "memory-operation-does-not-establish-supported-injection-request");
        }
        return finish(Truth::True, "distinct-caller-and-stable-target-memory-request");
    }

    if (*format != "AAIM1" && *format != "AAIM2" && *format != "AAIM3" && *format != "AAIM4")
        return finish(Truth::Unknown, "same-packet-memory-protection-protocol-not-collected");
    const auto operation = input.Integer("memory.operation");
    const auto succeeded = input.Boolean("result.succeeded");
    const auto protection = input.Integer("memory.newProtection");
    if (!operation || (*operation != static_cast<std::uint64_t>(Evidence::ApiMemoryOperation::Protect) &&
        *operation != static_cast<std::uint64_t>(Evidence::ApiMemoryOperation::ProtectWin32)) ||
        !succeeded || !protection)
        return finish(Truth::Unknown, "same-packet-protect-result-or-new-protection-not-collected");
    if (!*succeeded) return finish(Truth::False, "protection-change-reported-failure");
    switch (*protection & 0xffu) {
    case PAGE_EXECUTE_READWRITE:
    case PAGE_EXECUTE_WRITECOPY:
        return finish(Truth::True, "protect-reported-success-with-writable-executable-base-protection");
    case PAGE_NOACCESS:
    case PAGE_READONLY:
    case PAGE_READWRITE:
    case PAGE_WRITECOPY:
    case PAGE_EXECUTE:
    case PAGE_EXECUTE_READ:
        return finish(Truth::False, "new-base-protection-is-not-writable-and-executable");
    default:
        return finish(Truth::Unknown, "new-base-protection-is-not-a-supported-protection-value");
    }
}

// 资格True只陈述原同包可支持的操作；来源原文仍在source.originalRule中，不借标题推恶意或执行。
void ApplyApiTypedQualification(ApiPresetBehavior& behavior, const ApiTypedQualification& qualification)
{
    if (behavior.sourceRuleId == "rwx-memory-protection-change") {
        behavior.evidence = "reported-executable-memory-candidate";
        behavior.title = "Reported writable executable protection change";
        behavior.titleZh = "已报告可写执行保护修改";
        behavior.summary = "The same typed API packet reports a successful protection change with PAGE_EXECUTE_READWRITE or PAGE_EXECUTE_WRITECOPY as the new base protection.";
        behavior.summaryZh = "同一强类型 API 包报告保护修改成功，新基础保护为 PAGE_EXECUTE_READWRITE 或 PAGE_EXECUTE_WRITECOPY。";
    } else if (behavior.sourceRuleId == "anti-analysis-debug-register-check-api" ||
        behavior.sourceRuleId == "privilege-debug-backup-restore-enabled") {
        behavior.evidence = "reported-api-return"; // 标题沿用来源规则，依据为同包的请求标志或已启用的特权。
    } else if (!NeedsTypedQualification(behavior.sourceRuleId)) {
        behavior.evidence = "reported-cross-process-request"; // 其它注入类规则保留自己的标题，只提升依据级别。
    } else {
        behavior.evidence = "reported-cross-process-request";
        behavior.title = "Cross-process memory API request";
        behavior.titleZh = "跨进程内存 API 请求";
        behavior.summary = "The same typed API packet identifies distinct caller and stable target process instances for a memory request.";
        behavior.summaryZh = "同一强类型 API 包为内存请求记录了不同的调用方与稳定目标进程实例。";
    }
    auto basis = *behavior.basis.asArray();
    basis.insert(basis.end(), qualification.basis.begin(), qualification.basis.end());
    behavior.basis = Evidence::JsonValue::makeArray(std::move(basis));
}

// 单事件的有限聚合器：每条匹配结果只读一次，不保存match或basis；准备诊断仍从冻结规则查询。
struct OriginalDiagnostics {
    struct Bucket {
        std::string code, condition; // 同原因及条件组共用一个桶，保留原分组定义。
        std::uint64_t count = 0; // 原诊断出现次数，同一规则多个原因分别累计。
        Evidence::JsonArray examples; // 仅拥有最多4个原ID，不保留事件或整条匹配结果。
    };

    std::array<Bucket, 16> buckets; // 固定上限，未用桶不分配示例文本或事件依据。
    std::size_t bucketCount = 0; // 本行已使用的诊断桶数。
    std::uint64_t trueCount = 0, falseCount = 0; // 全规则三值统计，类型不符的False仍参与计数。
    std::uint64_t preparationCount = 0, omitted = 0; // 准备诊断规则数与超过桶上限的诊断出现次数。

    // 输入当前单条借用结果，同步写入分析计数及有限原因；不复制match.diagnostics或basis。
    void Consume(const SandboxRuleMatch& match, SandboxOriginalAnalysis& analysis)
    {
        trueCount += match.truth == Truth::True;
        falseCount += match.truth == Truth::False;
        analysis.unknownRules += match.truth == Truth::Unknown;
        const bool preparationDiagnostic = match.rule && !match.rule->diagnostics().empty();
        preparationCount += preparationDiagnostic; // 即使类型不符，仍保留原rulesWithPreparationDiagnostics定义。
        bool unsupported = preparationDiagnostic; // 准备诊断或运行unsupported原因，一条规则只累计一次。
        bool budget = false; // 含budget原因的一条规则只累计一次，允许与Unknown/unsupported重叠。
        for (const auto& diagnostic : match.diagnostics)
        {
            unsupported = unsupported || diagnostic.code.starts_with("unsupported");
            budget = budget || diagnostic.code.find("budget") != std::string::npos;
            std::size_t index = 0; // 只在本行已用桶中匹配，不遍历每条规则结果。
            while (index < bucketCount &&
                (buckets[index].code != diagnostic.code || buckets[index].condition != diagnostic.condition))
            {
                ++index;
            }
            if (index == bucketCount)
            {
                if (bucketCount == buckets.size())
                {
                    ++omitted;
                    continue;
                }
                buckets[index].code = diagnostic.code;
                buckets[index].condition = diagnostic.condition;
                ++bucketCount;
            }
            auto& bucket = buckets[index]; // 此桶只拥有聚合所需内容，不持有借用字段。
            ++bucket.count;
            if (bucket.examples.size() < 4 && match.rule)
            {
                bucket.examples.push_back(Evidence::JsonValue::makeString(match.rule->identity().id));
            }
        }
        analysis.unsupportedRules += unsupported;
        analysis.budgetRules += budget;
    }

    // 遍历结束后一次发布拥有型JSON，标量与分析结构同步，不复制中间诊断文档。
    Evidence::JsonValue Finish(const SandboxOriginalAnalysis& analysis)
    {
        using V = Evidence::JsonValue;
        Evidence::JsonArray reasons; // 只为实际使用的桶建立最终JSON节点。
        reasons.reserve(bucketCount);
        for (std::size_t index = 0; index < bucketCount; ++index)
        {
            auto& bucket = buckets[index];
            reasons.push_back(V::makeObject({{"code", V::makeString(std::move(bucket.code))},
                {"condition", V::makeString(std::move(bucket.condition))}, {"count", V::makeUInt(bucket.count)},
                {"exampleSourceRuleIds", V::makeArray(std::move(bucket.examples))}}));
        }
        return V::makeObject({{"engine", V::makeString("sandbox-original-json")},
            {"trueRules", V::makeUInt(trueCount)}, {"falseRules", V::makeUInt(falseCount)},
            {"unknownRules", V::makeUInt(analysis.unknownRules)}, {"rulesWithPreparationDiagnostics", V::makeUInt(preparationCount)},
            {"omittedDiagnosticOccurrences", V::makeUInt(omitted)}, {"reasons", V::makeArray(std::move(reasons))},
            {"unsupportedRules", V::makeUInt(analysis.unsupportedRules)}, {"budgetRules", V::makeUInt(analysis.budgetRules)}});
    }
};

// 对已经加载的同一版本求值。单条线索必须匹配一个分类。
ApiPresetReport AnalyzePresetRows(const ApiPresetDatabase& database, std::span<const ArchivedApiObservation> rows,
    std::uint64_t verifiedClueRows, ApiPresetProfile profile, std::optional<std::uint64_t> contiguousAfter)
{
    if (rows.size() > verifiedClueRows) {
        return {ApiPresetError::InvalidInput, verifiedClueRows, 0, {}};
    }
    const auto presets = ApiClassificationPresets(database, profile);
    if (!database.error.empty() || presets.empty()) {
        return {ApiPresetError::InvalidPreset, verifiedClueRows, 0, {}};
    }

    ApiPresetReport report{ApiPresetError::None, verifiedClueRows, rows.size(), {}}; // 只在确定时返回窗口结果。
    report.matches.reserve(rows.size());
    std::uint64_t lastRaw = contiguousAfter.value_or(0); // 旧归档按线索连续编号，检查点页允许有空隙。
    std::uint64_t lastSource = 0; // 原始归档按行的严格递增位置，可以跳号。
    std::vector<FieldSample> fields; // 本页行间复用容量，不跨观察保存借用字段。
    for (const auto& row : rows) {
        if (row.rawSequence <= lastRaw || (contiguousAfter && row.rawSequence - lastRaw != 1) || row.sourceSequence <= lastSource ||
            row.api.empty() || row.api.size() > MaxKeyBytes || row.family.empty() || row.family.size() > MaxKeyBytes) {
            return {ApiPresetError::InvalidInput, verifiedClueRows, 0, {}};
        }
        lastRaw = row.rawSequence;
        lastSource = row.sourceSequence;
        const FieldSample field{"api.family", Quality::Known, row.family}; // 单条线索的已确认分类。
        const PredicateInput classificationInput{std::span(&field, 1)};
        std::string_view ruleId; // 每条线索的归属：取文件里先匹配的那条分类规则。
        for (const auto& preset : presets) {
            const auto evaluation = EvaluatePredicate(preset.prepared, Phase::Observation, classificationInput);
            if (evaluation.fault != EvaluationFault::None || evaluation.truth == Truth::Unknown) {
                return {ApiPresetError::InvalidInput, verifiedClueRows, 0, {}};
            }
            if (evaluation.truth == Truth::True) {
                // 已有先出现的分类规则命中：沿用它，后面重叠的规则不再改归属（加载时已记成提示）。
                if (!ruleId.empty()) {
                    continue;
                }
                ruleId = preset.description.ruleId;
            }
        }
        if (ruleId.empty()) {
            // 用户保留的旧规则文件可能没有登记新增的 API 分类；归入通用分类，行为规则照常求值，不让整页失败。
            ruleId = "ksword.api.unlisted-category.v1";
        }
        std::optional<ApiPresetBehavior> behavior;
        std::vector<ApiPresetBehavior> behaviors; // 每条观察的独立全命中列表，不改变原包行数和顺序。
        const auto returned = row.memoryWriteReturn ? std::optional{Evidence::ApiMonitorMemoryWriteReturn{
            row.memoryWriteReturn->returned, row.memoryWriteReturn->statusCode}} : std::nullopt;
        ProjectApiPresetFields(row.api, row.family, returned, row.evidence, fields); // 未采字段不补零。
        const PredicateInput behaviorInput{fields}; // 两套规则借用同一次投影和ID校验，不复制AST或字段。
        Evidence::JsonValue diagnostics; // 未启用原文组时保留null，旧规则行为不变。
        const bool hasReturnEvidence = returned.has_value() || std::ranges::any_of(fields,
            [](const FieldSample& sample) { return sample.id == "evidence.phase"; }); // 协议核对后才有此字段。
        for (const auto& preset : database.behaviorRules) {
            if (!preset.enabled) {
                continue; // 规则选择器停用的规则不求值。
            }
            if (preset.description.sourceId == "ksword-sandbox" &&
                database.sandboxOriginalRuleIds.contains(preset.description.sourceRuleId))
            {
                continue; // 有相同原ID的来源转换也遵守原引擎优先，不能在不同列表重复发布。
            }
            // 旧规则集原先只对 WPM 显式返回求值，读取旧 profile 时保留这个准入范围。
            if ((database.expressionProfile == "predicate-expr-v1" || database.expressionProfile == "predicate-expr-v2") && !returned) {
                break;
            }
            if (!hasReturnEvidence) {
                break; // 纯分类原包不能因外置谓词为 true 被升级为返回证据。
            }
            const auto evaluation = EvaluatePredicate(preset.prepared, Phase::Observation, behaviorInput);
            if (evaluation.fault != EvaluationFault::None) {
                return {ApiPresetError::InvalidInput, verifiedClueRows, 0, {}};
            }
            if (evaluation.truth == Truth::True) {
                if (!behavior)
                {
                    behavior = preset.description; // 兼容原界面的首条摘要；新数组保留全部命中。
                }
                behaviors.push_back(preset.description);
            }
        }
        if (database.sandboxOriginalRules || database.sourceRules)
        {
            const auto projection = ProjectSandboxApiEvent(fields); // 每行只投影一次，原引擎借用同事件字段。
            auto original = AnalyzeSandboxOriginalEvent(database, projection.View());
            diagnostics = std::move(original.diagnostics);
            for (auto& description : original.behaviors)
            {
                if (!behavior)
                {
                    behavior = description;
                }
                behaviors.push_back(std::move(description));
            }
        }
        for (const auto& preset : database.sandboxRules)
        {
            if (!row.evidence.sandbox)
            {
                break; // 无同包业务来源时不得靠外置 true 条件命中沙箱规则。
            }
            if (!preset.enabled)
            {
                continue; // 规则选择器停用的规则不求值。
            }
            if (preset.description.sourceId == "ksword-sandbox" &&
                database.sandboxOriginalRuleIds.contains(preset.description.sourceRuleId))
            {
                continue; // 原引擎优先包括Unknown/False，不能用转换子集覆盖原完整条件或重复命中。
            }
            const auto evaluation = EvaluatePredicate(preset.prepared, Phase::Observation, behaviorInput);
            if (evaluation.fault != EvaluationFault::None)
            {
                return {ApiPresetError::InvalidInput, verifiedClueRows, 0, {}};
            }
            if (evaluation.truth == Truth::True)
            {
                if (!behavior)
                {
                    behavior = preset.description;
                }
                behaviors.push_back(preset.description);
            }
        }
        // 独立自有候选复用正式全命中数组；不改固定来源库/旧首条释义，不要求API成功。
        if (row.evidence.caller && row.evidence.caller->candidate.value_or(false)) {
            ApiPresetBehavior caller;
            caller.ruleId = "ksword.api-caller-anomaly.v1";
            caller.evidence = "api-caller-anomaly";
            caller.summary = "API entry snapshot has a caller consistency candidate.";
            caller.summaryZh = "API入口快照存在调用点一致性候选。";
            caller.sourceId = "ksword-api-caller"; caller.sourceVersion = "1";
            caller.sourceRuleId = caller.ruleId;
            caller.sourceScope = "x64-debug-query-entry-snapshot";
            caller.basis = ApiCallerAnomalyDocument(*row.evidence.caller);
            if (!behavior) behavior = caller;
            behaviors.push_back(std::move(caller));
        }
        report.matches.push_back({std::string(ruleId), row.rawSequence, row.sourceSequence,
            std::string(row.api), std::move(behavior), std::move(behaviors), std::move(diagnostics)});
    }
    return report;
}

// AppendSemanticBehaviors：把原事件换算成语义事件，用同一套原文规则求值，命中追加到 result。
// 传入 database：已加载的规则库；event：原事件视图。传出：每条语义事件的类型、命中数与未定数，供诊断查看。
// 三条只看 API 名字的宽规则已由原事件的同包资格核对处理，这里跳过，避免绕开核对结论。
Evidence::JsonArray AppendSemanticBehaviors(const ApiPresetDatabase& database, const SandboxRuleEvent& event,
    SandboxOriginalAnalysis& result)
{
    using V = Evidence::JsonValue;
    Evidence::JsonArray report; // 语义事件清单。
    for (const auto& semantic : DeriveSandboxSemanticEvents(event))
    {
        std::uint64_t matched = 0; // 本条语义事件新增的命中数。
        std::uint64_t unknown = 0; // 因字段未采集而没有结论的规则数。
        const auto view = semantic.View(); // 求值期间借用 semantic 的文本。
        StreamSandboxBehaviorRules(*database.sandboxOriginalRules, view, [&](SandboxRuleMatch&& match) {
            unknown += match.truth == Truth::Unknown;
            if (match.truth != Truth::True || NeedsTypedQualification(match.rule->identity().id))
            {
                return;
            }
            auto behavior = OriginalBehavior(database, match); // 拥有型命中说明，依据里带语义事件类型。
            const bool repeated = std::ranges::any_of(result.behaviors,
                [&](const ApiPresetBehavior& known) { return known.ruleId == behavior.ruleId; }); // 原事件已命中同一规则。
            if (!repeated)
            {
                ++matched;
                result.behaviors.push_back(std::move(behavior));
            }
        });
        report.push_back(V::makeObject({{"eventType", V::makeString(semantic.eventType.value)},
            {"trueRules", V::makeUInt(matched)}, {"unknownRules", V::makeUInt(unknown)}}));
    }
    return report;
}

// 从连续的已提交原包投影规则输入，分类输入缺失时仍推进两套原始编号。
// images(下标) 返回同一原包的已采发起映像与创建目标映像，没有时返回空指针对。
template<class PacketRange, class NameRange, class ImageLookup>
ApiPresetReport AnalyzeCommittedPackets(const ApiPresetDatabase& database, const PacketRange& packets, std::uint64_t planRawSequence,
    std::uint64_t previousSourceSequence, const NameRange& stackNames, const ImageLookup& images) noexcept
{
    if (!planRawSequence ||
        packets.size() > UINT64_MAX - planRawSequence || packets.size() > UINT64_MAX - previousSourceSequence ||
        (!stackNames.empty() && stackNames.size() != packets.size())) {
        return {ApiPresetError::InvalidInput, 0, 0, {}};
    }

    try {
        std::vector<std::string> names;
        std::vector<ArchivedApiObservation> observations;
        names.reserve(packets.size());
        observations.reserve(packets.size());
        auto rawSequence = planRawSequence;
        auto sourceSequence = previousSourceSequence;
        std::size_t packetIndex = 0;
        for (const auto& packet : packets) {
            const auto namesForPacket = stackNames.empty() ? Evidence::ApiStackNamesPtr{} : stackNames[packetIndex];
            const auto [actorImage, targetImage] = images(packetIndex); // 同包已采映像，缺失为空指针。
            ++packetIndex;
            ++rawSequence;
            ++sourceSequence;
            const auto* clue = Evidence::ClassifyApiMonitorCall(packet);
            if (!clue) {
                continue;
            }
            auto& name = names.emplace_back(); // 目录名均为 ASCII；保留存储供观测视图借用。
            for (const auto character : clue->api) {
                name.push_back(static_cast<char>(character));
            }
            const auto outcome = Evidence::ReadApiMonitorMemoryWriteReturn(packet);
            observations.push_back({rawSequence, sourceSequence, name, clue->family,
                outcome ? std::optional{ArchivedApiMemoryWriteReturn{outcome->returned, outcome->statusCode}} : std::nullopt,
                ReadApiPresetEvidence(packet, namesForPacket)});
            SetApiPresetImages(observations.back().evidence, actorImage, targetImage);
        }
        return AnalyzeVerifiedApiPresetPage(database, observations, observations.size(), ApiPresetProfile::ByCategory);
    } catch (...) {
        return {ApiPresetError::EvaluationFailed, 0, 0, {}};
    }
}

} // namespace

// 按原ID查找已校验的产品文案，返回拥有型文本；原规则对象始终保持来源原值。
SandboxRuleDisplayText SandboxOriginalDisplayText(const ApiPresetDatabase& database, const SandboxRuleIdentity& identity)
{
    const auto found = database.sandboxDisplayText.find(identity.id); // 仅查询本次数据库，不读文件或查询现场。
    if (found != database.sandboxDisplayText.end())
    {
        return found->second;
    }
    return {identity.title, identity.titleZh, identity.summary, identity.summaryZh};
}

SandboxOriginalAnalysis AnalyzeSandboxOriginalEvent(const ApiPresetDatabase& database, const SandboxRuleEvent& event)
{
    SandboxOriginalAnalysis result; // 输出独立拥有本次命中，不保存调用方字段视图。
    AppendProcessMitigationBehaviors(event, result); // Built-in source report remains available if an external rule file fails.
    if (!database.error.empty())
    {
        return result;
    }
    OriginalDiagnostics diagnostics; // 单次遍历同时计数、聚合原因与转换True行为，不建立601条临时数组。
    Evidence::JsonArray apiQualifications; // 只保留本次确实True的三条宽API来源候选；原truth计数不改。
    if (database.sandboxOriginalRules)
    {
        StreamSandboxBehaviorRules(*database.sandboxOriginalRules, event, [&](SandboxRuleMatch&& match) {
            diagnostics.Consume(match, result);
            if (match.truth == Truth::True)
            {
                const auto qualification = QualifyApiSourceMatch(match, event);
                if (qualification) {
                    using V = Evidence::JsonValue;
                    apiQualifications.push_back(V::makeObject({
                        {"sourceRuleId", V::makeString(match.rule->identity().id)},
                        {"sourceTruth", V::makeString("true")},
                        {"qualifiedTruth", V::makeString(qualification->truth == Truth::True ? "true" :
                            qualification->truth == Truth::False ? "false" : "unknown")},
                        {"reason", V::makeString(std::string(qualification->reason))},
                        {"basis", V::makeArray(qualification->basis)},
                        {"originalRule", match.rule->originalRule()}}));
                    if (qualification->truth != Truth::True) return;
                }
                auto behavior = OriginalBehavior(database, match);
                if (qualification) ApplyApiTypedQualification(behavior, *qualification);
                result.behaviors.push_back(std::move(behavior));
            }
        });
    }
    // 语义事件：同一条记录按实际含义换成进程启动、注册表写入、落地文件等类型再求值一次。
    // 原事件的三值计数保持不变；同一条规则只保留一次命中。
    const auto semanticEvents = database.sandboxOriginalRules ? AppendSemanticBehaviors(database, event, result)
        : Evidence::JsonArray{}; // 每条语义事件的类型与命中数，随诊断输出。
    // 各来源保留独立诊断，旧引擎计数不能混入整个来源包的unsupported库存。
    auto sourceDiagnostics = Evidence::JsonValue::makeNull();
    // Sigma复用同一事件及三值质量；已知不适用时只计数，不为每条API复制整个来源元数据。
    if (database.sourceRules)
    {
        using V = Evidence::JsonValue;
        SourceEventSummary summary;
        const bool imageLoad = IsSourceImageLoadEvent(event) &&
            (!database.sourceRules->preparedSigmaCount || database.sourceRules->hasImageLoadRules);
        const auto fileEligibility = (!database.sourceRules->preparedSigmaCount || database.sourceRules->hasFileEventRules)
            ? SourceFileCreationEligibility(event) : Truth::False;
        const bool fileCreation = fileEligibility == Truth::True;
        const bool hasRegistryRules = !database.sourceRules->preparedSigmaCount || database.sourceRules->hasRegistrySetRules;
        const auto registryEligibility = hasRegistryRules ? SourceRegistrySetEligibility(event) : Truth::False;
        const bool registrySet = registryEligibility == Truth::True;
        const bool ineligible = event.eventTypeQuality == Quality::Known && event.sourceQuality == Quality::Known &&
            event.eligibleQuality == Quality::Known &&
            !IsSourceProcessStartEvent(event) && !imageLoad && fileEligibility == Truth::False &&
            registryEligibility == Truth::False;
        // 只有全部准入字段已知时才直接确定False；身份未知仍交原求值器输出Unknown。
        if (database.sourceRules->error.empty() && ineligible)
        {
            // 不适用事件通常占历史页的大多数；整库加载已逐行核验并统计一次。
            const auto& count = database.sourceRules->preparedSigmaCount;
            summary.falseRules = count ? *count : static_cast<std::size_t>(std::ranges::count_if(
                database.sourceRules->rules, [](const SourceRule& rule) { return rule.kind == "sigma"; }));
        }
        else if (database.sourceRules->error.empty())
        {
            summary = SummarizeSourceEvent(*database.sourceRules, event);
        }
        for (const auto& match : summary.hits)
        {
            ApiPresetBehavior behavior; // 当前确定命中的拥有型说明，来源SHA和实际依据不另行推导。
            behavior.ruleId = match.ruleId;
            behavior.title = match.title;
            behavior.titleZh = match.titleZh;
            behavior.summary = registrySet ? "Registry value set event matches the source conditions." :
                fileCreation ? "File creation event matches the source conditions." :
                imageLoad ? "Image load event matches the source conditions." :
                "Process event matches the source conditions.";
            behavior.summaryZh = registrySet ? "注册表值设置事件符合来源条件。" :
                fileCreation ? "文件创建事件符合来源条件。" :
                imageLoad ? "映像加载事件符合来源条件。" : "进程事件符合来源条件。";
            behavior.evidence = "sigma-event-match";
            behavior.sourceId = match.sourceId;
            behavior.sourceRuleId = match.sourceRuleId;
            behavior.sourceScope = registrySet ? "event/sigma-registry-set-v1" :
                fileCreation ? "event/sigma-file-event-v1" :
                imageLoad ? "event/sigma-image-load-v1" : "event/sigma-process-creation-v1";
            ReadText(match.source, "version", behavior.sourceVersion);
            ReadText(match.source, "fileSha256", behavior.sourceFileSha256);
            behavior.sourceMetadata = match.source;
            behavior.basis = match.basis;
            result.behaviors.push_back(std::move(behavior));
        }
        Evidence::JsonObject sourceFields{{"engine", V::makeString("source-rules")},
            {"sourceSha256", V::makeString(database.sourceRules->sourceSha256)},
            {"release", DescribeSourceRuleRelease(*database.sourceRules)},
            {"loadError", V::makeString(database.sourceRules->error)}, {"knownIneligible", V::makeBool(ineligible)},
            {"trueRules", V::makeUInt(summary.hits.size())}, {"falseRules", V::makeUInt(summary.falseRules)},
            {"unknownRules", V::makeUInt(summary.unknownRules)}, {"budgetRules", V::makeUInt(summary.budgetRules)},
            {"unsupportedRules", V::makeUInt(summary.unsupportedRules)},
            {"inventoryUnsupportedRules", V::makeUInt(database.sourceRules->unsupported)}};
        // 设置失败与查询、删除均不适用，但保留同包设置结果，避免把失败混称未命中。
        if (hasRegistryRules && event.registrySet != RegistrySetState::Other)
        {
            const auto state = event.registrySet == RegistrySetState::Succeeded ? "succeeded" :
                event.registrySet == RegistrySetState::Failed ? "failed" :
                event.registrySet == RegistrySetState::DescriptorUnknown ? "descriptor-unknown" : "status-unknown";
            sourceFields.emplace_back("registrySetStatus", V::makeString(state));
        }
        if (summary.unknownRules)
        {
            Evidence::JsonObject reasons;
            for (const auto& [reason, count] : summary.unknownReasons)
                reasons.emplace_back(reason, V::makeUInt(count));
            Evidence::JsonArray comparisons;
            for (const auto& [key, count] : summary.unknownComparisons)
                comparisons.push_back(V::makeObject({{"field", V::makeString(key.first)},
                    {"quality", V::makeUInt(static_cast<std::uint64_t>(key.second))}, {"count", V::makeUInt(count)}}));
            sourceFields.emplace_back("unknownReasons", V::makeObject(std::move(reasons)));
            sourceFields.emplace_back("unknownComparisons", V::makeArray(std::move(comparisons)));
            sourceFields.emplace_back("unknownComparisonsOmitted", V::makeUInt(summary.unknownComparisonsOmitted));
        }
        sourceDiagnostics = V::makeObject(std::move(sourceFields));
    }
    result.diagnostics = diagnostics.Finish(result); // 仅保留拥有型命中及有限诊断，计数不代表来源覆盖。
    if (!semanticEvents.empty()) {
        auto fields = *result.diagnostics.asObject();
        fields.emplace_back("semanticEvents", Evidence::JsonValue::makeArray(semanticEvents));
        result.diagnostics = Evidence::JsonValue::makeObject(std::move(fields));
    }
    if (!apiQualifications.empty()) {
        auto fields = *result.diagnostics.asObject();
        fields.emplace_back("apiTypedQualification", Evidence::JsonValue::makeObject({
            {"semantics", Evidence::JsonValue::makeString("Source truth counts retain the original rules; only typed qualification true publishes these API behaviors. Neither a source name match nor a qualified memory request proves malicious intent or execution.")},
            {"candidates", Evidence::JsonValue::makeArray(std::move(apiQualifications))}}));
        result.diagnostics = Evidence::JsonValue::makeObject(std::move(fields));
    }
    if (!sourceDiagnostics.isNull())
    {
        auto fields = *result.diagnostics.asObject();
        fields.emplace_back("sourceRules", std::move(sourceDiagnostics));
        result.diagnostics = Evidence::JsonValue::makeObject(std::move(fields));
    }
    return result;
}

ApiPresetDatabase LoadApiPresetDatabase()
{
    try {
        std::wstring image(32768, L'\0'); // 当前进程映像绝对路径。
        const auto length = GetModuleFileNameW(nullptr, image.data(), static_cast<DWORD>(image.size()));
        if (!length || length >= image.size()) {
            return ProfileError("rules-profile-path-unavailable");
        }
        image.resize(length);
        return LoadApiPresetDatabase(std::filesystem::path(image).parent_path() / ApiPresetProfilePath, true);
    } catch (...) {
        return ProfileError("rules-profile-load-failed");
    }
}

namespace {
struct ProfileSource { std::string bytes, error; };
ProfileSource ReadProfileSource(const std::filesystem::path& path)
{
    std::ifstream input(path, std::ios::binary);
    if (!input) return {{}, "rules-profile-unavailable"};
    ProfileSource result;
    std::array<char, 65536> block{};
    while (input) {
        input.read(block.data(), static_cast<std::streamsize>(block.size()));
        const auto count = static_cast<std::size_t>(input.gcount());
        if (input.bad()) return {{}, "rules-profile-read-failed"};
        if (count > result.bytes.max_size() - result.bytes.size()) return {{}, "rules-profile-capacity-overflow"};
        result.bytes.append(block.data(), count);
    }
    if (!input.eof()) return {{}, "rules-profile-read-failed"};
    return result;
}
}

ApiPresetDatabase LoadApiPresetDatabase(const std::filesystem::path& path, bool requirePublishedSource)
{
    try {
        auto source = ReadProfileSource(path);
        if (!source.error.empty()) return ProfileError(std::move(source.error));
        auto database = ParseApiPresetDatabase(source.bytes);
        if (database.error.empty()) {
            // Source data is a separate frozen package.  A missing package does
            // not invalidate the legacy profile; callers see its explicit error.
            ApplySourceRuleSelection(database, LoadSourceRuleDatabase(path.parent_path() / L"behavior_analysis_source_rules.json",
                {}, requirePublishedSource));
        }
        return database;
    } catch (const std::bad_alloc&) {
        return ProfileError("rules-profile-allocation-failed");
    } catch (const std::length_error&) {
        return ProfileError("rules-profile-capacity-overflow");
    } catch (...) {
        return ProfileError("rules-profile-load-failed");
    }
}

// 只复用调用方本轮会话中相同原字节的不可变准备结果，文件仍在每轮实际读取。
std::shared_ptr<const ApiPresetDatabase> LoadApiPresetDatabase(const std::filesystem::path& path,
    ApiPresetLoadCache& cache, bool requirePublishedSource, const std::filesystem::path& sourcePath)
{
    try {
        auto source = ReadProfileSource(path);
        if (!source.error.empty()) return std::make_shared<const ApiPresetDatabase>(ProfileError(std::move(source.error)));
        auto& bytes = source.bytes;
        // 旁置来源包也读取真实原字节；仅其准备对象与旧API字节同时相同才复用整库。
        const auto sourceRules = LoadSourceRuleDatabase(
            sourcePath.empty() ? path.parent_path() / L"behavior_analysis_source_rules.json" : sourcePath,
            cache.database ? cache.database->sourceRulesLoaded : std::shared_ptr<const SourceRuleDatabase>{}, requirePublishedSource);
        // 比对完整来源包：启用副本每次重建，身份以实际读到的整包为准。
        if (cache.database && cache.bytes && *cache.bytes == bytes && cache.database->sourceRulesLoaded == sourceRules)
        {
            return cache.database;
        }
        auto parsed = ParseApiPresetDatabase(bytes);
        if (parsed.error.empty()) ApplySourceRuleSelection(parsed, sourceRules);
        auto database = std::make_shared<const ApiPresetDatabase>(std::move(parsed));
        if (database->error.empty()) {
            cache.bytes = std::make_shared<const std::string>(std::move(bytes));
            cache.database = database;
        }
        return database;
    } catch (const std::bad_alloc&) {
        return std::make_shared<const ApiPresetDatabase>(ProfileError("rules-profile-allocation-failed"));
    } catch (const std::length_error&) {
        return std::make_shared<const ApiPresetDatabase>(ProfileError("rules-profile-capacity-overflow"));
    } catch (...) {
        return std::make_shared<const ApiPresetDatabase>(ProfileError("rules-profile-load-failed"));
    }
}

std::shared_ptr<const ApiPresetDatabase> LoadApiPresetDatabase(ApiPresetLoadCache& cache,
    const std::filesystem::path& offlineSource)
{
    try {
        std::wstring image(32768, L'\0');
        const auto length = GetModuleFileNameW(nullptr, image.data(), static_cast<DWORD>(image.size()));
        if (!length || length >= image.size())
            return std::make_shared<const ApiPresetDatabase>(ProfileError("rules-profile-path-unavailable"));
        image.resize(length);
        return LoadApiPresetDatabase(std::filesystem::path(image).parent_path() / ApiPresetProfilePath,
            cache, offlineSource.empty(), offlineSource);
    } catch (...) {
        return std::make_shared<const ApiPresetDatabase>(ProfileError("rules-profile-load-failed"));
    }
}

// 输入完整配置原字节；校验成功才发布规则、表达式与同字节摘要，不借用调用方缓冲。
ApiPresetDatabase ParseApiPresetDatabase(const std::string_view bytes)
{
    try {
        Evidence::JsonLimits limits; // 只调整本入口容量，保持JSON语法深度及谓词自身工作预算。
        limits.maxStringBytes = (std::min)(bytes.size(), std::string{}.max_size());
        limits.maxContainerItems = (std::min)({bytes.size(), Evidence::JsonArray{}.max_size(),
            Evidence::JsonObject{}.max_size()});
        limits.maxTotalNodes = bytes.size(); // 每个JSON值至少占一个原输入字节。
        limits.maxTotalBytes = bytes.size();
        const auto maximum = (std::numeric_limits<std::size_t>::max)(); // 饱和计算节点字节容量，避免乘法溢出。
        limits.maxEstimatedNodeBytes = bytes.size() > maximum / sizeof(Evidence::JsonValue)
            ? maximum : bytes.size() * sizeof(Evidence::JsonValue);
        limits.preserveDecimalTokens = true; // 原规则4.0/8.0等小数保留number token，不改原JSON或转为字符串节点。
        const auto json = Evidence::ParseJson(bytes, limits);
        if (!json.ok()) {
            return ProfileError(std::string("rules-profile-json/") + Evidence::JsonParseStatusName(json.status));
        }
        ApiPresetDatabase database;
        std::uint64_t schema = 0; // 仅接受当前模式的规则数据。
        const auto* version = json.value.find("schemaVersion");
        const auto* profiles = json.value.find("profiles");
        if (!version || version->type() != Evidence::JsonType::UInt || !version->tryGetU64(schema) || schema != 1 ||
            !ReadText(json.value, "presetSet", database.presetSet) || !ValidId(database.presetSet) || !profiles) {
            return ProfileError("rules-profile-invalid-header");
        }
        std::set<std::string> ids; // 分类及释义共用规则 ID 空间。
        if (json.value.find("expressionProfile") &&
            (!ReadText(json.value, "expressionProfile", database.expressionProfile) ||
             !IsSupportedPredicateExpressionProfile(database.expressionProfile))) {
            return ProfileError("rules-profile-unsupported-expression-profile");
        }
        for (const auto& [profile, target] : {std::pair{"grouped", &database.profiles[0]},
                 std::pair{"by-category", &database.profiles[1]}}) {
            if (auto error = ReadPresets(profiles->find(profile), false, ids, *target, database.expressionProfile, profile);
                !error.empty()) {
                return ProfileError(std::move(error));
            }
            // 同一分类被多条分类规则同时匹配：只记提示，求值按文件里先出现的一条处理，不拒绝整份规则。
            CheckAmbiguousFamilies(*target, profile, database.warnings);
        }
        if (auto error = ReadPresets(json.value.find("behaviorRules"), true, ids, database.behaviorRules,
            database.expressionProfile, "behaviorRules"); !error.empty()) {
            return ProfileError(std::move(error));
        }
        if (const auto* sandbox = json.value.find("sandboxRules"))
        {
            if (auto error = ReadPresets(sandbox, true, ids, database.sandboxRules, database.expressionProfile,
                "sandboxRules"); !error.empty())
            {
                return ProfileError(std::move(error));
            }
            for (const auto& rule : database.sandboxRules)
            {
                if (rule.description.sourceId.empty())
                {
                    return ProfileError("rules-profile-sandbox-source-required");
                }
            }
        }
        if (const auto* originals = json.value.find("sandboxOriginalRules"))
        {
            if (auto error = ReadOriginalRules(*originals, database, ids); !error.empty())
            {
                return ProfileError(std::move(error));
            }
        }
        // 规则选择器：停用列表落到各类规则上；写错只记提示，不拒绝整份文件。
        ApplyApiRuleSelection(json.value, database);
        database.sourceSha256 = SourceSha256(bytes); // 解析与摘要使用同一份原字节，只在完整成功后发布身份。
        if (database.sourceSha256.empty()) {
            return ProfileError("rules-profile-sha256-failed");
        }
        return database;
    } catch (const std::bad_alloc&) {
        return ProfileError("rules-profile-allocation-failed");
    } catch (const std::length_error&) {
        return ProfileError("rules-profile-capacity-overflow");
    } catch (...) {
        return ProfileError("rules-profile-load-failed");
    }
}

std::span<const FieldBinding> ApiPresetFields(bool behavior)
{
    return behavior ? ApiPresetBehaviorFields() : std::span<const FieldBinding>(Catalog);
}

// 将一条真实命中与来源身份写成拥有型文档；调用方只负责附上同包归档坐标。
Evidence::JsonValue ApiPresetBehaviorDocument(const ApiPresetBehavior& behavior)
{
    using Value = Evidence::JsonValue;
    auto source = Value::makeNull(); // 原自有规则没有伪造的第三方来源。
    if (!behavior.sourceId.empty())
    {
        source = behavior.sourceMetadata.type() == Evidence::JsonType::Object ? behavior.sourceMetadata :
            Value::makeObject({{"id", Value::makeString(behavior.sourceId)},
            {"version", Value::makeString(behavior.sourceVersion)},
            {"ruleId", Value::makeString(behavior.sourceRuleId)},
            {"fileSha256", Value::makeString(behavior.sourceFileSha256)},
            {"scope", Value::makeString(behavior.sourceScope)}});
    }
    return Value::makeObject({{"ruleId", Value::makeString(behavior.ruleId)},
        {"evidence", Value::makeString(behavior.evidence)}, {"summary", Value::makeString(behavior.summary)},
        {"summaryZh", Value::makeString(behavior.summaryZh)}, {"source", std::move(source)},
        {"title", Value::makeString(behavior.title)}, {"titleZh", Value::makeString(behavior.titleZh)},
        {"basis", behavior.basis}});
}

// 全命中顺序等于冻结规则文件顺序；不通过摘要文本去重，不改变原始事件数。
Evidence::JsonValue ApiPresetBehaviorsDocument(std::span<const ApiPresetBehavior> behaviors)
{
    Evidence::JsonArray rows; // 每项独立保留规则 ID、证据强度及来源版本。
    rows.reserve(behaviors.size());
    for (const auto& behavior : behaviors)
    {
        rows.push_back(ApiPresetBehaviorDocument(behavior));
    }
    return Evidence::JsonValue::makeArray(std::move(rows));
}

std::span<const ApiPresetDefinition> ApiClassificationPresets(const ApiPresetDatabase& database, ApiPresetProfile profile)
{
    switch (profile) {
    case ApiPresetProfile::Grouped: return database.profiles[0];
    case ApiPresetProfile::ByCategory: return database.profiles[1];
    }
    return {};
}

ApiPresetReport AnalyzeArchivedApiPresets(const ApiPresetDatabase& database, std::span<const ArchivedApiObservation> rows,
    std::uint64_t importedRows, ApiPresetProfile profile)
{
    if (rows.size() > importedRows || (rows.empty() && importedRows != 0)) {
        return {ApiPresetError::InvalidInput, importedRows, 0, {}};
    }
    return AnalyzePresetRows(database, rows, importedRows, profile, importedRows - rows.size());
}

ApiPresetReport AnalyzeVerifiedApiPresetPage(const ApiPresetDatabase& database, std::span<const ArchivedApiObservation> rows,
    std::uint64_t verifiedClueRows, ApiPresetProfile profile)
{
    return AnalyzePresetRows(database, rows, verifiedClueRows, profile, std::nullopt);
}

ApiPresetReport AnalyzeCommittedApiPresetBatch(const ApiPresetDatabase& database,
    std::span<const ks::winapi_monitor::ApiMonitorEventPacket> packets,
    std::uint64_t planRawSequence, std::uint64_t previousSourceSequence,
    std::span<const Evidence::ApiStackNamesPtr> stackNames) noexcept
{
    using Image = const Evidence::CapturedProcessImage*; // 只有原包时没有映像资料。
    return AnalyzeCommittedPackets(database, packets, planRawSequence, previousSourceSequence, stackNames,
        [](std::size_t) { return std::pair<Image, Image>{nullptr, nullptr}; });
}

ApiPresetReport AnalyzeCommittedApiPresetBatch(const ApiPresetDatabase& database,
    std::span<const Evidence::ArchivedApiMonitorClue> rows,
    std::uint64_t planRawSequence, std::uint64_t previousSourceSequence) noexcept
{
    const auto packets = rows | std::views::transform(&Evidence::ArchivedApiMonitorClue::packet);
    const auto names = rows | std::views::transform(&Evidence::ArchivedApiMonitorClue::stackNames);
    using Image = const Evidence::CapturedProcessImage*; // 借用同一行已采映像。
    return AnalyzeCommittedPackets(database, packets, planRawSequence, previousSourceSequence, names,
        [&](const std::size_t index) {
            const auto& row = rows[index]; // 与原包同一位置的已核验行。
            return std::pair<Image, Image>{row.processImage ? &*row.processImage : nullptr,
                row.targetProcessImage ? &*row.targetProcessImage : nullptr};
        });
}

} // namespace Ksword::BehaviorAnalysis::Rules
