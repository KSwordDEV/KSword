#include "SandboxBehaviorRulesInternal.h"

#include <algorithm>
#include <array>
#include <utility>

namespace Ksword::BehaviorAnalysis::Rules {
namespace {
using namespace sandbox_behavior_detail;
using Evidence::JsonType;
using Evidence::JsonValue;

struct GroupSpec {
    std::string_view name;
    Operation operation;
    Target target;
    bool dictionary = false, allFields = false, allValues = false, negate = false;
};

// 对应原Matches的全部声明条件；分组关系与条件名绑定，不依赖规则ID或当前采集器产出。
constexpr std::array specs{
    GroupSpec{"eventTypes", Operation::EventType, Target::EventType},
    GroupSpec{"containsPath", Operation::Contains, Target::Path},
    GroupSpec{"allContainsPath", Operation::Contains, Target::Path, false, false, true},
    GroupSpec{"pathRegex", Operation::Regex, Target::Path},
    GroupSpec{"containsCommandLine", Operation::Contains, Target::CommandLine},
    GroupSpec{"allContainsCommandLine", Operation::Contains, Target::CommandLine, false, false, true},
    GroupSpec{"commandLineRegex", Operation::Regex, Target::CommandLine},
    GroupSpec{"dataKeys", Operation::Exists, Target::Data},
    GroupSpec{"allDataKeys", Operation::Exists, Target::Data, false, true},
    GroupSpec{"absentDataKeys", Operation::Exists, Target::Data, false, false, false, true},
    GroupSpec{"dataEquals", Operation::Equals, Target::Data, true},
    GroupSpec{"allDataEquals", Operation::Equals, Target::Data, true, true},
    GroupSpec{"dataContains", Operation::Contains, Target::Data, true},
    GroupSpec{"allDataContains", Operation::Contains, Target::Data, true, true},
    GroupSpec{"dataContainsAll", Operation::Contains, Target::Data, true, true, true},
    GroupSpec{"dataRegex", Operation::Regex, Target::Data, true},
    GroupSpec{"allDataRegex", Operation::Regex, Target::Data, true, true},
    GroupSpec{"dataNumericRanges", Operation::Number, Target::Data, true},
    GroupSpec{"allDataNumericRanges", Operation::Number, Target::Data, true, true},
    GroupSpec{"excludeProcessNames", Operation::ProcessName, Target::ProcessNames, false, false, false, true},
    GroupSpec{"excludePathContains", Operation::Contains, Target::Path, false, false, false, true},
    GroupSpec{"excludeCommandLineContains", Operation::Contains, Target::CommandLine, false, false, false, true},
    GroupSpec{"excludeDataEquals", Operation::Equals, Target::Data, true, false, false, true},
    GroupSpec{"excludeDataContains", Operation::Contains, Target::Data, true, false, false, true}
};

constexpr std::size_t maxDeclarationItems = 4096;
constexpr std::size_t maxDeclarationBytes = 1024 * 1024;

class Preparer final {
public:
    explicit Preparer(Plan& plan) : plan_(plan) {}

    void Read(const JsonValue& original)
    {
        const auto* object = original.asObject();
        if (!object) { Error("invalid-rule", "rule", "Expected original rule object"); return; }
        if (object->size() > maxDeclarationItems)
        { Error("declaration-limit", "rule", "Too many rule properties"); return; }
        std::vector<std::string_view> names;
        for (const auto& [name, value] : *object)
        {
            if (!Charge(name.size(), name)) break;
            if (std::any_of(names.begin(), names.end(), [&](auto prior) { return EqualAscii(prior, name); }))
            { Error("duplicate-property", name, "Duplicate case-insensitive rule property"); continue; }
            names.push_back(name);
            const auto spec = std::find_if(specs.begin(), specs.end(), [&](const auto& item) { return EqualAscii(name, item.name); });
            if (spec != specs.end()) { ReadGroup(*spec, value); continue; }
            auto& identity = plan_.identity;
            if (EqualAscii(name, "id")) ReadText(value, identity.id, name);
            else if (EqualAscii(name, "title")) ReadText(value, identity.title, name);
            else if (EqualAscii(name, "titleZh")) ReadText(value, identity.titleZh, name, true);
            else if (EqualAscii(name, "summary")) ReadText(value, identity.summary, name);
            else if (EqualAscii(name, "summaryZh")) ReadText(value, identity.summaryZh, name, true);
            else if (EqualAscii(name, "severity")) ReadText(value, identity.severity, name);
            else if (EqualAscii(name, "confidence")) ReadText(value, identity.confidence, name);
            else if (EqualAscii(name, "mitreTechniqueId")) ReadText(value, identity.mitreTechniqueId, name, true);
            else if (EqualAscii(name, "mitreTechniqueName")) ReadText(value, identity.mitreTechniqueName, name, true);
            else if (EqualAscii(name, "tags")) ReadTexts(value, identity.tags, name);
            else if (EqualAscii(name, "evidenceFields")) ReadTexts(value, identity.evidenceFields, name);
            else if (EqualAscii(name, "includeNonBehaviorEvidence"))
            {
                if (!value.tryGetBool(plan_.includeNonBehavior)) Error("invalid-property", name, "Expected boolean");
            }
            else
            {
                // 聚合/序列/窗口等额外声明不能静默丢弃，仍允许其它已知条件给出明确False。
                plan_.groups.push_back(Group{name, Operation::Unsupported, Target::Data, false, false, false, {}});
                Error("unsupported-condition", name, "Condition is not part of single-event Matches; aggregation and cross-event state are unsupported", false);
            }
        }
        if (identityMissing()) Error("invalid-rule-identity", "id/title", "Original id and title are required");
        if (plan_.identity.severity.empty()) plan_.identity.severity = "info";
        if (plan_.identity.confidence.empty()) plan_.identity.confidence = "medium";
        for (const auto& tag : plan_.identity.tags)
        {
            if (EqualAscii(tag, "virustotal") || EqualAscii(tag, "enrichment") ||
                (EqualAscii(tag, "reputation") && (EqualAscii(plan_.identity.severity, "info") || EqualAscii(plan_.identity.severity, "low"))))
                plan_.includeNonBehavior = true; // 原RuleIncludesNonBehaviorEvidence，非新标签白名单。
        }
    }

private:
    Plan& plan_;
    std::size_t items_ = 0, bytes_ = 0;

    bool identityMissing() const { return plan_.identity.id.empty() || plan_.identity.title.empty(); }

    void Error(std::string code, std::string_view condition, std::string detail, bool invalid = true)
    {
        if (plan_.diagnostics.size() < 128)
            plan_.diagnostics.push_back({std::move(code), std::string(condition), std::move(detail), 0});
        if (invalid) plan_.valid = false;
    }

    bool Charge(std::size_t bytes, std::string_view condition)
    {
        if (++items_ > maxDeclarationItems || bytes > maxDeclarationBytes - bytes_)
        { Error("declaration-limit", condition, "Rule declaration exceeds item/byte budget"); return false; }
        bytes_ += bytes;
        return true;
    }

    bool ReadText(const JsonValue& value, std::string& text, std::string_view condition, bool nullable = false)
    {
        if (nullable && value.isNull()) return true;
        if (!value.tryGetString(text) || text.size() > MaxValueBytes)
        { Error("invalid-property", condition, "Expected bounded string"); return false; }
        return Charge(text.size(), condition);
    }

    bool ReadTexts(const JsonValue& value, std::vector<std::string>& texts, std::string_view condition)
    {
        const auto* array = value.asArray();
        if (!array || array->size() > maxDeclarationItems)
        { Error("invalid-property", condition, "Expected bounded string array"); return false; }
        for (const auto& item : *array)
        {
            std::string text;
            if (!ReadText(item, text, condition)) return false;
            texts.push_back(std::move(text));
        }
        return true;
    }

    bool Bound(const JsonValue& value, double& number, std::string_view condition)
    {
        std::string decimalToken; // 原JSON小数保留number身份和原token，仅在范围判断时按原double语义读取。
        if (value.tryGetDecimalToken(decimalToken))
        {
            return decimalToken.size() <= MaxValueBytes && Charge(decimalToken.size(), condition) &&
                ParseNumber(decimalToken, number);
        }
        if (value.type() == JsonType::UInt)
        {
            std::uint64_t raw = 0;
            if (!value.tryGetU64(raw)) return false;
            number = static_cast<double>(raw);
            return true;
        }
        if (value.type() == JsonType::Int)
        {
            std::int64_t raw = 0;
            if (!value.tryGetI64(raw)) return false;
            number = static_cast<double>(raw);
            return true;
        }
        // 兼容已有String数值输入；原profile的小数通过上面的Decimal分支读取，不转成字符串节点。
        std::string text;
        return ReadText(value, text, condition) && ParseNumber(text, number);
    }

    bool ReadRanges(const JsonValue& value, Clause& clause, std::string_view condition)
    {
        const auto* ranges = value.asArray();
        if (!ranges || ranges->size() > maxDeclarationItems)
        { Error("invalid-range", condition, "Expected bounded numeric range array"); return false; }
        for (const auto& item : *ranges)
        {
            if (!Charge(0, condition)) return false;
            const auto* object = item.asObject();
            if (!object || object->size() > 4)
            { Error("invalid-range", condition, "Expected min/max/exclusiveMin/exclusiveMax range object"); return false; }
            NumericRange range;
            std::vector<std::string_view> names;
            for (const auto& [key, member] : *object)
            {
                if (std::any_of(names.begin(), names.end(), [&](auto prior) { return EqualAscii(prior, key); }))
                { Error("invalid-range", condition, "Duplicate range property"); return false; }
                names.push_back(key);
                if (EqualAscii(key, "min") || EqualAscii(key, "max"))
                {
                    if (member.isNull()) continue;
                    double number = 0;
                    if (!Bound(member, number, condition)) { Error("invalid-range", condition, "Nonfinite or invalid numeric bound"); return false; }
                    (EqualAscii(key, "min") ? range.min : range.max) = number;
                }
                else if (EqualAscii(key, "exclusiveMin"))
                {
                    if (!member.tryGetBool(range.exclusiveMin)) { Error("invalid-range", condition, "Expected exclusiveMin boolean"); return false; }
                }
                else if (EqualAscii(key, "exclusiveMax"))
                {
                    if (!member.tryGetBool(range.exclusiveMax)) { Error("invalid-range", condition, "Expected exclusiveMax boolean"); return false; }
                }
                else { Error("unsupported-range", condition, "Unknown numeric range property: " + key); return false; }
            }
            clause.ranges.push_back(range); // min>max本来恒假，不擅自交换或修正。
        }
        return true;
    }

    void PreparePatterns(Clause& clause, std::string_view condition)
    {
        for (const auto& value : clause.values)
        {
            auto pattern = PreparePattern(value, condition);
            if (pattern.diagnostic)
            {
                plan_.valid = false; // 单规则保留Unknown，不能以另一条模式命中掩盖不支持的原模式。
                if (plan_.diagnostics.size() < 128) plan_.diagnostics.push_back(*pattern.diagnostic);
            }
            clause.patterns.push_back(std::move(pattern));
        }
        clause.values.clear(); // 同一模式不再额外保留一份普通字符串目录。
    }

    void ReadGroup(const GroupSpec& spec, const JsonValue& value)
    {
        Group group{std::string(spec.name), spec.operation, spec.target, spec.allFields, spec.allValues, spec.negate, {}};
        if (spec.dictionary)
        {
            const auto* object = value.asObject();
            if (!object || object->size() > maxDeclarationItems)
            { Error("invalid-condition", spec.name, "Expected bounded predicate dictionary"); return; }
            for (const auto& [field, entry] : *object)
            {
                if (!Charge(field.size(), spec.name)) break;
                Clause clause;
                clause.field = field;
                if (field.size() > MaxKeyBytes || std::any_of(group.clauses.begin(), group.clauses.end(),
                    [&](const auto& prior) { return EqualAscii(prior.field, field); }))
                { Error("invalid-field", spec.name, "Oversized or duplicate case-insensitive field: " + field); clause.valid = false; }
                const auto condition = group.name + "." + field;
                clause.valid = (spec.operation == Operation::Number ? ReadRanges(entry, clause, condition)
                    : ReadTexts(entry, clause.values, condition)) && clause.valid;
                if (clause.valid && spec.operation == Operation::Regex) PreparePatterns(clause, condition);
                group.clauses.push_back(std::move(clause));
            }
        }
        else
        {
            Clause clause;
            clause.valid = ReadTexts(value, clause.values, spec.name);
            if (spec.operation == Operation::Exists)
            {
                for (auto& field : clause.values)
                {
                    if (field.size() > MaxKeyBytes) Error("invalid-field", spec.name, "Oversized field name");
                    Clause exists;
                    exists.field = std::move(field);
                    exists.valid = clause.valid && exists.field.size() <= MaxKeyBytes;
                    group.clauses.push_back(std::move(exists));
                }
            }
            else if (!clause.values.empty() || !clause.valid)
            {
                if (spec.operation == Operation::Regex) PreparePatterns(clause, spec.name);
                group.clauses.push_back(std::move(clause));
            }
        }
        if (!group.clauses.empty())
        {
            if (spec.target == Target::EventType) plan_.eventTypes = std::move(group);
            else plan_.groups.push_back(std::move(group)); // 原空组不限制事件。
        }
    }
};

} // namespace

SandboxBehaviorRule::SandboxBehaviorRule(std::shared_ptr<const sandbox_behavior_detail::Plan> plan) : plan_(std::move(plan)) {}

const SandboxRuleIdentity& SandboxBehaviorRule::identity() const noexcept { return plan_->identity; }
const Evidence::JsonValue& SandboxBehaviorRule::originalRule() const noexcept { return plan_->original; }
std::span<const SandboxRuleDiagnostic> SandboxBehaviorRule::diagnostics() const noexcept { return plan_->diagnostics; }
std::span<const std::string> SandboxBehaviorRule::eventTypes() const noexcept
{
    if (!plan_->eventTypes || plan_->eventTypes->clauses.empty() || !plan_->eventTypes->clauses.front().valid) return {};
    return plan_->eventTypes->clauses.front().values;
}

SandboxBehaviorRulePtr PrepareSandboxBehaviorRule(const Evidence::JsonValue& originalRule)
{
    auto plan = std::make_shared<sandbox_behavior_detail::Plan>();
    plan->original = originalRule; // JsonValue对象/数组共享只读存储，不序列化重排原规则。
    Preparer(*plan).Read(originalRule);
    return std::make_shared<const SandboxBehaviorRule>(std::move(plan));
}

} // namespace Ksword::BehaviorAnalysis::Rules
