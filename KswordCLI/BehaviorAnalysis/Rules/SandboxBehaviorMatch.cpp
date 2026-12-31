#include "SandboxBehaviorRulesInternal.h"

#include <algorithm>
#include <array>
#include <utility>

namespace Ksword::BehaviorAnalysis::Rules {
namespace {
using namespace sandbox_behavior_detail;

constexpr std::size_t maxBasis = 256, maxDiagnostics = 256;

// .NET String.Trim采用的Unicode空白；UTF-8视图只裁剪边界，原值仍用于basis。
std::string_view Trim(std::string_view value)
{
    constexpr std::array<std::string_view, 20> unicodeSpaces{
        "\xC2\x85", "\xC2\xA0", "\xE1\x9A\x80", "\xE2\x80\x80", "\xE2\x80\x81",
        "\xE2\x80\x82", "\xE2\x80\x83", "\xE2\x80\x84", "\xE2\x80\x85", "\xE2\x80\x86",
        "\xE2\x80\x87", "\xE2\x80\x88", "\xE2\x80\x89", "\xE2\x80\x8A", "\xE2\x80\xA8",
        "\xE2\x80\xA9", "\xE2\x80\xAF", "\xE2\x81\x9F", "\xE3\x80\x80", " "};
    const auto asciiSpace = [](unsigned char ch) { return ch == ' ' || (ch >= '\t' && ch <= '\r'); };
    for (;;)
    {
        if (value.empty()) break;
        if (asciiSpace(static_cast<unsigned char>(value.front()))) { value.remove_prefix(1); continue; }
        const auto found = std::find_if(unicodeSpaces.begin(), unicodeSpaces.end(), [&](auto space) { return value.starts_with(space); });
        if (found == unicodeSpaces.end()) break;
        value.remove_prefix(found->size());
    }
    for (;;)
    {
        if (value.empty()) break;
        if (asciiSpace(static_cast<unsigned char>(value.back()))) { value.remove_suffix(1); continue; }
        const auto found = std::find_if(unicodeSpaces.begin(), unicodeSpaces.end(), [&](auto space) { return value.ends_with(space); });
        if (found == unicodeSpaces.end()) break;
        value.remove_suffix(found->size());
    }
    return value;
}

std::string_view ProcessBaseName(std::string_view value)
{
    value = Trim(value);
    const auto slash = value.find_last_of("\\/");
    if (slash != std::string_view::npos) value.remove_prefix(slash + 1);
    return value;
}

std::string_view TrimExe(std::string_view value)
{
    if (value.size() >= 4 && EqualAscii(value.substr(value.size() - 4), ".exe")) value.remove_suffix(4);
    return value;
}

SandboxRuleField TopField(const SandboxRuleEvent& event, Target target)
{
    switch (target)
    {
    case Target::EventType: return {"eventType", event.eventType, event.eventTypeQuality};
    case Target::Path: return {"path", event.path, event.pathQuality};
    case Target::CommandLine: return {"commandLine", event.commandLine, event.commandLineQuality};
    case Target::ProcessNames: return {"processName", event.processName, event.processNameQuality};
    default: return {};
    }
}

} // namespace

// 与公开规则类友元一致，允许读取不可变Plan；每次调用独占预算及结果，不跨事件持有状态。
struct SandboxRuleEvaluator {
    const SandboxRuleEvent& event;
    SandboxRuleMatch output;
    std::size_t remaining = 0, initial = 0;
    bool budgetReported = false, basisReported = false;

    SandboxRuleEvaluator(const SandboxBehaviorRulePtr& rule, const SandboxRuleEvent& input, std::size_t limit)
        : event(input), remaining((std::min)(limit, MaxPredicateWork)), initial(remaining)
    {
        output.rule = rule;
    }

    void Diagnose(std::string code, std::string_view condition, std::string detail)
    {
        if (output.diagnostics.size() >= maxDiagnostics) return;
        if (std::any_of(output.diagnostics.begin(), output.diagnostics.end(), [&](const auto& previous) {
            return previous.code == code && previous.condition == condition && previous.detail == detail;
        })) return;
        output.diagnostics.push_back({std::move(code), std::string(condition), std::move(detail), 0});
    }

    bool Work(std::size_t amount, std::string_view condition)
    {
        if (Spend(remaining, amount)) return true;
        ReportBudget(condition);
        return false;
    }

    void ReportBudget(std::string_view condition)
    {
        if (!budgetReported)
        {
            Diagnose("budget", condition, "Single-event predicate work budget exhausted");
            budgetReported = true;
        }
    }

    SandboxRuleMatch Finish()
    {
        output.workUsed = initial - remaining;
        return std::move(output);
    }

    void Basis(std::string_view condition, const SandboxRuleField& field, Truth truth)
    {
        if (output.basis.size() < maxBasis)
            output.basis.push_back({std::string(condition), std::string(field.name), field.value, field.quality, truth});
        else if (!basisReported)
        {
            Diagnose("basis-limit", "evidenceFields", "Basis item limit reached; remaining fields were not copied");
            basisReported = true;
        }
    }

    SandboxRuleField Checked(SandboxRuleField field, std::string_view condition)
    {
        if (field.value.size() > MaxValueBytes)
        {
            Diagnose("field-limit", condition, "Field exceeds supported value byte limit: " + std::string(field.name));
            field.quality = Quality::Unsupported;
        }
        return field;
    }

    std::optional<SandboxRuleField> Direct(std::string_view name, std::string_view condition)
    {
        std::optional<SandboxRuleField> result;
        for (const auto& field : event.fields)
        {
            if (!Work(field.name.size() + 1, condition)) return SandboxRuleField{name, {}, Quality::NotCollected};
            if (!EqualAscii(field.name, name)) continue;
            if (result)
            {
                Diagnose("ambiguous-field", condition, "Duplicate case-insensitive event field: " + std::string(name));
                return SandboxRuleField{name, {}, Quality::Unsupported};
            }
            result = Checked(field, condition);
        }
        return result;
    }

    SandboxRuleField Resolve(std::string_view name, std::string_view condition)
    {
        if (auto field = Direct(name, condition)) return *field; // 任何真实Data质量均遮蔽低优先级别名。
        const auto normalized = name.size() >= 5 && EqualAscii(name.substr(0, 5), "data.") ? name.substr(5) : name;
        if (normalized != name)
            if (auto field = Direct(normalized, condition)) return *field;
        SandboxRuleField field{name, {}, Quality::NotCollected};
        if (EqualAscii(normalized, "eventType")) field = TopField(event, Target::EventType);
        else if (EqualAscii(normalized, "path")) field = TopField(event, Target::Path);
        else if (EqualAscii(normalized, "commandLine")) field = TopField(event, Target::CommandLine);
        else if (EqualAscii(normalized, "processName")) field = TopField(event, Target::ProcessNames);
        else if (EqualAscii(normalized, "source")) field = {"source", event.source, event.sourceQuality};
        // processId/parentProcessId由上游以真实field提供；没有值时不生成0或猜测当前进程。
        field.name = name;
        if (field.quality == Quality::Known && field.value.empty()) field.quality = Quality::Null;
        return Checked(field, condition); // 原顶部alias的空文本不算存在；Data空文本仍是已存在的值。
    }

    Truth Presence(const SandboxRuleField& field, std::string_view condition)
    {
        if (field.quality == Quality::Known) return Truth::True;
        if (field.quality == Quality::Null) return Truth::False;
        Diagnose("unknown-field", condition, "Field is missing or not completely known: " + std::string(field.name));
        return Truth::Unknown;
    }

    Truth Text(const SandboxRuleField& field, const Clause& clause, const Group& group)
    {
        const auto presence = Presence(field, group.name);
        if (presence != Truth::True) return presence;
        if (group.operation == Operation::Exists) return Truth::True;
        if (group.operation == Operation::Number) return Number(field.value, clause, group.name);
        if (group.operation == Operation::Regex) return Regex(field.value, clause, group.name);
        if (clause.values.empty()) return Truth::True; // 原字典[]只要求该键实际存在，含已知空串。
        Truth result = group.allValues ? Truth::True : Truth::False;
        for (const auto& expected : clause.values)
        {
            const auto compared = CompareText(field.value, expected, group.operation, remaining);
            if (compared == Truth::Unknown)
            {
                if (!remaining) ReportBudget(group.name);
                else Diagnose("unsupported-text", group.name, "Invalid UTF-8 or text exceeds comparison bounds");
            }
            result = group.allValues ? And(result, compared) : Or(result, compared);
            if ((group.allValues && result == Truth::False) || (!group.allValues && result == Truth::True)) break;
        }
        return result;
    }

    Truth Number(std::string_view value, const Clause& clause, std::string_view condition)
    {
        if (!Work(value.size() + 1, condition)) return Truth::Unknown;
        double number = 0;
        if (!ParseNumber(value, number)) return Truth::False; // 完整已知的非数值字段是确定不匹配。
        if (clause.ranges.empty()) return Truth::True; // 原[]数值组仍要求输入可解析为有限double。
        for (const auto& range : clause.ranges)
        {
            if (!Work(1, condition)) return Truth::Unknown;
            if (range.min && !(range.exclusiveMin ? number > *range.min : number >= *range.min)) continue;
            if (range.max && !(range.exclusiveMax ? number < *range.max : number <= *range.max)) continue;
            return Truth::True;
        }
        return Truth::False;
    }

    Truth Regex(std::string_view value, const Clause& clause, std::string_view condition)
    {
        if (clause.patterns.empty()) return Truth::True; // DataRegex[field]=[]只检查存在。
        if (value.empty()) return Truth::False; // 原MatchesAnyRegex不在空text上执行，即便模式可匹配空串。
        if (!Work(value.size() + 1, condition)) return Truth::Unknown;
        std::string folded;
        folded.reserve(value.size());
        for (const unsigned char ch : value)
        {
            if (ch >= 128)
            {
                Diagnose("unsupported-regex-input", condition, "BoundedRegex cannot preserve Unicode IgnoreCase semantics for non-ASCII input");
                return Truth::Unknown;
            }
            folded.push_back(static_cast<char>(ch >= 'A' && ch <= 'Z' ? ch + ('a' - 'A') : ch));
        }
        Truth result = Truth::False;
        for (const auto& pattern : clause.patterns)
        {
            if (!Work(1, condition)) return Truth::Unknown;
            if (!pattern.program) { result = Or(result, Truth::Unknown); continue; }
            const auto matched = MatchRegex(*pattern.program, folded, remaining);
            if (matched == RegexMatchResult::Matched) return Truth::True;
            if (matched == RegexMatchResult::NotMatched) continue;
            if (matched == RegexMatchResult::Budget) ReportBudget(condition);
            else Diagnose("unsupported-regex-input", condition, "BoundedRegex cannot decide this input/program: " + pattern.original);
            result = Or(result, Truth::Unknown);
        }
        return result;
    }

    Truth Process(const Clause& clause, const Group& group)
    {
        Truth result = event.processNamesComplete ? Truth::False : Truth::Unknown;
        const auto inspect = [&](SandboxRuleField field) {
            field = Checked(field, group.name);
            Truth matched = Truth::False;
            if (field.quality != Quality::Null)
            {
                if (field.quality != Quality::Known) matched = Presence(field, group.name);
                else if (!Work(field.value.size() + 1, group.name)) matched = Truth::Unknown;
                else
                {
                    const auto name = ProcessBaseName(field.value);
                    if (!name.empty())
                        for (const auto& value : clause.values)
                        {
                            if (!Work(value.size() + 1, group.name)) { matched = Or(matched, Truth::Unknown); break; }
                            const auto expected = ProcessBaseName(value);
                            const auto full = CompareText(name, expected, Operation::Equals, remaining);
                            const auto shortName = full == Truth::True ? full : CompareText(TrimExe(name), TrimExe(expected), Operation::Equals, remaining);
                            matched = Or(matched, Or(full, shortName));
                            if (!remaining && matched != Truth::True) ReportBudget(group.name);
                            else if (matched == Truth::Unknown)
                                Diagnose("unsupported-text", group.name, "Process name is not valid bounded UTF-8");
                            if (matched == Truth::True) break;
                        }
                }
            }
            Basis(group.name, field, sandbox_behavior_detail::Not(matched)); // 排除取反使用三值函数，与AST的Not节点类型区分。
            result = Or(result, matched);
        };
        inspect(TopField(event, Target::ProcessNames));
        if (result == Truth::True) return result;
        for (const auto name : {"processName", "imageName", "toolhelpImageName", "name"})
        {
            if (auto field = Direct(name, group.name)) inspect(*field); // 明确不使用fileName。
            if (!remaining || result == Truth::True) return !remaining && result != Truth::True ? Truth::Unknown : result;
        }
        for (const auto& field : event.processNames)
        {
            if (!Work(field.name.size() + 1, group.name)) return Truth::Unknown;
            inspect(field);
            if (result == Truth::True) return result;
        }
        if (result == Truth::Unknown && !event.processNamesComplete)
            Diagnose("incomplete-process-names", group.name, "No excluded process matched, but the attributed name set is incomplete");
        return result;
    }

    Truth Evaluate(const Group& group)
    {
        if (!Work(1, group.name)) return Truth::Unknown;
        if (group.operation == Operation::Unsupported) return Truth::Unknown;
        Truth result = group.allFields ? Truth::True : Truth::False;
        std::size_t processed = 0;
        for (const auto& clause : group.clauses)
        {
            Truth matched = Truth::Unknown;
            if (!clause.valid) Diagnose("invalid-condition", group.name, "Malformed original clause cannot be evaluated");
            else if (group.target == Target::ProcessNames) matched = Process(clause, group);
            else
            {
                const auto field = group.target == Target::Data ? Resolve(clause.field, group.name)
                    : Checked(TopField(event, group.target), group.name);
                matched = Text(field, clause, group);
                Basis(group.name, field, group.negate ? sandbox_behavior_detail::Not(matched) : matched);
            }
            result = group.allFields ? And(result, matched) : Or(result, matched);
            ++processed;
            if ((group.allFields && result == Truth::False) || (!group.allFields && result == Truth::True)) break;
            if (!remaining) break;
        }
        // 未遍历的all/any分支可能改变结论；预算不足不能借当前局部False/True冒充完整结果。
        if (processed < group.clauses.size() && !remaining &&
            ((group.allFields && result != Truth::False) || (!group.allFields && result != Truth::True))) result = Truth::Unknown;
        return group.negate ? sandbox_behavior_detail::Not(result) : result;
    }

    Truth EventTypeGate(const sandbox_behavior_detail::Plan& plan)
    {
        if (!plan.eventTypes) return Truth::True;
        const auto& clause = plan.eventTypes->clauses.front();
        if (!clause.valid) return Truth::Unknown;
        if (event.eventTypeQuality == Quality::Null) return Truth::False;
        if (event.eventTypeQuality != Quality::Known || event.eventType.size() > MaxValueBytes) return Truth::Unknown;
        Truth result = Truth::False;
        std::size_t processed = 0;
        for (const auto& candidate : clause.values)
        {
            result = sandbox_behavior_detail::Or(result,
                sandbox_behavior_detail::CompareText(event.eventType, candidate,
                    sandbox_behavior_detail::Operation::EventType, remaining));
            ++processed;
            if (result == Truth::True || !remaining) break;
        }
        if (result != Truth::True && processed < clause.values.size()) result = Truth::Unknown;
        return result; // 此路径无basis、诊断或规则元数据复制；False可用于高频ETW筛选。
    }

    SandboxRuleMatch Run()
    {
        if (!output.rule || !output.rule->plan_)
        {
            Diagnose("invalid-rule", "rule", "Missing prepared rule");
            return Finish();
        }
        const auto& plan = *output.rule->plan_;
        if (!Work(1, "rule")) return Finish();
        const auto typeGate = EventTypeGate(plan);
        if (typeGate == Truth::False)
        {
            output.truth = Truth::False;
            return Finish(); // 已知类型不符，连其它规则准备诊断都不拷贝。
        }
        if (!plan.includeNonBehavior && event.eligibleQuality == Quality::Known && !event.eligible)
        {
            output.truth = Truth::False;
            return Finish();
        }
        output.diagnostics.assign(plan.diagnostics.begin(), plan.diagnostics.end());
        if (plan.eventTypes)
        {
            Basis("eventTypes", TopField(event, Target::EventType), typeGate);
            if (typeGate == Truth::Unknown)
            {
                if (!remaining) ReportBudget("eventTypes");
                else Diagnose("unknown-event-type", "eventTypes", "Event type is not completely known or the original type group is invalid");
            }
        }
        if (event.fields.size() > MaxEventFields || event.processNames.size() > MaxEventFields ||
            std::any_of(event.fields.begin(), event.fields.end(), [](const auto& field) { return field.name.size() > MaxKeyBytes; }) ||
            std::any_of(event.processNames.begin(), event.processNames.end(), [](const auto& field) { return field.name.size() > MaxKeyBytes; }))
        {
            Diagnose("event-limit", "event", "Event field/name collection exceeds supported limits");
            return Finish();
        }
        Truth result = And(plan.valid ? Truth::True : Truth::Unknown, typeGate);
        if (!plan.includeNonBehavior)
        {
            const auto eligible = event.eligibleQuality == Quality::Known ? (event.eligible ? Truth::True : Truth::False) : Truth::Unknown;
            result = And(result, eligible);
            Basis("eligible", {"eligible", {}, event.eligibleQuality}, eligible);
            if (eligible == Truth::Unknown)
                Diagnose("unknown-eligibility", "eligible", "Upstream behavior/noise eligibility was not completely established");
        }
        std::size_t processed = 0;
        for (const auto& group : plan.groups)
        {
            if (result == Truth::False) break; // 确定False无需读取剩余字段；下一条规则照常匹配。
            result = And(result, Evaluate(group));
            ++processed;
            if (!remaining)
            {
                if (result != Truth::False && processed < plan.groups.size()) result = Truth::Unknown;
                break;
            }
        }
        output.truth = result;
        if (result != Truth::False)
            for (const auto& name : plan.identity.evidenceFields)
            {
                if (!Work(1, "evidenceFields") || output.basis.size() >= maxBasis) break;
                const auto field = Resolve(name, "evidenceFields");
                Basis("evidenceFields", field, field.quality == Quality::Known ? Truth::True :
                    field.quality == Quality::Null ? Truth::False : Truth::Unknown);
            }
        return Finish();
    }
};

SandboxRuleMatch MatchSandboxBehaviorRule(const SandboxBehaviorRulePtr& rule,
    const SandboxRuleEvent& event, std::size_t workLimit)
{
    return SandboxRuleEvaluator(rule, event, workLimit).Run();
}

void StreamSandboxBehaviorRules(std::span<const SandboxBehaviorRulePtr> rules, const SandboxRuleEvent& event,
    const std::function<void(SandboxRuleMatch&&)>& consume, std::size_t totalWorkLimit, std::size_t perRuleWorkLimit)
{
    for (const auto& rule : rules)
    {
        // 每条规则至少消耗一个全局单位，空条件也不能在总预算耗尽后被标为True。
        if (!sandbox_behavior_detail::Spend(totalWorkLimit))
        {
            SandboxRuleMatch result;
            result.rule = rule;
            result.diagnostics.push_back({"budget", "rules", "Total rule traversal budget exhausted", 0});
            consume(std::move(result));
            continue;
        }
        auto result = MatchSandboxBehaviorRule(rule, event, (std::min)(perRuleWorkLimit, totalWorkLimit));
        totalWorkLimit -= result.workUsed;
        consume(std::move(result)); // 当前结果立即消费，只保持单条basis/诊断存活，不建立全规则数组。
    }
}

std::vector<SandboxRuleMatch> MatchSandboxBehaviorRules(std::span<const SandboxBehaviorRulePtr> rules,
    const SandboxRuleEvent& event, std::size_t totalWorkLimit, std::size_t perRuleWorkLimit)
{
    std::vector<SandboxRuleMatch> results; // 仅兼容调用者显式请求列表时分配，逐条移动而非复制basis。
    results.reserve(rules.size());
    StreamSandboxBehaviorRules(rules, event, [&results](SandboxRuleMatch&& result) {
        results.push_back(std::move(result));
    }, totalWorkLimit, perRuleWorkLimit);
    return results;
}

} // namespace Ksword::BehaviorAnalysis::Rules
