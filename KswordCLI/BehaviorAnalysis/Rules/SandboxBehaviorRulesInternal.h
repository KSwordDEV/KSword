#pragma once

#include "SandboxBehaviorRules.h"
#include "BoundedRegex.h"

#include <optional>

namespace Ksword::BehaviorAnalysis::Rules::sandbox_behavior_detail {

// 平铺原声明，不生成表达式树；group间AND、同组字段any/all及字段内any/all分别保留。
enum class Operation { EventType, Contains, Equals, Regex, Number, Exists, ProcessName, Unsupported };
enum class Target { Data, EventType, Path, CommandLine, ProcessNames };

struct NumericRange {
    std::optional<double> min, max;
    bool exclusiveMin = false, exclusiveMax = false;
};

struct Pattern {
    std::string original; // 保存原模式用于诊断，绝不把支持子集改写回原JSON。
    std::optional<PreparedRegex> program; // 忽略ASCII大小写的程序，输入用RegexInput转换；不支持时保留空值和诊断。
    std::optional<SandboxRuleDiagnostic> diagnostic;
};

struct Clause {
    std::string field;
    std::vector<std::string> values;
    std::vector<Pattern> patterns;
    std::vector<NumericRange> ranges;
    bool valid = true; // 类型/范围错误不能以空列表的“只检查存在”语义通过。
};

struct Group {
    std::string name;
    Operation operation = Operation::Unsupported;
    Target target = Target::Data;
    bool allFields = false, allValues = false, negate = false;
    std::vector<Clause> clauses;
};

struct Plan {
    Evidence::JsonValue original;
    SandboxRuleIdentity identity;
    std::optional<Group> eventTypes; // 独立早期门槛，不受原JSON属性顺序或其它不支持条件影响。
    std::vector<Group> groups;
    std::vector<SandboxRuleDiagnostic> diagnostics;
    bool includeNonBehavior = false;
    bool valid = true;
};

inline Truth And(Truth left, Truth right) noexcept
{
    if (left == Truth::False || right == Truth::False) return Truth::False;
    return left == Truth::True && right == Truth::True ? Truth::True : Truth::Unknown;
}

inline Truth Or(Truth left, Truth right) noexcept
{
    if (left == Truth::True || right == Truth::True) return Truth::True;
    return left == Truth::False && right == Truth::False ? Truth::False : Truth::Unknown;
}

inline Truth Not(Truth value) noexcept
{
    return value == Truth::Unknown ? value : value == Truth::True ? Truth::False : Truth::True;
}

// 字节与尝试均消耗调用方预算；失败清零，不允许size_t相加溢出或负预算继续。
inline bool Spend(std::size_t& remaining, std::size_t amount = 1) noexcept
{
    if (amount > remaining) { remaining = 0; return false; }
    remaining -= amount;
    return true;
}

[[nodiscard]] bool EqualAscii(std::string_view left, std::string_view right) noexcept;
[[nodiscard]] bool ParseNumber(std::string_view value, double& number) noexcept;
[[nodiscard]] Truth CompareText(std::string_view value, std::string_view expected,
    Operation operation, std::size_t& remaining);
[[nodiscard]] Pattern PreparePattern(std::string pattern, std::string_view condition);
// 把UTF-8文本转成正则引擎的输入：ASCII保持原样，其它字符按字母、数字、空白、其它换成替代符号，
// 路径里的中文等字符因此不影响匹配。不是有效UTF-8，或含有替代符号表达不了的零宽连接符、开尔文符号、长s时返回空。
[[nodiscard]] std::optional<std::string> RegexInput(std::string_view value);

} // namespace Ksword::BehaviorAnalysis::Rules::sandbox_behavior_detail
