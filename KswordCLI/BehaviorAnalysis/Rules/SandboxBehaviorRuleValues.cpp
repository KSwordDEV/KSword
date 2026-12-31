#include "SandboxBehaviorRulesInternal.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <limits>

namespace Ksword::BehaviorAnalysis::Rules::sandbox_behavior_detail {
namespace {

unsigned char Lower(unsigned char value) noexcept
{
    return value >= 'A' && value <= 'Z' ? static_cast<unsigned char>(value + ('a' - 'A')) : value;
}

bool Space(unsigned char value) noexcept
{
    return value == ' ' || (value >= '\t' && value <= '\r');
}

// UTF-8只在非ASCII比较时转为Windows原生UTF-16，使用Ordinal而不是当前用户区域文化。
std::optional<std::wstring> Wide(std::string_view value)
{
    if (value.empty()) return std::wstring{};
    if (value.size() > MaxValueBytes) return std::nullopt;
    const auto bytes = static_cast<int>(value.size());
    const auto count = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), bytes, nullptr, 0);
    if (count <= 0) return std::nullopt;
    std::wstring result(static_cast<std::size_t>(count), L'\0');
    if (::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), bytes, result.data(), count) != count)
        return std::nullopt;
    return result;
}

bool Ascii(std::string_view value) noexcept
{
    return std::all_of(value.begin(), value.end(), [](unsigned char ch) { return ch < 128; });
}

// 输出ASCII字符类字面量；紧凑范围仅是等价编码，不裁剪、不删除原条件。
void ClassChar(std::string& result, unsigned char value)
{
    if (std::string_view{R"(\[]^-)"}.find(static_cast<char>(value)) != std::string_view::npos)
        result.push_back('\\');
    result.push_back(static_cast<char>(value));
}

std::string ClassText(const std::array<bool, 128>& members)
{
    if (std::none_of(members.begin(), members.end(), [](bool member) { return member; }))
    {
        std::string emptySet = "[^"; // ASCII全集取反表示空集合，不把[]误当字面右括号。
        emptySet.push_back('\0');
        emptySet.push_back('-');
        emptySet.push_back('\x7F');
        emptySet.push_back(']');
        return emptySet;
    }
    std::string result = "[";
    for (unsigned first = 0; first < members.size(); ++first)
    {
        if (!members[first]) continue;
        unsigned last = first;
        while (last + 1 < members.size() && members[last + 1]) ++last;
        ClassChar(result, static_cast<unsigned char>(first));
        if (last > first + 1)
        {
            result.push_back('-');
            ClassChar(result, static_cast<unsigned char>(last));
        }
        else if (last > first) ClassChar(result, static_cast<unsigned char>(last));
        first = last;
    }
    result.push_back(']');
    return result;
}

} // namespace

bool EqualAscii(std::string_view left, std::string_view right) noexcept
{
    return left.size() == right.size() && std::equal(left.begin(), left.end(), right.begin(),
        [](unsigned char a, unsigned char b) { return Lower(a) == Lower(b); });
}

bool ParseNumber(std::string_view value, double& number) noexcept
{
    while (!value.empty() && Space(static_cast<unsigned char>(value.front()))) value.remove_prefix(1);
    while (!value.empty() && Space(static_cast<unsigned char>(value.back()))) value.remove_suffix(1);
    if (value.empty()) return false;
    if (value.front() == '+')
    {
        value.remove_prefix(1); // from_chars不接受前导+，原Float允许，但不接受+-或++。
        if (value.empty() || value.front() == '+' || value.front() == '-') return false;
    }
    const auto parsed = std::from_chars(value.data(), value.data() + value.size(), number, std::chars_format::general);
    if (parsed.ptr != value.data() + value.size()) return false;
    if (parsed.ec == std::errc{}) return std::isfinite(number);
    if (parsed.ec != std::errc::result_out_of_range) return false;
    // .NET把极小有限数下溢到0；from_chars对同一输入报out_of_range，不能把它当非数值。
    const bool negative = value.front() == '-';
    if (negative) value.remove_prefix(1);
    const auto exponentAt = value.find_first_of("eE");
    const auto mantissa = value.substr(0, exponentAt);
    int exponent = 0;
    if (exponentAt != std::string_view::npos)
    {
        auto digits = value.substr(exponentAt + 1);
        const bool minus = digits.front() == '-';
        if (digits.front() == '-' || digits.front() == '+') digits.remove_prefix(1);
        for (const char digit : digits)
            exponent = (std::min)(1000000, exponent * 10 + digit - '0');
        if (minus) exponent = -exponent;
    }
    int beforePoint = 0, firstNonzero = -1, digitIndex = 0;
    bool afterPoint = false;
    for (const char digit : mantissa)
    {
        if (digit == '.') { afterPoint = true; continue; }
        if (!afterPoint) ++beforePoint;
        if (digit != '0' && firstNonzero < 0) firstNonzero = digitIndex;
        ++digitIndex;
    }
    if (firstNonzero >= 0 && exponent + beforePoint - firstNonzero - 1 >= 0) return false; // 溢出非有限数。
    number = negative ? -0.0 : 0.0;
    return true;
}

Truth CompareText(std::string_view value, std::string_view expected, Operation operation, std::size_t& remaining)
{
    if (value.size() > MaxValueBytes || expected.size() > MaxValueBytes) return Truth::Unknown;
    if (!Spend(remaining, value.size()) || !Spend(remaining, expected.size()) || !Spend(remaining)) return Truth::Unknown;
    const bool prefix = operation == Operation::EventType && expected.size() > 1 && expected.back() == '*';
    if (prefix) expected.remove_suffix(1); // 原EventType仅允许尾部*作为前缀；单独*不是任意匹配。
    if (Ascii(value) && Ascii(expected))
    {
        if (operation == Operation::Contains)
        {
            if (value.empty()) return Truth::False; // 原ContainsAny/All即使fragment为空也拒绝空text。
            for (std::size_t pos = 0; pos <= value.size(); ++pos)
            {
                if (expected.size() > value.size() - pos) break;
                if (!Spend(remaining, expected.size() + 1)) return Truth::Unknown;
                if (EqualAscii(value.substr(pos, expected.size()), expected)) return Truth::True;
            }
            return Truth::False;
        }
        const bool matched = prefix ? value.size() >= expected.size() && EqualAscii(value.substr(0, expected.size()), expected)
                                    : EqualAscii(value, expected);
        return matched ? Truth::True : Truth::False;
    }
    const auto wideValue = Wide(value), wideExpected = Wide(expected);
    if (!wideValue || !wideExpected) return Truth::Unknown;
    const auto equalAt = [&](std::size_t pos) {
        if (wideExpected->empty()) return true;
        return ::CompareStringOrdinal(wideValue->data() + pos, static_cast<int>(wideExpected->size()),
            wideExpected->data(), static_cast<int>(wideExpected->size()), TRUE) == CSTR_EQUAL;
    };
    if (operation == Operation::Contains)
    {
        if (wideValue->empty()) return Truth::False;
        for (std::size_t pos = 0; pos <= wideValue->size(); ++pos)
        {
            if (wideExpected->size() > wideValue->size() - pos) break;
            if (!Spend(remaining, wideExpected->size() + 1)) return Truth::Unknown;
            if (equalAt(pos)) return Truth::True;
        }
        return Truth::False;
    }
    const bool sizeMatches = prefix ? wideValue->size() >= wideExpected->size() : wideValue->size() == wideExpected->size();
    return sizeMatches && equalAt(0) ? Truth::True : Truth::False;
}

Pattern PreparePattern(std::string pattern, std::string_view condition)
{
    Pattern result;
    result.original = std::move(pattern);
    const auto fail = [&](std::string detail, std::size_t offset) {
        result.diagnostic = SandboxRuleDiagnostic{"unsupported-regex", std::string(condition),
            std::move(detail) + ": " + result.original, offset};
    };
    const auto original = CompileRegex(result.original); // 先拒绝原语法，绝不通过替换删掉lookaround等限制。
    if (!original.ok())
    {
        std::string reason;
        switch (original.error)
        {
        case RegexCompileError::PatternTooLong: reason = "Pattern exceeds 256 ASCII bytes"; break;
        case RegexCompileError::InvalidPattern: reason = "Invalid regex syntax"; break;
        case RegexCompileError::UnsupportedPattern: reason = "Unsupported regex syntax or non-ASCII pattern"; break;
        case RegexCompileError::StateLimit: reason = "Regex state limit exceeded"; break;
        default: reason = "Regex could not be prepared"; break;
        }
        fail(std::move(reason), original.byteOffset);
        return result;
    }
    std::string insensitive;
    for (std::size_t index = 0; index < result.original.size(); ++index)
    {
        const auto ch = static_cast<unsigned char>(result.original[index]);
        if (ch == '\\')
        {
            insensitive.append(result.original, index, 2); // 控制/集合转义不做字母大小写改写。
            ++index;
        }
        else if (ch == '[')
        {
            const auto start = index;
            ++index;
            const bool negate = result.original[index] == '^';
            if (negate) ++index;
            bool first = true;
            while (index < result.original.size())
            {
                if (result.original[index] == ']' && !first) break;
                first = false;
                if (result.original[index] == '\\') ++index;
                ++index;
            }
            const auto singleClass = CompileRegex(std::string_view(result.original).substr(start, index - start + 1));
            if (!singleClass.ok()) { fail("Character class cannot be prepared", start); return result; }
            std::array<bool, 128> members{};
            for (unsigned value = 0; value < members.size(); ++value)
            {
                const char input = static_cast<char>(value);
                std::size_t budget = MaxPredicateWork;
                const auto matched = MatchRegex(*singleClass.program, std::string_view(&input, 1), budget);
                if (matched != RegexMatchResult::Matched && matched != RegexMatchResult::NotMatched)
                { fail("Character class preparation exceeded bound", start); return result; }
                members[value] = matched == RegexMatchResult::Matched;
            }
            for (unsigned letter = 'A'; letter <= 'Z'; ++letter)
            {
                const auto lower = Lower(static_cast<unsigned char>(letter));
                const bool accepted = negate ? members[letter] && members[lower] : members[letter] || members[lower];
                members[letter] = false;
                members[lower] = accepted; // 输入同样折为ASCII小写；否定类先对排除集合做闭包再取反。
            }
            insensitive += ClassText(members);
        }
        else if (Lower(ch) >= 'a' && Lower(ch) <= 'z')
        {
            insensitive.push_back(static_cast<char>(Lower(ch)));
        }
        else insensitive.push_back(static_cast<char>(ch));
        if (insensitive.size() > MaxRegexPatternBytes)
        { fail("Equivalent ASCII IgnoreCase program exceeds bounded pattern size", index); return result; }
    }
    const auto prepared = CompileRegex(insensitive);
    if (!prepared.ok())
    {
        fail("Equivalent ASCII IgnoreCase program cannot be prepared", 0);
        return result;
    }
    result.program = prepared.program;
    return result;
}

} // namespace Ksword::BehaviorAnalysis::Rules::sandbox_behavior_detail
