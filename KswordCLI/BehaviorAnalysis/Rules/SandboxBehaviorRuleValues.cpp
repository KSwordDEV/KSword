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
#include <vector>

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
    // 来源规则按忽略大小写匹配，开头的(?i)没有额外含义；诊断仍使用原模式与原偏移。
    constexpr std::string_view option = "(?i)"; // 行内选项。
    const std::size_t skipped = result.original.starts_with(option) ? option.size() : 0; // 跳过的字节数。
    const auto compiled = CompileRegex(std::string_view(result.original).substr(skipped), true);
    if (compiled.ok())
    {
        result.program = compiled.program;
        return result;
    }
    std::string reason;
    switch (compiled.error)
    {
    case RegexCompileError::PatternTooLong: reason = "Pattern exceeds " + std::to_string(MaxRegexPatternBytes) + " ASCII bytes"; break;
    case RegexCompileError::InvalidPattern: reason = "Invalid regex syntax"; break;
    case RegexCompileError::UnsupportedPattern: reason = "Unsupported regex syntax or non-ASCII pattern"; break;
    case RegexCompileError::StateLimit: reason = "Regex state limit exceeded"; break;
    default: reason = "Regex could not be prepared"; break;
    }
    result.diagnostic = SandboxRuleDiagnostic{"unsupported-regex", std::string(condition), std::move(reason) + ": " + result.original, compiled.byteOffset + skipped};
    return result;
}

std::optional<std::string> RegexInput(std::string_view value)
{
    if (Ascii(value)) return std::string(value);
    const auto wide = Wide(value); // 逐个UTF-16单元判断，与.NET对代理对的处理一致。
    if (!wide) return std::nullopt;
    std::vector<WORD> types(wide->size()), marks(wide->size()); // 每个单元的字符类别与附加符号类别。
    if (!::GetStringTypeW(CT_CTYPE1, wide->data(), static_cast<int>(wide->size()), types.data()) ||
        !::GetStringTypeW(CT_CTYPE3, wide->data(), static_cast<int>(wide->size()), marks.data())) return std::nullopt;
    constexpr std::wstring_view connectors = L"\x203F\x2040\x2054\xFE33\xFE34\xFE4D\xFE4E\xFE4F\xFF3F"; // 非ASCII连接标点，.NET把它们算作\w。
    std::string out; // 输出。
    out.reserve(wide->size());
    for (std::size_t index = 0; index < wide->size(); ++index)
    {
        const auto character = (*wide)[index]; // 当前单元。
        const auto type = types[index];        // 它的类别。
        // 零宽连接符只影响\b而不属于\w；开尔文符号与长s不区分大小写时等同于k与s。替代符号都表达不了，整段按未知处理。
        // 土耳其语的İ是否等同于i取决于区域设置，这里按普通字母处理，含它的路径仍可匹配。
        if (character == 0x200C || character == 0x200D || character == 0x212A || character == 0x017F) return std::nullopt;
        const bool word = (type & C1_ALPHA) != 0 || (marks[index] & C3_NONSPACING) != 0 || connectors.find(character) != connectors.npos; // 字母、非间距附加符号与连接标点。
        const auto symbol = type & C1_DIGIT ? RegexSymbol::Digit : word ? RegexSymbol::Letter
            : type & C1_SPACE ? RegexSymbol::Space : RegexSymbol::Other; // 非ASCII字符的替代符号。
        out.push_back(static_cast<char>(character < 128 ? static_cast<unsigned char>(character) : static_cast<unsigned char>(symbol)));
    }
    return out;
}

} // namespace Ksword::BehaviorAnalysis::Rules::sandbox_behavior_detail
