#pragma once

#include <cstddef>
#include <memory>
#include <optional>
#include <string_view>

namespace Ksword::BehaviorAnalysis::Rules {

inline constexpr std::size_t MaxRegexPatternBytes = 1024; // 模式按原始字节限制，诊断偏移同样按字节计。
inline constexpr std::size_t MaxRegexStates = 2048; // 每个状态机的上限，包含消费、分支、断言和最终接受状态。

// 非ASCII输入的替代符号。调用端把每个非ASCII字符换成其中一个后再匹配，模式仍只含ASCII。
// UTF-8多字节字符的首字节都不小于0xC2，没有换过的原文不会被误当成这些符号。
enum class RegexSymbol : unsigned char {
    Letter = 0x80, // 字母等构成单词的字符，属于\w。
    Digit = 0x81,  // 数字字符，属于\w和\d。
    Space = 0x82,  // 空白字符，属于\s。
    Other = 0x83   // 其它字符。
};
inline constexpr std::size_t RegexAlphabetSize = 0x84; // ASCII加四个替代符号。

enum class RegexCompileError {
    None,
    PatternTooLong,
    InvalidPattern,
    UnsupportedPattern,
    StateLimit
};

enum class RegexMatchResult {
    Matched,
    NotMatched,
    UnsupportedInput,
    Budget,
    InvalidProgram // 默认构造或被移动后的空程序，不代表输入不匹配。
};

namespace bounded_regex_detail {
struct Program; // 私有指令定义只在.cpp中存在，不向AST或调用端泄漏编译器结构。
}

struct RegexCompileResult;

// CompileRegex成功后取得的不可变程序。副本共享只读存储，无全局缓存；可并行匹配。
class PreparedRegex final {
public:
    PreparedRegex() = default;
    [[nodiscard]] std::size_t StateCount() const noexcept; // 全部状态机的状态总数；空程序返回0，不访问模式或目标现场。

private:
    explicit PreparedRegex(std::shared_ptr<const bounded_regex_detail::Program> program);
    std::shared_ptr<const bounded_regex_detail::Program> program_; // 唯一程序所有权入口为成功编译。

    friend RegexCompileResult CompileRegex(std::string_view pattern, bool ignoreCase);
    friend RegexMatchResult MatchRegex(const PreparedRegex& program, std::string_view input,
        std::size_t& remainingWork) noexcept;
};

struct RegexCompileResult {
    std::optional<PreparedRegex> program; // 只有error=None时存在，失败不发布半成品。
    RegexCompileError error = RegexCompileError::None;
    std::size_t byteOffset = 0; // 第一个错误的原模式字节偏移；缺少结束符时可等于模式长度。

    [[nodiscard]] bool ok() const noexcept
    {
        return program.has_value();
    }
};

// 编译ASCII模式。支持：
// - 字面量、转义的标点、.、字符类/否定类/范围，\d \w \s及对应大写，\t \r \n \f \v；
// - 分组(...)与(?:...)、|、* + ? {n} {n,} {n,m}，以及它们的懒惰写法（只问是否匹配时与贪婪写法等价）；
// - ^ $ \b \B，单字符环视(?=x) (?!x) (?<=x) (?<!x)，x为一个字符、字符类或用|分开的几个，向前看时可含$；
// - 模式开头的并列条件：(?=.*甲)(?=.*乙)，或^后面的(?=...) (?!...)。
// 其它环视、回溯引用、占有量词、行内选项和非ASCII模式均显式报错，不悄悄改成别的含义。
// ignoreCase为真时忽略ASCII字母大小写；没有多行等其它隐含选项。
[[nodiscard]] RegexCompileResult CompileRegex(std::string_view pattern, bool ignoreCase = false);

// 在整个输入内搜索匹配；.不含LF，^只匹配起点，$匹配末尾或末尾LF之前。输入为ASCII与RegexSymbol。
// 先按预算检查整个输入；含其它字节时返回UnsupportedInput，不能因先遇到匹配而漏过后缀。
// 每次输入检查、闭包访问和字符状态尝试均扣减remainingWork；耗尽返回Budget。
// 匹配只用固定大小工作区，无递归、回溯、分配、全局缓存、线程或现场访问。
[[nodiscard]] RegexMatchResult MatchRegex(const PreparedRegex& program, std::string_view input,
    std::size_t& remainingWork) noexcept;

} // namespace Ksword::BehaviorAnalysis::Rules
