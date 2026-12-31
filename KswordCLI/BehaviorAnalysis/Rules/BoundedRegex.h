#pragma once

#include <cstddef>
#include <memory>
#include <optional>
#include <string_view>

namespace Ksword::BehaviorAnalysis::Rules {

inline constexpr std::size_t MaxRegexPatternBytes = 256; // 模式按原始字节限制，诊断偏移同样按字节计。
inline constexpr std::size_t MaxRegexStates = 512; // 包含消费、分支、锚点和最终接受状态。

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
    [[nodiscard]] std::size_t StateCount() const noexcept; // 空程序返回0，不访问模式或目标现场。

private:
    explicit PreparedRegex(std::shared_ptr<const bounded_regex_detail::Program> program);
    std::shared_ptr<const bounded_regex_detail::Program> program_; // 唯一程序所有权入口为成功编译。

    friend RegexCompileResult CompileRegex(std::string_view pattern);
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

// 编译ASCII子集：字面量、.、^/$、普通分组/|、字符类/否定类/范围、*+?、转义元字符，
// 以及\d/\w/\s、对应大写否定类和\t/\r/\n/\f/\v。其它转义、扩展分组、计数重复、
// 懒惰/占有量词和非ASCII模式均显式报错；没有忽略大小写或多行等隐含选项。
[[nodiscard]] RegexCompileResult CompileRegex(std::string_view pattern);

// 在整个ASCII输入内搜索匹配；.不含LF，^只匹配起点，$匹配末尾或末尾LF之前。
// 先按预算检查整个输入；非ASCII返回UnsupportedInput，不能因先遇到匹配而漏过后缀。
// 每次输入检查、状态清理、闭包访问和字符状态尝试均扣减remainingWork；耗尽返回Budget。
// 匹配只用固定大小工作区，无递归、回溯、分配、全局缓存、线程或现场访问。
[[nodiscard]] RegexMatchResult MatchRegex(const PreparedRegex& program, std::string_view input,
    std::size_t& remainingWork) noexcept;

} // namespace Ksword::BehaviorAnalysis::Rules
