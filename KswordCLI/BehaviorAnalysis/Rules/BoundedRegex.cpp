#include "BoundedRegex.h"

#include <array>
#include <cstdint>
#include <utility>
#include <vector>

namespace Ksword::BehaviorAnalysis::Rules {
namespace bounded_regex_detail {

using StateIndex = std::uint16_t; // 512个状态使用固定小索引，不保存裸指令指针。
constexpr StateIndex NoState = UINT16_MAX; // 编译期尚未回填的出边，成功程序不会遍历此值。

struct CharacterSet {
    std::array<std::uint64_t, 2> bits{}; // 精确覆盖ASCII的128个字符，否定类也不包含非ASCII。

    // 输入已经核对的ASCII字节，将其加入集合；没有分配或隐含字符折叠。
    void Add(unsigned char value) noexcept
    {
        bits[value / 64] |= std::uint64_t{1} << (value % 64);
    }
    // 输入ASCII字节，输出集合成员资格；匹配端在调用前已核对全输入。
    bool Contains(unsigned char value) const noexcept
    {
        return (bits[value / 64] & (std::uint64_t{1} << (value % 64))) != 0;
    }
    // 原位合并另一个字符集合，供字符类的多个原子共用一个消费状态。
    void Merge(const CharacterSet& other) noexcept
    {
        bits[0] |= other.bits[0];
        bits[1] |= other.bits[1];
    }
    // 只反转128个ASCII位，负类不会悄悄支持Unicode输入。
    void Invert() noexcept
    {
        bits[0] = ~bits[0];
        bits[1] = ~bits[1];
    }
};

enum class Op { Consume, Jump, Split, Begin, End, Accept };
struct Instruction {
    Op op = Op::Jump; // 消费字符或沿epsilon出边进入后继状态。
    CharacterSet characters;
    StateIndex first = NoState;
    StateIndex second = NoState; // 只有Split拥有第二条出边。
};

struct Program {
    std::vector<Instruction> states; // 编译完成后通过shared_ptr<const Program>发布。
    StateIndex start = NoState;
};

struct Failure {
    RegexCompileError error; // 编译器内部直接退出，不重试或改变模式语义。
    std::size_t offset;
};

struct Patch {
    StateIndex state; // 需要回填的状态及出边编号。
    bool second = false;
};
struct Fragment {
    StateIndex start = NoState;
    std::vector<Patch> exits; // Thompson片段的悬空出边，只在准备阶段使用。
};
struct ClassUnit {
    CharacterSet characters;
    std::optional<unsigned char> single; // 只有单字符才可作为范围端点，\d等集合不能充当端点。
};

// 输入ASCII模式，递归下降只处理模式结构；状态严格封顶，匹配端不使用这套递归。
class Compiler final {
public:
    explicit Compiler(std::string_view pattern) : pattern_(pattern)
    {
        program_.states.reserve(MaxRegexStates);
    }

    Program Compile()
    {
        auto expression = Expression(); // 一个模式只解析一次，不进行尝试分支或回退。
        if (position_ != pattern_.size())
        {
            Fail(RegexCompileError::InvalidPattern, position_);
        }
        const auto accept = Emit(Op::Accept, position_);
        Connect(expression.exits, accept);
        program_.start = expression.start;
        return std::move(program_);
    }

private:
    std::string_view pattern_; // 只借用CompileRegex调用期间的输入，不进入成品程序。
    std::size_t position_ = 0;
    Program program_;

    [[noreturn]] static void Fail(RegexCompileError error, std::size_t offset)
    {
        throw Failure{error, offset}; // 将准确错误及原始偏移交给唯一编译入口。
    }

    // 追加一个状态并返回稳定索引；上限包括接受状态，不允许溢出后发布部分程序。
    StateIndex Emit(Op op, std::size_t offset, const CharacterSet& characters = {})
    {
        if (program_.states.size() >= MaxRegexStates)
        {
            Fail(RegexCompileError::StateLimit, offset);
        }
        const auto index = static_cast<StateIndex>(program_.states.size());
        program_.states.push_back({op, characters});
        return index;
    }

    // 输入片段悬空边及后继索引，原位回填指令出边，不改变片段起点。
    void Connect(const std::vector<Patch>& exits, StateIndex destination)
    {
        for (const auto& exit : exits)
        {
            auto& state = program_.states[exit.state]; // 每条悬空边只由所属片段回填一次。
            (exit.second ? state.second : state.first) = destination;
        }
    }

    // 为单出边操作生成片段，保留原模式偏移用于状态额度错误。
    Fragment Single(Op op, std::size_t offset, const CharacterSet& characters = {})
    {
        const auto state = Emit(op, offset, characters);
        return {state, {{state, false}}};
    }

    // alternation按原顺序形成Split，后续状态集同时推进各分支，不做回溯选择。
    Fragment Expression()
    {
        auto result = Sequence();
        while (position_ < pattern_.size() && pattern_[position_] == '|')
        {
            const auto offset = position_++;
            auto right = Sequence();
            const auto split = Emit(Op::Split, offset);
            program_.states[split].first = result.start;
            program_.states[split].second = right.start;
            result.exits.insert(result.exits.end(), right.exits.begin(), right.exits.end());
            result.start = split;
        }
        return result;
    }

    // 从当前位置读到分组结束/选择符/模式末尾，输出连接完成的顺序片段。
    Fragment Sequence()
    {
        std::optional<Fragment> result; // 空序列也合法，例如空模式、()或a|。
        while (position_ < pattern_.size() && pattern_[position_] != ')' && pattern_[position_] != '|')
        {
            auto next = Repeated();
            if (result)
            {
                Connect(result->exits, next.start);
                result->exits = std::move(next.exits);
            }
            else
            {
                result = std::move(next);
            }
        }
        return result ? std::move(*result) : Single(Op::Jump, position_);
    }

    // 仅识别子集的三个单字符量词，不接纳计数重复或扩展后缀。
    static bool Quantifier(char value) noexcept
    {
        return value == '*' || value == '+' || value == '?';
    }

    // 输入位置处的原子和至多一个量词，输出带epsilon循环/分支的片段。
    Fragment Repeated()
    {
        const auto atomOffset = position_; // 直接锚点不能带量词；分组按普通原子处理。
        auto atom = Atom();
        if (position_ == pattern_.size() || !Quantifier(pattern_[position_]))
        {
            return atom;
        }
        if (pattern_[atomOffset] == '^' || pattern_[atomOffset] == '$')
        {
            Fail(RegexCompileError::InvalidPattern, position_);
        }
        const auto offset = position_++;
        const char quantifier = pattern_[offset];
        if (position_ < pattern_.size() && Quantifier(pattern_[position_]))
        {
            Fail(RegexCompileError::UnsupportedPattern, position_); // 不将懒惰/占有或重复量词悄悄解释成另一模式。
        }
        const auto split = Emit(Op::Split, offset);
        program_.states[split].first = atom.start;
        if (quantifier == '?')
        {
            atom.exits.push_back({split, true});
            atom.start = split;
        }
        else
        {
            Connect(atom.exits, split);
            atom.exits = {{split, true}};
            if (quantifier == '*')
            {
                atom.start = split;
            }
        }
        return atom;
    }

    // 处理一个原子；未支持的扩展语法显式失败，不创建近似匹配状态。
    Fragment Atom()
    {
        const auto offset = position_++;
        const char value = pattern_[offset];
        switch (value)
        {
        case '(':
        {
            if (position_ < pattern_.size() && pattern_[position_] == '?')
            {
                Fail(RegexCompileError::UnsupportedPattern, position_);
            }
            auto group = Expression();
            if (position_ == pattern_.size() || pattern_[position_] != ')')
            {
                Fail(RegexCompileError::InvalidPattern, position_);
            }
            ++position_;
            return group;
        }
        case '[':
            return Single(Op::Consume, offset, Class());
        case '\\':
            return Single(Op::Consume, offset, Escape(offset).characters);
        case '.':
        {
            CharacterSet characters;
            characters.Invert();
            characters.bits['\n' / 64] &= ~(std::uint64_t{1} << ('\n' % 64));
            return Single(Op::Consume, offset, characters);
        }
        case '^':
            return Single(Op::Begin, offset);
        case '$':
            return Single(Op::End, offset);
        case '*':
        case '+':
        case '?':
        case ']':
            Fail(RegexCompileError::InvalidPattern, offset);
        case '{':
        case '}':
            Fail(RegexCompileError::UnsupportedPattern, offset); // 计数重复不属于本子集，字面花括号必须转义。
        default:
        {
            CharacterSet characters;
            characters.Add(static_cast<unsigned char>(value));
            return Single(Op::Consume, offset, characters);
        }
        }
    }

    // 读取反斜杠后的字符；输入位置已越过反斜杠，输出精确字符集合和可选单字符端点。
    ClassUnit Escape(std::size_t slashOffset)
    {
        if (position_ == pattern_.size())
        {
            Fail(RegexCompileError::InvalidPattern, slashOffset);
        }
        const auto offset = position_++;
        const char value = pattern_[offset];
        ClassUnit result;
        if (value == 'd' || value == 'D' || value == 'w' || value == 'W')
        {
            for (unsigned char digit = '0'; digit <= '9'; ++digit)
            {
                result.characters.Add(digit);
            }
            if (value == 'w' || value == 'W')
            {
                for (unsigned char letter = 'a'; letter <= 'z'; ++letter)
                {
                    result.characters.Add(letter);
                    result.characters.Add(static_cast<unsigned char>(letter - 'a' + 'A'));
                }
                result.characters.Add('_');
            }
        }
        else if (value == 's' || value == 'S')
        {
            for (const unsigned char space : std::array<unsigned char, 6>{{' ', '\t', '\n', '\r', '\f', '\v'}})
            {
                result.characters.Add(space);
            }
        }
        else
        {
            unsigned char literal = static_cast<unsigned char>(value); // 普通转义元字符或控制转义的真实ASCII值。
            switch (value)
            {
            case 't':
                literal = '\t';
                break;
            case 'r':
                literal = '\r';
                break;
            case 'n':
                literal = '\n';
                break;
            case 'f':
                literal = '\f';
                break;
            case 'v':
                literal = '\v';
                break;
            default:
                if (std::string_view{R"(\.^$|?*+()[]{}-)"}.find(value) == std::string_view::npos)
                {
                    Fail(RegexCompileError::UnsupportedPattern, slashOffset); // 包含数字回溯引用、\p、\b、\x等。
                }
            }
            result.characters.Add(literal);
            result.single = literal;
            return result;
        }
        if (value == 'D' || value == 'W' || value == 'S')
        {
            result.characters.Invert();
        }
        return result;
    }

    // 读取一个字符类原子；调用方保证位置未越界，反斜杠仍通过同一Escape实现。
    ClassUnit Unit()
    {
        const auto offset = position_++;
        if (pattern_[offset] == '\\')
        {
            return Escape(offset);
        }
        const auto value = static_cast<unsigned char>(pattern_[offset]);
        ClassUnit result;
        result.characters.Add(value);
        result.single = value;
        return result;
    }

    // 字符类内只把^开头和合法范围视为特殊语法；]位于首项时是字面量，-位于末项时也是字面量。
    CharacterSet Class()
    {
        const bool negate = position_ < pattern_.size() && pattern_[position_] == '^';
        if (negate)
        {
            ++position_;
        }
        CharacterSet characters;
        bool first = true;
        while (position_ < pattern_.size())
        {
            if (pattern_[position_] == ']' && !first)
            {
                ++position_;
                if (negate)
                {
                    characters.Invert();
                }
                return characters;
            }
            first = false;
            auto left = Unit();
            if (position_ + 1 < pattern_.size() && pattern_[position_] == '-' && pattern_[position_ + 1] != ']')
            {
                const auto offset = position_++;
                const auto right = Unit();
                if (!left.single || !right.single || *left.single > *right.single)
                {
                    Fail(RegexCompileError::InvalidPattern, offset);
                }
                for (unsigned value = *left.single; value <= *right.single; ++value)
                {
                    characters.Add(static_cast<unsigned char>(value));
                }
            }
            else
            {
                characters.Merge(left.characters);
            }
        }
        Fail(RegexCompileError::InvalidPattern, position_);
    }
};

// 一个单位代表一次受限原始操作；无法支付操作时将剩余额度归零，调用端可统一映射Unknown。
bool Spend(std::size_t& remaining, std::size_t amount = 1) noexcept
{
    if (remaining < amount)
    {
        remaining = 0;
        return false;
    }
    remaining -= amount;
    return true;
}

struct StateSet {
    std::array<StateIndex, MaxRegexStates> active{}; // 只保存消费/接受状态，epsilon状态只参与去重。
    std::array<bool, MaxRegexStates> seen{};
    std::size_t count = 0;

    // 输入真实程序状态数及剩余额度；先支付清理成本，再清除上一输入位置的去重标记。
    bool Clear(std::size_t stateCount, std::size_t& remaining) noexcept
    {
        if (!Spend(remaining, stateCount))
        {
            return false;
        }
        for (std::size_t index = 0; index < stateCount; ++index)
        {
            seen[index] = false;
        }
        count = 0;
        return true;
    }
};

// 将一个状态的epsilon闭包并入本位置的状态集；显式栈和入栈即去重保证循环分组也有限终止。
bool AddClosure(const Program& program, StateIndex start, std::size_t position, std::string_view input,
    StateSet& output, std::size_t& remaining) noexcept
{
    std::array<StateIndex, MaxRegexStates> pending; // 每状态最多入栈一次，容量与程序状态上限一致。
    std::size_t count = 0;
    const auto enqueue = [&](StateIndex index) {
        if (!Spend(remaining))
        {
            return false;
        }
        if (!output.seen[index])
        {
            output.seen[index] = true;
            pending[count++] = index;
        }
        return true;
    };
    if (!enqueue(start))
    {
        return false;
    }
    while (count)
    {
        if (!Spend(remaining))
        {
            return false;
        }
        const auto index = pending[--count];
        const auto& state = program.states[index];
        switch (state.op)
        {
        case Op::Jump:
            if (!enqueue(state.first))
            {
                return false;
            }
            break;
        case Op::Split:
            if (!enqueue(state.first) || !enqueue(state.second))
            {
                return false;
            }
            break;
        case Op::Begin:
            if (!position && !enqueue(state.first))
            {
                return false;
            }
            break;
        case Op::End:
            if ((position == input.size() || (input.size() - position == 1 && input[position] == '\n')) &&
                !enqueue(state.first))
            {
                return false;
            }
            break;
        case Op::Consume:
        case Op::Accept:
            output.active[output.count++] = index;
            break;
        }
    }
    return true;
}

} // namespace bounded_regex_detail

PreparedRegex::PreparedRegex(std::shared_ptr<const bounded_regex_detail::Program> program)
    : program_(std::move(program)) {}

std::size_t PreparedRegex::StateCount() const noexcept
{
    return program_ ? program_->states.size() : 0;
}

RegexCompileResult CompileRegex(std::string_view pattern)
{
    if (pattern.size() > MaxRegexPatternBytes)
    {
        return {{}, RegexCompileError::PatternTooLong, MaxRegexPatternBytes};
    }
    for (std::size_t index = 0; index < pattern.size(); ++index)
    {
        if (static_cast<unsigned char>(pattern[index]) >= 128)
        {
            return {{}, RegexCompileError::UnsupportedPattern, index};
        }
    }
    try
    {
        bounded_regex_detail::Compiler compiler(pattern);
        auto program = std::make_shared<const bounded_regex_detail::Program>(compiler.Compile());
        return {PreparedRegex(std::move(program)), RegexCompileError::None, 0};
    }
    catch (const bounded_regex_detail::Failure& failure)
    {
        return {{}, failure.error, failure.offset};
    }
}

RegexMatchResult MatchRegex(const PreparedRegex& prepared, std::string_view input,
    std::size_t& remainingWork) noexcept
{
    using namespace bounded_regex_detail;
    if (!prepared.program_)
    {
        return RegexMatchResult::InvalidProgram;
    }
    // 必须核对全输入；例如空模式遇到UTF-8名字也应UnsupportedInput，而不是提前返回Matched。
    for (const unsigned char value : input)
    {
        if (!Spend(remainingWork))
        {
            return RegexMatchResult::Budget;
        }
        if (value >= 128)
        {
            return RegexMatchResult::UnsupportedInput;
        }
    }
    const auto& program = *prepared.program_;
    std::array<StateSet, 2> sets; // 固定双缓冲，换位置只交换指针，不复制512项状态数组。
    StateSet* current = &sets[0];
    StateSet* next = &sets[1];
    if (!current->Clear(program.states.size(), remainingWork))
    {
        return RegexMatchResult::Budget;
    }
    std::size_t position = 0;
    for (;;)
    {
        // 每个输入位置加入一个新搜索起点，所有起点共享去重状态集，复杂度为O(输入长度×状态数)。
        if (!AddClosure(program, program.start, position, input, *current, remainingWork))
        {
            return RegexMatchResult::Budget;
        }
        for (std::size_t index = 0; index < current->count; ++index)
        {
            if (!Spend(remainingWork))
            {
                return RegexMatchResult::Budget;
            }
            if (program.states[current->active[index]].op == Op::Accept)
            {
                return RegexMatchResult::Matched;
            }
        }
        if (position == input.size())
        {
            return RegexMatchResult::NotMatched;
        }
        if (!next->Clear(program.states.size(), remainingWork))
        {
            return RegexMatchResult::Budget;
        }
        for (std::size_t index = 0; index < current->count; ++index)
        {
            if (!Spend(remainingWork))
            {
                return RegexMatchResult::Budget;
            }
            const auto& state = program.states[current->active[index]];
            if (state.characters.Contains(static_cast<unsigned char>(input[position])) &&
                !AddClosure(program, state.first, position + 1, input, *next, remainingWork))
            {
                return RegexMatchResult::Budget;
            }
        }
        ++position;
        std::swap(current, next);
    }
}

} // namespace Ksword::BehaviorAnalysis::Rules
