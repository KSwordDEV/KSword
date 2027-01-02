#include "BoundedRegex.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <utility>
#include <vector>

namespace Ksword::BehaviorAnalysis::Rules {
namespace bounded_regex_detail {

using StateIndex = std::uint16_t; // 状态上限远小于65535，使用固定小索引，不保存裸指令指针。
constexpr StateIndex NoState = UINT16_MAX; // 编译期尚未回填的出边，成功程序不会遍历此值。

struct CharacterSet {
    std::array<std::uint64_t, 3> bits{}; // ASCII的128个字符，后面4位是非ASCII替代符号。

    // 输入已经核对的字符或替代符号，将其加入集合；没有分配或隐含字符折叠。
    void Add(unsigned char value) noexcept
    {
        bits[value / 64] |= std::uint64_t{1} << (value % 64);
    }
    // 加入一个替代符号。
    void Add(RegexSymbol symbol) noexcept
    {
        Add(static_cast<unsigned char>(symbol));
    }
    // 输出集合成员资格；匹配端在调用前已核对全输入。
    bool Contains(unsigned char value) const noexcept
    {
        return (bits[value / 64] & (std::uint64_t{1} << (value % 64))) != 0;
    }
    // 原位合并另一个字符集合，供字符类的多个原子共用一个消费状态。
    void Merge(const CharacterSet& other) noexcept
    {
        for (std::size_t index = 0; index < bits.size(); ++index)
        {
            bits[index] |= other.bits[index];
        }
    }
    // 取反：ASCII与四个替代符号都参与，[^\\]这类否定类因此能匹配中文字符。
    void Invert() noexcept
    {
        bits[0] = ~bits[0];
        bits[1] = ~bits[1];
        bits[2] = ~bits[2] & ((std::uint64_t{1} << (RegexAlphabetSize - 128)) - 1);
    }
    // 大小写任意一种在集合里时，两种都加入。
    void FoldCase() noexcept
    {
        for (unsigned char lower = 'a'; lower <= 'z'; ++lower)
        {
            const auto upper = static_cast<unsigned char>(lower - 'a' + 'A'); // 对应的大写字母。
            if (Contains(lower) || Contains(upper))
            {
                Add(lower);
                Add(upper);
            }
        }
    }
};

// WordCharacters：\w的集合，也用来判断\b。
CharacterSet WordCharacters() noexcept
{
    CharacterSet out; // 输出。
    for (unsigned char value = 0; value < 128; ++value)
    {
        if ((value >= '0' && value <= '9') || (value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z') || value == '_')
        {
            out.Add(value);
        }
    }
    out.Add(RegexSymbol::Letter);
    out.Add(RegexSymbol::Digit);
    return out;
}

// Op：消费一个字符；沿空边跳转或分叉；起点、终点、单词边界与单字符环视断言；接受。
enum class Op { Consume, Jump, Split, Begin, End, Boundary, Look, Accept };
struct Instruction {
    Op op = Op::Jump;
    CharacterSet characters;     // Consume与Look使用的集合。
    StateIndex first = NoState;
    StateIndex second = NoState; // 只有Split拥有第二条出边。
    bool negate = false;         // Boundary：\B；Look：否定环视。
    bool behind = false;         // Look：检查前一个字符，否则检查后一个字符。
    bool edge = false;           // Look：位于输入末尾时也算满足（环视里写了$）。
};

// Machine：一个状态机。
struct Machine {
    std::vector<Instruction> states;
    StateIndex start = NoState;
};

// Condition：模式开头的一个环视条件，从候选起点开始匹配。
struct Condition {
    Machine machine;
    bool negate = false; // 否定条件：不匹配才满足。
};

struct Program {
    Machine main;                      // 主体；有开头条件时从同一个候选起点开始匹配，否则在任意位置搜索。
    std::vector<Condition> conditions; // 开头的并列条件，全部满足才算匹配。
    bool fromStart = false;            // 有开头条件且写了^：候选起点只有输入开头，否则是每一行的开头。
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

// Count：一个量词允许的次数；most为空表示不设上限。
struct Count {
    std::size_t least = 0;
    std::optional<std::size_t> most;
};

// 输入ASCII模式，递归下降只处理模式结构；状态严格封顶，匹配端不使用这套递归。
class Compiler final {
public:
    Compiler(std::string_view pattern, bool ignoreCase) : pattern_(pattern), ignoreCase_(ignoreCase) {}

    Program Compile()
    {
        Program program; // 输出。
        LeadingConditions(program);
        const bool conditional = !program.conditions.empty(); // 是否有开头条件。
        if (conditional && !program.fromStart && position_ != pattern_.size() && !Remaining().starts_with(".*"))
        {
            // 候选起点只取行首。主体不以.*开头时，从行中间开始的匹配会被漏掉，不能当作支持。
            Fail(RegexCompileError::UnsupportedPattern, position_);
        }
        program.main = Build(conditional);
        if (position_ != pattern_.size())
        {
            // 开头条件后面出现顶层|时，条件只属于第一个分支，这里不支持这种写法。
            Fail(conditional && pattern_[position_] == '|' ? RegexCompileError::UnsupportedPattern : RegexCompileError::InvalidPattern, position_);
        }
        return program;
    }

private:
    std::string_view pattern_; // 只借用CompileRegex调用期间的输入，不进入成品程序。
    bool ignoreCase_ = false;  // 是否忽略ASCII字母大小写。
    std::size_t position_ = 0;
    Machine machine_;          // 正在生成的状态机。

    [[noreturn]] static void Fail(RegexCompileError error, std::size_t offset)
    {
        throw Failure{error, offset}; // 将准确错误及原始偏移交给唯一编译入口。
    }

    // Remaining：还没有读的模式。
    std::string_view Remaining() const noexcept
    {
        return pattern_.substr(position_);
    }

    // Build：把从当前位置开始的表达式编译成一个状态机；sequenceOnly为真时遇到顶层|停下。
    Machine Build(bool sequenceOnly = false)
    {
        machine_ = {};
        machine_.states.reserve(64);
        auto expression = sequenceOnly ? Sequence() : Expression(); // 一个表达式只解析一次，不进行尝试分支或回退。
        const auto accept = Emit(Op::Accept, position_);
        Connect(expression.exits, accept);
        machine_.start = expression.start;
        return std::move(machine_);
    }

    // LeadingConditions：读取模式开头的并列环视。没有这种写法时不移动位置，交给普通解析处理。
    void LeadingConditions(Program& program)
    {
        const bool caret = pattern_.starts_with("^(?=") || pattern_.starts_with("^(?!"); // 固定从输入开头判断。
        if (!caret && !pattern_.starts_with("(?=.*"))
        {
            return;
        }
        program.fromStart = caret;
        position_ = caret ? 1 : 0;
        while (Remaining().starts_with("(?=") || Remaining().starts_with("(?!"))
        {
            const auto offset = position_; // 本条件的位置。
            Condition condition;
            condition.negate = pattern_[position_ + 2] == '!';
            position_ += 3;
            // 没有^时搜索可以从任意位置开始；只有以.*开头的肯定条件，从行首开始才与从行中任意位置开始等价。
            if (!caret && (condition.negate || !Remaining().starts_with(".*")))
            {
                Fail(RegexCompileError::UnsupportedPattern, offset);
            }
            condition.machine = Build(!caret);
            if (!caret && position_ < pattern_.size() && pattern_[position_] == '|')
            {
                Fail(RegexCompileError::UnsupportedPattern, offset); // 后面的分支不一定以.*开头，只从行首判断会漏掉匹配。
            }
            if (position_ == pattern_.size() || pattern_[position_] != ')')
            {
                Fail(RegexCompileError::InvalidPattern, position_);
            }
            ++position_;
            if (position_ < pattern_.size() && StartsQuantifier(pattern_[position_]))
            {
                Fail(RegexCompileError::InvalidPattern, position_);
            }
            program.conditions.push_back(std::move(condition));
        }
    }

    // 追加一个状态并返回稳定索引；上限包括接受状态，不允许溢出后发布部分程序。
    StateIndex Emit(Op op, std::size_t offset, const CharacterSet& characters = {})
    {
        if (machine_.states.size() >= MaxRegexStates)
        {
            Fail(RegexCompileError::StateLimit, offset);
        }
        const auto index = static_cast<StateIndex>(machine_.states.size());
        machine_.states.push_back({op, characters});
        return index;
    }

    // 输入片段悬空边及后继索引，原位回填指令出边，不改变片段起点。
    void Connect(const std::vector<Patch>& exits, StateIndex destination)
    {
        for (const auto& exit : exits)
        {
            auto& state = machine_.states[exit.state]; // 每条悬空边只由所属片段回填一次。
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
            machine_.states[split].first = result.start;
            machine_.states[split].second = right.start;
            result.exits.insert(result.exits.end(), right.exits.begin(), right.exits.end());
            result.start = split;
        }
        return result;
    }

    // Append：把next接在result后面；result为空时直接采用next。
    void Append(std::optional<Fragment>& result, Fragment next)
    {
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

    // 从当前位置读到分组结束/选择符/模式末尾，输出连接完成的顺序片段。
    Fragment Sequence()
    {
        std::optional<Fragment> result; // 空序列也合法，例如空模式、()或a|。
        while (position_ < pattern_.size() && pattern_[position_] != ')' && pattern_[position_] != '|')
        {
            Append(result, Repeated());
        }
        return result ? std::move(*result) : Single(Op::Jump, position_);
    }

    // StartsQuantifier：字符是否为量词开头。
    static bool StartsQuantifier(char value) noexcept
    {
        return value == '*' || value == '+' || value == '?' || value == '{';
    }

    // ReadNumber：读取量词里的十进制数；没有数字时返回空，过大的数按超过状态上限处理。
    std::optional<std::size_t> ReadNumber()
    {
        std::optional<std::size_t> out; // 输出。
        while (position_ < pattern_.size() && pattern_[position_] >= '0' && pattern_[position_] <= '9')
        {
            out = out.value_or(0) * 10 + static_cast<std::size_t>(pattern_[position_] - '0');
            if (*out > MaxRegexStates)
            {
                Fail(RegexCompileError::StateLimit, position_);
            }
            ++position_;
        }
        return out;
    }

    // ReadQuantifier：读取当前位置的量词及可选的懒惰标记；没有量词时返回空。
    // 懒惰与贪婪只影响取到哪一段文本，不影响是否匹配，这里按同一含义处理。
    std::optional<Count> ReadQuantifier()
    {
        if (position_ == pattern_.size() || !StartsQuantifier(pattern_[position_]))
        {
            return std::nullopt;
        }
        const auto offset = position_; // 量词位置。
        Count count;                   // 输出。
        switch (pattern_[position_++])
        {
        case '*':
            break;
        case '+':
            count.least = 1;
            break;
        case '?':
            count.most = 1;
            break;
        default:
        {
            const auto least = ReadNumber(); // {n}、{n,}或{n,m}；其它写法在.NET里是普通字符，这里要求转义。
            if (!least)
            {
                Fail(RegexCompileError::UnsupportedPattern, offset);
            }
            count.least = *least;
            count.most = *least;
            if (position_ < pattern_.size() && pattern_[position_] == ',')
            {
                ++position_;
                count.most = ReadNumber();
            }
            if (position_ == pattern_.size() || pattern_[position_] != '}')
            {
                Fail(RegexCompileError::UnsupportedPattern, offset);
            }
            ++position_;
            if (count.most && *count.most < count.least)
            {
                Fail(RegexCompileError::InvalidPattern, offset);
            }
        }
        }
        if (position_ < pattern_.size() && pattern_[position_] == '?')
        {
            ++position_;
        }
        if (position_ < pattern_.size() && StartsQuantifier(pattern_[position_]))
        {
            Fail(RegexCompileError::UnsupportedPattern, position_); // 占有量词或重复量词不悄悄解释成另一模式。
        }
        return count;
    }

    // Optional：片段可以跳过。
    Fragment Optional(Fragment atom, std::size_t offset)
    {
        const auto split = Emit(Op::Split, offset);
        machine_.states[split].first = atom.start;
        atom.exits.push_back({split, true});
        atom.start = split;
        return atom;
    }

    // Loop：片段重复；atLeastOnce为真时至少一次，否则可以一次都没有。
    Fragment Loop(Fragment atom, std::size_t offset, bool atLeastOnce)
    {
        const auto split = Emit(Op::Split, offset);
        machine_.states[split].first = atom.start;
        Connect(atom.exits, split);
        return {atLeastOnce ? atom.start : split, {{split, true}}};
    }

    // 输入位置处的原子和至多一个量词，输出带epsilon循环/分支的片段。
    Fragment Repeated()
    {
        const auto atomOffset = position_;
        bool assertion = false; // 锚点、边界与环视不消费字符，不能带量词；分组按普通原子处理。
        auto atom = Atom(assertion);
        const auto quantifierOffset = position_; // 量词位置。
        const auto count = ReadQuantifier();
        if (!count)
        {
            return atom;
        }
        if (assertion)
        {
            Fail(RegexCompileError::InvalidPattern, quantifierOffset);
        }
        if (!count->most && count->least <= 1)
        {
            return Loop(std::move(atom), quantifierOffset, count->least == 1);
        }
        if (count->most == std::size_t{1} && count->least == 0)
        {
            return Optional(std::move(atom), quantifierOffset);
        }
        const auto end = position_; // 量词后面的位置。
        auto repeated = Expand(std::move(atom), atomOffset, quantifierOffset, *count);
        position_ = end;
        return repeated;
    }

    // Expand：把次数重复展开成多份原子。每一份都从原模式重新解析，状态互不共用，总数受同一上限约束。
    Fragment Expand(Fragment atom, std::size_t atomOffset, std::size_t offset, const Count& count)
    {
        if (count.most == std::size_t{0})
        {
            return Single(Op::Jump, offset); // {0}只匹配空串。
        }
        bool first = true; // 第一份已经解析好，直接使用。
        const auto copy = [&]
        {
            if (std::exchange(first, false))
            {
                return std::move(atom);
            }
            position_ = atomOffset;
            bool assertion = false; // 前面已经确认不是断言。
            return Atom(assertion);
        };
        std::optional<Fragment> result; // 依次接好的各份。
        for (std::size_t index = 0; index < count.least; ++index)
        {
            Append(result, copy());
        }
        if (!count.most)
        {
            Append(result, Loop(copy(), offset, false));
            return std::move(*result);
        }
        std::vector<Patch> skipped; // 提前结束的出边，最后一并接到后续状态。
        for (std::size_t index = count.least; index < *count.most; ++index)
        {
            auto next = copy();
            const auto split = Emit(Op::Split, offset);
            machine_.states[split].first = next.start;
            next.start = split;
            skipped.push_back({split, true});
            Append(result, std::move(next));
        }
        result->exits.insert(result->exits.end(), skipped.begin(), skipped.end());
        return std::move(*result);
    }

    // Folded：需要忽略大小写时把集合里的字母补齐两种写法。
    CharacterSet Folded(CharacterSet characters) const noexcept
    {
        if (ignoreCase_)
        {
            characters.FoldCase();
        }
        return characters;
    }

    // AnyCharacter：.的集合，不含LF。
    static CharacterSet AnyCharacter() noexcept
    {
        CharacterSet characters;
        characters.Add('\n');
        characters.Invert();
        return characters;
    }

    // Group：读取分组内容与右括号；调用时已经越过左括号和?:。
    Fragment Group()
    {
        auto group = Expression();
        if (position_ == pattern_.size() || pattern_[position_] != ')')
        {
            Fail(RegexCompileError::InvalidPattern, position_);
        }
        ++position_;
        return group;
    }

    // LookAround：单字符环视；调用时已经越过前缀。只接受一个字符、字符类，或用|分开的几个，向前看时可含$。
    Fragment LookAround(std::size_t offset, bool behind, bool negate)
    {
        CharacterSet characters; // 允许的字符。
        bool edge = false;       // 是否允许位于末尾。
        for (;;)
        {
            if (position_ == pattern_.size())
            {
                Fail(RegexCompileError::InvalidPattern, position_);
            }
            const char value = pattern_[position_]; // 当前分支的开头。
            if (value == '$' && !behind)
            {
                ++position_;
                edge = true;
            }
            else if (value == '[')
            {
                ++position_;
                characters.Merge(Class());
            }
            else if (value == '.')
            {
                ++position_;
                characters.Merge(AnyCharacter());
            }
            else if (std::string_view{"()^$|*+?{}"}.find(value) != std::string_view::npos ||
                Remaining().starts_with("\\b") || Remaining().starts_with("\\B"))
            {
                Fail(RegexCompileError::UnsupportedPattern, offset); // 多字符或嵌套环视不在支持范围内。
            }
            else
            {
                characters.Merge(Folded(Unit().characters));
            }
            if (position_ < pattern_.size() && pattern_[position_] == '|')
            {
                ++position_;
                continue;
            }
            if (position_ < pattern_.size() && pattern_[position_] == ')')
            {
                ++position_;
                break;
            }
            Fail(RegexCompileError::UnsupportedPattern, offset);
        }
        auto fragment = Single(Op::Look, offset, characters);
        auto& state = machine_.states[fragment.start]; // 刚生成的断言。
        state.behind = behind;
        state.negate = negate;
        state.edge = edge;
        return fragment;
    }

    // 处理一个原子；assertion返回它是否为不消费字符的断言。未支持的扩展语法显式失败，不创建近似匹配状态。
    Fragment Atom(bool& assertion)
    {
        const auto offset = position_++;
        const char value = pattern_[offset];
        switch (value)
        {
        case '(':
        {
            if (position_ == pattern_.size() || pattern_[position_] != '?')
            {
                return Group();
            }
            if (Remaining().starts_with("?:"))
            {
                position_ += 2;
                return Group();
            }
            assertion = true;
            for (const bool negate : {false, true})
            {
                if (Remaining().starts_with(negate ? "?!" : "?="))
                {
                    position_ += 2;
                    return LookAround(offset, false, negate);
                }
                if (Remaining().starts_with(negate ? "?<!" : "?<="))
                {
                    position_ += 3;
                    return LookAround(offset, true, negate);
                }
            }
            Fail(RegexCompileError::UnsupportedPattern, position_);
        }
        case '[':
            return Single(Op::Consume, offset, Class());
        case '\\':
            if (position_ < pattern_.size() && (pattern_[position_] == 'b' || pattern_[position_] == 'B'))
            {
                assertion = true;
                auto boundary = Single(Op::Boundary, offset);
                machine_.states[boundary.start].negate = pattern_[position_++] == 'B';
                return boundary;
            }
            return Single(Op::Consume, offset, Folded(Escape(offset).characters));
        case '.':
            return Single(Op::Consume, offset, AnyCharacter());
        case '^':
            assertion = true;
            return Single(Op::Begin, offset);
        case '$':
            assertion = true;
            return Single(Op::End, offset);
        case '*':
        case '+':
        case '?':
        case ']':
            Fail(RegexCompileError::InvalidPattern, offset);
        case '{':
        case '}':
            Fail(RegexCompileError::UnsupportedPattern, offset); // 字面花括号必须转义。
        default:
        {
            CharacterSet characters;
            characters.Add(static_cast<unsigned char>(value));
            return Single(Op::Consume, offset, Folded(characters));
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
        if (value == 'd' || value == 'D')
        {
            for (unsigned char digit = '0'; digit <= '9'; ++digit)
            {
                result.characters.Add(digit);
            }
            result.characters.Add(RegexSymbol::Digit);
        }
        else if (value == 'w' || value == 'W')
        {
            result.characters = WordCharacters();
        }
        else if (value == 's' || value == 'S')
        {
            for (const unsigned char space : std::array<unsigned char, 6>{{' ', '\t', '\n', '\r', '\f', '\v'}})
            {
                result.characters.Add(space);
            }
            result.characters.Add(RegexSymbol::Space);
        }
        else
        {
            unsigned char literal = static_cast<unsigned char>(value); // 转义标点或控制转义的真实ASCII值。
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
                // 标点与空格的转义就是字符本身；字母、数字和下划线可能是回溯引用、\p、\x等，不按字面处理。
                if (literal < 0x20 || literal > 0x7E || WordCharacters().Contains(literal))
                {
                    Fail(RegexCompileError::UnsupportedPattern, slashOffset);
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
                characters = Folded(characters); // 先补齐大小写再取反，否定类才会同时排除两种写法。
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
    std::array<StateIndex, MaxRegexStates> active{};  // 只保存消费/接受状态，epsilon状态只参与去重。
    std::array<StateIndex, MaxRegexStates> visited{}; // 本位置到过的状态，清理时只处理这些。
    std::array<bool, MaxRegexStates> seen{};
    std::size_t count = 0;
    std::size_t visitedCount = 0;

    // 清除上一输入位置的标记；到过的状态在标记时已经付过费。
    void Clear() noexcept
    {
        for (std::size_t index = 0; index < visitedCount; ++index)
        {
            seen[visited[index]] = false;
        }
        count = 0;
        visitedCount = 0;
    }
};

// AtEnd：位置是否满足$，即输入末尾或末尾LF之前。
bool AtEnd(std::string_view input, std::size_t position) noexcept
{
    return position == input.size() || (input.size() - position == 1 && input[position] == '\n');
}

// Holds：不消费字符的断言在这个位置是否成立。
bool Holds(const Instruction& state, std::string_view input, std::size_t position) noexcept
{
    const auto at = [&](std::size_t index) { return static_cast<unsigned char>(input[index]); }; // 取一个字符。
    switch (state.op)
    {
    case Op::Begin:
        return position == 0;
    case Op::End:
        return AtEnd(input, position);
    case Op::Boundary:
    {
        static const CharacterSet word = WordCharacters(); // 单词字符。
        const bool before = position > 0 && word.Contains(at(position - 1));          // 前一个字符属于单词。
        const bool after = position < input.size() && word.Contains(at(position));    // 后一个字符属于单词。
        return (before != after) != state.negate;
    }
    default:
    {
        const bool found = state.behind ? position > 0 && state.characters.Contains(at(position - 1))
            : (position < input.size() && state.characters.Contains(at(position))) || (state.edge && AtEnd(input, position)); // 环视内容成立。
        return found != state.negate;
    }
    }
}

// 将一个状态的epsilon闭包并入本位置的状态集；显式栈和入栈即去重保证循环分组也有限终止。
bool AddClosure(const Machine& machine, StateIndex start, std::size_t position, std::string_view input,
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
            output.visited[output.visitedCount++] = index;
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
        const auto index = pending[--count];
        const auto& state = machine.states[index];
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
        case Op::Consume:
        case Op::Accept:
            output.active[output.count++] = index;
            break;
        default:
            if (Holds(state, input, position) && !enqueue(state.first))
            {
                return false;
            }
            break;
        }
    }
    return true;
}

// Run：在输入里运行一个状态机，匹配可以从first到last之间的任意位置开始。
RegexMatchResult Run(const Machine& machine, std::string_view input, std::size_t first, std::size_t last,
    std::size_t& remainingWork) noexcept
{
    std::array<StateSet, 2> sets; // 固定双缓冲，换位置只交换指针，不复制状态数组。
    StateSet* current = &sets[0];
    StateSet* next = &sets[1];
    for (std::size_t position = first;; ++position)
    {
        // 每个允许的起点加入一次，所有起点共享去重状态集，复杂度为O(输入长度×状态数)。
        if (position <= last && !AddClosure(machine, machine.start, position, input, *current, remainingWork))
        {
            return RegexMatchResult::Budget;
        }
        for (std::size_t index = 0; index < current->count; ++index)
        {
            if (!Spend(remainingWork))
            {
                return RegexMatchResult::Budget;
            }
            if (machine.states[current->active[index]].op == Op::Accept)
            {
                return RegexMatchResult::Matched;
            }
        }
        if (position == input.size() || (position >= last && current->count == 0))
        {
            return RegexMatchResult::NotMatched; // 输入用完，或者没有仍在推进的匹配也没有新的起点。
        }
        next->Clear();
        for (std::size_t index = 0; index < current->count; ++index)
        {
            if (!Spend(remainingWork))
            {
                return RegexMatchResult::Budget;
            }
            const auto& state = machine.states[current->active[index]];
            if (state.characters.Contains(static_cast<unsigned char>(input[position])) &&
                !AddClosure(machine, state.first, position + 1, input, *next, remainingWork))
            {
                return RegexMatchResult::Budget;
            }
        }
        std::swap(current, next);
    }
}

} // namespace bounded_regex_detail

PreparedRegex::PreparedRegex(std::shared_ptr<const bounded_regex_detail::Program> program)
    : program_(std::move(program)) {}

std::size_t PreparedRegex::StateCount() const noexcept
{
    std::size_t total = program_ ? program_->main.states.size() : 0; // 状态总数。
    if (program_)
    {
        for (const auto& condition : program_->conditions)
        {
            total += condition.machine.states.size();
        }
    }
    return total;
}

RegexCompileResult CompileRegex(std::string_view pattern, bool ignoreCase)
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
        bounded_regex_detail::Compiler compiler(pattern, ignoreCase);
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
    // 必须核对全输入；例如空模式遇到没有换成替代符号的UTF-8名字也应UnsupportedInput，而不是提前返回Matched。
    for (const unsigned char value : input)
    {
        if (!Spend(remainingWork))
        {
            return RegexMatchResult::Budget;
        }
        if (value >= RegexAlphabetSize)
        {
            return RegexMatchResult::UnsupportedInput;
        }
    }
    const auto& program = *prepared.program_;
    if (program.conditions.empty())
    {
        return Run(program.main, input, 0, input.size(), remainingWork);
    }
    // 有开头条件：逐个候选起点核对全部条件，再从同一起点匹配主体。
    for (std::size_t start = 0;;)
    {
        bool satisfied = true; // 条件是否全部满足。
        for (const auto& condition : program.conditions)
        {
            const auto result = Run(condition.machine, input, start, start, remainingWork);
            if (result == RegexMatchResult::Budget)
            {
                return result;
            }
            if ((result == RegexMatchResult::Matched) == condition.negate)
            {
                satisfied = false;
                break;
            }
        }
        if (satisfied)
        {
            if (const auto result = Run(program.main, input, start, start, remainingWork); result != RegexMatchResult::NotMatched)
            {
                return result;
            }
        }
        const auto line = program.fromStart ? input.npos : input.find('\n', start); // 下一行之前的换行。
        if (line == input.npos)
        {
            return RegexMatchResult::NotMatched;
        }
        start = line + 1;
    }
}

} // namespace Ksword::BehaviorAnalysis::Rules
