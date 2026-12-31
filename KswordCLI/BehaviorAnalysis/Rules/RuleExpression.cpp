#include "RuleExpression.h"
#include "ExpressionVariables.h"

#include <charconv>
#include <optional>
#include <utility>

namespace Ksword::BehaviorAnalysis::Rules {
namespace {

constexpr std::size_t MaxNodes = 512; // 与现有 AST 的准备上限一致。
constexpr std::size_t MaxNesting = 32; // 独立限制括号、前缀和条件分支的解析栈。

struct TokenRange {
    std::size_t begin;
    std::size_t end;
};

struct FunctionSpec {
    std::string_view name; // 大小写敏感的完整函数名。
    FieldOp op; // 直接绑定现有解释器的操作。
    bool takesText; // 模式匹配需要第二个字符串常量；质量及空文本检查只接收字段。
};

constexpr FunctionSpec Functions[] = {
    {"Text.Contains", FieldOp::Contains, true},
    {"Text.StartsWith", FieldOp::StartsWith, true},
    {"Text.EndsWith", FieldOp::EndsWith, true},
    {"Text.Equals", FieldOp::Equal, true},
    {"isKnown", FieldOp::IsKnown, false},
    {"isNull", FieldOp::IsNull, false},
    {"isComplete", FieldOp::IsComplete, false},
    {"string.IsNullOrEmpty", FieldOp::IsNullOrEmpty, false},
    {"String.IsNullOrEmpty", FieldOp::IsNullOrEmpty, false},
    {"System.String.IsNullOrEmpty", FieldOp::IsNullOrEmpty, false},
};

// 仅登记四类无符号别名及完整标准名；转换与 MaxValue 使用同一份有限类型目录。
struct UnsignedTypeSpec {
    std::string_view name; // 大小写敏感的类型名，不做命名空间推断。
    NumericUnaryOp conversion; // 现有一元数值节点中的低位转换。
    std::uint64_t maximum; // 目标位宽的最大值，仍存放为 u64。
};

constexpr UnsignedTypeSpec UnsignedTypes[] = {
    {"byte", NumericUnaryOp::ToByte, 0xffULL},
    {"ushort", NumericUnaryOp::ToUInt16, 0xffffULL},
    {"uint", NumericUnaryOp::ToUInt32, 0xffffffffULL},
    {"ulong", NumericUnaryOp::ToUInt64, 0xffffffffffffffffULL},
    {"System.Byte", NumericUnaryOp::ToByte, 0xffULL},
    {"System.UInt16", NumericUnaryOp::ToUInt16, 0xffffULL},
    {"System.UInt32", NumericUnaryOp::ToUInt32, 0xffffffffULL},
    {"System.UInt64", NumericUnaryOp::ToUInt64, 0xffffffffffffffffULL},
};

// 完整名称匹配防止把自定义字段或带后缀的标识符当成系统类型。
const UnsignedTypeSpec* UnsignedTypeByName(std::string_view name)
{
    for (const auto& type : UnsignedTypes)
    {
        if (type.name == name)
        {
            return &type;
        }
    }
    return nullptr;
}

// 状态名与归档质量目录一致。只解释有限关键字，保留大小写。
std::optional<Quality> QualityByName(std::string_view name)
{
    constexpr std::pair<std::string_view, Quality> names[] = {
        {"known", Quality::Known}, {"null", Quality::Null}, {"notCollected", Quality::NotCollected},
        {"unsupported", Quality::Unsupported}, {"accessDenied", Quality::AccessDenied},
        {"readFailed", Quality::ReadFailed}, {"truncated", Quality::Truncated},
        {"decodeFailed", Quality::DecodeFailed}, {"redacted", Quality::Redacted},
    }; // 仅接受协议中明确登记的状态。
    for (const auto& [word, quality] : names) {
        if (name == word) {
            return quality;
        }
    }
    return std::nullopt;
}

// 所有标识符按固定 ASCII 规则解释，不受系统区域设置影响。
bool IdentifierStart(char ch)
{
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_';
}

bool Digit(char ch)
{
    return ch >= '0' && ch <= '9';
}

bool HexDigit(char ch)
{
    return Digit(ch) || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F');
}

// 按当前字面量基数判断数字，避免把后缀或其它标识符字符并入数值。
bool NumberDigit(char ch, int base)
{
    if (base == 2) {
        return ch == '0' || ch == '1'; // 二进制只消费0/1，不能借十进制扫描接纳2..9。
    }
    return base == 16 ? HexDigit(ch) : Digit(ch);
}

// v3 只接受 C# 常用的无符号后缀两种排列，并允许每个字母独立大小写。
bool IsUnsignedLongSuffix(std::string_view suffix)
{
    if (suffix.size() != 2) {
        return false;
    }
    const bool firstUnsigned = suffix[0] == 'u' || suffix[0] == 'U';
    const bool secondLong = suffix[1] == 'l' || suffix[1] == 'L';
    const bool firstLong = suffix[0] == 'l' || suffix[0] == 'L';
    const bool secondUnsigned = suffix[1] == 'u' || suffix[1] == 'U';
    return (firstUnsigned && secondLong) || (firstLong && secondUnsigned);
}

// 已验证的 Unicode 标量转为 UTF-8。NUL 保留在值内，后续按长度比较。
void AppendScalar(std::string& text, unsigned scalar)
{
    if (scalar <= 0x7F) {
        text.push_back(static_cast<char>(scalar));
    } else if (scalar <= 0x7FF) {
        text.push_back(static_cast<char>(0xC0u | (scalar >> 6)));
    } else if (scalar <= 0xFFFF) {
        text.push_back(static_cast<char>(0xE0u | (scalar >> 12)));
    } else {
        text.push_back(static_cast<char>(0xF0u | (scalar >> 18)));
        text.push_back(static_cast<char>(0x80u | ((scalar >> 12) & 0x3Fu)));
    }
    if (scalar > 0x7FF) {
        text.push_back(static_cast<char>(0x80u | ((scalar >> 6) & 0x3Fu)));
    }
    if (scalar > 0x7F) {
        text.push_back(static_cast<char>(0x80u | (scalar & 0x3Fu)));
    }
}

// 将表达式内字节范围转换为位置，CRLF 只占一个换行。
ExpressionLocation Locate(std::string_view source, TokenRange range)
{
    ExpressionLocation location{range.begin, range.end - range.begin}; // 诊断的累计行、列。
    for (std::size_t i = 0; i < range.begin; ++i) {
        if (source[i] == '\r' || source[i] == '\n') {
            if (source[i] == '\n' && i != 0 && source[i - 1] == '\r') {
                continue;
            }
            ++location.line;
            location.byteColumn = 1;
        } else {
            ++location.byteColumn;
        }
    }
    return location;
}

class Parser {
public:
    // 调用期间借用输入表达式。解析中生成节点，准备完成后由结果持有 AST。
    explicit Parser(std::string_view source, unsigned version = 3) : source_(source), version_(version) {}

    ExpressionPreparation Run(Phase phase, std::span<const FieldBinding> catalog)
    {
        catalog_ = catalog;
        phase_ = phase;
        if (!Disjunction(0)) {
            return result_;
        }
        SkipSpace();
        if (result_.error != ExpressionError::None) {
            return result_;
        }
        if (position_ != source_.size()) {
            Fail(ExpressionError::UnexpectedToken, Here());
            return result_;
        }
        // 静态验证整个树，包括运行时可能短路的分支。
        auto checked = PreparePredicate(phase, catalog, nodes_); // 现有类型检查及已准备的 AST。
        if (checked.error != PrepareError::None) {
            const bool global = checked.error == PrepareError::InvalidPhase ||
                checked.error == PrepareError::InvalidCatalog; // 两类错误属于调用上下文。
            const bool numericType = checked.error == PrepareError::TypeMismatch &&
                (std::holds_alternative<NumericBinary>(nodes_[checked.node]) ||
                 std::holds_alternative<NumericUnary>(nodes_[checked.node]) ||
                 std::holds_alternative<NumericComparison>(nodes_[checked.node]));
            auto error = numericType ? ExpressionError::ExpectedU64Operands : ExpressionError::PreparationFailed;
            if (checked.error == PrepareError::InvalidRegex) {
                error = ExpressionError::InvalidRegex;
            }
            if (checked.error == PrepareError::NodeLimit) {
                error = ExpressionError::NodeLimit;
            }
            if (checked.error == PrepareError::TypeMismatch && checked.node + 1 == nodes_.size() &&
                HasNumericOperands(checked.node)) {
                error = ExpressionError::ExpectedPredicate;
            }
            if (numericType) {
                const auto* binary = std::get_if<NumericBinary>(&nodes_[checked.node]);
                if (binary && (binary->op == NumericBinaryOp::BitAnd || binary->op == NumericBinaryOp::BitOr ||
                    binary->op == NumericBinaryOp::BitXor) &&
                    (std::holds_alternative<NumericComparison>(nodes_[binary->left]) ||
                     std::holds_alternative<NumericComparison>(nodes_[binary->right]) ||
                     std::holds_alternative<FieldTest>(nodes_[binary->left]) ||
                     std::holds_alternative<FieldTest>(nodes_[binary->right]))) {
                    error = ExpressionError::BitwiseComparisonPrecedence;
                }
            }
            auto range = global ? TokenRange{0, 0} : ranges_.at(checked.node);
            if (checked.error == PrepareError::TypeMismatch) {
                if (const auto* conditional = std::get_if<Conditional>(&nodes_[checked.node])) {
                    // 条件节点保存从 ? 到配对 : 的范围，分别精确指向错误的操作符。
                    if (HasNumericOperands(conditional->condition)) {
                        error = ExpressionError::ExpectedBooleanCondition;
                        range.end = range.begin + 1;
                    } else if (error == ExpressionError::ExpectedPredicate) {
                        range.end = range.begin + 1;
                    } else {
                        error = ExpressionError::ConditionalBranchTypeMismatch;
                        range.begin = range.end - 1;
                    }
                }
            }
            Fail(error, range);
            result_.preparationError = checked.error;
        } else {
            result_.predicate = std::move(checked.predicate);
        }
        return std::move(result_);
    }

private:
    // 准备器已检查子节点，按现有节点区分 u64 输出，用于根类型和条件类型诊断。
    bool HasNumericOperands(std::size_t index) const
    {
        const auto& node = nodes_[index]; // 子节点已按后序生成，无环或越界引用。
        if (std::holds_alternative<NumericField>(node) || std::holds_alternative<NumericLiteral>(node)) {
            return true;
        }
        if (const auto* unary = std::get_if<NumericUnary>(&node)) {
            return HasNumericOperands(unary->child);
        }
        if (const auto* binary = std::get_if<NumericBinary>(&node)) {
            return HasNumericOperands(binary->left) && HasNumericOperands(binary->right);
        }
        if (const auto* conditional = std::get_if<Conditional>(&node)) {
            return !HasNumericOperands(conditional->condition) &&
                HasNumericOperands(conditional->whenTrue) && HasNumericOperands(conditional->whenFalse);
        }
        return false;
    }

    // 输入临时字段引用，返回其是否为当前阶段已登记文本；仅供比较归并，不按运行值猜类型。
    bool IsTextReference(const NumericField* reference) const
    {
        if (!reference)
        {
            return false;
        }
        for (const auto& binding : catalog_) // 字段可能在不同阶段拥有不同类型，必须使用本次阶段。
        {
            if (binding.id == reference->field && binding.phase == phase_)
            {
                return binding.type == FieldType::Text;
            }
        }
        return false;
    }

    // 保留第一个错误。EOF 使用零长度定位。
    bool Fail(ExpressionError error, TokenRange range)
    {
        if (result_.error == ExpressionError::None) {
            result_.error = error;
            result_.location = Locate(source_, range);
        }
        return false;
    }

    TokenRange Here() const
    {
        return {position_, position_ < source_.size() ? position_ + 1 : position_};
    }

    // 注释仅移动原文游标，不替换或删去字节；字符串由ReadString独立消费。
    void SkipSpace()
    {
        while (position_ < source_.size()) {
            const char ch = source_[position_]; // 正在检查的空白字节。
            if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') {
                ++position_;
                continue;
            }
            if (version_ >= 3 && source_.substr(position_).starts_with("//")) {
                position_ += 2;
                while (position_ < source_.size() && source_[position_] != '\r' && source_[position_] != '\n') {
                    ++position_;
                }
                continue;
            }
            if (version_ >= 3 && source_.substr(position_).starts_with("/*")) {
                const auto start = position_;
                const auto close = source_.find("*/", position_ + 2);
                if (close == std::string_view::npos) {
                    position_ = source_.size();
                    Fail(ExpressionError::UnterminatedComment, {start, position_});
                    return;
                }
                position_ = close + 2;
                continue;
            }
            break;
        }
    }

    bool Take(std::string_view token)
    {
        SkipSpace();
        if (!source_.substr(position_).starts_with(token)) {
            return false;
        }
        position_ += token.size();
        return true;
    }

    // 每个节点记录诊断来源。使用后序索引把相同表达式直接交给已有解释器。
    bool Emit(AstNode node, TokenRange range)
    {
        // v3 字段比较归并前最多暂存两个数值叶子；旧版保留原 512 节点拒绝位置。
        const auto limit = version_ < 3 ? MaxNodes : MaxNodes + 2;
        if (nodes_.size() == limit) {
            return Fail(ExpressionError::NodeLimit, range);
        }
        nodes_.push_back(std::move(node));
        ranges_.push_back(range);
        return true;
    }

    bool Disjunction(std::size_t nesting)
    {
        return version_ < 3 ? LegacyBinary(nesting, false) : ConditionalExpression(nesting);
    }

    // 条件运算低于 ||。两个分支递归读取完整条件表达式，因此 ?: 自然右结合。
    bool ConditionalExpression(std::size_t nesting)
    {
        SkipSpace();
        if (nesting > MaxNesting) {
            return Fail(ExpressionError::NestingLimit, Here());
        }
        if (!Expression(nesting, 1)) {
            return false;
        }
        if (!Take("?")) {
            return true;
        }
        const auto question = position_ - 1; // 与稍后配对的冒号共同保存诊断范围。
        const auto condition = nodes_.size() - 1;
        if (!ConditionalExpression(nesting + 1)) {
            return false;
        }
        const auto whenTrue = nodes_.size() - 1;
        if (!Take(":")) {
            return Fail(ExpressionError::ExpectedConditionalColon, Here());
        }
        const TokenRange range{question, position_};
        if (!ConditionalExpression(nesting + 1)) {
            return false;
        }
        return Emit(Conditional{condition, whenTrue, nodes_.size() - 1}, range);
    }

    // v1/v2 保留原先的字段对显式常量句法，不借用 v3 放宽数值或括号准入。
    bool LegacyBinary(std::size_t nesting, bool conjunction)
    {
        const auto operand = [&]() { // 原逻辑优先级只有 ||、&&、一元谓词三层。
            return conjunction ? Unary(nesting, true) : LegacyBinary(nesting, true);
        };
        if (!operand()) {
            return false;
        }
        const std::string_view token = conjunction ? "&&" : "||"; // 同级逻辑连接符。
        while (Take(token)) {
            const TokenRange range{position_ - token.size(), position_}; // 保持原定位语义。
            const auto left = nodes_.size() - 1; // 已解析的左侧根。
            if (!operand() || !Emit(Logical{conjunction ? Logic::And : Logic::Or,
                left, nodes_.size() - 1}, range)) {
                return false;
            }
        }
        return true;
    }

    struct Operator {
        std::string_view token; // 源码中的完整操作符。
        unsigned precedence; // 数字越大绑定越紧。
        std::variant<Logic, FieldOp, NumericBinaryOp> operation; // 固定 AST 操作，不是动态调用。
    };

    // 最长符号先匹配，比较高于位运算；所有二元操作均左结合。
    std::optional<Operator> NextOperator()
    {
        static constexpr Operator operators[] = {
            {"||", 1, Logic::Or}, {"&&", 2, Logic::And},
            {"==", 6, FieldOp::Equal}, {"!=", 6, FieldOp::NotEqual},
            {"<=", 7, FieldOp::LessEqual}, {">=", 7, FieldOp::GreaterEqual},
            {"<<", 8, NumericBinaryOp::ShiftLeft}, {">>", 8, NumericBinaryOp::ShiftRight},
            {"|", 3, NumericBinaryOp::BitOr}, {"^", 4, NumericBinaryOp::BitXor},
            {"&", 5, NumericBinaryOp::BitAnd},
            {"<", 7, FieldOp::Less}, {">", 7, FieldOp::Greater},
            {"+", 9, NumericBinaryOp::Add}, {"-", 9, NumericBinaryOp::Subtract},
            {"*", 10, NumericBinaryOp::Multiply}, {"/", 10, NumericBinaryOp::Divide},
            {"%", 10, NumericBinaryOp::Remainder},
        };
        SkipSpace();
        for (const auto& op : operators) {
            if (source_.substr(position_).starts_with(op.token)) {
                return op;
            }
        }
        return std::nullopt;
    }

    bool Expression(std::size_t nesting, unsigned minimum)
    {
        if (!Unary(nesting, true)) {
            return false;
        }
        for (;;) {
            SkipSpace();
            if (source_.substr(position_).starts_with("++") || source_.substr(position_).starts_with("--")) {
                return Fail(ExpressionError::UnexpectedToken, {position_, position_ + 2});
            }
            const auto op = NextOperator(); // 不消费低于当前优先级的操作符。
            if (!op || op->precedence < minimum) {
                return true;
            }
            const TokenRange range{position_, position_ + op->token.size()}; // 混合类型错误定位操作符。
            position_ = range.end;
            const auto left = nodes_.size() - 1; // 已经完成的左子树根。
            // 优先级递增至多十层，不随同级长链递归。
            if (!Expression(nesting, op->precedence + 1)) {
                return false;
            }
            const auto right = nodes_.size() - 1; // 更高优先级右子树根。
            AstNode node; // 根据白名单种类生成的后序节点。
            if (const auto* logic = std::get_if<Logic>(&op->operation)) {
                node = Logical{*logic, left, right};
            } else if (const auto* comparison = std::get_if<FieldOp>(&op->operation)) {
                // 旧字段对常量形式保留原节点及 null 比较语义；复杂数值树不折叠。
                const auto* field = std::get_if<NumericField>(&nodes_[left]);
                const auto* literal = std::get_if<NumericLiteral>(&nodes_[right]);
                const auto* rightField = std::get_if<NumericField>(&nodes_[right]); // 右侧仅字段时按静态目录区分文本。
                if ((*comparison == FieldOp::Equal || *comparison == FieldOp::NotEqual) &&
                    right == left + 1 && IsTextReference(field) && IsTextReference(rightField))
                {
                    TextFieldComparison text{*comparison, field->field, rightField->field}; // 优先级解析完双方再归并。
                    const auto fieldRange = ranges_[left]; // 沿原字段范围报告准备错误。
                    nodes_.resize(left);
                    ranges_.resize(left);
                    if (!Emit(std::move(text), fieldRange))
                    {
                        return false;
                    }
                    continue;
                }
                if (field && literal && right == left + 1) {
                    FieldTest test{*comparison, field->field, literal->value};
                    const auto fieldRange = ranges_[left];
                    nodes_.resize(left);
                    ranges_.resize(left);
                    if (!Emit(std::move(test), fieldRange)) {
                        return false;
                    }
                    continue;
                }
                if ((*comparison == FieldOp::Equal || *comparison == FieldOp::NotEqual) &&
                    !HasNumericOperands(left) && !HasNumericOperands(right))
                {
                    const auto operation = *comparison == FieldOp::Equal
                        ? BooleanBinaryOp::Equal : BooleanBinaryOp::NotEqual; // 只开放两侧布尔的等/不等，不赋予bool大小关系。
                    node = BooleanBinary{operation, left, right};
                }
                else
                {
                    node = NumericComparison{*comparison, left, right};
                }
            } else {
                const auto operation = std::get<NumericBinaryOp>(op->operation); // 相同符号按两侧已生成子树选择bool/u64。
                const bool bitwise = operation == NumericBinaryOp::BitAnd ||
                    operation == NumericBinaryOp::BitOr || operation == NumericBinaryOp::BitXor;
                if (bitwise && !HasNumericOperands(left) && !HasNumericOperands(right))
                {
                    const auto booleanOperation = operation == NumericBinaryOp::BitAnd ? BooleanBinaryOp::And :
                        operation == NumericBinaryOp::BitOr ? BooleanBinaryOp::Or : BooleanBinaryOp::Xor;
                    node = BooleanBinary{booleanOperation, left, right}; // 类型准备仍核对完整两侧，不做运行时类型猜测。
                }
                else
                {
                    node = NumericBinary{operation, left, right};
                }
            }
            if (!Emit(std::move(node), range)) {
                return false;
            }
        }
    }

    bool Unary(std::size_t nesting, bool allowComparison)
    {
        SkipSpace();
        const auto site = Here(); // 前缀操作符或括号的诊断位置。
        if (nesting > MaxNesting) {
            return Fail(ExpressionError::NestingLimit, site);
        }
        if (source_.substr(position_).starts_with("++") || source_.substr(position_).starts_with("--")) {
            return Fail(ExpressionError::UnexpectedToken, {position_, position_ + 2});
        }
        if (!source_.substr(position_).starts_with("!=") && Take("!")) {
            return Unary(nesting + 1, false) && Emit(Not{nodes_.size() - 1}, site);
        }
        if (version_ >= 3 && Take("~")) {
            return Unary(nesting + 1, false) &&
                Emit(NumericUnary{NumericUnaryOp::Complement, nodes_.size() - 1}, site);
        }
        if (version_ >= 3 && Take("+")) {
            return Unary(nesting + 1, false) &&
                Emit(NumericUnary{NumericUnaryOp::Plus, nodes_.size() - 1}, site);
        }
        if (Take("(")) {
            if (version_ >= 3)
            {
                const auto contentStart = position_; // 不匹配类型时恢复为普通括号表达式。
                SkipSpace();
                if (position_ < source_.size() && IdentifierStart(source_[position_]))
                {
                    TokenRange typeRange{}; // 只探查完整点分名称，不消费操作数。
                    if (!Path(typeRange, ExpressionError::ExpectedPredicate))
                    {
                        return false;
                    }
                    if (const auto* type = UnsignedTypeByName(TextAt(typeRange)))
                    {
                        if (!Take(")"))
                        {
                            return Fail(ExpressionError::ExpectedCloseParen, Here());
                        }
                        const TokenRange castRange{site.begin, position_}; // 类型转换错误定位完整前缀。
                        return Unary(nesting + 1, false) &&
                            Emit(NumericUnary{type->conversion, nodes_.size() - 1}, castRange);
                    }
                }
                position_ = contentStart;
            }
            return Disjunction(nesting + 1) &&
                (Take(")") || Fail(ExpressionError::ExpectedCloseParen, Here()));
        }
        if (version_ >= 3 && position_ < source_.size() && Digit(source_[position_])) {
            Literal value;
            return ReadNumber(value) && Emit(NumericLiteral{std::get<std::uint64_t>(value)},
                {site.begin, position_});
        }
        return Atom(allowComparison);
    }

    // 读取不含空白的点分字段路径或函数标识符，并拒绝空片段。
    bool Path(TokenRange& range, ExpressionError missing)
    {
        SkipSpace();
        range.begin = position_;
        if (version_ >= 3 && position_ < source_.size() && source_[position_] == '$') {
            ++position_; // $只允许出现在根前，后续仍是原有ASCII点分标识符。
        }
        if (position_ == source_.size() || !IdentifierStart(source_[position_])) {
            return Fail(missing, Here());
        }
        for (;;) {
            ++position_;
            while (position_ < source_.size() &&
                (IdentifierStart(source_[position_]) || Digit(source_[position_]))) {
                ++position_;
            }
            if (position_ == source_.size() || source_[position_] != '.') {
                range.end = position_;
                return true;
            }
            ++position_;
            if (position_ == source_.size() || !IdentifierStart(source_[position_])) {
                return Fail(ExpressionError::InvalidFieldPath, Here());
            }
        }
    }

    // 布尔、文本和 null 保留旧字段谓词；u64 进入可组合的数值子树。
    bool Atom(bool allowComparison)
    {
        TokenRange range{}; // 字段或函数名的字节范围。
        if (!Path(range, ExpressionError::ExpectedPredicate)) {
            return false;
        }
        auto name = TextAt(range); // 原文中的字段或白名单函数名称。
        if (name == "true" || name == "false") {
            return Emit(name == "true", range);
        }
        if (name == "null") {
            return Fail(ExpressionError::ExpectedPredicate, range);
        }
        if (name.ends_with(".MaxValue"))
        {
            const auto typeName = name.substr(0, name.size() - std::string_view(".MaxValue").size()); // 完整类型前缀。
            if (const auto* type = UnsignedTypeByName(typeName))
            {
                if (version_ < 3)
                {
                    return Fail(ExpressionError::UnexpectedToken, range);
                }
                return Emit(NumericLiteral{type->maximum}, range);
            }
        }
        if (Take("(")) {
            if (name == "quality") {
                if (version_ == 1) {
                    return Fail(ExpressionError::UnsupportedCall, range);
                }
                return allowComparison
                    ? QualityComparison()
                    : Fail(ExpressionError::ExpectedQualityComparison, range);
            }
            return Call(name, range);
        }
        const auto canonical = CanonicalField(range);
        if (!canonical) {
            return false;
        }
        name = *canonical; // 只改AST叶子ID，原文及诊断范围始终保留。
        std::optional<FieldType> fieldType; // 当前阶段优先，异阶段仅帮助保持准确的绑定诊断。
        for (const auto& binding : catalog_) {
            if (binding.id == name) {
                fieldType = binding.type;
                if (binding.phase == phase_) {
                    break;
                }
            }
        }
        if (version_ >= 3 && fieldType == FieldType::U64) {
            // 保留旧的字段 == null / != null，不把 null 变为数值零。
            const auto saved = position_;
            const auto op = allowComparison ? Comparison() : std::nullopt;
            SkipSpace();
            const auto tail = source_.substr(position_);
            if ((op == FieldOp::Equal || op == FieldOp::NotEqual) && tail.starts_with("null") &&
                (tail.size() == 4 || (!IdentifierStart(tail[4]) && !Digit(tail[4]) && tail[4] != '.'))) {
                position_ += 4;
                return Emit(FieldTest{*op, std::string(name), std::monostate{}}, range);
            }
            position_ = saved;
            return Emit(NumericField{std::string(name)}, range);
        }
        if (version_ >= 3 && fieldType == FieldType::Bool)
        {
            // bool右侧可以是字段、括号、函数或三元子树；统一交外层优先级解析，保留旧null测试。
            const auto saved = position_; // 探查null比较之后恢复普通表达式的读取位置。
            const auto op = allowComparison ? Comparison() : std::nullopt; // null仍只接显式==或!=。
            SkipSpace();
            const auto tail = source_.substr(position_); // 后缀边界防止把null字段名当作null常量。
            if ((op == FieldOp::Equal || op == FieldOp::NotEqual) && tail.starts_with("null") &&
                (tail.size() == 4 || (!IdentifierStart(tail[4]) && !Digit(tail[4]) && tail[4] != '.')))
            {
                position_ += 4;
                return Emit(FieldTest{*op, std::string(name), std::monostate{}}, range);
            }
            position_ = saved;
            return Emit(FieldTest{FieldOp::Equal, std::string(name), true}, range); // 读取已登记bool；未知质量仍返回Unknown。
        }
        const auto comparisonStart = position_; // 文本字段间比较需回交外层优先级，不能在Atom内提前折成bool。
        const auto op = allowComparison ? Comparison() : std::nullopt; // 旧版本保留字段对常量语法。
        if (version_ >= 3 && fieldType == FieldType::Text && (op == FieldOp::Equal || op == FieldOp::NotEqual))
        {
            SkipSpace();
            const auto saved = position_; // 探查右侧字段；null/true/false仍回到原字面量类型核对。
            if (source_.substr(position_).starts_with("("))
            {
                position_ = comparisonStart;
                return Emit(NumericField{std::string(name)}, range); // 括号内容由原优先级解析，不在此处猜测类型。
            }
            if (position_ < source_.size() && (IdentifierStart(source_[position_]) || source_[position_] == '$'))
            {
                TokenRange right{}; // 右字段的完整原文范围，包含点分目录ID。
                if (!Path(right, ExpressionError::InvalidFieldPath))
                {
                    return false;
                }
                const auto rightName = TextAt(right); // 不执行名称或函数，仅交准备器绑定字段。
                if (rightName != "null" && rightName != "true" && rightName != "false")
                {
                    // 临时借用字段叶；只有外层同阶段文本==/!=能归并，未归并会被原类型准备器拒绝。
                    position_ = comparisonStart;
                    return Emit(NumericField{std::string(name)}, range);
                }
                position_ = saved;
            }
        }
        if (version_ >= 3 && fieldType == FieldType::Text && !op)
        {
            return Emit(NumericField{std::string(name)}, range); // 供右侧字段或括号字段参与比较，不授予数值运算。
        }
        Literal literal = true; // 布尔简写的右侧值。
        if (op && !ReadLiteral(literal)) {
            return false;
        }
        return Emit(FieldTest{op.value_or(FieldOp::Equal), std::string(name), std::move(literal)}, range);
    }

    std::optional<FieldOp> Comparison()
    {
        constexpr std::pair<std::string_view, FieldOp> operators[] = {
            {"==", FieldOp::Equal}, {"!=", FieldOp::NotEqual}, {"<=", FieldOp::LessEqual},
            {">=", FieldOp::GreaterEqual}, {"<", FieldOp::Less}, {">", FieldOp::Greater}
        }; // 先尝试长操作符，避免将 <= 切成两个符号。
        for (const auto& [token, op] : operators) {
            if (Take(token)) {
                return op;
            }
        }
        return std::nullopt;
    }

    // 白名单调用的唯一字段参数，关键字不能当作证据字段。
    bool FieldArgument(TokenRange& field)
    {
        if (!Path(field, ExpressionError::InvalidFieldPath)) {
            return false;
        }
        const auto id = TextAt(field); // 目录绑定按原文大小写。
        if (id == "true" || id == "false" || id == "null") {
            return Fail(ExpressionError::InvalidFieldPath, field);
        }
        return true;
    }

    // 输入变量绑定与普通canonical路径共用准备器，不改变目录、类型或阶段预算。
    std::optional<std::string_view> CanonicalField(TokenRange range)
    {
        const auto path = TextAt(range);
        if (!path.starts_with('$')) {
            return path;
        }
        const auto binding = BindExpressionVariable(path, phase_, catalog_);
        if (binding.availability == VariableAvailability::Bindable ||
            binding.availability == VariableAvailability::NotInPhase) {
            return binding.canonicalField;
        }
        const auto error = binding.availability == VariableAvailability::NotCollected
            ? ExpressionError::VariableNotCollected
            : binding.availability == VariableAvailability::Unsupported
                ? ExpressionError::VariableUnsupported : ExpressionError::UnknownVariable;
        Fail(error, range);
        result_.preparationError = PrepareError::UnknownField;
        return std::nullopt;
    }

    // quality(field) 只能作为有限枚举的相等比较，不生成可执行函数。
    bool QualityComparison()
    {
        TokenRange field{}; // 目录或阶段失败时定位字段参数。
        if (!FieldArgument(field)) {
            return false;
        }
        if (!Take(")")) {
            return Fail(ExpressionError::ExpectedCloseParen, Here());
        }
        SkipSpace();
        const auto operatorSite = Here(); // 缺失或不受支持的比较符位置。
        const auto op = Comparison(); // 只接受 == 或 !=，不赋予状态排序语义。
        if (op != FieldOp::Equal && op != FieldOp::NotEqual) {
            return Fail(ExpressionError::ExpectedQualityComparison,
                op ? TokenRange{operatorSite.begin, position_} : operatorSite);
        }
        SkipSpace();
        const auto stateStart = position_; // 未登记的状态定位到完整字面量。
        std::string state; // 复用普通和逐字字符串的解码规则。
        if (!ReadString(state)) {
            return false;
        }
        const auto quality = QualityByName(state); // 准备时绑定规范的状态枚举。
        if (!quality) {
            return Fail(ExpressionError::InvalidQuality, {stateStart, position_});
        }
        const auto qualityOp = *op == FieldOp::Equal ? FieldOp::QualityEqual : FieldOp::QualityNotEqual; // AST 中的质量比较。
        const auto canonical = CanonicalField(field);
        return canonical && Emit(FieldTest{qualityOp, std::string(*canonical), *quality}, field);
    }

    // 复用原字段绑定、字符串解码与诊断；仅生成声明式正则叶节点。
    bool RegexCall(bool any)
    {
        TokenRange field{}; // 第一个参数必须是当前目录的字段路径。
        if (!FieldArgument(field))
        {
            return false;
        }
        if (!Take(","))
        {
            return Fail(ExpressionError::ExpectedComma, Here());
        }
        SkipSpace();
        const auto patternBegin = position_; // 保留模式原文位置，不以解码后偏移冒充源偏移。
        std::string pattern; // 准备阶段持有一次的模式文本。
        if (!ReadString(pattern))
        {
            return false;
        }
        const TokenRange patternSite{patternBegin, position_}; // 坏模式定位到整个字符串字面量。
        if (!Take(")"))
        {
            return Fail(ExpressionError::ExpectedCloseParen, Here());
        }
        const auto canonical = CanonicalField(field); // 与普通表达式共用别名准入。
        return canonical && Emit(RegexTest{std::string(*canonical), std::move(pattern), any}, patternSite);
    }

    // 唯一lambda是Frames.Any(f => Regex.IsMatch(f.Symbol/Module, "pattern"))。
    // 形参只在本调用有效；直接映射名称集合，不展开逐帧AST或执行用户委托。
    bool FrameAnyCall()
    {
        TokenRange parameter{}; // lambda形参的原文范围。
        if (!Path(parameter, ExpressionError::InvalidFieldPath))
        {
            return false;
        }
        const auto variable = TextAt(parameter); // 不允许成员路径、变量根或关键字作形参。
        if (variable.starts_with('$') || variable.find('.') != variable.npos ||
            variable == "true" || variable == "false" || variable == "null")
        {
            return Fail(ExpressionError::InvalidFieldPath, parameter);
        }
        if (!Take("=>"))
        {
            return Fail(ExpressionError::UnexpectedToken, Here());
        }
        TokenRange call{}; // lambda体必须是固定的Regex.IsMatch调用。
        if (!Path(call, ExpressionError::UnsupportedCall))
        {
            return false;
        }
        const auto name = TextAt(call); // 允许完整标准名，不做动态命名空间解析。
        if ((name != "Regex.IsMatch" && name != "System.Text.RegularExpressions.Regex.IsMatch") || !Take("("))
        {
            return Fail(ExpressionError::UnsupportedCall, call);
        }
        TokenRange member{}; // 只能访问当前lambda形参的Symbol或Module别名。
        if (!Path(member, ExpressionError::InvalidFieldPath))
        {
            return false;
        }
        const auto path = TextAt(member); // 完整核对形参边界，禁止前缀同名变量借用。
        if (!path.starts_with(variable) || path.size() <= variable.size() || path[variable.size()] != '.')
        {
            return Fail(ExpressionError::InvalidFieldPath, member);
        }
        const auto property = path.substr(variable.size() + 1); // 仅此处开放四个稳定成员名。
        std::string_view field; // 输出为同停点已采名称集合的canonical ID。
        if (property == "Symbol" || property == "FunctionName")
        {
            field = "stack.symbols";
        }
        else if (property == "Module" || property == "ModuleName")
        {
            field = "stack.modules";
        }
        else
        {
            return Fail(ExpressionError::InvalidFieldPath, member);
        }
        if (!Take(","))
        {
            return Fail(ExpressionError::ExpectedComma, Here());
        }
        SkipSpace();
        const auto patternBegin = position_; // 正则准备失败仍定位原字符串。
        std::string pattern; // 整个集合共用一次准备的模式，不复制到每一帧。
        if (!ReadString(pattern))
        {
            return false;
        }
        const TokenRange patternSite{patternBegin, position_}; // 两层结束括号分别属于IsMatch和Any。
        if (!Take(")") || !Take(")"))
        {
            return Fail(ExpressionError::ExpectedCloseParen, Here());
        }
        return Emit(RegexTest{std::string(field), std::move(pattern), true}, patternSite);
    }

    // 调用句法只生成字段测试节点，不存在动态成员分派或用户方法。
    bool Call(std::string_view name, TokenRange site)
    {
        if (version_ >= 3)
        {
            if (name == "Regex.IsMatch" || name == "System.Text.RegularExpressions.Regex.IsMatch")
            {
                return RegexCall(false);
            }
            if (name == "Regex.AnyMatch")
            {
                return RegexCall(true);
            }
            if (name == "$stack.Frames.Any" || name == "stack.Frames.Any" || name == "stack.frames.Any")
            {
                return FrameAnyCall();
            }
        }
        if (version_ == 1 && name == "isKnown") {
            return Fail(ExpressionError::UnsupportedCall, site);
        }
        for (const auto& function : Functions) {
            if (name != function.name) {
                continue;
            }
            if (version_ < 3 && function.op == FieldOp::IsNullOrEmpty)
            {
                return Fail(ExpressionError::UnsupportedCall, site);
            }
            TokenRange field{}; // 第一个参数为字段路径。
            if (!FieldArgument(field)) {
                return false;
            }
            Literal literal; // 质量检查无第二参数，文本检查需要字符串。
            if (function.takesText) {
                std::string text; // 已解码的 UTF-8 字面量。
                if (!Take(",")) {
                    return Fail(ExpressionError::ExpectedComma, Here());
                }
                if (!ReadString(text)) {
                    return false;
                }
                literal = std::move(text);
            }
            if (!Take(")")) {
                return Fail(ExpressionError::ExpectedCloseParen, Here());
            }
            const auto canonical = CanonicalField(field);
            return canonical && Emit(FieldTest{function.op, std::string(*canonical), std::move(literal)}, field);
        }
        return Fail(ExpressionError::UnsupportedCall, site);
    }

    std::string_view TextAt(TokenRange range) const
    {
        return source_.substr(range.begin, range.end - range.begin);
    }

    // 其余字面量函数处理整数、布尔、null 和 UTF-8 文本。
    bool ReadLiteral(Literal& value);
    bool ReadNumber(Literal& value);
    bool ReadString(std::string& text);
    bool Escape(std::string& text, std::size_t start);
    bool UnicodeEscape(std::string& text, std::size_t start, std::size_t digits);
    bool HexEscape(unsigned& value, std::size_t digits);

    std::string_view source_; // 调用方持有的原始 UTF-8 字节。
    unsigned version_ = 3; // 显式 profile 决定语法准入，不改变已接受旧表达式的语义。
    std::span<const FieldBinding> catalog_; // 只用于选择数值句法，最终绑定仍由准备器核对。
    Phase phase_ = Phase::Observation; // 字段跨阶段存在不同类型时选择当前定义。
    std::size_t position_ = 0; // 下一个未消费字节。
    ExpressionPreparation result_; // 只在解析完成后发布已准备的谓词。
    std::vector<AstNode> nodes_; // 紧凑后序树，根为最后一个节点。
    std::vector<TokenRange> ranges_; // 与节点一一对应的表达式来源。
};

// 排除用户定义的常量。同名的函数、字段、数字后缀都不能用作右侧字面量。
bool Parser::ReadLiteral(Literal& value)
{
    SkipSpace();
    const auto input = source_.substr(position_); // 尚未消费的右操作数与其后的表达式。
    if (input.empty()) {
        return Fail(ExpressionError::ExpectedLiteral, Here());
    }
    if (input.front() == '"' || input.front() == '@') {
        std::string text; // 字面量解码结果，成功才转交节点。
        if (!ReadString(text)) {
            return false;
        }
        value = std::move(text);
        return true;
    }
    if (Digit(input.front())) {
        return ReadNumber(value);
    }
    TokenRange range{}; // 布尔或 null 关键字的完整位置。
    if (!Path(range, ExpressionError::ExpectedLiteral)) {
        return false;
    }
    const auto keyword = TextAt(range); // 按完整标识符比较，禁止关键字前缀。
    if (keyword == "true" || keyword == "false") {
        value = keyword == "true";
    } else if (keyword == "null") {
        value = std::monostate{};
    } else {
        return Fail(ExpressionError::ExpectedLiteral, range);
    }
    return true;
}

// 数值要求显式u64或v3 UL/LU；v3支持C#二进制和大小写基数前缀，旧profile保留原十进制/0x。
bool Parser::ReadNumber(Literal& value)
{
    const auto start = position_; // 包括前缀与后缀在内的诊断起始位置。
    const auto remaining = source_.substr(position_); // 当前数值及后继token，不复制用户表达式。
    const bool hex = remaining.starts_with("0x") || (version_ >= 3 && remaining.starts_with("0X")); // 大写前缀仅v3。
    const bool binary = version_ >= 3 && (remaining.starts_with("0b") || remaining.starts_with("0B")); // 二进制仅v3。
    const int base = binary ? 2 : hex ? 16 : 10; // from_chars与词法扫描共用基数，不按值大小猜格式。
    if (hex || binary) {
        position_ += 2;
    }
    const auto first = position_; // 去掉基数前缀的第一位。
    std::string digits; // 去除 v3 分隔符后的连续数字，供 from_chars 无损解析。
    bool previousDigit = false; // 分隔符前必须已有数字。
    while (position_ < source_.size()) {
        const char ch = source_[position_]; // 当前数字或分隔符。
        if (NumberDigit(ch, base)) {
            digits.push_back(ch);
            previousDigit = true;
            ++position_;
            continue;
        }
        if (ch == '_') {
            // 数字分隔符只在 v3 开放，且两侧必须是当前基数的数字。
            if (version_ < 3 || !previousDigit || position_ + 1 >= source_.size() ||
                !NumberDigit(source_[position_ + 1], base)) {
                return Fail(ExpressionError::InvalidNumber, {start, position_ + 1});
            }
            previousDigit = false;
            ++position_;
            continue;
        }
        break;
    }
    // 数字部分结束，不允许数字与后缀之间有空白。
    if (first == position_ || digits.empty() || !previousDigit) {
        return Fail(ExpressionError::InvalidNumber, {start, position_});
    }
    std::size_t suffixLength = 0; // 后缀长度，旧 u64 为三字节，v3 UL/LU 为两字节。
    if (source_.substr(position_).starts_with("u64")) {
        suffixLength = 3; // 保留所有已记录 profile 的旧写法及其大小写语义。
    } else if (version_ >= 3 && source_.size() - position_ >= 2 &&
        IsUnsignedLongSuffix(source_.substr(position_, 2))) {
        suffixLength = 2; // 新的 C# 风格后缀只在 v3 生效。
    } else {
        return Fail(ExpressionError::InvalidNumber, {start, position_ + 1});
    }
    position_ += suffixLength;
    if (position_ < source_.size() &&
        (IdentifierStart(source_[position_]) || Digit(source_[position_]))) {
        return Fail(ExpressionError::InvalidNumber, {start, position_ + 1});
    }
    std::uint64_t number = 0; // 通过检查后进入类型化节点的数值。
    const auto end = digits.data() + digits.size(); // 分隔符已去除，检查连续数字是否全宽可表示。
    const auto parsed = std::from_chars(digits.data(), end, number, base);
    if (parsed.ec == std::errc::result_out_of_range) {
        return Fail(ExpressionError::NumericOverflow, {start, position_});
    }
    if (parsed.ec != std::errc{} || parsed.ptr != end) {
        return Fail(ExpressionError::InvalidNumber, {start, position_});
    }
    value = number;
    return true;
}

// 普通字符串采用明确转义表。逐字字符串只处理成对双引号。
bool Parser::ReadString(std::string& text)
{
    SkipSpace();
    const auto start = position_; // 开始引号的位置，包括逐字字符串前缀。
    const bool verbatim = Take("@\""); // 不接受 @ 与引号之间的空白。
    if (!verbatim && !Take("\"")) {
        return Fail(ExpressionError::ExpectedLiteral, Here());
    }
    while (position_ < source_.size()) {
        const auto here = position_; // 处理前记录转义或错误字符起点。
        const char ch = source_[position_++]; // 当前原始字节。
        if (ch == '"') {
            if (!verbatim || position_ == source_.size() || source_[position_] != '"') {
                return true;
            }
            ++position_;
            text.push_back('"');
        } else if (!verbatim && ch == '\\') {
            if (!Escape(text, here)) {
                return false;
            }
        } else {
            // 普通字符串只允许转义后的控制字符。逐字形式允许原始制表和换行。
            if (static_cast<unsigned char>(ch) < 0x20 &&
                !(verbatim && (ch == '\t' || ch == '\r' || ch == '\n'))) {
                return Fail(ExpressionError::InvalidString, {here, position_});
            }
            text.push_back(ch);
        }
    }
    return Fail(ExpressionError::InvalidString, {start, position_});
}

// 转义表从 ASCII 标记生成固定字符。Unicode 解码使用专用标量处理。
bool Parser::Escape(std::string& text, std::size_t start)
{
    if (position_ == source_.size()) {
        return Fail(ExpressionError::InvalidString, {start, position_});
    }
    const char escaped = source_[position_++]; // 反斜杠之后的语法字符。
    switch (escaped) {
    case '\\': text.push_back('\\'); break;
    case '"': text.push_back('"'); break;
    case '\'': text.push_back('\''); break;
    case '0': text.push_back('\0'); break;
    case 'a': text.push_back('\a'); break;
    case 'b': text.push_back('\b'); break;
    case 'f': text.push_back('\f'); break;
    case 'n': text.push_back('\n'); break;
    case 'r': text.push_back('\r'); break;
    case 't': text.push_back('\t'); break;
    case 'v': text.push_back('\v'); break;
    case 'u': return UnicodeEscape(text, start, 4);
    case 'U': return UnicodeEscape(text, start, 8);
    default: return Fail(ExpressionError::UnsupportedEscape, {start, position_});
    }
    return true;
}

// \u 的高低代理项必须相邻配对。\U 直接要求合法标量。
bool Parser::UnicodeEscape(std::string& text, std::size_t start, std::size_t digits)
{
    unsigned scalar = 0; // 最初可能是 UTF-16 高代理项，写入前必须成为合法标量。
    if (!HexEscape(scalar, digits)) {
        return Fail(ExpressionError::InvalidString, {start, position_});
    }
    if (digits == 4 && scalar >= 0xD800 && scalar <= 0xDBFF &&
        source_.substr(position_).starts_with("\\u")) {
        position_ += 2;
        unsigned tail = 0; // 高代理项后必须紧跟有效的低代理项。
        if (!HexEscape(tail, 4) || tail < 0xDC00 || tail > 0xDFFF) {
            return Fail(ExpressionError::InvalidString, {start, position_});
        }
        scalar = 0x10000u + ((scalar - 0xD800u) << 10) + (tail - 0xDC00u);
    }
    if (scalar > 0x10FFFFu || (scalar >= 0xD800 && scalar <= 0xDFFF)) {
        return Fail(ExpressionError::InvalidString, {start, position_});
    }
    AppendScalar(text, scalar);
    return true;
}

// 读取固定长度十六进制转义。格式不符时消费到遇到的首个坏字节之前。
bool Parser::HexEscape(unsigned& value, std::size_t digits)
{
    const auto first = position_; // 方便将验证后的连续十六进制数字直接转换。
    for (std::size_t index = 0; index < digits; ++index) {
        if (position_ == source_.size() || !HexDigit(source_[position_])) {
            return false;
        }
        ++position_;
    }
    const auto end = source_.data() + position_; // 只转换已证明属于本转义的字节。
    const auto parsed = std::from_chars(source_.data() + first, end, value, 16);
    return parsed.ec == std::errc{} && parsed.ptr == end;
}

} // namespace

ExpressionPreparation PreparePredicateExpression(std::string_view source, Phase phase,
    std::span<const FieldBinding> catalog)
{
    if (source.size() > MaxPredicateExpressionBytes) {
        ExpressionPreparation result; // 超长输入不进入词法分析。
        result.error = ExpressionError::TextLimit;
        result.location = Locate(source, {MaxPredicateExpressionBytes, source.size()});
        return result;
    }
    return Parser(source).Run(phase, catalog);
}

ExpressionPreparation PreparePredicateExpression(std::string_view source, Phase phase,
    std::span<const FieldBinding> catalog, std::string_view profile)
{
    if (!IsSupportedPredicateExpressionProfile(profile)) {
        ExpressionPreparation result; // 未识别的版本不生成已准备谓词。
        result.error = ExpressionError::UnsupportedProfile;
        return result;
    }
    if (source.size() > MaxPredicateExpressionBytes) {
        ExpressionPreparation result; // 旧版同样采用有界输入和原位置诊断。
        result.error = ExpressionError::TextLimit;
        result.location = Locate(source, {MaxPredicateExpressionBytes, source.size()});
        return result;
    }
    const unsigned version = profile == "predicate-expr-v1" ? 1u :
        profile == "predicate-expr-v2" ? 2u : 3u; // 支持判定已拒绝未知版本。
    return Parser(source, version).Run(phase, catalog);
}

std::string_view ExpressionErrorId(ExpressionError error) noexcept
{
    switch (error) {
    case ExpressionError::None: return {};
    case ExpressionError::TextLimit: return "expression-byte-limit";
    case ExpressionError::ExpectedPredicate: return "expression-expected-predicate";
    case ExpressionError::ExpectedLiteral: return "expression-expected-literal";
    case ExpressionError::ExpectedCloseParen: return "expression-expected-close-paren";
    case ExpressionError::ExpectedComma: return "expression-expected-comma";
    case ExpressionError::UnexpectedToken: return "expression-unexpected-token";
    case ExpressionError::InvalidFieldPath: return "expression-invalid-field-path";
    case ExpressionError::UnsupportedCall: return "expression-unsupported-function";
    case ExpressionError::InvalidNumber: return "expression-invalid-u64";
    case ExpressionError::NumericOverflow: return "expression-u64-overflow";
    case ExpressionError::InvalidString: return "expression-invalid-string";
    case ExpressionError::UnsupportedEscape: return "expression-unsupported-escape";
    case ExpressionError::NestingLimit: return "expression-nesting-limit";
    case ExpressionError::NodeLimit: return "expression-node-limit";
    case ExpressionError::PreparationFailed: return "expression-preparation-failed";
    case ExpressionError::ExpectedQualityComparison: return "expression-expected-quality-comparison";
    case ExpressionError::InvalidQuality: return "expression-invalid-quality";
    case ExpressionError::ExpectedU64Operands: return "expression-expected-u64-operands";
    case ExpressionError::BitwiseComparisonPrecedence: return "expression-parenthesize-bitwise-before-comparison";
    case ExpressionError::UnsupportedProfile: return "expression-unsupported-profile";
    case ExpressionError::ExpectedConditionalColon: return "expression-expected-conditional-colon";
    case ExpressionError::ExpectedBooleanCondition: return "expression-expected-boolean-condition";
    case ExpressionError::ConditionalBranchTypeMismatch: return "expression-conditional-branch-type-mismatch";
    case ExpressionError::UnknownVariable: return "expression-unknown-variable";
    case ExpressionError::VariableNotCollected: return "expression-variable-not-collected";
    case ExpressionError::VariableUnsupported: return "expression-variable-unsupported";
    case ExpressionError::UnterminatedComment: return "expression-unterminated-comment";
    case ExpressionError::InvalidRegex: return "expression-invalid-regex";
    }
    return "expression-invalid";
}

} // namespace Ksword::BehaviorAnalysis::Rules
