#pragma once

#include "FilterAst.h"

namespace Ksword::BehaviorAnalysis::Rules {

// v3 增补有限数值运算和条件运算符，旧表达式与 JSON 字段谓词保持兼容。
inline constexpr std::string_view PredicateExpressionProfile = "predicate-expr-v3";
inline constexpr bool IsSupportedPredicateExpressionProfile(std::string_view profile) noexcept
{
    return profile == PredicateExpressionProfile || profile == "predicate-expr-v2" ||
        profile == "predicate-expr-v1";
}
inline constexpr std::size_t MaxPredicateExpressionBytes = 8192;

// 表达式原文使用 UTF-8。偏移从 0 开始，行与字节列从 1 开始。
struct ExpressionLocation {
    std::size_t offset = 0;
    std::size_t length = 0;
    std::size_t line = 1;
    std::size_t byteColumn = 1;
};

enum class ExpressionError {
    None, TextLimit, ExpectedPredicate, ExpectedLiteral, ExpectedCloseParen,
    ExpectedComma, UnexpectedToken, InvalidFieldPath, UnsupportedCall,
    InvalidNumber, NumericOverflow, InvalidString, UnsupportedEscape,
    NestingLimit, NodeLimit, PreparationFailed, ExpectedQualityComparison, InvalidQuality,
    ExpectedU64Operands, BitwiseComparisonPrecedence, UnsupportedProfile,
    ExpectedConditionalColon, ExpectedBooleanCondition, ConditionalBranchTypeMismatch,
    UnknownVariable, VariableNotCollected, VariableUnsupported, UnterminatedComment, InvalidRegex
};

struct ExpressionPreparation {
    PreparedPredicate predicate; // 仅成功时生成可供现有解释器执行的类型化谓词。
    ExpressionError error = ExpressionError::None; // 稳定的语法或绑定失败类别。
    PrepareError preparationError = PrepareError::None; // 保留目录、类型和阶段的原诊断。
    ExpressionLocation location; // 表达式自身的字节范围，不是 JSON 文件位置。
};

// 解析纯表达式并按调用方明确提供的字段目录及阶段验证。完整消耗输入后才返回谓词。
// 优先级从高到低为 !、~、一元+、显式转换；*/%；+/-；<< >>；关系；相等；&；^；|；&&；||；?:。
// ?: 右结合，条件必须为 bool，两分支必须同为 bool 或同为 u64；根仍须为 bool。
// 已知条件只求值所选分支；未知条件直接返回 Unknown，不求值或合并分支。
// u64 加减乘环绕；无符号右移，位移计数取低六位；除零返回 Unknown 和故障码。
// 不支持一元负号（与 C# ulong 一致）、隐式类型转换、赋值或用户函数。
// 数值叶子为目录中U64字段或十进制/0x十六进制常量；v3另接受0X/0b/0B、数字内_、大小写UL/LU后缀。
// 二进制与其它基数均按完整u64范围解析，不截短高位；括号可包任意子表达式。
// v3显式转换支持(byte)/(ushort)/(uint)/(ulong)及(System.Byte)/(System.UInt16)/(System.UInt32)/(System.UInt64)。
// 转换与一元操作同优先级，只接u64子树，分别保留低8/16/32/64位，结果仍为u64；对应类型.MaxValue是u64常量。
// v3的string/String/System.String.IsNullOrEmpty仅接当前阶段登记文本字段，Known空或Null为真，非空为假，其它质量为Unknown。
// &、^、| 接受同为 u64 或同为 bool 的两侧，bool 路径非短路；混合类型拒绝。
// v3的==/!=也接受两个bool子树，支持字段间或括号谓词比较；任一未知即Unknown，bool不支持大小比较。
// v3文本字段可直接使用left.field ==/!= right.field；区分大小写，显式null可比较，其它未知质量返回Unknown。
// 数值位运算参与比较时加括号：mask & 1u64 != 0u64 必须写为 (mask & 1u64) != 0u64。
// isKnown 仅匹配 known，quality(field) 可与规范状态名做 == 或 != 比较。
// v3的$root.member只绑定ExpressionVariables目录中的canonical字段，不增加样本或执行语法。
// v3支持//行注释和/*块注释*/，诊断仍指向UTF-8原文；不改写调用方保存的表达式。
// v3正则仅限已登记文本Regex.IsMatch和名称集合Regex.AnyMatch；模式为256字节以内ASCII子集。
// $stack.Frames.Any(f => Regex.IsMatch(f.Symbol/Module, "pattern"))为唯一帧lambda形态。
// 程序准备一次、匹配消费原工作预算；不支持的模式准备失败，不支持的输入及缺失帧保持Unknown。
ExpressionPreparation PreparePredicateExpression(std::string_view source, Phase phase,
    std::span<const FieldBinding> catalog);

// 读取归档中的显式语义版本；v1/v2 按原句法准入，不开放 v3 数值运算或 ?:。
// v1 也不开放 v2 才引入的 isKnown/quality；未知版本拒绝而不猜测。
ExpressionPreparation PreparePredicateExpression(std::string_view source, Phase phase,
    std::span<const FieldBinding> catalog, std::string_view profile);

// 返回稳定英文诊断 ID，供外层 JSON 或界面回执引用。
std::string_view ExpressionErrorId(ExpressionError error) noexcept;

} // namespace Ksword::BehaviorAnalysis::Rules
