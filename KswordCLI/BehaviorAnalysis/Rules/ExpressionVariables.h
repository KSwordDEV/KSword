#pragma once

#include "FilterAst.h"

namespace Ksword::BehaviorAnalysis::Rules {

// 目录只描述输入绑定，不持有样本，也不进行现场查询或表达式执行。
enum class VariableContext { FieldCatalog, NativeStop, ApiObservation };
enum class VariableAvailability { Bindable, NotInPhase, NotCollected, Unsupported, Unknown };
enum class VariableType { Bool, U64, Text, FrameList, Function, TextList };
enum class VariableCost { None, ExistingSnapshot, ExistingObservation };

struct ExpressionVariableRoot {
    std::string_view root; // 包含$，成员通过点号连接。
    std::string_view descriptionZh;
    std::string_view descriptionEn;
};

struct ExpressionVariable {
    std::string root;
    std::string member;
    std::string canonicalField; // 不可绑定项为空，绝不构造虚拟字段。
    VariableType type = VariableType::U64;
    std::string descriptionZh;
    std::string descriptionEn;
    std::string sourceZh;
    std::string sourceEn;
    VariableCost cost = VariableCost::None;
    Phase phase = Phase::Observation; // 来源字段的真实登记阶段。
    VariableContext context = VariableContext::FieldCatalog;
    VariableAvailability availability = VariableAvailability::Unknown;
};

struct ExpressionVariableBinding {
    std::string_view canonicalField; // 借用传入目录的稳定ID，保持原AST和单份samples。
    VariableAvailability availability = VariableAvailability::Unknown;
};

// 静态根定义用于结构帮助；成员由调用方当前字段目录投影，不依赖当前数据行。
std::span<const ExpressionVariableRoot> ExpressionVariableRoots() noexcept;
VariableContext ExpressionVariableContext(std::span<const FieldBinding> catalog) noexcept;
// 返回拥有型说明，适用于Qt、Win32、CLI补全；不会扩充原字段目录或增加字段预算。
std::vector<ExpressionVariable> DescribeExpressionVariables(Phase phase,
    std::span<const FieldBinding> catalog);
// 大小写敏感；只接受目录投影出的完整$root.member，未知或不适用项严格拒绝。
ExpressionVariableBinding BindExpressionVariable(std::string_view path, Phase phase,
    std::span<const FieldBinding> catalog) noexcept;

} // namespace Ksword::BehaviorAnalysis::Rules
