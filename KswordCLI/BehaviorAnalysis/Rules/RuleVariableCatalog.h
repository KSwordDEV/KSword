#pragma once

#include "FilterAst.h"

namespace Ksword::BehaviorAnalysis::Rules {

enum class RuleVariableContext { NativeStop, ApiObservation };

// 静态视图适配，供三端成员补全和结构说明使用；完整元数据见ExpressionVariables.h。
struct RuleVariableDescriptor {
    std::string_view name; // 完整输入变量，例如$process.pid。
    std::string_view canonicalField; // 不可绑定项为空，不构造占位字段。
    FieldType type; // 仅available为true时是可执行标量类型；不可用集合不能据此变成text。
    std::string_view descriptionZh; // 中文成员定义，来自同一变量元数据。
    std::string_view descriptionEn; // 英文成员定义，来自同一变量元数据。
    std::string_view source; // 英文来源/成本说明，全部来自已有快照或同包投影。
    bool available; // 只描述当前情境是否允许绑定，不保证当前事件已采得值。
    std::string_view declaredType; // 展示类型同时覆盖未支持的FrameList/Function，不冒充可执行标量。
    std::string_view sourceZh; // 中文来源说明，与 source 描述同一来源；界面按当前语言二选一，空值时退回英文。
};

// 使用生产NativeStop/API目录生成一次静态说明，不读现场或样本，不改变求值目录。
// NativeStop字段在本调用方的Entry/Return/Observation等阶段沿原入口提供；此视图描述字段结构。
std::span<const RuleVariableDescriptor> RuleVariableCatalog(RuleVariableContext context);

} // namespace Ksword::BehaviorAnalysis::Rules
