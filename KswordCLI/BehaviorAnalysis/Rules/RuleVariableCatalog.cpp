#include "RuleVariableCatalog.h"

#include "BehaviorPresetFields.h"
#include "ExpressionVariables.h"
#include "../Control/NativeStopCondition.h"

namespace Ksword::BehaviorAnalysis::Rules {
namespace {

// 字符串与描述符分开构造，所有拥有型存储完成后才创建视图，避免vector扩容使视图悬空。
struct StaticCatalog {
    std::vector<ExpressionVariable> variables;
    std::vector<std::string> names;
    std::vector<RuleVariableDescriptor> descriptors;

    explicit StaticCatalog(std::span<const FieldBinding> fields)
        : variables(DescribeExpressionVariables(Phase::Observation, fields))
    {
        names.reserve(variables.size());
        descriptors.reserve(variables.size());
        for (const auto& variable : variables)
        {
            // 无$根条目显示有限函数名称；准入仍由共享解析器负责。
            names.push_back(variable.root.empty() ? variable.member : variable.root + "." + variable.member);
        }
        for (std::size_t index = 0; index < variables.size(); ++index)
        {
            const auto& variable = variables[index];
            const bool available = variable.availability == VariableAvailability::Bindable;
            // 集合保留实际类型，Frames是有限lambda接收者，Function不是普通值字段。
            const auto type = variable.type == VariableType::Bool ? FieldType::Bool :
                variable.type == VariableType::U64 ? FieldType::U64 :
                variable.type == VariableType::TextList || variable.type == VariableType::FrameList
                    ? FieldType::TextList : FieldType::Text;
            const auto declaredType = variable.type == VariableType::Bool ? "bool" :
                variable.type == VariableType::U64 ? "ulong" :
                variable.type == VariableType::FrameList ? "StackFrame[]" :
                variable.type == VariableType::TextList ? "string[]" :
                variable.type == VariableType::Function ? "function" : "string"; // 展示保留真实类型，和绑定资格分开。
            const std::string_view source = available && !variable.canonicalField.empty() && variable.context == VariableContext::ApiObservation
                ? ApiPresetFieldSource(variable.canonicalField) : std::string_view(variable.sourceEn);
            descriptors.push_back({names[index], available ? std::string_view(variable.canonicalField) : std::string_view{},
                type, variable.descriptionZh, variable.descriptionEn, source, available, declaredType});
        }
    }
};

} // namespace

std::span<const RuleVariableDescriptor> RuleVariableCatalog(RuleVariableContext context)
{
    if (context == RuleVariableContext::NativeStop)
    {
        static constexpr auto fields = ks::cli::behavior_analysis::control::NativeStopConditionFields(Phase::Observation);
        static const StaticCatalog catalog(fields);
        return catalog.descriptors;
    }
    if (context == RuleVariableContext::ApiObservation)
    {
        static const StaticCatalog catalog(ApiPresetBehaviorFields());
        return catalog.descriptors;
    }
    return {};
}

} // namespace Ksword::BehaviorAnalysis::Rules
