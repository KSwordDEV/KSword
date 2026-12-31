#pragma once

#include "../Rules/RuleExpression.h"
#include "../../../shared/evidence/EvidenceJson.h"

#include <filesystem>
#include <memory>
#include <string>
#include <vector>

namespace Ksword::BehaviorAnalysis::Detection {

struct StackBehaviorEvidence;
struct StackBehaviorAnalysis;

// Frozen field layouts that were actually written before explicit layout tagging.
// The interpreter charges the entire input view, including unknown fields.
// Bump Current when changing its projection; keep old published layouts frozen.
inline constexpr unsigned StackBehaviorFieldsLegacy = 1;
inline constexpr unsigned StackBehaviorFieldsVector = 2;
inline constexpr unsigned StackBehaviorFieldsCurrent = 3;

// 自有规则的原文、事件分支与准备结果；加载器完整校验后以const数据库发布。
struct StackBehaviorRule {
    std::string id; // 来源JSON中的稳定规则ID，不从显示名称推导。
    std::string eventType; // 规则要求的事实事件种类，不能由异常数字冒充保护事件。
    std::string condition; // 未改写的when原条件，交给共享表达式准备器。
    std::string finding; // 自有规则声明的诊断类别，加载时核对适用事件分支。
    std::string confidence; // 原声明置信度，不表示来源覆盖率或恶意归因。
    Evidence::JsonValue originalRule; // 保留整条来源对象，供三端追溯原条件。
    Rules::ExpressionPreparation preparation; // 编译后的只读谓词及原准备错误位置。
};

// 一次目录/会话入口拥有的冻结库；error非空时禁止发布任何部分成功的规则命中。
struct StackBehaviorRuleDatabase {
    unsigned fieldViewRevision = StackBehaviorFieldsCurrent; // Reader-selected historical layout; never inferred from workUsed.
    std::string profile; // 原包profile，也是本包明确声明的规则集版本身份。
    std::uint64_t schemaVersion = 0; // 原包整数版本，未知或尚未解析时为0。
    std::string sourceSha256; // 对实际解析的同一原字节计算的SHA-256。
    std::string error = "stack-rules-not-loaded"; // 缺失、无效与资源失败均显式保留。
    std::shared_ptr<const std::string> bytes; // 冻结实际读入字节，不依赖mtime或后续磁盘内容。
    Evidence::JsonValue document; // 原包及limitations，供来源追溯，不重新读盘。
    std::vector<StackBehaviorRule> rules; // 容量由实际数组推导，不设固定规则数量门槛。
};

inline constexpr wchar_t StackBehaviorRuleRelativePath[] = L"profiles/stack-behavior-rules.json";

// 输入完整拥有型UTF-8包，输出独立冻结库；失败仍返回本次错误，绝不复用旧成功。
std::shared_ptr<const StackBehaviorRuleDatabase> PrepareStackBehaviorRuleDatabase(std::string bytes,
    unsigned fieldViewRevision = StackBehaviorFieldsCurrent);

// 在会话或目录入口调用一次，传明确路径或读取当前EXE旁profiles；Describe中不得调用加载器。
// 每次显式加载都实际读文件，调用方用返回值替换上一轮库，包括失败结果。
std::shared_ptr<const StackBehaviorRuleDatabase> LoadStackBehaviorRuleDatabase(const std::filesystem::path& path);
std::shared_ptr<const StackBehaviorRuleDatabase> LoadStackBehaviorRuleDatabase();

// 输入同一事件的事实/分级和冻结库，输出拥有型三值结果及来源；不读磁盘或操作目标。
// database为空明确load Unknown；单规则预算沿用共享解释器，耗尽只产生Unknown，不生成命中。
Evidence::JsonValue EvaluateStackBehaviorRules(const StackBehaviorRuleDatabase* database,
    const StackBehaviorEvidence& evidence, const StackBehaviorAnalysis& analysis,
    std::size_t workLimit = Rules::MaxPredicateWork);

} // namespace Ksword::BehaviorAnalysis::Detection
