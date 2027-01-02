#pragma once

#include "FilterAst.h"
#include "../../../shared/evidence/EvidenceJson.h"

#include <functional>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace Ksword::BehaviorAnalysis::Rules {

// 匹配工作量上限：单条规则与单个事件的全部规则。很长的命令行配上复杂正则需要比普通条件更多的步数；
// 用尽时结果为“未知”并带诊断，不会一直占用采集线程。
inline constexpr std::size_t MaxSandboxRuleWork = 1024 * 1024;
inline constexpr std::size_t MaxSandboxEventWork = 32 * 1024 * 1024;

inline constexpr char kCorrelatedProcessStartSource[] = "ksword-etw-process-create-correlated-v1";

// 仅同条 Kernel-Registry SetValueKey 的原 Status 能确认结果。查询和删除不适用。
enum class RegistrySetState { Other, DescriptorUnknown, StatusUnknown, Failed, Succeeded };

// 单事件字段借用上游严格投影；Known空串与Null、未采、失败分别保留，缺字段默认Unknown。
struct SandboxRuleField {
    std::string_view name; // 原规则Data字段名；允许上游提供data.前缀，查询遵守原别名优先级。
    std::string_view value; // 原字段的规范文本，不从格式化日志猜值。
    Quality quality = Quality::NotCollected; // 只有Known可作为完整字符串比较；Null表示明确不存在。
};

// 所有视图在整个匹配及读取basis期间有效；引擎不保存事件、不补采、不按PID查询现场。
struct SandboxRuleEvent {
    std::string_view eventType, path, commandLine, processName, source; // 原事件顶层身份及文本。
    Quality eventTypeQuality = Quality::NotCollected;
    Quality pathQuality = Quality::NotCollected;
    Quality commandLineQuality = Quality::NotCollected;
    Quality processNameQuality = Quality::NotCollected;
    Quality sourceQuality = Quality::NotCollected;
    std::span<const SandboxRuleField> fields; // Data优先，随后data.别名，最后真实顶部字段；不要求排序。
    bool eligible = false; // 原上游非行为/自身噪声准入结论；不是“字段存在”或“API成功”。
    Quality eligibleQuality = Quality::NotCollected; // 未完成准入判定不能用false冒充已拒绝。
    const Evidence::JsonValue* sourceEvidence = nullptr; // 关联事件的双侧原始引用；仅在本次同步匹配期间借用。
    std::span<const SandboxRuleField> processNames; // 原已归属进程/样本名称集合，可为空，绝不由fileName推断。
    bool processNamesComplete = false; // 排除进程时，无命中但集合不完整仍为Unknown。
    std::string_view imageLoaded; // 仅原 Kernel-Process #5 的模块路径，不借通用 path 或筛选别名。
    Quality imageLoadedQuality = Quality::NotCollected;
    bool fileCreated = false; // 仅 Kernel-File CreateNewFile，保留旧沙箱的 file.etw 类型。
    std::string_view targetFilename; // 原 TDH FileName，不使用筛选路径、摘要或报头。
    Quality targetFilenameQuality = Quality::NotCollected;
    bool fileCreationDescriptorMissing = false; // 旧档只保留 Kernel-File #30 基本描述符，不能确认任务和关键词。
    RegistrySetState registrySet = RegistrySetState::Other;
    std::string_view targetObject; // 仅来自同条已成功设置的绝对键名和值名。
    Quality targetObjectQuality = Quality::NotCollected;
    std::string_view registryDetails; // 已核验的同次成功写入值，独立于事件摘要和旧值。
    Quality registryDetailsQuality = Quality::NotCollected;
};

struct SandboxRuleDiagnostic {
    std::string code; // 稳定诊断ID，如unsupported-regex、unknown-field、budget。
    std::string condition; // 原条件组及字段名，便于主协调直接进入原报告。
    std::string detail; // 原模式/属性或具体原因，不改写规则内容。
    std::size_t byteOffset = 0; // 正则准备错误对应原模式字节坐标。
};

struct SandboxRuleIdentity {
    std::string id, title, titleZh, summary, summaryZh; // 原规则身份及双语原文，不补造翻译。
    std::string severity, confidence, mitreTechniqueId, mitreTechniqueName; // 原分类元数据。
    std::vector<std::string> tags, evidenceFields; // 原证据字段目录及标签，所有结果共享此身份。
};

namespace sandbox_behavior_detail { struct Plan; }

// 只通过Prepare创建不可变实例；无AST巨树、热重载、全局缓存或独立文件加载器。
class SandboxBehaviorRule final {
public:
    [[nodiscard]] const SandboxRuleIdentity& identity() const noexcept;
    [[nodiscard]] const Evidence::JsonValue& originalRule() const noexcept;
    [[nodiscard]] std::span<const SandboxRuleDiagnostic> diagnostics() const noexcept;
    [[nodiscard]] std::span<const std::string> eventTypes() const noexcept; // 原尾部*声明；空或非法组返回空span，整合侧不得据此排除规则。
    explicit SandboxBehaviorRule(std::shared_ptr<const sandbox_behavior_detail::Plan> plan);

private:
    std::shared_ptr<const sandbox_behavior_detail::Plan> plan_; // 准备结果及原JSON唯一共享存储。
    friend struct SandboxRuleEvaluator;
};

using SandboxBehaviorRulePtr = std::shared_ptr<const SandboxBehaviorRule>;

struct SandboxRuleBasis {
    std::string condition, field; // 实际判断的条件组/字段；不是另建的规范事件。
    std::string_view value; // 借用事件原文本，仅在原事件存储存活时有效。
    Quality quality = Quality::NotCollected;
    Truth truth = Truth::Unknown; // 该字段/组的判断，包含exclude取反后的事实。
};

struct SandboxRuleMatch {
    SandboxBehaviorRulePtr rule; // 身份、双语释义及原规则由共享对象提供，避免逐命中复制规则。
    Truth truth = Truth::Unknown;
    std::size_t workUsed = 0;
    std::vector<SandboxRuleBasis> basis; // 本次实际读取及声明evidenceFields，数量受预算限制。
    std::vector<SandboxRuleDiagnostic> diagnostics; // 单条不支持不影响其它规则遍历。
};

// 输入ApiPresetDatabase已有的originalRule对象，不读取文件；格式/正则问题留在单规则诊断。
[[nodiscard]] SandboxBehaviorRulePtr PrepareSandboxBehaviorRule(const Evidence::JsonValue& originalRule);

// 已知假按AND/OR决定结果；缺字段与排除条件沿三值逻辑，预算耗尽返回Unknown及明确诊断。
[[nodiscard]] SandboxRuleMatch MatchSandboxBehaviorRule(const SandboxBehaviorRulePtr& rule,
    const SandboxRuleEvent& event, std::size_t workLimit = MaxSandboxRuleWork);

// 同步按原顺序逐条交付所有三值结果；回调可移动结果，未保留的结果在下一条前销毁。
// 总预算/每条预算与vector入口相同，耗尽后的余项仍逐条交付Unknown；事件及basis借用期不变。
// consume必须可调用；异常直接向调用方传播，不继续交付或重试已消费的规则。
void StreamSandboxBehaviorRules(std::span<const SandboxBehaviorRulePtr> rules, const SandboxRuleEvent& event,
    const std::function<void(SandboxRuleMatch&&)>& consume, std::size_t totalWorkLimit = MaxSandboxEventWork,
    std::size_t perRuleWorkLimit = MaxSandboxRuleWork);

// 兼容拥有型列表，通过同一流式遍历收集同顺序全部结果，不再维护第二套预算循环。
[[nodiscard]] std::vector<SandboxRuleMatch> MatchSandboxBehaviorRules(std::span<const SandboxBehaviorRulePtr> rules,
    const SandboxRuleEvent& event, std::size_t totalWorkLimit = MaxSandboxEventWork,
    std::size_t perRuleWorkLimit = MaxSandboxRuleWork);

} // namespace Ksword::BehaviorAnalysis::Rules
