#pragma once

#include "ProjectNativeExecution.h"
#include "../Detection/StackBehaviorAnalysis.h"

namespace Ksword::BehaviorAnalysis {

// 同次原异常调试寄存器的纯值序列化/严格读取；缺字段的旧档不补值，不查询现场。
Evidence::JsonValue NativeExceptionDebugContextDocument(
    const std::optional<ks::cli::behavior_analysis::control::NativeExceptionDebugContext>& context);
bool ReadNativeExceptionDebugContextDocument(const Evidence::JsonValue& document,
    ks::cli::behavior_analysis::control::NativeExceptionDebugContext& context);

// 输入原异常队列项、项目ID与可选冻结规则库，输出同事件历史正文；不查询目标或加载规则文件。
Evidence::JsonValue NativeExceptionDocument(std::string_view projectId,
    const ks::cli::behavior_analysis::control::NativeExceptionRecord& record,
    const Detection::StackBehaviorRuleDatabase* database = nullptr,
    const std::optional<Evidence::CapturedProcessImage>& image = std::nullopt,
    const Detection::NativeExceptionContinuationSource* predecessor = nullptr);

// 识别异常事实、实际Continue回执及独立映像入口校验失败，不将它们认证为执行观察。
bool IsNativeExceptionDocument(const Evidence::JsonValue& document);

// 输入历史正文及所属项目/采样，严格核对异常分型、同事件身份、栈与事实分析；不授予控制资格。
bool ValidateNativeExceptionDocument(const Evidence::JsonValue& document,
    std::string_view projectId, std::string_view sampleId);

// 只读历史重复调用诊断复用原异常、回执、帧及来源绑定解析。不能替代原段校验。
std::shared_ptr<const ks::cli::behavior_analysis::control::NativeStopStack>
ReadNativeExceptionHistoryPrefix(const Evidence::JsonValue& document);

// 输入原owner累计coverage、实际待确认条数及退役状态，输出三类原回执共用纯投影；空队列不等于未采。
Evidence::JsonValue NativeExceptionCoverageDocument(
    const ks::cli::behavior_analysis::control::OwnerIdentity& owner,
    const ks::cli::behavior_analysis::control::NativeExceptionCoverage& coverage,
    std::uint64_t pending, bool retired);

// 原串行writer持有的单次冻结事务；未确认前不得替换，成功后仍保留以支持ACK失败重试。
class ProjectNativeExceptionAppend final {
public:
    ProjectNativeExceptionAppend(); // 创建尚未绑定任何记录的事务。
    ~ProjectNativeExceptionAppend(); // 仅释放冻结正文，不删除或改写归档文件。
    ProjectNativeExceptionAppend(ProjectNativeExceptionAppend&&) noexcept;
    ProjectNativeExceptionAppend& operator=(ProjectNativeExceptionAppend&&) noexcept;
    ProjectNativeExceptionAppend(const ProjectNativeExceptionAppend&) = delete;
    ProjectNativeExceptionAppend& operator=(const ProjectNativeExceptionAppend&) = delete;

    bool Prepared() const noexcept; // 是否已有完整冻结正文。
    bool Verified() const noexcept; // 是否已取得刷盘与完整回读核验。

private:
    struct State;
    std::unique_ptr<State> state_; // 独占正文、共享lane坐标和本事务实际写入回执。
    friend ProjectResult PrepareNativeExceptionAppend(const ProjectDocument&, std::uint64_t,
        std::optional<std::uint64_t>, const ks::cli::behavior_analysis::control::NativeExceptionRecord&,
        ProjectNativeExceptionAppend&, const Detection::StackBehaviorRuleDatabase*,
        const std::optional<Evidence::CapturedProcessImage>&,
        const Detection::NativeExceptionContinuationSource*);
    friend ProjectResult WriteNativeException(ProjectDocument&, ProjectNativeExceptionAppend&,
        ProjectNativeExecutionReceipt&);
};

// 输入调用方共享的下一raw-native段号/前序及原队列项，原子准备事务；已有事务返回冲突且保持原文。
ProjectResult PrepareNativeExceptionAppend(const ProjectDocument& project, std::uint64_t ordinal,
    std::optional<std::uint64_t> previousSequence,
    const ks::cli::behavior_analysis::control::NativeExceptionRecord& record,
    ProjectNativeExceptionAppend& transaction,
    const Detection::StackBehaviorRuleDatabase* database = nullptr,
    const std::optional<Evidence::CapturedProcessImage>& image = std::nullopt,
    const Detection::NativeExceptionContinuationSource* predecessor = nullptr);

// 原writer反复提交同一事务；仅真实flushed+ReadNativeExecution精确正文/SHA/端点一致才返回成功。
// 失败不消费原队列、不推进调用方ordinal；已存在但无本事务刷盘证明的文件保持RecoveryRequired。
ProjectResult WriteNativeException(ProjectDocument& project, ProjectNativeExceptionAppend& transaction,
    ProjectNativeExecutionReceipt& out);

} // namespace Ksword::BehaviorAnalysis
