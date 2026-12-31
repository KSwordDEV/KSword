#pragma once

#include "ProjectNativeExecution.h"
#include "../Control/NativeStackInstructionRecords.h"
#include "../Detection/StackBehaviorRules.h"

namespace Ksword::BehaviorAnalysis {

// 输入原owner不可变队列项与冻结规则库，输出完整历史正文；不访问现场。
Evidence::JsonValue NativeStackInstructionRecordDocument(std::string_view projectId,
    const ks::cli::behavior_analysis::control::NativeStackInstructionRecord& record,
    const Detection::StackBehaviorRuleDatabase* database = nullptr,
    const std::optional<Evidence::CapturedProcessImage>& image = std::nullopt);
bool IsNativeStackInstructionRecordDocument(const Evidence::JsonValue& document);
// 单段严格解码、规范原文/身份及重建分析；帧权威由外层有序replay认证，不能在这里无seed试放一段。
bool ValidateNativeStackInstructionRecordDocument(const Evidence::JsonValue& document,
    std::string_view projectId, std::string_view sampleId);
Evidence::JsonValue NativeStackInstructionCoverageDocument(
    const ks::cli::behavior_analysis::control::NativeStackInstructionCoverageSnapshot& snapshot);

class ProjectNativeStackInstructionAppend final {
public:
    ProjectNativeStackInstructionAppend();
    ~ProjectNativeStackInstructionAppend();
    ProjectNativeStackInstructionAppend(ProjectNativeStackInstructionAppend&&) noexcept;
    ProjectNativeStackInstructionAppend& operator=(ProjectNativeStackInstructionAppend&&) noexcept;
    ProjectNativeStackInstructionAppend(const ProjectNativeStackInstructionAppend&) = delete;
    ProjectNativeStackInstructionAppend& operator=(const ProjectNativeStackInstructionAppend&) = delete;
    bool Prepared() const noexcept;
    bool Verified() const noexcept;
    // 原事务完整strict读回通过后才返回准备时的同一不可变正文；不重新求规则或读目标。
    std::shared_ptr<const Evidence::JsonValue> VerifiedDocument() const noexcept;
private:
    struct State;
    std::unique_ptr<State> state_; // 原writer唯一持有的冻结正文、坐标和真实刷盘证明。
    friend ProjectResult PrepareNativeStackInstructionAppend(const ProjectDocument&, std::uint64_t,
        std::optional<std::uint64_t>, const ks::cli::behavior_analysis::control::NativeStackInstructionRecord&,
        ProjectNativeStackInstructionAppend&, const Detection::StackBehaviorRuleDatabase*,
        const std::optional<Evidence::CapturedProcessImage>&);
    friend ProjectResult WriteNativeStackInstruction(ProjectDocument&, ProjectNativeStackInstructionAppend&,
        ProjectNativeExecutionReceipt&);
};

// 输入同lane下一段与前序，原子发布冻结事务；重试不得重新求值正文或替换原项。
ProjectResult PrepareNativeStackInstructionAppend(const ProjectDocument& project, std::uint64_t ordinal,
    std::optional<std::uint64_t> previousSequence,
    const ks::cli::behavior_analysis::control::NativeStackInstructionRecord& record,
    ProjectNativeStackInstructionAppend& transaction,
    const Detection::StackBehaviorRuleDatabase* database = nullptr,
    const std::optional<Evidence::CapturedProcessImage>& image = std::nullopt);
// 原事务真实写入/刷盘后完整回读正文、SHA与端点；ACK失败只重用同一成功坐标。
ProjectResult WriteNativeStackInstruction(ProjectDocument& project, ProjectNativeStackInstructionAppend& transaction,
    ProjectNativeExecutionReceipt& out);

} // namespace Ksword::BehaviorAnalysis
