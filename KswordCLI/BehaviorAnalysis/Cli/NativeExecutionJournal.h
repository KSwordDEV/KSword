#pragma once

#include "Protocol.h"
#include "NativeStopMemoryJournal.h"
#include "NativeSessionApiCapture.h"
#include "../Project/ProjectNativeExecution.h"
#include "../../../shared/evidence/NativeExceptionArchive.h"

#include <map>

namespace Ksword::BehaviorAnalysis::Detection { struct StackBehaviorRuleDatabase; }

namespace ks::cli::behavior_analysis {

struct NativeExecutionSaveReply {
    bool ok = false;
    JsonValue result;
};

// 持项目独占写租约至会话结束；控制线程与唯一API worker串行交接，不并发调用。
class NativeExecutionJournal final {
public:
    Ksword::BehaviorAnalysis::ProjectResult Open(const std::wstring& path, std::string_view sampleId);
    const std::string& SampleId() const noexcept { return sampleId_; }
    const std::string& ProjectId() const noexcept { return project_.Info()->projectId; }
    bool DrainSelectedStack(control::NativeDebugOwner& owner);
    JsonValue Describe() const;
    // 原CLI控制线程排空异常，共享raw-native游标；retry仅由显式关闭入口置真。
    bool DrainExceptions(control::NativeDebugOwner& owner, bool retry = false, bool retired = false);
    bool ExceptionsComplete() const { return exceptions_.ReadyToRelease() && !selectedPending_ && !selectedArchiveFailed_ &&
        (!selectedIncomplete_ || selectedLossArchived_) && !selectedEvidencePending_ && !selectedEvidenceFailed_ &&
        !selectedEvidenceIncomplete_ && !selectedEvidenceWaitingForAnchor_; }
    JsonValue DescribeExceptions() const { return exceptions_.Describe(); } // 原详情直接输出冻结状态。
    std::shared_ptr<const Ksword::Evidence::NativeStackInstructionDelivery> LastStackDelivery() const noexcept
    { return exceptions_.LastStackDelivery(); }
    // 输入原采样冻结定义ID及所选绝对模块，输出匹配的非零RVA；不使用项目后来修订或历史停止票据。
    Ksword::BehaviorAnalysis::ProjectResult ResolveImageDefinition(std::string_view definitionId,
        const std::wstring& modulePath, std::uint32_t& rva, std::optional<std::string>& imageSha256,
        std::optional<Ksword::BehaviorAnalysis::BreakpointCondition>& condition);
    NativeExecutionSaveReply Save(const Request& request, bool jsonl,
        const control::OwnerIdentity& identity, control::NativeDebugOwner& owner);
    NativeStopMemoryReply CaptureMemory(const Request& request, bool jsonl,
        const control::OwnerIdentity& identity, control::NativeDebugOwner& owner)
    { return memory_.Capture(request, jsonl, identity, owner); }
    NativeSessionApiReply CaptureApi(const Request& request, bool jsonl,
        const control::OwnerIdentity& identity, control::NativeDebugOwner& owner, const std::atomic_bool& cancel);
    bool RetryApiCleanup(); // 既有关闭入口在原控制线程显式重试全部原API责任，输出是否全清。
    bool ApiCleanupComplete() const; // 只读原控制器缓存，不按PID或文件存在性确认。
    JsonValue DescribeApiCleanup() const; // 输出每份原会话的当前恢复结论，原采集结果不变。

private:
    bool DrainSelectedStackEvidence(control::NativeDebugOwner& owner);
    Ksword::BehaviorAnalysis::ProjectDocument project_;
    std::string sampleId_;
    std::string definitionId_; // 本轮由冻结采样配置解析的定义来源，只有成功解析才登记。
    std::uint64_t nextOrdinal_ = 1;
    std::optional<std::uint64_t> previousSequence_ = 0;
    std::map<std::uint64_t, JsonValue> saved_;
    std::optional<JsonValue> failedWrite_;
    bool resourceFailure_ = false; // 无固定存档额度；写入开始后的资源失败保留原lane，禁止盲目追加。
    Ksword::Evidence::NativeExceptionArchive exceptions_; // 与执行保存共用nextOrdinal_/previousSequence_。
    std::shared_ptr<const control::NativeSelectedStackRecord> selectedPending_;
    Ksword::BehaviorAnalysis::ProjectNativeExecutionReceipt selectedReceipt_;
    bool selectedArchiveFailed_ = false, selectedIncomplete_ = false, selectedChainAdvanced_ = false;
    bool selectedLossArchived_ = false;
    Ksword::BehaviorAnalysis::ProjectResult selectedStatus_;
    std::shared_ptr<const control::NativeSelectedStackEvidence> selectedEvidencePending_;
    Ksword::BehaviorAnalysis::ProjectNativeExecutionReceipt selectedEvidenceReceipt_;
    bool selectedEvidenceFailed_ = false, selectedEvidenceIncomplete_ = false, selectedEvidenceAdvanced_ = false;
    bool selectedEvidenceWaitingForAnchor_ = false;
    std::uint64_t selectedArchivedSequence_ = 0;
    Ksword::BehaviorAnalysis::ProjectResult selectedEvidenceStatus_;
    std::vector<JsonValue> selectedEvidenceDelivered_; // 每份实际strict/队首确认后的同源正文及段坐标，不裁剪。
    NativeStopMemoryJournal memory_;
    std::vector<std::shared_ptr<Ksword::BehaviorAnalysis::NativeBoundApiResult>> apiCaptures_; // 原writer结束前保留每轮API回执和强清退owner。
    std::exception_ptr apiCleanupException_; // 最近显式清退异常独立呈现，不销毁原责任或跳过其它会话。
};

// 只产出历史文档，依次核验前段，不构造活控制请求。
Ksword::BehaviorAnalysis::ProjectResult ReadNativeExecutionChain(
    const Ksword::BehaviorAnalysis::ProjectDocument& project, std::string_view sample,
    std::uint64_t ordinal, Ksword::BehaviorAnalysis::ArchivedNativeExecution& out,
    JsonValue* stackReplay = nullptr,
    const Ksword::BehaviorAnalysis::Detection::StackBehaviorRuleDatabase* currentRules = nullptr); // 当前规则只参与独立结果，不改原文。

} // namespace ks::cli::behavior_analysis
