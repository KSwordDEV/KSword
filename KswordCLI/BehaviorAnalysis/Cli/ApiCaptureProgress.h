#pragma once

#include "Transport.h"
#include "../Project/CooperativeApiCapture.h"
#include "../Project/ProjectApiCheckpoint.h"

#include <optional>
#include <string>

namespace ks::cli::behavior_analysis {

// 输入原writer的有界候选窗口，返回带原包坐标的JSON；供进度及原生会话最终响应共用。
Ksword::Evidence::JsonValue ApiCaptureTransferCandidatesJson(
    const Ksword::BehaviorAnalysis::CooperativeApiTransferReceipt& transfers);

// 输入累计规则回执，返回最后命中的原坐标及双语释义；最终响应和进度共用原命中解释。
Ksword::Evidence::JsonValue ApiCaptureRulesJson(
    const Ksword::BehaviorAnalysis::CooperativeApiRuleReceipt& rules);

// CLI采集进度只旁听原writer；stderr堵塞不能阻止原owner恢复或成为第二个归档写者。
class ApiCaptureProgress final {
public:
    // requested来自显式命令选项；projectId为本轮已打开的项目身份，不查询当前草稿。
    ApiCaptureProgress(bool requested, std::string projectId,
        const Ksword::BehaviorAnalysis::ProjectDocument* document = nullptr);
    // 传入原启动阶段文档，沿同一输出队列发送，避免与运行进度交错成半行JSON。
    void Publish(const Ksword::Evidence::JsonValue& value);
    // 只在原worker调用；返回实际非等待入队结果，失败沿同一droppedFrames统计。
    bool TryPublish(const Ksword::Evidence::JsonValue& value);
    // 传入已发布检查点与规则累计值；只报告已核验坐标，不把收包数当成归档水位。
    void Committed(const Ksword::BehaviorAnalysis::SampleInfo& sample,
        const Ksword::BehaviorAnalysis::ProjectApiCheckpoint& checkpoint,
        const Ksword::BehaviorAnalysis::CooperativeApiRuleReceipt& rules);
    // 传入原控制器的活动快照；该通知不是终态，也不签发继续或停止权限。
    void Transfers(const Ksword::BehaviorAnalysis::CooperativeApiTransferReceipt& transfers);
    // 采集和恢复结束后有限等待stderr排空，返回独立交付摘要；失败不改采集退出码。
    Ksword::Evidence::JsonValue Finish();
    // 给已有对象响应附加旁路交付摘要；不订阅时原样返回，控制响应仍由原stdout传输发送。
    Ksword::Evidence::JsonValue AttachDelivery(Ksword::Evidence::JsonValue result);

private:
    // 每lane只保存最近一次定位和拥有型旁路结果；原段号不进入API规则坐标空间。
    struct SourcePreview {
        std::string sampleId; // 独立lane游标所绑定的采样，切换时清零尝试段号。
        std::string key; // sample、发布定位及规则准备状态组成的去重键。
        std::uint64_t attemptedOrdinal = 0; // 已具备规则库时最后尝试的独立段号，失败也不自动重读。
        Ksword::Evidence::JsonValue source; // 原来源快照，等待首次规则回调时仍可使用。
        Ksword::Evidence::JsonValue result; // 最近有界结果及诊断，独立拥有其字符串。
    };
    // 输入实际sample和原来源快照；只在独立定位变化时读最新段，返回是否产生新旁路值。
    bool PreviewSource(const Ksword::BehaviorAnalysis::SampleInfo& sample,
        const Ksword::Evidence::JsonValue& source, bool network, SourcePreview& cache);
    // 输入两路原快照，输出独立sourceRulePreview帧；异常不能中断原进度或采集清退。
    void PublishSourceRules(const Ksword::BehaviorAnalysis::SampleInfo& sample,
        const Ksword::Evidence::JsonValue& etw, const Ksword::Evidence::JsonValue& network);
    // 输入通知类别、实际采样及纯值正文，输出含连续尝试序号的JSONL进度帧。
    bool Emit(std::string_view kind, const Ksword::BehaviorAnalysis::SampleInfo& sample,
        Ksword::Evidence::JsonValue payload);
    Transport output_; // 复用CLI现有有界输出worker，不读取stdin、不安装第二个控制处理器。
    std::string projectId_; // 打开文档时冻结的项目UUID。
    const Ksword::BehaviorAnalysis::ProjectDocument* document_ = nullptr; // 同worker借用原文档，不新开租约；仅capture-progress传入。
    std::shared_ptr<const Ksword::BehaviorAnalysis::Rules::ApiPresetDatabase> preparedDatabase_; // 与原API求值共享已准备不可变数据库，不重载profile。
    std::string preparedSampleId_; // 数据库指针只服务本次规则回调对应的真实sample。
    SourcePreview etwPreview_, networkPreview_; // 两个lane分别去重和标记跳段，不共享raw序号。
    std::optional<Ksword::BehaviorAnalysis::SampleInfo> committedSample_; // 无自动接管时仍从已发布检查点取得真实采样身份。
    std::optional<Ksword::BehaviorAnalysis::CooperativeApiTransferReceipt> pendingTransfers_; // 首段前尚无采样身份时仅保留最近一次有界窗口。
    bool requested_ = false; // 是否请求进度，不等于stderr实际可用。
    bool started_ = false; // 输出worker是否真正启动。
    std::uint64_t sequence_ = 0; // 已尝试发出的运行进度序号，丢帧后不回收。
    std::uint64_t enqueued_ = 0; // 真正进入输出队列的帧数，不冒充已交付。
    std::uint64_t dropped_ = 0; // 队列满、通道故障或单帧过大而未接纳的通知数。
    std::string handoffSampleId_, handoffKey_; // 只去重同一真实sample已入队的Handoff值，不合并owner代次。
    std::uint64_t handoffSequence_ = 0; // 最近实际入队的完整控制快照所在进度序号，不冒充已交付。
    std::uint64_t unchangedHandoffs_ = 0; // 明确省略的重复正文，不计作通道丢帧。
    std::string ruleSampleId_, ruleKey_; // 原规则累计值/最新坐标相同时复用已入队正文定位。
    std::uint64_t ruleSequence_ = 0; // 丢帧不推进引用，不改变最终规则或原档。
    std::uint64_t candidateCount_ = 0; // 原writer先发布候选回调，检查点通知随后使用同一批累计值。
    std::uint64_t apcCandidateCount_ = 0; // APC候选计数独立于线程创建，不复制完整候选窗口。
    std::uint64_t contextCandidateCount_ = 0; // 上下文候选计数只来自已提交原包，不等于执行次数。
};

} // namespace ks::cli::behavior_analysis
