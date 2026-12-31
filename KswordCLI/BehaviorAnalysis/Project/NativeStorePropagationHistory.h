#pragma once

#include "ProjectNativeExecution.h"
#include "../Control/NativeStackInstructionRecords.h"
#include "../Detection/NativeStorePropagation.h"

#include <memory>
#include <span>

// 避免共享 history 头接入本模块时产生循环包含；具体读取状态在实现中使用。
namespace Ksword::Evidence {
enum class NativeHistoryState;
struct NativeExecutionHistory;
}

namespace Ksword::BehaviorAnalysis {

enum class NativeStoreHistoryGap {
    OriginalSourceReceiptMissing, SourceReceiptMismatch, SourceReceiptConflict,
    MachineBootNotCollected, CaptureUnavailable, CaptureInvalid, CaptureClockMismatch,
    CaptureEventMismatch, CaptureWindowUnordered, VectorUnsupported, UnsupportedRecord,
    ControlledFactsUnavailable, CompletionUnproven, ScalarInstructionUnsupported
};

struct NativeStoreCaptureTimes {
    std::optional<Detection::FactTime> prepare, dispatch, post;
    std::optional<std::uint64_t> frequency;
    std::string originalDomain;
    std::vector<NativeStoreHistoryGap> gaps;
};

// 将本记录实际 operand RPM 起止转换成包络；缺读取或时钟时不借其它观察时间补值。
NativeStoreCaptureTimes NativeStoreOperandCaptureTimes(
    const ks::cli::behavior_analysis::control::NativeStackInstructionEvidence& evidence);

// MOV/XCHG本地完成统一取原Detection公开结果，不另写decoder或交换求值。
using NativeStoreLocalCompletion = Detection::NativeStoreInstructionEffects;

// 原 writer 可选的内存来源关联。正式历史本地完成不依赖此对象；
// 本对象只可由原 typed 记录和真实写回执构造，不能从外来 JSON 恢复认证资格。
class NativeStoreHistorySourceReceipt final {
public:
    static std::optional<NativeStoreHistorySourceReceipt> FromOwnedInstruction(
        const ProjectInfo& project, const SampleRecord& sample, const ProjectNativeExecutionReceipt& written,
        const ks::cli::behavior_analysis::control::NativeStackInstructionRecord& original,
        const Detection::SampleScope* originalTrustedScope = nullptr);
    static std::optional<NativeStoreHistorySourceReceipt> FromOwnedImageWrite(
        const ProjectInfo& project, const SampleRecord& sample, const ProjectNativeExecutionReceipt& written,
        const ks::cli::behavior_analysis::control::OwnerIdentity& owner,
        const ks::cli::behavior_analysis::control::NativeControlResult& original,
        const Detection::SampleScope* originalTrustedScope = nullptr);

private:
    NativeStoreHistorySourceReceipt() = default;
    std::string project_, sample_, descriptionHash_, kind_;
    ProjectNativeExecutionReceipt written_;
    ks::cli::behavior_analysis::control::OwnerIdentity owner_;
    ks::cli::behavior_analysis::control::NativeEventKey event_;
    ks::cli::behavior_analysis::control::ThreadIdentity thread_;
    std::uint32_t pid_ = 0, tid_ = 0;
    std::uint64_t processCreation_ = 0, threadCreation_ = 0, recordSequence_ = 0;
    std::string request_;
    Evidence::JsonValue originalBody_; // 原 typed facts/imageWrite 正文。
    std::optional<Detection::SampleScope> scope_; // 当前 SampleRecord 缺失时保空，不用 sample/epoch 代替。
    NativeStoreLocalCompletion local_;
    friend struct NativeStoreHistoryReceiptAccess;
};

struct NativeStorePropagationHistoryRecord {
    std::uint64_t ordinal = 0;
    bool originalSourceBound = false;
    bool strictRecordBound = false; // 完整原档身份及 controlled 事实已核对；不表示外部生产者认证。
    NativeStoreLocalCompletion local; // 缺 machine/boot 仍可给本地完成正事实，不授传播资格。
    NativeStoreCaptureTimes capture;
    std::optional<SamplingEnvironment> samplingEnvironment; // 只从本条strict原文恢复，不借sample/其它owner。
    std::vector<NativeStoreHistoryGap> gaps;
};

struct NativeStorePropagationHistory {
    Evidence::NativeHistoryState state = static_cast<Evidence::NativeHistoryState>(0);
    ProjectResult problem;
    std::uint64_t failedOrdinal = 0, verifiedRecords = 0, totalRecords = 0;
    bool hasMore = false; // 分页只完成已核验前缀，不能冒充整个目录快照已读完。
    std::string descriptionHash;
    Detection::NativeStoreAnalysis analysis; // 原有序全量输入及一对一结果，不逐行重扫历史。
    std::vector<NativeStorePropagationHistoryRecord> records;
};

// 原 ReadNativeExecution/Visit 严格成功后单条调用；从原事实重算 local 完成和 RPM 窗口。
// 不读取文件、不扫描前缀，不消费外来 JSON 的 verified 声明；供三端原 SourceDocument 共用。
NativeStorePropagationHistoryRecord ProjectNativeStoreHistoryRecord(
    const ArchivedNativeExecution& record, std::uint64_t ordinal);

// 同条规范分析源，native 正文继续由原历史包装拥有；本函数不另复制整条 native。
Evidence::JsonValue NativeStoreHistoryRecordDocument(const ArchivedNativeExecution& record, std::uint64_t ordinal);

using NativeStoreHistorySnapshot = std::shared_ptr<const NativeStorePropagationHistory>;

// 一轮事务：Begin只借用旧成功快照；Consume仅接原strict loop每段成功值；
// Finalize在整轮Complete后发布新快照。失败/取消返回空，旧快照完全不变。
// 无新增段返回相同shared_ptr。原目录换代从ordinal1重新Consume，或Begin不传previous；
// 续读前缀必须由原reader的封段pin核验，不能单凭段号复用previous。
class NativeStorePropagationHistoryBuilder final {
public:
    static NativeStorePropagationHistoryBuilder Begin(std::string projectId, std::string sampleId,
        std::string descriptionHash, NativeStoreHistorySnapshot previous = {});
    void Consume(const ArchivedNativeExecution& record, std::uint64_t ordinal);
    NativeStoreHistorySnapshot Finalize(const Evidence::NativeExecutionHistory& readStatus,
        const std::function<bool()>& canceled = {});
    std::uint64_t ConsumedRecords() const noexcept;
    // 仅在同次Consume后借用最后新增记录；供目的入口比较复用本地效果，不重算/重扫历史。
    const NativeStorePropagationHistoryRecord& LastConsumedRecord() const;
private:
    NativeStorePropagationHistoryBuilder() = default;
    NativeStoreHistorySnapshot previous_; // 最近成功不可变结果；Begin不复制完整正文。
    std::string descriptionHash_; // 原sample修订摘要，不用于制造scope。
    Detection::SampleScope scope_; // 未采真实 machine/boot 时保持空。
    std::vector<Detection::NativeStoreInput> addedInputs_; // 仅新增段，整次提交才组合一次原前缀。
    std::vector<NativeStorePropagationHistoryRecord> addedRecords_; // 同新增输入一对一。
    bool finalized_ = false;
};

// 用于分页/桌面同一快照的O(1)行定位；不复制native，不触发读取或传播重算。
// originalAfter/limit为真实段号窗口，默认完整；展示窗口不裁掉分析快照。
Evidence::JsonValue DescribeNativeStorePropagationHistoryRecord(
    const NativeStorePropagationHistory& history, std::uint64_t ordinal);

// 显式完整分析入口，只执行原 Visit 一遍；普通分页不能逐行调用此入口。
NativeStorePropagationHistory ReadNativeStorePropagationHistory(const ProjectDocument& project,
    std::string_view sample, std::span<const NativeStoreHistorySourceReceipt> originalReceipts = {},
    const std::function<bool()>& canceled = {});

// 全分析规范文档；完整字节、实际原坐标及 native 原文保留，不作为执行来源。
Evidence::JsonValue DescribeNativeStorePropagationHistory(const NativeStorePropagationHistory& history,
    std::uint64_t originalAfter = 0, std::uint64_t limit = UINT64_MAX);

} // namespace Ksword::BehaviorAnalysis
