#pragma once

#include "../Control/NativeExecutionEvidence.h"
#include "../../../shared/evidence/EvidenceJson.h"

#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace Ksword::BehaviorAnalysis { struct ArchivedNativeExecution; }

namespace Ksword::BehaviorAnalysis::Detection {

// 仅描述原写→原成功follow→后续精确enter的档内控制来源链，不认证当前映射或写入版本。
enum class NativeImageAssociationGap {
    SourceUnavailable, IdentityMismatch, WriteNotSaved, WriteIncomplete, FollowUnavailable,
    FollowInvalid, FollowSourceMismatch, ExactEntryMismatch, ReorderedEvent, ConflictingWrite,
    MappingContinuityUnknown, ContentVersionUnknown, SourceExplicitlyInvalidated
};

struct NativeImageAssociationArchive {
    std::uint64_t ordinal = 0, sequence = 0, recordOffset = 0, blockOrdinal = 0;
    std::uint64_t endByteOffset = 0, endBlockOrdinal = 0;
    std::string sha256;
};

struct NativeImageSourceInvalidation {
    NativeImageAssociationArchive archive; // 实际承载journal的原段，不当作事件发生段。
    ks::cli::behavior_analysis::control::NativeEventKey event;
    ks::cli::behavior_analysis::control::NativeImageLoadKind kind =
        ks::cli::behavior_analysis::control::NativeImageLoadKind::Other;
    std::optional<std::uint64_t> imageBase; // EXIT无base，作用于同一强owner进程。
    std::optional<ks::cli::behavior_analysis::control::NativeMappingInvalidationObservation> mapping;
};

struct NativeImageMappingEvidence {
    NativeImageAssociationArchive archive;
    ks::cli::behavior_analysis::control::NativeMappingInvalidationObservation observation;
    bool ordered = false; // 原journal中的anchor是否可可靠排序；不以API收包anchor冒发生时间。
};

struct NativeImageWriteExecutionAssociation {
    NativeImageAssociationArchive current;
    std::optional<NativeImageAssociationArchive> writeSource;
    ks::cli::behavior_analysis::control::OwnerIdentity owner;
    std::uint32_t pid = 0, writerTid = 0, executorTid = 0;
    std::uint64_t processCreation = 0, writerCreation = 0, executorCreation = 0;
    std::string processInstanceId, writerThreadId, executorThreadId;
    std::optional<std::uint64_t> writeSequence, followBindingRevision, followEntryAddress, entryAddress;
    std::optional<ks::cli::behavior_analysis::control::NativeEventKey> writeEvent, entryEvent;
    std::optional<ks::cli::behavior_analysis::control::ReleaseRequest> followStop;
    std::string followBindingRequestId;
    bool writeCompleted = false, followConverted = false, entryObserved = false, associated = false;
    std::uint64_t writeAddress = 0;
    std::vector<std::uint8_t> before, after;
    std::optional<bool> entryInWrittenRange, entryInChangedBytes;
    std::vector<NativeImageAssociationGap> gaps;
    std::shared_ptr<const ks::cli::behavior_analysis::control::NativeImageEntryRead> entryRead;
    std::uint64_t sourceModuleBase = 0;
    bool controlSourceLinked = false; // 原控制关系事实保留；显式失效可撤后续关联资格而不抹原来源。
    std::vector<NativeImageSourceInvalidation> sourceInvalidations;
    std::vector<NativeImageMappingEvidence> mappingInvalidationEvidence; // 原API缺实际范围/顺序也保原值；不自动授明确失效。
};

// serializer/strict共用唯一follow字段格式；输入原typed来源，输出非控制历史正文。
Evidence::JsonValue NativeImageWriteFollowDocument(
    const ks::cli::behavior_analysis::control::NativeImageWriteFollowSource& source);
bool ReadNativeImageWriteFollowDocument(const Evidence::JsonValue& value,
    ks::cli::behavior_analysis::control::NativeImageWriteFollowSource& output);
// 顶层可选扩展仅限原execution-v5；旧缺字段成功但不补来源，非法非空字段拒绝。
bool ValidateNativeImageWriteFollowExtension(const Evidence::JsonValue& execution);

class NativeImageWriteAssociationHistory;
using NativeImageWriteAssociationSnapshot = std::shared_ptr<const NativeImageWriteAssociationHistory>;

class NativeImageWriteAssociationHistory final {
public:
    std::uint64_t ConsumedRecords() const noexcept;
    const NativeImageWriteExecutionAssociation* Find(std::uint64_t ordinal) const noexcept;
    // 规范投影必须同时绑定原段物理坐标/SHA、项目及原owner/强对象/event；裸ordinal只供内部查找。
    const NativeImageWriteExecutionAssociation* FindSource(const Evidence::JsonValue& sourceDocument,
        std::uint64_t ordinal) const;
    // 输入同次成功读侧的完整canonical来源及段号；仅精确匹配原终档ref才投影typed来源。
    // 不创建write/entry/关联结果，不读档或当前目标；缺原事实/坐标时返回null。
    Evidence::JsonValue MappingSources(const Evidence::JsonValue& sourceDocument, std::uint64_t ordinal) const;
    // 原strict循环保存的连续性正文及其真实段坐标；原写查找失败保留观察但不授来源关联。
    Evidence::JsonValue ContinuitySources(const Evidence::JsonValue& sourceDocument, std::uint64_t ordinal) const;
private:
    struct State;
    std::shared_ptr<const State> state_;
    friend class NativeImageWriteAssociationBuilder;
};

// 原strict/stackReplay循环一次Consume；同入口也消费execution内loader和终态journal明确失效。
// 不读档、不散列、不另扫历史；仅在同owner/强目标/原backend事件序内划界，缺事件不授连续性。
// Begin借用旧成功快照，首个新增段才复制工作状态；失败/取消不发布，零新增复用原指针。
class NativeImageWriteAssociationBuilder final {
public:
    static NativeImageWriteAssociationBuilder Begin(std::string projectId, std::string sampleId,
        NativeImageWriteAssociationSnapshot previous = {});
    void Consume(const ArchivedNativeExecution& execution, std::uint64_t ordinal);
    NativeImageWriteAssociationSnapshot Finalize(std::uint64_t verifiedThrough, bool complete, bool canceled = false);
private:
    std::string projectId_, sampleId_;
    NativeImageWriteAssociationSnapshot previous_;
    std::shared_ptr<NativeImageWriteAssociationHistory::State> staged_;
    bool finalized_ = false, failed_ = false; // Consume抛错后不可提交其已暂存的部分状态。
};

// 两端详情/复制/导出共用字段源；native正文仍由原sourceDocument拥有。
// 纯终档另附nativeMappingInvalidationSources，不制造imageWriteExecutionAssociation行。
Evidence::JsonValue DescribeNativeImageWriteExecutionAssociation(const NativeImageWriteExecutionAssociation& value);
Evidence::JsonValue WithNativeImageWriteExecutionAssociation(const Evidence::JsonValue& sourceDocument,
    const NativeImageWriteAssociationSnapshot& history, std::uint64_t ordinal);
const char* NativeImageAssociationGapName(NativeImageAssociationGap gap) noexcept;

} // namespace Ksword::BehaviorAnalysis::Detection
