#pragma once

#include "ProjectRawEvidence.h"
#include "../Control/NativeExecutionEvidence.h"
#include "../../../shared/evidence/EvidenceJson.h"
#include "../../../shared/evidence/CapturedProcessImage.h"

namespace Ksword::BehaviorAnalysis {

struct ProjectNativeExecutionReceipt {
    ks::cli::behavior_analysis::archive::RawEvidenceReceipt raw;
    std::uint64_t ordinal = 0;
    std::string sha256;
    bool verified = false;
    ProjectRawPredecessorChecks predecessorChecks; // 同lane前段固定凭据的实际复用/回读次数。
    std::optional<Evidence::JsonValue> rejectedMetadata; // 原写入前strict拒绝的完整冻结文档，非已归档证据。
};

struct ArchivedNativeExecution {
    // 历史文档只供证据回查，不解码成可调用 Continue 的活控制对象。
    Evidence::JsonValue document;
    std::optional<Evidence::CapturedProcessImage> processImage; // 原生目标已采名称及路径，旧档保持空。
    ks::cli::behavior_analysis::archive::RawEvidenceBoundary end;
    std::string sha256;
    std::uint64_t recordOffset = 0; // 核验回调取得的真实记录头偏移，不以段末端点代替。
    std::uint64_t blockOrdinal = 0; // 真实记录所属 Stored 块。
};

// 只识别执行v1..v5，完整字段及身份仍由ReadNativeExecution核验；页写类型明确排除。
bool IsNativeExecutionDocument(const Evidence::JsonValue& document);
// 与正式writer/reader同一纯值strict；不恢复活控制资格。
bool ValidateNativeExecutionDocument(const Evidence::JsonValue& document, std::string_view projectId, std::string_view sampleId);

// 新事实与执行/页写分型；只读typed record不能解码成NativeControlResult或Continue令牌。
bool IsNativeSelectedStackDocument(const Evidence::JsonValue& document);
Evidence::JsonValue NativeSelectedStackDocument(std::string_view projectId,
    const ks::cli::behavior_analysis::control::NativeSelectedStackRecord& record);
bool ReadNativeSelectedStackDocument(const Evidence::JsonValue& document,
    ks::cli::behavior_analysis::control::NativeSelectedStackRecord& record);
ProjectResult WriteNativeSelectedStackRecord(ProjectDocument& project, std::uint64_t ordinal,
    std::optional<std::uint64_t> previousSequence,
    const ks::cli::behavior_analysis::control::NativeSelectedStackRecord& record,
    ProjectNativeExecutionReceipt& receipt);
// 恢复/ACK独立typed流，与原register/retire共享raw-native物理游标，不改变其逻辑序号。
bool IsNativeSelectedStackEvidenceDocument(const Evidence::JsonValue& document);
Evidence::JsonValue NativeSelectedStackEvidenceDocument(std::string_view projectId,
    const ks::cli::behavior_analysis::control::NativeSelectedStackEvidence& record);
bool ReadNativeSelectedStackEvidenceDocument(const Evidence::JsonValue& document,
    ks::cli::behavior_analysis::control::NativeSelectedStackEvidence& record);
ProjectResult WriteNativeSelectedStackEvidence(ProjectDocument& project, std::uint64_t ordinal,
    std::optional<std::uint64_t> previousSequence,
    const ks::cli::behavior_analysis::control::NativeSelectedStackEvidence& record,
    ProjectNativeExecutionReceipt& receipt);

// 页写事实使用同一raw-native封段，但不属于IsNativeExecutionDocument的执行类型。
bool IsNativeImageWriteDocument(const Evidence::JsonValue& document);
bool IsNativeImageLoadJournalDocument(const Evidence::JsonValue& document);
bool IsNativeDebugThreadEntryDocument(const Evidence::JsonValue& document);
bool ValidateNativeDebugThreadEntryDocument(const Evidence::JsonValue& document,
    std::string_view projectId, std::string_view sampleId);
// 原CREATE停止事实及设防结果，不属于执行文档；沿同一raw-native ordinal完整刷盘回读。
ProjectResult WriteNativeDebugThreadEntry(ProjectDocument& project,
    const ks::cli::behavior_analysis::control::OwnerIdentity& owner, std::uint64_t ordinal,
    std::optional<std::uint64_t> previousSequence,
    const ks::cli::behavior_analysis::control::NativeControlResult& state,
    std::uint64_t mappingGeneration, std::uint32_t memoryType,
    std::string_view disposition, std::uint32_t admissionError, ProjectNativeExecutionReceipt& out);

// 后置事实：引用已刷盘的原CREATE v2，不改写pre-Continue段；strict另核原段身份/坐标。
bool IsNativeDebugThreadContinueDocument(const Evidence::JsonValue& document);
bool ValidateNativeDebugThreadContinueDocument(const Evidence::JsonValue& document,
    std::string_view projectId, std::string_view sampleId);
Evidence::JsonValue NativeDebugThreadContinueDocument(std::string_view projectId,
    const ks::cli::behavior_analysis::control::NativeDebugThreadContinue& result,
    const ProjectNativeExecutionReceipt& createReceipt);
ProjectResult WriteNativeDebugThreadContinue(ProjectDocument& project, std::uint64_t ordinal,
    std::optional<std::uint64_t> previousSequence,
    const ks::cli::behavior_analysis::control::NativeDebugThreadContinue& result,
    const ProjectNativeExecutionReceipt& createReceipt, ProjectNativeExecutionReceipt& out);

// 原writer复用的纯格式入口：只序列化typed冻结值，不检查活owner、不访问目标或写档。
// 调用者不能因格式成功宣称实际采集/来源认证；活保存仍须WriteNativeExecution核验原Held回执。
Evidence::JsonValue NativeExecutionObservationDocument(const ProjectInfo& project,
    const ks::cli::behavior_analysis::control::OwnerIdentity& owner,
    const ks::cli::behavior_analysis::control::NativeExecutionEvidence& observed,
    const std::optional<Evidence::CapturedProcessImage>& image = std::nullopt);
Evidence::JsonValue NativeImageWriteEvidenceDocument(const ProjectInfo& project,
    const ks::cli::behavior_analysis::control::OwnerIdentity& owner,
    const ks::cli::behavior_analysis::control::NativeImageWriteEvidence& observed,
    const std::optional<Evidence::CapturedProcessImage>& image = std::nullopt);

// 活控制回执和历史共用原始字节/解码状态投影；未知地址、宽度、未采字节保留null。
Evidence::JsonValue NativeImageWriteObservationDocument(
    const std::optional<ks::cli::behavior_analysis::control::NativeImageWriteObservation>& observation);

// 输入同次原owner冻结的可空登记来源，返回历史与活回执共用的只读字段文档；不生成控制票据。
Evidence::JsonValue NativeThreadEnrollmentDocument(
    const std::optional<ks::cli::behavior_analysis::control::NativeThreadEnrollment>& enrollment);

// 输入原owner同停点不可变栈，返回CLI/Qt/Light与历史共用的同源字段文档；缺失保持null。
Evidence::JsonValue NativeStopStackDocument(
    const std::shared_ptr<const ks::cli::behavior_analysis::control::NativeStopStack>& stack);

// 活回执与历史使用同一精确映像绑定文档；仅消费原owner冻结值，不查询现场或生成控制票据。
Evidence::JsonValue NativeImageExecutionBindingDocument(
    const ks::cli::behavior_analysis::control::NativeBreakpointBinding& binding);

// 安装失败时原线程寄存器观察的只读文档；未知为null，不按当前线程补采。
Evidence::JsonValue NativeThreadDebugConflictDocument(
    const std::optional<ks::cli::behavior_analysis::control::NativeThreadDebugConflict>& conflict);

// 调用者持项目写租约，在原生会话的串行控制线程显式保存当前执行或映像页写停点。
// state 必须直接来自该活 owner，不接受外来 JSON 或历史停点反序列化。
struct NativeWindowHookSource {
    std::uint32_t sourcePid = 0, sourceTid = 0, hookId = 0;
    std::uint64_t sourceCreation = 0, sourceThreadCreation = 0, sourceSession = 0;
    std::uint64_t operationId = 0, requestedUtc = 0, loadEventSerial = 0;
};
// Original Handoff registration frozen beside the real entry; no control token is decoded from history.
bool ValidateNativeWindowHookExtension(const Evidence::JsonValue& document);
ProjectResult WriteNativeExecution(ProjectDocument& project,
    const ks::cli::behavior_analysis::control::OwnerIdentity& owner, std::uint64_t ordinal,
    std::optional<std::uint64_t> previousSequence,
    const ks::cli::behavior_analysis::control::NativeControlResult& state,
    ProjectNativeExecutionReceipt& out,
    const std::optional<Evidence::CapturedProcessImage>& image = std::nullopt,
    const NativeWindowHookSource* windowHook = nullptr,
    bool resume = false, bool* appendAttempted = nullptr,
    ProjectRawContinuation* continuation = nullptr);
// resume只核对同一冻结停点、段号及本事务的flushed回执；未知尾段不覆盖、不重写。
// continuation只在本段刷盘、strict读回及原文一致后更新；同lane前段失配仍完整重读。
// 同次writer先完整验证冻结文档；刷盘回读逐字相等后复用该语义结果，物理strict和SHA不省略。

// 仅原owner关闭后的不可变loader日志；不要求或生成Held执行停点。共享原raw-native游标。
// resume只回读本事务已刷盘的原段，缺本事务刷盘证明时拒绝覆盖/盲目追加。
// appendAttempted仅在实际Append调用前置真且不清零；前置校验失败不制造未知尾段。
// appendAttempted可选输出在实际Append前置true；前置校验失败不置位，调用者据此保留原段恢复方式。
ProjectResult WriteNativeImageLoadJournal(ProjectDocument& project, std::uint64_t ordinal,
    std::optional<std::uint64_t> previousSequence,
    const std::shared_ptr<const ks::cli::behavior_analysis::control::NativeImageLoadEvidence>& source,
    ProjectNativeExecutionReceipt& out, bool resume = false, bool* appendAttempted = nullptr);

// 同lane读取execution-v1..v5、image-write-v1、loader终态日志、异常或stack记录，严格分型。
// 指令单段只认证结构/原身份/分析，orderedReplayRequired明确要求外层完整有序回放才能使用帧事实。
// 异常缺强资料保持原null和诊断，不被IsNativeExecutionDocument识别为执行；v5强线程须匹配target。
// 旧三字段线程保持原义，精确imageExecution与页写必须有强进程键；不认证外来文件生产者。
// expectedMetadata非空时另核对本段实际原文字节；本公开入口始终完整验证来源语义，不能用期望文本跳过。
ProjectResult ReadNativeExecution(const ProjectDocument& project, std::string_view sampleId,
    std::uint64_t ordinal, std::optional<std::uint64_t> previousSequence, ArchivedNativeExecution& out,
    ProjectRawContinuation* continuation = nullptr, const ProjectRawContinuation* directoryOwner = nullptr,
    std::string_view expectedMetadata = {});

} // namespace Ksword::BehaviorAnalysis
