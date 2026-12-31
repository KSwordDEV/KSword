#pragma once

#include "ApiTransferCandidateWindow.h"
#include "ApiProcessCreateFields.h"
#include "ApiSectionMapProjection.h"
#include "../../KswordCLI/BehaviorAnalysis/Detection/NativeTransferAssociation.h"
#include "../../KswordCLI/BehaviorAnalysis/Detection/NativeSectionMapAssociation.h"
#include "../../KswordCLI/BehaviorAnalysis/Detection/NativeImageWriteExecutionAssociation.h"
#include "../../KswordCLI/BehaviorAnalysis/Detection/NativeExecutionEntryRead.h"
#include "../../KswordCLI/BehaviorAnalysis/Project/ProjectNativeException.h"

#include <functional>
#include <deque>
#include <optional>
#include <vector>
#include <memory>
#include <algorithm>
#include <map>
#include <stdexcept>
#include <tuple>

namespace Ksword::BehaviorAnalysis::Detection { struct StackBehaviorRuleDatabase; }
namespace Ksword::BehaviorAnalysis { struct NativeStorePropagationHistory; }

namespace Ksword::Evidence {

// AATR1原包的唯一JSON字段文档；缺有效位保持null，不要求已经存在原生执行关联。
JsonValue ApiThreadResumeSourceDocument(const ApiThreadResumeFieldsV1& fields, ApiThreadResumeOutcome outcome);

// AACT1原返回的唯一字段源；caller/请求ABI/实际目标machine与核验状态分列，旧档不补核验。
JsonValue ApiContextSourceDocument(const ApiContextFieldsV1& fields, ApiContextOutcome outcome);

// AACR1的唯一规范字段源；调用前请求没有返回、耗时或已接受结论，也不声明最终恢复IP。
JsonValue ApiContextRestoreSourceDocument(const ApiContextRestoreFieldsV1& fields);

// 输入同包APC1及精确返回成功位，输出创建事实；Ready和执行观察独立保持未知。
JsonValue ApiProcessCreateSourceDocument(const ApiProcessCreateFieldsV1& fields, bool succeeded);

enum class NativeHistoryState { NotRequested, Complete, Failed, Limited, Canceled };

// 由原reader会话持有，副本共享已提交的不可变前缀；追加在工作副本成功后才替换。
// 内部保留Replay、封段只读pin、store及映像关联分析快照；显式完整历史不传本游标。
class NativeExecutionHistoryCursor final {
public:
    struct State; // 实现只在cpp可见，不把目录句柄暴露给桌面层。
    void Reset() noexcept { state_.reset(); }
private:
    std::shared_ptr<State> state_; // 成功前缀的生命周期随caller会话结束。
    friend struct NativeExecutionHistoryCursorAccess;
};

// 共享投影复用格式模块的精确分型，不维护第二份协议种类或正文验证。
using BehaviorAnalysis::IsNativeExceptionDocument;

// 输入格式模块已核验的异常正文，投影原栈预算/可信前缀/停止诊断及行为质量和上下文边界；
// 原来源字段缺失时保持缺失，不重算原行为分析或规则，不复制帧/规则/证明数组，不补执行字段。
// stack.repeatedCallSequence 单列有界读回派生：同事件可信前缀内的相邻PC重复，不改原递归真值。
JsonValue NativeExceptionHistorySummary(const JsonValue& document);

// 状态独立于 API 主读回执；完整空链、坏链和窗口限额不会互相冒充。
struct NativeExecutionHistory {
    NativeHistoryState state = NativeHistoryState::NotRequested; // 本次原生链读取状态。
    BehaviorAnalysis::ProjectResult problem; // 失败的精确项目错误与阶段。
    std::uint64_t failedOrdinal = 0; // 坏段或首个超预算段。
    std::vector<BehaviorAnalysis::ArchivedNativeExecution> records; // 从首段验证链后保留的本页原文，真实起点为firstOrdinal。
    std::vector<JsonValue> stackReplay; // 与records同序的有序栈核对结果；非stack为空，原文不改写。
    JsonValue stackReplayProblem; // 首个Rejected独立保存，即使整页草稿已丢弃仍能诊断原因。
    std::uint64_t firstOrdinal = 1; // 本页首条原始段号，不由保留窗口索引冒充。
    std::uint64_t totalRecords = 0; // 本轮目录快照的实际连续段数，不代表全部已读取。
    std::uint64_t verifiedRecords = 0; // 从首段核验到本页末尾的真实记录数。
    std::uint64_t reusedRecords = 0; // 同一封段pin下复用的成功前缀；显式全读恒为0。
    std::uint64_t nextAfter = 0; // 本页最后已核验段，供下一页显式续读。
    bool hasMore = false; // 目录内仍有后续段，与采集丢失或UI显示裁剪无关。
    std::shared_ptr<const BehaviorAnalysis::NativeStorePropagationHistory> storePropagationHistory; // 同次strict循环成功发布的完整分析前缀。
    BehaviorAnalysis::Detection::NativeImageWriteAssociationSnapshot imageWriteAssociationHistory; // 同一成功前缀的映像写后入口关联，不授映射连续性或内容版本。
    std::shared_ptr<const BehaviorAnalysis::Detection::NativeDestinationEntryHistory::State> destinationEntryHistory; // 原store与真实入口RPM的同循环比较快照。
};

// 将同轮成功快照的真实段分析接入原来源文档；不读取文件，也不重算历史。
JsonValue WithNativeStorePropagationHistory(const JsonValue& source,
    const std::shared_ptr<const BehaviorAnalysis::NativeStorePropagationHistory>& history, std::uint64_t ordinal);

// 在已有后台项目任务中调用；只读同采样 raw-native，逐段传递前一序号。
NativeExecutionHistory ReadNativeExecutionHistory(const BehaviorAnalysis::ProjectDocument& project,
    std::string_view sample, const std::function<bool()>& canceled = {});

// 回调只借用当前已核验段及真实段号；需要详情的消费者自行保留同一不可变sourceDocument。
using NativeExecutionHistoryVisitor = std::function<void(const BehaviorAnalysis::ArchivedNativeExecution&, std::uint64_t)>;

// 从首段验证链到after，再保留下一页；不接受未经核验的外来sequence作为链锚点。
// 可选currentRules只重算请求页中Verified的栈段；原文和原规则结果保持不变。
// verifiedPrefix 仅借用页前已验证段，供本次查询维护跨页状态。失败时丢弃状态。
// pagePrefix 仅供本次查询随后按需续验全档。只保留有界前缀及其只读句柄，无法固定时仍按原路径读页。
inline constexpr std::uint64_t NativePagePrefixLimit = 128;
NativeExecutionHistory ReadNativeExecutionHistoryPage(const BehaviorAnalysis::ProjectDocument& project,
    std::string_view sample, std::uint64_t after, std::uint64_t limit,
    const std::function<bool()>& canceled = {},
    const BehaviorAnalysis::Detection::StackBehaviorRuleDatabase* currentRules = nullptr,
    const NativeExecutionHistoryVisitor& verifiedPrefix = {}, NativeExecutionHistoryCursor* pagePrefix = nullptr);

// 流式桌面适配沿同一次核验循环接收栈可信状态，不另扫前缀、不重读JSON或散列。
using NativeExecutionProjectedVisitor = std::function<void(
    const BehaviorAnalysis::ArchivedNativeExecution&, std::uint64_t, const JsonValue&)>;
NativeExecutionHistory VisitNativeExecutionHistoryProjected(const BehaviorAnalysis::ProjectDocument& project,
    std::string_view sample, const NativeExecutionProjectedVisitor& visitor,
    const std::function<bool()>& canceled = {}, NativeExecutionHistoryCursor* callerOwned = nullptr);

// 从首段完整核验目录快照内的链，逐段同步消费；返回状态/水位，records始终为空。
// 回调结果在返回Complete前仅为草稿；失败或取消必须丢弃，不发布已经消费的部分链。
// 传入同次 pagePrefix 时，仅回调已固定前缀之后的段。目录或采样不符时仍从首段开始，reusedRecords 为零。
NativeExecutionHistory VisitNativeExecutionHistory(const BehaviorAnalysis::ProjectDocument& project,
    std::string_view sample, const NativeExecutionHistoryVisitor& visitor,
    const std::function<bool()>& canceled = {}, NativeExecutionHistoryCursor* pagePrefix = nullptr);

// 两端共用同一份规范来源文档，native包含完整原文；API双方摘要各属原ref，空值输出null。
JsonValue NativeExecutionSourceDocument(int kind, const BehaviorAnalysis::Detection::EvidenceRef* write,
    const BehaviorAnalysis::Detection::EvidenceRef& request,
    const BehaviorAnalysis::ArchivedNativeExecution& execution, std::uint64_t ordinal,
    const BehaviorAnalysis::Detection::ArchivedGraphRecord& requestRecord, std::optional<std::uint64_t> writeOffset,
    std::string_view mappingSha256 = {}, std::string_view writeSha256 = {}, std::string_view requestSha256 = {},
    std::optional<std::pair<std::uint64_t, std::uint64_t>> writtenRange = {});

// 单独的历史观察没有API请求；两端按这些物理坐标恢复选择，完整文档只供读取。
struct NativeExecutionHistoryEntry {
    std::uint64_t nativeOrdinal = 0; // raw-native的真实段号。
    std::uint64_t nativeSequence = 0; // 该段原记录序号。
    std::uint64_t nativeRecordOffset = 0; // 核验得到的记录头偏移。
    std::string nativeSha256; // 原段摘要，防止同坐标内容变化后沿用选择。
    JsonValue sourceDocument; // 同一归档文档用于详情、复制与导出。
};

// 输入已核验的段及真实段号，输出独立历史来源；不创建API关联或活控制令牌。
NativeExecutionHistoryEntry NativeExecutionHistorySource(
    const BehaviorAnalysis::ArchivedNativeExecution& execution, std::uint64_t ordinal,
    const JsonValue& stackReplay = {});

// 归档到下一次显式执行的纯参数草稿；没有owner、事件票据或现场内存资格。
struct NativeExecutionSiteDraft {
    std::uint32_t pid = 0; // 原生观察所属的进程编号，不从API句柄或当前PID反查。
    std::uint64_t creationFileTime = 0; // 与PID配对的原创建FILETIME。
    std::uint64_t address = 0; // 实际指令地址，范围模式则为原已纳入NX范围起点。
    std::uint64_t rangeBytes = 0; // 零为单地址，非零为包含该指令的原NX范围。
    std::string projectId, sampleId; // 原证据项目与采样，不自动成为下一轮采样身份。
    std::uint64_t nativeOrdinal = 0; // 来源raw-native段号，供草稿展示与追溯。
    std::string nativeSha256; // 来源段摘要，与下一次现场内存版本无关。
};

// 输入已发布的原生历史/一致性来源及显式范围模式，成功返回草稿；不访问目标。
// 仅原v3私有执行绑定可用；范围必须来自已纳入范围且包含实际指令，不扩大或对齐补页。
std::optional<NativeExecutionSiteDraft> PrepareNativeExecutionSiteDraft(const JsonValue& source, bool range);

// 输入纯值草稿，输出原execution-group --sites接受的v1单成员文件对象；来源独立保留在上层。
JsonValue NativeExecutionDraftSites(const NativeExecutionSiteDraft& draft);

// 输入两次发布的历史叶项，返回物理来源是否相同；不按PID或树下标认领旧选择。
inline bool SameNativeExecutionHistory(const NativeExecutionHistoryEntry& left,
    const NativeExecutionHistoryEntry& right)
{
    return left.nativeOrdinal == right.nativeOrdinal && left.nativeSequence == right.nativeSequence &&
        left.nativeRecordOffset == right.nativeRecordOffset && left.nativeSha256 == right.nativeSha256;
}

template<typename Row>
struct ApiNativeExecutionCandidate {
    int kind = 0; // 0创建、1 APC、2上下文、3内存范围、4恢复线程、5 AACR1、6 AACB1观察。
    std::optional<Row> write; // 有写入链时保留原行；独立入口/范围关联不补造写入。
    Row request; // 实际 API 请求原行，支持主表窗口之外定位。
    std::uint64_t nativeOrdinal = 0; // 独立 raw-native 的真实段号。
    std::uint64_t nativeSequence = 0; // 原生记录的真实序号。
    std::uint64_t nativeRecordOffset = 0; // 原生记录头在已核验段中的真实偏移。
    std::string nativeSha256; // 同坐标文件替换后不能静默继承旧选择。
    JsonValue sourceDocument; // 两端选择详情唯一规范源，保留原始声明和所有边界。
    std::optional<BehaviorAnalysis::Detection::EvidenceRef> sectionMapping; // 节历史迟到时只刷新该原map详情，不重读native。
    std::optional<BehaviorAnalysis::Detection::EvidenceRef> contentWrite, contentRequest;
};

template<typename Row>
struct ApiNativeExecutionProjection {
    NativeHistoryState state = NativeHistoryState::NotRequested; // 原生读取结果，独立于候选数量。
    BehaviorAnalysis::ProjectResult problem; // 本次失败原因，不掩盖 API 已成功读取的前缀。
    JsonValue stackReplayProblem; // 拒绝的派生保留明确Rejected状态；不作为候选或肯定分析发布。
    std::uint64_t failedOrdinal = 0; // 坏段或限额位置。
    std::uint64_t verifiedNativeCount = 0; // 实际通过核验的原生记录总数。
    std::uint64_t candidateCount = 0; // 当前 API 窗口内全部匹配数，包含结果裁剪。
    std::uint64_t evictedMaps = 0; // 兼容字段名：范围与独立入口请求输入的累计淘汰数。
    std::deque<ApiNativeExecutionCandidate<Row>> candidates; // 最近 512 个一致性候选，常数开销淘汰旧项。
    std::deque<NativeExecutionHistoryEntry> observations; // 最近512条独立观察，匹配不到API也保留。
};

// 原reader拥有展示窗口与API输入身份；完整store分析通过history成功快照共享，不另复制正文。
template<typename Row>
struct ApiNativeExecutionReadCursor {
    struct Input {
        int kind = 0; // 候选类型防同一请求在不同关联分支间误复用。
        BehaviorAnalysis::Detection::EvidenceRef write, request; // 原包双方的完整来源坐标。
        std::string writeSha256, requestSha256; // 各属原包的已核验摘要。
        std::optional<BehaviorAnalysis::Detection::ApiWriteContentLineage> content; // Later boundaries invalidate cached future comparisons.
        bool operator==(const Input&) const = default;
    };
    NativeExecutionHistoryCursor history; // 成功前缀的Replay与封段pin。
    std::vector<Input> inputs; // 与当前有界API候选严格同序。
    std::vector<std::shared_ptr<const BehaviorAnalysis::Detection::SectionViewReplayResult>> sectionViewHistories; // 与maps同序的不可变成功前缀，独立于native链身份。
    std::string projectId, sampleId, machineId, bootId; // 匹配器使用的完整采样范围。
    ApiNativeExecutionProjection<Row> projection; // 最近成功的原展示投影。
};

// 输入当前已核验段、真实段号及原API候选，累积同一投影；仅展示deque淘汰旧项，匹配计数全量保留。
// 旧整批接口与流式读端共用此单段消费方法，不改变关联、详情或复制导出的规范来源。
template<typename Row>
void AppendApiNativeExecutionProjection(
    const BehaviorAnalysis::Detection::SampleScope& scope,
    const BehaviorAnalysis::ArchivedNativeExecution& native, std::uint64_t ordinal,
    ApiNativeExecutionProjection<Row>& result,
    const std::vector<ApiTransferCandidateRows<Row>>& threads,
    const std::vector<ApiApcCandidateRows<Row>>& apcs,
    const std::vector<ApiContextCandidateRows<Row>>& contexts,
    const std::vector<ApiSectionMapCandidateRow<Row>>& maps,
    std::vector<BehaviorAnalysis::Detection::EvidenceRef>& matchedRequests,
    const JsonValue& stackReplay = {})
{
    namespace detection = BehaviorAnalysis::Detection;
    matchedRequests.clear(); // 当前事件去重集合；复用本轮容量，不让旧事件阻止当前关联或逐段重新分配。
    // 每个候选保存类型、双方原坐标和独立原生坐标；绝不建立跨来源 QPC 排序。
    const auto append = [&](int kind, const Row* write, const Row& request,
        const detection::EvidenceRef* writeRef, const detection::EvidenceRef& requestRef,
        const detection::ArchivedGraphRecord& requestRecord,
        const BehaviorAnalysis::ArchivedNativeExecution& execution, std::uint64_t sourceOrdinal,
        std::string_view mappingSha256 = {}, std::string_view writeSha256 = {}, std::string_view requestSha256 = {},
        std::shared_ptr<const detection::SectionViewReplayResult> sectionViews = {},
        std::optional<std::pair<std::uint64_t, std::uint64_t>> writtenRange = {},
        const std::optional<detection::ApiWriteContentLineage>& content = {})
    {
        if (result.candidateCount == UINT64_MAX)
        {
            throw std::overflow_error("native-execution-candidate-count"); // 真实计数耗尽必须使本轮失败，不能回绕为零。
        }
        ++result.candidateCount;
        if (writeRef)
        {
            matchedRequests.push_back(requestRef);
        }
        if (result.candidates.size() == 512)
        {
            result.candidates.pop_front();
        }
        result.candidates.push_back({kind, write ? std::optional<Row>(*write) : std::nullopt,
            request, sourceOrdinal, execution.end.lastSequence, execution.recordOffset, execution.sha256,
            NativeExecutionSourceDocument(kind, writeRef, requestRef, execution, sourceOrdinal, requestRecord,
                write ? std::optional<std::uint64_t>(write->offset) : std::nullopt,
                mappingSha256, writeSha256, requestSha256, writtenRange), {}}); // 不从native段摘要推造API来源摘要。
        if (writeRef) {
            result.candidates.back().contentWrite = *writeRef;
            result.candidates.back().contentRequest = requestRef;
            auto fields = *result.candidates.back().sourceDocument.asObject();
            fields.emplace_back("apiWriteByteComparison", detection::CompareApiWriteDestination(scope, *writeRef,
                requestRef, content, requestRecord, execution));
            result.candidates.back().sourceDocument = JsonValue::makeObject(std::move(fields));
        }
        if (requestRecord.apiSectionMap)
        {
            auto& candidate = result.candidates.back(); // 原map身份单独保留，供新终段历史刷新同一详情。
            candidate.sectionMapping = requestRef;
            if (sectionViews)
                candidate.sourceDocument = detection::WithSectionViewMigrationCandidates(
                    candidate.sourceDocument, *sectionViews, requestRef);
        }
    };
    if (result.observations.size() == 512)
    {
        result.observations.pop_front();
    }
    result.observations.push_back(NativeExecutionHistorySource(native, ordinal, stackReplay));
    if (IsNativeExceptionDocument(native.document) || !BehaviorAnalysis::IsNativeExecutionDocument(native.document))
    {
        return; // 异常/继续回执及页写只进历史，不生成任何执行关联。
    }
    for (const auto& pair : threads)
    {
        if (detection::AssociateNativeTransfer(scope, pair.link, pair.requestRecord, native, ordinal))
        {
            append(0, &pair.write, pair.threadCreate, &pair.link.write, pair.link.threadCreate,
                pair.requestRecord, native, ordinal, {}, pair.writeSha256, pair.requestSha256, {},
                std::pair{pair.link.writtenAddress, pair.link.writtenBytes}, pair.link.content);
        }
    }
    // APC与上下文分别按原线程代次、实际指令地址及共享核心的精确约束匹配。
    for (const auto& pair : apcs)
    {
        if (detection::AssociateNativeApcTransfer(scope, pair.link, pair.requestRecord, native, ordinal))
        {
            append(1, &pair.write, pair.queue, &pair.link.write, pair.link.queue,
                pair.requestRecord, native, ordinal, {}, pair.writeSha256, pair.requestSha256, {},
                std::pair{pair.link.writtenAddress, pair.link.writtenBytes}, pair.link.content);
        }
    }
    for (const auto& pair : contexts)
    {
        if (detection::AssociateNativeContextTransfer(scope, pair.link, pair.requestRecord, native, ordinal))
        {
            append(2, &pair.write, pair.context, &pair.link.write, pair.link.context,
                pair.requestRecord, native, ordinal, {}, pair.writeSha256, pair.requestSha256, {},
                std::pair{pair.link.writtenAddress, pair.link.writtenBytes}, pair.link.content);
        }
    }
    // 消费原窗口的范围及入口；入口核对精确线程/IP，范围仍核对实际半开输出区间。
    for (const auto& mapping : maps)
    {
        if (const auto entry = detection::AssociateNativeExecutionRequest(scope, mapping.evidence,
            mapping.record, mapping.sha256, native, ordinal))
        {
            if (std::find(matchedRequests.begin(), matchedRequests.end(), mapping.evidence) == matchedRequests.end())
            {
                append(entry->kind, nullptr, mapping.row, nullptr, mapping.evidence,
                    mapping.record, native, ordinal, mapping.sha256, {}, {}, mapping.sectionViews);
            }
            continue; // 同一入口已有完整写入链时不再生成无写入副本。
        }
        if (detection::AssociateNativeSectionMap(scope, mapping.evidence, mapping.record,
            mapping.sha256, native, ordinal) || detection::AssociateNativeMemoryRange(scope, mapping.evidence,
                mapping.record, mapping.sha256, native, ordinal))
        {
            append(3, nullptr, mapping.row, nullptr, mapping.evidence, mapping.record, native, ordinal,
                mapping.sha256, {}, {}, mapping.sectionViews);
        }
    }
}

// 兼容已有整批/分页调用：保留历史真实页起点，逐段消费规则与流式入口完全一致。
template<typename Row>
ApiNativeExecutionProjection<Row> ProjectApiNativeExecution(
    const BehaviorAnalysis::Detection::SampleScope& scope, const NativeExecutionHistory& history,
    const std::vector<ApiTransferCandidateRows<Row>>& threads,
    const std::vector<ApiApcCandidateRows<Row>>& apcs,
    const std::vector<ApiContextCandidateRows<Row>>& contexts,
    const std::vector<ApiSectionMapCandidateRow<Row>>& maps, std::uint64_t evictedMaps,
    const std::function<bool()>& canceled = {})
{
    ApiNativeExecutionProjection<Row> result; // 失败状态独立于API已经发布的原候选。
    result.state = history.state;
    result.problem = history.problem;
    result.stackReplayProblem = history.stackReplayProblem;
    result.failedOrdinal = history.failedOrdinal;
    result.verifiedNativeCount = history.verifiedRecords;
    result.evictedMaps = evictedMaps;
    if (history.state == NativeHistoryState::Failed || history.state == NativeHistoryState::Canceled)
    {
        return result;
    }
    std::vector<BehaviorAnalysis::Detection::EvidenceRef> matchedRequests; // 单次投影复用的当前事件去重容器，不保存历史正文。
    for (std::size_t index = 0; index < history.records.size(); ++index)
    {
        if (canceled && canceled())
        {
            result.state = NativeHistoryState::Canceled;
            result.candidates.clear();
            result.observations.clear();
            result.candidateCount = 0;
            return result; // 取消不发布部分原生投影，也不影响原API窗口。
        }
        const auto ordinal = history.firstOrdinal + static_cast<std::uint64_t>(index); // 本页真实raw-native段号。
        AppendApiNativeExecutionProjection(scope, history.records[index], ordinal, result,
            threads, apcs, contexts, maps, matchedRequests,
            index < history.stackReplay.size() ? history.stackReplay[index] : JsonValue{});
    }
    for (auto& entry : result.observations)
    {
        entry.sourceDocument = WithNativeStorePropagationHistory(
            entry.sourceDocument, history.storePropagationHistory, entry.nativeOrdinal);
        entry.sourceDocument = BehaviorAnalysis::Detection::WithNativeImageWriteExecutionAssociation(
            entry.sourceDocument, history.imageWriteAssociationHistory, entry.nativeOrdinal);
        entry.sourceDocument = BehaviorAnalysis::Detection::NativeDestinationEntryHistory::WithComparison(
            entry.sourceDocument, history.destinationEntryHistory, entry.nativeOrdinal);
    }
    for (auto& entry : result.candidates)
    {
        entry.sourceDocument = WithNativeStorePropagationHistory(
            entry.sourceDocument, history.storePropagationHistory, entry.nativeOrdinal);
        entry.sourceDocument = BehaviorAnalysis::Detection::WithNativeImageWriteExecutionAssociation(
            entry.sourceDocument, history.imageWriteAssociationHistory, entry.nativeOrdinal);
        entry.sourceDocument = BehaviorAnalysis::Detection::NativeDestinationEntryHistory::WithComparison(
            entry.sourceDocument, history.destinationEntryHistory, entry.nativeOrdinal);
    }
    if (canceled && canceled())
    {
        result.state = NativeHistoryState::Canceled;
        result.observations.clear();
        result.candidates.clear();
        result.candidateCount = 0;
    }
    return result;
}

// 桌面原后台任务调用：无游标从头核验；相同API输入时从已固定前缀追加，仍只借用当前正文。
// 保留原512展示窗口；失败/取消丢弃本轮投影，caller旧成功状态不推进。
template<typename Row>
ApiNativeExecutionProjection<Row> ReadApiNativeExecutionProjection(
    const BehaviorAnalysis::ProjectDocument& project, const BehaviorAnalysis::Detection::SampleScope& scope,
    const std::vector<ApiTransferCandidateRows<Row>>& threads,
    const std::vector<ApiApcCandidateRows<Row>>& apcs,
    const std::vector<ApiContextCandidateRows<Row>>& contexts,
    const std::vector<ApiSectionMapCandidateRow<Row>>& maps, std::uint64_t evictedMaps,
    const std::function<bool()>& canceled = {}, ApiNativeExecutionReadCursor<Row>* callerOwned = nullptr)
{
    using Cursor = ApiNativeExecutionReadCursor<Row>;
    Cursor staged; // 工作副本只在目录、正文、SHA、Replay和投影全部成功后提交。
    bool sectionViewsChanged = false; // 只刷新节来源投影，不能因新终段历史使已固定native前缀失效。
    bool contentChanged = false;
    if (callerOwned)
    {
        std::vector<typename Cursor::Input> inputs; // 只比较已验证原包身份，不重新序列化/解析JSON。
        for (const auto& pair : threads)
        {
            inputs.push_back({0, pair.link.write, pair.link.threadCreate, pair.writeSha256, pair.requestSha256, pair.link.content});
        }
        for (const auto& pair : apcs)
        {
            inputs.push_back({1, pair.link.write, pair.link.queue, pair.writeSha256, pair.requestSha256, pair.link.content});
        }
        for (const auto& pair : contexts)
        {
            inputs.push_back({2, pair.link.write, pair.link.context, pair.writeSha256, pair.requestSha256, pair.link.content});
        }
        for (const auto& mapping : maps)
        {
            inputs.push_back({3, {}, mapping.evidence, {}, mapping.sha256});
        }
        // 无摘要不能证明旧匹配输入相同；候选变化必须重匹配旧段，不能漏掉迟到API。
        const bool hashesKnown = std::all_of(inputs.begin(), inputs.end(), [](const auto& input) {
            return !input.requestSha256.empty() && (input.kind == 3 || !input.writeSha256.empty());
        });
        const bool sameInputs = callerOwned->inputs.size() == inputs.size() &&
            std::equal(inputs.begin(), inputs.end(), callerOwned->inputs.begin(), [](const auto& a, const auto& b) {
                return a.kind == b.kind && a.write == b.write && a.request == b.request &&
                    a.writeSha256 == b.writeSha256 && a.requestSha256 == b.requestSha256;
            }); // Content boundary changes refresh existing leaves, not the already pinned native prefix.
        contentChanged = sameInputs && callerOwned->inputs != inputs;
        if (hashesKnown && sameInputs && callerOwned->projectId == scope.projectId &&
            callerOwned->sampleId == scope.sampleId && callerOwned->machineId == scope.machineId &&
            callerOwned->bootId == scope.bootId)
        {
            staged = *callerOwned;
        }
        std::vector<std::shared_ptr<const BehaviorAnalysis::Detection::SectionViewReplayResult>> sectionViews;
        sectionViews.reserve(maps.size()); // 保留原map顺序，与完整输入身份一起判断同一成功前缀。
        for (const auto& mapping : maps)
            sectionViews.push_back(mapping.sectionViews);
        sectionViewsChanged = staged.sectionViewHistories != sectionViews;
        staged.sectionViewHistories = std::move(sectionViews);
        staged.inputs = std::move(inputs);
        staged.projectId = scope.projectId;
        staged.sampleId = scope.sampleId;
        staged.machineId = scope.machineId;
        staged.bootId = scope.bootId;
    }
    auto result = std::move(staged.projection); // 工作副本已独占展示叶，不再复制完整详情文档；失败仍不提交caller。
    result.evictedMaps = evictedMaps;
    std::vector<BehaviorAnalysis::Detection::EvidenceRef> matchedRequests; // 各段轮流使用当前事件去重容量，不累计原生文档。
    const auto history = VisitNativeExecutionHistoryProjected(project, scope.sampleId,
        [&](const BehaviorAnalysis::ArchivedNativeExecution& native, std::uint64_t ordinal, const JsonValue& stackReplay) {
            if (ordinal == 1)
            {
                // 目录身份变化时底层游标从首段重读；旧投影不能与新代次混合。
                result = {};
                result.evictedMaps = evictedMaps;
            }
            AppendApiNativeExecutionProjection(scope, native, ordinal, result,
                threads, apcs, contexts, maps, matchedRequests, stackReplay);
        }, canceled, callerOwned ? &staged.history : nullptr);
    if (!history.reusedRecords && !history.verifiedRecords)
    {
        result = {}; // 新目录成功空链也不能沿用上一目录的叶项。
        result.evictedMaps = evictedMaps;
    }
    result.state = history.state;
    result.problem = history.problem;
    result.stackReplayProblem = history.stackReplayProblem;
    result.failedOrdinal = history.failedOrdinal;
    result.verifiedNativeCount = history.verifiedRecords;
    if (history.state == NativeHistoryState::Failed || history.state == NativeHistoryState::Canceled)
    {
        result.candidates.clear();
        result.observations.clear();
        result.candidateCount = 0; // 不能让先前已消费段冒充这次失败链的成功结果。
    }
    else if (history.state == NativeHistoryState::Complete)
    {
        if (contentChanged) {
            // 已保存canonical候选持有原strict正文；仅更新边界，不重开native历史。
            using Ref = BehaviorAnalysis::Detection::EvidenceRef;
            const auto contentKey = [](const Ref& ref) {
                return std::tuple{ref.projectId, ref.sampleId, ref.sourceId, ref.sourceEpoch, ref.eventOrdinal,
                    ref.raw.has_value(), ref.raw ? ref.raw->segmentOrdinal : 0, ref.raw ? ref.raw->sequence : 0,
                    ref.sourceSequence, ref.sourceGroup};
            };
            using ContentKey = std::pair<decltype(contentKey(Ref{})), decltype(contentKey(Ref{}))>;
            using ContentInput = std::pair<const std::optional<BehaviorAnalysis::Detection::ApiWriteContentLineage>*,
                const BehaviorAnalysis::Detection::ArchivedGraphRecord*>;
            std::map<ContentKey, ContentInput> contentInputs;
            for (const auto& pair : threads) contentInputs.emplace(ContentKey{contentKey(pair.link.write), contentKey(pair.link.threadCreate)},
                ContentInput{&pair.link.content, &pair.requestRecord});
            for (const auto& pair : apcs) contentInputs.emplace(ContentKey{contentKey(pair.link.write), contentKey(pair.link.queue)},
                ContentInput{&pair.link.content, &pair.requestRecord});
            for (const auto& pair : contexts) contentInputs.emplace(ContentKey{contentKey(pair.link.write), contentKey(pair.link.context)},
                ContentInput{&pair.link.content, &pair.requestRecord});
            for (auto& candidate : result.candidates) {
                if (!candidate.contentWrite || !candidate.contentRequest) continue;
                const auto input = contentInputs.find({contentKey(*candidate.contentWrite), contentKey(*candidate.contentRequest)});
                const auto* native = candidate.sourceDocument.find("native");
                if (input == contentInputs.end() || !native) continue;
                BehaviorAnalysis::ArchivedNativeExecution original;
                original.document = *native;
                auto fields = *candidate.sourceDocument.asObject();
                for (auto& [name, value] : fields) if (name == "apiWriteByteComparison") {
                    value = BehaviorAnalysis::Detection::CompareApiWriteDestination(scope, *candidate.contentWrite,
                        *candidate.contentRequest, *input->second.first, *input->second.second, original);
                    break;
                }
                candidate.sourceDocument = JsonValue::makeObject(std::move(fields));
            }
        }
        if (sectionViewsChanged)
        {
            // 完整EvidenceRef作键，仅索引本次map输入；迟到节历史不触发native重读或全历史重投影。
            const auto key = [](const BehaviorAnalysis::Detection::EvidenceRef& reference) {
                return std::tuple{std::string_view(reference.projectId), std::string_view(reference.sampleId),
                    std::string_view(reference.sourceId), std::string_view(reference.sourceEpoch),
                    reference.eventOrdinal, reference.raw.has_value(),
                    reference.raw ? reference.raw->segmentOrdinal : std::uint64_t{0},
                    reference.raw ? reference.raw->sequence : std::uint64_t{0},
                    reference.sourceSequence, std::string_view(reference.sourceGroup)};
            };
            std::map<decltype(key(BehaviorAnalysis::Detection::EvidenceRef{})),
                const ApiSectionMapCandidateRow<Row>*> mappings;
            for (const auto& mapping : maps)
                if (mapping.record.apiSectionMap)
                    mappings.emplace(key(mapping.evidence), &mapping);
            const BehaviorAnalysis::Detection::SectionViewReplayResult unavailableSectionViews; // 空来源也借用同一对象，避免复制完整历史。
            for (auto& entry : result.candidates)
            {
                if (!entry.sectionMapping)
                    continue;
                const auto mapping = mappings.find(key(*entry.sectionMapping));
                if (mapping == mappings.end())
                    continue;
                const auto& sectionViews = mapping->second->sectionViews;
                entry.sourceDocument = BehaviorAnalysis::Detection::WithSectionViewMigrationCandidates(
                    entry.sourceDocument, sectionViews ? *sectionViews : unavailableSectionViews,
                    *entry.sectionMapping); // 来源撤回或不可用同样刷新，不能留下旧的肯定候选。
            }
        }
        if (!history.reusedRecords || history.verifiedRecords > history.reusedRecords)
        {
            // 只刷新有变化的展示窗口；无新段沿用同一分析源，不重建原详情。
            for (auto& entry : result.observations)
            {
                entry.sourceDocument = WithNativeStorePropagationHistory(
                    entry.sourceDocument, history.storePropagationHistory, entry.nativeOrdinal);
                entry.sourceDocument = BehaviorAnalysis::Detection::WithNativeImageWriteExecutionAssociation(
                    entry.sourceDocument, history.imageWriteAssociationHistory, entry.nativeOrdinal);
                entry.sourceDocument = BehaviorAnalysis::Detection::NativeDestinationEntryHistory::WithComparison(
                    entry.sourceDocument, history.destinationEntryHistory, entry.nativeOrdinal);
            }
            for (auto& entry : result.candidates)
            {
                entry.sourceDocument = WithNativeStorePropagationHistory(
                    entry.sourceDocument, history.storePropagationHistory, entry.nativeOrdinal);
                entry.sourceDocument = BehaviorAnalysis::Detection::WithNativeImageWriteExecutionAssociation(
                    entry.sourceDocument, history.imageWriteAssociationHistory, entry.nativeOrdinal);
                entry.sourceDocument = BehaviorAnalysis::Detection::NativeDestinationEntryHistory::WithComparison(
                    entry.sourceDocument, history.destinationEntryHistory, entry.nativeOrdinal);
            }
        }
        if (canceled && canceled())
        {
            result.state = NativeHistoryState::Canceled;
            result.observations.clear();
            result.candidates.clear();
            result.candidateCount = 0;
            return result; // 展示分析生成期间取消也不推进caller成功状态。
        }
        if (callerOwned)
        {
            staged.projection = result;
            *callerOwned = std::move(staged); // 失败和取消保留caller上一次成功前缀。
        }
    }
    return result;
}

} // namespace Ksword::Evidence
