#pragma once

#include "../../KswordCLI/BehaviorAnalysis/Detection/ApiTransferChain.h"
#include "ApiMonitorClue.h"
#include "../../KswordCLI/BehaviorAnalysis/Detection/ArchivedEvidenceGraph.h"
#include "../../KswordCLI/BehaviorAnalysis/Detection/NativeTransferAssociation.h"

#include <algorithm>
#include <deque>
#include <limits>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace Ksword::Evidence {

// 读侧保留完整分析候选及双方原始行；本对象不是主表分页或预览窗口。
// 后续native关联必须仍可取得早期请求，匹配判据始终由CLI的链分析器拥有。

template<typename Row>
struct ApiTransferCandidateRows {
    BehaviorAnalysis::Detection::ApiTransferLink link; // 共享匹配器返回的来源声明候选。
    Row write; // 写入包真实坐标及当时读取的只读详情。
    Row threadCreate; // 创建包真实坐标及当时读取的只读详情。
    BehaviorAnalysis::Detection::ArchivedGraphRecord requestRecord; // 同一原包解析的匹配输入。
    std::string writeSha256; // link.write所属已核验raw前缀摘要，空值表示未知。
    std::string requestSha256; // link.threadCreate所属段的独立摘要，不能借写入或native摘要。
};

template<typename Row>
struct ApiApcCandidateRows {
    BehaviorAnalysis::Detection::ApiApcTransferLink link; // 只表示写入与队列接受的一致性候选。
    Row write; // 同一候选的真实写入原行，独立于主表窗口。
    Row queue; // 同一候选的 APC 入队返回原行，不表示投递或执行。
    BehaviorAnalysis::Detection::ArchivedGraphRecord requestRecord; // 同一原包解析的匹配输入。
    std::string writeSha256; // link.write所属已核验raw前缀摘要，跨段时从原写入缓存继承。
    std::string requestSha256; // link.queue所属已核验raw前缀摘要，空值表示未知。
};

// 上下文来源候选保留真实双方原行，不记录上下文已生效或执行事实。
template<typename Row>
struct ApiContextCandidateRows {
    BehaviorAnalysis::Detection::ApiContextTransferLink link; // 共享判据返回的请求 IP 区间候选。
    Row write; // 当前候选的原始实际写入行。
    Row context; // 当前候选的上下文请求返回行，不是实际执行记录。
    BehaviorAnalysis::Detection::ArchivedGraphRecord requestRecord; // 同一原包解析的匹配输入。
    std::string writeSha256; // link.write所属已核验raw前缀摘要，不改变核心ref匹配身份。
    std::string requestSha256; // link.context所属已核验raw前缀摘要，空值表示未知。
};

// 无写入前置的API请求保留原行及段摘要；范围与入口均保留完整已接受前缀。
template<typename Row>
struct ApiSectionMapCandidateRow {
    BehaviorAnalysis::Detection::EvidenceRef evidence; // 实际项目、采样、来源及 raw 坐标。
    BehaviorAnalysis::Detection::ArchivedGraphRecord record; // 共用匹配器所需的原请求字段。
    Row row; // 同一次归档扫描生成的原行详情。
    std::string sha256; // 整段通过校验后填入的 API 段摘要。
    std::shared_ptr<const BehaviorAnalysis::Detection::SectionViewReplayResult> sectionViews; // 同一成功API前缀的节视图回放，不随主表筛选丢失。
};

// 输入核验回调内的原包，输出 CLI 匹配器的字段投影；不做任何关系推断。
inline BehaviorAnalysis::Detection::ArchivedGraphRecord ApiExecutionRequestRecord(
    const ArchivedApiMonitorClue& clue, std::uint64_t segment, std::uint64_t sequence)
{
    BehaviorAnalysis::Detection::ArchivedGraphRecord record; // 原包字段与坐标的只读副本。
    record.segmentOrdinal = segment;
    record.recordSequence = sequence;
    record.headerPid = clue.packet.pid;
    record.headerTid = clue.packet.tid;
    record.apiSourceSession = clue.packet.sessionIdentity; // All request families retain their original session.
    for (const auto character : clue.clue->api) // 目录中的 API 导出名均为 ASCII，显式转换避免隐式窄化。
    {
        record.operation.push_back(static_cast<char>(character));
    }
    record.apiFamily = clue.clue->family;
    record.apiCategory = ApiMonitorClueCategoryName(*clue.clue); // 与原包目录一致，非内存不等于线程。
    // 每类字段都使用原协议解析器，不从 UI 摘要或请求值恢复缺失结果。
    record.apiInjection = ReadApiInjectionFields(clue.packet);
    record.apiWriteMapping = ReadApiWriteMappingFields(clue.packet);
    if (record.apiInjection)
    {
        record.apiOutcome = ApiInjectionCallOutcome(clue.packet, *record.apiInjection);
    }
    record.apiApc = ReadApiApcFields(clue.packet);
    if (record.apiApc)
    {
        record.apcOutcome = ApiApcCallOutcome(clue.packet);
    }
    record.apiContext = ReadApiContextFields(clue.packet);
    if (record.apiContext)
    {
        record.contextOutcome = ApiContextCallOutcome(clue.packet);
    }
    record.apiContextRestore = ReadApiContextRestoreFields(clue.packet); // 独立AACR1请求，不进入写入→AACT1链。
    record.apiCallbackEntry = ReadApiCallbackEntryHistory(clue.packet); // 正式owning值沿既有独立入口窗口传递。
    record.apiWindowHook = ReadApiWindowHookFields(clue.packet);
    record.apiWindowHookSucceeded = record.apiWindowHook && clue.packet.hookAddress && !clue.packet.resultCode;
    if (record.apiContextRestore)
    {
        record.contextRestoreOutcome = ApiContextRestoreCallOutcome(clue.packet);
    }
    const auto sectionMap = ReadApiSectionMapEvidence(clue.packet); // 与三端归档读侧共用严格版本分派。
    record.apiSectionMap = sectionMap.common;
    record.apiSectionMapReturn = sectionMap.returned;
    record.apiSectionMapPacket = sectionMap.packet; // 候选保留原操作号，不从native请求借用。
    record.sectionMapOutcome = sectionMap.outcome;
    if (record.apiSectionMap) {
        record.apiSourceSession = clue.packet.sessionIdentity;
    }
    // 恢复协议与返回使用同一原包；历史关联自行要求强实例和真实调用前 IP。
    record.apiThreadResume = ReadApiThreadResumeFields(clue.packet);
    if (record.apiThreadResume)
    {
        record.threadResumeOutcome = ApiThreadResumeCallOutcome(clue.packet);
    }
    record.apiMemoryLifecycle = ReadApiMemoryLifecycleFields(clue.packet); // 原AAIM1有效位及实际输出，不解析摘要。
    if (record.apiMemoryLifecycle)
    {
        record.apiSourceSession = clue.packet.sessionIdentity; // 只保留原声明，不升级来源认证。
    }
    return record;
}

// 从已核验包生成与 ArchivedEvidenceGraph 相同的来源身份，不生成任何强对象或控制资格。
inline BehaviorAnalysis::Detection::EvidenceRef ApiTransferEvidence(
    const BehaviorAnalysis::Detection::SampleScope& scope, const ArchivedApiMonitorClue& clue,
    std::uint64_t segment, std::uint64_t sequence, const std::string& followEpoch)
{
    BehaviorAnalysis::Detection::EvidenceRef evidence; // 坐标与源流水号分别保存。
    const bool imported = followEpoch.empty(); // 独立导入只使用本采样派生的代次。
    evidence.projectId = scope.projectId;
    evidence.sampleId = scope.sampleId;
    evidence.sourceId = (imported ? "api-monitor-import:" : "api-monitor-follow:") +
        std::to_string(clue.packet.sessionIdentity);
    evidence.sourceEpoch = imported ? "api-import:" + scope.sampleId : followEpoch;
    evidence.raw = BehaviorAnalysis::Detection::RawLocator{segment, sequence};
    evidence.sourceSequence = clue.sourceSequence;
    evidence.sourceGroup = "api-monitor";
    return evidence;
}

// 输入成功读回的段摘要及原引用，仅向同项目/采样/来源代次/段号的旁挂字段赋值。
// followEpoch为空表示旧导入；不读取文件、不改EvidenceRef，不把当前前缀摘要套给其它来源。
inline void CommitApiTransferEvidenceSha256(const BehaviorAnalysis::Detection::SampleScope& scope,
    const BehaviorAnalysis::Detection::EvidenceRef& evidence, std::uint64_t ordinal,
    const std::string& sha256, const std::string& followEpoch, std::string& target)
{
    const auto epoch = followEpoch.empty() ? "api-import:" + scope.sampleId : followEpoch; // 此次核验绑定的原代次。
    const std::string_view sourcePrefix = followEpoch.empty() ? "api-monitor-import:" : "api-monitor-follow:"; // 原引用种类。
    if (evidence.projectId == scope.projectId && evidence.sampleId == scope.sampleId &&
        evidence.sourceGroup == "api-monitor" && evidence.sourceEpoch == epoch &&
        evidence.sourceId.starts_with(sourcePrefix) && evidence.raw && evidence.raw->segmentOrdinal == ordinal)
    {
        target = sha256; // 空摘要仍保持Unknown，不能用来源会话或规则摘要补值。
    }
}

// 输入候选容器和同次成功核验的摘要，分别更新双方ref对应字段；也供旧档已发布草稿接线。
template<class Threads, class Apcs, class Contexts>
void CommitApiTransferCandidateSegment(Threads& threads, Apcs& apcs, Contexts& contexts,
    const BehaviorAnalysis::Detection::SampleScope& scope, std::uint64_t ordinal,
    const std::string& sha256, const std::string& followEpoch = {})
{
    for (auto& candidate : threads) // 创建双方可跨段；独立核对每个引用，不从请求摘要推导写入摘要。
    {
        CommitApiTransferEvidenceSha256(scope, candidate.link.write, ordinal, sha256, followEpoch, candidate.writeSha256);
        CommitApiTransferEvidenceSha256(scope, candidate.link.threadCreate, ordinal, sha256, followEpoch, candidate.requestSha256);
    }
    for (auto& candidate : apcs) // APC使用同一来源检查，不更改核心队列接受候选。
    {
        CommitApiTransferEvidenceSha256(scope, candidate.link.write, ordinal, sha256, followEpoch, candidate.writeSha256);
        CommitApiTransferEvidenceSha256(scope, candidate.link.queue, ordinal, sha256, followEpoch, candidate.requestSha256);
    }
    for (auto& candidate : contexts) // 上下文请求保留自身段摘要，未知方继续为空。
    {
        CommitApiTransferEvidenceSha256(scope, candidate.link.write, ordinal, sha256, followEpoch, candidate.writeSha256);
        CommitApiTransferEvidenceSha256(scope, candidate.link.context, ordinal, sha256, followEpoch, candidate.requestSha256);
    }
}

// 工作线程逐包调用。每段先复制本对象暂存，整段检查点核验成功后才移动提交。
// 容量、分配、计数或详情缺失异常均向上抛出；调用者丢弃失败/取消草稿，不发布部分候选。
template<typename Row>
class ApiTransferCandidateWindow final {
public:
    explicit ApiTransferCandidateWindow(BehaviorAnalysis::Detection::SampleScope scope)
        : scope_(std::move(scope)), chain_(scope_), sectionReplay_(scope_)
    {
    }

    // 输入原包和同一次读取生成的行；输出完整只读候选，不触碰目标现场或文件系统。
    void Accept(const ArchivedApiMonitorClue& clue, const Row& row,
        std::uint64_t segment, std::uint64_t sequence, const std::string& followEpoch = {})
    {
        const auto evidence = ApiTransferEvidence(scope_, clue, segment, sequence, followEpoch); // 实际原包锚点。
        if (!followEpoch.empty()) sectionReplay_.Observe(evidence, clue); // 同段草稿拥有原包；导入不冒认证历史。
        auto request = ApiExecutionRequestRecord(clue, segment, sequence); // 同次读取的共享匹配字段。
        request.recordOffset = row.offset; // 原记录头偏移，不使用表格行号。
        if (request.apiSectionMap || (request.apiMemoryLifecycle &&
            (request.apiMemoryLifecycle->operation == ApiMemoryOperation::Allocate ||
                request.apiMemoryLifecycle->operation == ApiMemoryOperation::Protect)))
        {
            RequireAppendCapacity(maps_);
            maps_.push_back({evidence, request, row, {}});
            RegisterShaTarget(evidence, ShaField::Map, maps_.size() - 1);
        }
        if (BehaviorAnalysis::Detection::ReadNativeExecutionRequest(request))
        {
            // 入口不依赖写入链；高频分配和后续入口均不能淘汰已接受的真实请求。
            RequireAppendCapacity(entries_);
            entries_.push_back({evidence, request, row, {}});
            RegisterShaTarget(evidence, ShaField::Entry, entries_.size() - 1);
        }
        const auto links = chain_.Accept(evidence, clue.packet); // 唯一匹配器决定区间、实例和时序。
        for (const auto& link : links)
        {
            RequireCandidateCapacity(candidates_, candidateCount_);
            const auto& prior = FindWriteRow(link.write, "api-transfer-write-detail-missing"); // 窄键命中后仍核完整ref。
            candidates_.push_back({link, prior.row, row, request, prior.sha256, {}}); // 请求摘要待本段成功提交。
            const auto index = candidates_.size() - 1; // 本对象稳定下标，复制草稿不借用旧容器地址。
            RegisterShaTarget(link.write, ShaField::ThreadWrite, index);
            RegisterShaTarget(link.threadCreate, ShaField::ThreadRequest, index);
            ++candidateCount_; // 先检查u64容量，详情及双方归属全部登记后才提交累计数。
        }

        // Accept已登记本包写入；APC查询复用同一完整匹配器，不另存一份写入状态。
        const auto apcLinks = chain_.AcceptApc(evidence, clue.packet); // 共享判据返回本包全部 APC 候选。
        for (const auto& link : apcLinks)
        {
            RequireCandidateCapacity(apcCandidates_, apcCandidateCount_);
            const auto& prior = FindWriteRow(link.write, "api-apc-write-detail-missing"); // 精确回取同一写入详情。
            apcCandidates_.push_back({link, prior.row, row, request, prior.sha256, {}}); // 跨段写入继承原缓存摘要。
            const auto index = apcCandidates_.size() - 1; // APC候选在本对象内的元素下标。
            RegisterShaTarget(link.write, ShaField::ApcWrite, index);
            RegisterShaTarget(link.queue, ShaField::ApcRequest, index);
            ++apcCandidateCount_;
        }

        // 同一 Accept 已登记写入；上下文匹配复用该链及已有详情，不创建第二套写状态。
        const auto contextLinks = chain_.AcceptContext(evidence, clue.packet); // 本包形成的全部请求 IP 候选。
        for (const auto& link : contextLinks) // 每条 link 均由共享匹配器给出真实双方坐标。
        {
            RequireCandidateCapacity(contextCandidates_, contextCandidateCount_);
            const auto& prior = FindWriteRow(link.write, "api-context-write-detail-missing"); // 完整ref不能被坐标近似替代。
            contextCandidates_.push_back({link, prior.row, row, request, prior.sha256, {}}); // 同段写入将在Commit补齐。
            const auto index = contextCandidates_.size() - 1; // 上下文候选在本对象内的元素下标。
            RegisterShaTarget(link.write, ShaField::ContextWrite, index);
            RegisterShaTarget(link.context, ShaField::ContextRequest, index);
            ++contextCandidateCount_;
        }

        // 此筛选仅控制详情缓存；候选成立与否仍完全取决于上面的共享链分析器。
        if (!CacheableWrite(clue.packet))
        {
            return;
        }
        const auto key = MakeWriteKey(evidence); // 与共享链相同的sourceId/epoch/段号/序号窄去重键。
        if (writeIndex_.find(key) != writeIndex_.end())
        {
            return;
        }
        RequireAppendCapacity(writes_);
        RequireAppendCapacity(writeIndex_);
        const auto inserted = writeIndex_.emplace(key, writes_.size()); // 索引先登记，详情复制失败则撤回。
        try
        {
            writes_.push_back({evidence, row, {}}); // 当前段核验前保持未知，不借用上一段摘要。
        }
        catch (...)
        {
            writeIndex_.erase(inserted.first);
            throw;
        }
        // 归属登记失败同样向外抛出；调用方丢弃整个草稿，不继续发布不完整分析状态。
        RegisterShaTarget(evidence, ShaField::Write, writes_.size() - 1);
    }

    // 未分类坏AASM2/AAIM1仍在原核验回调记录，防止跳过矛盾正文后旧资格继续生效；不生成UI行或候选。
    void ObserveUnclassifiedSectionView(const ArchivedApiMonitorClue& clue,
        std::uint64_t segment, std::uint64_t sequence, const std::string& followEpoch)
    {
        if (!clue.clue && !followEpoch.empty())
        {
            sectionReplay_.Observe(ApiTransferEvidence(scope_, clue, segment, sequence, followEpoch), clue);
        }
    }

    // 原ReadApiCheckpoint整段成功后传同次终态；失败/取消仅丢本对象草稿，不修改旧成功快照。
    // 沿原连续读链核验，不另开文件；终态缺失/坏历史由Replay明确保持不可用/Unknown。
    void CommitSectionViews(const BehaviorAnalysis::ProjectApiCheckpoint& checkpoint, const JsonValue& terminal)
    {
        chain_.BindCapturedEnvironment(checkpoint.samplingEnvironment ? checkpoint.samplingEnvironment->machineId : std::string{},
            checkpoint.samplingEnvironment ? checkpoint.samplingEnvironment->bootId : std::string{});
        chain_.ObserveTerminal(checkpoint.captureIntegrity);
        chain_.ObserveProcessExit(checkpoint.processExit);
        RefreshContent(); // Same segment transaction as source terminal/loss and candidates.
        auto result = sectionReplay_.Finish(checkpoint, terminal); // 本次完整值，先构造再发布不可变前缀。
        sectionViews_ = std::make_shared<const BehaviorAnalysis::Detection::SectionViewReplayResult>(std::move(result));
    }

    // 返回同一已提交前缀，供规范sourceDocument消费；无新读取或现场资格。
    const std::shared_ptr<const BehaviorAnalysis::Detection::SectionViewReplayResult>& SectionViews() const noexcept
    {
        return sectionViews_;
    }

    // 后台任务发布完整候选原行，主表分页/预览仍由各自调用方处理。
    const std::deque<ApiTransferCandidateRows<Row>>& Candidates() const noexcept { return candidates_; }
    std::uint64_t CandidateCount() const noexcept { return candidateCount_; }
    std::uint64_t EvictedWrites() const noexcept { return chain_.EvictedWrites(); }
    // 发布APC的完整候选与累计数；复制草稿随整段事务一同提交。
    const std::deque<ApiApcCandidateRows<Row>>& ApcCandidates() const noexcept { return apcCandidates_; }
    std::uint64_t ApcCandidateCount() const noexcept { return apcCandidateCount_; }
    // 无输入，返回独立上下文窗口的只读引用；由原后台段事务发布，不执行查询。
    const std::deque<ApiContextCandidateRows<Row>>& ContextCandidates() const noexcept
    {
        return contextCandidates_;
    }
    // 无输入，返回已接受前缀中的累计上下文候选数，不回绕。
    std::uint64_t ContextCandidateCount() const noexcept
    {
        return contextCandidateCount_;
    }

    // 后台整段核验后调用；输入原来源代次和真实摘要，更新同段缓存/候选，旧两参数调用按导入处理。
    void CommitSegment(std::uint64_t ordinal, const std::string& sha256, const std::string& followEpoch = {})
    {
        RefreshContent(); // Update old request values too when a later packet withdraws future eligibility.
        const auto mode = followEpoch.empty() ? SourceMode::Imported : SourceMode::Follow; // 空参保留旧导入语义。
        const SegmentKey key{mode, followEpoch.empty() ? "api-import:" + scope_.sampleId : followEpoch,
            ordinal}; // 此次提交的拥有型键，不缓存调用方字符串引用。
        const auto segment = segmentShaIndex_.find(key); // 一次构造epoch，只访问同来源模式/代次/段号的字段。
        if (segment == segmentShaIndex_.end())
        {
            return;
        }
        for (const auto& target : segment->second) // 保留全部归属，换SHA/清空/后生候选均允许再次提交。
        {
            ShaValue(target) = sha256; // 分配失败向外抛出；已核验草稿成功封段后才由调用方move发布。
        }
    }
    // 保留Maps及淘汰数接口兼容原调用；本版本无主动淘汰，旧档非零值语义保持。
    const std::deque<ApiSectionMapCandidateRow<Row>>& Maps() const noexcept { return maps_; }
    std::uint64_t EvictedMaps() const noexcept { return 0; }

    // 后台发布全部范围和入口；旧Maps接口仍只返回范围。
    std::vector<ApiSectionMapCandidateRow<Row>> Requests() const
    {
        std::vector<ApiSectionMapCandidateRow<Row>> result; // 真实容量检查先于size加法和reserve。
        if (maps_.size() > result.max_size() || entries_.size() > result.max_size() - maps_.size())
            throw std::length_error("api-transfer-request-capacity");
        result.reserve(maps_.size() + entries_.size());
        result.insert(result.end(), maps_.begin(), maps_.end());
        result.insert(result.end(), entries_.begin(), entries_.end());
        for (auto& request : result) // 行身份/筛选/摘要原样保留，只旁挂同一次成功快照。
        {
            if (request.record.apiSectionMap) request.sectionViews = sectionViews_;
        }
        return result;
    }
    std::uint64_t EvictedRequests() const noexcept { return 0; }

private:
    void RefreshContent()
    {
        for (auto& candidate : candidates_) candidate.link.content = chain_.ContentFor(candidate.link.write);
        for (auto& candidate : apcCandidates_) candidate.link.content = chain_.ContentFor(candidate.link.write);
        for (auto& candidate : contextCandidates_) candidate.link.content = chain_.ContentFor(candidate.link.write);
    }
    // 私有键仅用于本对象查找，不改变EvidenceRef或共享R0/R3协议。
    using WriteKey = std::tuple<std::string, std::string, std::uint64_t, std::uint64_t>;
    enum class SourceMode { Imported, Follow }; // 即使epoch文字相同，也不能混用导入和跟随来源。
    using SegmentKey = std::tuple<SourceMode, std::string, std::uint64_t>; // 来源模式、拥有型epoch、实际段号。
    enum class ShaField {
        Write, // 写入详情缓存自身段摘要。
        ThreadWrite, ThreadRequest, // 线程候选双方独立摘要。
        ApcWrite, ApcRequest, // APC候选双方独立摘要。
        ContextWrite, ContextRequest, // 上下文候选双方独立摘要。
        Map, Entry // 无写入前置的范围与入口摘要。
    };
    struct ShaTarget {
        ShaField field; // 要更新的容器及字段角色。
        std::size_t index; // 对应本对象deque下标；绝不保存旧草稿的指针或迭代器。
    };
    struct WriteRow {
        BehaviorAnalysis::Detection::EvidenceRef evidence; // 精确的项目、采样、来源和原包坐标。
        Row row; // 写入详情的独立值副本。
        std::string sha256; // 仅此写入所属已核验raw前缀摘要，不改变核心链内ref。
    };

    // 输入已含raw坐标的原引用，输出与链去重完全一致的拥有型窄键。
    static WriteKey MakeWriteKey(const BehaviorAnalysis::Detection::EvidenceRef& evidence)
    {
        return {evidence.sourceId, evidence.sourceEpoch, evidence.raw->segmentOrdinal, evidence.raw->sequence};
    }

    // 输入链返回的完整ref和原错误阶段，返回本对象详情；窄键不一致或全ref不等仍抛原错。
    const WriteRow& FindWriteRow(const BehaviorAnalysis::Detection::EvidenceRef& evidence, const char* stage) const
    {
        if (!evidence.raw)
        {
            throw std::logic_error(stage);
        }
        const auto found = writeIndex_.find(MakeWriteKey(evidence)); // 只查一个原包，不逐候选扫描历史。
        if (found == writeIndex_.end() || found->second >= writes_.size() ||
            !(writes_[found->second].evidence == evidence))
        {
            throw std::logic_error(stage);
        }
        return writes_[found->second];
    }

    // 输入原引用、SHA角色和新元素下标；按原helper的项目/采样/来源条件登记全部归属。
    void RegisterShaTarget(const BehaviorAnalysis::Detection::EvidenceRef& evidence, ShaField field, std::size_t index)
    {
        if (evidence.projectId != scope_.projectId || evidence.sampleId != scope_.sampleId ||
            evidence.sourceGroup != "api-monitor" || !evidence.raw)
        {
            return;
        }
        SourceMode mode = SourceMode::Imported; // prefix只决定来源模式，不把session加入Commit限制。
        if (evidence.sourceId.starts_with("api-monitor-import:"))
        {
            mode = SourceMode::Imported;
        }
        else if (evidence.sourceId.starts_with("api-monitor-follow:"))
        {
            mode = SourceMode::Follow;
        }
        else
        {
            return;
        }

        // 不限制段号、epoch或SHA的原有值；匹配仍由Commit实参的模式/epoch/段号决定。
        const SegmentKey key{mode, evidence.sourceEpoch, evidence.raw->segmentOrdinal}; // 归属键拥有字符串。
        auto segment = segmentShaIndex_.find(key); // 局部迭代器不跨调用保存，更不参与复制草稿。
        if (segment == segmentShaIndex_.end())
        {
            RequireAppendCapacity(segmentShaIndex_);
            segment = segmentShaIndex_.try_emplace(key).first;
        }
        RequireAppendCapacity(segment->second);
        segment->second.push_back({field, index}); // 新候选两侧独立登记，旧段索引提交后不清除。
    }

    // 输入已登记的值型归属，返回本对象对应SHA字段；下标越界显式抛错，不借用其它历史。
    std::string& ShaValue(const ShaTarget& target)
    {
        switch (target.field)
        {
        case ShaField::Write:
            return writes_.at(target.index).sha256;
        case ShaField::ThreadWrite:
            return candidates_.at(target.index).writeSha256;
        case ShaField::ThreadRequest:
            return candidates_.at(target.index).requestSha256;
        case ShaField::ApcWrite:
            return apcCandidates_.at(target.index).writeSha256;
        case ShaField::ApcRequest:
            return apcCandidates_.at(target.index).requestSha256;
        case ShaField::ContextWrite:
            return contextCandidates_.at(target.index).writeSha256;
        case ShaField::ContextRequest:
            return contextCandidates_.at(target.index).requestSha256;
        case ShaField::Map:
            return maps_.at(target.index).sha256;
        case ShaField::Entry:
            return entries_.at(target.index).sha256;
        }
        throw std::logic_error("api-transfer-sha-field-invalid");
    }

    // 输入实际容器，达到标准库可表示容量时抛出；不引入独立历史上限。
    template<class Container>
    static void RequireAppendCapacity(const Container& values)
    {
        if (values.size() == values.max_size()) throw std::length_error("api-transfer-detail-capacity");
    }

    // 输入候选容器及累计数，追加前同时检查容器容量和u64计数溢出。
    template<class Container>
    static void RequireCandidateCapacity(const Container& values, std::uint64_t count)
    {
        if (count == (std::numeric_limits<std::uint64_t>::max)())
            throw std::overflow_error("api-transfer-candidate-count-overflow");
        RequireAppendCapacity(values);
    }

    // 仅缓存共享链路有资格保留的实际写入，不将失败包当作候选来源。
    static bool CacheableWrite(const ks::winapi_monitor::ApiMonitorEventPacket& packet)
    {
        const auto fields = ReadApiInjectionFields(packet); // 显式版本字段，绝不解析摘要字符串。
        constexpr auto required = ApiInjectionActorIdentity | ApiInjectionTargetIdentity |
            ApiInjectionTargetStable | ApiInjectionAddress | ApiInjectionCompletedLength;
        if (!fields || fields->operation != ApiInjectionOperation::MemoryWrite || !packet.sessionIdentity ||
            (fields->flags & required) != required || !packet.pid || !fields->actorCreationFileTime ||
            !fields->targetPid || !fields->targetCreationFileTime || fields->targetPid == packet.pid ||
            !fields->address || !fields->completedBytes ||
            fields->completedBytes > std::numeric_limits<std::uint64_t>::max() - fields->address)
        {
            return false;
        }
        const auto outcome = ApiInjectionCallOutcome(packet, *fields); // 部分完成只保留实际完成区间。
        return outcome == ApiInjectionOutcome::Succeeded || outcome == ApiInjectionOutcome::Partial;
    }

    BehaviorAnalysis::Detection::SampleScope scope_; // 本次只读采样作用域。
    BehaviorAnalysis::Detection::ApiTransferChain chain_; // 与正式CLI共用完整写入历史。
    BehaviorAnalysis::Detection::SectionViewContinuityReplay sectionReplay_; // 原逐包回调内观察，随段事务复制/丢弃。
    std::shared_ptr<const BehaviorAnalysis::Detection::SectionViewReplayResult> sectionViews_; // 本对象最后成功提交的不可变节视图前缀。
    std::deque<WriteRow> writes_; // 与链状态对应的全部真实写入行。
    std::deque<ApiTransferCandidateRows<Row>> candidates_; // 全部候选双方详情，与主表窗口独立。
    std::uint64_t candidateCount_ = 0; // 连续已核验前缀的候选总数。
    std::deque<ApiApcCandidateRows<Row>> apcCandidates_; // 全部写入与入队双方详情。
    std::uint64_t apcCandidateCount_ = 0; // 已核验前缀累计APC候选数。
    std::deque<ApiContextCandidateRows<Row>> contextCandidates_; // 全部write/context原行值。
    std::uint64_t contextCandidateCount_ = 0; // 已核验前缀累计上下文候选数。
    std::deque<ApiSectionMapCandidateRow<Row>> maps_; // 全部映射/分配/保护范围请求及原始坐标。
    std::deque<ApiSectionMapCandidateRow<Row>> entries_; // 全部成功且强身份完整的入口请求。
    std::map<WriteKey, std::size_t> writeIndex_; // 私有窄原包键到本对象写入详情下标，按值复制/move。
    std::map<SegmentKey, std::vector<ShaTarget>> segmentShaIndex_; // 全归属索引保留旧段及后生候选，不淘汰。
};

} // namespace Ksword::Evidence
