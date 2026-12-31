#include "ArchivedSourceRuleAnalysis.h"
#include "FileArtifact.h"
#include "ProjectStorage.h"

#include <algorithm>
#include <limits>
#include <new>
#include <optional>
#include <stdexcept>
#include <utility>

namespace Ksword::BehaviorAnalysis {
namespace {
using V = Evidence::JsonValue;
namespace memory = ks::cli::behavior_analysis::memory;

// 所有64位地址和计数沿项目无损字符串格式输出。
V Count(std::uint64_t value)
{
    return V::makeU64Text(value, Evidence::U64Format::Decimal);
}

// 仅描述已核验快照的真实半开范围，不推导完整文件或其它映射范围。
V RangeDocument(const memory::Range& range)
{
    return V::makeObject({
        {"base", V::makeU64Text(range.base, Evidence::U64Format::HexAddress)},
        {"bytes", Count(range.length)}
    });
}

// 原计划缺失的字段保持null，不从当前环境或其它快照补历史身份。
V PlanField(const ArchivedMemorySnapshot& snapshot, std::string_view name)
{
    const auto* value = snapshot.plan.find(name); // 只借用本次严格读回的原计划。
    return value ? *value : V::makeNull();
}

// 取消可在来源规则求值之外的逐页准备期间生效。
bool Canceled(const ArchivedSourceRuleCancellation& shouldCancel)
{
    return shouldCancel && shouldCancel();
}

// 保留原页坐标和缺页元数据；取消时明确标记目录未完整投影，不伪造成功空目录。
V ArchiveDocument(const ArchivedMemorySnapshot& snapshot, std::uint64_t ordinal,
    const ArchivedSourceRuleCancellation& shouldCancel, bool& canceled)
{
    Evidence::JsonArray pages; // 不复制页内容；后续字节选取只通过同快照的权威选择器完成。
    for (const auto& page : snapshot.pages) // 保持归档原顺序和每页原记录身份。
    {
        if (Canceled(shouldCancel))
        {
            canceled = true;
            break;
        }
        pages.push_back(V::makeObject({
            {"recordSequence", Count(page.sequence)},
            {"recordOffset", Count(page.offset)},
            {"range", RangeDocument(page.range)},
            {"validLength", Count(page.bytes.size())},
            {"observation", page.metadata}
        }));
    }
    const bool coordinatesComplete = pages.size() == snapshot.pages.size(); // 取消后的部分投影必须可辨。
    return V::makeObject({
        {"projectId", PlanField(snapshot, "projectId")},
        {"sampleId", PlanField(snapshot, "sampleId")},
        {"stream", V::makeString("raw-memory")},
        {"ordinal", Count(ordinal)},
        {"sha256", V::makeString(snapshot.sha256)},
        {"endOffset", Count(snapshot.boundary.byteOffset)},
        {"blockOrdinal", Count(snapshot.boundary.blockOrdinal)},
        {"lastSequence", Count(snapshot.boundary.lastSequence)},
        // 下面保留原快照完整性，不以本次子范围是否完整改写历史归档事实。
        {"range", RangeDocument(snapshot.range)},
        {"capturedBytes", Count(snapshot.capturedBytes)},
        {"unavailablePages", Count(snapshot.unavailablePages)},
        {"completeRange", V::makeBool(snapshot.completeRange)},
        {"readBackend", snapshot.readBackend ? V::makeString(*snapshot.readBackend) : V::makeNull()},
        {"atomicProcessSnapshot", V::makeBool(false)},
        {"plan", snapshot.plan},
        {"end", snapshot.end},
        {"pageCoordinatesComplete", V::makeBool(coordinatesComplete)},
        {"pages", V::makeArray(std::move(pages))}
    });
}

// 未开始或未完整完成的规则保留Unknown原因，取消不改变已完成的确定内容命中。
void MarkRemainingUnknown(ArchivedSourceRuleAnalysis& analysis, std::string_view reason)
{
    const auto remaining = analysis.candidateRules - analysis.evaluatedRules; // 已求值计数永不超过候选总数。
    if (remaining)
    {
        analysis.unknownReasons[std::string(reason)] += remaining;
    }
    analysis.unknownRules += remaining;
}

// 只投影选区和原页的交集坐标，不选取或拼接字节；内容完整性只认SelectMemorySnapshotBytes原回执。
V InputDocument(const ArchivedMemorySnapshot& snapshot, memory::Range range, const ProjectResult& selection,
    std::size_t selectedBytes, const ArchivedSourceRuleCancellation& shouldCancel, bool& canceled)
{
    Evidence::JsonArray pages; // 保留选区所触及的每个原页，失败页同样列出，不用于推导可用内容。
    const bool representable = range.length && range.base <= std::numeric_limits<std::uint64_t>::max() - range.length; // 防止诊断投影地址溢出。
    bool coordinatesComplete = representable; // 坏范围或取消不能冒充完整坐标目录。
    if (representable)
    {
        const auto end = range.base + range.length; // 本次请求范围终点，不扩大到原快照范围。
        for (const auto& page : snapshot.pages) // 原页顺序和身份不变，下面仅计算技术报告中的切片坐标。
        {
            if (Canceled(shouldCancel))
            {
                canceled = true;
                coordinatesComplete = false;
                break;
            }
            const auto begin = (std::max)(range.base, page.range.base); // 选区在当前原页内的首地址。
            const auto pageEnd = page.range.base + page.range.length; // 该页范围已经由归档读侧严格核验。
            const auto sliceEnd = (std::min)(end, pageEnd); // 只记录同时属于选区和原页的半开交集。
            if (begin >= sliceEnd)
            {
                continue;
            }
            pages.push_back(V::makeObject({
                {"recordSequence", Count(page.sequence)},
                {"recordOffset", Count(page.offset)},
                {"snapshotPageRange", RangeDocument(page.range)},
                {"selectedRange", RangeDocument({begin, sliceEnd - begin})},
                {"offsetInPage", Count(begin - page.range.base)},
                {"offsetInInput", Count(begin - range.base)},
                {"pageBytesAvailable", V::makeBool(page.bytes.size() == page.range.length)}
            }));
        }
    }
    return V::makeObject({
        {"range", RangeDocument(range)},
        {"completeRange", V::makeBool(static_cast<bool>(selection))},
        {"verifiedBytes", Count(selectedBytes)},
        {"selectionError", selection ? V::makeNull() : V::makeString(ProjectErrorName(selection.error))},
        {"selectionIssue", selection ? V::makeNull() : V::makeString(selection.detail)},
        {"selectionWin32Error", V::makeUInt(selection.nativeError)},
        {"pageCoordinatesComplete", V::makeBool(coordinatesComplete)},
        {"pages", V::makeArray(std::move(pages))}
    });
}

void SetSource(ArchivedSourceRuleAnalysis& analysis, const Rules::SourceRuleDatabase& database, std::size_t workLimit)
{
    analysis.profile = database.profile;
    analysis.sourceSha256 = database.sourceSha256;
    analysis.sourceRelease = Rules::DescribeSourceRuleRelease(database);
    analysis.inventoryUnsupportedRules = database.unsupported;
    analysis.workLimit = workLimit;
    for (const auto& rule : database.rules) // 不对来源规则数量另设上限。
    {
        if (rule.kind == "yara-bytes")
        {
            ++analysis.candidateRules;
            if (analysis.fileInput && Rules::SourceRuleRequiresCompleteFile(rule))
                ++analysis.requiresCompleteFile.candidate;
        }
    }
}

void EvaluateContent(ArchivedSourceRuleAnalysis& analysis, const Rules::SourceRuleDatabase& database,
    std::string_view selectedBytes, const ArchivedSourceRuleCancellation& shouldCancel, std::size_t occurrencesPerString = 0,
    bool usePairIndex = false)
{
    if (!database.error.empty())
    {
        analysis.error = database.error;
        if (usePairIndex) analysis.pairIndex.status = "source-rules-load-error";
        MarkRemainingUnknown(analysis, "source-rules-load-error");
        return;
    }
    if (analysis.canceled)
    {
        if (usePairIndex) analysis.pairIndex.status = "canceled";
        MarkRemainingUnknown(analysis, "canceled");
        return;
    }
    if (!analysis.selection)
    {
        const auto reason = analysis.fileInput ? "incomplete-file" : "incomplete-selected-range";
        if (usePairIndex) analysis.pairIndex.status = reason;
        MarkRemainingUnknown(analysis, reason);
        return;
    }
    const auto content = std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(selectedBytes.data()), selectedBytes.size()); // 求值与调用方导出共享权威选区原字节，不再拼接。
    // 一次调用只处理一个已核验文件或选区。局部位表及其输入借用在返回前一起结束。
    std::optional<Rules::SourcePairIndex> index;
    if (usePairIndex)
    {
        index.emplace(content, shouldCancel);
        analysis.pairIndex = index->stats();
        if (analysis.pairIndex.status == "canceled")
        {
            analysis.canceled = true;
            MarkRemainingUnknown(analysis, "canceled");
            return;
        }
    }
    Rules::SourceOccurrenceBudget budget{occurrencesPerString}; // 额外预算跨规则共用，原判断逐条独立。
    for (const auto& rule : database.rules) // 保留冻结库顺序，无命中数量上限。
    {
        if (Canceled(shouldCancel))
        {
            analysis.canceled = true;
            if (index) analysis.pairIndex = index->stats();
            MarkRemainingUnknown(analysis, "canceled");
            return;
        }
        if (rule.kind != "yara-bytes")
        {
            continue;
        }
        // 同次借用原规则，取消仍在每条前判断；结果保留原source/basis及span相对偏移。
        auto match = analysis.fileInput
            ? Rules::AnalyzeSourceFileRule(database, rule, content, analysis.workLimit, index ? &*index : nullptr)
            : Rules::AnalyzeSourceMemoryRule(database, rule, content, analysis.workLimit, occurrencesPerString != 0,
                occurrencesPerString > 1 ? &budget : nullptr, index ? &*index : nullptr);
        if (analysis.fileInput && Rules::SourceRuleRequiresCompleteFile(rule))
        {
            auto& counts = analysis.requiresCompleteFile;
            ++counts.evaluated;
            if (match.truth == Rules::Truth::True) ++counts.matched;
            else if (match.truth == Rules::Truth::False) ++counts.notMatched;
            else if (match.reason == "budget") ++counts.budget;
        }
        if (match.truth == Rules::Truth::True)
        {
            analysis.matches.push_back(std::move(match));
        }
        else if (match.truth == Rules::Truth::False)
        {
            ++analysis.notMatchedRules;
        }
        else
        {
            ++analysis.unknownReasons[match.reason.empty() ? "unknown-content" : match.reason];
            ++analysis.unknownRules;
            if (match.reason == "budget")
            {
                ++analysis.budgetRules;
            }
        }
        ++analysis.evaluatedRules;
    }
    if (index) analysis.pairIndex = index->stats();
    analysis.canceled = Canceled(shouldCancel);
    analysis.complete = !analysis.canceled && analysis.evaluatedRules == analysis.candidateRules;
}
} // namespace

ProjectResult ReadArchivedSourceFile(const ProjectDocument& project, std::string_view sample, std::uint64_t ordinal,
    FileArtifact& artifact, const ArchivedSourceRuleCancellation& shouldCancel)
{
    artifact = {};
    std::string content;
    const auto append = [&](std::uint64_t offset, std::string_view chunk) -> ProjectResult {
        if (offset != content.size()) return {ProjectError::Corrupt, 0, "fileRulesChunkOrder"};
        content.append(chunk);
        return {};
    };
    // 流式分块在最终检查点通过前只是暂存，失败或不完整时不把前缀交给求值器。
    FileArtifact checked;
    if (const auto status = VisitFileArtifact(project, sample, ordinal, checked, append, shouldCancel); !status)
        return status;
    if (checked.ordinal != ordinal || (checked.complete && checked.sampledBytes != content.size()))
        return {ProjectError::Corrupt, 0, "fileRulesArchiveBinding"};
    if (checked.complete) checked.bytes = std::move(content);
    artifact = std::move(checked);
    return {};
}

Evidence::JsonValue ArchivedSourceRuleIndexDocument(const Rules::SourcePairIndexStats& stats)
{
    using namespace ProjectStorage;
    return Object({
        {"kind", Text("adjacent-byte-pairs")}, {"status", Text(stats.status)},
        {"tableBytes", Number(Rules::SourcePairIndex::TableBytes)},
        {"inputLimit", Number(Rules::SourcePairIndex::InputLimit)}, {"indexedBytes", Number(stats.indexedBytes)},
        {"buildWorkLimit", Number(Rules::SourcePairIndex::BuildWorkLimit)},
        {"buildWorkUsed", Number(stats.buildWorkUsed)}, {"lookupWorkUsed", Number(stats.lookupWorkUsed)},
        {"excludedEncodings", Number(stats.excludedEncodings)}});
}

Evidence::JsonObject ArchivedSourceFileFields(const FileArtifact& artifact, std::string_view projectId,
    std::string_view sample, const ArchivedSourceRuleAnalysis& analysis)
{
    auto fields = *FileArtifactJson(artifact).asObject();
    fields.emplace_back("projectId", V::makeString(std::string(projectId)));
    fields.emplace_back("sampleId", V::makeString(std::string(sample)));
    fields.emplace_back("sourceRuleAnalysis", ArchivedSourceRuleAnalysisDocument(analysis));
    if (analysis.pairIndex.status != "disabled")
        fields.emplace_back("sourceRuleIndex", ArchivedSourceRuleIndexDocument(analysis.pairIndex));
    return fields;
}

ArchivedSourceRuleAnalysis AnalyzeArchivedSourceFile(const FileArtifact& artifact,
    const Rules::SourceRuleDatabase& database, const ArchivedSourceRuleCancellation& shouldCancel, std::size_t workLimit,
    bool usePairIndex)
{
    ArchivedSourceRuleAnalysis analysis;
    analysis.fileInput = true;
    SetSource(analysis, database, workLimit);
    try
    {
        // A selected reference and a recorded file event retain different provenance.
        // The archived content hash binds the complete byte stream, not the final physical segment.
        const bool valid = artifact.complete && artifact.identity && !artifact.identity->objectOnly &&
            artifact.identity->size == artifact.sampledBytes && artifact.bytes.size() == artifact.sampledBytes &&
            ProjectStorage::IsHash(artifact.contentSha256);
        analysis.archive = V::makeObject({
            {"stream", V::makeString("raw-file")}, {"ordinal", Count(artifact.ordinal)},
            {"firstRawOrdinal", Count(artifact.firstRawOrdinal)}, {"lastRawOrdinal", Count(artifact.lastRawOrdinal)},
            {"archiveSha256", V::makeString(artifact.archiveSha256)},
            {"contentSha256", valid ? V::makeString(artifact.contentSha256) : V::makeNull()},
            {"selectedReference", V::makeBool(artifact.observation.selectedReference)}
        });
        analysis.input = V::makeObject({
            {"completeFile", V::makeBool(valid)}, {"fileSize", valid ? Count(artifact.sampledBytes) : V::makeNull()},
            {"verifiedBytes", Count(valid ? artifact.sampledBytes : 0)}
        });
        if (valid) analysis.selection = {};
        else if (artifact.complete)
        {
            analysis.error = "file-content-mismatch";
            if (usePairIndex) analysis.pairIndex.status = "file-content-mismatch";
            MarkRemainingUnknown(analysis, "file-content-mismatch");
            return analysis;
        }
        else analysis.selection = {ProjectError::RecoveryRequired, 0, "incomplete-file"};
        analysis.canceled = Canceled(shouldCancel);
        EvaluateContent(analysis, database, artifact.bytes, shouldCancel, 0, usePairIndex);
    }
    catch (const std::bad_alloc&)
    {
        analysis.error = "archived-source-allocation-failed";
        if (usePairIndex) analysis.pairIndex.status = "resource-failure";
        MarkRemainingUnknown(analysis, "resource-failure");
    }
    catch (const std::length_error&)
    {
        analysis.error = "archived-source-capacity-overflow";
        if (usePairIndex) analysis.pairIndex.status = "resource-failure";
        MarkRemainingUnknown(analysis, "resource-failure");
    }
    return analysis;
}

// 兼容原调用：以完整计划范围为实际输入，内部缓冲仅在此默认入口使用。
ArchivedSourceRuleAnalysis AnalyzeArchivedSourceMemory(const ArchivedMemorySnapshot& snapshot,
    std::uint64_t ordinal, const Rules::SourceRuleDatabase& database,
    const ArchivedSourceRuleCancellation& shouldCancel, std::size_t workLimit, std::size_t occurrencesPerString,
    bool usePairIndex)
{
    std::string selectedBytes; // 默认调用不需要导出字节，只保留本次内容求值期间的唯一选区缓冲。
    return AnalyzeArchivedSourceMemory(snapshot, ordinal, database, snapshot.range, selectedBytes, shouldCancel, workLimit,
        occurrencesPerString, usePairIndex);
}

// 输入真实选区并复用权威选择器的唯一字节缓冲；规则包错误与原载荷选取结果相互独立。
ArchivedSourceRuleAnalysis AnalyzeArchivedSourceMemory(const ArchivedMemorySnapshot& snapshot,
    std::uint64_t ordinal, const Rules::SourceRuleDatabase& database, memory::Range range, std::string& selectedBytes,
    const ArchivedSourceRuleCancellation& shouldCancel, std::size_t workLimit, std::size_t occurrencesPerString,
    bool usePairIndex)
{
    ArchivedSourceRuleAnalysis analysis; // 返回拥有型结果供CLI和既有Qt后台任务共享。
    selectedBytes.clear(); // 失败或取消前不沿用调用方上一次请求的字节。
    SetSource(analysis, database, workLimit);
    try
    {
        analysis.archive = ArchiveDocument(snapshot, ordinal, shouldCancel, analysis.canceled);
        if (!analysis.canceled && !Canceled(shouldCancel))
        {
            // 只调用一次原选取入口；其成功允许原快照其它位置存在缺页，失败不会留下局部字节。
            analysis.selection = SelectMemorySnapshotBytes(snapshot, range, selectedBytes);
        }
        analysis.input = InputDocument(snapshot, range, analysis.selection, selectedBytes.size(), shouldCancel, analysis.canceled);
        analysis.canceled = analysis.canceled || Canceled(shouldCancel);
        // 即使末页的原字节齐备，整份快照也可能在正式收尾前终止。这时仅保留原选区求值。
        const bool unfinished = usePairIndex && !snapshot.completeRange && range.base == snapshot.range.base &&
            range.length == snapshot.range.length && analysis.selection && !analysis.canceled && database.error.empty();
        EvaluateContent(analysis, database, selectedBytes, shouldCancel, occurrencesPerString, usePairIndex && !unfinished);
        if (unfinished) analysis.pairIndex.status = "incomplete-archive";
    }
    catch (const std::bad_alloc&)
    {
        analysis.error = "archived-source-allocation-failed";
        MarkRemainingUnknown(analysis, "resource-failure");
    }
    catch (const std::length_error&)
    {
        analysis.error = "archived-source-capacity-overflow";
        MarkRemainingUnknown(analysis, "resource-failure");
    }
    return analysis;
}

// 原范围坐标和来源包身份与所有确定命中一起输出，不提供无害或执行判定字段。
Evidence::JsonValue ArchivedSourceRuleAnalysisDocument(const ArchivedSourceRuleAnalysis& analysis)
{
    Evidence::JsonArray matches; // 全部确定命中，保留原规则顺序与来源依据。
    for (const auto& match : analysis.matches) // 只有AnalyzeArchivedSourceMemory确认的True进入该集合。
    {
        matches.push_back(V::makeObject({
            {"ruleId", V::makeString(match.ruleId)},
            {"kind", V::makeString(match.kind)},
            {"title", V::makeString(match.title)},
            {"titleZh", V::makeString(match.titleZh)},
            {"sourceId", V::makeString(match.sourceId)},
            {"sourceRuleId", V::makeString(match.sourceRuleId)},
            // 原条件依据中的offset相对于选区起点或文件开头，source保留来源原文和身份。
            {"truth", V::makeString("true")},
            {"evidence", V::makeString("verified-archived-content-match")},
            {"source", match.source},
            {"basis", match.basis},
            {"workUsed", Count(match.workUsed)}
        }));
    }
    Evidence::JsonObject reasons; // 保留实际出现的全部Unknown原因，不截断条数。
    for (const auto& [reason, count] : analysis.unknownReasons) // 原因和计数只描述本次内容求值覆盖。
    {
        reasons.emplace_back(reason, Count(count));
    }
    return V::makeObject({
        {"profile", V::makeString(analysis.fileInput ? "ksword-archived-source-file-v1" : "ksword-archived-source-memory-v1")},
        {"archive", analysis.archive},
        {"input", analysis.input},
        {"sourceProfile", V::makeString(analysis.profile)},
        {"sourceSha256", V::makeString(analysis.sourceSha256)},
        {"sourceRelease", analysis.sourceRelease},
        {"error", analysis.error.empty() ? V::makeNull() : V::makeString(analysis.error)},
        {"scope", V::makeString(analysis.fileInput ? "complete-archived-file-only" : "complete-selected-range-only")},
        {"boundaryPolicy", V::makeString(analysis.fileInput ? "verified-file-ends-are-input-boundaries" : "selected-range-ends-are-input-boundaries")},
        {"basisOffsetOrigin", V::makeString(analysis.fileInput ? "file-start" : "input.range.base")},
        {"processConclusion", V::makeString("unknown")},
        {"completeFileConclusion", V::makeString("unknown")},
        {"executionConclusion", V::makeString("unknown")},
        // 求值完成与规则是否已知分别报告；预算Unknown不会被complete掩盖。
        {"complete", V::makeBool(analysis.complete)},
        {"canceled", V::makeBool(analysis.canceled)},
        {"candidateRules", Count(analysis.candidateRules)},
        {"evaluatedRules", Count(analysis.evaluatedRules)},
        {"matchedRules", Count(analysis.matches.size())},
        {"notMatchedRules", Count(analysis.notMatchedRules)},
        {"unknownRules", Count(analysis.unknownRules)},
        {"budgetRules", Count(analysis.budgetRules)},
        {"workLimitPerRule", Count(analysis.workLimit)},
        {"inventoryUnsupportedRules", Count(analysis.inventoryUnsupportedRules)},
        {"unknownReasons", V::makeObject(std::move(reasons))},
        {"matches", V::makeArray(std::move(matches))}
    });
}

} // namespace Ksword::BehaviorAnalysis
