#include "ApiCoverageReplay.h"
#include "../Project/ProjectStorage.h"
#include "../../../shared/evidence/ApiThreadResumeFields.h"
#include <algorithm>
#include <iterator>

namespace ks::cli::behavior_analysis {
namespace {
namespace Project = Ksword::BehaviorAnalysis;
namespace Archive = ks::cli::behavior_analysis::archive;
namespace Evidence = Ksword::Evidence;

// 输入原包定长UTF-16字段；只输出字段内正文，不借当前live模型补名称。
template<std::size_t Count>
std::wstring PacketText(const wchar_t (&text)[Count])
{
    return {text, std::find(text, text + Count, L'\0')};
}

// 输入已读回原包及其双坐标；输出覆盖自身字段，原1000字节可按请求完整返回。
Json CoverageRow(const Evidence::ArchivedApiMonitorClue& row, std::uint64_t ordinal,
    std::uint64_t sequence, std::string_view originalBytes, bool includePacket)
{
    const auto& packet = row.packet; // 仅借用已通过本段校验的原字节。
    const auto producer = Evidence::ReadApiResumeProducerState(packet);
    const auto* role = producer ? L"resume-producer-state" :
        Project::IsCooperativeAgentDiagnostic(packet) ? L"agent-diagnostic" : L"coverage-snapshot";
    std::vector<std::pair<std::wstring, Json>> fields{
        {L"rawSegment", Json::count(ordinal)}, {L"rawSequence", Json::count(sequence)},
        {L"sourceSequence", Json::count(row.sourceSequence)}, {L"pid", Json::number(packet.pid)},
        {L"archivedCallerCreation100ns", Json::count(row.readerCreation)},
        {L"sourceSessionIdentity", Json::count(packet.sessionIdentity)},
        {L"packetRole", Json::string(role)}, {L"tid", Json::number(packet.tid)},
        {L"timestamp100ns", Json::count(packet.timestamp100ns)}, {L"category", Json::number(packet.category)},
        {L"resultKind", Json::number(packet.resultKind)}, {L"resultCode", Json::signedNumber(packet.resultCode)},
        {L"operationId", Json::count(packet.operationId)},
        {L"eventKind", Json::number(packet.eventKind)}, {L"hookKind", Json::number(packet.hookKind)},
        {L"coverageState", Json::number(packet.coverageState)},
        {L"snapshotRevision", Json::count(packet.snapshotRevision)},
        {L"snapshotIndex", Json::number(packet.snapshotIndex)}, {L"snapshotCount", Json::number(packet.snapshotCount)},
        {L"module", Json::string(PacketText(packet.moduleName))}, {L"api", Json::string(PacketText(packet.apiName))},
        {L"detail", Json::string(PacketText(packet.detailText))}};
    if (producer) {
        std::vector<std::pair<std::wstring, Json>> counters;
        for (std::size_t i = 0; i < producer->size(); ++i) {
            const auto name = Evidence::kApiResumeProducerCounterNames[i];
            counters.emplace_back(std::wstring(name.begin(), name.end()), Json::count((*producer)[i]));
        }
        fields.emplace_back(L"producerState", Json::object({
            {L"schema", Json::string(L"ARPS1")},
            {L"api", Json::string(packet.operationId == 1 ? L"ResumeThread" : L"NtResumeThread")},
            {L"counters", Json::object(counters)},
            {L"semantics", Json::string(L"individually sampled cumulative producer counters; not OS call facts, loss totals, coverage completeness or delivery ACK")}}));
    }
    if (includePacket)
    {
        const auto* bytes = reinterpret_cast<const std::uint8_t*>(originalBytes.data()); // 直接返回原档字节，保留填充位。
        fields.emplace_back(L"packet", Json::bytes({bytes, bytes + originalBytes.size()}, originalBytes.size()));
    }
    return Json::object(fields);
}
}

Result ReplayApiCoverage(const Project::ProjectDocument& document, const std::string& sample,
    std::uint64_t after, std::uint64_t limit, bool includePacket)
{
    Project::ProjectApiCheckpoint checkpoint; // 独立覆盖流的上次已核验水位。
    std::vector<Json> page; // 返回页有界，验证仍遍历全部已发布原段。
    std::uint64_t lastShown = after; // Stored坐标包含每段计划，不与普通API游标混用。
    bool more = false; // 页外仍有真实原包时才给出下一游标。
    Project::ProjectResult status; // 保留第一个未通过的段，不跳段补造完整性。
    for (std::uint64_t ordinal = 1; ordinal; ++ordinal)
    {
        std::vector<Json> staged; // 本段未通过SHA与检查点前不发布给外部。
        auto segmentLast = lastShown; // 本段成功后才推进翻页游标。
        bool segmentMore = false; // 同样等待整段验证成功后发布。
        status = Project::ReadApiCheckpoint(document, sample, ordinal, checkpoint.ordinal ? &checkpoint : nullptr,
            checkpoint, [&](const auto&, const auto&, const auto& records) {
                for (const auto& record : records)
                {
                    const auto* raw = std::get_if<Archive::RawRecordV1>(&record.body); // 首尾元数据没有原包。
                    const auto row = raw ? Project::ReadCommittedApiPacket(*raw) : std::nullopt;
                    if (!row || record.recordSequence <= after) continue;
                    if (page.size() + staged.size() < limit)
                    {
                        staged.push_back(CoverageRow(*row, ordinal, record.recordSequence, raw->inlineRawData, includePacket));
                        segmentLast = record.recordSequence;
                    }
                    else segmentMore = true;
                }
                return true;
            }, Project::ProjectEvidenceLane::ApiCoverage);
        if (!status) break;
        more |= segmentMore;
        lastShown = segmentLast;
        page.insert(page.end(), std::make_move_iterator(staged.begin()), std::make_move_iterator(staged.end()));
        if (checkpoint.finalSegment) break;
    }
    const bool invalid = !status && status.error != Project::ProjectError::NotFound;
    const bool missing = checkpoint.ordinal == 0; // 旧档缺独立流明确不可用，不回退summary或普通API流。
    return Result{invalid ? 4 : missing ? 5 : 0, Json::object({
        {L"status", Json::string(invalid ? L"readback-failed" : missing ? L"coverage-unavailable" :
            checkpoint.finalSegment ? L"readback-verified" : L"readback-prefix")},
        {L"sampleId", Json::string({sample.begin(), sample.end()})}, {L"stream", Json::string(L"raw-api-coverage")},
        {L"committedSegments", Json::count(checkpoint.ordinal)}, {L"sourceRows", Json::count(checkpoint.lastSourceSequence)},
        {L"finalSegment", Json::boolean(checkpoint.finalSegment)},
        {L"snapshotCompleteness", Json::string(L"verify original per-source Begin/Items/End; finalSegment is archive sealing only")},
        {L"agentDiagnostics", Json::string(L"original Agent reports from verified sources; not business API calls, readiness grants or proof that all diagnostics were delivered")},
        {L"failedSegment", invalid ? Json::count(checkpoint.ordinal + 1) : Json{}},
        {L"error", status ? Json{} : Json::string(Project::ProjectStorage::WideAscii(status.detail))},
        {L"nextAfter", more && !page.empty() ? Json::count(lastShown) : Json{}},
        {L"rows", Json::array(page)}}), {}};
}

} // namespace ks::cli::behavior_analysis
