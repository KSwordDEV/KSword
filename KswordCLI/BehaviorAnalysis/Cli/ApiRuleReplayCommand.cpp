#include "ApiRuleReplayCommand.h"

#include "../../CommandRegistry.h"
#include "../Project/ProjectApiCheckpoint.h"
#include "../Project/ProjectStorage.h"
#include "../Rules/BehaviorPresets.h"
#include "../Rules/RuleVariableCatalog.h"
#include "../../../Ksword5.1/Ksword5.1/ksword/string/string.h"

#include <iterator>
#include <filesystem>
#include <set>
#include <string>
#include <utility>

namespace ks::cli::behavior_analysis {
namespace {

namespace project = Ksword::BehaviorAnalysis;
namespace storage = project::ProjectStorage;
namespace rules = project::Rules;
namespace evidence = Ksword::Evidence;
using project::ProjectError;
using project::ProjectResult;

constexpr std::uint64_t kDefaultMaxSegments = 1024; // 无状态兼容入口的显式总I/O预算；长记录优先用会话游标。
constexpr std::uint64_t kMaxConfiguredSegments = 65536;
constexpr std::uint64_t kMaxImportBytes = 32u << 20; // 与 API 导入回放使用相同的段扫描预算。
constexpr std::uint64_t kMaxPageRows = 100;

std::wstring Wide(std::string_view ascii)
{
    return {ascii.begin(), ascii.end()};
}

// 共享规则结果已是无损 JSON；只转编码，保留完整来源和全命中数组。
Json RuleDocument(const evidence::JsonValue& value)
{
    return Json{ks::str::Utf8ToUtf16(evidence::WriteJson(value)), L"rule-document"};
}

std::string NarrowAscii(std::wstring_view ascii)
{
    std::string result;
    result.reserve(ascii.size());
    for (const auto character : ascii) {
        result.push_back(static_cast<char>(character));
    }
    return result;
}

struct LocatedClue {
    std::uint64_t segment;
    std::uint64_t block;
    std::uint64_t sequence;
    std::uint64_t sourceSequence;
    std::uint64_t recordOffset;
    std::uint64_t packetOffset;
    std::uint32_t packetBytes;
    std::string api;
    std::string_view family;
    std::optional<rules::ArchivedApiMemoryWriteReturn> memoryWriteReturn; // 同一原包的显式返回字段。
    rules::ApiPresetEvidence evidence; // 有效位与原返回均来自本次核验的完整原包。
};

// 页索引只用于选中线索。位置字段直接取自同一次 Stored 扫描。
struct CluePage {
    std::uint64_t offset;
    std::uint64_t limit;
    bool allCalls = false; // true 时同时评估归档线索以外、业务目录可识别的普通调用。
    std::uint64_t seen = 0;
    std::vector<LocatedClue> rows{};

    void Add(const archive::SegmentIdentity& segment, const archive::BlockInfo& block,
        const archive::DecodedRecord& record, const archive::RawRecordV1& raw,
        const evidence::ArchivedApiMonitorClue& clue)
    {
        // 归档分类优先；扩展范围只补充业务目录条目，不改写归档中的线索计数。
        const auto* entry = clue.clue || !allCalls ? clue.clue : evidence::ClassifyApiMonitorCall(clue.packet);
        if (!entry) {
            return;
        }
        const auto index = seen++;
        if (index < offset || rows.size() == limit) {
            return;
        }
        const auto outcome = evidence::ReadApiMonitorMemoryWriteReturn(clue.packet); // 不从摘要推断返回结果。
        rows.push_back({segment.ordinal, block.ordinal, record.recordSequence, clue.sourceSequence,
            record.recordOffset, record.recordOffset + archive::kRecordHeaderBytes + raw.inlineRawOffsetInPayload,
            raw.inlineRawBytes, NarrowAscii(entry->api), entry->family,
            outcome ? std::optional{rules::ArchivedApiMemoryWriteReturn{outcome->returned, outcome->statusCode}} : std::nullopt,
            rules::ReadApiPresetEvidence(clue)}); // 同记录原包及已归档名称；旧档不查询当前同PID。
    }
};

struct Readback {
    std::uint64_t maxSegments = 0, verifiedRawBytes = 0;
    std::uint64_t verifiedSegments = 0;
    std::uint64_t verifiedPacketRows = 0;
    std::uint64_t verifiedClueRows = 0;
    std::optional<std::uint64_t> declaredImportSourceRows;
    evidence::ApiMonitorArchiveSource source = evidence::ApiMonitorArchiveSource::LegacyUnspecified; // 单段尾记声明。
    archive::RawEvidenceBoundary end{};
    std::string sha256;
    bool terminalVerified = false;
    std::optional<project::ProjectApiCheckpoint> lastCheckpoint;
};

// 单段导入必须核验全部封装和尾记。页外的证据也参与验证。
ProjectResult ReadImport(const project::ProjectDocument& document, std::string_view sampleId,
    CluePage& page, Readback& out)
{
    evidence::ApiMonitorClueReadback api;
    ProjectResult decode;
    const archive::SegmentBodyVisitor visit = [&](const auto& identity, const auto& block, const auto& records) {
        for (const auto& record : records) {
            const auto& raw = std::get<archive::RawRecordV1>(record.body);
            const auto metadata = evidence::ParseJson(raw.metadataJson);
            if (!metadata.ok()) {
                decode = storage::Failure(ProjectError::Corrupt, "apiRuleReplayMetadata");
                return false;
            }
            if (record.recordSequence == 1 && !evidence::IsApiMonitorClueImport(metadata.value)) {
                decode = storage::Failure(ProjectError::Unsupported, "apiRuleReplayArchiveSource");
                return false;
            }
            std::optional<evidence::ArchivedApiMonitorClue> clue;
            if (!api.Accept(metadata.value, raw.inlineRawData, clue)) {
                decode = storage::Failure(ProjectError::Corrupt, "apiRuleReplayImportTailOrRecord");
                return false;
            }
            if (clue) {
                page.Add(identity, block, record, raw, *clue);
            }
        }
        return true;
    };

    archive::RawEvidenceScanResult scan;
    std::string hash;
    const auto read = document.ReadRawEvidenceSegment({document.Info()->projectId, sampleId, 1, {}, 0,
        visit, kMaxImportBytes}, scan, &hash);
    if (!read) {
        return read;
    }
    if (!decode) {
        return decode;
    }
    const auto& framing = scan.segment.framing;
    if (framing.status == archive::SegmentScanStatus::IoError) {
        return storage::WinFailure("apiRuleReplayImportRead", framing.error.win32Error);
    }
    if (framing.status == archive::SegmentScanStatus::Unsupported) {
        return storage::Failure(ProjectError::Unsupported, "apiRuleReplayImportFraming");
    }
    if (!api.ended || !scan.checked || !scan.VerifiedBoundary(*scan.checked) || hash.empty()) {
        return storage::Failure(ProjectError::Corrupt, "apiRuleReplayImportBoundary");
    }
    out.verifiedSegments = 1;
    out.verifiedPacketRows = api.clues;
    out.verifiedClueRows = api.clues;
    out.declaredImportSourceRows = api.sourceRows;
    out.source = api.source;
    out.end = *scan.checked;
    out.verifiedRawBytes = out.end.byteOffset;
    out.sha256 = std::move(hash);
    out.terminalVerified = true;
    return {};
}

ProjectResult ReadFollow(const project::ProjectDocument& document, std::string_view sampleId,
    CluePage& page, Readback& out)
{
    const archive::SegmentBodyVisitor visit = [&](const auto& identity, const auto& block, const auto& records) {
        for (const auto& record : records) {
            const auto& raw = std::get<archive::RawRecordV1>(record.body);
            // 默认只取归档线索；扩展范围读取全部已提交原包，由 Add 按业务目录筛选。
            if (const auto clue = page.allCalls ? project::ReadCommittedApiPacket(raw) : project::ReadCommittedApiClue(raw)) {
                page.Add(identity, block, record, raw, *clue);
            }
        }
        return true;
    };

    for (std::uint64_t ordinal = 1; ordinal <= out.maxSegments; ++ordinal) {
        const auto rowsBefore = page.rows.size();
        project::ProjectApiCheckpoint checkpoint;
        const auto read = project::ReadApiCheckpoint(document, sampleId, ordinal,
            out.lastCheckpoint ? &*out.lastCheckpoint : nullptr, checkpoint, visit);
        if (!read) {
            // 回调先于摘要比对。失败段的任何线索都不得进入求值器。
            page.rows.resize(rowsBefore);
            page.seen = out.verifiedClueRows;
            return read;
        }
        out.verifiedSegments = ordinal;
        out.verifiedPacketRows = checkpoint.lastSourceSequence;
        out.verifiedClueRows = page.seen;
        out.source = checkpoint.source;
        out.end = checkpoint.rawEnd;
        out.verifiedRawBytes += checkpoint.rawEnd.byteOffset;
        out.sha256 = checkpoint.rawSha256;
        out.terminalVerified = checkpoint.finalSegment;
        out.lastCheckpoint = std::move(checkpoint);
        if (out.terminalVerified) {
            return {};
        }
    }
    return storage::Failure(ProjectError::LimitExceeded, "apiRuleReplayCheckpointLimit");
}

Json ErrorJson(const ProjectResult& error)
{
    return Json::object({{L"code", Json::string(Wide(project::ProjectErrorName(error.error)))},
        {L"detail", Json::string(Wide(error.detail))},
        {L"win32Error", error.nativeError ? Json::number(error.nativeError) : Json{}}});
}

Result Failure(int code, const wchar_t* status, std::wstring_view projectId, std::wstring_view sampleId,
    const ProjectResult& error)
{
    return {code, Json::object({{L"status", Json::string(status)},
        {L"projectId", projectId.empty() ? Json{} : Json::string(std::wstring(projectId))},
        {L"sampleId", Json::string(std::wstring(sampleId))}, {L"error", ErrorJson(error)}}), {status}};
}

Json Coverage(const Readback& read, const ProjectResult& stop)
{
    const auto* final = read.lastCheckpoint && read.terminalVerified ? &*read.lastCheckpoint : nullptr;
    return Json::object({
        {L"collection", Json::string(L"unknown")},
        {L"ruleInput", Json::string(L"classified-api-observations-only")},
        {L"verifiedSegments", Json::count(read.verifiedSegments)},
        {L"verifiedPacketRows", Json::count(read.verifiedPacketRows)},
        {L"eligibleClueRows", Json::count(read.verifiedClueRows)},
        {L"importDeclaredSourceRows", read.declaredImportSourceRows ? Json::count(*read.declaredImportSourceRows) : Json{}},
        {L"terminalVerified", Json::boolean(read.terminalVerified)},
        {L"historyComplete", Json::boolean(static_cast<bool>(stop) && read.terminalVerified)},
        {L"scanBudget", Json::object({{L"maxSegments", read.maxSegments ? Json::count(read.maxSegments) : Json{}},
            {L"usedSegments", Json::count(read.verifiedSegments)}, {L"verifiedRawBytes", Json::count(read.verifiedRawBytes)},
            {L"perSegmentRawLimitBytes", Json::count(read.maxSegments ? 512u << 10 : kMaxImportBytes)},
            {L"restartsFromSegmentOne", Json::boolean(true)}})},
        {L"lastVerifiedRaw", Json::object({{L"segment", Json::count(read.verifiedSegments)},
            {L"block", Json::count(read.end.blockOrdinal)}, {L"endOffset", Json::count(read.end.byteOffset)},
            {L"lastSequence", Json::count(read.end.lastSequence)}, {L"sha256", Json::string(Wide(read.sha256))}})},
        {L"uncheckedTailBytesInLastSegment", read.lastCheckpoint ?
            Json::count(read.lastCheckpoint->rawFileBytes - read.end.byteOffset) : Json{}},
        {L"firstUnverifiedSegment", stop ? Json{} : Json::count(read.verifiedSegments + 1)},
        {L"readError", stop ? Json{} : ErrorJson(stop)},
        {L"followEnd", final ? Json::object({{L"reason", Json::string(Wide(final->stopReason))},
            {L"sourceState", Json::string(Wide(final->sourceState))},
            {L"cutoffReached", Json::boolean(final->sourceCutoffReached)},
            {L"partialLineBytes", Json::count(final->partialLineBytes)}}) : Json{}}
    });
}

// 接收当前解析库与已核验检查点，返回成功/失败回执共用的规则身份字段。
std::vector<std::pair<std::wstring, Json>> RuleIdentityFields(const rules::ApiPresetDatabase& database,
    const project::ProjectApiCheckpoint* checkpoint)
{
    const bool recorded = checkpoint && !checkpoint->ruleSourceSha256.empty(); // 采集时摘要缺失则不比较。
    const bool replayKnown = database.error.empty() && !database.sourceSha256.empty(); // 配置失败时当前身份未知。
    return {
        {L"presetSet", database.presetSet.empty() ? Json{} : Json::string(Wide(database.presetSet))},
        {L"sourceSha256", database.sourceSha256.empty() ? Json{} : Json::string(Wide(database.sourceSha256))},
        {L"recordedPresetSet", checkpoint && !checkpoint->rulePresetSet.empty()
            ? Json::string(Wide(checkpoint->rulePresetSet)) : Json{}},
        {L"recordedSourceSha256", recorded ? Json::string(Wide(checkpoint->ruleSourceSha256)) : Json{}},
        {L"matchesRecordedRules", recorded && replayKnown
            ? Json::boolean(checkpoint->ruleSourceSha256 == database.sourceSha256) : Json{}},
        {L"configError", database.error.empty() ? Json{} :
            Json::string(ks::str::Utf8ToUtf16(database.error))}
    };
}

// code/status 为规则错误退出语义；projectId/sampleId 与 error 保留调用对象和首错；read/stop 提供已核验覆盖，database 提供实际可知的规则身份；返回不含部分 matches 的错误回执。
Result RuleFailure(int code, const wchar_t* status, std::wstring_view projectId, std::wstring_view sampleId,
    const ProjectResult& error, const Readback& read, const ProjectResult& stop,
    const rules::ApiPresetDatabase& database)
{
    std::vector<std::pair<std::wstring, Json>> fields{ // 规则错误的稳定主体、错误来源和归档覆盖。
        {L"status", Json::string(status)},
        {L"projectId", projectId.empty() ? Json{} : Json::string(std::wstring(projectId))},
        {L"sampleId", Json::string(std::wstring(sampleId))},
        {L"error", ErrorJson(error)},
        {L"coverage", Coverage(read, stop)}
    };
    const auto* checkpoint = read.lastCheckpoint ? &*read.lastCheckpoint : nullptr; // 只借用本次读回持有的计划。
    auto identities = RuleIdentityFields(database, checkpoint); // 与成功回执使用相同未知值语义。
    fields.insert(fields.end(), std::make_move_iterator(identities.begin()),
        std::make_move_iterator(identities.end()));
    return {code, Json::object(fields), {status}};
}

Result RunReplay(const Args& args)
{
    const auto sampleId = args.require(L"--sample");
    const auto path = args.require(L"--project");
    if (sampleId.size() != 36 || sampleId.find_first_not_of(L"0123456789abcdef-") != sampleId.npos) {
        return Failure(1, L"invalid-sample-id", {}, sampleId, storage::Failure(ProjectError::InvalidArgument, "sampleId"));
    }
    const auto id = NarrowAscii(sampleId);
    if (!storage::IsUuid(id)) {
        return Failure(1, L"invalid-sample-id", {}, sampleId, storage::Failure(ProjectError::InvalidArgument, "sampleId"));
    }
    const auto profileName = args.get(L"--profile", L"grouped");
    if (profileName != L"grouped" && profileName != L"by-category") {
        return Failure(1, L"invalid-profile", {}, sampleId, storage::Failure(ProjectError::InvalidArgument, "profile"));
    }
    const auto profile = profileName == L"grouped" ? rules::ApiPresetProfile::Grouped : rules::ApiPresetProfile::ByCategory;
    const auto rowScope = args.get(L"--rows", L"clues"); // 默认保持原线索分页，calls 扩展到业务目录内的全部调用。
    if (rowScope != L"clues" && rowScope != L"calls") {
        return Failure(1, L"invalid-row-scope", {}, sampleId, storage::Failure(ProjectError::InvalidArgument, "rows"));
    }
    CluePage page{args.integer(L"--offset", 0), args.integer(L"--limit", 25), rowScope == L"calls"};
    const auto maxSegments = args.integer(L"--max-segments", kDefaultMaxSegments);
    if (!maxSegments || maxSegments > kMaxConfiguredSegments) {
        return Failure(1, L"invalid-scan-budget", {}, sampleId,
            storage::Failure(ProjectError::InvalidArgument, "maxSegments"));
    }
    if (!page.limit || page.limit > kMaxPageRows) {
        return Failure(1, L"invalid-page-limit", {}, sampleId, storage::Failure(ProjectError::InvalidArgument, "limit"));
    }
    page.rows.reserve(static_cast<std::size_t>(page.limit));

    project::ProjectDocument document;
    if (const auto opened = document.Open(path, project::ProjectAccess::ReadOnly); !opened) {
        return Failure(3, L"project-unavailable", {}, sampleId, opened);
    }
    const auto projectId = Wide(document.Info()->projectId);
    project::SampleRecord sample;
    if (const auto found = document.ReadSample(id, sample); !found) {
        return Failure(5, L"sample-unavailable", projectId, sampleId, found);
    }

    project::ApiFollowArchiveKind kind{};
    if (const auto probed = project::ProbeApiFollowArchive(document, id, kind); !probed) {
        return Failure(4, L"archive-unavailable", projectId, sampleId, probed);
    }
    if (kind == project::ApiFollowArchiveKind::Legacy) {
        return Failure(5, L"archive-unsupported", projectId, sampleId,
            storage::Failure(ProjectError::Unsupported, "apiRuleReplayUnpublishedLegacyFollow"));
    }

    const bool follow = kind == project::ApiFollowArchiveKind::Checkpointed;
    Readback read;
    read.maxSegments = follow ? maxSegments : 0;
    const auto stop = follow ? ReadFollow(document, id, page, read) : ReadImport(document, id, page, read);
    if (!read.verifiedSegments) {
        const bool missing = stop.error == ProjectError::NotFound;
        const bool unsupported = stop.error == ProjectError::Unsupported;
        return Failure(missing || unsupported ? 5 : 4, missing ? L"archive-unavailable" :
            unsupported ? L"archive-unsupported" : L"archive-invalid", projectId, sampleId, stop);
    }

    std::vector<rules::ArchivedApiObservation> observations;
    observations.reserve(page.rows.size());
    for (const auto& clue : page.rows) {
        observations.push_back({clue.sequence, clue.sourceSequence, clue.api, clue.family, clue.memoryWriteReturn, clue.evidence});
    }
    const auto database = rules::LoadApiPresetDatabase(); // 每次离线回放独立冻结当前规则库。
    if (!database.error.empty()) {
        return RuleFailure(4, L"rule-profile-unavailable", projectId, sampleId,
            storage::Failure(ProjectError::Corrupt, database.error.c_str()), read, stop, database);
    }
    const auto report = rules::AnalyzeVerifiedApiPresetPage(database, observations, read.verifiedClueRows, profile);
    if (report.error != rules::ApiPresetError::None) {
        const char* detail = report.error == rules::ApiPresetError::InvalidPreset ? "apiRuleReplayPreset" : "apiRuleReplayInput";
        return RuleFailure(4, L"rule-evaluation-failed", projectId, sampleId,
            storage::Failure(ProjectError::Corrupt, detail), read, stop, database);
    }

    std::vector<Json> matches;
    matches.reserve(report.matches.size());
    for (std::size_t i = 0; i < report.matches.size(); ++i) {
        const auto& match = report.matches[i];
        const auto& clue = page.rows[i];
        std::vector<std::pair<std::wstring, Json>> fields{{L"ruleId", Json::string(Wide(match.ruleId))},
            {L"result", Json::string(L"matched")}, {L"api", Json::string(Wide(match.api))},
            {L"family", Json::string(Wide(clue.family))}, {L"sourceSequence", Json::count(match.sourceSequence)},
            {L"raw", Json::object({{L"segment", Json::count(clue.segment)}, {L"block", Json::count(clue.block)},
                {L"sequence", Json::count(match.rawSequence)}, {L"recordOffset", Json::count(clue.recordOffset)},
                 {L"packetOffset", Json::count(clue.packetOffset)}, {L"packetBytes", Json::number(clue.packetBytes)}})}};
        if (match.behavior) { // 行为释义和证据级别与同一原包坐标一起返回。
            fields.emplace_back(L"behavior", Json::object({{L"ruleId", Json::string(Wide(match.behavior->ruleId))},
                {L"evidence", Json::string(Wide(match.behavior->evidence))},
                 {L"summary", Json::string(ks::str::Utf8ToUtf16(match.behavior->summary))},
                 {L"summaryZh", match.behavior->summaryZh.empty() ? Json{} :
                     Json::string(ks::str::Utf8ToUtf16(match.behavior->summaryZh))}}));
        }
        fields.emplace_back(L"behaviors", RuleDocument(rules::ApiPresetBehaviorsDocument(match.behaviors)));
        fields.emplace_back(L"ruleDiagnostics", RuleDocument(match.diagnostics)); // 未采字段/不支持/预算不隐藏为无命中。
        if (clue.evidence.caller)
            fields.emplace_back(L"callerAnalysis", RuleDocument(rules::ApiCallerAnomalyDocument(*clue.evidence.caller)));
        matches.push_back(Json::object(fields));
    }

    const auto next = page.rows.empty() ? read.verifiedClueRows : page.offset + report.analyzedRows;
    const bool more = next < read.verifiedClueRows;
    const wchar_t* status = stop ? L"readback-verified" : L"verified-prefix-only";
    // 来源与旧 archiveKind 分开输出，保留已有查询方对封装类型的判断。
    const auto source = follow && read.source == evidence::ApiMonitorArchiveSource::LegacyUnspecified ?
        std::string_view("jsonl-follow") : evidence::ApiMonitorArchiveSourceName(read.source);
    std::vector<std::pair<std::wstring, Json>> fields{ // 保留成功回执原有字段顺序及已验证分页值。
        {L"status", Json::string(status)},
        {L"projectId", Json::string(projectId)},
        {L"sampleId", Json::string(sampleId)},
        {L"sampleDescriptionHash", Json::string(Wide(sample.info.descriptionHash))},
        {L"archiveKind", Json::string(follow ? L"checkpointed-api-follow" : L"closed-api-import")},
        {L"archiveSource", Json::string(Wide(source))}
    };
    const auto* checkpoint = read.lastCheckpoint ? &*read.lastCheckpoint : nullptr; // 成功页仍引用同一核验计划。
    auto identities = RuleIdentityFields(database, checkpoint); // 成功和错误回执共享完整身份语义。
    fields.insert(fields.end(), std::make_move_iterator(identities.begin()),
        std::make_move_iterator(identities.end()));
    fields.emplace_back(L"profile", Json::string(profileName));
    fields.emplace_back(L"rows", Json::string(rowScope)); // 说明 offset 与各计数对应的行范围。
    fields.emplace_back(L"coverage", Coverage(read, stop));
    fields.emplace_back(L"offset", Json::count(page.offset));
    fields.emplace_back(L"evaluatedClueRows", Json::count(report.analyzedRows));
    fields.emplace_back(L"pageVerified", Json::boolean(true));
    fields.emplace_back(L"pageComplete", Json::boolean(page.rows.size() == page.limit || (stop && read.terminalVerified)));
    fields.emplace_back(L"historyComplete", Json::boolean(static_cast<bool>(stop) && read.terminalVerified));
    fields.emplace_back(L"ruleEvaluationScope", Json::string(L"returned-page-only"));
    fields.emplace_back(L"nextOffset", more ? Json::count(next) : Json{});
    fields.emplace_back(L"matches", Json::array(matches));
    return {stop ? 0 : 6, Json::object(fields), {}};
}

// 序列化外置规则目录的一组条目；字段白名单由实际解释器提供。
Json DescribePresets(std::span<const rules::ApiPresetDefinition> definitions, bool behavior)
{
    std::vector<Json> entries; // 保留规则文件中的顺序及覆盖语义。
    entries.reserve(definitions.size());
    for (const auto& preset : definitions) {
        const auto& text = preset.description;
        const auto document = rules::ApiPresetBehaviorDocument(text); // 固定拥有者，目录 source 取同一生产投影。
        entries.push_back(Json::object({{L"ruleId", Json::string(Wide(text.ruleId))},
            {L"enabled", Json::boolean(preset.enabled)},
            {L"predicate", Json::string(ks::str::Utf8ToUtf16(preset.predicate))},
            {L"evidence", Json::string(Wide(text.evidence))}, {L"summary", Json::string(ks::str::Utf8ToUtf16(text.summary))},
            {L"summaryZh", text.summaryZh.empty() ? Json{} : Json::string(ks::str::Utf8ToUtf16(text.summaryZh))},
            {L"source", RuleDocument(*document.find("source"))}}));
    }
    std::vector<std::wstring> fields; // 这组规则表达式可引用的实际观测字段。
    std::vector<Json> typedFields; // 与字段名列表兼容，同时提供真实类型和阶段。
    for (const auto& field : rules::ApiPresetFields(behavior)) {
        fields.push_back(Wide(field.id));
        const auto type = field.type == rules::FieldType::U64 ? L"u64" :
            field.type == rules::FieldType::Bool ? L"bool" : field.type == rules::FieldType::TextList ? L"text-list" : L"text";
        typedFields.push_back(Json::object({{L"id", Json::string(Wide(field.id))},
            {L"type", Json::string(type)}, {L"phase", Json::string(L"observation")},
            {L"source", Json::string(Wide(rules::ApiPresetFieldSource(field.id)))},
            {L"missingQuality", Json::string(L"not-collected")},
            {L"comparisonQuality", Json::string(L"known")}}));
    }
    return Json::object({{L"fields", Json::strings(fields)}, {L"typedFields", Json::array(typedFields)},
        {L"rules", Json::array(entries)}});
}

// 输入静态字段情境，输出三端共用的变量与规范字段映射；不打开项目、目标或规则文件。
Result RunConditionFields(const Args& args)
{
    const auto context = args.get(L"--context", L"stop"); // 沿CLI分发器保留的选项名读取；非法来源不得静默退回stop。
    if (context != L"stop" && context != L"api") {
        return {1, Json::object({{L"status", Json::string(L"invalid-context")}}),
            {L"--context must be stop or api."}};
    }
    const auto catalog = rules::RuleVariableCatalog(context == L"stop"
        ? rules::RuleVariableContext::NativeStop : rules::RuleVariableContext::ApiObservation);
    std::vector<Json> variables; // 仅持有本次输出的简短说明，不持有采样、进程或栈快照。
    variables.reserve(catalog.size());
    for (const auto& field : catalog) {
        const auto type = field.type == rules::FieldType::U64 ? L"u64" :
            field.type == rules::FieldType::Bool ? L"bool" : field.type == rules::FieldType::TextList ? L"text-list" : L"text";
        variables.push_back(Json::object({
            {L"name", Json::string(Wide(field.name))},
            {L"canonicalField", field.canonicalField.empty() ? Json{} : Json::string(Wide(field.canonicalField))},
            {L"type", field.available ? Json::string(type) : Json{}},
            {L"declaredType", Json::string(Wide(field.declaredType))},
            {L"available", Json::boolean(field.available)},
            {L"descriptionZh", Json::string(ks::str::Utf8ToUtf16(std::string(field.descriptionZh)))},
            {L"descriptionEn", Json::string(ks::str::Utf8ToUtf16(std::string(field.descriptionEn)))},
            {L"source", Json::string(ks::str::Utf8ToUtf16(std::string(field.source)))}
        }));
    }
    return {0, Json::object({
        {L"context", Json::string(context)},
        {L"expressionProfile", Json::string(Wide(rules::PredicateExpressionProfile))},
        {L"maxExpressionBytes", Json::count(rules::MaxPredicateExpressionBytes)},
        {L"evaluationLocation", Json::string(L"host-exe")},
        {L"missingValue", Json::string(L"unknown")},
        {L"variables", Json::array(variables)}
    }), {}};
}

// 原文目录保留逐条准备诊断；声明可求值不代表每次事件具有所需输入。
Json DescribeOriginalRules(const rules::ApiPresetDatabase& database)
{
    evidence::JsonArray entries; // 原顺序与数据库共享列表一致，不按标题去重。
    // 目录列出全部原规则（含停用）；enabled 看它是否在求值列表里。
    const auto& catalog = database.sandboxOriginalCatalog ? database.sandboxOriginalCatalog : database.sandboxOriginalRules; // 完整列表。
    std::set<const rules::SandboxBehaviorRule*> running; // 启用的原规则。
    if (database.sandboxOriginalRules)
    {
        for (const auto& rule : *database.sandboxOriginalRules)
        {
            running.insert(rule.get());
        }
    }
    if (catalog)
    {
        entries.reserve(catalog->size());
        for (const auto& rule : *catalog)
        {
            const auto& identity = rule->identity(); // 准备一次的原名称与双语说明。
            const auto text = rules::SandboxOriginalDisplayText(database, identity); // 与实际命中使用同一产品文案。
            evidence::JsonArray diagnostics;
            for (const auto& diagnostic : rule->diagnostics())
            {
                diagnostics.push_back(evidence::JsonValue::makeObject({
                    {"code", evidence::JsonValue::makeString(diagnostic.code)},
                    {"condition", evidence::JsonValue::makeString(diagnostic.condition)},
                    {"detail", evidence::JsonValue::makeString(diagnostic.detail)},
                    {"byteOffset", evidence::JsonValue::makeUInt(diagnostic.byteOffset)}}));
            }
            entries.push_back(evidence::JsonValue::makeObject({
                {"ruleId", evidence::JsonValue::makeString(identity.id)},
                {"enabled", evidence::JsonValue::makeBool(running.contains(rule.get()))},
                {"title", evidence::JsonValue::makeString(text.title)},
                {"titleZh", evidence::JsonValue::makeString(text.titleZh)},
                {"summary", evidence::JsonValue::makeString(text.summary)},
                {"summaryZh", evidence::JsonValue::makeString(text.summaryZh)},
                {"originalRule", rule->originalRule()},
                {"diagnostics", evidence::JsonValue::makeArray(std::move(diagnostics))}}));
        }
    }
    return RuleDocument(evidence::JsonValue::makeObject({
        {"scope", evidence::JsonValue::makeString("single-event/ksword-observed-v1")},
        {"source", database.sandboxOriginalSource},
        {"rules", evidence::JsonValue::makeArray(std::move(entries))}}));
}

// 输出同次加载的来源包目录；来源包失败独立报告，不把旧API库可用误称来源包可用。
Json DescribeSourceRules(const rules::ApiPresetDatabase& database)
{
    using V = evidence::JsonValue;
    // 目录列出实际读到的完整来源包（含停用）；启用副本与完整包不同时按规则 ID 标出停用。
    const auto& loaded = database.sourceRulesLoaded ? database.sourceRulesLoaded : database.sourceRules; // 完整来源包。
    if (!loaded)
    {
        return Json{};
    }
    const auto& source = *loaded; // 与本次API库一起冻结的真实旁置来源包。
    const bool filtered = database.sourceRules && database.sourceRules != loaded; // 是否有规则被停用。
    std::set<std::string> running; // 启用的来源规则 ID。
    if (filtered)
    {
        for (const auto& rule : database.sourceRules->rules)
        {
            running.insert(rule.ruleId);
        }
    }
    evidence::JsonArray entries; // 已完整准备的规则，按原顺序全部输出，不设条数截断。
    entries.reserve(source.rules.size());
    for (const auto& rule : source.rules)
    {
        entries.push_back(V::makeObject({{"ruleId", V::makeString(rule.ruleId)},
            {"enabled", V::makeBool(!filtered || running.contains(rule.ruleId))},
            {"kind", V::makeString(rule.kind)}, {"title", V::makeString(rule.title)},
            {"titleZh", V::makeString(rule.titleZh)}, {"summary", V::makeString(rule.summary)},
            {"summaryZh", V::makeString(rule.summaryZh)}, {"source", rule.source}, {"ast", rule.ast}}));
    }
    return RuleDocument(V::makeObject({{"profile", V::makeString(source.profile)},
        {"sourceSha256", V::makeString(source.sourceSha256)}, {"loadError", V::makeString(source.error)},
        {"release", rules::DescribeSourceRuleRelease(source)},
        {"releaseManifest", source.releaseManifest},
        {"inventoryUnsupportedRules", V::makeUInt(source.unsupported)},
        {"rules", V::makeArray(std::move(entries))}}));
}

// 查询实际可装载规则；配置错误返回4，单条原声明不支持保留在原文目录中。
Result RunCatalog(const Args& args)
{
    const bool explicitFile = args.has(L"--rules"); // 显式草稿只读验证，不替换正式profile或当前采样冻结库。
    const auto source = explicitFile ? args.require(L"--rules") : std::wstring(rules::ApiPresetProfilePath);
    const auto database = explicitFile ? rules::LoadApiPresetDatabase(std::filesystem::path(source))
        : rules::LoadApiPresetDatabase(); // 文件入口沿同一内存解析器返回目录、条件与原字节摘要。
    if (!database.error.empty()) {
        return {4, Json::object({{L"status", Json::string(L"rule-profile-unavailable")},
            {L"source", Json::string(source)}, {L"configError", Json::string(Wide(database.error))}}), {}};
    }
    // warnings：加载通过但需要提醒的诊断（例如同一分类被多条分类规则同时匹配，按文件里先出现的一条处理）。
    std::vector<std::wstring> warnings; // 提示诊断码。
    for (const auto& warning : database.warnings) {
        warnings.push_back(Wide(warning));
    }
    // 规则选择器：文件里实际生效的停用列表与不运行的规则条数。
    std::vector<std::wstring> disabledRules; // 停用的规则 ID。
    for (const auto& id : database.disabledRules) {
        disabledRules.push_back(Wide(id));
    }
    std::vector<std::wstring> disabledSources; // 停用的来源 ID。
    for (const auto& id : database.disabledSources) {
        disabledSources.push_back(Wide(id));
    }
    return {0, Json::object({{L"presetSet", Json::string(Wide(database.presetSet))},
        {L"warnings", Json::strings(warnings)},
        {L"disabledRules", Json::strings(disabledRules)},
        {L"disabledSources", Json::strings(disabledSources)},
        {L"disabledRuleCount", Json::count(database.disabledRuleCount)},
        {L"expressionProfile", Json::string(Wide(database.expressionProfile))},
        {L"sourceSha256", Json::string(Wide(database.sourceSha256))},
        {L"source", Json::string(source)}, {L"scope", Json::string(L"verified-single-api-observation")},
        {L"profiles", Json::object({
            {L"grouped", DescribePresets(rules::ApiClassificationPresets(database, rules::ApiPresetProfile::Grouped), false)},
            {L"by-category", DescribePresets(rules::ApiClassificationPresets(database, rules::ApiPresetProfile::ByCategory), false)}})},
        {L"behaviorRules", DescribePresets(database.behaviorRules, true)},
        {L"sandboxRules", DescribePresets(database.sandboxRules, true)},
        {L"sandboxOriginalRules", DescribeOriginalRules(database)},
        {L"sourceRules", DescribeSourceRules(database)},
        {L"behaviorMatchMode", Json::string(L"all-known-true")}}), {}};
}

} // namespace

void RegisterApiRuleReplayCommand()
{
    Command conditionFields; // 静态目录入口也登记内置help，CLI可脱离GUI查阅精确字段和可用范围。
    conditionFields.path = L"analyze condition-fields";
    conditionFields.syntax = L"KswordCLI.exe analyze condition-fields [--context stop|api] [--json]";
    conditionFields.summary = L"Describe shared condition variables, canonical fields and availability.";
    conditionFields.options = L"--context defaults to stop; api describes a single archived API observation.";
    conditionFields.notes = L"Uses the same static variable catalog as Qt and Light. No project, target or rule file is opened. "
        L"Available means the field can be bound in this context, not that every event collected a value. "
        L"Missing values remain Unknown. Unavailable members have no canonical field or executable scalar type. "
        L"Profile v3 accepts $root.member aliases, // line comments and /* block comments */; "
        L"the original UTF-8 text and diagnostic byte offsets are retained. Conditions are prepared and evaluated in the host EXE. "
        L"Stack count is the stored address count; stack depth is known only for successful, non-truncated capture with known budget. "
        L"Native stops expose captured stack.symbols/stack.modules collections. Regex.IsMatch accepts registered text; "
        L"Regex.AnyMatch accepts a name collection. The limited $stack.Frames.Any(f => Regex.IsMatch(f.Symbol, \"System\")) "
        L"form also accepts FunctionName, Module and ModuleName. Patterns are a bounded ASCII subset of up to 256 bytes; "
        L"matching uses the original predicate work budget. Missing names or incomplete stacks without a match remain Unknown. "
        L"API address-only stacks do not gain native-stop symbols. No arbitrary C# delegates or .NET runtime are executed.";
    conditionFields.defaultBackend = L"offline";
    conditionFields.supportsR3 = false;
    conditionFields.run = RunConditionFields;
    addCommand(std::move(conditionFields));

    Command catalog;
    catalog.path = L"analyze api-rule-catalog";
    catalog.syntax = L"KswordCLI.exe analyze api-rule-catalog [--rules PATH] [--json]";
    catalog.summary = L"Validate and list an API behavior profile using the shared rule parser.";
    catalog.options = L"--rules optionally selects a JSON file for read-only validation; otherwise use the installed profiles/behavior_analysis_api_rules.json.";
    catalog.options += L" sourceRules independently reports the adjacent Sigma/YARA IR package hash, loadError, full prepared catalog and unsupported inventory. A usable legacy profile does not imply a usable source package.";
    catalog.notes = L"Lists rule IDs, predicates, fields, typedFields with types/sources/missing quality, expressionProfile, evidence scope and sourceSha256 of the parsed file bytes. No project or live source is opened.";
    catalog.notes += L" An explicit --rules file is never installed or applied to an active sample. Invalid files return exit 4 with configError; no fallback profile is substituted.";
    catalog.notes += L" warnings lists non-fatal findings such as rules-profile-ambiguous-family/<group>/<family>: several classification rules match one family and the first one in file order is used.";
    catalog.notes += L" Rule selection: the profile root may carry \"disabledRules\": [rule IDs] and \"disabledSources\": [source IDs such as sigma]. Disabled rules stay in the catalog with enabled=false and are not evaluated; disabledRuleCount counts them, including source-package rules. Classification rules cannot be disabled (warning rules-profile-disable-classification/<id>); unknown IDs and malformed lists only add warnings (rules-profile-disabled-rule-unknown/<id>, rules-profile-disabled-source-unknown/<id>, rules-profile-invalid-disabled-list/<key>).";
    // 三端使用同一预置表达式准备器；文本比较范围由该采样字段目录决定，不新增采集字段。
    catalog.notes += L" Profile v3 also accepts == and != between two registered text fields, such as file.path == file.sourcePath. Comparisons are case-sensitive; missing, truncated or failed reads yield Unknown. Two explicit nulls compare equal; null and known empty text differ. Other text operators still take literal patterns. Legacy v1/v2 keep field-to-literal syntax.";
    catalog.notes += L" sandboxRules retains legacy converted api.call branches. sandboxOriginalRules lists product display titles and summaries alongside unchanged originalRule declarations, provenance and preparation diagnostics. Optional sandboxOriginalRules.displayText overrides only those display strings by source rule ID; original conditions and source fileSha256 remain unchanged, while sourceSha256 identifies the full current profile. Original declarations take precedence for the same source rule ID. API, ETW and network events use same-record collected fields; missing inputs, unsupported declarations and budget exhaustion remain Unknown. Loading a declaration does not establish source coverage. behaviorMatchMode is all-known-true; behavior remains the legacy first summary and behaviors retains every known-true match with source metadata and basis.";
    catalog.defaultBackend = L"offline";
    catalog.supportsR3 = false;
    catalog.run = RunCatalog;
    addCommand(std::move(catalog));

    Command replay;
    replay.path = L"analyze replay-api-rules";
    replay.syntax = L"KswordCLI.exe analyze replay-api-rules --project PATH --sample UUID "
        L"[--profile grouped|by-category] [--rows clues|calls] [--offset N] [--limit N] [--max-segments N] [--json]";
    replay.summary = L"Replay configured API behavior presets on verified evidence from one project sample.";
    replay.options = L"Required: --project and --sample. Default profile: grouped. --rows clues (default) pages archived clue rows; calls also pages every other catalogued call, such as file delete or rename, registry key create or delete, network connect, mutex create and COM create. Offset is zero-based within the selected rows. Limit: 1-100 (default 25). --max-segments: 1-65536 (default 1024).";
    replay.notes = L"Use nextOffset for the next page. Collection coverage is unknown. sourceSha256 identifies the replay rule bytes; recordedSourceSha256 identifies the capture plan's rule bytes when present. matchesRecordedRules is null for older archives without a recorded hash. Matches refer to individual archived API observations.";
    replay.notes += L" Each row includes behaviors for all known-true matches, with the same original raw coordinate and individual source metadata. Imported sandbox rules apply only to the normalized same-call Strong API return; they do not assert injection, evasion, execution, sample attribution or support for the source's other event types.";
    replay.notes += L" This stateless compatibility command verifies from segment 1 on every offset page; --limit bounds returned clues, not total I/O. Each follow segment remains bounded to 512 KiB/256 packets. Budget exhaustion returns exit 6, verified-prefix-only and the first unverified segment, never complete history. pageVerified/pageComplete describe the returned page; historyComplete describes archive verification, not evaluation of every history row. nextOffset=null alone is not a completeness claim. For long histories use a read-only session archive.inspect view=rule-history with details=api-behaviors/profile and forward its nextCursor; the session keeps one verified segment and does not reread it for each page.";
    replay.defaultBackend = L"offline";
    replay.supportsR3 = false;
    replay.run = RunReplay;
    addCommand(std::move(replay));
}

} // namespace ks::cli::behavior_analysis
