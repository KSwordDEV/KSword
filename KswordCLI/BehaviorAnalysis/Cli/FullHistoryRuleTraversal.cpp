#include "FullHistoryRuleTraversal.h"
#include "../Detection/ProcessMitigationEvent.h"
#include "../Rules/ProcessMitigationRules.h"

#include "../Project/ProjectStorage.h"
#include "../Detection/ProtectionEventProjection.h"
#include "../Rules/SandboxEventProjection.h"
#include "Protocol.h"
#include "../../../shared/evidence/ArchivedEtwObservation.h"

#include <algorithm>
#include <array>
#include <limits>
#include <map>
#include <span>
#include <stdexcept>
#include <utility>
#include <wincrypt.h>

#pragma comment(lib, "Crypt32.lib")

namespace ks::cli::behavior_analysis {
namespace {
namespace P = Ksword::BehaviorAnalysis;
namespace S = P::ProjectStorage;
namespace R = P::Rules;
namespace D = P::Detection;
namespace E = Ksword::Evidence;
namespace A = ks::cli::behavior_analysis::archive;
using V = E::JsonValue;

V Text(std::string_view value) { return V::makeString(std::string(value)); }
V Count(std::uint64_t value) { return Text(std::to_string(value)); }
std::string Base64(std::string_view bytes)
{
    // 与现有session字节分块相同的Windows编码；不引入新的组件或活动会话。
    DWORD size = 0;
    if (!CryptBinaryToStringA(reinterpret_cast<const BYTE*>(bytes.data()), static_cast<DWORD>(bytes.size()),
        CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &size)) throw std::runtime_error("terminal-base64-size");
    std::string result(size, '\0');
    if (!CryptBinaryToStringA(reinterpret_cast<const BYTE*>(bytes.data()), static_cast<DWORD>(bytes.size()),
        CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, result.data(), &size)) throw std::runtime_error("terminal-base64-data");
    result.resize(size && result[size - 1] == '\0' ? size - 1 : size);
    return result;
}
bool Known(const V& value, std::initializer_list<std::string_view> names)
{
    const auto* fields = value.asObject();
    return fields && std::ranges::all_of(*fields, [&](const auto& item) {
        return std::ranges::find(names, item.first) != names.end();
    });
}
bool Integer(const V& object, std::string_view name, std::uint64_t& out)
{
    return S::GetNumber(object, name, out); // 既有ordinal/through/after只接受canonical十进制字符串。
}
bool ResultByteLimit(const V& object, std::uint64_t& out)
{
    const auto* value = object.find("maxResultBytes");
    if (!value) return true; // 缺省沿原协议帧预算。
    return value->type() == E::JsonType::UInt ? value->tryGetU64(out) :
        S::GetNumber(object, "maxResultBytes", out); // 仅这个新预算字段兼容UInt与canonical字符串。
}
V Prefix(const P::EtwCheckpointPrefix& value)
{
    return V::makeObject({{"sha256", Text(value.sha256)}, {"endOffset", Count(value.end.byteOffset)},
        {"lastBlockOrdinal", Count(value.end.blockOrdinal)}, {"lastSequence", Count(value.end.lastSequence)}});
}
std::string Ascii(std::wstring_view value)
{
    // 原API名称逐字符窄化保持不变，显式转换避免迭代器构造触发隐式转换告警。
    std::string result;
    result.reserve(value.size());
    for (const auto character : value) result.push_back(static_cast<char>(character));
    return result;
}
std::uint64_t EncodedBytes(const V& value) {
    std::uint64_t bytes = 0;
    E::WriteJsonToSink(value, [&](std::string_view part) { if (part.size() > UINT64_MAX - bytes) throw std::overflow_error("rule-history-json-byte-overflow"); bytes += part.size(); return true; });
    return bytes;
}
bool ChargeJson(const V& value, std::uint64_t& remaining) {
    return E::WriteJsonToSink(value, [&](std::string_view part) {
        if (part.size() > remaining) return false;
        remaining -= part.size();
        return true;
    });
}
bool Fits(const V& value, std::uint64_t maximum) {
    return ChargeJson(value, maximum);
}
// 紧凑 JSON 的 [] 留在页框内，新增元素只计正文和非首项前的逗号。
bool ChargeAppended(const E::JsonArray& values, std::size_t from, std::uint64_t& remaining) {
    for (auto i = from; i < values.size(); ++i) {
        if (i) {
            if (!remaining) return false;
            --remaining;
        }
        if (!ChargeJson(values[i], remaining)) return false;
    }
    return true;
}
using Totals = std::map<std::string, std::uint64_t, std::less<>>;
void Add(Totals& totals, std::string key, std::uint64_t value)
{
    auto& target = totals[std::move(key)];
    if (value > UINT64_MAX - target) throw std::overflow_error("rule-history-counter-overflow");
    target += value;
}
void Diagnostics(Totals& totals, const V& diagnostic, std::string prefix = "original.")
{
    for (const auto name : {"trueRules", "falseRules", "unknownRules", "unsupportedRules", "budgetRules"}) {
        const auto* field = diagnostic.find(name);
        std::uint64_t value = 0;
        if (field && field->tryGetU64(value)) Add(totals, prefix + name, value);
    }
    if (const auto* source = diagnostic.find("sourceRules")) Diagnostics(totals, *source, "source.");
}
V TotalDocument(const Totals& totals)
{
    E::JsonObject fields;
    for (const auto& [name, value] : totals) fields.emplace_back(name, Count(value));
    return V::makeObject(std::move(fields));
}
} // namespace

P::ProjectResult FullHistoryRuleTraversal::Load(const P::ProjectDocument& project, State& draft,
    std::string_view expectedSha)
{
    draft.rows.clear();
    draft.rawSequences.clear();
    draft.index = 0;
    draft.bindings = {};
    draft.terminal = {};
    draft.terminalWriter.reset();
    draft.terminalBytes = 0;
    draft.terminalOffset = 0;
    draft.scope.reset();
    draft.protection = false;
    draft.processMitigations = false;
    draft.processMitigationThreads = false;
    P::ProjectResult projection;
    if (draft.api) {
        P::ProjectApiCheckpoint checkpoint;
        const auto status = P::ReadApiCheckpoint(project, draft.sampleId, draft.ordinal,
            draft.previousApi ? &*draft.previousApi : nullptr, checkpoint,
            [&](const auto&, const auto& block, const auto& records) {
                if (!projection) return true; // 不以投影错误遮盖严格读侧晚失败。
                for (const auto& record : records) {
                    const auto& raw = std::get<A::RawRecordV1>(record.body);
                    // 正式reader已经核准封装及原包；包括无分类包，计划/尾记不进入规则页。
                    if (auto packet = P::ReadCommittedApiPacket(raw))
                        draft.rows.push_back({record.recordSequence, std::make_unique<E::ArchivedApiMonitorClue>(std::move(*packet)), {},
                            block.ordinal, record.recordOffset,
                            record.recordOffset + A::kRecordHeaderBytes + raw.inlineRawOffsetInPayload, raw.inlineRawBytes});
                }
                return true;
            });
        if (!status) return status;
        if (!projection) return projection;
        if (checkpoint.lastSourceSequence - checkpoint.previousSourceSequence != draft.rows.size())
            return S::Failure(P::ProjectError::Corrupt, "ruleHistoryApiPacketCount");
        draft.planSequence = checkpoint.planRawSequence;
        draft.rawSequences = checkpoint.packetRawSequences;
        draft.prefix = {checkpoint.rawEnd, checkpoint.rawSha256};
        draft.recordsPrefix = {};
        draft.final = checkpoint.finalSegment;
        draft.terminal = checkpoint.finalSegment ? V::makeObject({{"stopReason", Text(checkpoint.stopReason)},
            {"sourceState", Text(checkpoint.sourceState)}, {"sourceCutoffReached", V::makeBool(checkpoint.sourceCutoffReached)},
            {"partialLineBytes", Count(checkpoint.partialLineBytes)}, {"captureIntegrity", checkpoint.captureIntegrity},
            {"document", checkpoint.terminalDocument}}) : V::makeNull();
        draft.previousApi = std::move(checkpoint); // 下一段只接这个真实成功水位，不重扫1..N。
    } else {
        P::ProjectEtwCheckpoint checkpoint;
        P::ProjectEtwReadOptions options;
        options.onPlan = [&](const auto& plan) {
            if (!D::ReadProtectionRoutingPlan(plan, draft.protection, &draft.processMitigations, &draft.processMitigationThreads)) return false;
            if (const auto* bindings = plan.find(P::kProcessStartBindingsField)) draft.bindings = *bindings;
            if (draft.protection || draft.processMitigations || !draft.bindings.isNull()) {
                if (const auto* scope = plan.find("targetScopeSnapshot")) draft.scope = P::CaptureScopeSnapshot::Read(*scope);
                if (!draft.scope) return false;
            }
            return true;
        };
        options.onTerminal = [&](const auto& terminal) { draft.terminal = terminal; return true; };
        options.visitor = [&](const auto&, const auto& block, const auto& record, const V& metadata) {
            if (!projection) return true;
            if (S::IsString(metadata, "kind", A::kRawJsonDocumentPartKind)) return true;
            if (S::IsString(metadata, "kind", "etw-capture-plan-v1")) {
                if (!D::ReadProtectionRoutingPlan(metadata, draft.protection, &draft.processMitigations, &draft.processMitigationThreads)) {
                    projection = S::Failure(P::ProjectError::Corrupt, "ruleHistoryProtectionPlan");
                    return true;
                }
                if (const auto* bindings = metadata.find(P::kProcessStartBindingsField)) draft.bindings = *bindings;
                if (draft.protection || draft.processMitigations || !draft.bindings.isNull()) {
                    if (const auto* scope = metadata.find("targetScopeSnapshot")) draft.scope = P::CaptureScopeSnapshot::Read(*scope);
                    if (!draft.scope) projection = S::Failure(P::ProjectError::Corrupt, "ruleHistoryScope");
                }
                return true;
            }
            if (S::IsString(metadata, "kind", "etw-capture-end-v1")) {
                draft.terminal = metadata; // 完整来源终态，整段成功后才发布；超帧时由拥有者续页。
                return true;
            }
            const auto& raw = std::get<A::RawRecordV1>(record.body);
            const auto bytes = std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(raw.inlineRawData.data()),
                raw.inlineRawData.size());
            const auto observation = E::ReadArchivedEtwObservation(metadata, raw.inlineRawBytes);
            const bool protection = observation && ((draft.protection && observation->providerId == D::WerDiagProtectionProviderId) ||
                (draft.processMitigations && observation->providerId == D::ProcessMitigationProviderId));
            static const auto filters = ks::r3::monitor::EtwFilterModel{}.state();
            auto replay = protection ? ks::r3::monitor::ReadArchivedEtwReplayRecord(metadata, bytes) :
                ks::r3::monitor::ReplayArchivedEtwRecord(metadata, bytes, filters);
            if (!replay) projection = S::Failure(P::ProjectError::Corrupt, "ruleHistoryEtwReplay");
            else draft.rows.push_back({record.recordSequence, {}, std::make_unique<ks::r3::monitor::EtwRecordReplay>(std::move(*replay)),
                block.ordinal, record.recordOffset});
            return true;
        };
        const auto status = project.ReadEtwCheckpoint(draft.sampleId, checkpoint, draft.ordinal,
            draft.stream == "raw-etw" ? P::ProjectEvidenceLane::MixedEtw : P::ProjectEvidenceLane::Primary, &options);
        if (!status) return status;
        if (!projection) return projection;
        draft.planSequence = checkpoint.planRawSequence;
        draft.prefix = checkpoint.raw;
        draft.recordsPrefix = checkpoint.records;
        draft.final = checkpoint.finalSegment;
        draft.rawSequences = checkpoint.observationRawSequences;
        if (draft.rows.size() != draft.rawSequences.size() || draft.terminal.isNull())
            return S::Failure(P::ProjectError::Corrupt, "ruleHistoryEtwCount");
    }
    if (draft.prefix.sha256 != expectedSha) return S::Failure(P::ProjectError::StaleRevision, "ruleHistorySha256");
    if ((draft.ordinal == draft.through && !draft.final) ||
        (draft.api && draft.final && draft.ordinal != draft.through))
        return S::Failure(P::ProjectError::Corrupt, "ruleHistoryTerminalRange");
    if (draft.previousEnd == UINT64_MAX || draft.planSequence != draft.previousEnd + 1)
        return S::Failure(P::ProjectError::Corrupt, "ruleHistorySequenceGap");
    if (draft.rawSequences.size() != draft.rows.size()) return S::Failure(P::ProjectError::Corrupt, "ruleHistoryRowSequence");
    for (std::size_t i = 0; i < draft.rows.size(); ++i)
        if (draft.rows[i].sequence != draft.rawSequences[i]) return S::Failure(P::ProjectError::Corrupt, "ruleHistoryRowSequence");
    if (!draft.terminal.isNull()) {
        draft.terminalWriter.emplace(draft.terminal);
        auto measure = *draft.terminalWriter;
        while (!measure.Done()) { const auto bytes = measure.Read(65536); if (bytes.size() > UINT64_MAX - draft.terminalBytes) return S::Failure(P::ProjectError::LimitExceeded, "ruleHistoryTerminalByteOverflow"); draft.terminalBytes += bytes.size(); }
    }
    draft.loaded = true;
    return {};
}

P::ProjectResult FullHistoryRuleTraversal::Read(const P::ProjectDocument& project, const V& params, V& out)
{
    const auto fail = [](const char* detail) { return S::Failure(P::ProjectError::InvalidArgument, detail); };
    const auto* info = project.Info();
    if (!info) return S::Failure(P::ProjectError::NotOpen, "project");
    if (info->access != P::ProjectAccess::ReadOnly) return fail("ruleHistoryReadOnlyRequired");
    if (!S::IsString(params, "projectId", info->projectId) || !S::IsString(params, "view", "rule-history"))
        return fail("ruleHistoryProjectOrView");
    std::string sample, stream, kind, sha, cursor, details = "counts", profile = "by-category";
    std::uint64_t ordinal = 0, through = 0, after = 0, limit = 0;
    std::uint64_t maxResultBytes = kResultBytes;
    const auto* pageLimit = params.find("limit");
    if (!Known(params, {"projectId", "sampleId", "stream", "ordinal", "throughOrdinal", "view", "archiveKind",
            "expectedSha256", "afterSequence", "limit", "cursor", "details", "profile", "maxResultBytes"}) ||
        !S::GetUuid(params, "sampleId", sample) || !S::GetString(params, "stream", stream) ||
        !S::GetString(params, "archiveKind", kind) || !S::GetHash(params, "expectedSha256", sha) ||
        !Integer(params, "ordinal", ordinal) || !ordinal || !Integer(params, "afterSequence", after) ||
        !Integer(params, "throughOrdinal", through) || through < ordinal ||
        !pageLimit || pageLimit->type() != E::JsonType::UInt || !pageLimit->tryGetU64(limit) || !limit || limit > 100 ||
        (params.find("cursor") && !S::GetString(params, "cursor", cursor)) ||
        (params.find("details") && !S::GetString(params, "details", details)) ||
        (params.find("profile") && !S::GetString(params, "profile", profile)) ||
        !ResultByteLimit(params, maxResultBytes) ||
        maxResultBytes < 4096 || maxResultBytes > kResultBytes ||
        (details != "counts" && details != "api-behaviors" && details != "etw-behaviors") ||
        (profile != "grouped" && profile != "by-category") ||
        (details == "api-behaviors" && kind != "api-follow") ||
        (details == "etw-behaviors" && kind != "etw") ||
        (stream != "raw" && stream != "raw-etw") || (kind != "api-follow" && kind != "etw") ||
        (kind == "api-follow" && stream != "raw")) return fail("ruleHistoryParameters");
    P::SampleRecord descriptor;
    if (const auto status = project.ReadSample(sample, descriptor); !status) return status;

    const auto rules = kind == "etw" ? R::LoadApiPresetDatabase(cache_, sourceRules_) : R::LoadApiPresetDatabase(cache_); // 每页真实读取两包；相同字节才复用准备对象。
    if (kind == "etw" && !sourceRules_.empty() && rules && rules->error.empty() &&
        (!rules->sourceRules || !rules->sourceRules->error.empty()))
        return fail("ruleHistoryExplicitSourceUnavailable");
    if (!rules || !rules->error.empty() || !rules->sourceRules || !rules->sourceRules->error.empty())
        return S::Failure(P::ProjectError::Corrupt, "ruleHistoryRulesUnavailable");
    State fresh;
    State* current = &state_;
    if (cursor.empty()) {
        if (ordinal != 1 || after || (state_.active && !state_.complete)) return fail("ruleHistoryStart");
        if (serial_ == UINT64_MAX) return fail("ruleHistoryTokenExhausted");
        fresh.active = true;
        fresh.api = kind == "api-follow";
        fresh.token = std::to_string(++serial_);
        fresh.projectId = info->projectId;
        fresh.sampleId = sample;
        fresh.descriptionHash = descriptor.info.descriptionHash;
        fresh.generation = info->generation;
        fresh.through = through;
        fresh.stream = stream;
        fresh.kind = kind;
        fresh.details = details;
        fresh.profile = profile;
        fresh.rules = rules;
        current = &fresh;
    } else {
        if (!state_.active || cursor != state_.token || state_.projectId != info->projectId ||
            state_.generation != info->generation || state_.sampleId != sample || state_.stream != stream ||
            state_.through != through || state_.complete ||
            state_.details != details || state_.profile != profile ||
            state_.kind != kind || state_.descriptionHash != descriptor.info.descriptionHash ||
            ordinal != state_.ordinal || after != state_.after)
            return fail("ruleHistoryCursor");
        if (rules->sourceSha256 != state_.rules->sourceSha256 ||
            rules->sourceRules->sourceSha256 != state_.rules->sourceRules->sourceSha256)
            return S::Failure(P::ProjectError::StaleRevision, "ruleHistoryRulesChanged");
    }
    // 新段以局部草稿事务载入，不复制上一段拥有型正文。
    State next;
    bool loadedThisRequest = false;
    if (!current->loaded) {
        next.active = current->active; next.api = current->api; next.token = current->token;
        next.projectId = current->projectId; next.sampleId = sample; next.descriptionHash = current->descriptionHash;
        next.generation = current->generation; next.stream = stream; next.kind = kind;
        next.details = details; next.profile = profile;
        next.ordinal = ordinal; next.through = through; next.previousEnd = current->previousEnd;
        next.previousApi = current->previousApi; next.rules = current->rules;
        if (const auto status = Load(project, next, sha); !status) return status;
        current = &next;
        loadedThisRequest = true;
    } else if (current->prefix.sha256 != sha) return S::Failure(P::ProjectError::StaleRevision, "ruleHistorySha256");

    Totals counts, truth;
    E::JsonArray coordinates;
    E::JsonArray dependencies;
    E::JsonArray matches;
    const E::JsonArray empty;
    const auto pageResult = [&](std::size_t end, bool byteLimited, bool terminalDelivered,
        const V& terminalRead, std::string_view nextToken, bool envelopeOnly = false) {
        const bool exhausted = end == current->rows.size() && (current->terminal.isNull() || terminalDelivered);
        const bool complete = exhausted && ordinal == through;
        const auto nextOrdinal = exhausted && !complete ? ordinal + 1 : ordinal;
        const auto nextAfter = exhausted || !end ? 0 : current->rows[end - 1].sequence;
        const auto nextCursor = complete ? V::makeNull() : V::makeObject({
            {"cursor", Text(nextToken)}, {"ordinal", Count(nextOrdinal)}, {"afterSequence", Count(nextAfter)}});
        E::JsonObject fields{{"view", Text("rule-history")}, {"contract", Text("verified-rule-history-v1")},
            {"projectId", Text(info->projectId)}, {"sampleId", Text(sample)}, {"descriptionHash", Text(current->descriptionHash)},
            {"stream", Text(stream)}, {"archiveKind", Text(kind)}, {"ordinal", Count(ordinal)},
            {"throughOrdinal", Count(through)}, {"details", Text(details)}, {"profile", Text(profile)},
            {"prefix", Prefix(current->prefix)}, {"recordsPrefix", current->api ? V::makeNull() : Prefix(current->recordsPrefix)},
            {"planSequence", Count(current->planSequence)}, {"segmentRows", Count(current->rows.size())},
            {"afterSequence", Count(after)}, {"coordinates", V::makeArray(envelopeOnly ? empty : coordinates)},
            {"counts", TotalDocument(counts)}, {"truthCounts", TotalDocument(truth)},
            {"dependencies", V::makeArray(envelopeOnly ? empty : dependencies)},
            {"rulesSha256", Text(rules->sourceSha256)}, {"sourceRulesSha256", Text(rules->sourceRules->sourceSha256)},
            {"segmentExhausted", V::makeBool(exhausted)}, {"finalSegment", V::makeBool(current->final)},
            {"pageVerified", V::makeBool(true)}, {"historyComplete", V::makeBool(complete && current->final)},
            {"maxResultBytes", Count(maxResultBytes)}, {"byteLimited", V::makeBool(byteLimited)},
            {"terminal", exhausted && terminalRead.isNull() ? current->terminal : V::makeNull()}, {"nextCursor", nextCursor},
            {"rawCheckpointReads", Count(loadedThisRequest ? 1 : 0)}, {"graphProjection", V::makeBool(false)},
            {"allRuleFamiliesCovered", V::makeBool(false)}};
        if (!terminalRead.isNull()) fields.emplace_back("terminalRead", terminalRead);
        if (details != "counts") fields.emplace_back("matches", V::makeArray(envelopeOnly ? empty : matches));
        if (kind == "etw" && !sourceRules_.empty()) {
            fields.emplace_back("sourceRulesSelection", Text("explicit-offline"));
            fields.emplace_back("sourceRulesProfile", Text(rules->sourceRules->profile));
        }
        if (current->previousApi) {
            const auto& checkpoint = *current->previousApi;
            fields.emplace_back("recordedSourceSha256", checkpoint.ruleSourceSha256.empty() ? V::makeNull() : Text(checkpoint.ruleSourceSha256));
            fields.emplace_back("matchesRecordedRules", checkpoint.ruleSourceSha256.empty() ? V::makeNull() :
                V::makeBool(checkpoint.ruleSourceSha256 == rules->sourceSha256));
        }
        return V::makeObject(std::move(fields));
    };
    const auto countEnd = current->index + (std::min)(static_cast<std::size_t>(limit), current->rows.size() - current->index);
    auto end = current->index;
    bool byteLimited = false;
    auto remainingForEnvelope = maxResultBytes;
    for (auto i = current->index; i < countEnd; ++i) {
        const auto previousCounts = counts, previousTruth = truth;
        const auto previousDependencies = dependencies.size(), previousMatches = matches.size();
        const auto& row = current->rows[i];
        coordinates.push_back(Count(row.sequence)); // 未分类包也推进原始位置；limit仍按原包而非命中数计。
        Add(counts, "visitedRows", 1);
        if (row.api) {
            Add(counts, "apiPacketRows", 1);
            if (!row.api->clue) { Add(counts, "apiUnclassifiedRows", 1); }
            else {
            const auto name = Ascii(row.api->clue->api);
            const auto returned = E::ReadApiMonitorMemoryWriteReturn(row.api->packet);
            const std::array<R::ArchivedApiObservation, 1> observation{{{row.sequence, row.api->sourceSequence,
                name, row.api->clue->family, returned ? std::optional{R::ArchivedApiMemoryWriteReturn{
                    returned->returned, returned->statusCode}} : std::nullopt, R::ReadApiPresetEvidence(*row.api)}}};
            const auto result = R::AnalyzeVerifiedApiPresetPage(*rules, observation, 1,
                profile == "grouped" ? R::ApiPresetProfile::Grouped : R::ApiPresetProfile::ByCategory);
            if (result.error != R::ApiPresetError::None || result.analyzedRows != 1 || result.matches.size() != 1)
                return S::Failure(P::ProjectError::Corrupt, "ruleHistoryApiEvaluation");
            Add(counts, "apiEvaluatedRows", 1);
            Add(counts, "behaviorMatches", result.matches.front().behaviors.size());
            Diagnostics(truth, result.matches.front().diagnostics);
            if (details == "api-behaviors") {
                const auto& match = result.matches.front();
                E::JsonObject fields{{"ruleId", Text(match.ruleId)}, {"result", Text("matched")},
                    {"api", Text(match.api)}, {"family", Text(row.api->clue->family)},
                    {"sourceSequence", Count(match.sourceSequence)},
                    {"raw", V::makeObject({{"segment", Count(ordinal)}, {"block", Count(row.block)},
                        {"sequence", Count(row.sequence)}, {"recordOffset", Count(row.recordOffset)},
                        {"packetOffset", Count(row.packetOffset)}, {"packetBytes", V::makeUInt(row.packetBytes)}})},
                    {"behaviors", R::ApiPresetBehaviorsDocument(match.behaviors)}, {"ruleDiagnostics", match.diagnostics}};
                if (match.behavior) fields.emplace_back("behavior", V::makeObject({
                    {"ruleId", Text(match.behavior->ruleId)}, {"evidence", Text(match.behavior->evidence)},
                    {"summary", Text(match.behavior->summary)}, {"summaryZh", Text(match.behavior->summaryZh)}}));
                if (observation.front().evidence.caller) fields.emplace_back("callerAnalysis",
                    R::ApiCallerAnomalyDocument(*observation.front().evidence.caller));
                matches.push_back(V::makeObject(std::move(fields)));
            }
            }
        } else {
            const auto& replay = *row.etw;
            V mitigationReport;
            if (current->processMitigations && current->scope && IsEqualGUID(replay.raw.provider, D::ProcessMitigationProviderGuid)) {
                const D::ProtectionRawReference reference{info->projectId, sample, stream, replay.raw.sourceEpoch,
                    ordinal, row.sequence, current->prefix.sha256};
                const auto* source = current->terminal.find("source");
                mitigationReport = D::ProjectProcessMitigation(replay.raw, *current->scope, reference,
                    source ? *source : V::makeNull(), current->processMitigationThreads);
            }
            if (current->protection && current->scope && IsEqualGUID(replay.raw.provider, D::WerDiagProtectionProviderGuid)) {
                const D::ProtectionRawReference reference{info->projectId, sample, stream, replay.raw.sourceEpoch,
                    ordinal, row.sequence, current->prefix.sha256};
                if (D::ProjectProtectionEvent(replay.raw, replay.raw.tdhSchema, *current->scope, reference).status !=
                    D::ProtectionProjectionStatus::Reported)
                    return S::Failure(P::ProjectError::Corrupt, "ruleHistoryProtectionScope");
            }
            std::optional<P::ProcessStartRuleMaterial> material;
            if (!current->bindings.isNull()) {
                const auto identity = ks::r3::monitor::ReadCapturedEtwProcessStartIdentity(replay)
                    .value_or(ks::r3::monitor::EtwProcessStartIdentity{});
                const auto status = P::ReadProcessStartBinding(project, sample, current->bindings,
                    current->scope ? &*current->scope : nullptr, identity, replay.raw.headerPid, replay.raw.headerTid,
                    ordinal, row.sequence, stream, current->prefix.sha256, material);
                if (!status) return status;
                if (material) {
                    const auto* callback = material->evidence.find("callback");
                    std::uint64_t dependencyOrdinal = 0;
                    std::string dependencySha;
                    if (!callback || !S::GetNumber(*callback, "segmentOrdinal", dependencyOrdinal) ||
                        !S::GetHash(*callback, "sha256", dependencySha))
                        return S::Failure(P::ProjectError::Corrupt, "ruleHistoryDependency");
                    dependencies.push_back(V::makeObject({{"stream", Text("raw-process-create")},
                        {"ordinal", Count(dependencyOrdinal)}, {"sha256", Text(dependencySha)}}));
                    Add(counts, "correlatedProcessStartRows", 1);
                }
            }
            const auto projection = !mitigationReport.isNull() ? R::ProjectProcessMitigationRuleEvent(mitigationReport) :
                material ? R::ProjectSandboxCorrelatedProcessStartEvent(replay.event, *material) :
                R::ProjectSandboxArchivedEtwEvent(replay);
            const auto analysis = R::AnalyzeSandboxOriginalEvent(*rules, projection.View());
            Add(counts, "etwEvaluatedRows", 1);
            Add(counts, "behaviorMatches", analysis.behaviors.size());
            Add(counts, "etwDecodeAttemptedRows", replay.decodeAttempted ? 1 : 0);
            Diagnostics(truth, analysis.diagnostics);
            if (details == "etw-behaviors") {
                matches.push_back(V::makeObject({
                    {"raw", V::makeObject({{"segment", Count(ordinal)}, {"block", Count(row.block)},
                        {"sequence", Count(row.sequence)}, {"recordOffset", Count(row.recordOffset)}})},
                    {"behaviors", R::ApiPresetBehaviorsDocument(analysis.behaviors)},
                    {"ruleDiagnostics", analysis.diagnostics}}));
            }
        }
        // 已接受的数组前缀不再变化。每行重算计数、游标等可变字段；最终整页仍按实际编码核验。
        // 超限即回滚这一行并结束本页，预算不跨请求保留。
        if ((details != "counts" || maxResultBytes < kResultBytes) &&
            (!ChargeAppended(coordinates, coordinates.size() - 1, remainingForEnvelope) ||
             !ChargeAppended(dependencies, previousDependencies, remainingForEnvelope) ||
             !ChargeAppended(matches, previousMatches, remainingForEnvelope) ||
             !Fits(pageResult(i + 1, false, false, V{}, current->token, true), remainingForEnvelope))) {
            coordinates.pop_back(); counts = previousCounts; truth = previousTruth;
            dependencies.resize(previousDependencies); matches.resize(previousMatches);
            if (i == current->index) return S::Failure(P::ProjectError::LimitExceeded, "ruleHistoryRowResponseBudget");
            byteLimited = true;
            break;
        }
        end = i + 1;
    }
    bool terminalDelivered = current->terminalOffset == 0;
    auto nextTerminalOffset = current->terminalOffset;
    std::string nextToken = current->token;
    bool rotatedToken = false;
    auto result = pageResult(end, byteLimited, terminalDelivered, V{}, nextToken);
    if (end == current->rows.size() && !current->terminal.isNull() &&
        (current->terminalOffset || !Fits(result, maxResultBytes))) {
        // 当前段所有行已消费，终态仍留在同一拥有型快照。每块用完整JSON实算base64膨胀及游标开销。
        if (serial_ == UINT64_MAX) return fail("ruleHistoryTokenExhausted");
        const auto candidateToken = std::to_string(serial_ + 1);
        const auto remaining = current->terminalBytes - current->terminalOffset;
        const auto chunk = [&](std::size_t count) {
            const auto offset = current->terminalOffset;
            return V::makeObject({{"byteOffset", Count(offset)}, {"byteCount", Count(count)},
                {"totalBytes", Count(current->terminalBytes)}, {"encoding", Text("base64")},
                {"data", Text(Base64([&] { auto reader = *current->terminalWriter; return reader.Read(count); }()))},
                {"nextOffset", offset + count == current->terminalBytes ? V::makeNull() : Count(offset + count)}});
        };
        const auto chunkResult = [&](std::size_t count) {
            return pageResult(end, true, count == remaining, chunk(count), candidateToken);
        };
        std::size_t count = 0;
        auto high = (std::min)(remaining, static_cast<std::size_t>(maxResultBytes * 3 / 4));
        count = high;
        // 仅按实际JSON/base64编码后的响应预算收缩本页，源文档游标始终不丢字节。
        // 每四个base64字节对应三个原字节；不反复二分重放同一长前缀。
        while (count) {
            const auto encoded = EncodedBytes(chunkResult(count));
            if (encoded <= maxResultBytes) break;
            const auto excess = encoded - maxResultBytes;
            const auto remove = (excess / 4 + (excess % 4 != 0)) * 3;
            count -= (std::min)(count, (std::max)(std::size_t{1}, static_cast<std::size_t>(remove)));
        }
        terminalDelivered = count == remaining;
        if (count) {
            result = chunkResult(count);
            nextTerminalOffset += count;
            nextToken = candidateToken;
            rotatedToken = true;
        } else {
            // 有行进展时先交完整行，下一页只交终态；没有任何字节/行进展则明确失败。
            if (end == current->index) return S::Failure(P::ProjectError::LimitExceeded, "ruleHistoryResponseBudget");
            result = pageResult(end, true, false, V{}, nextToken);
        }
    }
    const bool exhausted = end == current->rows.size() && (current->terminal.isNull() || terminalDelivered);
    const bool complete = exhausted && ordinal == through;
    if (exhausted && !complete && ordinal == UINT64_MAX) return fail("ruleHistoryOrdinalOverflow");
    const auto nextOrdinal = exhausted && !complete ? ordinal + 1 : ordinal;
    const auto nextAfter = exhausted || !end ? 0 : current->rows[end - 1].sequence;
    if (!Fits(result, maxResultBytes))
        return S::Failure(P::ProjectError::LimitExceeded, "ruleHistoryResponseBudget");
    // 页内规则失败不推进cursor；整段失败也未替换拥有者状态/out。没有逐页raw/SHA读取。
    current->index = end;
    current->complete = complete;
    current->after = nextAfter;
    if (nextTerminalOffset > current->terminalOffset) (void)current->terminalWriter->Read(nextTerminalOffset - current->terminalOffset);
    current->terminalOffset = nextTerminalOffset;
    if (rotatedToken) {
        ++serial_;
        current->token = std::move(nextToken);
    }
    if (exhausted) {
        current->previousEnd = current->prefix.end.lastSequence;
        current->ordinal = nextOrdinal;
        std::vector<Row>{}.swap(current->rows);
        current->terminalWriter.reset();
        current->terminalBytes = 0;
        current->loaded = false;
    }
    if (current != &state_) state_ = std::move(*current);
    out = std::move(result);
    return {};
}
} // namespace ks::cli::behavior_analysis
