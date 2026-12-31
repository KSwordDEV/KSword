#include "ProjectApiCoverage.h"
#include "ProjectStorage.h"
#include "../../../shared/evidence/ApiThreadResumeFields.h"
#include <cstring>
#include <utility>

namespace Ksword::BehaviorAnalysis {
namespace {
namespace Archive = ks::cli::behavior_analysis::archive;
namespace Monitor = ks::winapi_monitor;
using namespace ProjectStorage;
}

ProjectApiCoverageArchive::ProjectApiCoverageArchive(ProjectDocument& document, std::string sampleId)
    : document_(document), sampleId_(std::move(sampleId))
{
    checkpoint_.lane = ProjectEvidenceLane::ApiCoverage;
    pending_.reserve(kBatchPackets);
}

ProjectResult ProjectApiCoverageArchive::Begin()
{
    status_ = RequireUnusedApiArchive(document_, sampleId_, ProjectEvidenceLane::ApiCoverage);
    return status_;
}

ProjectResult ProjectApiCoverageArchive::BindPlan(const Evidence::JsonValue& rootPlan)
{
    if (!status_ || !plan_.isNull()) return status_;
    const auto* members = rootPlan.asObject();
    if (!members || rootPlan.find("coverageArchive"))
    {
        status_ = Failure(ProjectError::InvalidArgument, "apiCoveragePlan");
        return status_;
    }
    auto fields = *members; // 原配置、会话、强实例及多来源声明全部保持。
    fields.emplace_back("coverageArchive", Evidence::JsonValue::makeBool(true));
    plan_ = Object(std::move(fields));
    return status_;
}

ProjectResult ProjectApiCoverageArchive::Append(const Monitor::ApiMonitorEventPacket& packet,
    std::uint64_t creation, const Evidence::JsonValue& rootPlan)
{
    ++received_;
    if (!status_) return status_;
    if (Evidence::DeclaresApiResumeProducerState(packet) && !Evidence::ReadApiResumeProducerState(packet))
    {
        status_ = Failure(ProjectError::InvalidArgument, "apiResumeProducerPacket");
        return status_;
    }
    // 覆盖、累计计数及原Agent诊断共用独立流；诊断不参与快照完整性或普通API计数。
    if (!creation || (!(Monitor::isCoverageEvent(packet.eventKind) && packet.snapshotRevision) &&
        !Evidence::ReadApiResumeProducerState(packet) && !IsCooperativeAgentDiagnostic(packet)) ||
        packet.size != sizeof(packet) || packet.version != Monitor::kProtocolVersion)
    {
        status_ = Failure(ProjectError::InvalidArgument, "apiCoveragePacket");
        return status_;
    }
    if (!BindPlan(rootPlan)) return status_;
    auto& saved = pending_.emplace_back(); // 不借结构体赋值重写或丢弃协议填充字节。
    std::memcpy(saved.bytes.data(), &packet, sizeof(packet));
    saved.creation = creation;
    saved.pid = packet.pid;
    saved.session = packet.sessionIdentity;
    return pending_.size() == kBatchPackets ? Flush() : status_;
}

ProjectResult ProjectApiCoverageArchive::Flush(const Evidence::JsonValue* end)
{
    if (!status_ || (pending_.empty() && !end)) return status_;
    std::vector<std::string> metadata; // 本次写入及同步逐字节回读期间持有元数据。
    metadata.reserve(pending_.size());
    std::vector<Archive::RawEvidenceInput> records; // 借用原包，不按live模型合成快照。
    records.reserve(pending_.size() + 2);
    records.push_back({{}, {}, &plan_});
    auto sequence = checkpoint_.lastSourceSequence; // 独立源序号不影响普通API坐标。
    for (const auto& item : pending_)
    {
        metadata.push_back(Evidence::WriteJson(Object({{"kind", Text(kApiFollowPacketKind)},
            {"sourceSequence", Number(++sequence)}, {"readerCreation100ns", Number(item.creation)},
            {"readerPid", Evidence::JsonValue::makeUInt(item.pid)},
            {"sessionIdentity", Number(item.session)}})));
        records.push_back({metadata.back(), {item.bytes.data(), item.bytes.size()}});
    }
    if (end) records.push_back({{}, {}, end});
    Archive::RawEvidenceReceipt receipt; // 使用既有writer、原样回读、SHA和不可覆盖检查点。
    status_ = CommitApiCheckpoint(document_, sampleId_, records, checkpoint_, receipt);
    if (status_) pending_.clear();
    return status_;
}

ProjectResult ProjectApiCoverageArchive::Seal(const Evidence::JsonValue& rootPlan, const Evidence::JsonValue& end)
{
    if (!BindPlan(rootPlan)) return status_;
    const auto* members = end.asObject();
    if (!members)
    {
        status_ = Failure(ProjectError::InvalidArgument, "apiCoverageEnd");
        return status_;
    }
    auto fields = *members; // 终态、退出及清退回执保持原语义，只替换独立流包数。
    bool replaced = false; // 必须找到原source，不能自建虚构来源终态。
    for (auto& [key, value] : fields)
    {
        if (key != "source") continue;
        const auto* source = value.asObject(); // 根实际来源与覆盖包的来源身份分别保留。
        if (!source) break;
        auto sourceFields = *source;
        for (auto& [name, field] : sourceFields)
        {
            if (name != "validatedRows") continue;
            field = Number(received_);
            replaced = true;
        }
        value = Object(std::move(sourceFields));
    }
    if (!replaced)
    {
        status_ = Failure(ProjectError::InvalidArgument, "apiCoverageEndSource");
        return status_;
    }
    const auto terminal = Object(std::move(fields)); // 同一次真实终态沿sink完整枚举，不拼巨大字符串。
    // 调度批次不限制业务总量；尾包与完整终态各自提交，真实首错锁存。
    if (!Flush()) return status_;
    return Flush(&terminal);
}

ProjectResult ProjectApiCoverageArchive::Append(const Monitor::ApiMonitorEventPacket& packet,
    std::uint64_t creation, std::string_view rootPlan) {
    if (!status_) return status_;
    const auto parsed = Evidence::ParseJson(rootPlan);
    if (!parsed.ok()) { status_ = Failure(ProjectError::InvalidArgument, "apiCoveragePlan"); return status_; }
    return Append(packet, creation, parsed.value);
}
ProjectResult ProjectApiCoverageArchive::Seal(std::string_view rootPlan, std::string_view end) {
    if (!status_) return status_;
    const auto plan = Evidence::ParseJson(rootPlan), terminal = Evidence::ParseJson(end);
    if (!plan.ok() || !terminal.ok()) { status_ = Failure(ProjectError::InvalidArgument, "apiCoverageEnd"); return status_; }
    return Seal(plan.value, terminal.value);
}

Evidence::JsonValue ProjectApiCoverageArchive::Describe() const
{
    return Object({{"stream", Text("raw-api-coverage")}, {"checkpoints", Text("coverage-checkpoints")},
        {"receivedPackets", Number(received_)}, {"archivedPackets", Number(checkpoint_.lastSourceSequence)},
        {"committedSegments", Number(checkpoint_.ordinal)},
        {"finalSegment", Evidence::JsonValue::makeBool(checkpoint_.finalSegment)},
        {"ok", Evidence::JsonValue::makeBool(static_cast<bool>(status_))},
        {"error", Text(ProjectErrorName(status_.error))}, {"detail", Text(status_.detail)},
        {"nativeError", Evidence::JsonValue::makeUInt(status_.nativeError)},
        {"snapshotCompleteness", Text("read-original-begin-items-end; not inferred from archive finalSegment")},
        {"producerState", Text("ARPS1 cumulative observations, independent of coverage snapshots; absence is unknown")},
        {"agentDiagnostics", Text("original authenticated Agent reports; not API calls, readiness grants or complete diagnostic delivery")}});
}

} // namespace Ksword::BehaviorAnalysis
