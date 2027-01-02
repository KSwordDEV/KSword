#include "FileArtifactInternal.h"
#include "../Rules/ApiBehaviorObservation.h"
#include "../../../shared/evidence/FileType.h"

namespace Ksword::BehaviorAnalysis {
namespace {
using namespace ProjectStorage;
namespace A = ks::cli::behavior_analysis::archive;

// 已采typed参数只按静态ID取值，不分析任意摘要或当前句柄表。
template<typename T>
std::optional<T> Parameter(const Rules::ApiBehaviorObservation& observation, std::string_view id)
{
    for (const auto& parameter : observation.parameters) {
        if (parameter.id == id) {
            if (const auto* value = std::get_if<T>(&parameter.value)) return *value;
        }
    }
    return std::nullopt;
}

// IsDeferredMove：改名指定了“重启后执行”，文件还没有变化，新路径上没有可保存的内容。
bool IsDeferredMove(const Rules::ApiBehaviorObservation& observation)
{
    constexpr std::uint64_t delayUntilReboot = 4; // MOVEFILE_DELAY_UNTIL_REBOOT。
    return (Parameter<std::uint64_t>(observation, "file.moveFlags").value_or(0) & delayUntilReboot) != 0;
}

// 只把原分类器和返回解释器确认的成功复制/同步完成写入作为落地观察。
std::optional<FileArtifactObservation> Observe(const Evidence::ArchivedApiMonitorClue& clue,
    const ProjectApiCheckpoint& checkpoint, const A::DecodedRecord& record)
{
    // 改名不在归档线索目录里，按业务目录识别；其它分类沿用归档时的结论。
    const auto* entry = clue.clue ? clue.clue : Evidence::ClassifyApiMonitorCall(clue.packet);
    if (!entry || (entry->family != "file-copy" && entry->family != "file-write" && entry->family != "file-rename")) return std::nullopt;
    const auto observation = Rules::ReadApiBehaviorObservation(clue.packet); // 只对文件候选复用原严格布局和BOOL返回。
    if (!observation || !observation->succeeded) return std::nullopt;
    FileArtifactObservation result; // 只在成功事实成立后构造。
    if (entry->family == "file-rename") {
        // 先写成 .tmp 再改成 .exe 的文件，写入时的内容可能还没写完；扩展名变了就按新名字再保存一份。
        const auto from = Parameter<std::string>(*observation, "file.sourcePath"); // 改名前的路径。
        const auto to = Parameter<std::string>(*observation, "file.path"); // 改名后的路径。
        if (!from || !to || IsDeferredMove(*observation) || Evidence::FileExtension(*from) == Evidence::FileExtension(*to)) return std::nullopt;
        result.operation = "rename-file";
        result.path = *to;
    } else if (entry->family == "file-copy") {
        result.operation = "copy-file";
        result.path = Parameter<std::string>(*observation, "file.path").value_or("");
    } else if (entry->family == "file-write") {
        result.completedBytes = Parameter<std::uint64_t>(*observation, "file.transferredBytes");
        if (!result.completedBytes || !*result.completedBytes) return std::nullopt; // 未知异步完成或零写入不认定新落地。
        result.operation = "write-file"; // 新字段只来自原Hook句柄查询，不按当前句柄表猜历史路径。
        result.path = Parameter<std::string>(*observation, "file.path").value_or(""); // 新包来自成功写入的原句柄；旧包仍为空。
        const auto volume = Parameter<std::uint64_t>(*observation, "file.volumeSerial");
        const auto id = Parameter<std::string>(*observation, "file.fileId");
        if (volume && id) {
            FileArtifactIdentity identity;
            identity.volumeSerial = *volume;
            identity.fileId = *id;
            identity.objectOnly = true; // 没采到大小/时间，不用0冒充已知。
            result.eventIdentity = std::move(identity);
        }
    } else return std::nullopt;
    auto& source = result.source; // 所有定位绑定已发布API段。
    source.segmentOrdinal = checkpoint.ordinal;
    source.recordSequence = record.recordSequence;
    source.recordOffset = record.recordOffset;
    source.segmentSha256 = checkpoint.rawSha256;
    source.sourceSequence = clue.sourceSequence;
    source.timestamp100ns = clue.packet.timestamp100ns;
    source.pid = clue.packet.pid;
    source.processCreation100ns = clue.readerCreation;
    source.tid = clue.packet.tid;
    source.sessionIdentity = clue.packet.sessionIdentity;
    return result;
}
} // namespace

bool NeedsPromptFileCapture(const ks::winapi_monitor::ApiMonitorEventPacket& packet)
{
    const auto* entry = Evidence::ClassifyApiMonitorCall(packet); // 业务分类，先排除绝大多数无关调用。
    if (!entry || (entry->family != "file-rename" && entry->family != "file-copy"))
    {
        return false;
    }
    const auto observation = Rules::ReadApiBehaviorObservation(packet); // 严格解码的参数与返回值。
    const auto path = observation && observation->succeeded && !IsDeferredMove(*observation) ? Parameter<std::string>(*observation, "file.path") : std::nullopt; // 新文件路径。
    return path && Evidence::IsExecutableExtension(Evidence::FileExtension(*path));
}

// 同sample原worker构造一次，已有流不覆盖；首写CREATE_NEW负责拒绝旧流。
FileArtifactWriter::FileArtifactWriter(ProjectDocument& project, std::string sampleId,
    const std::atomic_bool* cancel)
    : project_(project), sampleId_(std::move(sampleId)), cancel_(cancel)
{
}

// 来源worker负责传入真实完成事实；这里只接受明确操作/物理坐标/进程强身份。
ProjectResult FileArtifactWriter::BeginAppend()
{
    if (!failure_ || appendPrepared_) return failure_;
    appendPrepared_ = true;
    try {
        std::uint64_t ordinal = 0, raw = 0, sequence = 0, bytes = 0, complete = 0;
        const FileArtifactDetail::Cancel cancel = [this] { return cancel_ && cancel_->load(); };
        const auto status = FileArtifactDetail::PrepareArtifactAppend(project_, sampleId_, ordinal,
            raw, sequence, bytes, complete, cancel);
        if (!status) return failure_ = status;
        nextOrdinal_ = ordinal;
        nextRawOrdinal_ = raw;
        previousSequence_ = sequence;
        usedBytes_ = bytes;
        completeCount_ = complete;
        return {};
    } catch (...) {
        return failure_ = Failure(ProjectError::IoError, "fileArtifactAppendPreparation", ERROR_GEN_FAILURE);
    }
}

ProjectResult FileArtifactWriter::AcceptCompleted(const FileArtifactObservation& observation)
{
    return CaptureObservation(observation, nullptr);
}

ProjectResult FileArtifactWriter::CaptureReference(const std::wstring& path, FileArtifact& out,
    FileReferenceCaptureTiming* timing)
{
    using Clock = std::chrono::steady_clock;
    const auto begin = timing ? Clock::now() : Clock::time_point{};
    if (timing) *timing = {};
    out = {};
    if (!failure_) return failure_;
    if (path.empty() || path.size() > 32768 || path.find(L'\0') != std::wstring::npos)
        return Failure(ProjectError::InvalidArgument, "fileReferencePath");
    const auto length = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, path.data(), static_cast<int>(path.size()), nullptr, 0, nullptr, nullptr);
    if (!length) return WinFailure("fileReferencePathUtf8", GetLastError());
    FileArtifactObservation observation;
    observation.selectedReference = true;
    observation.source.stream.clear();
    observation.operation = "selected-file-reference";
    observation.path.resize(length);
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, path.data(), static_cast<int>(path.size()),
        observation.path.data(), length, nullptr, nullptr)) return WinFailure("fileReferencePathUtf8", GetLastError());
    FileReferenceCaptureTiming attempt;
    const auto status = CaptureObservation(observation, &out, timing ? &attempt : nullptr);
    if (status && timing) {
        attempt.elapsedUs = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::microseconds>(Clock::now() - begin).count());
        *timing = attempt;
    }
    return status;
}

ProjectResult FileArtifactWriter::CaptureObservation(const FileArtifactObservation& observation, FileArtifact* delivery,
    FileReferenceCaptureTiming* timing)
{
    if (!failure_) return failure_;
    try {
    const auto& source = observation.source; // 原API/ETW已发布记录。
    if (!project_.Info() || !IsUuid(sampleId_)) return failure_ = Failure(ProjectError::InvalidArgument, "fileArtifactProject");
    if (!observation.selectedReference && (!source.pid || !source.processCreation100ns ||
        !source.segmentOrdinal || !source.recordSequence || !source.recordOffset || !IsHash(source.segmentSha256) ||
        (source.stream != "raw" && source.stream != "raw-etw") ||
        (observation.operation != "write-file" && observation.operation != "copy-file" && observation.operation != "rename-file" &&
            observation.operation != "etw-file-complete")))
        return failure_ = Failure(ProjectError::InvalidArgument, "fileArtifactSource");
    if (observation.selectedReference && (!delivery || observation.operation != "selected-file-reference" || !source.stream.empty()))
        return failure_ = Failure(ProjectError::InvalidArgument, "fileArtifactReferenceSource");
    if (const auto status = BeginAppend(); !status) return status;
    if (!nextOrdinal_ || !nextRawOrdinal_)
        return failure_ = Failure(ProjectError::LimitExceeded, "fileArtifactOrdinalExhausted");
    const FileArtifactDetail::Cancel cancel = [this] { return cancel_ && cancel_->load(); };
    FileArtifact artifact;
    Handle file;
    {
        FileArtifactDetail::ReferenceInterval open(timing, &FileReferenceCaptureTiming::sourceReadUs);
        if (const auto status = FileArtifactDetail::OpenCapture(observation, artifact, file, cancel); !status)
            return failure_ = status;
    }
    if (observation.selectedReference && !file) {
        if (delivery) *delivery = std::move(artifact);
        return Failure(ProjectError::IoError, "fileReferenceUnavailable",
            delivery && delivery->win32Error ? delivery->win32Error : ERROR_NOT_SUPPORTED);
    }
    if (artifact.identity && artifact.identity->size > (std::numeric_limits<std::uint64_t>::max)() - usedBytes_)
        return failure_ = Failure(ProjectError::LimitExceeded, "fileArtifactAccountingOverflow");
    const auto stored = FileArtifactDetail::StoreCaptured(project_, sampleId_, nextOrdinal_, previousSequence_,
        nextRawOrdinal_, artifact, file.get(), cancel, delivery != nullptr, &previousPart_, &predecessorChecks_,
        observation.selectedReference && delivery ? referenceCache_.get() : nullptr, timing);
    usedBytes_ += artifact.sampledBytes;
    if (!stored) {
        if (delivery) *delivery = std::move(artifact);
        return failure_ = stored; // Partial/unpublished tail permanently locks this writer.
    }
    previousSequence_ = artifact.boundary.lastSequence;
    nextOrdinal_ = nextOrdinal_ == (std::numeric_limits<std::uint64_t>::max)() ? 0 : nextOrdinal_ + 1;
    if (artifact.complete) ++completeCount_;
    if (delivery) *delivery = std::move(artifact); // StoreCaptured already checked the complete archive before commit.
    return {};
    } catch (const std::bad_alloc&) {
        return failure_ = Failure(ProjectError::IoError, "fileArtifactCaptureAllocation", ERROR_NOT_ENOUGH_MEMORY);
    } catch (const std::length_error&) {
        return failure_ = Failure(ProjectError::IoError, "fileArtifactCaptureAddressSpace", ERROR_NOT_ENOUGH_MEMORY);
    } catch (...) {
        return failure_ = Failure(ProjectError::IoError, "fileArtifactCaptureException"); // 只封锁文件lane，原API继续归档和清退。
    }
}

// 原段已提交后扫描同一前缀并取得真实offset；读取成功前不在visitor中访问文件或写项目。
ProjectResult FileArtifactWriter::AcceptApiSegment(const ProjectApiCheckpoint& checkpoint, const ProjectApiCheckpoint* previous)
{
    if (!failure_) return failure_;
    try {
    std::vector<FileArtifactObservation> observations; // 本批上限由原API checkpoint限制256条。
    ProjectApiCheckpoint checked; // ReadApiCheckpoint再次核验实际来源段而非信任外部字段。
    const auto visitor = [&](const auto&, const auto&, const std::vector<A::DecodedRecord>& records) {
        for (const auto& record : records) {
            const auto* raw = std::get_if<A::RawRecordV1>(&record.body); // 原包唯一物理来源。
            if (!raw) continue;
            const auto clue = ReadCommittedApiPacket(*raw); // 原解析器保留各子来源创建代次；改名不在归档线索里，要读全部调用。
            if (!clue) continue;
            if (const auto observation = Observe(*clue, checkpoint, record)) observations.push_back(*observation);
        }
        return true;
    };
    if (const auto status = ReadApiCheckpoint(project_, sampleId_, checkpoint.ordinal, previous, checked, visitor); !status)
        return failure_ = status;
    if (checked.rawSha256 != checkpoint.rawSha256 || checked.rawEnd.lastSequence != checkpoint.rawEnd.lastSequence)
        return failure_ = Failure(ProjectError::Corrupt, "fileArtifactApiCheckpointChanged");
    for (const auto& observation : observations) {
        if (const auto status = AcceptCompleted(observation); !status) return status;
    }
    return {};
    } catch (...) {
        return failure_ = Failure(ProjectError::IoError, "fileArtifactApiProjectionException"); // 不让派生证据异常退出原worker。
    }
}

// 实时图可读取该水位后用ListFileArtifacts投影；失败码独立于原API采集结果。
Evidence::JsonValue FileArtifactWriter::Status() const
{
    Evidence::JsonObject fields{{"stream", Text("raw-file")}, {"sampleId", Text(sampleId_)},
        {"publishedCount", Number(nextOrdinal_ ? nextOrdinal_ - 1 : (std::numeric_limits<std::uint64_t>::max)())},
        {"completeCount", Number(completeCount_)}, {"sampledBytes", Number(usedBytes_)},
        {"predecessorChecks", Object({{"pinAccepted", Number(predecessorChecks_.pinAccepted)},
            {"fullReadCalls", Number(predecessorChecks_.fullReadCalls)}})},
        {"maxFileBytes", Evidence::JsonValue::makeNull()}, {"maxSampleBytes", Evidence::JsonValue::makeNull()},
        {"maxArtifactCount", Evidence::JsonValue::makeNull()}, {"capacityPolicy", Text("complete-file-streaming")},
        {"laneBlocked", Evidence::JsonValue::makeBool(!failure_)},
        {"error", Text(ProjectErrorName(failure_.error))}, {"detail", Text(failure_.detail)},
        {"win32Error", Number(failure_.nativeError)}};
    if (referenceCache_) fields.emplace_back("referenceReuse", FileArtifactDetail::ReferenceCacheStatus(*referenceCache_));
    return Object(std::move(fields));
}
} // namespace Ksword::BehaviorAnalysis
