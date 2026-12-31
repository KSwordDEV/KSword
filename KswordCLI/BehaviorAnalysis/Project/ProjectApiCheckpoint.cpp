#include "ProjectApiCheckpoint.h"

#include "ProjectStorage.h"
#include "../../../shared/ApiMonitorCapture.h"
#include "../../../shared/evidence/ApiInjectionFields.h"
#include "../../../shared/evidence/ApiThreadResumeFields.h"
#include "../../../shared/evidence/ApiMemoryLifecycleFields.h"
#include "../../../shared/evidence/ApiMemoryReadFields.h"
#include "../../../shared/evidence/ApiContextReadFields.h"
#include "../../../shared/evidence/ApiThreadSuspendFields.h"

#include <algorithm>
#include <climits>
#include <stdexcept>
#include <cstring>
#include <iterator>
#include <utility>

namespace Ksword::BehaviorAnalysis {

Evidence::JsonValue ApiCaptureStatusDocument(const ks::winapi_monitor::CaptureResult& capture,
    std::optional<bool> handoffIncomplete)
{
    using V = Evidence::JsonValue; // 只编码原控制器冻结值，不进行任何来源或运行查询。
    Evidence::JsonArray processes; // 每个真实reader保留自己的强实例、Hook和丢失事实。
    for (const auto& process : capture.processes)
    {
        Evidence::JsonArray resume;
        for (std::size_t i = 0; i < process.resumeReceived.size(); ++i) {
            resume.push_back(V::makeObject({
                {"api", V::makeString(i ? "NtResumeThread" : "ResumeThread")},
                {"received", V::makeString(std::to_string(process.resumeReceived[i]))},
                {"verifiedCallbackReturned", V::makeString(std::to_string(process.resumeCallbackReturned[i]))},
                {"preFiltered", V::makeString(std::to_string(process.resumePreFiltered[i]))}}));
        }
        processes.push_back(V::makeObject({
            {"pid", V::makeUInt(process.pid)},
            {"creationFileTime", V::makeString(std::to_string(process.creation))},
            {"sessionIdentity", V::makeString(std::to_string(process.session))},
            {"installed", V::makeBool(process.installed)},
            {"installFailed", V::makeBool(process.installFailed)},
            {"partialHooks", V::makeBool(process.partialHooks)},
            {"coverageComplete", V::makeBool(process.coverageComplete)},
            {"coverageStale", V::makeBool(process.coverageStale)},
            {"agentReportedDrops", V::makeString(std::to_string(process.agentDropped))},
            {"pipeError", V::makeUInt(process.pipeError)},
            {"resumeReceiver", V::makeArray(std::move(resume))}
        }));
    }
    // code仅为该冻结时点的原采集码；0不表示全部Hook、所有迁移或阴性结论已完整覆盖。
    return V::makeObject({
        {"kind", V::makeString("api-capture-status-v1")},
        {"captureCode", V::makeInt(capture.code)},
        {"started", V::makeBool(capture.started)},
        {"completedInterval", V::makeBool(capture.completedInterval)},
        {"cancelled", V::makeBool(capture.cancelled)},
        {"cleanupComplete", V::makeBool(capture.cleanupComplete)},
        {"bufferDropped", V::makeString(std::to_string(capture.bufferDropped))},
        {"invalidPackets", V::makeString(std::to_string(capture.invalidPackets))},
        {"captureErrorCount", V::makeString(std::to_string(capture.errors.size()))},
        {"handoffIncomplete", handoffIncomplete ? V::makeBool(*handoffIncomplete) : V::makeNull()},
        {"processes", V::makeArray(std::move(processes))}
    });
}

// 仅为本文件的检查点操作借用项目已经固定的目录链。
struct ProjectApiCheckpointAccess {
    // 借用已打开项目的根目录，项目关闭前有效。
    static const ProjectStorage::Directory* Root(const ProjectDocument& project)
    {
        return project.RootForRead();
    }
};

ProjectResult RequireUnusedApiArchive(const ProjectDocument& project, std::string_view sampleId, ProjectEvidenceLane lane)
{
    // 只允许复用这两种API封装；其它来源继续使用自己的正式读写器。
    if (lane != ProjectEvidenceLane::Primary && lane != ProjectEvidenceLane::ApiCoverage)
        return ProjectStorage::Failure(ProjectError::InvalidArgument, "apiArchiveLane");
    const auto* info = project.Info(); // 原调用者持有的项目及写租约。
    if (!info) return ProjectStorage::Failure(ProjectError::NotOpen, "project");
    if (info->access != ProjectAccess::ReadWrite) {
        return ProjectStorage::Failure(ProjectError::ReadOnly, "apiCaptureRequiresWriter");
    }
    SampleRecord sample; // 只接受当前项目已登记并通过快照核验的采样。
    if (const auto read = project.ReadSample(sampleId, sample); !read) return read;
    const auto* root = ProjectApiCheckpointAccess::Root(project); // 借用已固定的安全目录链。
    if (!root) return ProjectStorage::Failure(ProjectError::NotOpen, "project");
    const auto id = ProjectStorage::WideAscii(sample.info.sampleId); // 校验后的 UUID 路径组件。
    const bool coverage = lane == ProjectEvidenceLane::ApiCoverage; // 两条流不得互相占用或覆盖。
    for (const std::wstring_view name : {coverage ? L"raw-api-coverage" : L"raw",
        coverage ? L"coverage-checkpoints" : L"checkpoints"}) {
        ProjectStorage::Directory directory; // 即使没有有效标记也不恢复或覆盖既有 API 流。
        const auto opened = ProjectStorage::OpenDirectory(*root, {L"samples", id, name}, directory);
        if (opened) return ProjectStorage::Failure(ProjectError::RecoveryRequired, "apiCaptureLaneAlreadyUsed");
        if (opened.error != ProjectError::NotFound) return opened;
    }
    return {};
}

namespace {

namespace Archive = ks::cli::behavior_analysis::archive;
namespace Monitor = ks::winapi_monitor;
using namespace ProjectStorage;

constexpr char kMarkerKind[] = "api-archive-checkpoint-v1"; // raw-only 检查点类型。
constexpr char kIdentity[] = "archive-consistency-only"; // 限于存档内身份一致性。
// 文档/文件/行总量不设业务上限；物理块和整数边界由Archive层处理。
std::string InputHash(const Archive::RawEvidenceInput& input) {
    return input.metadataDocument ? Archive::RawJsonDocumentSha256(*input.metadataDocument) : Archive::RawJsonBytesSha256(input.metadataJson);
}

// 从已校验的段号构造统一的 20 位文件名。
std::wstring MarkerName(std::uint64_t ordinal)
{
    const auto digits = std::to_wstring(ordinal); // 无符号 64 位最多 20 个十进制位。
    return std::wstring(20 - digits.size(), L'0') + digits + L".json";
}

// 读取严格的 JSON 无符号数，用于原计划里并非十进制字符串的有限字段。
bool ReadUInt(const JsonValue& value, std::string_view key, std::uint64_t& out)
{
    const auto* field = value.find(key); // 借用现有节点。
    return field && field->type() == JsonType::UInt && field->tryGetU64(out);
}

// 核对调用方传入的前序水位归属，拒绝跨段跳读及终段后追加。
bool NextSegment(std::string_view sampleId, std::uint64_t ordinal, const ProjectApiCheckpoint* previous,
    ProjectEvidenceLane lane)
{
    if (lane != ProjectEvidenceLane::Primary && lane != ProjectEvidenceLane::ApiCoverage) return false;
    if (!previous) {
        return ordinal == 1;
    }
    return ordinal > 1 && previous->lane == lane && previous->sampleId == sampleId && previous->ordinal == ordinal - 1 &&
        previous->rawEnd.lastSequence && previous->rawEnd.lastSequence < UINT64_MAX &&
        IsHash(previous->rawSha256) && previous->planDocument.asObject() && !previous->finalSegment;
}

// 从同一项目快照读已登记的冻结描述。描述缺失与标记缺失分别返回。
ProjectResult ReadBoundSample(const ProjectDocument& project, std::string_view sampleId, SampleRecord& sample)
{
    const auto result = project.ReadSample(sampleId, sample); // 目录、描述与配置快照校验回执。
    return result.error == ProjectError::NotFound ? Failure(ProjectError::Corrupt, "apiCheckpointSampleMissing") : result;
}

// 冻结的单一源文件声明。重开从项目 raw 读取，不访问原 JSONL。
struct ApiSource {
    std::uint64_t pid = 0; // 文件与包头声明的调用者 PID。
    std::uint64_t creation = 0; // 声明的调用者创建 FILETIME。
    std::uint64_t sessionIdentity = 0; // 声明的 WinAPI 归档会话。
    bool cooperative = false; // 合作管道计划使用调用序号，无 JSONL 文件身份。
    bool multiProcess = false; // 自动接管采样按每条元数据声明实际管道实例，原单来源格式保持不变。
    bool coverageOnly = false; // 原Coverage及严格ARPS1诊断，不放宽普通API或迁移准入。
    std::optional<SamplingEnvironment> environment;
};

// 核对计划版本、冻结样本配置及来源字段，给逐包校验提供声明身份。
bool ReadPlan(const JsonValue& plan, const ProjectInfo& project, const SampleRecord& sample, ApiSource& source,
    ProjectEvidenceLane lane)
{
    const auto* coverage = plan.find("coverageArchive"); // 流身份必须由归档计划显式声明。
    source.coverageOnly = lane == ProjectEvidenceLane::ApiCoverage;
    bool declaredCoverage = false; // 普通旧计划不需要这个字段。
    if (source.coverageOnly ? !coverage || !coverage->tryGetBool(declaredCoverage) || !declaredCoverage : coverage != nullptr)
        return false;
    const auto* session = plan.find("session"); // 跟随会话只作为历史档案身份。
    const auto* file = plan.find("file"); // 已授权文件的历史标识。
    const auto* required = plan.find(kApiFollowCheckpointField); // 旧跟随档没有此字段。
    bool checkpointRequired = false; // 此版的已提交段必须声明该要求。
    std::string epoch; // 计划和会话使用同一个代次。
    std::string fileId; // 文件 ID 的固定长度小写十六进制。
    std::uint64_t number = 0; // 检查归档文件和持续时间字段类型。
    source.cooperative = IsString(plan, "archiveSource", "cooperative-pipe");
    const bool bound = IsString(plan, "kind", kApiFollowPlanKind) && required && required->tryGetBool(checkpointRequired) &&
        checkpointRequired && IsString(plan, "projectId", project.projectId) &&
        IsString(plan, "revisionId", sample.info.revisionId) && IsString(plan, "snapshotId", sample.info.snapshotId) &&
        IsString(plan, "revisionHash", sample.revisionHash) && IsString(plan, "configSemanticHash", sample.configSemanticHash) &&
        GetUuid(plan, "sourceEpoch", epoch) && session && IsString(*session, "id", sample.info.sampleId) &&
        IsString(*session, "epoch", epoch) && ReadUInt(plan, "durationMs", number) &&
        ReadUInt(plan, "readerPid", source.pid) && source.pid && source.pid <= UINT32_MAX &&
        GetNumber(plan, "readerCreation100ns", source.creation) && source.creation &&
        GetNumber(plan, "sessionIdentity", source.sessionIdentity) && source.sessionIdentity;
    if (!bound || (source.coverageOnly && !source.cooperative)) {
        return false;
    }
    if (const auto* environment = plan.find("samplingEnvironment")) {
        SamplingEnvironment captured;
        if (!source.cooperative || !ReadSamplingEnvironment(*environment, captured)) return false;
        source.environment = std::move(captured);
    }
    // 只校验显式采集的可选资料；旧计划未采名称仍合法，不允许错实例路径混入。
    if (const auto* image = plan.find("processImage"); image && !image->isNull() &&
        !Evidence::ReadCapturedProcessImage(*image, static_cast<std::uint32_t>(source.pid), source.creation))
    {
        return false;
    }
    // 多进程只用于同采样的真实Agent管道。后续原包逐项核对自身实例，不借用根进程身份。
    if (const auto* multiple = plan.find("multiProcessApi"))
    {
        if (!source.cooperative || !multiple->tryGetBool(source.multiProcess) || !source.multiProcess)
        {
            return false;
        }
    }
    // 同一段只接受一种输入协议。存档只能核验声明和原包的一致性。
    return source.cooperative ? !file && !plan.find("identity") :
        !plan.find("archiveSource") && IsString(plan, "identity", kIdentity) && file &&
        GetString(*file, "fileId", fileId) && fileId.size() == 32 &&
        fileId.find_first_not_of("0123456789abcdef") == fileId.npos && GetNumber(*file, "volumeSerial", number) &&
        GetNumber(*file, "initialVisibleBytes", number);
}

// Owner回执必须落在同一强来源、session、operationId及目标映射的原始生命周期包元数据中。
const char* ReadMappingLifecycleReceipt(const JsonValue& metadata, const Monitor::ApiMonitorEventPacket& packet,
    std::uint64_t readerCreation, std::uint64_t readerPid, std::uint64_t session)
{
    const auto* receipt = metadata.find("mappingLifecycleReceipt");
    if (!receipt) return nullptr;
    const auto* object = receipt->asObject();
    const auto* ownersValue = receipt->find("owners");
    const auto* owners = ownersValue ? ownersValue->asArray() : nullptr;
    const auto fields = Evidence::ReadApiMemoryLifecycleFields(packet);
    std::uint64_t value = 0;
    if (!object || object->size() != 11 || !owners || owners->empty()) return "apiCheckpointMappingReceiptShape";
    if (!fields) return "apiCheckpointMappingPacketFields";
    if (!(fields->flags & Evidence::ApiMemoryTargetIdentity) ||
        (!Evidence::IsApiMemoryFree(*fields) &&
            fields->operation != Evidence::ApiMemoryOperation::Protect &&
             fields->operation != Evidence::ApiMemoryOperation::ProtectWin32 && !Evidence::IsApiMemoryUnmap(*fields)))
        return "apiCheckpointMappingPacketOperation";
    if (!IsString(*receipt, "kind", "mapping-lifecycle-owner-receipt-v1") ||
        !ReadUInt(*receipt, "sourcePid", value) || value != readerPid || value != packet.pid ||
        !GetNumber(*receipt, "sourceCreationFileTime", value) || value != readerCreation ||
        !GetNumber(*receipt, "sourceSessionIdentity", value) || value != session || value != packet.sessionIdentity ||
        !ReadUInt(*receipt, "sourceTid", value) || value != packet.tid ||
        !GetNumber(*receipt, "operationId", value) || value != packet.operationId ||
        !ReadUInt(*receipt, "targetPid", value) || value != fields->targetPid ||
        !GetNumber(*receipt, "targetCreationFileTime", value) || value != fields->targetCreationFileTime ||
        !IsString(*receipt, "archiveState", "unverified-at-receipt") || !IsNull(*receipt, "archive"))
    {
        return "apiCheckpointMappingReceiptIdentity";
    }
    const bool protection = fields->operation == Evidence::ApiMemoryOperation::Protect ||
        fields->operation == Evidence::ApiMemoryOperation::ProtectWin32;
    const auto apiName = Evidence::ApiMonitorPacketText(packet.apiName);
    for (const auto& owner : *owners)
    {
        const auto* ownerObject = owner.asObject();
        bool accepted = false, duplicate = false, conflict = false, revoked = false;
        std::uint64_t ownerPid = 0, ownerTid = 0, ownerTargetPid = 0, error = 0;
        std::string backend;
        if (!ownerObject || ownerObject->size() != 14 ||
            !GetString(owner, "backendInstanceId", backend) || backend.empty() ||
            !ReadUInt(owner, "sourcePid", ownerPid) || ownerPid != readerPid ||
            !GetNumber(owner, "sourceCreationFileTime", value) || value != readerCreation ||
            !GetNumber(owner, "sourceSessionIdentity", value) || value != session ||
            !ReadUInt(owner, "sourceTid", ownerTid) || ownerTid != packet.tid ||
            !GetNumber(owner, "operationId", value) || value != packet.operationId ||
            !ReadUInt(owner, "targetPid", ownerTargetPid) || ownerTargetPid != fields->targetPid ||
            !GetNumber(owner, "targetCreationFileTime", value) || value != fields->targetCreationFileTime ||
            !owner.find("accepted") || !owner.find("accepted")->tryGetBool(accepted) ||
            !owner.find("duplicate") || !owner.find("duplicate")->tryGetBool(duplicate) ||
            !owner.find("conflict") || !owner.find("conflict")->tryGetBool(conflict) ||
            !owner.find("qualificationRevoked") || !owner.find("qualificationRevoked")->tryGetBool(revoked) ||
            !ReadUInt(owner, "error", error))
        {
            return "apiCheckpointMappingOwnerIdentity";
        }
        const auto* change = owner.find("protectionChange");
        if (protection)
        {
            const auto* changeObject = change ? change->asObject() : nullptr;
            bool returnValid = false, succeeded = false;
            std::uint64_t base = 0, bytes = 0, newProtection = 0;
            std::int64_t status = 0;
            std::string api;
            const std::string_view expectedApi = fields->operation == Evidence::ApiMemoryOperation::Protect
                ? "NtProtectVirtualMemory" : apiName == L"VirtualProtectEx" ? "VirtualProtectEx" : "VirtualProtect";
            if (!changeObject)
            {
                // Owner拒绝身份/来源冲突时，原生命周期包仍归档，回执保留拒绝错误而不造保护观察。
                if (!change || !change->isNull() || accepted || !error) return "apiCheckpointMappingProtectionMissing";
                continue;
            }
            if (changeObject->size() != 18 ||
                !GetString(*change, "api", api) || api != expectedApi ||
                !GetNumber(*change, "base", base) || base != fields->outputBase ||
                !GetNumber(*change, "bytes", bytes) || bytes != fields->outputBytes ||
                !ReadUInt(*change, "newProtection", newProtection) || newProtection != fields->newProtection ||
                !change->find("returnValid") || !change->find("returnValid")->tryGetBool(returnValid) || returnValid != fields->returnValid ||
                !change->find("status") || !change->find("status")->tryGetI64(status) || status != fields->status ||
                !change->find("succeeded") || !change->find("succeeded")->tryGetBool(succeeded) ||
                succeeded != Evidence::ApiMemoryLifecycleSucceeded(*fields))
            {
                return "apiCheckpointMappingProtectionFields";
            }
        }
        else if (!change || !change->isNull())
        {
            return "apiCheckpointMappingProtectionUnexpected";
        }
        (void)accepted; (void)duplicate; (void)conflict; (void)revoked; (void)error;
    }
    return nullptr;
}

// 核对源序号及原包。跟随文件按行计数；普通合作流只计调用，覆盖流独立计Begin/Item/End。
bool ReadPacket(const JsonValue& metadata, std::string_view bytes, const ApiSource& source,
    std::uint64_t previousSequence, const char*& issue)
{
    const auto reject = [&](const char* detail) { issue = detail; return false; };
    Monitor::ApiMonitorEventPacket packet; // 从无对齐保证的字节复制协议包。
    std::uint64_t sequence = 0; // 来源的一基序号。
    std::uint64_t creation = 0; // 每行保留的声明创建时间。
    if (!IsString(metadata, "kind", kApiFollowPacketKind) || bytes.size() != sizeof(packet) ||
        previousSequence == UINT64_MAX || !GetNumber(metadata, "sourceSequence", sequence) ||
        sequence != previousSequence + 1 || !GetNumber(metadata, "readerCreation100ns", creation) || !creation) {
        return reject("apiCheckpointPacketSequence");
    }
    auto pid = source.pid; // 单来源沿原冻结计划；多来源只使用该包实际采集管道声明。
    auto session = source.sessionIdentity; // 与原包会话ID对应，不能借用根来源会话。
    if (source.multiProcess || source.coverageOnly)
    {
        if (!ReadUInt(metadata, "readerPid", pid) || pid <= 4 || pid > UINT32_MAX ||
            !GetNumber(metadata, "sessionIdentity", session) || !session)
        {
            return reject("apiCheckpointPacketSource");
        }
    }
    else if (creation != source.creation)
    {
        return reject("apiCheckpointPacketCreation");
    }
    if (source.coverageOnly && (!source.multiProcess || pid == source.pid) &&
        (pid != source.pid || creation != source.creation || session != source.sessionIdentity))
    {
        return reject("apiCheckpointCoverageSource"); // 独立覆盖流的根来源必须与冻结根计划三项一致。
    }
    std::memcpy(&packet, bytes.data(), sizeof(packet));
    if (Evidence::DeclaresApiThreadSuspend(packet) && !Evidence::ReadApiThreadSuspendFields(packet))
        return reject("apiCheckpointPacketThreadSuspend");
    if (Evidence::DeclaresApiContextRead(packet) && !Evidence::ReadApiContextReadFields(packet))
        return reject("apiCheckpointPacketContextRead");
    if (Evidence::DeclaresApiMemoryRead(packet) && !Evidence::ReadApiMemoryReadFields(packet))
        return reject("apiCheckpointPacketMemoryRead");
    if (Evidence::DeclaresApiMemoryLifecycle(packet) && !Evidence::ReadApiMemoryLifecycleFields(packet))
        return reject("apiCheckpointPacketMemoryLifecycle");
    if (Evidence::DeclaresApiResumeProducerState(packet) && !Evidence::ReadApiResumeProducerState(packet))
        return reject("apiCheckpointPacketResumeProducer");
    if (!Evidence::ValidateApiWriteContentPacket(packet)) return reject("apiCheckpointPacketWriteContent");
    Evidence::ApiCallerSnapshotV1 caller;
    if (Evidence::ReadApiCallerSnapshot(packet, caller, creation) == Evidence::ApiCallerSnapshotStatus::Invalid)
        return reject("apiCheckpointPacketCallerSnapshot"); // 已声明坏阶段/强身份/范围不能静默忽略。
    if (const auto* image = metadata.find("processImage"); image && !image->isNull() &&
        !Evidence::ReadCapturedProcessImage(*image, static_cast<std::uint32_t>(pid), creation))
    {
        return reject("apiCheckpointPacketProcessImage"); // 原包身份及其名称必须来自同一核验实例。
    }
    if (const auto* names = metadata.find("stackNames"); names && !names->isNull() &&
        !Evidence::ReadApiStackNames(metadata, packet, creation))
    {
        return reject("apiCheckpointPacketStackNames"); // 已声明名称必须逐帧绑定原包及创建代次。
    }
    if (const auto* detail = ReadMappingLifecycleReceipt(metadata, packet, creation, pid, session))
        return reject(detail);
    if (packet.size != sizeof(packet) || packet.version != Monitor::kProtocolVersion ||
        packet.pid != pid || packet.sessionIdentity != session) return reject("apiCheckpointPacketHeader");
    if (!(source.coverageOnly ? (Monitor::isCoverageEvent(packet.eventKind) && packet.snapshotRevision != 0) ||
            Evidence::ReadApiResumeProducerState(packet).has_value() || IsCooperativeAgentDiagnostic(packet) :
         source.cooperative ? IsCooperativeApiCall(packet) :
            packet.eventKind <= static_cast<std::uint32_t>(Monitor::EventKind::IoCancel) || Monitor::isCoverageEvent(packet.eventKind)))
        return reject("apiCheckpointPacketClassification");
    if (packet.category > static_cast<std::uint32_t>(Monitor::EventCategory::Gui) ||
        packet.resultKind > static_cast<std::uint32_t>(Monitor::EventResultKind::StatusUnknown))
        return reject("apiCheckpointPacketCategoryOrResult");
    return true;
}

// 输入终段及已核验计划身份，输出可回放的启动快照；旧档缺项成功且保持null。
// 这里只核对归档内声明的一致性，不把历史Ready变成当前Agent就绪或控制资格。
bool ReadStartup(const JsonValue& end, const ApiSource& source, JsonValue& out)
{
    const auto* startup = end.find("startup"); // 原始终段的可选回执，不从本机状态补造。
    if (!startup || startup->isNull())
    {
        return true;
    }
    const auto* fields = startup->asObject(); // 旧十一项与新增三个独立时钟的完整投影分别核验。
    std::string stage; // 归档声明的最后阶段ID，沿生产端有限阶段集合读取。
    std::uint64_t value = 0; // 顺序复用的身份、计时与覆盖数值。
    constexpr std::string_view stages[]{"identity-verified", "agent-resolved", "config-published",
        "agent-load-started", "agent-module-verified", "pipe-connected", "session-ready", "hooks-installed", "ready"};
    if (!source.cooperative || !fields || (fields->size() != 11 && fields->size() != 14) ||
        !GetString(*startup, "stage", stage) ||
        std::find(std::begin(stages), std::end(stages), stage) == std::end(stages) ||
        !ReadUInt(*startup, "pid", value) || value != source.pid ||
        !GetNumber(*startup, "creationFileTime", value) || value != source.creation ||
        !GetNumber(*startup, "elapsedMs", value))
    {
        return false;
    }

    if (fields->size() == 14) {
        if (!GetNumber(*startup, "utc100ns", value)) return false;
        for (const char* key : {"qpc", "qpcFrequency"}) {
            const auto* clock = startup->find(key);
            if (!clock || (!clock->isNull() && (!GetNumber(*startup, key, value) || !value))) return false;
        }
        // 各时钟独立采得；缺频率的QPC仍保留未知标尺，不与UTC互相推导。
    }

    // session在管道核验前可未知；已有值必须仍属于段首冻结的同一来源会话。
    const auto* session = startup->find("sessionIdentity"); // 生产端在管道核验后才提供的会话ID。
    const auto* coverage = startup->find("coverageRevision"); // 未到Ready时仍为null的覆盖修订。
    if (!session || (!session->isNull() &&
        (!GetNumber(*startup, "sessionIdentity", value) || value != source.sessionIdentity)) ||
        !coverage || (!coverage->isNull() && (!GetNumber(*startup, "coverageRevision", value) || !value)))
    {
        return false;
    }
    for (const std::string_view key : {"attachmentIdentityVerified", "agentLoadAttempted",
        "agentModuleVerified", "reusedResident", "configPublished"})
    {
        const auto* field = startup->find(key); // 各事实独立保留，不按最后阶段推断缺失值。
        bool fact = false; // 仅用于确认原字段为bool，投影仍保留原值。
        if (!field || !field->tryGetBool(fact))
        {
            return false;
        }
    }
    out = *startup;
    return true;
}

// 输入终段来源及冻结身份，核对可选退出回执并保留原值；缺字段的旧归档仍可读取。
bool ReadProcessExit(const JsonValue& report, const ApiSource& source, JsonValue& out)
{
    const auto* observation = report.find("processExit"); // 只消费已核验原始终段，不查询当前PID。
    if (!observation || observation->isNull())
    {
        return true;
    }
    const auto* fields = observation->asObject(); // 与写端共享五项语义，防止残缺对象被显示成已知正常退出。
    const auto* exited = observation->find("exited"); // 原进程句柄的signaled事实，不按退出码是否非零推断。
    const auto* code = observation->find("exitCode"); // 零值与259同样允许，null表示没有读到。
    const auto* error = observation->find("queryError"); // 退出码查询的独立错误，不当作目标自己的退出状态。
    bool observedExit = false; // 当前回执中的原对象终止事实。
    std::uint64_t value = 0; // 顺序核对PID、创建代次和DWORD字段，不从字符串猜测整数。
    if (!source.cooperative || !fields || fields->size() != 5 || !exited || !exited->tryGetBool(observedExit) ||
        !ReadUInt(*observation, "pid", value) || value != source.pid ||
        !GetNumber(*observation, "creationFileTime", value) || value != source.creation || !code || !error)
    {
        return false;
    }
    if ((!code->isNull() && (!observedExit || !ReadUInt(*observation, "exitCode", value) || value > MAXDWORD)) ||
        (!error->isNull() && (!observedExit || !ReadUInt(*observation, "queryError", value) || !value || value > MAXDWORD)) ||
        (!code->isNull() && !error->isNull()))
    {
        return false; // 未退出不能有终态码，成功读码与读码失败不能同时成立。
    }
    out = *observation;
    return true;
}

// 只核对已归档的终止事实；旧档缺项保持null，不从退出码推导卸钩ACK或当前活动状态。
bool ReadTermination(const JsonValue& report, const ApiSource& source, ProjectApiCheckpoint& draft)
{
    const auto* terminal = report.find("termination"); // 与processExit同一已核验终段内的独立文档。
    if (!terminal || terminal->isNull())
    {
        return true;
    }
    const auto* fields = terminal->asObject(); // 固定十项，残缺或身份冲突均拒绝整个新回执。
    std::uint64_t value = 0; // 顺序复用的PID和创建代次数值。
    Monitor::CaptureProcess observed; // 仅承接历史bool，借用共享纯值判据，不持有或打开进程句柄。
    std::string basis; // 写端声明的结束依据，必须与归档事实一致。
    if (!fields || fields->size() != 10 ||
        !ReadUInt(*terminal, "pid", value) || value != source.pid ||
        !GetNumber(*terminal, "creationFileTime", value) || value != source.creation ||
        !GetString(*terminal, "basis", basis))
    {
        return false;
    }

    // 原始事实都必须是bool；派生字段在下一段按同一后端契约重新核对。
    const auto boolean = [&](const char* key, bool& out) {
        const auto* field = terminal->find(key); // 只借用该终段字段，不接受null冒充false。
        return field && field->tryGetBool(out);
    };
    bool inactive = false, settled = false; // 写端保存的派生确认，不能无条件信任其true值。
    if (!boolean("hooksRemoved", observed.removed) || !boolean("processExited", observed.exited) ||
        !boolean("connected", observed.connected) || !boolean("pipeDisconnected", observed.pipeDisconnected) ||
        !boolean("cleanPipeEof", observed.cleanPipeEof) || !boolean("hooksInactive", inactive) ||
        !boolean("cleanupSettled", settled))
    {
        return false;
    }

    // 新文档必须有同段退出回执，并与原来源状态一致；活目标读错不能冒充已结清。
    const auto* exit = draft.processExit.find("exited"); // ReadProcessExit已先核验其PID及创建代次。
    bool exited = false; // 原退出文档中的确认值，与终止文档逐项对账。
    if (!exit || !exit->tryGetBool(exited) || exited != observed.exited ||
        (!observed.connected && (observed.removed || observed.pipeDisconnected || observed.cleanPipeEof)) ||
        (observed.cleanPipeEof && !observed.pipeDisconnected) ||
        basis != observed.TerminationBasis() || inactive != observed.HooksInactive() ||
        settled != observed.CleanupSettled() ||
        (draft.sourceState == "pipe-eof") != observed.cleanPipeEof)
    {
        return false;
    }
    draft.termination = *terminal;
    return true;
}

// 输入可选新采集文档及已核验来源，严格核对原值类型和根强实例；旧档缺项保持未知。
bool ReadCaptureStatus(const JsonValue& status, const ApiSource& source)
{
    const auto* fields = status.asObject(); // 新格式固定字段，拒绝缺项或重复项形成的伪完整回执。
    const auto* processes = status.find("processes"); // 来源独立逐项保留，不把根进程状态代替递归来源。
    const auto* processRows = processes ? processes->asArray() : nullptr;
    const auto* code = status.find("captureCode"); // 采集码沿原int域，不解释成覆盖保证。
    const auto* handoff = status.find("handoffIncomplete"); // null表示未取得该独立回执。
    std::int64_t codeValue = 0; // 原控制器的有限退出码。
    bool flag = false; // 仅校验JSON bool，不把数字或null折成false。
    std::uint64_t number = 0; // 无损十进制计数的临时目标。
    if (!fields || fields->size() != 11 || !IsString(status, "kind", "api-capture-status-v1") ||
        !code || (code->type() != JsonType::Int && code->type() != JsonType::UInt) ||
        !code->tryGetI64(codeValue) || codeValue < 0 || codeValue > INT_MAX ||
        !handoff || (!handoff->isNull() && !handoff->tryGetBool(flag)) || !processRows)
    {
        return false;
    }
    for (const char* key : {"started", "completedInterval", "cancelled", "cleanupComplete"})
    {
        const auto* field = status.find(key); // 四个事实分别核验，结束和清退不能代替采集完整。
        if (!field || !field->tryGetBool(flag)) return false;
    }
    for (const char* key : {"bufferDropped", "invalidPackets", "captureErrorCount"})
    {
        if (!GetNumber(status, key, number)) return false;
    }
    bool rootFound = false; // 新合作终段必须能绑定其原reader，不能借其它进程的状态。
    for (const auto& process : *processRows)
    {
        const auto* row = process.asObject(); // 每个状态行沿生产serializer固定十字段。
        std::uint64_t pid = 0, creation = 0, session = 0; // 同一行的强实例和会话身份。
        const auto* resume = process.find("resumeReceiver"); // 旧十字段行兼容；缺项不补为已观察0。
        if (!row || row->size() != (resume ? 11 : 10) || !ReadUInt(process, "pid", pid) || !pid || pid > MAXDWORD ||
            !GetNumber(process, "creationFileTime", creation) || !creation ||
            !GetNumber(process, "sessionIdentity", session) ||
            !GetNumber(process, "agentReportedDrops", number) ||
            !ReadUInt(process, "pipeError", number) || number > MAXDWORD)
        {
            return false;
        }
        if (resume) {
            const auto* entries = resume->asArray();
            if (!entries || entries->size() != 2) return false;
            for (std::size_t i = 0; i < entries->size(); ++i) {
                const auto& entry = (*entries)[i];
                const auto* members = entry.asObject();
                std::uint64_t received = 0, delivered = 0, filtered = 0;
                if (!members || members->size() != 4 || !IsString(entry, "api", i ? "NtResumeThread" : "ResumeThread") ||
                    !GetNumber(entry, "received", received) || !GetNumber(entry, "verifiedCallbackReturned", delivered) ||
                    !GetNumber(entry, "preFiltered", filtered) || delivered > received || filtered > received) return false;
            }
        }
        for (const char* key : {"installed", "installFailed", "partialHooks", "coverageComplete", "coverageStale"})
        {
            const auto* field = process.find(key); // 部分Hook是真实独立事实，不因code0而抹除。
            if (!field || !field->tryGetBool(flag)) return false;
        }
        if (pid == source.pid && creation == source.creation)
        {
            if (rootFound || session != source.sessionIdentity) return false;
            rootFound = true;
        }
    }
    return rootFound;
}

// 耗时只说明原同步边界占用，不授权事件关联、范围或新的目的任务。旧档无该项保持null。
bool ReadWorkerTiming(const JsonValue& timing)
{
    const auto* fields = timing.asObject();
    const auto* intervals = timing.find("intervals");
    const auto* rows = intervals ? intervals->asArray() : nullptr;
    constexpr const char* stages[]{"control-poll", "coverage-archive", "scope-publication", "stack-symbols",
        "pipe-dispatch", "api-archive", "resident-poll", "api-derived", "resident-pending-commit",
        "resident-memory-borrow", "resident-image-capture", "resident-capture-service", "resident-description",
        "api-derived-files", "api-derived-candidates", "api-derived-rules", "api-derived-notify"};
    if (!fields || fields->size() != 3 || !IsString(timing, "kind", "api-capture-worker-timing-v1") ||
        !IsString(timing, "measurement", "inclusive-monotonic-elapsed-ms; FILETIME-only-correlates-longest-call") ||
        !rows || (rows->size() != 8 && rows->size() != 13 && rows->size() != std::size(stages))) return false; // 原八/十三项终档继续可读。
    for (std::size_t i = 0; i < rows->size(); ++i) {
        const auto& row = (*rows)[i];
        const auto* members = row.asObject();
        std::uint64_t calls = 0, total = 0, maximum = 0, begin = 0, end = 0;
        if (!members || members->size() != 6 || !IsString(row, "stage", stages[i]) ||
            !GetNumber(row, "calls", calls) || !GetNumber(row, "totalMs", total) ||
            !GetNumber(row, "maxMs", maximum) || maximum > total) return false;
        if (!calls) {
            if (total || maximum || !IsNull(row, "maxBegin100ns") || !IsNull(row, "maxEnd100ns")) return false;
        } else if (!GetNumber(row, "maxBegin100ns", begin) || !begin ||
            !GetNumber(row, "maxEnd100ns", end) || !end) return false;
        // FILETIME可能随系统时钟校准回退；耗时使用单调时钟，不以墙钟先后认证该回调。
    }
    return true;
}

// 核对终段的源计数和身份，保留本端截止状态供读端展示。
bool ReadEnd(const JsonValue& end, const ApiSource& source, ProjectApiCheckpoint& draft)
{
    const auto* report = end.find("source"); // 跟随结束时归档的来源回执。
    std::uint64_t value = 0; // 逐项读取回执中的身份和计数。
    if (source.cooperative) {
        // EOF 表示端点已排空，录制仍可能存在 Agent 丢失或无效包。
        const bool valid = report && IsString(*report, "kind", "cooperative-pipe") &&
            ReadUInt(*report, "readerPid", value) && value == source.pid &&
            GetNumber(*report, "readerCreation100ns", value) && value == source.creation &&
            GetNumber(*report, "sessionIdentity", value) && value == source.sessionIdentity &&
            GetNumber(*report, "validatedRows", value) && value == draft.lastSourceSequence &&
            GetNumber(*report, "agentReportedDrops", value) && GetNumber(*report, "invalidPackets", value) &&
            GetString(*report, "state", draft.sourceState) &&
            (draft.sourceState == "pipe-eof" || draft.sourceState == "unconfirmed-end") &&
            GetString(end, "stopReason", draft.stopReason) && IsText(draft.stopReason, 64) &&
            ReadStartup(end, source, draft.startup) && ReadProcessExit(*report, source, draft.processExit) &&
            ReadTermination(*report, source, draft);
        if (!valid) return false;
        const auto* status = end.find("captureStatus"); // 只接收本次终档实际存在的状态，旧档不补造。
        if (status && !ReadCaptureStatus(*status, source)) return false;
        const auto* workerTiming = end.find("workerTiming");
        if (workerTiming && !ReadWorkerTiming(*workerTiming)) return false;
        const auto* resumeScope = end.find("resumeRootAdmission");
        if (resumeScope) {
            const auto* counts = resumeScope->asObject();
            if (!counts || counts->size() != 2) return false;
            for (const char* api : {"ResumeThread", "NtResumeThread"}) {
                const auto* entry = resumeScope->find(api);
                const auto* fields = entry ? entry->asObject() : nullptr;
                if (!fields || fields->size() != 2 || !GetNumber(*entry, "scopeRejected", value) ||
                    !GetNumber(*entry, "preFiltered", value)) return false;
            }
        }
        const auto* handoff = end.find("transferHandoff"); // 原始历史回执保留具体失败计数及首错。
        draft.captureIntegrity = JsonValue::makeObject({
            {"sourceCoverage", JsonValue::makeString("unknown")},
            {"captureStatus", status ? *status : JsonValue::makeNull()},
            {"workerTiming", workerTiming ? *workerTiming : JsonValue::makeNull()},
            {"resumeRootAdmission", resumeScope ? *resumeScope : JsonValue::makeNull()},
            {"source", *report},
            {"transferHandoff", handoff ? *handoff : JsonValue::makeNull()},
            {"imageIntegrityIndex", end.find("imageIntegrityIndex") ? *end.find("imageIntegrityIndex") : JsonValue::makeNull()},
            {"imageFollow", end.find("imageFollow") ? *end.find("imageFollow") : JsonValue::makeNull()},
            {"imageIntegrityExitCode", end.find("imageIntegrityExitCode") ?
                *end.find("imageIntegrityExitCode") : JsonValue::makeNull()}
        });
        return true;
    }
    if (!report || !IsString(*report, "kind", "passive-api-archive") || !IsString(*report, "identity", kIdentity) ||
        !IsString(*report, "coverage", "unknown") || !IsNull(*report, "writerReceipt") ||
        !ReadUInt(*report, "readerPid", value) || value != source.pid ||
        !GetNumber(*report, "readerCreation100ns", value) || value != source.creation ||
        !GetNumber(*report, "sessionIdentity", value) || value != source.sessionIdentity ||
        !GetNumber(*report, "validatedRows", value) || value != draft.lastSourceSequence ||
        !GetString(end, "stopReason", draft.stopReason) || !IsText(draft.stopReason, 64) ||
        !GetString(*report, "state", draft.sourceState) || !IsText(draft.sourceState, 32)) {
        return false;
    }
    constexpr std::string_view states[]{"unopened", "reading", "at-tail", "partial-line", "sealed", "unconfirmed-end",
        "truncated-tail", "writer-failed", "receipt-mismatch", "source-changed", "identity-mismatch", "invalid-record",
        "read-failed", "cutoff", "unknown"}; // 与 CLI 跟随报告的来源状态枚举一致。
    const auto* reached = report->find("cutoffReached"); // 来源回执中的截止状态。
    std::uint64_t partial = 0; // 截止位置可能落在半行中间。
    if (std::find(std::begin(states), std::end(states), draft.sourceState) == std::end(states) ||
        !reached || !reached->tryGetBool(draft.sourceCutoffReached) ||
        draft.sourceCutoffReached != (draft.sourceState == "cutoff") || !GetNumber(*report, "partialLineBytes", partial)) {
        return false;
    }
    draft.partialLineBytes = partial;
    return true;
}

// 扫描限界前缀并读回散列。写端传入预期字节，读端可以同时暂存投影。
ProjectResult VerifyRaw(const ProjectDocument& project, const SampleRecord& sample, const ProjectApiCheckpoint* previous,
    std::span<const Archive::RawEvidenceInput> expected, const Archive::SegmentBodyVisitor& visitor,
    ProjectApiCheckpoint& draft, const std::function<bool(const JsonValue&)>& onPlan = {})
{
    if (draft.rawEnd.byteOffset <= Archive::kSegmentHeaderBytes || !draft.rawEnd.blockOrdinal || !draft.rawEnd.lastSequence)
        return Failure(ProjectError::Corrupt, "apiCheckpointRawRange");
    const auto previousRaw = previous ? previous->rawEnd.lastSequence : 0;
    draft.previousSourceSequence = previous ? previous->lastSourceSequence : 0;
    draft.lastSourceSequence = draft.previousSourceSequence;
    draft.planRawSequence = previousRaw + 1;
    ApiSource source;
    std::size_t count = 0;
    bool seenPlan = false;
    const char* rejection = nullptr;
    const auto reject = [&](const char* detail) { rejection = detail; return false; };
    Archive::RawJsonDocumentReader documentReader;
    const auto document = [&](const JsonValue& doc, std::string digest, std::string_view legacy) {
        if (!seenPlan) {
            if (!ReadPlan(doc, *project.Info(), sample, source, draft.lane) ||
                (previous && digest != previous->planSha256)) return reject("apiCheckpointRawPlanIdentity");
            if (const auto* mixed = doc.find("mixedEtw"); mixed && (!mixed->tryGetBool(draft.mixedEtw) || !draft.mixedEtw))
                return reject("apiCheckpointRawPlanMixedEtw");
            if (const auto* preset = doc.find("rulePresetSet"); preset &&
                (!preset->tryGetString(draft.rulePresetSet) || draft.rulePresetSet.empty() || draft.rulePresetSet.find_first_not_of(
                "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._") != std::string::npos))
                return reject("apiCheckpointRawPlanRulePreset");
            if (const auto* hash = doc.find("ruleSourceSha256"); hash &&
                (!hash->tryGetString(draft.ruleSourceSha256) || !IsHash(draft.ruleSourceSha256)))
                return reject("apiCheckpointRawPlanRuleSource");
            if (source.cooperative) draft.source = Evidence::ApiMonitorArchiveSource::CooperativePipe;
            draft.planDocument = previous ? previous->planDocument : doc; draft.planSha256 = std::move(digest); draft.planJson = legacy;
            draft.samplingEnvironment = source.environment;
            draft.processImage = Evidence::ReadRecordedProcessImage(doc, static_cast<std::uint32_t>(source.pid), source.creation);
            seenPlan = true;
            return !onPlan || onPlan(draft.planDocument) || reject("apiCheckpointRawPlanVisitor");
        }
        if (!IsString(doc, "kind", kApiFollowEndKind) || !ReadEnd(doc, source, draft))
            return reject("apiCheckpointRawTerminal");
        draft.terminalDocument = doc; draft.finalSegment = true; return true;
    };
    Archive::RawEvidenceScanResult scan;
    const ProjectRawEvidenceRead request{project.Info()->projectId, sample.info.sampleId, draft.ordinal,
        draft.rawEnd.byteOffset, previousRaw,
        [&](const auto& identity, const auto& block, const auto& records) {
            for (const auto& record : records) {
                const auto& raw = std::get<Archive::RawRecordV1>(record.body);
                const auto doc = Evidence::ParseJson(raw.metadataJson);
                if (!doc.ok()) return reject("apiCheckpointRawMetadataJson");
                if (draft.finalSegment) return reject("apiCheckpointRawRecordAfterTerminal");
                if (IsString(doc.value, "kind", kApiFollowDocumentPartKind)) {
                    Archive::RawJsonDocumentPart part;
                    if (!Archive::DecodeRawJsonDocumentPart(raw, part)) return reject("apiCheckpointRawDocumentPart");
                    if (!expected.empty()) {
                        if (count >= expected.size() || !expected[count].inlineRawData.empty())
                            return reject("apiCheckpointRawExpectedDocument");
                        if (!expected[count].metadataDocument && (part.byteOffset > expected[count].metadataJson.size() ||
                            raw.inlineRawData != expected[count].metadataJson.substr(static_cast<std::size_t>(part.byteOffset), raw.inlineRawData.size())))
                            return reject("apiCheckpointRawExpectedDocumentBytes");
                    }
                    std::optional<Archive::RawJsonDocument> complete;
                    if (!documentReader.Accept(raw, identity.ordinal, record.recordSequence, record.recordOffset, complete))
                        return reject("apiCheckpointRawDocumentAssembly");
                    if (complete) {
                        if (!expected.empty() && complete->sha256 != InputHash(expected[count]))
                            return reject("apiCheckpointRawExpectedDocumentHash");
                        if (!document(complete->value, complete->sha256, {})) return false;
                        ++count;
                    }
                } else {
                    if (documentReader.Active()) return reject("apiCheckpointRawDocumentInterrupted");
                    if (!expected.empty() && (count >= expected.size() || expected[count].metadataDocument ||
                        raw.metadataJson != expected[count].metadataJson || raw.inlineRawData != expected[count].inlineRawData))
                        return reject("apiCheckpointRawExpectedRecord");
                    ++count;
                    if (!seenPlan || IsString(doc.value, "kind", kApiFollowEndKind)) {
                        if (raw.inlineRawBytes) return reject("apiCheckpointRawLegacyDocumentBytes");
                        if (!document(doc.value, Archive::RawJsonBytesSha256(raw.metadataJson), !seenPlan ? raw.metadataJson : std::string_view{})) return false;
                    } else {
                        if (draft.lastSourceSequence == UINT64_MAX) return reject("apiCheckpointRawSourceSequenceOverflow");
                        if (!ReadPacket(doc.value, raw.inlineRawData, source, draft.lastSourceSequence, rejection)) return false;
                        ++draft.lastSourceSequence; draft.packetRawSequences.push_back(record.recordSequence);
                    }
                }
            }
            return !visitor || visitor(identity, block, records) || reject("apiCheckpointRawVisitor");
        }, {}, draft.lane};
    const auto result = project.ReadRawEvidenceSegment(request, scan, &draft.rawSha256);
    if (result.error == ProjectError::NotFound) return Failure(ProjectError::Corrupt, "apiCheckpointRawMissing");
    if (!result) return result;
    if (rejection) return Failure(ProjectError::Corrupt, rejection); // ProjectResult借用静态标识，不借临时字符串。
    if (documentReader.Active()) return Failure(ProjectError::Corrupt, "apiCheckpointRawDocumentIncomplete");
    if (!seenPlan) return Failure(ProjectError::Corrupt, "apiCheckpointRawPlanMissing");
    if (!scan.VerifiedBoundary(draft.rawEnd)) return Failure(ProjectError::Corrupt, "apiCheckpointRawBoundary");
    if (draft.rawSha256.empty()) return Failure(ProjectError::Corrupt, "apiCheckpointRawHashMissing");
    if (draft.lane == ProjectEvidenceLane::ApiCoverage && scan.segment.framing.fileBytes != draft.rawEnd.byteOffset)
        return Failure(ProjectError::Corrupt, "apiCheckpointRawCoverageTail");
    if (!expected.empty() && count != expected.size()) return Failure(ProjectError::Corrupt, "apiCheckpointRawExpectedCount");
    if (!draft.finalSegment && draft.previousSourceSequence == draft.lastSourceSequence)
        return Failure(ProjectError::Corrupt, "apiCheckpointRawSourceSequenceUnchanged");
    draft.rawFileBytes = scan.segment.framing.fileBytes;
    return {};
}

// 读取一个已命名标记，缺失时保留 NotFound 让上层报告中断水位。
ProjectResult ReadMarker(const Directory& root, std::string_view sampleId, std::uint64_t ordinal, JsonValue& marker,
    ProjectEvidenceLane lane = ProjectEvidenceLane::Primary)
{
    const std::wstring_view directory = lane == ProjectEvidenceLane::ApiCoverage ? L"coverage-checkpoints" : L"checkpoints";
    return Read(root, {L"samples", WideAscii(sampleId), directory}, MarkerName(ordinal), {}, marker);
}

} // namespace

std::string ApiArchiveDocumentSha256(const JsonValue& document) {
    return InputHash(Archive::RawEvidenceInput{{}, {}, &document});
}

// 普通调用由源端包类型及实际 API 身份决定，过滤 Agent 自身的控制流。
bool IsCooperativeApiCall(const Monitor::ApiMonitorEventPacket& packet) noexcept
{
    const auto module = Evidence::ApiMonitorPacketText(packet.moduleName); // 固定长度字段的模块视图。
    return packet.eventKind == static_cast<std::uint32_t>(Monitor::EventKind::ApiCall) &&
        packet.category != static_cast<std::uint32_t>(Monitor::EventCategory::Internal) &&
        !module.empty() && module != L"Agent" && !Evidence::ApiMonitorPacketText(packet.apiName).empty();
}

bool IsCooperativeAgentDiagnostic(const Monitor::ApiMonitorEventPacket& packet) noexcept
{
    return packet.size == sizeof(packet) && packet.version == Monitor::kProtocolVersion &&
        packet.eventKind == static_cast<std::uint32_t>(Monitor::EventKind::ApiCall) &&
        packet.resultKind == static_cast<std::uint32_t>(Monitor::EventResultKind::StatusCode) &&
        packet.category == static_cast<std::uint32_t>(Monitor::EventCategory::Internal) &&
        Evidence::ApiMonitorPacketText(packet.moduleName) == L"Agent" &&
        !Evidence::ApiMonitorPacketText(packet.apiName).empty() &&
        !Evidence::DeclaresApiResumeProducerState(packet); // ARPS1仍须通过自己的完整结构核验。
}

ProjectResult ProbeApiFollowArchive(const ProjectDocument& project, std::string_view sampleId, ApiFollowArchiveKind& out)
{
    out = ApiFollowArchiveKind::Other;
    const auto* root = ProjectApiCheckpointAccess::Root(project); // 由当前项目固定的安全根目录。
    if (!root || !IsUuid(sampleId)) {
        return Failure(root ? ProjectError::InvalidArgument : ProjectError::NotOpen, "apiCheckpointSample");
    }
    JsonValue marker; // 只检查已命名的第一代类型，不产生提交水位。
    const auto first = ReadMarker(*root, sampleId, 1, marker); // ETW 标记由现有入口完整核对。
    if (first && IsString(marker, "kind", kMarkerKind)) {
        out = ApiFollowArchiveKind::Checkpointed;
        return {};
    }
    // 旧档与首标记缺失的新档，只检查首个完整块。错误类型的标记不能让跟随档降级。
    Archive::RawEvidenceScanResult ignored; // 探测有意在首个回调返回后停止。
    const ProjectRawEvidenceRead input{project.Info()->projectId, sampleId, 1, {}, 0,
        [&](const auto&, const auto&, const auto& records) {
            if (!records.empty()) {
                const auto& raw = std::get<Archive::RawRecordV1>(records.front().body); // 已验证封装的首条正文。
                const auto doc = Evidence::ParseJson(raw.metadataJson); // 仅读版本字段以区分两类无标记档。
                Archive::RawJsonDocumentPart part;
                const bool apiPart = Archive::DecodeRawJsonDocumentPart(raw, part) && part.documentKind == kApiFollowPlanKind && part.byteOffset == 0;
                if (doc.ok() && (IsString(doc.value, "kind", kApiFollowPlanKind) || apiPart)) {
                    out = first.error != ProjectError::NotFound || doc.value.find(kApiFollowCheckpointField) || apiPart
                        ? ApiFollowArchiveKind::Checkpointed : ApiFollowArchiveKind::Legacy;
                }
            }
            return false;
        }, {}};
    const auto scan = project.ReadRawEvidenceSegment(input, ignored); // 各格式的严格验证由各自入口处理。
    if (out != ApiFollowArchiveKind::Other) {
        return {};
    }
    if (!first && first.error != ProjectError::NotFound) {
        return first;
    }
    if (scan.error == ProjectError::NotFound ||
        (scan.error == ProjectError::IoError && scan.nativeError == ERROR_SHARING_VIOLATION)) {
        return {};
    }
    return scan;
}

ProjectResult PublishApiCheckpoint(ProjectDocument& project, std::string_view sampleId, std::uint64_t ordinal,
    const Archive::RawEvidenceReceipt& receipt, std::span<const Archive::RawEvidenceInput> expected,
    const ProjectApiCheckpoint* previous, ProjectApiCheckpoint& out, ProjectEvidenceLane lane)
{
    const auto* root = ProjectApiCheckpointAccess::Root(project); // 只在当前写项目的目录链内发布。
    if (!root) {
        return Failure(ProjectError::NotOpen, "apiCheckpointProject");
    }
    if (project.Info()->access != ProjectAccess::ReadWrite) {
        return Failure(ProjectError::ReadOnly, "apiCheckpointProject");
    }
    if (!NextSegment(sampleId, ordinal, previous, lane) || !receipt.flushed || expected.empty() ||
        receipt.result.status != Archive::SegmentWriteStatus::Ok) {
        return Failure(ProjectError::InvalidArgument, "apiCheckpointReceipt");
    }
    SampleRecord sample; // 从当前项目冻结的采样目录绑定描述散列。
    if (const auto result = ReadBoundSample(project, sampleId, sample); !result) {
        return result;
    }
    ProjectApiCheckpoint draft; // 发布成功前保持调用方的上一段水位。
    draft.lane = lane;
    draft.sampleId = sample.info.sampleId;
    draft.ordinal = ordinal;
    draft.rawEnd = *receipt.flushed;
    if (const auto result = VerifyRaw(project, sample, previous, expected, {}, draft); !result) {
        return result;
    }

    const auto sampleDir = WideAscii(sample.info.sampleId); // 仅使用已登记采样的安全目录名。
    const auto dirs = {std::wstring_view(L"samples"), std::wstring_view(sampleDir),
        lane == ProjectEvidenceLane::ApiCoverage ? std::wstring_view(L"coverage-checkpoints") : std::wstring_view(L"checkpoints")};
    Directory markers; // 固定标记目录，必要时由当前写租约创建。
    auto status = OpenDirectory(*root, dirs, markers);
    if (status.error == ProjectError::NotFound) {
        status = OpenDirectory(*root, dirs, markers, true);
    }
    if (!status) {
        return status;
    }
    const auto raw = Object({{"block", Number(draft.rawEnd.blockOrdinal)}, {"endOffset", Number(draft.rawEnd.byteOffset)},
        {"lastSequence", Number(draft.rawEnd.lastSequence)}, {"sha256", Text(draft.rawSha256)}}); // 完整块及原字节摘要。
    const auto marker = Object({{"kind", Text(kMarkerKind)}, {"generation", Number(ordinal)},
        {"projectId", Text(project.Info()->projectId)}, {"sampleId", Text(sample.info.sampleId)},
        {"descriptionHash", Text(sample.info.descriptionHash)}, {"raw", raw},
        {"previousRawSha256", previous ? Text(previous->rawSha256) : JsonValue::makeNull()},
        {"planRawSequence", Number(draft.planRawSequence)}, {"previousSourceSequence", Number(draft.previousSourceSequence)},
        {"lastSourceSequence", Number(draft.lastSourceSequence)}, {"finalSegment", JsonValue::makeBool(draft.finalSegment)}});
    if (const auto result = Publish(*root, dirs, MarkerName(ordinal), marker, false); !result) {
        return result;
    }
    out = std::move(draft);
    return {};
}

// 用上一段的真实端点续写。只有检查点发布成功才推进两个输出参数。
ProjectResult CommitApiCheckpoint(ProjectDocument& project, std::string_view sampleId,
    std::span<const Archive::RawEvidenceInput> records, ProjectApiCheckpoint& checkpoint,
    Archive::RawEvidenceReceipt& receipt)
{
    const auto* info = project.Info(); // 当前项目写租约提供的身份。
    const auto ordinal = checkpoint.ordinal + 1; // 下一个可发布段号。
    if (!info || !ordinal || records.empty() || checkpoint.finalSegment) {
        return Failure(ProjectError::InvalidArgument, "apiArchiveCommit");
    }
    Archive::RawEvidenceReceipt written; // 未通过核验前，只在当前调用中使用。
    const auto status = project.WriteRawEvidenceSegment({info->projectId, sampleId, ordinal,
        checkpoint.rawEnd.lastSequence, [records](Archive::RawEvidenceArchive& writer) -> ProjectResult {
            const auto append = [&](std::span<const Archive::RawEvidenceInput> inputs) -> ProjectResult {
                const auto appended = writer.Append(inputs);
            if (appended.result.status == Archive::SegmentWriteStatus::Ok) {
                return {};
            }
            // 编码拒绝没有Win32错误；保留实际原因，不能统一伪装为I/O失败/error0。
            if (appended.inputIssue == Archive::BodyIssue::Length ||
                appended.result.error.issue == Archive::SegmentIssue::BlockLength) {
                return Failure(ProjectError::LimitExceeded, "apiArchiveBlockLength");
            }
            if (appended.inputIssue == Archive::BodyIssue::JsonBudget) {
                return Failure(ProjectError::LimitExceeded, "apiArchiveJsonBudget");
            }
            if (appended.inputIssue == Archive::BodyIssue::Json) {
                return Failure(ProjectError::InvalidArgument, "apiArchiveJsonEncoding");
            }
            if (appended.result.status == Archive::SegmentWriteStatus::InvalidInput) {
                return Failure(ProjectError::InvalidArgument, "apiArchiveRecordEncoding");
            }
            return Failure(ProjectError::IoError, "apiArchiveRawWrite", appended.result.error.win32Error);
            };
            for (std::size_t index = 0; index < records.size();) {
                const auto& input = records[index];
                constexpr auto bodyBytes = Archive::kMaxDecodedBlockBytes - Archive::kRecordHeaderBytes - Archive::kRawRecordV1PrefixBytes;
                if (input.metadataDocument || input.metadataJson.size() > bodyBytes) {
                    if (!input.inlineRawData.empty()) return Failure(ProjectError::InvalidArgument, "apiDocumentInline");
                    const auto appended = input.metadataDocument ? Archive::AppendRawJsonDocument(writer, *input.metadataDocument) :
                        Archive::AppendRawJsonDocumentBytes(writer, input.metadataJson);
                    if (appended.result.status != Archive::SegmentWriteStatus::Ok)
                        return Failure(ProjectError::IoError, "apiDocumentWrite", appended.result.error.win32Error);
                    ++index;
                } else {
                    const auto first = index++;
                    while (index < records.size() && !records[index].metadataDocument && records[index].metadataJson.size() <= bodyBytes) ++index;
                    if (const auto result = append(records.subspan(first, index - first)); !result) return result;
                }
            }
            return {};
        }, checkpoint.lane}, written);
    if (!status) {
        return status;
    }
    // 每个标记绑定写端字节、上一段散列和本段真实读回结果。
    const auto published = PublishApiCheckpoint(project, sampleId, ordinal, written, records,
        checkpoint.ordinal ? &checkpoint : nullptr, checkpoint, checkpoint.lane);
    if (published) {
        receipt = std::move(written);
    }
    return published;
}

ProjectResult ReadApiCheckpoint(const ProjectDocument& project, std::string_view sampleId, std::uint64_t ordinal,
    const ProjectApiCheckpoint* previous, ProjectApiCheckpoint& out, const Archive::SegmentBodyVisitor& visitor,
    ProjectEvidenceLane lane, const std::function<bool(const JsonValue&)>& onPlan)
{
    const auto* root = ProjectApiCheckpointAccess::Root(project); // 当前只读快照固定的目录句柄。
    if (!root) {
        return Failure(ProjectError::NotOpen, "apiCheckpointProject");
    }
    if (!NextSegment(sampleId, ordinal, previous, lane)) {
        return Failure(ProjectError::Corrupt, "apiCheckpointChain");
    }
    SampleRecord sample; // 复核同一个已登记的冻结描述和配置。
    if (const auto result = ReadBoundSample(project, sampleId, sample); !result) {
        return result;
    }
    JsonValue marker; // 只认精确编号的已发布文件。
    if (const auto result = ReadMarker(*root, sample.info.sampleId, ordinal, marker, lane); !result) {
        return result;
    }

    ProjectApiCheckpoint draft; // 与前次水位分开核对，失败时仍可使用前次结果。
    draft.lane = lane;
    draft.sampleId = sample.info.sampleId;
    draft.ordinal = ordinal;
    const auto* raw = marker.find("raw"); // 已提交 raw 依赖的端点和摘要。
    const auto* terminal = marker.find("finalSegment"); // 当前标记是否发布本端终段。
    std::uint64_t generation = 0; // 只接受与请求段号一致的代次。
    std::uint64_t planSequence = 0; // 标记声明的首条 Stored 序号。
    std::uint64_t previousSource = 0; // 标记声明的段前已交付源行序号。
    std::uint64_t lastSource = 0; // 标记声明的累计包数。
    std::string hash; // 标记中预期的前缀摘要。
    bool final = false; // 从标记解析的终段标记。
    const bool chained = previous ? IsString(marker, "previousRawSha256", previous->rawSha256)
                                  : IsNull(marker, "previousRawSha256"); // 绑定上一段实际验证的原始字节。
    if (!chained || !Fields(marker, {"kind", "generation", "projectId", "sampleId", "descriptionHash", "raw",
            "previousRawSha256", "planRawSequence", "previousSourceSequence", "lastSourceSequence", "finalSegment"}) ||
        !IsString(marker, "kind", kMarkerKind) || !GetNumber(marker, "generation", generation) || generation != ordinal ||
        !IsString(marker, "projectId", project.Info()->projectId) || !IsString(marker, "sampleId", sample.info.sampleId) ||
        !IsString(marker, "descriptionHash", sample.info.descriptionHash) ||
        !raw || !Fields(*raw, {"block", "endOffset", "lastSequence", "sha256"}) ||
        !GetNumber(*raw, "block", draft.rawEnd.blockOrdinal) || !GetNumber(*raw, "endOffset", draft.rawEnd.byteOffset) ||
        !GetNumber(*raw, "lastSequence", draft.rawEnd.lastSequence) || !GetHash(*raw, "sha256", hash) ||
        !GetNumber(marker, "planRawSequence", planSequence) || !GetNumber(marker, "previousSourceSequence", previousSource) ||
        !GetNumber(marker, "lastSourceSequence", lastSource) || !terminal || !terminal->tryGetBool(final)) {
        return Failure(ProjectError::Corrupt, "apiCheckpointDocument");
    }
    if (const auto result = VerifyRaw(project, sample, previous, {}, visitor, draft, onPlan); !result) {
        // 标记已存在：缺少其声明的 raw 文件属于断链，不能按等待发布处理。
        if (result.error == ProjectError::NotFound) {
            return Failure(ProjectError::Corrupt, "apiCheckpointRawMissing");
        }
        return result;
    }
    if (draft.rawSha256 != hash || draft.planRawSequence != planSequence || draft.previousSourceSequence != previousSource ||
        draft.lastSourceSequence != lastSource || draft.finalSegment != final) {
        return Failure(ProjectError::Corrupt, "apiCheckpointMismatch");
    }
    out = std::move(draft);
    return {};
}

std::optional<Evidence::ArchivedApiMonitorClue> ReadCommittedApiPacket(const Archive::RawRecordV1& raw)
{
    const auto doc = Evidence::ParseJson(raw.metadataJson); // 本条已核验 raw 的元数据。
    Evidence::ArchivedApiMonitorClue row; // 从已验证包独立复制的桌面线索投影。
    if (!doc.ok() || !IsString(doc.value, "kind", kApiFollowPacketKind) || raw.inlineRawData.size() != sizeof(row.packet) ||
        !GetNumber(doc.value, "sourceSequence", row.sourceSequence) || !row.sourceSequence ||
        !GetNumber(doc.value, "readerCreation100ns", row.readerCreation) || !row.readerCreation) {
        return std::nullopt;
    }
    std::memcpy(&row.packet, raw.inlineRawData.data(), sizeof(row.packet));
    if (Evidence::DeclaresApiThreadSuspend(row.packet) && !Evidence::ReadApiThreadSuspendFields(row.packet))
        return std::nullopt;
    if (Evidence::DeclaresApiContextRead(row.packet) && !Evidence::ReadApiContextReadFields(row.packet))
        return std::nullopt;
    if (Evidence::DeclaresApiMemoryRead(row.packet) && !Evidence::ReadApiMemoryReadFields(row.packet))
        return std::nullopt;
    if (Evidence::DeclaresApiMemoryLifecycle(row.packet) && !Evidence::ReadApiMemoryLifecycleFields(row.packet))
        return std::nullopt;
    row.processImage = Evidence::ReadRecordedProcessImage(doc.value, row.packet.pid, row.readerCreation);
    row.targetProcessImage = Evidence::ReadApiCreatedProcessImage(doc.value, row.packet);
    row.stackNames = Evidence::ReadApiStackNames(doc.value, row.packet, row.readerCreation);
    if (const auto* receipt = doc.value.find("mappingLifecycleReceipt")) row.mappingLifecycleReceipt = *receipt;
    row.clue = Evidence::ClassifyApiMonitorClue(row.packet);
    return row;
}

std::optional<Evidence::ArchivedApiMonitorClue> ReadCommittedApiClue(const Archive::RawRecordV1& raw)
{
    auto row = ReadCommittedApiPacket(raw);
    return row && row->clue ? std::move(row) : std::nullopt;
}

std::optional<Evidence::CapturedProcessImage> ReadCommittedApiProcessImage(
    const Evidence::JsonValue& plan, const Evidence::ArchivedApiMonitorClue& clue)
{
    if (clue.processImage)
    {
        return clue.processImage;
    }
    // 根计划的资料也自带强身份；子来源或PID复用无法借用根进程名称。
    return Evidence::ReadRecordedProcessImage(plan, clue.packet.pid, clue.readerCreation);
}

} // namespace Ksword::BehaviorAnalysis
