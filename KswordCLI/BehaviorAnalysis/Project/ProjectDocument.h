#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace ks::cli::behavior_analysis::archive {
enum class StreamKind : std::uint32_t;
struct SegmentInspection;
struct RawEvidenceReceipt;
struct RawEvidenceScanResult;
struct RawEvidenceBoundary;
struct EtwCoverageV1;
}

namespace Ksword::BehaviorAnalysis {

namespace ProjectStorage { struct Directory; }
struct ProjectRawEvidenceWrite;
struct ProjectRawEvidenceRead;
class ProjectRawContinuation;
struct ProjectEtwCheckpoint;
struct ProjectEtwReadOptions;
struct ProjectEtwAppend;
enum class ProjectEvidenceLane { Primary, MixedEtw, MemorySnapshots, NativeExecution, NetworkTraffic, FileArtifacts,
    ApiCoverage, CallbackProcessCreate, CallbackThreadNotify, CallbackObjectHandle }; // 各类原生来源保留独立原档坐标，不冒API调用。

// 该能力只承载离线项目、调查说明与未采集的独立配置快照。
inline constexpr char kOfflineProjectFeature[] = "cli-offline-project-v1";
inline constexpr char kBreakpointDefinitionsFeature[] = "project-breakpoint-definitions-v1";
inline constexpr char kBreakpointDefinitionsKey[] = "breakpointDefinitions"; // 项目配置和冻结快照共用的字段名。
inline constexpr std::size_t kProjectBreakpointLimit = 64;
inline constexpr std::uint64_t kProjectCatalogPageSize = 256;
inline constexpr std::uint64_t kProjectSampleLimit = 4096;

enum class ProjectError {
    None, InvalidArgument, AlreadyOpen, NotOpen, NotFound, AlreadyExists,
    ReadOnly, WriterBusy, StaleRevision, Unsupported, RecoveryRequired, UnsafePath,
    Corrupt, LimitExceeded, IoError
};

struct ProjectResult {
    ProjectError error = ProjectError::None;
    std::uint32_t nativeError = 0;
    const char* detail = "";

    explicit operator bool() const noexcept { return error == ProjectError::None; }
};

const char* ProjectErrorName(ProjectError error) noexcept;

enum class ProjectAccess { ReadOnly, ReadWrite };

// 模块文件标签及可选的精确映像散列，均为离线输入值。
struct BreakpointModule {
    std::string name;
    std::optional<std::string> imageSha256;
    bool operator==(const BreakpointModule&) const = default;
};

// RSDS 标识与 age 一起标记符号所属 PDB。
struct BreakpointPdb {
    std::string guid;
    std::uint32_t age = 0;
    bool operator==(const BreakpointPdb&) const = default;
};

// 模块相对位置以 32 位 RVA 保存。
struct BreakpointRva {
    std::uint32_t rva = 0;
    bool operator==(const BreakpointRva&) const = default;
};

// 精确符号文本及可选 PDB 标识。
struct BreakpointSymbol {
    std::string symbol;
    std::optional<BreakpointPdb> pdb;
    bool operator==(const BreakpointSymbol&) const = default;
};

// 可选定义条件使用明确的v3文本；缺省保持旧无条件定义的字节与语义。
// 存储只保留原UTF-8，激活时由原停点目录准备，不能把离线表达式当已绑定条件。
struct BreakpointCondition {
    std::string source; // 非空UTF-8谓词原文，最多8192字节；版本由持久对象的expressionProfile固定为v3。
    bool operator==(const BreakpointCondition&) const = default;
};

// 草稿新项以空 ID 和修订 0 提交，已保存项携带当前稳定 ID 和逐项修订。
struct BreakpointDefinition {
    std::string breakpointDefinitionId;
    std::uint64_t definitionRevision = 0;
    bool enabled = true;
    BreakpointModule module;
    std::variant<BreakpointRva, BreakpointSymbol> location;
    std::optional<BreakpointCondition> condition; // 随项目修订及sample冻结；无条件时不序列化新增字段。
    bool operator==(const BreakpointDefinition&) const = default;
};

struct RevisionSettings {
    std::string title;
    std::string notes;
    // 缺省表示旧配置形状，空集合表示扩展配置中已明确清空。
    std::optional<std::vector<BreakpointDefinition>> breakpointDefinitions = std::nullopt;
    bool operator==(const RevisionSettings&) const = default;
};

struct ProjectInfo {
    std::string projectId;
    std::uint64_t createdUtc = 0; // FILETIME 纪元，100ns。
    RevisionSettings settings;
    std::string revisionId;
    std::string revisionHash;
    std::string configSemanticHash;
    std::uint64_t generation = 0;
    std::uint64_t sampleCount = 0;
    ProjectAccess access = ProjectAccess::ReadOnly;
    bool recoveredPrevious = false;
    ProjectResult primaryFailure;
};

struct SampleInfo {
    std::string sampleId;
    std::string title;
    std::uint64_t createdUtc = 0;
    std::string revisionId;
    std::string snapshotId;
    std::string descriptionHash;
};

inline constexpr char kOfflineSampleStatus[] = "not-collected";

// 采集入口冻结的本机环境观测；各字段独立缺省，不认证producer或远端目标。
struct SamplingEnvironment {
    std::string machineId; // Windows安装MachineGuid，空表示本次读取失败。
    std::string bootId; // 本次系统BootIdentifier，空表示本次读取失败。
    bool operator==(const SamplingEnvironment&) const = default;
};

struct SampleRecord {
    SampleInfo info;
    RevisionSettings frozenSettings;
    std::string revisionHash;
    std::string configSemanticHash;
    std::optional<SamplingEnvironment> samplingEnvironment; // 创建时明确传入的环境；不借给后续owner。
};

// 可编辑备注独立于冻结描述及配置，保存时不更改采样的归档身份。
struct SampleNote {
    std::string sampleId; // 当前项目目录中已登记的采样 UUID。
    std::string notes; // 用户填写的 UTF-8 备注，空值表示没有备注。
};

// 由 CLI 的项目请求线程串行持有。读者以打开时的提交为快照。
class ProjectDocument final {
public:
    ProjectDocument();
    ~ProjectDocument();
    ProjectDocument(const ProjectDocument&) = delete;
    ProjectDocument& operator=(const ProjectDocument&) = delete;

    // Create 的参数是尚不存在的专用目录。Open 接受目录或其中的 project.ksaproj。
    ProjectResult Create(const std::wstring& directory, const RevisionSettings& settings);
    ProjectResult Open(const std::wstring& directoryOrManifest,
                       ProjectAccess access = ProjectAccess::ReadOnly);
    void Close() noexcept;
    const ProjectInfo* Info() const noexcept;
    // Read-only eligibility check for a request-local strict-read reuse. Still
    // resolves the original registered sample/path; no caller boolean grants a pin.
    ProjectResult CheckRawContinuation(const ProjectRawContinuation& proof, std::string_view sample,
        std::uint64_t ordinal, ProjectEvidenceLane lane, std::uint64_t lastSequence, bool& matches) const;

    // 保存完整草稿。扩展配置要求草稿基于的项目修订 ID。
    ProjectResult Save(const RevisionSettings& settings, std::string_view expectedRevisionId = {});
    // 冻结当前已提交配置。扩展配置要求本次采用的项目修订 ID。
    ProjectResult CreateSample(std::string_view title, SampleInfo& out, std::string_view expectedRevisionId = {},
        const SamplingEnvironment* environment = nullptr);
    // 仅活采集writer显式调用；每次Open/Create生命周期最多实读一次，失败字段不重试补值。
    ProjectResult FreezeLocalSamplingEnvironment();
    const SamplingEnvironment* FrozenSamplingEnvironment() const noexcept;
    // start 是当前 generation 内的零基序号。每次最多返回一页容量。
    ProjectResult ListSamples(std::uint64_t start, std::uint64_t limit,
                              std::vector<SampleInfo>& out) const;
    ProjectResult ReadSample(std::string_view sampleId, SampleRecord& out) const;
    // 一次读取已登记采样的备注；旧项目缺少 notes.json 时按空备注返回。
    ProjectResult ListSampleNotes(std::vector<SampleNote>& out) const;
    // 按已登记UUID读取一条备注及原描述身份；成功才替换输出，不扫描其它采样备注。
    ProjectResult ReadSampleNotes(std::string_view sampleId, SampleInfo& sample, std::string& notes) const;
    // 调用者持有原项目写租约，并传入采样描述散列及编辑前备注以防止覆盖并发修改。
    // 原子替换 samples/<sampleId>/notes.json，不修改 sample.json、配置或证据归档。
    ProjectResult SaveSampleNotes(std::string_view sampleId, std::string_view descriptionHash,
        std::string_view notes, std::string_view expectedNotes);
    // 读取已登记采样的指定段，端点为本次扫描的字节边界。成功后从 out 读取封装检查结果。
    // archiveStreamUnavailable / archiveSegmentUnavailable 只描述本次指定路径无法打开。
    ProjectResult InspectSegment(std::string_view projectId, std::string_view sampleId,
        ks::cli::behavior_analysis::archive::StreamKind stream, std::uint64_t ordinal,
        std::optional<std::uint64_t> endOffset, ks::cli::behavior_analysis::archive::SegmentInspection& out) const;
    // 归档工作线程持有项目和目录租约。段级回执独立于旧采样登记文档。
    ProjectResult WriteRawEvidenceSegment(const ProjectRawEvidenceWrite& request,
        ks::cli::behavior_analysis::archive::RawEvidenceReceipt& out);
    ProjectResult ReadRawEvidenceSegment(const ProjectRawEvidenceRead& request,
        ks::cli::behavior_analysis::archive::RawEvidenceScanResult& out, std::string* prefixHash = nullptr,
        ProjectRawContinuation* continuation = nullptr) const;
    ProjectResult PublishEtwCheckpoint(std::string_view sampleId,
        const ks::cli::behavior_analysis::archive::RawEvidenceBoundary& rawEnd,
        const ks::cli::behavior_analysis::archive::EtwCoverageV1& coverage, ProjectEtwCheckpoint& out,
        ProjectEvidenceLane lane = ProjectEvidenceLane::Primary, ProjectRawContinuation* continuation = nullptr);
    // 校验指定代次的双流。NotFound 仅表示该代次的标记不存在。
    ProjectResult ReadEtwCheckpoint(std::string_view sampleId, ProjectEtwCheckpoint& out,
        std::uint64_t ordinal = 1, ProjectEvidenceLane lane = ProjectEvidenceLane::Primary,
        const ProjectEtwReadOptions* options = nullptr) const;
    // 在原独占写租约下选择ETW流并核验完整已发布前缀；不创建sample、不启动来源、不覆盖旧段。
    ProjectResult PrepareEtwAppend(std::string_view sampleId, ProjectEtwAppend& out) const;
    // 显式扫描未纳入当前目录的样本目录名，返回尚待核验的孤立候选 ID。
    ProjectResult ListOrphans(std::vector<std::string>& out) const;

private:
    // 只借用同一同步成员调用内ReadSample成功的记录；不向外部开放采样校验旁路。
    ProjectResult ReadRawEvidenceSegmentImpl(const ProjectRawEvidenceRead& request,
        ks::cli::behavior_analysis::archive::RawEvidenceScanResult& out, std::string* prefixHash,
        ProjectRawContinuation* continuation, const SampleRecord* verifiedSample,
        const ProjectRawContinuation* historyParent = nullptr) const;
    ProjectResult VerifyEtwRaw(const SampleRecord& sample,
        const ks::cli::behavior_analysis::archive::EtwCoverageV1& coverage, ProjectEtwCheckpoint& checkpoint,
        ProjectEvidenceLane lane, const ProjectEtwReadOptions* options = nullptr,
        ProjectRawContinuation* continuation = nullptr) const;
    friend struct ProjectApiCheckpointAccess; // 供独立 API 检查点实现借用已固定的项目目录。
    friend struct ProjectNetworkEvidenceAccess; // 供网络写入器使用本项目已固定的目录。
    friend struct ProjectNativeExecutionAccess; // 供历史原生读侧枚举本项目固定目录，不公开目录句柄。
    friend struct FileArtifactAccess; // 文件证据沿同一writer固定目录发布独立检查点。
    friend struct ScreenshotAccess; // 窗口截图沿同一writer固定目录保存图像与记录。
    friend struct MemoryHistoryAccess; // 同轮发布可核对已固定目录，段文件仍须独立完整读取。
    friend class ApiTransferHandoff; // 同一采集worker复用已固定的采样登记，证据段仍独立strict读回。
    // Only the project can issue this record after pinning and verifying
    // every file consulted by ReadSample for this generation.
    std::shared_ptr<const SampleRecord> PinWriterSample(std::string_view sampleId) noexcept;
    const ProjectStorage::Directory* RootForRead() const noexcept;
    struct State;
    std::unique_ptr<State> state_;
};

} // namespace Ksword::BehaviorAnalysis
