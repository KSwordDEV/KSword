#pragma once

#include "../../Core/Win32Lean.h"
#include "../../../KswordCLI/BehaviorAnalysis/Archive/NetworkEvidenceArchive.h"
#include "../../../shared/evidence/ApiMonitorClue.h"
#include "../../../shared/evidence/ApiNativeProcessCreateProjection.h"
#include "../../../shared/evidence/ApiInjectionFields.h"
#include "../../../shared/evidence/ApiApcFields.h"
#include "../../../shared/evidence/ApiContextFields.h"
#include "../../../shared/evidence/ApiContextRestoreFields.h"
#include "../../../shared/evidence/ApiSectionMapFields.h"
#include "../../../shared/evidence/ApiSectionMapReturnFields.h"
#include "../../../shared/evidence/ApiMemoryLifecycleFields.h"
#include "../../../shared/evidence/ApiThreadResumeFields.h"
#include "../../../shared/evidence/ApiTransferCandidateWindow.h"
#include "../../../shared/evidence/ApiNativeExecutionProjection.h"
#include "../../../KswordCLI/BehaviorAnalysis/Rules/ApiBehaviorObservation.h"
#include "../../../shared/ApiMonitorCallStack.h"
#include "../../../shared/evidence/ArchivedEtwObservation.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectProcessStartCorrelation.h"
#include "../../../shared/usermode/backend/monitor/EtwEventModel.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/FileArtifact.h"

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace ks::cli::behavior_analysis::archive {
struct BlockInfo;
struct RawRecordV1;
}

namespace Ksword::Features::BehaviorAnalysis {

// 只投影归档确有来源的ETW头字段；旧实时行也可用于原Post匹配器。
ks::r3::monitor::EtwEvent EtwHeaderProjection(const Ksword::Evidence::ArchivedEtwObservation& source);
// 后台用已验证的原包调用原decoder；返回自持有字段，不访问现场进程或UI。
std::shared_ptr<const ks::r3::monitor::EtwEvent> DecodeMonitorArchivedEtw(
    const Ksword::Evidence::ArchivedEtwObservation& observation,
    const Ksword::Evidence::JsonValue& metadata, std::span<const std::uint8_t> payload);

struct SegmentIdentity {
    std::string projectId;
    std::string sampleId;
    std::uint32_t streamKind = 0;
    std::uint64_t ordinal = 0;
    bool operator==(const SegmentIdentity&) const = default;
};

struct CallbackReplayObservation {
    std::uint64_t sourceSequence = 0; // 原生回调序号，不是 Stored 序号。
    std::uint64_t inlineOffset = 0; // 原包首字节与记录头位置不同。
    std::uint32_t inlineBytes = 0;
    std::uint32_t contextPid = 0, contextTid = 0;
    std::uint32_t targetPid = 0, targetTid = 0; // 仅为 PID/TID 提示，不是对象身份。
    std::int64_t sourceUtc100ns = 0; // 不作为接收 QPC。
};

// 项目目录是物理坐标的一部分；三路可以使用相同段号、序号和偏移。
enum class RawEvidenceLane { Primary, MixedEtw, NetworkTraffic };

struct EvidenceRecord {
    std::uint64_t segmentOrdinal = 0; // 此行文件内偏移所属的段。
    std::uint64_t offset = 0;
    std::uint64_t blockOrdinal = 0;
    std::uint64_t sequence = 0;
    std::uint16_t type = 0;
    std::uint16_t schemaVersion = 0;
    std::uint32_t flags = 0;
    std::uint32_t payloadBytes = 0;
    std::optional<std::uint64_t> eventOrdinal;
    std::optional<std::uint64_t> sourceDictionaryId;
    std::optional<std::uint64_t> epochDictionaryId;
    std::optional<std::uint64_t> receiveQpc;
    std::uint64_t apiFileTime100ns = 0; // API 原包的墙钟时间；零沿 CLI 契约表示未知。
    std::optional<std::uint64_t> sourceTimestamp; // 规范事件原始刻度，不解析不透明时钟枚举。
    std::optional<std::uint8_t> sourceClockDomain; // 线上时钟域编号；字典未解析时不得猜作 FILETIME/QPC。
    std::optional<std::uint64_t> rawSequence;
    std::optional<std::uint64_t> actorObjectId;
    std::optional<std::uint64_t> targetObjectId;
    std::optional<std::uint64_t> threadObjectId;
    std::optional<std::uint32_t> headerPid;
    std::optional<std::uint32_t> headerTid;
    std::uint64_t apiReaderCreation100ns = 0; // 同原包元数据已采的源进程代次；缺失不得查询当前PID补全。
    std::optional<Ksword::Evidence::CapturedProcessImage> processImage; // 归档已采名称/路径，仅作身份匹配后的展示。
    std::optional<Ksword::Evidence::CapturedProcessImage> targetProcessImage; // 共享reader核验的同包创建目标，不能回填来源名称。
    std::uint16_t category = 0;
    std::uint32_t eventKind = 0;
    std::optional<Ksword::Evidence::ArchivedEtwObservation> etw; // 归档声明的 ETW 记录上下文。
    std::shared_ptr<const ks::r3::monitor::EtwEvent> etwFilterEvent; // 后台复用原decoder得到的自持有Post字段。
    std::optional<Ksword::BehaviorAnalysis::ProcessStartRuleMaterial> processStartMaterial; // 原段SHA、范围及独立callback引用核验后的规则输入。
    std::optional<ks::cli::behavior_analysis::archive::NetworkStoredFlowPreview> network; // CRC 与正文均通过的网络流。
    std::optional<CallbackReplayObservation> callback; // 仅在项目单批回读完整核验后有值。
    std::wstring apiName; // 已核验原包的导出名；普通调用身份不授予分类或传播资格。
    std::wstring apiDetailText; // 同包原始参数/返回摘要，不从摘要推断参数类型或成功状态。
    std::wstring apiResultText; // 同包结果种类、错误码及显式返回位；未采集返回保留 null。
    std::wstring apiClue; // 共用分类器确认的 API 导出名，非空才表示分类线索行。
    std::wstring apiModule; // 同一原包报告的模块身份，用于原API筛选及菜单，不能从API名猜测。
    std::wstring apiFamily; // 共用分类器返回的线索类别。
    std::uint64_t apiSourceSequence = 0; // JSONL 行号或合作流水号；零表示非 API 原包行。
    std::optional<Ksword::Evidence::ApiMonitorArchiveSource> apiArchiveSource; // 来自核验通过的导入尾记或检查点计划。
    std::optional<Ksword::Evidence::ApiMonitorMemoryWriteReturn> memoryWriteReturn; // 同一原包报告的显式返回值。
    std::optional<Ksword::Evidence::ApiInjectionFieldsV1> apiTransfer; // 源端结构化目标身份与实际写入字段。
    Ksword::Evidence::ApiInjectionOutcome apiTransferOutcome = Ksword::Evidence::ApiInjectionOutcome::Unknown; // 不以请求值替代成功结果。
    std::optional<Ksword::Evidence::ApiApcFieldsV1> apiApc; // 当前行显式 AAAP1 参数，不从摘要猜测。
    Ksword::Evidence::ApiApcQueueOutcome apcOutcome = Ksword::Evidence::ApiApcQueueOutcome::Unknown; // 入队接受不证明执行。
    std::optional<Ksword::Evidence::ApiContextFieldsV1> apiContext; // 当前行 AACT1 上下文请求，独立于规范对象引用。
    Ksword::Evidence::ApiContextOutcome contextOutcome = Ksword::Evidence::ApiContextOutcome::Unknown; // 仅解释原上下文调用结果。
    std::optional<Ksword::Evidence::ApiContextRestoreFieldsV1> apiContextRestore; // AACR1调用前请求，结果与最终恢复IP未知。
    std::optional<Ksword::Evidence::ApiCallbackEntryHistory> apiCallbackEntry; // AACB1原注册与entry身份，执行及返回未知。
    std::optional<Ksword::Evidence::ApiThreadResumeFieldsV1> apiThreadResume; // 当前原包 AATR1 恢复前 IP、身份及原挂起计数。
    Ksword::Evidence::ApiThreadResumeOutcome threadResumeOutcome = Ksword::Evidence::ApiThreadResumeOutcome::Unknown; // 原恢复返回，不是执行或上下文设置。
    std::optional<Ksword::Evidence::ApiProcessCreateFieldsV1> apiProcessCreate; // 同包APC1，旧包缺失保持未知。
    bool apiProcessCreateSucceeded = false; // 原创建返回独立于Ready与执行；仅协议存在时解释。
    std::optional<Ksword::Evidence::ApiNativeProcessCreateFieldsV1> apiNativeProcessCreate; // 原NT返回和独立身份有效位。
    std::optional<Ksword::Evidence::ApiSectionMapFieldsV1> apiSectionMap; // 原AASM1或严格AASM2的公共范围投影。
    std::optional<Ksword::Evidence::ApiSectionMapReturnFieldsV2> apiSectionMapReturn; // 原V2及输出读取状态，伴随公共投影保存。
    std::optional<Ksword::Evidence::ApiSectionMapReturnPacketMetadata> apiSectionMapPacket; // 原始会话/操作号/时间快照。
    Ksword::Evidence::ApiSectionMapOutcome sectionMapOutcome = Ksword::Evidence::ApiSectionMapOutcome::Unknown; // 仅解释原节映射调用结果。
    std::optional<Ksword::Evidence::ApiMemoryLifecycleFieldsV1> apiMemoryLifecycle; // 当前原包AAIM1字段。
    std::optional<Ksword::Evidence::ApiWriteMappingFieldsV1> apiWriteMapping; // 同包严格核验AMW1，旧包或坏尾记不补映射。
    std::uint64_t memorySourceSession = 0; // 同一packet来源会话，不授予控制资格。
    std::optional<Ksword::BehaviorAnalysis::Rules::ApiBehaviorObservation> behaviorObservation; // 独立普通调用参数与返回。
    std::optional<Ksword::BehaviorAnalysis::Rules::SandboxApiObservation> sandboxObservation; // 原业务返回的规范化字段与完整性。
    std::optional<ks::winapi_monitor::CallStackSnapshot> stackObservation; // 同包已采地址及预算，不推断符号或物理深度。
    Ksword::Evidence::ApiStackNamesPtr stackNames; // EXE侧已归档的同包地址解析观察，回放不查询PID。
    std::wstring preview;
    RawEvidenceLane lane = RawEvidenceLane::Primary; // 独立段及旧项目保持原目录身份。
};

// 每个强进程实例只保存一份已采资料；与事件窗口独立，不以弱PID共享名称。
using RecordedProcessInstance = std::pair<std::uint32_t, std::uint64_t>;
using RecordedProcessImageMap = std::map<RecordedProcessInstance, Ksword::Evidence::CapturedProcessImage>;

struct SegmentEvidence {
    RecordedProcessImageMap processImages; // 整段或项目检查点核验成功后发布的同采样资料。
    std::vector<Ksword::BehaviorAnalysis::FileArtifact> fileArtifacts; // 同sample已核验raw-file元数据，不包含内容字节。
    std::string fileArtifactError; // 文件lane独立缺口，保留坏尾之前的已核验行。
    bool fileArtifactsRead = false; // 区分未请求与已成功读取的空文件流。
    std::optional<SegmentIdentity> identity;
    std::uint64_t createdUtc100ns = 0;
    std::uint64_t fileBytes = 0;
    std::uint64_t framedBytes = 0;
    std::uint64_t decodedPrefixBytes = 0;
    std::optional<std::uint64_t> lastBlockOrdinal; // 最后一个完整解码块的序号。
    std::optional<std::uint64_t> lastSequence; // 最后一个完整解码块的末记录序号。
    std::uint64_t failureOffset = 0;
    std::size_t blocks = 0;
    std::size_t records = 0;
    std::size_t opaqueOptionalRecords = 0;
    std::size_t opaqueRequiredRecords = 0;
    std::uint64_t apiClues = 0; // 已验导入尾记或已提交连续前缀内的线索总数。
    bool continuousEtwPlan = false; // 首条记录声明持续采集，项目回放须等待检查点。
    std::optional<bool> apiFollowRequiresCheckpoint; // 只在识别首条 API 跟随计划时有值。
    std::string diagnostic;
    std::uint32_t systemError = 0;
    std::wstring fileIdentity;
    std::vector<EvidenceRecord> rows;
    std::uint64_t eligibleRows = 0; // 当前来源排他上界内的已核验原行数，裁剪不减少此计数。
    std::vector<Ksword::Evidence::ApiTransferCandidateRows<EvidenceRecord>> transferCandidates; // 后台核验的最近双方详情。
    std::uint64_t transferCandidateCount = 0; // 已核验范围的全部候选数，含最近窗口之外。
    std::vector<Ksword::Evidence::ApiApcCandidateRows<EvidenceRecord>> apcTransferCandidates; // 最近 128 对 APC 双方值副本。
    std::uint64_t apcTransferCandidateCount = 0; // 已核验前缀的 APC 候选累计数。
    std::vector<Ksword::Evidence::ApiContextCandidateRows<EvidenceRecord>> contextTransferCandidates; // 最近 128 对 write/context 原行。
    std::uint64_t contextTransferCandidateCount = 0; // 已核验前缀累计数，不随裁剪回退。
    std::uint64_t evictedTransferWrites = 0; // 共享 1024 写入窗口淘汰数。
    std::vector<Ksword::Evidence::ApiSectionMapCandidateRow<EvidenceRecord>> sectionMapRequests; // 范围/入口各128条的独立原行窗口。
    std::uint64_t evictedSectionMaps = 0; // 范围及入口请求累计裁剪数，沿用旧字段名。
    Ksword::Evidence::ApiNativeExecutionProjection<EvidenceRecord> nativeExecution; // 同采样执行候选及独立读取状态。
    bool nativeHistoryOnly = false; // 普通raw不存在，只展示独立原生归档，不表示API或ETW检查点通过。
};

// 表、瀑布和范围筛选共用原始时间投影；不从接收 QPC、当前系统或字典编号补造身份。
struct EvidenceTime {
    std::optional<std::uint64_t> value; // 原始刻度，包括确实保存的零；缺失与零分别显示。
    std::wstring domain; // filetime-100ns、qpc 或尚未解析的来源域标签。
    std::wstring clockId; // 只消费网络归档的实际来源时钟声明。
    std::wstring sourceEpoch; // 来源代次；QPC 比较必须与 clockId 同时存在。
    std::uint64_t frequencyHz = 0; // 网络来源声明的计时器频率（每秒刻度数）；0 表示未知，只用于把刻度换算成时长。
    bool comparable() const; // 返回是否具备当前排序器支持的时间域与完整身份。
};

EvidenceTime ReadEvidenceTime(const EvidenceRecord& row); // 输入原行，返回拥有型原始时间，不读取现场。
bool SameEvidenceClock(const EvidenceTime& left, const EvidenceTime& right); // FILETIME 共墙钟，QPC 严格同身份。
std::wstring EvidenceTimeText(const EvidenceRecord& row); // 事件列文字：本地时间（带毫秒）；只有计时器刻度时显示计时器读数。
std::wstring EvidenceTimeDetails(const EvidenceRecord& row); // 详情：“事件时间：…”一行加技术信息（原值、时钟、排序资格）。

// EvidenceTimeValueText 把同一时钟下的一个时间值写成界面文字。
// 调用方式：EvidenceTimeValueText(clock, value) 或 EvidenceTimeValueText(clock, value, groupFirstTicks)。
// 入参：clock 为 ReadEvidenceTime 的结果（决定时钟类型与频率）；value 为该时钟下的原始值；
//       qpcBase 只对计时器时间有效，给出时返回相对它的时长（“+12.345 毫秒”）。
// 返回：本地时间“yyyy-MM-dd HH:mm:ss.fff”、相对时长、计时器读数，或注明时钟未知的原始值。
std::wstring EvidenceTimeValueText(const EvidenceTime& clock, std::uint64_t value,
    std::optional<std::uint64_t> qpcBase = std::nullopt);
// EvidenceClockName 返回时钟组的界面名称：“本地时间”“计时器时间”或“时间未知，按记录顺序”。
// 调用方式：EvidenceClockName(ReadEvidenceTime(row))；只读，不查询现场。
std::wstring EvidenceClockName(const EvidenceTime& clock);
// EvidenceTimeRawText 返回时间原值及单位（如“133…（FILETIME，100 纳秒）”），只用于技术信息、复制与导出。
std::wstring EvidenceTimeRawText(const EvidenceRecord& row);
// EvidenceTimeTechnical 返回时间的技术信息多行文本（原值、时钟 ID、来源代次、接收计时器、能否参与排序），
// 每行以“\r\n”结尾；调用方把它放进详情末尾的“技术信息”段落。
std::wstring EvidenceTimeTechnical(const EvidenceRecord& row);

inline constexpr std::size_t kEvidenceRows = 4096;
inline constexpr auto kUnsupportedRawSource = "unsupported/rawSource";
inline constexpr auto kCallbackProjectRequired = "raw.callbackProjectRequired";
inline constexpr auto kCallbackProjectOnly = "raw.callbackProjectOnly";
enum class StoredReadMode { Default, KeepLatest, LegacyProject }; // 项目回退识别专用段首计划后交给对应读取器。

// The caller supplies one immutable byte extent and an exact sequential reader.
// Return a nonzero native error if the span cannot be filled.
using ReadExact = std::function<std::uint32_t(std::span<std::uint8_t>)>;
SegmentEvidence ReadStoredEvidence(std::uint64_t size, const ReadExact& read,
    const SegmentIdentity* expected = nullptr, StoredReadMode mode = StoredReadMode::Default,
    std::optional<std::uint64_t> beforeSequence = std::nullopt, const std::function<bool()>& isCanceled = {});

// 输入独立段路径及排他上界，按指定模式返回有界窗口；取消沿原后台读取入口传递。
SegmentEvidence OpenStoredEvidence(const std::wstring& path, StoredReadMode mode = StoredReadMode::Default,
    std::optional<std::uint64_t> beforeSequence = std::nullopt, const std::function<bool()>& isCanceled = {});

// 读取调用方持有的同步只读句柄。可选端点限定本次投影，fileBytes 仍表示物理长度。
SegmentEvidence ReadOpenStoredEvidence(HANDLE file, std::optional<std::uint64_t> endOffset,
    const SegmentIdentity* expected = nullptr, StoredReadMode mode = StoredReadMode::Default,
    std::optional<std::uint64_t> beforeSequence = std::nullopt, const std::function<bool()>& isCanceled = {});

// 在共享 API 检查点回调内构造暂存行。整段成功后才能发布。
EvidenceRecord PreviewCommittedApiRecord(const ks::cli::behavior_analysis::archive::BlockInfo& block,
    const ks::cli::behavior_analysis::archive::DecodedRecord& record,
    const ks::cli::behavior_analysis::archive::RawRecordV1& raw, std::uint64_t segmentOrdinal);
// 输入同次检查点visitor的原包与已解析JSON，返回拥有型ETW草稿；可选输出同条模板/载荷身份，不重复TDH。
std::optional<EvidenceRecord> PreviewCommittedEtwRecord(const ks::cli::behavior_analysis::archive::BlockInfo& block,
    const ks::cli::behavior_analysis::archive::DecodedRecord& record,
    const ks::cli::behavior_analysis::archive::RawRecordV1& raw, std::uint64_t segmentOrdinal,
    const Ksword::Evidence::JsonValue& metadata,
    std::optional<ks::r3::monitor::EtwProcessStartIdentity>* processStartIdentity = nullptr);
// 整段核验通过后，为线索详情应用计划声明的来源及序号口径。
void ApplyCommittedApiClueSource(EvidenceRecord& row, Ksword::Evidence::ApiMonitorArchiveSource source);

} // namespace Ksword::Features::BehaviorAnalysis
