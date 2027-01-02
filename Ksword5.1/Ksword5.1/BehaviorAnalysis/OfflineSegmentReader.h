#pragma once

#include "OfflineProjectReader.h"
#include "OfflineSegmentBehavior.h"
#include "OfflineSegmentReadProgress.h"
#include "SegmentRowWindow.h"
#include "SegmentActivitySummary.h"
#include "../../../KswordCLI/BehaviorAnalysis/Archive/NetworkEvidenceArchive.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectCallbackEvidence.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectProcessStartCorrelation.h"
#include "../../../shared/evidence/ApiMonitorClue.h"
#include "../../../shared/evidence/ApiNativeProcessCreateProjection.h"
#include "../../../shared/evidence/ApiInjectionFields.h"
#include "../../../shared/evidence/ApiApcFields.h"
#include "../../../shared/evidence/ApiContextFields.h"
#include "../../../shared/evidence/ApiContextRestoreFields.h"
#include "../../../shared/evidence/ApiThreadResumeFields.h"
#include "../../../shared/evidence/ApiSectionMapFields.h"
#include "../../../shared/evidence/ApiSectionMapReturnFields.h"
#include "../../../shared/evidence/ApiMemoryLifecycleFields.h"
#include "../../../shared/evidence/ApiTransferCandidateWindow.h"
#include "../../../shared/evidence/ApiNativeExecutionProjection.h"
#include "../../../KswordCLI/BehaviorAnalysis/Rules/ApiBehaviorObservation.h"
#include "../../../shared/ApiMonitorCallStack.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/FileArtifact.h"

#include <QByteArray>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <vector>
#include <tuple>

namespace ks::behavior_analysis
{
    class SegmentEtwFilterProjection;
    struct PropagationRelation; // 传播关系由后台生成；这里只声明类型，避免读侧与图投影头循环包含。

    using SegmentProcessInstance = std::pair<quint32, quint64>; // PID和真实创建代次共同标识实例。

    struct SegmentProcessSource
    {
        SegmentRowAnchor anchor; // 首个已核验原包的完整通道坐标。
        quint64 offset = 0; // 同包Stored偏移，不存原行或JSON。
    };

    struct SegmentProcessCreation
    {
        SegmentProcessInstance actor; // typed字段独立提供的创建者强实例。
        QString api; // 原导出名；相同父子实例及API只保留一条关系。
        SegmentProcessSource source; // 成功创建事实的代表原包，非执行证明。
    };

    struct SegmentProcessEntry
    {
        std::optional<Ksword::Evidence::CapturedProcessImage> image; // 可晚到的真实名称资料，不授拓扑资格。
        std::optional<SegmentProcessSource> source; // 普通强来源的首个可定位原包。
        std::map<std::tuple<quint32, quint64, QString>, SegmentProcessCreation> creations; // 目标由外层实例键给出。
    };

    // 已核验采样紧凑拓扑，O(P+E)元数据；raw/semantic热窗口仍独立限额。
    using SegmentProcessImages = std::map<SegmentProcessInstance, SegmentProcessEntry>;

    // 实时或归档的 ETW 事件头，文件时间与接收 QPC 分开保存。
    struct LiveEtwHeader
    {
        QString provider; // 已启用的来源 GUID。
        quint64 fileTime = 0; // ETW 报头的 UTC FILETIME。
        quint16 eventId = 0; // 来源事件描述符编号。
        quint8 version = 0; // 来源事件描述符版本。
        quint8 opcode = 0; // 来源操作码。
    };

    // 归档 ETW 行额外保留的采集代次和实际字节前缀。
    struct SegmentEtwPayload
    {
        QString sourceEpoch; // 来源声明的采集代次。
        std::optional<quint64> qpcFrequencyHz; // 归档报告的接收时钟频率。
        quint16 originalBytes = 0; // ETW 报头说明的原始载荷长度。
        quint32 storedBytes = 0; // 从实际内联数据核对的归档长度。
        bool malformed = false; // 采集端报告的载荷异常。
        QByteArray preview; // 用于详情的有限十六进制预览输入。
        std::shared_ptr<const SegmentEtwFilterProjection> filterProjection; // 原MonitorDock TDH解码行快照。
        QByteArray pendingMetadata; // 后台扫描窗口暂存同条原始JSON，发布前解码并释放，不进入UI快照。
        QByteArray pendingPayload; // 同条完整已存负载，不能用详情preview截短前缀替代TDH输入。
        std::optional<Ksword::BehaviorAnalysis::ProcessStartRuleMaterial> processStartMaterial; // 本段SHA及独立callback引用均核验成功的规则材料。
    };

    // 归档 API 调用只保留来源事实；分类可为空。报头 PID/TID 不确定目标。
    struct SegmentApiClue
    {
        QString api; // 原包中的精确导出名。
        QString family; // 共用分类器返回的线索类别。
        quint64 time = 0; // API Monitor 原始 FILETIME。
        quint64 sourceSequence = 0; // JSONL 行号或合作来源流水号，由已核验的尾记区分。
        std::optional<quint64> callerCreation; // 源归档声明的调用方创建时间。
        QByteArray preview; // 详情控件显示的有界原包预览。
        std::optional<Ksword::Evidence::ApiMonitorMemoryWriteReturn> memoryWriteReturn; // 同一原包的显式返回值和状态。
        std::optional<Ksword::Evidence::ApiMonitorArchiveSource> archiveSource{}; // 由已核验的导入尾记或合作检查点声明。
        std::optional<Ksword::Evidence::ApiInjectionFieldsV1> apiTransfer{}; // 显式版本化 API 参数，不从摘要推断身份。
        Ksword::Evidence::ApiInjectionOutcome apiTransferOutcome = Ksword::Evidence::ApiInjectionOutcome::Unknown; // 按精确返回约定解释。
        std::optional<Ksword::Evidence::ApiApcFieldsV1> apiApc{}; // 独立 AAAP1 原包字段，不解释为 AAIP1。
        Ksword::Evidence::ApiApcQueueOutcome apcOutcome = Ksword::Evidence::ApiApcQueueOutcome::Unknown; // 仅为队列请求结果。
        std::optional<Ksword::Evidence::ApiContextFieldsV1> apiContext{}; // 当前原包显式 AACT1 请求字段。
        Ksword::Evidence::ApiContextOutcome contextOutcome = Ksword::Evidence::ApiContextOutcome::Unknown; // 原调用返回，不表示上下文生效。
        std::optional<Ksword::Evidence::ApiContextRestoreFieldsV1> apiContextRestore{}; // AACR1调用前恢复请求，无返回结果。
        std::optional<Ksword::Evidence::ApiCallbackEntryHistory> apiCallbackEntry{}; // AACB1原注册/entry两套身份及会话，结果未知。
        std::optional<Ksword::Evidence::ApiThreadResumeFieldsV1> apiThreadResume{}; // AATR1原恢复前IP、身份和计数；不依赖原生候选。
        Ksword::Evidence::ApiThreadResumeOutcome resumeOutcome = Ksword::Evidence::ApiThreadResumeOutcome::Unknown; // 原恢复调用结果，与执行观察独立。
        std::optional<Ksword::Evidence::ApiProcessCreateFieldsV1> apiProcessCreate{}; // 同一原包APC1创建身份，缺协议保持未知。
        bool apiProcessCreateSucceeded = false; // 仅协议存在时解释原创建返回；不表示Ready或执行。
        std::optional<Ksword::Evidence::ApiNativeProcessCreateFieldsV1> apiNativeProcessCreate{}; // 独立ANPC1原字段。
        std::optional<Ksword::Evidence::ApiSectionMapFieldsV1> apiSectionMap{}; // 原AASM1或严格AASM2的公共范围投影。
        std::optional<Ksword::Evidence::ApiSectionMapReturnFieldsV2> apiSectionMapReturn{}; // 严格V2原值，不把输入offset当返回。
        std::optional<Ksword::Evidence::ApiSectionMapReturnPacketMetadata> apiSectionMapPacket{}; // 同包原始元数据。
        Ksword::Evidence::ApiSectionMapOutcome sectionMapOutcome = Ksword::Evidence::ApiSectionMapOutcome::Unknown; // 原映射调用返回，不表示写入或执行。
        std::optional<Ksword::Evidence::ApiMemoryLifecycleFieldsV1> apiMemoryLifecycle{}; // AAIM1本次内存生命周期。
        quint64 memorySourceSession = 0; // 原packet会话身份，不从当前活采补值。
        std::optional<Ksword::BehaviorAnalysis::Rules::ApiBehaviorObservation> behaviorObservation; // 原包独立参数与返回。
        std::optional<Ksword::BehaviorAnalysis::Rules::SandboxApiObservation> sandboxObservation; // 同包业务来源及完整性，不由分类名补造。
        std::optional<ks::winapi_monitor::CallStackSnapshot> stackObservation; // 同包KST1/KST2原地址及预算，不现场展开。
        Ksword::Evidence::ApiStackNamesPtr stackNames; // 同一记录保存的地址名称观察，不查询当前PID。
        QString module; // 原packet.moduleName的精确值，缺失时为空，不从导出名推断模块。
        std::optional<Ksword::Evidence::ApiWriteMappingFieldsV1> apiWriteMapping; // 同包AMW1实际完成前缀映射，旧包保持未知。
        QString detailText; // 原包定长详情文本，未分类调用也保留参数及原始返回摘要。
        qint32 resultCode = 0; // 原包错误码位值，不依据零值推断未登记调用成功。
        quint32 resultKind = 0; // 原协议声明的结果种类，与规则的强类型返回解释分开。
        quint64 resultBits = 0; // 原hookAddress字段位值；未登记约定时不命名为成功返回。
        quint64 sessionIdentity = 0; // 原packet来源会话，不从当前活采环境补值。
        std::optional<Ksword::Evidence::CapturedProcessImage> targetProcessImage; // 原创建事件已核验子进程映像。
        Ksword::Evidence::CapturedProcessDetailsPtr processDetails; // 同一记录保存的调用方进程详情，只随每批首条记录出现。
    };

    // 已核验的回调原包提示；目标 PID/TID 复用行字段，不是规范对象引用。
    struct SegmentCallbackObservation
    {
        quint64 sourceSequence = 0; // 回调环原生序号，独立于 Stored 记录号。
        qint64 timeUtc100ns = 0; // 原包报告的 UTC 时间，不进入接收 QPC 时间轴。
        std::optional<quint32> contextPid; // 回调上下文 PID 提示，原包为零时未知。
        std::optional<quint32> contextTid; // 回调上下文 TID 提示，原包为零时未知。
        quint64 inlineOffset = 0; // 同一归档段内原包的字节起点。
        quint32 inlineBytes = 0; // 经共享读侧核对的原包长度。
    };

    // 仅在首尾与整个文件核验通过后保存批次回执；零观测仍保留该回执。
    struct SegmentCallbackBatch
    {
        Ksword::BehaviorAnalysis::ProjectCallbackEvidencePlan plan; // 源代次与请求游标。
        Ksword::BehaviorAnalysis::ProjectCallbackEvidenceEnd end; // 源游标状态与可空漏失计数。
        quint64 blockOrdinal = 0; // 全批所在的 Stored 块号。
        QString sha256; // 已核验整段散列，用于区分同一采样的不同文件内容。
    };

    // 本端直接读取同一进程实例的计数差，缺失的 I/O 计数保持未知。
    struct LiveProcessObservation
    {
        quint64 creationTime = 0; // 原进程句柄的创建 FILETIME。
        quint64 elapsedMs = 0; // 前后两次读取之间的单调时间差。
        quint64 cpu100ns = 0; // 区间内内核及用户态 CPU 时间之和。
        std::optional<quint64> readBytes; // 进程报告的读 I/O 字节差。
        std::optional<quint64> writeBytes; // 进程报告的写 I/O 字节差。
    };
    // 回调结束后只保留已验证的值及有限字节预览。
    struct SegmentNetworkEvidence
    {
        ks::cli::behavior_analysis::archive::NetworkArchivedFlow flow; // 已检查的记录及保留长度。
        ks::cli::behavior_analysis::archive::NetworkEvidenceBinding source; // 归档中的声明范围。
        ks::cli::behavior_analysis::archive::NetworkSourceTrust sourceTrust; // 来源验证级别。
        quint64 inlineFileOffset = 0; // 本文件内对应的已验证起点。
        QByteArray preview; // 从同一块复制的前缀，非完整载荷声明。
        std::optional<Ksword::Evidence::CapturedProcessImage> processImage; // 已核验检查点中与原包时间窗口匹配的名称资料，不提升逐包归属。
    };

    // 表内数值来自已校验的段头、记录头或已理解的正文。
    struct SegmentRow
    {
        quint64 sequence = 0; // 封装记录序号；项目多段回放中跨段连续。
        quint64 offset = 0; // 记录头在源文件中的字节位置。
        quint64 segmentOrdinal = 0; // 归档行的源文件段号；实时行保持零。
        quint16 type = 0; // Stored 记录类型编号。
        quint16 version = 0; // 正文模式版本。
        bool decoded = false; // 是否存在可用的正文投影。
        quint32 payloadBytes = 0; // 记录头声明且已校验的正文长度。
        std::optional<quint64> ordinal; // 正文中的 CanonicalEvent 序号。
        std::optional<quint64> receiveQpc; // 原始接收 QPC tick。
        std::optional<quint32> pid; // 可用的来源头 PID。
        std::optional<quint32> tid; // 可用的来源头 TID。
        std::optional<quint16> category; // CanonicalEvent 类别编号。
        std::optional<quint32> eventKind; // CanonicalEvent 种类编号。
        std::optional<quint64> sourceId; // 未解析的来源字典引用。
        std::optional<quint64> actorId; // 未解析的进程对象引用。
        std::optional<quint64> targetId; // 未解析的目标进程对象引用。
        std::optional<quint64> threadId; // 未解析的线程对象引用。
        QString processName; // 已匹配归档资料的映像文件名；网络窗口名称不代表逐包强归属，空值禁止现场补全。
        QString processImagePath; // 同一归档资料的原路径，图标仅可异步复用已有shell缓存。
        std::optional<quint64> processCreationFileTime; // 名称所属的原创建代次，与pid成对使用。
        std::optional<SegmentNetworkEvidence> network; // 已知网络记录的只读证据。
        std::optional<LiveEtwHeader> liveEtw; // 实时与归档共用的 ETW 事件头。
        std::optional<SegmentEtwPayload> archivedEtw; // 仅从已校验的原始段复制。
        std::optional<SegmentApiClue> archivedApi; // 归档 API 线索及原事件坐标。
        std::optional<SegmentCallbackObservation> archivedCallback; // 仅作来源上下文的回调提示及坐标。
        std::optional<LiveProcessObservation> liveProcess; // 预设进程活动分析的区间观测。
        std::optional<quint64> liveSourceSequence; // Qt 自写档保留的原观测序号，丢弃会形成间隔。
        Ksword::BehaviorAnalysis::ProjectEvidenceLane evidenceLane = Ksword::BehaviorAnalysis::ProjectEvidenceLane::Primary; // 项目原始通道，独立文件和实时行使用默认值。
        bool semanticOnly = false; // 新字段置于旧字段之后，既有聚合初始化的lane位置保持不变。
    };

    // 只在同一快照内比较；通道、段和原序号共同定位原包，不能用其中一项代替。
    struct SegmentBehaviorHistory
    {
        std::deque<SegmentRow> rows; // 各路最近1024条命中依据；更早结果从原档翻页。
        std::map<Ksword::BehaviorAnalysis::ProjectEvidenceLane, quint64> eligibleRows;
        QString sourceSha256;
        QString error;
    };

    // 从当前行取选择锚；返回值不借用行内存，可跨过滤和重读保留。
    inline SegmentRowAnchor RowAnchor(const SegmentRow& row)
    {
        return {row.evidenceLane, row.segmentOrdinal, row.sequence};
    }

    // 将已绑定的项目通道转成稳定目录名，供详情和关系坐标共用。
    inline QString RawLaneName(Ksword::BehaviorAnalysis::ProjectEvidenceLane lane)
    {
        return lane == Ksword::BehaviorAnalysis::ProjectEvidenceLane::MixedEtw
            ? QStringLiteral("raw-etw")
            : lane == Ksword::BehaviorAnalysis::ProjectEvidenceLane::NetworkTraffic
                ? QStringLiteral("raw-network") : QStringLiteral("raw");
    }

    enum class SegmentEnd
    {
        Complete,       // 独立段或旧档读完；已提交项目回放到达经验证的终段。
        Unavailable,    // 文件无法读取。
        Truncated,      // 段尾不足以继续校验。
        Invalid,        // 封装或已支持正文损坏。
        Unsupported,    // 版本、编码或必需正文不受支持。
        PreviewLimit,   // 达到预览扫描配额。
        Canceled,       // 调用方取消，结果不可发布。
        WrongSample,    // 文件超出绑定项目或段头身份不匹配。
        InvalidCheckpoint, // 项目检查点或所引用的证据无法验证。
        IncompleteSample, // 仅有已验证的中间段，或连续采样首段尚未发布。
        InvalidCallbackBatch, // 已识别回调格式，但专用读侧未核验完整批次。
        CallbackProjectRequired // 独立文件无法核对回调批次冻结采样描述。
    };

    // 双流检查点与 Qt 整个 raw 文件有各自的核验边界，采样终态以 SegmentEnd 为准。
    enum class SegmentCheckpoint { NotRequested, Unpublished, Verified, Pending, QtRawVerified, ApiRawVerified, ApiLegacyUnpublished };
    enum class SegmentProjection { Overview, ApiClues }; // 总览保留原始行，规则只保留分类线索。

    // API 和 ETW 的段、端点及完成状态独立。总览绝不使用一条全局水位表示两路。
    struct MixedArchiveReadback
    {
        SegmentEnd apiEnd = SegmentEnd::Unavailable; // API 主通道的终态，主快照其他标量仍属于 API。
        SegmentEnd etwEnd = SegmentEnd::Unavailable; // 独立 ETW 检查点读回结果。
        quint64 etwLastOrdinal = 0; // 最后一个已验证的 ETW 段。
        quint64 etwVerifiedRows = 0; // 已验 ETW 原始记录数，含封装元数据。
        quint64 etwFailedOrdinal = 0; // 无法核验的 ETW 段，零表示没有坏段。
        quint64 etwFailureOffset = 0; // ETW 坏段的已知偏移，零表示未定位。
    };

    // 采样内一个进程对象编号对应的进程实例。
    // 只登记同一条已核验记录同时给出的“对象编号 + PID + 创建时间”，不从事件头 PID 推断。
    struct SegmentObjectIdentity
    {
        quint32 pid = 0; // 同条记录给出的进程 PID。
        quint64 createTime100ns = 0; // 同条记录给出的进程创建 FILETIME。
        QString processName; // 同一实例在采样里已采集的映像文件名，可为空。
        QString imagePath; // 同一实例在采样里已采集的映像路径，可为空。
    };

    // 采样对象字典：进程对象编号 → 进程实例，供对象证据面板和关系图解析编号。
    // 目前只有网络流记录（归属为已确认实例且带对象编号）能提供这种绑定；线程对象编号没有来源，不登记。
    struct SegmentObjectDictionary
    {
        std::map<quint64, SegmentObjectIdentity> processes; // 只含没有冲突的编号。
        std::set<quint64> conflicts; // 同一编号在采样里对应过两个不同实例，保持不解析。
        QString machineId; // 采样登记时冻结的机器标识（MachineGuid），空表示没有记录。
        QString bootId; // 采样登记时冻结的启动标识，空表示没有记录。
    };

    struct SegmentSnapshot
    {
        // 本次读任务的实际工作量；复用段来自本会话此前已核验前缀，不代表重新读过旧字节。
        quint64 apiSegmentsRead = 0, apiSegmentsReused = 0;
        quint64 etwSegmentsRead = 0, etwSegmentsReused = 0;
        quint64 etwRowsProjected = 0;
        QString path; // 独立文件路径，或项目回放的首段路径（用于稳定的重读身份）。
        QString projectId; // 段头记录的项目 UUID。
        QString sampleId; // 段头记录的采样 UUID。
        QString sampleDescriptionHash; // 项目回放实际核验的采样描述散列；独立段或实时预览为空。
        quint64 ordinal = 0; // 入口段号，零表示无已发布结果；项目回放有结果时固定为 1。
        quint32 stream = 0; // 段头中的流类型。
        quint64 fileBytes = 0; // 最近已验证段的文件大小，独立段为该文件大小。
        quint64 prefixBytes = 0; // 同段已验证的字节端点。
        quint64 failureOffset = 0; // 首个停止位置，单位字节。
        SegmentEnd end = SegmentEnd::Unavailable; // 扫描结束原因。
        quint32 osError = 0; // end 为 Unavailable 时打开或读取文件的 Win32 错误码；零表示未知，只用于界面提示。
        SegmentCheckpoint checkpoint = SegmentCheckpoint::NotRequested; // 检查点读取结果。
        QList<SegmentRow> rows; // 正文可理解的行和明确标记的可选不透明记录。
        SegmentBehaviorHistory behaviorHistory;
        SegmentActivitySummary activity; // 全部已核验前缀的累计活动点，独立于最近事件窗口。
        SegmentProcessImages processImages; // 完整核验时在窗口淘汰前聚合，坏段草稿不得写入。
        SegmentObjectDictionary objects; // 同样在窗口淘汰前按段聚合的对象编号字典，坏段草稿不得写入。
        SegmentRowWindow rowWindow; // 本次读取冻结的三路历史上界，不由显示筛选推断。
        std::map<Ksword::BehaviorAnalysis::ProjectEvidenceLane, quint64> windowRowCounts; // 上界内已核验行数，含窗口淘汰行。
        bool rowWindowAvailable = false; // 已接入完整核验读侧的项目或独立段允许按来源翻页。
        std::vector<Ksword::BehaviorAnalysis::FileArtifact> fileArtifacts; // 已核验文件落地元数据，不在图快照保留完整内容。
        QString fileArtifactError; // 独立文件lane读失败，保留已验证前缀及原API/ETW结果。
        bool live = false; // 同一总览中的实时投影，与磁盘归档独立。
        quint64 liveRevision = 0; // 本次实时来源累计接纳的记录数，滚动淘汰后仍递增。
        bool hasArchivedEtw = false; // 当前行窗口中至少有一条可识别的归档 ETW 记录。
        bool hasArchivedApi = false; // 已通过导入尾记或 API 跟随检查点的分类记录。
        std::optional<SegmentCallbackBatch> callbackBatch; // 核验通过的回调批次，包括完整空批次。
        std::optional<quint64> apiFollowSourceRows; // API 跟随的来源水位，包含未分类原包，单位由来源决定。
        QString apiStartupJson; // 已核验终段中的历史启动回执全文，旧档为空，不跟随当前进程变化。
        QString apiProcessExitJson; // 已核验终段中的原目标退出事实，前缀/旧档为空，不读取当前对象。
        QString apiTerminationJson; // 已核验终段的卸钩/退出依据，与当前所选原包身份分开。
        QString apiCaptureIntegrityJson; // 同终段的Hook状态、丢失及handoff原值，不改变已有候选或读完归档语义。
        QString apiPlanJson;  // 被动 API 采集计划原文（目标路径、PID、方式、时长等），JSON 文本；取首个已核验 API 段的计划（各段计划逐字节一致），读不到时为空串。
        QString etwPlanJson;  // ETW 采集计划原文，JSON 文本；取首个已核验 ETW 段（混采时为 raw-etw 通道）的计划，读不到时为空串。
        std::optional<Ksword::Evidence::ApiMonitorArchiveSource> apiArchiveSource; // 最新核验的 API 检查点来源，含零线索段。
        QString recordedRulePresetSet; // 已核验采集计划声明的规则集标识，旧档缺失时为空。
        QString recordedRuleSourceSha256; // 已核验采集计划的规则内容摘要，旧档缺失时为空。
        quint64 verifiedApiClueRows = 0; // 连续核验的 API 线索总数，含被最近窗口移出的线索。
        quint64 lastVerifiedOrdinal = 0; // 项目回放的连续提交水位。
        quint64 verifiedRows = 0; // 项目已验证的累计行数，含被最近窗口移出的行。
        quint64 failedOrdinal = 0; // 本次无法验证的段号，零表示无坏段。
        std::optional<quint64> qtArchiveDropped; // 只在 Qt 终止记录通过核验后公布归档队列丢弃数。
        std::optional<MixedArchiveReadback> mixed; // 仅总览从已核验 API 混采计划派生，并实际回读 ETW 通道。
        struct NetworkReadback {
            SegmentEnd end = SegmentEnd::Unavailable; // 网络链自身读取状态，不替代主流终态。
            quint64 lastOrdinal = 0; // 最后已核验的网络段号。
            quint64 records = 0; // 全部已核验包数，可能多于列表窗口。
            quint64 failedOrdinal = 0; // 首个未能核验的网络段。
            QString diagnostic; // 正式网络读侧的原错误说明。
        };
        std::optional<NetworkReadback> networkReadback; // 未发现网络标记时为空，不冒充成功空采集。
        std::vector<Ksword::Evidence::ApiTransferCandidateRows<SegmentRow>> transferCandidates; // 后台核验的最近写入/创建双方。
        quint64 transferCandidateCount = 0; // 已核验前缀的全部区间候选数，含窗口淘汰。
        std::vector<Ksword::Evidence::ApiApcCandidateRows<SegmentRow>> apcTransferCandidates; // 独立保留最近 128 对 APC 双方。
        quint64 apcTransferCandidateCount = 0; // 全部已核验 APC 候选，含裁剪部分。
        std::vector<Ksword::Evidence::ApiContextCandidateRows<SegmentRow>> contextTransferCandidates; // 最近 128 对上下文候选双方。
        quint64 contextTransferCandidateCount = 0; // 已核验前缀累计数，含窗口外候选。
        quint64 evictedTransferWrites = 0; // 共享 1024 写入链窗口已淘汰数。
        std::vector<Ksword::Evidence::ApiSectionMapCandidateRow<SegmentRow>> sectionMapRequests; // 已核验的完整范围/入口请求前缀，独立于正文预览窗口。
        quint64 evictedSectionMaps = 0; // 范围及入口请求输入的累计裁剪数，沿用旧字段名。
        Ksword::Evidence::ApiNativeExecutionProjection<SegmentRow> nativeExecution; // 同采样后台执行候选与状态。
        std::shared_ptr<const std::vector<PropagationRelation>> propagationRelations; // 本快照完整关系的不可变投影，UI发布只共享所有权。
        bool nativeHistoryOnly = false; // 采样只有独立原生历史，普通raw缺失不伪造API/ETW终段。
        SegmentBehaviorProjection behavior; // 原后台读取最终窗口中的真实行为命中及规则失败状态。
        // 本次是否按“完整信息流”读取：为 true 时各来源（含网络记录）的行不再裁剪到最近窗口，事件表据此把翻页视为已显示全部；
        // “仅 ETW”实时预览由采集会话置位，表示预览窗口当前不淘汰旧行。
        bool fullStream = false;
    };

    // 从已冻结的目录请求计算 raw/1 的规范路径，非法项目或采样标识返回空字符串。
    QString SampleRawSegmentPath(const SampleRequest& sample);

    // 仅供同一活动采样的追加追读；手动重读/历史浏览不用旧会话，默认入口仍完整核验。
    class OfflineSegmentReadSession;
    std::shared_ptr<OfflineSegmentReadSession> CreateOfflineSegmentReadSession();

    // OfflineRowVisitor：读取工作线程上的逐行旁路观察者；不得访问任何 QObject。
    // stage：每条已投影的原始行（所属段尚未核验，含窗口外的行）；
    // commit：所属段整段核验通过，观察者提交本段暂存；
    // discard：所属段核验失败或读取取消，观察者丢弃本段暂存。
    //
    // 调用约定（读侧保证）：
    // - 三个回调都在 ReadOfflineSegment 所在的工作线程上同步调用，任一可为空，空的回调直接跳过；
    // - 同一段的行要么全部随一次 commit 提交，要么全部随一次 discard 丢弃；
    //   某段没有任何 stage 时不会收到 discard，核验通过的空段仍会收到 commit（观察者按“无事可提交”处理）；
    // - 各来源（API 主通道、raw-etw 混采通道、ETW 主通道、raw-network 网络通道、回调批次、旧档单段）按读取顺序
    //   依次回调，不会交错：一个来源的一段 commit/discard 之后，才开始下一段或下一个来源的 stage；
    // - row 只在 stage 回调期间有效，需要保留时自行复制。
    // - 覆盖范围是“和活动统计同一批”的行：计划、终段等元记录会以没有正文字段的行出现；
    //   长文档分片、Qt 自写档的终止记录、API 导入档的尾记不进活动统计，也不会 stage。
    //   文件落地清单、原生执行链等不是行的数据不经过观察者，请直接读返回快照。
    //
    // 观察者需要知道的行内容差异（暂存时行还没有经过读侧最后的整理）：
    // - ETW 行：已在暂存前完成规则求值的行带 archivedEtw->filterProjection（解码结果）；没尝试解码的行
    //   （规则文件读取失败时，或该行在 window 的命中上界之外）filterProjection 为空，
    //   但 archivedEtw->pendingMetadata / pendingPayload 保留同条原始 JSON 与完整载荷，
    //   观察者可按读侧同样的方式自行解码：SegmentEtwFilterProjection::FromArchived(ParseJson(pendingMetadata).value, pendingPayload)；
    //   解码失败的行两者都为空，只剩报头。
    //   ETW 进程启动关联行要等本段关联核验后才解码，读侧在关联核验通过、完成解码后才 stage 它们，
    //   因此这类行排在同段其它行之后，但仍在同一段的 commit 之前。
    // - API 行：archivedApi->archiveSource 在暂存时为空（读侧整段核验后只给窗口内的行补写），需要时用快照的 apiArchiveSource。
    // - 网络行：暂存时来源核验等级尚未升级、network->processImage 为空（共享读侧在段核验后才按检查点匹配映像），
    //   段 commit 后即视为已核验；进程名可在读完后按 pid + 创建时间查快照的 processImages / objects。
    // - 进程名：只有行自带的名称；读侧最后用全采样映像补名只作用于最终窗口内的行。
    //
    // 最终结果仍以返回快照为准：commit 只说明“这一段核验通过”。如果读取之后被取消、发现采样不符，
    // 或上层把结果改判为 Canceled / WrongSample，返回快照的 end 会给出；调用方必须检查 end，
    // 这两种情况下应丢弃观察者已提交的全部内容。反过来，旧档单段损坏（Invalid / Truncated 等）时快照仍带
    // 诊断用的前缀行，观察者收到的却是 discard：未核验的行不交给观察者。
    // 传入 session 时，会话复用的已核验段不会再回调。
    struct OfflineRowVisitor
    {
        std::function<void(const SegmentRow&)> stage; // 入参为读侧本段草稿行（只在回调期间有效）；可为空。
        std::function<void()> commit; // 本段核验通过：提交自上次 commit/discard 以来暂存的行；可为空。
        std::function<void()> discard; // 本段失败或取消：丢弃自上次 commit/discard 以来暂存的行；不应抛异常；可为空。
    };

    // 工作线程按路径只读扫描 Stored 段，返回配额内的不可变证据投影。
    // 可选目录请求校验冻结的项目、采样及连续检查点，仅保留最近窗口中的已验证行。
    // maxProjectSegments 为零时读取整个已发布范围，否则到预算时返回经过验证的前缀。
    // ApiClues 对被动 API 跟随独立保留最近分类观测，完整验证仍由同一检查点读侧承担。
    // progress 可选：读取期间按已核验记录条数回调（见 OfflineSegmentReadProgress.h），
    // 在同一工作线程调用、按步长节流，返回前补报最终条数；它只用于显示，取消仍只看 isCanceled。
    // visitor 可选：逐行旁路观察者（约定见 OfflineRowVisitor），覆盖本次读取的全部行，含最近窗口以外的行；
    // 为空时读取行为与开销与不传完全一致。读侧不持有该指针，返回后即可销毁。
    // fullStream 可选：为 true 时按“完整信息流”读取，核验范围不变，只是不再把各来源的行裁剪到最近 4096 行，
    // 返回快照的 fullStream 同步置位；传入 session 时，会话游标按上限种类分开累计，种类变化会整份重读一次。
    SegmentSnapshot ReadOfflineSegment(const QString& path, const CancelCheck& isCanceled,
        const SampleRequest* expected = nullptr, quint64 maxProjectSegments = 0,
        SegmentProjection projection = SegmentProjection::Overview, const SegmentRowWindow& window = {},
        const std::shared_ptr<OfflineSegmentReadSession>& session = {}, const OfflineReadProgress& progress = {},
        const OfflineRowVisitor* visitor = nullptr, bool fullStream = false);
}
