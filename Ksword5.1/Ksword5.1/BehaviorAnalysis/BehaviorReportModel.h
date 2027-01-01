#pragma once

// ============================================================
// BehaviorReportModel.h
// 作用：行为分析报告的数据模型（全部是值、语言无关）与几个小工具。
// - 后台收集器（BehaviorReportCollector）填写 ReportData；
// - JSON 与 HTML 生成器只读 ReportData，不再访问采样或界面；
// - 这里的字符串都是采样原文或稳定键名（如 "file"、"high"），翻译只在 HTML 生成时用冻结的词条快照完成。
// 线程：任意线程可用；本文件的函数都不调用 LanguageManager。
// ============================================================

#include "OfflineSegmentReader.h"
#include "../../../KswordCLI/BehaviorAnalysis/Rules/BehaviorPresets.h"
#include "../../../shared/evidence/EvidenceJson.h"

#include <QString>
#include <QStringList>
#include <QtGlobal>

#include <array>
#include <cstddef>
#include <map>
#include <optional>
#include <set>
#include <vector>

namespace ks::behavior_analysis::report
{
    // ReportVerdict：总体判定，只由命中规则的最高级别派生，不给“安全/无害”之类结论。
    enum class ReportVerdict
    {
        RulesNotRun, // 规则没有运行（规则文件读取失败或没有请求）。
        NoHits,      // 规则运行了，没有命中。
        Hint,        // 有命中，但命中的规则都没有级别。
        Low,         // 最高级别为低。
        Medium,      // 最高级别为中（可疑）。
        High         // 最高级别为高或严重。
    };

    // ReportIocKind：IOC 种类；数组下标与 kReportIocKindCount 对应。
    enum class ReportIocKind : int
    {
        File = 0,    // 文件路径。
        Registry,    // 注册表键或值。
        Domain,      // 域名。
        Ip,          // IP 地址。
        Url,         // 网络请求地址（主机 + 路径）。
        Hash,        // 文件哈希（SHA-256）。
        Process,     // 进程映像。
        CommandLine, // 命令行。
        Service,     // 服务名。
        Module,      // 加载的模块。
        RequestPath, // 只有请求对象的记录，不能跨调用合成网址。
        Count        // 种类数量，不是真实种类。
    };

    // kReportIocKindCount：IOC 种类数量，供 std::array 使用。
    inline constexpr std::size_t kReportIocKindCount = static_cast<std::size_t>(ReportIocKind::Count);

    // ReportClock：事件时间。key 为 "filetime" 时 value 是 UTC FILETIME，可换算墙上时间；
    // 其它 key（QPC 时钟身份）只能在同一 key 内比较先后；key 为空表示时间未知。
    struct ReportClock
    {
        QString key;       // 时钟分组键，见 SegmentEventClockKey。
        quint64 value = 0; // 原始刻度。
    };

    // ReportEventRef：一条事件在报告里的语言无关摘要（时间线、命中证据共用）。
    struct ReportEventRef
    {
        ReportClock clock;               // 事件时间。
        SegmentRowAnchor anchor{};       // 原记录坐标（通道、段、序号）。
        quint64 sourceSequence = 0;      // API 来源序号；其它来源为 0。
        quint16 category = 65008;        // SegmentEventCategory 的显示类别编号。
        quint32 contextPid = 0;          // ETW 报头或网络快照 PID，不用于补齐进程身份。
        QString attribution;             // 关联依据。仅有上下文或监控文件路径时不计入进程活动。
        std::optional<bool> apiSucceeded; // 已解码的 API 返回结果，不指示远端处理状态。
        QString sourceKind;              // 来源种类键：api / etw / network / callback / other。
        quint32 pid = 0;                 // 已确认的调用方或事件主体 PID，0 表示未知。
        quint64 creation = 0;            // 与 pid 成对的进程创建时间，0 表示未知。
        QString processName;             // 记录自带的进程名，可能为空。
        QString event;                   // 事件名（API 导出名、ETW 事件名、TCP/UDP 等），语言无关。
        QString target;                  // 对象（路径、注册表键、端点等），来自采样原文。
    };

    // ReportIdentity：报告身份（项目、采样、生成时间）。
    struct ReportIdentity
    {
        QString projectId;             // 项目 UUID。
        QString projectTitle;          // 项目标题。
        QString manifestPath;          // 项目清单路径。
        QString sampleId;              // 采样 UUID。
        QString sampleTitle;           // 采样标题（采集当时语言的原文）。
        quint64 sampleCreatedUtc = 0;  // 采样创建时间（FILETIME）。
        QString sampleDescriptionHash; // 采样描述散列。
        QString sampleRevisionId;      // 采样冻结的项目修订。
        QString sampleSnapshotId;      // 采样冻结的配置快照。
        QString sampleNotes;           // 采样备注原文。
        QString machineId;             // 采样登记时的机器标识，空表示没有记录。
        QString bootId;                // 采样登记时的启动标识，空表示没有记录。
        quint64 generatedUtc = 0;      // 报告生成时间（FILETIME）。
        QString productVersion;        // KSword 版本，可能为空。
    };

    // ReportLaneCount：一个记录通道的行数与旁路观察者实际看到的行数。
    struct ReportLaneCount
    {
        Ksword::BehaviorAnalysis::ProjectEvidenceLane lane = Ksword::BehaviorAnalysis::ProjectEvidenceLane::Primary; // 通道。
        quint64 rows = 0;    // 已核验的行数（含最近窗口以外的行）。
        quint64 visited = 0; // IOC 统计实际遍历的行数。
    };

    // ReportCoverage：数据来源与覆盖范围。
    struct ReportCoverage
    {
        SegmentEnd end = SegmentEnd::Unavailable;        // 主通道读取终态。
        quint32 osError = 0;                             // 文件无法读取时的 Win32 错误码。
        quint64 lastVerifiedOrdinal = 0;                 // 连续核验到的段号。
        quint64 failedOrdinal = 0;                       // 无法核验的段号，0 表示没有。
        std::optional<MixedArchiveReadback> mixed;       // 混合采集时 ETW 通道的读取结果。
        std::optional<SegmentSnapshot::NetworkReadback> network; // 网络通道的读取结果。
        std::vector<ReportLaneCount> lanes;              // 各通道行数。
        QString primaryLaneKind;                         // 主通道内容：api / etw / primary。
        quint64 verifiedRows = 0;                        // 主通道 Stored 末序号（含计划等元记录）。
        quint64 verifiedApiClueRows = 0;                 // 已分类的 API 调用数。
        quint64 rowsVisited = 0;                         // IOC 统计遍历的行数合计。
        quint64 rowsDiscarded = 0;                       // 段核验失败被丢弃的暂存行数。
        quint64 etwRowsUndecoded = 0;                    // 无法解码字段的 ETW 行数（IOC 只能看到报头）。
        bool iocFromWindowOnly = false;                  // 旁路观察者没有生效，IOC 只来自最近窗口。
        bool iocUnavailable = false;                     // 采样损坏或无法核验，IOC、行为汇总与时间线没有统计。
        SegmentBehaviorState behaviorState = SegmentBehaviorState::NotRequested; // 规则回放状态。
        QString behaviorError;                           // 规则失败的稳定诊断码。
        QString historyError;                            // 全采样命中历史的诊断码。
        QString replayPresetSet;                         // 回放用的规则集标识。
        QString replaySourceSha256;                      // 回放用的规则文件摘要。
        QString recordedPresetSet;                       // 采集时计划声明的规则集。
        QString recordedSourceSha256;                    // 采集时计划声明的规则文件摘要。
        std::map<Ksword::BehaviorAnalysis::ProjectEvidenceLane, quint64> eligibleRows; // 全采样命中规则的行数。
        quint64 earlierHitPagesRead = 0;                 // 为补齐命中额外读取的页数。
        bool earlierHitPagesFailed = false;              // 补读命中时有一页没有读完。
        std::optional<quint64> qtArchiveDropped;         // Qt 自写档丢弃的记录数。
        QStringList captureLimitations;                  // 采集限制的稳定键，与归档核验终态分开。
        bool legacyRules = false;                        // 命中已知旧出厂规则摘要，按修复版去重。
        quint64 selectedFileReferences = 0;              // 用户指定的分析对象，独立于写入等事件。
        quint64 contextRows = 0;                         // 仅有 ETW 上下文或端口表推测的记录。
        quint64 monitorFileRows = 0;                     // 与 PID 对应的监控文件路径记录。
        QString captureIntegrityJson;                    // 终段的采集完整性原文。
        QString fileArtifactError;                       // 落地文件通道的读取失败。
        quint64 fileArtifacts = 0;                       // 已核验的落地文件数。
        bool hasCallbackBatch = false;                   // 是否有已核验的内核回调批次。
        bool projectReadFailed = false;                  // 读取项目清单（标题、环境）失败。
    };

    // ReportFileFacts：导出时对目标映像现算的事实；只对本地盘符路径计算。
    struct ReportFileFacts
    {
        bool attempted = false;          // 是否尝试计算。
        bool computed = false;           // SHA-256 是否算成。
        QString sha256;                  // 小写十六进制 SHA-256。
        qint64 size = -1;                // 文件字节数，-1 表示未知。
        bool signatureEvaluated = false; // 签名是否完成校验。
        bool hasSignature = false;       // 是否有签名。
        bool trusted = false;            // 签名是否被系统信任。
        QString publisher;               // 签名发布者。
        QString skipReason;              // 没有计算的原因键：disabled/no-path/unc/device/relative/remote-drive/link/cloud/missing/read-failed/canceled。
        quint32 error = 0;               // 读取失败时的 Win32 错误码。
        quint64 computedUtc = 0;         // 计算完成时间（FILETIME）。
    };

    // ReportTarget：监控目标。
    struct ReportTarget
    {
        quint32 pid = 0;       // 目标 PID，0 表示未知。
        quint64 creation = 0;  // 目标创建时间（FILETIME），0 表示未知。
        QString imagePath;     // 采集时记录的映像路径。
        QString name;          // 映像文件名。
        QString commandLine;   // 从事件中找到的命令行，找不到为空。
        QString source;        // 目标来源键：api-plan / etw-plan / startup / process-tree / none。
        ReportFileFacts file;  // 导出时现算的哈希与签名。
    };

    // ReportCapture：监控方式与时间。
    struct ReportCapture
    {
        QString methodKey;                         // api-cooperative / api-attach / api-jsonl-follow / api-jsonl-import / etw-only / etw-kernel / callback / unknown。
        bool mixedEtw = false;                     // API 监控同时混合采集 ETW。
        bool network = false;                      // 采集了网络流量。
        bool multiProcess = false;                 // 多进程 API 监控。
        std::optional<quint64> requestedDurationMs; // 计划时长，0 表示直到手动停止或目标退出。
        quint64 startUtc = 0;                      // 开始时间（FILETIME）。
        QString startSource;                       // 开始时间来源键：startup / first-event / sample-created / none。
        quint64 firstEventUtc = 0;                 // 第一条事件时间。
        quint64 lastEventUtc = 0;                  // 最后一条事件时间。
        std::optional<bool> targetExited;          // 目标是否已退出（终段回执）。
        std::optional<quint64> exitCode;           // 目标退出码。
        QString apiPlanJson;                       // API 采集计划原文。
        QString etwPlanJson;                       // ETW 采集计划原文。
        QString startupJson;                       // 启动回执原文。
        QString processExitJson;                   // 目标退出回执原文。
        QString terminationJson;                   // 收尾回执原文。
    };

    // ReportProcessNode：进程树节点。
    struct ReportProcessNode
    {
        quint32 pid = 0;            // PID。
        quint64 creation = 0;       // 创建时间（FILETIME）。
        QString name;               // 映像文件名。
        QString imagePath;          // 映像路径。
        bool hasParent = false;     // 是否有已记录的创建者。
        quint32 parentPid = 0;      // 创建者 PID。
        quint64 parentCreation = 0; // 创建者创建时间。
        QString createApi;          // 创建子进程用的 API。
        bool isTarget = false;      // 是否为监控目标。
        quint64 events = 0;         // 该进程的事件数（IOC 统计遍历到的行）。
        quint64 hits = 0;           // 该进程的规则命中数（已列出的命中）。
    };

    // ReportCrossProcess：一条跨进程请求（注入类操作）。
    struct ReportCrossProcess
    {
        quint64 actorCreation = 0;  // 发起进程创建时间。
        quint64 targetCreation = 0; // 目标进程创建时间。
        quint32 actorPid = 0;  // 发起进程 PID。
        QString actorName;     // 发起进程名。
        quint32 targetPid = 0; // 目标进程 PID。
        quint32 targetTid = 0; // 目标线程 TID，0 表示目标是进程。
        QString targetName;    // 目标进程名。
        QString api;           // 原导出名。
        int kind = -1;         // 关系种类编号（见 PropagationRelation::kind）。
    };

    // ReportTimelineItem：时间线上的一条关键行为。
    struct ReportTimelineItem
    {
        ReportEventRef event;  // 事件摘要（首次出现的那一条）。
        quint64 repeats = 1;   // 同一进程对同一对象的重复次数。
        QStringList ruleIds;   // 命中的规则 ID。
        int severity = 0;      // 命中规则的最高级别 0..3。
        bool ruleHit = false;  // 是否为规则命中行。
        quint64 order = 0;     // 收集顺序，同一时间时保持原顺序。
    };

    // ReportRuleHit：一条命中（一条记录命中一条规则）。
    struct ReportRuleHit
    {
        Ksword::BehaviorAnalysis::Rules::ApiPresetBehavior behavior; // 命中规则的完整说明与证据依据。
        int severity = 0;          // 级别 0..3（来自规则原文 severity）。
        QString severityText;      // 规则原文的级别字符串。
        QStringList attack;        // ATT&CK 技术编号或标签。
        ReportEventRef event;      // 命中的事件。
    };

    // ReportRuleStat：一条规则的命中统计。
    struct ReportRuleStat
    {
        QString ruleId;          // 规则 ID。
        QString title;           // 英文标题（或默认标题）。
        QString titleZh;         // 中文标题。
        QString sourceId;        // 规则来源 ID，空表示 KSword 自带。
        QString sourceRuleId;    // 来源规则原 ID。
        int severity = 0;        // 级别 0..3。
        QStringList attack;      // ATT&CK 标签。
        quint64 hits = 0;        // 已列出的命中次数。
        quint64 firstUtc = 0;    // 首次命中时间（FILETIME），0 表示未知。
        quint64 lastUtc = 0;     // 最后命中时间。
        QString author;          // 来源规则作者。
        QString license;         // 来源规则许可。
        QString url;             // 来源规则链接（只接受 http/https）。
    };

    // ReportIocEntry：一项去重后的 IOC。
    struct ReportIocEntry
    {
        QString value;                  // 首次出现的原文（超过 kReportIocValueLimit 个字符时截断）。
        bool valueTruncated = false;    // 原文超长被截断。
        quint64 count = 0;              // 出现次数。
        quint64 firstUtc = 0;           // 首次出现时间（只取 FILETIME 时钟），0 表示未知。
        std::set<quint32> pids;         // 涉及的进程（强归属）。
        std::set<quint32> weakPids;     // 推测归属的进程（端口表或原生 PID 线索）。
        bool pidsTruncated = false;     // PID 太多，只保留了一部分。
        QStringList operations;         // 操作键（如 file-write、tcp-outbound）。
        QStringList details;            // 附加信息（端口、服务映像路径、文件路径等）。
    };

    // ReportIocList：一类 IOC。
    struct ReportIocList
    {
        std::vector<ReportIocEntry> entries; // 按首次时间排序的条目。
        quint64 dropped = 0;                 // 达到上限后没有收录的出现次数（新值不再登记）。
    };

    // ReportSummaryRow：行为汇总的一行（类别 × 操作类）。
    struct ReportSummaryRow
    {
        QString category;                        // 类别键：file / registry / network / process / service / memory / thread / module / other。
        QString operationClass;                  // 操作类键：create / write / delete …。
        quint64 count = 0;                       // 次数。
        std::map<QString, quint64> operations;   // 原操作键及次数。
    };

    // ReportData：一份报告的全部内容。
    struct ReportData
    {
        bool canceled = false;                         // 后台被取消，结果不可用。
        bool readFailed = false;                       // 采样完全读不出，报告不生成。
        ReportIdentity identity;                       // 身份。
        ReportCoverage coverage;                       // 覆盖范围。
        ReportTarget target;                           // 目标。
        ReportCapture capture;                         // 监控方式与时间。
        std::vector<ReportProcessNode> processes;      // 进程树节点（按创建时间排序）。
        bool processesTruncated = false;               // 进程过多，只列出一部分。
        std::vector<ReportCrossProcess> crossProcess;  // 跨进程请求（最多 kReportCrossProcessLimit 条）。
        quint64 sameProcessTotal = 0;                  // 身份一致的本进程请求。
        quint64 unknownProcessTotal = 0;               // 缺少或冲突的身份，不计为跨进程。
        quint64 crossProcessTotal = 0;                 // 跨进程请求总数。
        std::vector<ReportTimelineItem> timeline;      // 时间线。
        quint64 timelineCandidates = 0;                // 关键行为去重后的总数。
        quint32 timelineLimit = 0;                     // 时间线上限。
        std::vector<ReportRuleHit> hits;               // 命中明细（按时间排序）。
        quint64 hitRowsListed = 0;                     // 已列出的命中记录数（一条记录可命中多条规则）。
        quint32 hitRowLimit = 0;                       // 命中记录上限。
        bool hitsTruncated = false;                    // 命中记录超过上限被截断。
        std::vector<ReportRuleStat> ruleStats;         // 规则统计（按级别、次数排序）。
        std::array<ReportIocList, kReportIocKindCount> iocs; // 各类 IOC。
        quint32 iocLimit = 0;                          // 每类 IOC 上限。
        std::vector<ReportSummaryRow> summary;         // 行为汇总。
        quint64 networkFlows = 0;                      // 网络流记录数。
        ReportVerdict verdict = ReportVerdict::RulesNotRun; // 总体判定。
        bool incomplete = false;                       // 数据不完整。
    };

    // kReportCrossProcessLimit：报告保留的跨进程请求条数上限。
    inline constexpr std::size_t kReportCrossProcessLimit = 500;
    // kReportProcessLimit：进程树节点上限。
    inline constexpr std::size_t kReportProcessLimit = 5000;
    // kReportIocValueLimit：单个 IOC 原文保留的最大字符数（JSON 与 HTML 共用同一份数据）。
    inline constexpr qsizetype kReportIocValueLimit = 32768;

    // ReportFiletimeText：FILETIME 转为 "yyyy-MM-dd HH:mm:ss.zzz UTC"；0 或越界返回空串。
    QString ReportFiletimeText(quint64 filetime);
    // ReportIsoUtc：FILETIME 转为 ISO-8601 UTC（带毫秒与 Z），供 JSON 使用；0 返回空串。
    QString ReportIsoUtc(quint64 filetime);
    // ReportDurationText：毫秒时长转为 "H:MM:SS"（不足一秒写 "0:00:00.zzz"），语言无关。
    QString ReportDurationText(quint64 milliseconds);
    // ReportCurrentFiletime：当前 UTC 时间的 FILETIME。
    quint64 ReportCurrentFiletime();

    // ReportMetadataText：读取 JSON 对象的字符串成员，缺失或不是字符串时返回空串。
    QString ReportMetadataText(const Ksword::Evidence::JsonValue& object, std::string_view key);
    // ReportSeverityOf：规则级别（来自来源规则原文 severity）：critical/high→3，medium→2，low→1，其它→0。
    // 入参 behavior：命中规则；出参 rawText（可空）：原级别字符串。
    int ReportSeverityOf(const Ksword::BehaviorAnalysis::Rules::ApiPresetBehavior& behavior, QString* rawText = nullptr);
    // ReportSeverityKey：级别编号转稳定键 none/low/medium/high。
    QString ReportSeverityKey(int severity);
    // ReportAttackTags：提取 ATT&CK 技术编号（mitreTechniqueId 与 attack.* 标签），去重保序。
    QStringList ReportAttackTags(const Ksword::BehaviorAnalysis::Rules::ApiPresetBehavior& behavior);
    // ReportSourceUrl：来源规则的原文链接，只接受 http:// 或 https://，否则返回空串。
    QString ReportSourceUrl(const Ksword::BehaviorAnalysis::Rules::ApiPresetBehavior& behavior);

    // ReportCategoryKey：SegmentEventCategory 编号转类别键（file/registry/…/other）。
    QString ReportCategoryKey(quint16 category);
    // ReportOperationClass：原操作键（API 分类、ETW 事件名等）归入操作类键。
    QString ReportOperationClass(const QString& operation);
    // ReportLaneKey：通道转稳定键（raw / raw-etw / raw-network / …）。
    QString ReportLaneKey(Ksword::BehaviorAnalysis::ProjectEvidenceLane lane);
    // ReportEndKey：读取终态转稳定键（complete / incomplete-sample / …）。
    QString ReportEndKey(SegmentEnd end);
    // ReportVerdictKey：判定转稳定键（high / medium / low / hint / no-hits / rules-not-run）。
    QString ReportVerdictKey(ReportVerdict verdict);
    // ReportIocKindKey：IOC 种类转 JSON 键（files / registry / …）。
    QString ReportIocKindKey(ReportIocKind kind);

    // ComputeReportVerdict：按命中最高级别与覆盖范围给出判定与“数据不完整”标记，写回 data。
    void ComputeReportVerdict(ReportData& data);
}
