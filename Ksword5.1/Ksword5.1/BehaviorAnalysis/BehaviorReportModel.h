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
#include "../../../KswordCLI/BehaviorAnalysis/Project/StaticFileFacts.h"
#include "../../../KswordCLI/BehaviorAnalysis/Rules/BehaviorPresets.h"
#include "../../../shared/evidence/EvidenceJson.h"
#include "../../../shared/evidence/NetworkConversations.h"

#include <QByteArray>
#include <QString>
#include <QStringList>
#include <QtGlobal>

#include <array>
#include <cstddef>
#include <map>
#include <memory>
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
        Mutex,       // 互斥体名称。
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
        QString sourceKind;              // 来源种类键：api / etw / network / callback / other。
        quint32 pid = 0;                 // 发起事件的进程 PID，0 表示未知。
        quint64 creation = 0;            // 与 pid 成对的进程创建时间，0 表示未知。
        QString processName;             // 记录自带的进程名，可能为空。
        QString event;                   // 事件名（API 导出名、ETW 事件名、TCP/UDP 等），语言无关。
        QString target;                  // 对象（路径、注册表键、端点等），来自采样原文；协议记录不放在这里。
        QString operationClass;          // 操作类键（create / write / open / request …），见 BehaviorReportClassify。
        quint32 targetPid = 0;           // 线程、内存、上下文类操作的目标进程 PID，0 表示没有或未知。
        quint64 targetCreation = 0;      // 目标进程创建时间，0 表示未知。
        quint32 targetTid = 0;           // 目标线程 TID，0 表示目标是进程。
        QString targetName;              // 目标进程名，可能为空。
        int processRelation = 0;         // 目标与发起方的关系：0 未知或不适用，1 同一进程，2 另一个进程。
        QString method;                  // 网络请求方法（GET、POST …），其它事件为空。
        quint64 bodyBytes = 0;           // 网络请求正文字节数（WinHttpSendRequest 的 optionalLen），0 表示没有或未知。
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
        QStringList replayDisabledRules;                 // 回放规则文件里停用的规则 ID（规则选择器）。
        QStringList replayDisabledSources;               // 回放规则文件里停用的来源 ID。
        qsizetype replayDisabledRuleCount = 0;           // 因停用而没有运行的规则条数（含来源规则包）。
        QString recordedPresetSet;                       // 采集时计划声明的规则集。
        QString recordedSourceSha256;                    // 采集时计划声明的规则文件摘要。
        std::map<Ksword::BehaviorAnalysis::ProjectEvidenceLane, quint64> eligibleRows; // 全采样命中规则的行数。
        quint64 earlierHitPagesRead = 0;                 // 为补齐命中额外读取的页数。
        bool earlierHitPagesFailed = false;              // 补读命中时有一页没有读完。
        std::optional<quint64> qtArchiveDropped;         // Qt 自写档丢弃的记录数。
        QString captureIntegrityJson;                    // 终段的采集完整性原文。
        QString fileArtifactError;                       // 落地文件通道的读取失败。
        quint64 fileArtifacts = 0;                       // 已核验的落地文件数。
        bool hasCallbackBatch = false;                   // 是否有已核验的内核回调批次。
        bool projectReadFailed = false;                  // 读取项目清单（标题、环境）失败。
        quint64 instrumentationRows = 0;                 // 主对象是 KSword 监控自身（配置文件、监控 DLL、管道）的记录数，已从活动与 IOC 里排除。
        quint64 routineRows = 0;                         // 主对象属于常见系统活动的记录数（报告里折叠）。
        quint64 untimedRows = 0;                         // 没有墙上时间、无法放进活动图的记录数。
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
        std::optional<Ksword::BehaviorAnalysis::StaticFileFacts> details; // 其它哈希、类型与 PE 静态信息；文件超过分析上限时为空。
    };

    // ReportDroppedFile：一个落地文件；同一进程多次写同一路径时只列最后写成的内容。
    struct ReportDroppedFile
    {
        QString path;            // 路径，没有采到时为空。
        QString operation;       // 采用的那份内容来自哪种操作：write-file / copy-file / rename-file / etw-file-complete。
        quint32 pid = 0;         // 写入文件的进程。
        quint64 creation = 0;    // 该进程的创建时间。
        QString processName;     // 该进程的名称，可能为空。
        quint64 firstUtc = 0;    // 第一次写入的时间。
        quint32 versions = 1;    // 归档里保存过的份数。
        quint64 size = 0;        // 文件字节数。
        QString sha256;          // 归档时计算的 SHA-256；内容不完整时为空。
        std::optional<Ksword::BehaviorAnalysis::StaticFileFacts> facts; // 静态信息，没有分析时为空。
        QString skipped;         // 没有分析的原因键：incomplete / too-large / read-failed。
        bool executed = false;   // 进程树里有进程以这个文件为映像。
    };

    // ReportScreenshot：采集期间保存的一张窗口截图。
    struct ReportScreenshot
    {
        quint64 ordinal = 0;  // 在采样里的序号，从 1 开始。
        quint64 time = 0;     // 截图时间，FILETIME。
        quint32 pid = 0;      // 窗口所属进程。
        quint64 creation = 0; // 该进程的创建时间。
        QString processName;  // 该进程的名称，可能为空。
        QString title;        // 窗口标题，可能为空。
        quint32 width = 0;    // 原图宽度，像素。
        quint32 height = 0;   // 原图高度，像素。
        QString sha256;       // 原图的摘要。
        QByteArray png;       // 内嵌到网页的图像，按报告宽度缩小；超出张数或总大小时为空。
    };

    // ReportProcessDetails：采集时保存的进程详情（语言无关）；没采到的字段为空。
    struct ReportProcessDetails
    {
        bool known = false;              // 采样里有没有这份详情（旧采样没有）。
        bool commandLineKnown = false;   // 是否采到命令行；为真且 commandLine 为空表示进程没有命令行。
        QString commandLine;             // 完整命令行。
        bool commandLineTruncated = false; // 命令行超过采集上限，只有前一部分。
        quint32 parentPid = 0;           // 创建者 PID，0 表示未知。
        quint64 parentCreation = 0;      // 创建者创建时间，0 表示创建者已退出或身份不能确认。
        QString parentImagePath;         // 创建者映像路径。
        QString user;                    // 账户名。
        QString integrity;               // 完整性级别键（untrusted / low / medium / medium-plus / high / system / protected）。
        std::optional<bool> elevated;    // 是否以管理员权限运行。
        std::optional<quint32> sessionId;// 会话号。
        QString architecture;            // 位数键（x86 / x64 / arm64）。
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
        ReportProcessDetails details; // 采集时保存的进程详情。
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
        QString targetState;                       // 目标状态键：exited（回执确认已退出）/ running（回执确认仍在运行）/ unknown（没有回执）。HTML 与 JSON 共用。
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
        ReportProcessDetails details; // 采集时保存的进程详情。
    };

    // ReportCrossProcess：一组跨进程请求（注入类操作），按发起进程、目标进程、API、种类合并。
    struct ReportCrossProcess
    {
        quint32 actorPid = 0;      // 发起进程 PID。
        quint64 actorCreation = 0; // 发起进程创建时间，0 表示未知。
        QString actorName;         // 发起进程名。
        quint32 targetPid = 0;     // 目标进程 PID。
        quint64 targetCreation = 0;// 目标进程创建时间，0 表示未知。
        quint32 targetTid = 0;     // 目标线程 TID（合并后保留第一次的），0 表示目标是进程。
        QString targetName;        // 目标进程名。
        QString api;               // 原导出名。
        int kind = -1;             // 关系种类编号（见 PropagationRelation::kind）。
        quint64 count = 1;         // 合并的请求次数。
    };

    // ReportSelfOperation：进程对自己做的线程、内存、上下文类操作（按进程与 API 合并计数）。
    // 这类操作（VirtualProtect、NtContinue、CreateThread 内部的 CreateRemoteThreadEx 等）极其常见，单独汇总，不当作跨进程操作。
    struct ReportSelfOperation
    {
        quint32 pid = 0;   // 进程 PID。
        QString name;      // 进程名。
        QString api;       // 原导出名。
        int kind = -1;     // 关系种类编号。
        quint64 count = 0; // 次数。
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

    // ReportSignature：一条行为签名——一条命中规则，或一种内存加载模式（语言无关；HTML 按 kind 取标题）。
    struct ReportSignature
    {
        QString kind;                     // 种类键：rule（命中规则）/ memory（内存加载模式）。
        QString key;                      // 规则 ID，或加载模式键（同 ReportMemoryFinding::key）。
        int ruleStat = -1;                // kind 为 rule 时对应 ReportData::ruleStats 下标，其它为 -1。
        int severity = 0;                 // 级别 0..3。
        quint64 count = 0;                // 命中次数或结论条数。
        quint64 firstUtc = 0;             // 首次时间（FILETIME），0 表示未知。
        quint64 lastUtc = 0;              // 最后时间。
        QStringList attack;               // 规则写的 ATT&CK 编号或标签原文。
        std::set<quint32> pids;           // 涉及的发起进程。
        std::set<std::pair<quint32, quint64>> instances; // 涉及的进程实例：PID 与创建时间，创建时间 0 表示未知。
        std::vector<std::size_t> evidence;// 前几条依据：rule 为 hits 下标，memory 为 memoryFindings 下标。
        int points = 0;                   // 对威胁分的贡献。
    };

    // ReportAttackItem：ATT&CK 矩阵里的一项技术（编号与战术取现行目录）。
    struct ReportAttackItem
    {
        QString id;                          // 技术编号，如 T1055.012。
        QString name;                        // 官方英文名称。
        QString parentName;                  // 父技术名称；本身就是父技术时为空。
        quint32 tactics = 0;                 // 所属战术位掩码（位号同 Ksword::Evidence::Attack::Tactic）。
        int severity = 0;                    // 涉及签名的最高级别。
        quint64 count = 0;                   // 涉及签名的命中次数合计。
        std::vector<std::size_t> signatures; // 涉及的签名（ReportData::signatures 下标）。
    };

    // ReportIocEntry：一项去重后的 IOC（也是文件、注册表、模块等活动清单的一行）。
    struct ReportIocEntry
    {
        QString value;                  // 显示值：能换算时用盘符路径，否则为首次出现的原文（超过 kReportIocValueLimit 个字符时截断）。
        bool valueTruncated = false;    // 原文超长被截断。
        quint64 count = 0;              // 出现次数。
        quint64 firstUtc = 0;           // 首次出现时间（只取 FILETIME 时钟），0 表示未知。
        std::set<quint32> pids;         // 涉及的进程（强归属）。
        std::set<quint32> weakPids;     // 推测归属的进程（端口表或原生 PID 线索）。
        bool pidsTruncated = false;     // PID 太多，只保留了一部分。
        QStringList operations;         // 原操作键（如 file-write、file.etw/Create、tcp-outbound）。
        QStringList operationClasses;   // 操作类键（如 read、write），HTML 与 JSON 都按它描述“做了什么”。
        QStringList sources;            // 来源键：api / etw / network / file-artifact / process-image / export。
        QStringList details;            // 附加信息（端口、服务映像路径、文件路径等）。
        QStringList aliases;            // 合并进来的其它写法（设备路径、只有文件名的写法）。
        QString relevance = QStringLiteral("notable"); // 关注程度键：notable / routine（监控自身的记录不进入清单）。
        QString reason;                 // 折叠原因键（relevance 为 routine 时），如 system-module、registry-read。
        QString scope;                  // 地址范围键（只用于 IP）：loopback / private / public …。
        bool persistence = false;       // 注册表：写入了自启动、服务或劫持类位置。
    };

    // ReportIocList：一类 IOC。
    struct ReportIocList
    {
        std::vector<ReportIocEntry> entries;        // 条目：值得关注的在前（按首次时间），常见活动在后。
        quint64 dropped = 0;                        // 值得关注的条目达到上限后没有收录的出现次数。
        quint64 routineDropped = 0;                 // 常见活动条目达到上限后没有收录的出现次数。
        std::map<QString, quint64> routineByReason; // 常见活动：原因键 → 条目数。
        quint64 instrumentation = 0;                // 属于 KSword 监控自身、已排除的出现次数。
    };

    // ReportSummaryRow：行为汇总的一行（类别 × 操作类）。
    struct ReportSummaryRow
    {
        QString category;                        // 类别键：file / registry / network / process / service / memory / thread / module / other。
        QString operationClass;                  // 操作类键：create / write / delete …。
        quint64 count = 0;                       // 次数。
        quint64 notable = 0;                     // 其中值得关注的次数（其余为常见系统活动或监控自身）。
        std::map<QString, quint64> operations;   // 原操作键及次数。
    };

    // kReportActivityCategories：活动图的类别数（file registry network process service memory thread other）。
    inline constexpr std::size_t kReportActivityCategories = 8;

    // ReportActivity：按时间分桶的事件数（活动图）；只统计有墙上时间的记录。
    struct ReportActivity
    {
        quint64 startUtc = 0;   // 第一个桶的起点（FILETIME），0 表示没有数据。
        quint64 bucket100ns = 0;// 桶宽（100 纳秒单位）。
        std::vector<std::array<quint64, kReportActivityCategories>> counts; // 每桶各类别的事件数。
        std::vector<quint64> notable; // 每桶值得关注的事件数。
        std::vector<quint64> hits;    // 每桶规则命中数。
    };

    // ReportNetworkRequest：一组网络请求（同一进程、方法、主机、端口、路径合并）。
    struct ReportNetworkRequest
    {
        quint32 pid = 0;        // 发起进程 PID。
        QString processName;    // 发起进程名。
        QString api;            // 打开请求的 API（WinHttpOpenRequest、HttpOpenRequestW …）。
        QString method;         // 请求方法，可能为空。
        QString host;           // 主机，未能关联到连接时为空。
        quint32 port = 0;       // 端口，0 表示未知。
        QString path;           // 请求路径（含查询串）。
        QString hostSource;     // 主机来源键：same-call（同一次调用）/ connect-handle（经连接句柄关联）/ none。
        quint64 count = 0;      // 打开请求的次数。
        quint64 sends = 0;      // 发送次数（WinHttpSendRequest / HttpSendRequest）。
        quint64 bodyBytes = 0;  // 发送的正文字节合计。
        quint64 firstUtc = 0;   // 第一次时间（FILETIME），0 表示未知。
        quint64 lastUtc = 0;    // 最后一次时间。
    };

    // ReportNetworkEndpoint：一个网络对端（地址或主机 + 端口），汇总 API 连接、ETW 网络事件与网络流记录。
    struct ReportNetworkEndpoint
    {
        QString address;        // IP 或主机名。
        QString domain;         // 这个地址对应的域名（解析结果、TLS 服务器名或 HTTP 主机），没有时为空。
        quint32 port = 0;       // 端口，0 表示未知。
        QString scope;          // 范围键：loopback / private / link-local / multicast / public / unspecified / host（主机名）。
        QStringList protocols;  // 协议键：tcp / udp / http。
        QStringList directions; // 方向键：outbound / inbound。
        QStringList sources;    // 来源键：api / etw / network。
        std::set<quint32> pids; // 涉及的进程。
        bool weakPid = false;   // 进程归属只是推测（端口表）。
        quint64 count = 0;      // 记录数。
        quint64 firstUtc = 0;   // 第一次时间。
    };

    // ReportDnsQuery：一个域名解析请求。
    struct ReportDnsQuery
    {
        QString name;           // 请求解析的名字（原文）。
        bool validName = false; // 是否像合法的主机名（纯数字等不是）。
        quint64 count = 0;      // 次数。
        quint64 firstUtc = 0;   // 第一次时间。
        std::set<quint32> pids; // 发起进程。
        QStringList answers;    // 解析得到的地址或别名，去重保序。
        bool failed = false;    // 收到过“域名不存在”之类的失败应答。
    };

    // ReportPackets：网络报文的解码结果；没有抓过报文时 network 为空。
    struct ReportPackets
    {
        std::shared_ptr<const Ksword::Evidence::Net::NetworkConversations> network; // 会话、HTTP、TLS 与域名解析。
        bool incomplete = false;  // 有网络段无法核验，只解码了前面的部分。
        QString error;            // 无法核验的原因（稳定诊断码），可空。
        quint64 lost = 0;         // 采集时已知丢失的报文数。
        bool lossUnknown = false; // 来源报告过丢失但没有给出数量。
        QString captureFile;      // 随报告保存的抓包文件名（与报告同一文件夹），没有保存时为空。
    };

    // ReportNetwork：网络活动汇总。
    struct ReportNetwork
    {
        std::vector<ReportNetworkRequest> requests;   // 网络请求。
        std::vector<ReportNetworkEndpoint> endpoints; // 网络对端。
        std::vector<ReportDnsQuery> dns;              // 域名解析。
        bool truncated = false;                       // 任一清单超过上限，只保留了一部分。
    };

    // ReportHighlight：概要里的一条行为要点（语言无关；HTML 按 key 选句式）。
    struct ReportHighlight
    {
        QString key;             // 要点键：rule-hit / network-request / connect-public / connect-private / connect-loopback / dns /
                                 // process-start / cross-process / file-modified / file-read / registry-persistence / registry-write /
                                 // service-change / module-user / self-memory。
        int severity = -1;       // 只用于 rule-hit：命中规则的最高级别 0..3；其它要点为 -1（事实，不是判定）。
        quint64 count = 0;       // 不同对象的个数。
        quint64 occurrences = 0; // 出现次数合计。
        QStringList samples;     // 最多 5 个示例（显示值）。
    };

    // ReportMemoryCall：内存加载链依据里的一次调用（语言无关）。
    struct ReportMemoryCall
    {
        ReportEventRef event;            // 时间、进程、线程、API 等事件摘要。
        int kind = 0;                    // Ksword::Evidence::MemoryChain::MemoryEventKind 的数值。
        bool baseKnown = false;          // base 是否已采。
        quint64 base = 0;                // 区域基址；线程/上下文类为目标地址。
        bool bytesKnown = false;         // bytes 是否已采。
        quint64 bytes = 0;               // 区域长度。
        bool newProtectionKnown = false; // 新保护是否已采。
        quint32 newProtection = 0;       // 分配初始保护或修改后的保护。
        bool oldProtectionKnown = false; // 旧保护是否已采。
        quint32 oldProtection = 0;       // 修改前的保护。
        bool succeeded = true;           // 调用是否成功。
        bool remote = false;             // 目标是其它进程。
    };

    // ReportMemoryFinding：一条内存加载链结论（语言无关；HTML 按 key 选句式）。
    struct ReportMemoryFinding
    {
        QString key;                     // 模式键：rwx-allocation / write-then-execute / execute-in-loaded-region /
                                         // protection-cycling / sleep-obfuscation / executable-map-view。
        int severity = 1;                // 1 提示、2 可疑、3 高危。
        quint32 pid = 0;                 // 进程 PID。
        quint64 creation = 0;            // 进程创建时间，0 表示未知。
        QString processName;             // 进程名，可能为空。
        bool remote = false;             // 依据里有跨进程操作。
        quint64 regionBase = 0;          // 相关区域基址。
        quint64 regionBytes = 0;         // 相关区域长度，0 表示未知。
        quint64 targetAddress = 0;       // 执行类：线程入口或上下文指令地址。
        quint32 count = 0;               // 次数（含义随模式：来回次数、执行次数、W→X 次数）。
        quint64 firstUtc = 0;            // 依据里最早的时间（FILETIME），0 表示未知。
        quint64 lastUtc = 0;             // 依据里最晚的时间。
        QString attack;                  // MITRE ATT&CK 技术编号。
        std::vector<ReportMemoryCall> calls; // 依据调用（按时间排序，最多 kReportMemoryCallsPerFinding 条）。
        quint32 callsTotal = 0;          // 依据调用总数（可能多于 calls）。
    };

    // ReportStoryStep：行为概览时间线上的一个节点（语言无关；HTML 按 kind 选句式并画出后果分支）。
    struct ReportStoryStep
    {
        QString kind;                    // 节点键：process-start / child-process / network / memory / cross-process /
                                         // file-write / file-read / file-delete / registry-write / service / module / rule。
        quint64 utc = 0;                 // 节点时间（FILETIME），0 表示未知。
        quint32 pid = 0;                 // 所属进程 PID。
        quint64 creation = 0;            // 所属进程创建时间，0 表示未知。
        QString processName;             // 所属进程名。
        int severity = 0;                // 0 事实、1 提示、2 可疑、3 高危（命中规则或加载链级别）。
        int timelineIndex = -1;          // 对应 ReportData::timeline 下标，-1 表示没有。
        int memoryIndex = -1;            // 对应 ReportData::memoryFindings 下标，-1 表示没有。
        int processIndex = -1;           // 对应 ReportData::processes 下标，-1 表示没有。
    };

    // kReportMemoryCallsPerFinding：每条内存加载链保留的依据调用条数上限。
    inline constexpr std::size_t kReportMemoryCallsPerFinding = 64;
    // kReportSignatureEvidence：每条行为签名保留的依据条数上限；全部命中见 hits。
    inline constexpr std::size_t kReportSignatureEvidence = 12;
    // kReportMemoryEventLimit：参与内存加载链分析的调用条数上限（超出后停止收集并在报告里说明）。
    inline constexpr std::size_t kReportMemoryEventLimit = 200000;
    // kReportStoryLimit：行为概览节点上限；其余在完整行为树里查看。
    inline constexpr std::size_t kReportStoryLimit = 80;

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
        std::vector<ReportCrossProcess> crossProcess;  // 跨进程请求（合并后最多 kReportCrossProcessLimit 组）。
        quint64 crossProcessTotal = 0;                 // 跨进程请求总次数（不含同一进程内的操作）。
        std::vector<ReportSelfOperation> selfOperations; // 进程对自己做的线程、内存、上下文类操作。
        quint64 selfOperationTotal = 0;                // 同一进程内操作的总次数。
        std::vector<ReportTimelineItem> timeline;      // 时间线。
        quint64 timelineCandidates = 0;                // 关键行为去重后的总数。
        quint32 timelineLimit = 0;                     // 时间线上限。
        std::vector<ReportRuleHit> hits;               // 命中明细（按时间排序）。
        quint64 hitRowsListed = 0;                     // 已列出的命中记录数（一条记录可命中多条规则）。
        quint32 hitRowLimit = 0;                       // 命中记录上限。
        bool hitsTruncated = false;                    // 命中记录超过上限被截断。
        std::vector<ReportRuleStat> ruleStats;         // 规则统计（按级别、次数排序）。
        std::vector<ReportSignature> signatures;       // 行为签名（按级别、首次时间排序）。
        std::vector<ReportAttackItem> attack;          // ATT&CK 技术（按级别、编号排序）。
        QString attackVersion;                         // ATT&CK 目录版本。
        int score = 0;                                 // 威胁分 0..100，由签名级别计算。
        std::array<ReportIocList, kReportIocKindCount> iocs; // 各类 IOC。
        quint32 iocLimit = 0;                          // 每类 IOC 上限。
        std::vector<ReportSummaryRow> summary;         // 行为汇总。
        std::vector<ReportDroppedFile> droppedFiles;   // 落地文件（按第一次写入时间排序）。
        std::vector<ReportScreenshot> screenshots;     // 窗口截图（按时间排序）。
        bool screenshotsDamaged = false;               // 有截图读取失败或摘要不符。
        quint64 networkFlows = 0;                      // 网络流记录数。
        ReportNetwork network;                         // 网络请求、对端与域名解析。
        ReportPackets packets;                         // 网络报文的解码结果。
        ReportActivity activity;                       // 活动图数据。
        std::vector<ReportHighlight> highlights;       // 行为要点。
        std::map<QString, QString> volumeMap;          // 从采样本身推出的卷设备名 → 盘符（如 \Device\HarddiskVolume5 → C:）。
        std::vector<ReportMemoryFinding> memoryFindings; // 内存加载链结论（按严重程度、时间排序）。
        quint64 memoryEventTotal = 0;                  // 参与内存加载链分析的调用数。
        quint64 memoryEventsInChains = 0;              // 其中出现在加载链依据里的调用数。
        bool memoryEventsTruncated = false;            // 调用过多，超出上限的部分没有参与分析。
        std::vector<ReportStoryStep> story;            // 行为概览时间线节点（按时间排序）。
        quint64 storyCandidates = 0;                   // 行为概览候选节点总数（超出 kReportStoryLimit 的在行为树里）。
        ReportVerdict verdict = ReportVerdict::RulesNotRun; // 总体判定（命中规则与内存加载链两者的最高级别）。
        ReportVerdict ruleVerdict = ReportVerdict::RulesNotRun; // 只按命中规则给出的判定。
        int memoryLevel = 0;                           // 内存加载链的最高级别（0 表示没有结论）。
        bool incomplete = false;                       // 数据不完整。
    };

    // kReportCrossProcessLimit：报告保留的跨进程请求条数上限。
    inline constexpr std::size_t kReportCrossProcessLimit = 500;
    // kReportProcessLimit：进程树节点上限。
    inline constexpr std::size_t kReportProcessLimit = 5000;
    // kReportIocValueLimit：单个 IOC 原文保留的最大字符数（JSON 与 HTML 共用同一份数据）。
    inline constexpr qsizetype kReportIocValueLimit = 32768;
    // kReportRoutinePerKind：每类 IOC 里常见系统活动条目的上限（与值得关注的条目分开计数，不挤占后者）。
    inline constexpr std::size_t kReportRoutinePerKind = 2000;
    // kReportNetworkLimit：网络请求、对端、域名解析各自保留的条目上限。
    inline constexpr std::size_t kReportNetworkLimit = 2000;
    // kReportSelfOperationLimit：同一进程内操作汇总的条目上限（按进程与 API 合并后）。
    inline constexpr std::size_t kReportSelfOperationLimit = 500;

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
    // ReportOperationClass：原操作键（API 分类、ETW “类型/事件名”、网络流键等）归入操作类键。
    // 入参 api：API 导出名，可空，用于细分同一分类里的增删改（如 registry-write 里的 RegDeleteValueW）。
    // 只按完整词匹配（规则见 shared/evidence/BehaviorReportClassify），不认识的键返回 "other"。
    QString ReportOperationClass(const QString& operation, const QString& api = {});
    // ReportActivityCategoryIndex：类别键转活动图下标 0..7（file registry network process service memory thread other）。
    std::size_t ReportActivityCategoryIndex(const QString& category);
    // ReportActivityCategoryKey：活动图下标转类别键；越界返回 "other"。
    QString ReportActivityCategoryKey(std::size_t index);
    // ReportDisplayPath：按 data.volumeMap 把 \Device\HarddiskVolumeN\… 换成盘符写法；不能换算时原样返回。
    QString ReportDisplayPath(const ReportData& data, const QString& path);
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
