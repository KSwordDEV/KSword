#pragma once

// ============================================================
// BehaviorReportHtmlParts.h
// 作用：HTML 报告各分节共用的书写器与键名翻译表（仅供 BehaviorReportHtml*.cpp 使用）。
// - Writer 持有冻结的词条快照、时间原点与输出缓冲；
// - label() 翻译并转义固定标签，value() 转义并截断样本原文；
// - 各分节函数只调用 Writer，不直接拼接未转义的样本内容。
// 稳定键（操作类、来源、关注原因、地址范围、目标状态…）与 JSON 完全相同，这里只负责翻译。
// ============================================================

#include "BehaviorReportHtml.h"

#include <QString>
#include <QStringList>

#include <cstddef>

namespace ks::behavior_analysis::report::html
{
    // kValueLimit：HTML 里单个样本值显示的最大字符数，超出截断并注明（完整值在 JSON）。
    inline constexpr qsizetype kValueLimit = 4096;
    // kIocRowsShown：HTML 每类清单最多显示的行数。
    inline constexpr std::size_t kIocRowsShown = 1000;
    // kHitsShown：HTML 最多显示的命中明细条数。
    inline constexpr std::size_t kHitsShown = 1000;

    // KeyText：稳定键 → 中文源文（显示时经词条快照翻译）。
    struct KeyText
    {
        const char* key;        // 稳定键。
        const char16_t* source; // 中文源文。
    };

    // LookupSource：查表取中文源文；没有登记时返回空串。
    template<std::size_t N>
    QString LookupSource(const KeyText (&table)[N], const QString& key)
    {
        for (const auto& item : table)
        {
            if (key == QLatin1String(item.key))
            {
                return QString::fromUtf16(item.source);
            }
        }
        return {};
    }

    // kTargetSourceTexts：监控目标的来源。
    inline constexpr KeyText kTargetSourceTexts[] = {
        {"api-plan", u"API 采集计划"},
        {"etw-plan", u"ETW 采集计划"},
        {"startup", u"启动回执"},
        {"process-tree", u"进程树中最早的进程"}};

    // kSkipReasonTexts：没有计算目标哈希的原因。
    inline constexpr KeyText kSkipReasonTexts[] = {
        {"disabled", u"导出时没有计算哈希。"},
        {"no-path", u"采样没有记录目标映像路径。"},
        {"unc", u"目标路径是网络路径，导出时不访问它。"},
        {"device", u"目标路径是设备路径，导出时不访问它。"},
        {"relative", u"目标路径不是完整的本地路径，导出时不访问它。"},
        {"remote-drive", u"目标在网络驱动器上，导出时不访问它。"},
        {"link", u"目标路径经过链接或联接目录，导出时不访问它。"},
        {"cloud", u"目标是云端占位文件，读取会触发下载，导出时不访问它。"},
        {"missing", u"目标文件已不在原位置。"},
        {"read-failed", u"读取目标文件失败。"},
        {"canceled", u"计算哈希时已取消。"}};

    // kMethodTexts：监控方式。
    inline constexpr KeyText kMethodTexts[] = {
        {"api-cooperative", u"API 监控（合作管道）"},
        {"api-attach", u"API 监控（附加到进程）"},
        {"api-jsonl-follow", u"API 监控（跟随日志文件）"},
        {"api-jsonl-import", u"API 监控（导入的日志）"},
        {"etw-only", u"仅 ETW"},
        {"etw-kernel", u"ETW 内核系统调用"},
        {"callback", u"内核回调"}};

    // kCategoryTexts：行为类别。
    inline constexpr KeyText kCategoryTexts[] = {
        {"file", u"文件"},
        {"registry", u"注册表"},
        {"network", u"网络"},
        {"process", u"进程"},
        {"service", u"服务"},
        {"memory", u"内存"},
        {"thread", u"线程"},
        {"other", u"其他事件"}};

    // kOperationTexts：操作类（键与 shared/evidence/BehaviorReportClassify 的 OperationClassKey 一致）。
    inline constexpr KeyText kOperationTexts[] = {
        {"create", u"创建"},
        {"write", u"写入"},
        {"delete", u"删除"},
        {"rename", u"重命名或移动"},
        {"copy", u"复制"},
        {"open", u"打开"},
        {"read", u"读取"},
        {"query", u"查询"},
        {"enumerate", u"枚举"},
        {"close", u"关闭"},
        {"start", u"启动"},
        {"exit", u"退出"},
        {"load", u"加载"},
        {"unload", u"卸载"},
        {"connect", u"连接"},
        {"send", u"发送"},
        {"receive", u"接收"},
        {"dns", u"域名解析"},
        {"request", u"网络请求"},
        {"control", u"控制"},
        {"allocate", u"分配内存"},
        {"free", u"释放内存"},
        {"protect", u"修改内存保护"},
        {"apc", u"排队 APC"},
        {"map", u"映射内存"},
        {"unmap", u"取消映射"},
        {"context", u"读写线程上下文"},
        {"suspend-resume", u"挂起或恢复"},
        {"hook", u"挂钩"},
        {"other", u"其他"}};

    // kReasonTexts：常见系统活动的折叠原因。
    inline constexpr KeyText kReasonTexts[] = {
        {"system-module", u"系统模块"},
        {"installed-software", u"已安装软件"},
        {"module-probe", u"模块与系统资源文件"},
        {"system-file", u"Windows 目录下的文件"},
        {"directory", u"目录"},
        {"device", u"设备"},
        {"registry-read", u"注册表读取"},
        {"unresolved-key", u"未能解析的键路径"},
        {"service-query", u"打开或查询服务"},
        {"system-mutex", u"系统组件的互斥体"},
        {"module-query", u"查询已加载模块"},
        {"local-address", u"本机地址"},
        {"special-address", u"组播或自动配置地址"},
        {"not-a-host-name", u"不是主机名"},
        {"empty", u"对象为空"},
        {"self-process", u"进程对自身的操作"},
        {"target-unknown", u"目标不明的内存操作"},
        {"system-query", u"系统与进程查询"},
        {"thread-lifecycle", u"线程启动与退出"},
        {"other-event", u"其他系统事件"}};

    // kSourceTexts：记录来源。
    inline constexpr KeyText kSourceTexts[] = {
        {"api", u"API"},
        {"etw", u"ETW"},
        {"network", u"网络流量"},
        {"callback", u"内核回调"},
        {"file-artifact", u"落地文件"},
        {"process-image", u"进程映像"},
        {"export", u"导出时计算"}};

    // kScopeTexts：地址范围。
    inline constexpr KeyText kScopeTexts[] = {
        {"loopback", u"本机"},
        {"private", u"内网"},
        {"link-local", u"自动配置地址"},
        {"multicast", u"组播"},
        {"public", u"公网"},
        {"unspecified", u"未指定"},
        {"host", u"主机名"}};

    // kTargetStateTexts：目标在监控结束时的状态。
    inline constexpr KeyText kTargetStateTexts[] = {
        {"exited", u"已退出"},
        {"running", u"监控结束时仍在运行"},
        {"unknown", u"没有记录"}};

    // kIntegrityTexts：进程完整性级别。
    inline constexpr KeyText kIntegrityTexts[] = {
        {"untrusted", u"不受信任"},
        {"low", u"低"},
        {"medium", u"中"},
        {"medium-plus", u"中高"},
        {"high", u"高"},
        {"system", u"系统"},
        {"protected", u"受保护"}};

    // kHostSourceTexts：网络请求的主机从哪里来。
    inline constexpr KeyText kHostSourceTexts[] = {
        {"same-call", u"同一次调用"},
        {"connect-handle", u"按连接句柄关联"},
        {"none", u"没有关联到连接"}};

    // kEventTexts：需要翻译的稳定事件键（其余事件名原样显示）。
    inline constexpr KeyText kEventTexts[] = {
        {"callback-process-create", u"进程创建（内核回调）"},
        {"callback-thread-notify", u"线程通知（内核回调）"},
        {"callback-object-handle", u"句柄操作（内核回调）"},
        {"callback-entry", u"回调进入前观察"},
        {"process-activity", u"进程活动分析"}};

    // kIocKindTexts：IOC 种类标题（键与 ReportIocKindKey 一致）。
    inline constexpr KeyText kIocKindTexts[] = {
        {"files", u"文件"},
        {"registry", u"注册表"},
        {"domains", u"域名"},
        {"ips", u"IP 地址"},
        {"urls", u"网络请求地址"},
        {"hashes", u"哈希"},
        {"processes", u"进程映像"},
        {"command_lines", u"命令行"},
        {"services", u"服务"},
        {"modules", u"模块"},
        {"mutexes", u"互斥体"}};

    // kRuleSourceTexts：规则来源（空键表示 KSword 自带）。
    inline constexpr KeyText kRuleSourceTexts[] = {
        {"", u"KSword 自带"},
        {"ksword-sandbox", u"KSword 沙箱规则库"},
        {"ksword-api-caller", u"KSword 调用方检查"},
        {"ksword-security-mitigations", u"KSword 缓解策略检查"},
        {"sigma", u"Sigma"},
        {"yara-forge", u"YARA Forge"}};

    // kEvidenceTexts：证据级别。
    inline constexpr KeyText kEvidenceTexts[] = {
        {"reported-api-return", u"API 返回确认"},
        {"classified-api-observation", u"调用观察"},
        {"sandbox-rule-signal", u"规则信号"},
        {"api-caller-anomaly", u"调用方异常"},
        {"reported-executable-memory-candidate", u"API 返回确认（可执行内存）"},
        {"reported-cross-process-request", u"API 返回确认（跨进程请求）"},
        {"sigma-event-match", u"来源规则命中"},
        {"schema-checked-provider-report", u"系统报告"}};

    // kHighlightTexts：行为要点的句式（%1 为对象个数，%2 为出现次数）。
    inline constexpr KeyText kHighlightTexts[] = {
        {"rule-hit", u"命中 %1 条规则，共 %2 条记录"},
        {"memory-chain", u"内存加载链 %1 条，涉及 %2 次调用"},
        {"network-request", u"发出 %1 种网络请求，共 %2 次"},
        {"connect-remote", u"连接 %1 个公网地址或主机"},
        {"connect-private", u"连接 %1 个内网地址"},
        {"connect-loopback", u"连接 %1 个本机端口"},
        {"dns", u"解析 %1 个域名"},
        {"process-start", u"启动 %1 个子进程"},
        {"cross-process", u"对其他进程做了 %1 类操作，共 %2 次"},
        {"file-modified", u"新建、写入、删除或改名 %1 个文件"},
        {"file-read", u"读取 %1 个非系统文件"},
        {"registry-persistence", u"写入 %1 处自启动或服务类注册表位置"},
        {"registry-write", u"写入 %1 处其他注册表位置"},
        {"dropped-run", u"运行了 %1 个自己写出的文件"},
        {"dropped-program", u"写出 %1 个可执行程序"},
        {"service-change", u"新建、启动或控制 %1 个服务"},
        {"module-user", u"加载 %1 个非系统目录下的模块"},
        {"self-memory", u"对自身进程做了 %2 次内存或线程操作（%1 种 API）"}};

    // Writer：HTML 书写器。
    class Writer final
    {
    public:
        // 构造：texts 为 UI 线程冻结的词条快照。
        explicit Writer(const ks::i18n::SourceTextSnapshot& texts);

        // texts：冻结的词条快照（供规则诊断等共用翻译函数使用）。
        const ks::i18n::SourceTextSnapshot& texts() const;
        // setTimeOrigin：设置相对时间的原点（FILETIME，0 表示没有原点，相对时间退化为绝对时间）。
        void setTimeOrigin(quint64 filetime);
        // tr：翻译固定中文源文，返回未转义文字（可继续 arg 后再交给 text()）。
        QString tr(const QString& source) const;
        // chinese：报告语言是否为简体中文（规则标题按语言选 titleZh 或 title）。
        bool chinese() const;
        // label：翻译并转义固定标签。
        QString label(const QString& source) const;
        // text：转义任意文字（不截断），等同 ReportHtmlText。
        QString text(const QString& plain) const;
        // value：转义样本原文；超过 limit 个字符时截断并附“已截断”说明。空值显示为“—”。
        QString value(const QString& untrusted, qsizetype limit = kValueLimit) const;
        // time：FILETIME 转 UTC 文本（已转义）；0 显示“未知”。
        QString time(quint64 filetime) const;
        // clock：事件时间（FILETIME 显示 UTC，QPC 显示原始刻度，未知显示“未知”）。
        QString clock(const ReportClock& point) const;
        // relative：相对时间原点的偏移（“+0:06.783”），悬停提示里带绝对 UTC；没有原点或时间时退化为 clock。
        QString relative(const ReportClock& point) const;
        // number：数字加千位分隔（1,234,567），语言无关。
        static QString number(quint64 value);
        // severityBadge：级别徽标（文字 + 颜色双编码）。
        QString severityBadge(int severity) const;
        // categoryLabel：类别键转翻译后的类别名（已转义）。
        QString categoryLabel(const QString& key) const;
        // categoryTag：类别圆点 + 类别名（圆点颜色只表示类别，文字用正文颜色）。
        QString categoryTag(const QString& key) const;
        // operationLabel：操作类键转翻译后的名称（已转义）。
        QString operationLabel(const QString& key) const;
        // operationList：多个操作类键转“读取、写入”（已转义）。
        QString operationList(const QStringList& keys) const;
        // sourceList：多个来源键转“API · ETW”（已转义）。
        QString sourceList(const QStringList& keys) const;
        // reasonLabel：折叠原因键的名称（已转义）；未登记的原样显示。
        QString reasonLabel(const QString& key) const;
        // scopeChip：地址范围徽标（已转义）。
        QString scopeChip(const QString& key) const;
        // eventLabel：事件名；内核回调等稳定键翻译，其余原样转义。
        QString eventLabel(const ReportEventRef& event) const;
        // processLabel：进程名 + PID（已转义）。
        QString processLabel(quint32 pid, const QString& name) const;
        // inlineBar：表格里的细条（value / maximum 的比例），只作为读数旁的辅助。
        static QString inlineBar(quint64 value, quint64 maximum);
        // note：输出一段说明（class 为 note 或 note-warn）。
        void note(const QString& escapedText, bool warning = false);
        // row：输出键值表的一行（th 为已转义标签，td 为已转义值）。
        void row(const QString& escapedLabel, const QString& escapedValue, bool monospace = false);
        // raw：追加固定标记（只允许源码里的字面量或已转义内容）。
        void raw(const QString& markup);
        // out：输出缓冲。
        QString& out();

    private:
        const ks::i18n::SourceTextSnapshot& m_texts; // 冻结的词条快照。
        quint64 m_origin = 0; // 相对时间原点（FILETIME）。
        QString m_out; // 输出缓冲。
    };

    // TableHead：输出表头（labels 为已转义的列名）并打开 tbody；cls 为表格样式类，可空。
    void TableHead(Writer& writer, const QStringList& labels, const QString& cls = {});
    // Cell / MonoCell / NumCell：普通单元格、等宽可断行的值单元格、右对齐数字单元格。
    QString Cell(const QString& escaped);
    QString MonoCell(const QString& escaped);
    QString NumCell(quint64 value);
    // ActivityCategoryColor：活动图类别下标 → 类别圆点颜色（固定顺序，不循环）。
    QString ActivityCategoryColor(std::size_t index);

    // AppendOverviewSection：判定、关键数字、行为要点、目标与数据完整性提示。
    void AppendOverviewSection(Writer& writer, const ReportData& data);
    // AppendActivitySection：活动图、类别分布与按操作分类的明细表。
    void AppendActivitySection(Writer& writer, const ReportData& data);
    // AppendTimelineSection：关键行为时间线。
    void AppendTimelineSection(Writer& writer, const ReportData& data);
    // AppendNetworkSection：网络请求、对端与域名解析。
    void AppendNetworkSection(Writer& writer, const ReportData& data);
    // AppendProcessSection：进程树、跨进程操作与同进程操作汇总。
    void AppendProcessSection(Writer& writer, const ReportData& data);
    // AppendRulesSection：行为签名清单（命中规则与内存加载模式）、命中明细与规则来源。
    void AppendRulesSection(Writer& writer, const ReportData& data);
    // AppendAttackSection：ATT&CK 矩阵，按战术分列，格子跳到对应签名。
    void AppendAttackSection(Writer& writer, const ReportData& data);
    // StatTitle：规则统计的标题（按语言选中文或默认标题，未转义）。
    QString StatTitle(const Writer& writer, const ReportRuleStat& stat);
    // SignatureChips：某个进程实例触发的行为签名标签（已转义，带跳转）；没有时为空串。
    // creation 为进程创建时间；任意一边未知（0）时只按 PID 对应。
    QString SignatureChips(const Writer& writer, const ReportData& data, quint32 pid, quint64 creation);
    // ProcessDetailParts：进程身份信息（用户、完整性级别、管理员权限、会话、位数），每项已转义；没采到的不列。
    QStringList ProcessDetailParts(const Writer& writer, const ReportProcessDetails& details);
    // ParentText：启动者的名称、PID 与路径（已转义）；没有记录时为空串。
    QString ParentText(const Writer& writer, const ReportData& data, const ReportProcessDetails& details);
    // AppendPacketTables：网络一节里由报文解码得到的部分（抓包文件、HTTP、TLS、会话）；没有报文时不写任何内容。
    void AppendPacketTables(Writer& writer, const ReportData& data);
    // PacketLeaves：某个进程发往某个对端的 HTTP 请求与 TLS 握手，每条已转义，供行为树挂在对端下面。port 为 0 时不限端口。
    QStringList PacketLeaves(const Writer& writer, const ReportData& data, quint32 pid, const QString& address, quint32 port);
    // ActionCell：事件的“动作”单元格内容（操作类 + API 或事件名，已转义）。
    QString ActionCell(const Writer& writer, const ReportEventRef& event);
    // ObjectCell：事件的“对象”单元格内容（路径、端点或目标进程，已转义）。
    QString ObjectCell(const Writer& writer, const ReportData& data, const ReportEventRef& event);
    // AppendObjectsSection：文件、注册表、模块、服务活动（值得关注的展开，常见活动折叠）。
    void AppendObjectsSection(Writer& writer, const ReportData& data);
    // AppendScreenshotsSection：采集期间保存的窗口截图；没有截图时不写。
    void AppendScreenshotsSection(Writer& writer, const ReportData& data);
    // AppendFilesSection：文件分析：监控目标的静态信息与落地文件。
    void AppendFilesSection(Writer& writer, const ReportData& data);
    // AppendIocDownloads：IOC 清单的 CSV 与 STIX 2.1 下载链接；没有可分享的内容时不写。
    void AppendIocDownloads(Writer& writer, const ReportData& data);
    // AppendIocSection：可分享的 IOC 清单。
    void AppendIocSection(Writer& writer, const ReportData& data);
    // AppendWindowOnlyNote：数据没有覆盖全部记录时的统一说明。
    void AppendWindowOnlyNote(Writer& writer, const ReportData& data);

    // AppendStorySection：行为概览——左侧按时间排列的主线，每个节点向右分出简略的后果分支；
    // 点分支打开完整行为树（锚点与 AppendBehaviorTree 一致）。
    void AppendStorySection(Writer& writer, const ReportData& data);
    // AppendMemorySection：内存与代码执行——每条加载链的结论、区域与依据调用。
    void AppendMemorySection(Writer& writer, const ReportData& data);
    // AppendBehaviorTree：完整行为树（进程 → 类别 → 对象 → 调用），默认隐藏，点概览分支或“打开完整行为树”时显示；
    // 打印时直接展开在正文末尾。不用脚本，靠锚点 :target 显示。
    void AppendBehaviorTree(Writer& writer, const ReportData& data);

    // MemoryFindingTitle：内存加载链结论的短标题（已翻译、已转义）。
    QString MemoryFindingTitle(const Writer& writer, const ReportMemoryFinding& finding);
    // MemoryFindingConsequence：内存加载链结论的后果说明（已翻译、已转义）。
    QString MemoryFindingConsequence(const Writer& writer, const ReportMemoryFinding& finding);
    // MemoryRegionText：区域文字“0x… （N 字节）”（已转义）。
    QString MemoryRegionText(const Writer& writer, quint64 base, quint64 bytes);
    // MemoryCallsTable：加载链依据调用表（时间、调用、地址、长度、保护、结果）。
    void MemoryCallsTable(Writer& writer, const ReportMemoryFinding& finding);
}
