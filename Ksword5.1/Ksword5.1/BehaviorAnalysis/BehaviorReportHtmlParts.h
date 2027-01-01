#pragma once

// ============================================================
// BehaviorReportHtmlParts.h
// 作用：HTML 报告各分节共用的书写器（仅供 BehaviorReportHtml*.cpp 使用）。
// - Writer 持有冻结的词条快照与输出缓冲；
// - label() 翻译并转义固定标签，value() 转义并截断样本原文；
// - 各分节函数只调用 Writer，不直接拼接未转义的样本内容。
// ============================================================

#include "BehaviorReportHtml.h"

#include <QString>

#include <cstddef>

namespace ks::behavior_analysis::report::html
{
    // kValueLimit：HTML 里单个样本值显示的最大字符数，超出截断并注明（完整值在 JSON）。
    inline constexpr qsizetype kValueLimit = 4096;
    // kIocRowsShown：HTML 每类 IOC 最多显示的行数。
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
        {"etw-context", u"ETW 上下文"},
        {"monitor-file", u"监控文件访问"}};

    // kOperationTexts：操作类。
    inline constexpr KeyText kOperationTexts[] = {
        {"create", u"创建"},
        {"write", u"写入"},
        {"delete", u"删除"},
        {"rename", u"重命名或移动"},
        {"copy", u"复制"},
        {"open", u"打开"},
        {"read", u"读取"},
        {"query", u"查询"},
        {"start", u"启动"},
        {"exit", u"退出"},
        {"load", u"加载"},
        {"connect", u"连接"},
        {"dns", u"域名解析"},
        {"request", u"网络请求"},
        {"control", u"控制"},
        {"allocate", u"分配内存"},
        {"protect", u"修改内存保护"},
        {"apc", u"排队 APC"},
        {"map", u"映射内存"},
        {"context", u"读写线程上下文"},
        {"suspend-resume", u"挂起或恢复"},
        {"free", u"释放内存"},
        {"unmap", u"解除映射"},
        {"restore", u"恢复线程上下文"},
        {"unload", u"卸载"},
        {"open-or-create", u"打开或创建"},
        {"prepare", u"创建请求对象"},
        {"send", u"请求发送调用"},
        {"session", u"指定连接目标"},
        {"flow", u"网络流"},
        {"hook", u"挂钩"}};

    // 采集限制的用户可读说明，与归档读取终态分开。
    inline constexpr KeyText kCaptureLimits[] = {
        {"unknown", u"覆盖范围未知"},
        {"stopped", u"采集提前停止"},
        {"handoff", u"交接未完成"},
        {"partial-hooks", u"部分 API 未覆盖"},
        {"errors", u"采集出现错误"},
        {"drops", u"记录丢失"}};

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
        {"request_paths", u"请求路径（主机未确认）"},
        {"hashes", u"哈希"},
        {"processes", u"进程"},
        {"command_lines", u"命令行"},
        {"services", u"服务"},
        {"modules", u"模块"}};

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

    // Writer：HTML 书写器。
    class Writer final
    {
    public:
        // 构造：texts 为 UI 线程冻结的词条快照。
        explicit Writer(const ks::i18n::SourceTextSnapshot& texts);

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
        // severityBadge：级别徽标（文字 + 颜色双编码）。
        QString severityBadge(int severity) const;
        // categoryLabel：类别键转翻译后的类别名（已转义）。
        QString categoryLabel(const QString& key) const;
        // operationLabel：操作类键转翻译后的名称（已转义）。
        QString operationLabel(const QString& key) const;
        // eventLabel：事件名；内核回调等稳定键翻译，其余原样转义。
        QString eventLabel(const ReportEventRef& event) const;
        // processLabel：进程名 + PID（已转义）。
        QString processLabel(quint32 pid, const QString& name) const;
        // note：输出一段说明（class 为 note 或 note warn）。
        void note(const QString& escapedText, bool warning = false);
        // row：输出键值表的一行（th 为已转义标签，td 为已转义值，valueClass 为空或 "v"）。
        void row(const QString& escapedLabel, const QString& escapedValue, bool monospace = false);
        // raw：追加固定标记（只允许源码里的字面量或已转义内容）。
        void raw(const QString& markup);
        // out：输出缓冲。
        QString& out();

    private:
        const ks::i18n::SourceTextSnapshot& m_texts; // 冻结的词条快照。
        QString m_out; // 输出缓冲。
    };

    // AppendProcessSection：进程树、跨进程操作与时间线。
    void AppendProcessSection(Writer& writer, const ReportData& data);
    // AppendRulesSection：规则命中统计与证据明细。
    void AppendRulesSection(Writer& writer, const ReportData& data);
    // AppendIocSection：行为汇总与 IOC 清单。
    void AppendIocSection(Writer& writer, const ReportData& data);
    // AppendWindowOnlyNote：数据没有覆盖全部记录时的统一说明。
    void AppendWindowOnlyNote(Writer& writer, const ReportData& data);
}
