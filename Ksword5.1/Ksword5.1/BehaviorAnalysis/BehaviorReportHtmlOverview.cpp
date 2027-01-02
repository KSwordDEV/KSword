#include "BehaviorReportHtmlParts.h"
#include "BehaviorRuleText.h"

#include <algorithm>
#include <map>
#include <utility>

// ============================================================
// BehaviorReportHtmlOverview.cpp
// 作用：HTML 报告的“概要”一节：
// - 判定横幅（只依据命中规则的最高级别；规则没跑时直接写出规则文件的具体问题）；
// - 关键数字（记录、时长、进程、网络、文件改动、规则命中）；
// - 行为要点（值得关注的行为，一条一句，附示例）与监控目标；
// - 数据不完整时的提示。
// 样本内容只经 Writer::value / Writer::text 输出。
// ============================================================

namespace ks::behavior_analysis::report::html
{
namespace
{
    // VerdictSource：判定的中文源文与样式类。
    std::pair<QString, QString> VerdictSource(ReportVerdict verdict)
    {
        switch (verdict)
        {
        case ReportVerdict::High: return {QStringLiteral("发现高危行为"), QStringLiteral("verdict-sev3")};
        case ReportVerdict::Medium: return {QStringLiteral("发现可疑行为"), QStringLiteral("verdict-sev2")};
        case ReportVerdict::Low: return {QStringLiteral("发现低危行为"), QStringLiteral("verdict-sev1")};
        case ReportVerdict::Hint: return {QStringLiteral("有规则提示"), QStringLiteral("verdict-sev0")};
        case ReportVerdict::NoHits: return {QStringLiteral("未命中规则"), QStringLiteral("verdict-clear")};
        case ReportVerdict::RulesNotRun: break;
        }
        return {QStringLiteral("规则没有运行"), QStringLiteral("verdict-sev0")};
    }

    // TargetSourceLabel：目标来源键转中文源文。
    QString TargetSourceLabel(const QString& key)
    {
        const auto text = LookupSource(kTargetSourceTexts, key); // 登记的源文。
        return text.isEmpty() ? QStringLiteral("未记录") : text;
    }

    // SkipReasonText：没有计算哈希的原因（已翻译，未转义）。
    QString SkipReasonText(const Writer& writer, const ReportFileFacts& file)
    {
        const auto source = LookupSource(kSkipReasonTexts, file.skipReason); // 登记的源文。
        QString text = writer.tr(source.isEmpty() ? QStringLiteral("未知") : source); // 原因文字。
        if (file.error != 0)
        {
            text = writer.tr(QStringLiteral("%1（错误 %2）")).arg(text).arg(file.error);
        }
        return text;
    }

    // SignatureText：签名结论（已翻译，未转义）。
    QString SignatureText(const Writer& writer, const ReportFileFacts& file)
    {
        if (!file.signatureEvaluated)
        {
            return writer.tr(QStringLiteral("签名没有校验"));
        }
        if (!file.hasSignature)
        {
            return writer.tr(QStringLiteral("没有签名"));
        }
        const auto publisher = file.publisher.isEmpty() ? writer.tr(QStringLiteral("发布者未知")) : file.publisher; // 发布者。
        return file.trusted ? writer.tr(QStringLiteral("有签名，系统信任（%1）")).arg(publisher)
            : writer.tr(QStringLiteral("有签名，系统不信任（%1）")).arg(publisher);
    }

    // MethodText：监控方式（已翻译，未转义）。
    QString MethodText(const Writer& writer, const ReportCapture& capture)
    {
        const auto source = LookupSource(kMethodTexts, capture.methodKey); // 登记的源文。
        QString text = writer.tr(source.isEmpty() ? QStringLiteral("未知") : source); // 方式名。
        if (capture.mixedEtw)
        {
            text += QStringLiteral(" · ") + writer.tr(QStringLiteral("另采集 ETW"));
        }
        if (capture.network)
        {
            text += QStringLiteral(" · ") + writer.tr(QStringLiteral("另采集网络流量"));
        }
        if (capture.multiProcess)
        {
            text += QStringLiteral(" · ") + writer.tr(QStringLiteral("多进程"));
        }
        return text;
    }

    // EndText：读取终态说明（已翻译，未转义）。
    QString EndText(const Writer& writer, SegmentEnd end)
    {
        switch (end)
        {
        case SegmentEnd::Complete: return writer.tr(QStringLiteral("采样已完整读取并核验。"));
        case SegmentEnd::IncompleteSample: return writer.tr(QStringLiteral("采样还没有结束，报告只包含已保存并核验的部分。"));
        case SegmentEnd::Truncated: return writer.tr(QStringLiteral("采样文件末尾不完整，报告只包含之前已核验的部分。"));
        case SegmentEnd::Invalid: return writer.tr(QStringLiteral("采样数据有损坏，报告只包含损坏位置之前的部分。"));
        case SegmentEnd::InvalidCheckpoint: return writer.tr(QStringLiteral("采样检查点无法核验，报告只包含之前已核验的部分。"));
        case SegmentEnd::PreviewLimit: return writer.tr(QStringLiteral("读取达到上限，报告只包含前一部分。"));
        default: break;
        }
        return writer.tr(QStringLiteral("采样没有完整读取（%1）。")).arg(ReportEndKey(end));
    }

    // DurationMs：最后一条事件减开始时间（毫秒），无法计算时返回 -1。
    qint64 DurationMs(const ReportCapture& capture)
    {
        if (capture.startUtc == 0 || capture.lastEventUtc < capture.startUtc)
        {
            return -1;
        }
        return static_cast<qint64>((capture.lastEventUtc - capture.startUtc) / 10000ULL);
    }

    // FindHighlight：按键找行为要点，没有返回 nullptr。
    const ReportHighlight* FindHighlight(const ReportData& data, const QString& key)
    {
        for (const auto& highlight : data.highlights)
        {
            if (highlight.key == key)
            {
                return &highlight;
            }
        }
        return nullptr;
    }

    // Tile：一个关键数字（label / value / sub 都已转义）。
    QString Tile(const QString& label, const QString& value, const QString& sub)
    {
        return QStringLiteral("<div class=\"tile\"><span class=\"k\">") + label + QStringLiteral("</span><span class=\"n\">")
            + value + QStringLiteral("</span><span class=\"s\">") + sub + QStringLiteral("</span></div>");
    }

    // AppendVerdict：判定横幅；规则没跑时写出规则文件的具体问题与处理办法。
    void AppendVerdict(Writer& writer, const ReportData& data)
    {
        const auto [verdictSource, verdictClass] = VerdictSource(data.verdict); // 判定源文与样式。
        QString verdict = writer.tr(verdictSource); // 判定文字。
        if (data.incomplete)
        {
            verdict += writer.tr(QStringLiteral("（数据不完整）"));
        }
        QString sub = writer.label(QStringLiteral("判定取命中规则与内存加载链两者的最高级别，下面的行为要点是记录到的事实。")); // 说明行。
        if (data.ruleVerdict == ReportVerdict::RulesNotRun)
        {
            // 规则没运行：不论判定来自哪里，都写出规则的问题与处理办法。
            const QString ruleIssue = data.coverage.behaviorState == SegmentBehaviorState::Failed
                ? writer.text(RuleProfileErrorText(data.coverage.behaviorError, writer.texts()))
                    + QStringLiteral("<br>") + writer.label(QStringLiteral("在规则管理里修正规则文件后，重新导出报告。"))
                : writer.label(QStringLiteral("这次读取没有运行规则。")); // 规则问题。
            sub = data.verdict == ReportVerdict::RulesNotRun ? ruleIssue
                : writer.label(QStringLiteral("判定来自内存加载链；规则没有运行：")) + ruleIssue;
        }
        // 威胁分：规则没有运行且没有内存结论时不给分，避免把“没分析”写成 0 分。
        const bool scored = data.ruleVerdict != ReportVerdict::RulesNotRun || !data.signatures.empty(); // 是否有计分依据。
        const QString score = scored ? QStringLiteral("<a class=\"score\" style=\"color:inherit;text-decoration:none\" href=\"#rules\">")
            + QString::number(data.score) + QStringLiteral("<small>/100</small></a>") : QString(); // 分数（点击看得分构成）。
        writer.raw(QStringLiteral("<div class=\"%1\">").arg(verdictClass) + score + writer.text(verdict)
            + QStringLiteral("<span class=\"verdict-sub\">") + sub + QStringLiteral("</span></div>\n"));
    }

    // AppendTiles：关键数字。
    void AppendTiles(Writer& writer, const ReportData& data)
    {
        // 1) 记录：全部通道行数；副标题为值得关注的记录数。
        quint64 total = 0; // 记录合计。
        for (const auto& lane : data.coverage.lanes)
        {
            total += lane.rows;
        }
        const quint64 routine = data.coverage.routineRows + data.coverage.instrumentationRows; // 折叠与排除的记录。
        const quint64 notable = data.coverage.rowsVisited > routine ? data.coverage.rowsVisited - routine : 0; // 值得关注的记录。
        QString tiles = QStringLiteral("<div class=\"tiles\">"); // 关键数字。
        tiles += Tile(writer.label(QStringLiteral("记录")), Writer::number(total),
            writer.text(writer.tr(QStringLiteral("值得关注 %1 条")).arg(Writer::number(notable))));
        // 2) 时长与监控方式。
        const auto duration = DurationMs(data.capture); // 时长毫秒。
        tiles += Tile(writer.label(QStringLiteral("时长")), duration >= 0 ? writer.text(ReportDurationText(static_cast<quint64>(duration)))
            : writer.label(QStringLiteral("未知")), writer.text(MethodText(writer, data.capture)));
        // 3) 进程与跨进程操作。
        tiles += Tile(writer.label(QStringLiteral("进程")), Writer::number(data.processes.size()),
            writer.text(writer.tr(QStringLiteral("跨进程操作 %1 次")).arg(Writer::number(data.crossProcessTotal))));
        // 4) 网络：请求种类与对端个数。
        tiles += Tile(writer.label(QStringLiteral("网络请求")), Writer::number(data.network.requests.size()),
            writer.text(writer.tr(QStringLiteral("对端 %1 个，域名 %2 个")).arg(Writer::number(data.network.endpoints.size()),
                Writer::number(data.network.dns.size()))));
        // 5) 文件改动与读取。
        const auto* modified = FindHighlight(data, QStringLiteral("file-modified")); // 文件改动要点。
        const auto* read = FindHighlight(data, QStringLiteral("file-read")); // 文件读取要点。
        tiles += Tile(writer.label(QStringLiteral("文件改动")), Writer::number(modified ? modified->count : 0),
            writer.text(writer.tr(QStringLiteral("读取非系统文件 %1 个")).arg(Writer::number(read ? read->count : 0))));
        // 6) 规则命中。
        const bool rulesRan = data.coverage.behaviorState == SegmentBehaviorState::Ready; // 规则是否运行。
        tiles += Tile(writer.label(QStringLiteral("规则命中")), rulesRan ? Writer::number(data.ruleStats.size())
            : writer.label(QStringLiteral("未运行")), rulesRan
                ? writer.text(writer.tr(QStringLiteral("命中记录 %1 条")).arg(Writer::number(data.hitRowsListed)))
                : writer.label(QStringLiteral("见上方说明")));
        writer.raw(tiles + QStringLiteral("</div>\n"));
    }

    // AppendHighlights：行为要点列表；规则命中的示例换成规则标题。
    void AppendHighlights(Writer& writer, const ReportData& data)
    {
        writer.raw(QStringLiteral("<h3>") + writer.label(QStringLiteral("行为要点")) + QStringLiteral("</h3>\n"));
        if (data.highlights.empty())
        {
            writer.note(writer.label(QStringLiteral("没有发现值得关注的行为。常见系统活动已折叠在“文件与系统活动”里。")));
        }
        else
        {
            std::map<QString, QString> titles; // 规则 ID → 标题。
            for (const auto& stat : data.ruleStats)
            {
                const auto& title = writer.chinese() && !stat.titleZh.isEmpty() ? stat.titleZh : stat.title; // 按语言选标题。
                titles.emplace(stat.ruleId, title.isEmpty() ? stat.ruleId : title);
            }
            QString list = QStringLiteral("<ul class=\"hl\">"); // 要点列表。
            for (const auto& highlight : data.highlights)
            {
                const auto source = LookupSource(kHighlightTexts, highlight.key); // 句式源文。
                if (source.isEmpty())
                {
                    continue;
                }
                const bool severe = (highlight.key == QLatin1String("rule-hit") || highlight.key == QLatin1String("memory-chain"))
                    && highlight.severity >= 3; // 高危要点用红点。
                const bool quiet = highlight.key == QLatin1String("self-memory") && data.memoryFindings.empty(); // 没有加载链时自身操作用灰点。
                const QString open = severe ? QStringLiteral("<li class=\"sev3\">")
                    : quiet ? QStringLiteral("<li class=\"quiet\">") : QStringLiteral("<li>"); // 带圆点样式的开始标记。
                QString line = writer.text(writer.tr(source).arg(Writer::number(highlight.count), Writer::number(highlight.occurrences))); // 句子。
                if (highlight.key == QLatin1String("rule-hit") || highlight.key == QLatin1String("memory-chain"))
                {
                    line += QStringLiteral(" ") + writer.severityBadge(highlight.severity);
                }
                QStringList samples; // 示例（已转义）。
                for (const auto& sample : highlight.samples)
                {
                    // 内存加载链：示例是结论下标，写成“级别 标题 · 区域”，链接到内存一节。
                    if (highlight.key == QLatin1String("memory-chain"))
                    {
                        const auto index = sample.toULongLong(); // 结论下标。
                        if (index < data.memoryFindings.size())
                        {
                            const auto& finding = data.memoryFindings[static_cast<std::size_t>(index)]; // 加载链结论。
                            samples.append(QStringLiteral("<a href=\"#memory\">") + MemoryFindingTitle(writer, finding) + QStringLiteral("</a> · ")
                                + MemoryRegionText(writer, finding.regionBase, finding.regionBytes));
                        }
                        continue;
                    }
                    const auto found = titles.find(sample); // 规则标题。
                    const auto shown = highlight.key == QLatin1String("rule-hit") && found != titles.end() ? found->second
                        : ReportDisplayPath(data, sample); // 显示值。
                    samples.append(writer.value(shown, 300));
                }
                if (highlight.count > static_cast<quint64>(highlight.samples.size()))
                {
                    const auto rest = highlight.count - static_cast<quint64>(highlight.samples.size()); // 未列出的个数。
                    samples.append(writer.text(writer.tr(QStringLiteral("另有 %1 个")).arg(Writer::number(rest))));
                }
                list += open + line + QStringLiteral("<span class=\"ex\">")
                    + samples.join(QStringLiteral("<br>")) + QStringLiteral("</span></li>");
            }
            writer.raw(list + QStringLiteral("</ul>\n"));
        }
        // 折叠与排除的说明：让读者知道“少了”的东西去了哪里。
        if (data.coverage.routineRows != 0 || data.coverage.instrumentationRows != 0)
        {
            writer.raw(QStringLiteral("<p class=\"small\">") + writer.text(writer.tr(
                QStringLiteral("已折叠 %1 条常见系统活动（系统模块、注册表读取等），排除 %2 条 KSword 监控自身的记录。进程对自身的内存操作按区域另行分析，见“内存与代码执行”。"))
                .arg(Writer::number(data.coverage.routineRows), Writer::number(data.coverage.instrumentationRows))) + QStringLiteral("</p>\n"));
        }
    }

    // AppendTargetTable：监控目标、哈希、签名、方式、时间与目标状态。
    void AppendTargetTable(Writer& writer, const ReportData& data)
    {
        const auto& target = data.target; // 目标。
        const auto& capture = data.capture; // 监控方式与时间。
        const auto unknown = writer.label(QStringLiteral("未知")); // “未知”。
        writer.raw(QStringLiteral("<h3>") + writer.label(QStringLiteral("监控目标")) + QStringLiteral("</h3>\n<table class=\"kv\"><tbody>\n"));
        // 1) 目标身份。
        const auto imagePath = ReportDisplayPath(data, target.imagePath); // 显示路径。
        writer.row(writer.label(QStringLiteral("映像")), !imagePath.isEmpty() ? writer.value(imagePath)
            : !target.name.isEmpty() ? writer.value(target.name) : writer.label(QStringLiteral("未记录")), true);
        writer.row(writer.label(QStringLiteral("PID")), (target.pid != 0 ? QString::number(target.pid) : unknown)
            + QStringLiteral(" <span class=\"small\">") + writer.label(TargetSourceLabel(target.source)) + QStringLiteral("</span>"));
        if (target.creation != 0)
        {
            writer.row(writer.label(QStringLiteral("启动时间")), writer.time(target.creation));
        }
        if (!target.commandLine.isEmpty())
        {
            writer.row(writer.label(QStringLiteral("命令行")), writer.value(target.commandLine), true);
        }
        if (const auto identity = ProcessDetailParts(writer, target.details); !identity.isEmpty())
        {
            writer.row(writer.label(QStringLiteral("运行身份")), identity.join(QStringLiteral(" · ")));
        }
        if (const auto parent = ParentText(writer, data, target.details); !parent.isEmpty())
        {
            writer.row(writer.label(QStringLiteral("父进程")), parent);
        }
        // 2) 哈希与签名：导出时现算，没有计算时写明原因。
        const auto& file = target.file; // 文件事实。
        writer.row(writer.text(QStringLiteral("SHA-256")),
            file.computed ? writer.value(file.sha256) : writer.text(SkipReasonText(writer, file)), file.computed);
        if (file.computed)
        {
            writer.row(writer.label(QStringLiteral("签名")), writer.text(SignatureText(writer, file)));
        }
        if (file.size >= 0)
        {
            writer.row(writer.label(QStringLiteral("文件大小")), writer.text(writer.tr(QStringLiteral("%1 字节")).arg(Writer::number(static_cast<quint64>(file.size)))));
        }
        // 3) 开始时间、计划时长、目标状态（状态键与 JSON 的 capture.target_state 相同）。
        writer.row(writer.label(QStringLiteral("开始时间")), capture.startUtc != 0 ? writer.time(capture.startUtc) : unknown);
        if (capture.requestedDurationMs)
        {
            writer.row(writer.label(QStringLiteral("计划时长")), *capture.requestedDurationMs == 0
                ? writer.label(QStringLiteral("直到手动停止或目标退出"))
                : writer.text(ReportDurationText(*capture.requestedDurationMs)));
        }
        const auto stateSource = LookupSource(kTargetStateTexts, capture.targetState.isEmpty() ? QStringLiteral("unknown") : capture.targetState); // 状态源文。
        QString state = writer.label(stateSource.isEmpty() ? QStringLiteral("没有记录") : stateSource); // 状态文字。
        if (capture.targetState == QLatin1String("exited") && capture.exitCode)
        {
            state += writer.text(writer.tr(QStringLiteral("，退出码 %1")).arg(*capture.exitCode));
        }
        writer.row(writer.label(QStringLiteral("目标状态")), state);
        writer.raw(QStringLiteral("</tbody></table>\n"));
        if (file.computed)
        {
            writer.raw(QStringLiteral("<p class=\"small\">") + writer.text(writer.tr(QStringLiteral("哈希与签名在导出时按当前磁盘文件计算（%1），文件在采样之后可能已被修改。"))
                .arg(ReportFiletimeText(file.computedUtc))) + QStringLiteral("</p>\n"));
        }
    }

    // AppendCoverageNotes：只在数据不完整时给出提示；完整时一句带过。
    void AppendCoverageNotes(Writer& writer, const ReportData& data)
    {
        const auto& coverage = data.coverage; // 覆盖范围。
        if (coverage.end != SegmentEnd::Complete)
        {
            writer.note(writer.text(EndText(writer, coverage.end)), true);
        }
        if (coverage.mixed && coverage.mixed->etwEnd != SegmentEnd::Complete)
        {
            writer.note(writer.text(writer.tr(QStringLiteral("ETW 通道没有完整读取（%1）。")).arg(ReportEndKey(coverage.mixed->etwEnd))), true);
        }
        if (coverage.network && coverage.network->end != SegmentEnd::Complete)
        {
            writer.note(writer.text(writer.tr(QStringLiteral("网络通道没有完整读取（%1）。")).arg(ReportEndKey(coverage.network->end))), true);
        }
        if (coverage.projectReadFailed)
        {
            writer.note(writer.label(QStringLiteral("无法读取项目清单，项目标题与机器标识可能缺失。")), true);
        }
        if (coverage.qtArchiveDropped && *coverage.qtArchiveDropped != 0)
        {
            writer.note(writer.text(writer.tr(QStringLiteral("采集时有 %1 条记录没能写入。")).arg(*coverage.qtArchiveDropped)), true);
        }
        if (coverage.etwRowsUndecoded != 0)
        {
            writer.note(writer.text(writer.tr(QStringLiteral("有 %1 条 ETW 记录没能解码字段，报告里不含这些记录的内容。"))
                .arg(coverage.etwRowsUndecoded)), true);
        }
        if (!coverage.iocFromWindowOnly && coverage.rowsDiscarded != 0)
        {
            writer.note(writer.text(writer.tr(QStringLiteral("有 %1 条记录所在的段没有通过核验，未计入。")).arg(coverage.rowsDiscarded)), true);
        }
        AppendWindowOnlyNote(writer, data);
        if (data.capture.apiPlanJson.isEmpty() && data.capture.etwPlanJson.isEmpty())
        {
            writer.note(writer.label(QStringLiteral("采样没有保存采集计划，监控方式与计划时长未记录。")));
        }
        if (!data.incomplete)
        {
            writer.raw(QStringLiteral("<p class=\"small\">") + writer.label(QStringLiteral("采样已完整读取并核验。")) + QStringLiteral("</p>\n"));
        }
    }
}

// 概要：判定 → 关键数字 → 行为要点 | 监控目标 → 数据完整性。
void AppendOverviewSection(Writer& writer, const ReportData& data)
{
    writer.raw(QStringLiteral("<section id=\"summary\"><h2>") + writer.label(QStringLiteral("概要")) + QStringLiteral("</h2>\n"));
    AppendVerdict(writer, data);
    AppendTiles(writer, data);
    writer.raw(QStringLiteral("<div class=\"cols\"><div>\n"));
    AppendHighlights(writer, data);
    writer.raw(QStringLiteral("</div><div>\n"));
    AppendTargetTable(writer, data);
    writer.raw(QStringLiteral("</div></div>\n"));
    AppendCoverageNotes(writer, data);
    writer.raw(QStringLiteral("</section>\n"));
}
}
