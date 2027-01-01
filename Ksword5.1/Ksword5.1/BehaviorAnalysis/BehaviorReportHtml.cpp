#include "BehaviorReportHtmlParts.h"

#include <QChar>

#include <utility>

// ============================================================
// BehaviorReportHtml.cpp
// 作用：HTML 报告的转义出口、书写器、内嵌样式、页头、“概要与结论”和“技术信息”两节，以及整份文档的组装。
// 约定：
// - 源码里的标记字面量一律以 '<' 开头，样本内容只经 ReportHtmlText / Writer::value 进入元素文本；
// - 不输出 <script>，CSP 禁止一切外部资源；固定浅色、打印友好；级别用文字 + 颜色双编码。
// ============================================================

namespace ks::behavior_analysis::report
{
namespace
{
    // kStyleSheet：内嵌样式（系统字体、浅色、打印时去背景、表头重复、行不跨页）。
    const char kStyleSheet[] = R"KSCSS(
:root{color-scheme:light}
*{box-sizing:border-box}
body{margin:0;background:#f4f5f7;color:#1d2330;font:14px/1.55 "Segoe UI","Microsoft YaHei",sans-serif}
main{max-width:1180px;margin:0 auto;padding:24px}
header,section{background:#fff;border-radius:8px;padding:20px 24px;margin:0 0 16px}
h1{font-size:22px;margin:0 0 6px}
h2{font-size:18px;margin:0 0 12px;padding-bottom:6px;border-bottom:1px solid #d9dde5}
h3{font-size:15px;margin:18px 0 8px}
h4{font-size:14px;margin:0 0 6px}
p{margin:4px 0}
.meta{color:#5b6475;font-size:13px}
nav{display:flex;flex-wrap:wrap;gap:6px 18px;margin-top:10px;font-size:13px}
nav a{color:#2452b8;text-decoration:none}
table{border-collapse:collapse;width:100%;margin:6px 0 10px;font-size:13px}
th,td{border:1px solid #dfe3ea;padding:5px 8px;text-align:left;vertical-align:top}
thead th{background:#eef1f6}
table.kv>tbody>tr>th{width:190px;background:#f6f7fa;font-weight:600}
table.inner{margin:0;width:auto}
table.inner td{border:none;padding:0 16px 0 0}
.v{white-space:pre-wrap;overflow-wrap:anywhere;word-break:break-all;font-family:Consolas,"Courier New",monospace;font-size:12.5px}
.num{text-align:right;white-space:nowrap}
.small{color:#5b6475;font-size:12px}
.note,.note-warn{color:#4a5263;background:#f6f7fa;border-left:3px solid #9aa3b5;padding:6px 10px;margin:8px 0;font-size:13px}
.note-warn{border-left-color:#c27b00;background:#fff8e8;color:#5a3d00}
.verdict-sev3,.verdict-sev2,.verdict-sev1,.verdict-sev0,.verdict-clear{padding:14px 16px;border-radius:8px;border:2px solid;margin-bottom:12px;font-size:18px;font-weight:700}
.badge-sev3,.badge-sev2,.badge-sev1,.badge-sev0{display:inline-block;padding:0 8px;border-radius:10px;font-size:12px;font-weight:600;border:1px solid;white-space:nowrap}
.verdict-sev3,.badge-sev3{color:#a11616;border-color:#d64545;background:#fdecec}
.verdict-sev2,.badge-sev2{color:#8a4b00;border-color:#d98a1c;background:#fff3e0}
.verdict-sev1,.badge-sev1{color:#6b5d00;border-color:#c9b12a;background:#fffbe0}
.verdict-sev0,.badge-sev0{color:#3f4a5c;border-color:#9aa3b5;background:#f1f3f7}
.verdict-clear{color:#1f5f3a;border-color:#5aa77a;background:#eaf6ef}
.trunc{color:#8a4b00;font-family:"Segoe UI","Microsoft YaHei",sans-serif;font-size:12px;white-space:normal}
ul.tree{list-style:none;padding-left:20px;margin:2px 0;border-left:1px dotted #c3c9d4}
ul.treeroot{list-style:none;padding-left:0;margin:4px 0}
ul.tree li,ul.treeroot li{margin:3px 0}
.pname{font-weight:600}
.targetmark{color:#2452b8;font-weight:700}
.hit{border:1px solid #dfe3ea;border-radius:8px;padding:10px 12px;margin:8px 0;break-inside:avoid}
ol.basis{margin:4px 0;padding-left:22px}
footer{color:#5b6475;font-size:12px;text-align:center;padding:8px 0 16px}
@page{size:A4;margin:14mm}
@media print{
body{background:#fff;font-size:11pt}
main{max-width:none;padding:0}
header,section{padding:0;margin:0 0 14px;border-radius:0}
nav{display:none}
thead{display:table-header-group}
tr,.hit,li{break-inside:avoid}
h2,h3,h4{break-after:avoid}
section{break-before:page}
section#summary{break-before:auto}
.note,.note-warn,thead th,table.kv>tbody>tr>th{background:none}
}
)KSCSS";

    // IsBidiOrInvisible：双向控制符与零宽字符（文件名伪装常用），一律替换为可见标记。
    bool IsBidiOrInvisible(char16_t code)
    {
        return code == 0x061C || code == 0x200B || code == 0x200C || code == 0x200D || code == 0x200E || code == 0x200F
            || (code >= 0x202A && code <= 0x202E) || (code >= 0x2060 && code <= 0x2064)
            || (code >= 0x2066 && code <= 0x2069) || code == 0xFEFF;
    }

    // Marker：不可见或危险字符的可见标记 [U+XXXX]。
    QString Marker(char16_t code)
    {
        const auto hex = QString::number(static_cast<uint>(code), 16).toUpper().rightJustified(4, QLatin1Char('0')); // 四位十六进制码位。
        return QStringLiteral("[%1]").arg(QStringLiteral("U+") + hex);
    }

    // SafeLanguage：<html lang> 只接受字母、数字与连字符，其余回退为 zh-CN。
    QString SafeLanguage(const QString& languageId)
    {
        if (languageId.isEmpty() || languageId.size() > 16)
        {
            return QStringLiteral("zh-CN");
        }
        for (const QChar character : languageId)
        {
            const auto code = character.unicode(); // 字符编码。
            const bool allowed = (code >= u'a' && code <= u'z') || (code >= u'A' && code <= u'Z')
                || (code >= u'0' && code <= u'9') || code == u'-';
            if (!allowed)
            {
                return QStringLiteral("zh-CN");
            }
        }
        return languageId;
    }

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
        const auto text = html::LookupSource(html::kTargetSourceTexts, key); // 登记的源文。
        return text.isEmpty() ? QStringLiteral("未记录") : text;
    }

    // SkipReasonText：没有计算哈希的原因（已翻译，未转义）。
    QString SkipReasonText(const html::Writer& writer, const ReportFileFacts& file)
    {
        const auto source = html::LookupSource(html::kSkipReasonTexts, file.skipReason); // 登记的源文。
        QString text = writer.tr(source.isEmpty() ? QStringLiteral("未知") : source); // 原因文字。
        if (file.error != 0)
        {
            text = writer.tr(QStringLiteral("%1（错误 %2）")).arg(text).arg(file.error);
        }
        return text;
    }

    // SignatureText：签名结论（已翻译，未转义）。
    QString SignatureText(const html::Writer& writer, const ReportFileFacts& file)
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
    QString MethodText(const html::Writer& writer, const ReportCapture& capture)
    {
        const auto source = html::LookupSource(html::kMethodTexts, capture.methodKey); // 登记的源文。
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

    // LaneLabel：通道名（已翻译，未转义）。
    QString LaneLabel(const html::Writer& writer, Ksword::BehaviorAnalysis::ProjectEvidenceLane lane, const QString& primaryKind)
    {
        using Lane = Ksword::BehaviorAnalysis::ProjectEvidenceLane;
        switch (lane)
        {
        case Lane::Primary:
            return primaryKind == QLatin1String("api") ? writer.tr(QStringLiteral("API 调用"))
                : primaryKind == QLatin1String("etw") ? writer.tr(QStringLiteral("ETW 事件")) : writer.tr(QStringLiteral("主记录"));
        case Lane::MixedEtw: return writer.tr(QStringLiteral("ETW 事件（混合采集）"));
        case Lane::NetworkTraffic: return writer.tr(QStringLiteral("网络记录"));
        case Lane::CallbackProcessCreate: return writer.tr(QStringLiteral("进程创建回调"));
        case Lane::CallbackThreadNotify: return writer.tr(QStringLiteral("线程通知回调"));
        default: break;
        }
        return writer.tr(QStringLiteral("其他记录（%1）")).arg(ReportLaneKey(lane));
    }

    // EndText：读取终态说明（已翻译，未转义）。
    QString EndText(const html::Writer& writer, SegmentEnd end)
    {
        switch (end)
        {
        case SegmentEnd::Complete: return writer.tr(QStringLiteral("已完整读取并核验归档记录。"));
        case SegmentEnd::IncompleteSample: return writer.tr(QStringLiteral("采样还没有结束，报告只包含已保存并核验的部分。"));
        case SegmentEnd::Truncated: return writer.tr(QStringLiteral("采样文件末尾不完整，报告只包含之前已核验的部分。"));
        case SegmentEnd::Invalid: return writer.tr(QStringLiteral("采样数据有损坏，报告只包含损坏位置之前的部分。"));
        case SegmentEnd::InvalidCheckpoint: return writer.tr(QStringLiteral("采样检查点无法核验，报告只包含之前已核验的部分。"));
        case SegmentEnd::PreviewLimit: return writer.tr(QStringLiteral("读取达到上限，报告只包含前一部分。"));
        default: break;
        }
        return writer.tr(QStringLiteral("采样没有完整读取（%1）。")).arg(ReportEndKey(end));
    }

    // AppendHeader：标题、采样与项目、生成时间、目录。
    void AppendHeader(html::Writer& writer, const ReportData& data)
    {
        const auto& identity = data.identity; // 身份。
        writer.raw(QStringLiteral("<header><h1>") + writer.label(QStringLiteral("KSword 行为分析报告")) + QStringLiteral("</h1>\n"));
        writer.raw(QStringLiteral("<p class=\"meta\">") + writer.text(writer.tr(QStringLiteral("采样：%1")).arg(identity.sampleTitle))
            + QStringLiteral("</p>\n"));
        writer.raw(QStringLiteral("<p class=\"meta\">") + writer.text(writer.tr(QStringLiteral("项目：%1")).arg(identity.projectTitle))
            + QStringLiteral("</p>\n"));
        writer.raw(QStringLiteral("<p class=\"meta\">") + writer.text(writer.tr(QStringLiteral("生成时间：%1"))
            .arg(ReportFiletimeText(identity.generatedUtc))) + QStringLiteral("</p>\n"));
        if (!identity.productVersion.isEmpty())
        {
            writer.raw(QStringLiteral("<p class=\"meta\">") + writer.text(writer.tr(QStringLiteral("KSword 版本：%1"))
                .arg(identity.productVersion)) + QStringLiteral("</p>\n"));
        }
        // 目录：锚点是固定标识，不含样本内容。
        writer.raw(QStringLiteral("<nav><a href=\"#summary\">") + writer.label(QStringLiteral("概要与结论"))
            + QStringLiteral("</a><a href=\"#process\">") + writer.label(QStringLiteral("进程树与时间线"))
            + QStringLiteral("</a><a href=\"#rules\">") + writer.label(QStringLiteral("规则命中与证据"))
            + QStringLiteral("</a><a href=\"#iocs\">") + writer.label(QStringLiteral("行为汇总与 IOC"))
            + QStringLiteral("</a><a href=\"#technical\">") + writer.label(QStringLiteral("技术信息"))
            + QStringLiteral("</a></nav></header>\n"));
    }

    // AppendTargetRows：监控目标、命令行、哈希与签名。
    void AppendTargetRows(html::Writer& writer, const ReportData& data)
    {
        const auto& target = data.target; // 目标。
        const auto unknown = writer.label(QStringLiteral("未知")); // “未知”。
        const auto notRecorded = writer.label(QStringLiteral("未记录")); // “未记录”。
        writer.row(writer.label(QStringLiteral("监控目标")),
            !target.imagePath.isEmpty() ? writer.value(target.imagePath) : !target.name.isEmpty() ? writer.value(target.name) : notRecorded,
            true);
        writer.row(writer.label(QStringLiteral("目标来源")), writer.label(TargetSourceLabel(target.source)));
        writer.row(writer.label(QStringLiteral("目标 PID")), target.pid != 0 ? QString::number(target.pid) : unknown);
        if (target.creation != 0)
        {
            writer.row(writer.label(QStringLiteral("目标启动时间")), writer.time(target.creation));
        }
        writer.row(writer.label(QStringLiteral("命令行")), target.commandLine.isEmpty() ? notRecorded : writer.value(target.commandLine),
            !target.commandLine.isEmpty());
        // 哈希与签名：导出时现算，没有计算时写明原因。
        const auto& file = target.file; // 文件事实。
        writer.row(writer.text(QStringLiteral("SHA-256")),
            file.computed ? writer.value(file.sha256) : writer.text(SkipReasonText(writer, file)), file.computed);
        if (file.computed)
        {
            writer.row(writer.label(QStringLiteral("签名")), writer.text(SignatureText(writer, file)));
        }
        if (file.size >= 0)
        {
            writer.row(writer.label(QStringLiteral("文件大小")), writer.text(writer.tr(QStringLiteral("%1 字节")).arg(file.size)));
        }
    }

    // AppendCaptureRows：开始时间、时长、监控方式、目标退出、事件数与命中数。
    void AppendCaptureRows(html::Writer& writer, const ReportData& data)
    {
        const auto& capture = data.capture; // 监控方式与时间。
        const auto unknown = writer.label(QStringLiteral("未知")); // “未知”。
        // 1) 开始时间与来源。
        QString start = capture.startUtc != 0 ? writer.time(capture.startUtc) : unknown; // 开始时间。
        if (capture.startSource == QLatin1String("startup"))
        {
            start += writer.label(QStringLiteral("（取自启动回执）"));
        }
        else if (capture.startSource == QLatin1String("first-event"))
        {
            start += writer.label(QStringLiteral("（取自第一条事件）"));
        }
        else if (capture.startSource == QLatin1String("sample-created"))
        {
            start += writer.label(QStringLiteral("（取自采样创建时间）"));
        }
        writer.row(writer.label(QStringLiteral("开始时间")), start);
        // 2) 时长：最后一条事件减开始时间。
        const bool hasDuration = capture.startUtc != 0 && capture.lastEventUtc >= capture.startUtc; // 能否计算时长。
        writer.row(writer.label(QStringLiteral("时长")), hasDuration
            ? writer.text(ReportDurationText((capture.lastEventUtc - capture.startUtc) / 10000ULL))
                + writer.label(QStringLiteral("（最后一条事件时间减去开始时间）"))
            : unknown);
        // 3) 方式、计划时长、目标退出。
        writer.row(writer.label(QStringLiteral("监控方式")), writer.text(MethodText(writer, capture)));
        if (capture.requestedDurationMs)
        {
            writer.row(writer.label(QStringLiteral("计划时长")), *capture.requestedDurationMs == 0
                ? writer.label(QStringLiteral("直到手动停止或目标退出"))
                : writer.text(ReportDurationText(*capture.requestedDurationMs)));
        }
        if (capture.targetExited)
        {
            const QString exitText = !*capture.targetExited ? writer.tr(QStringLiteral("仍在运行或没有记录"))
                : capture.exitCode ? writer.tr(QStringLiteral("已退出，退出码 %1")).arg(*capture.exitCode)
                : writer.tr(QStringLiteral("已退出")); // 退出情况。
            writer.row(writer.label(QStringLiteral("目标退出")), writer.text(exitText));
        }
        // 4) 事件数：各通道行数（含最近窗口以外的记录）。
        QString lanes = QStringLiteral("<table class=\"inner\"><tbody>"); // 内嵌表。
        quint64 total = 0; // 合计。
        for (const auto& lane : data.coverage.lanes)
        {
            total += lane.rows;
            lanes += QStringLiteral("<tr><td>") + writer.text(LaneLabel(writer, lane.lane, data.coverage.primaryLaneKind))
                + QStringLiteral("</td><td class=\"num\">") + QString::number(lane.rows) + QStringLiteral("</td></tr>");
        }
        lanes += QStringLiteral("<tr><td>") + writer.label(QStringLiteral("合计")) + QStringLiteral("</td><td class=\"num\">")
            + QString::number(total) + QStringLiteral("</td></tr></tbody></table>");
        writer.row(writer.label(QStringLiteral("事件数")), lanes);
        // 只有规则运行成功时才展示命中数，未运行时不能显示为零命中。
        if (data.coverage.behaviorState == SegmentBehaviorState::Ready)
        {
            writer.row(writer.label(QStringLiteral("规则命中")), writer.text(writer.tr(QStringLiteral("命中规则 %1 条，命中记录 %2 条"))
                .arg(data.ruleStats.size()).arg(data.hitRowsListed)));
        }
    }

    // AppendSummarySection：判定、目标、时间、方式、计数，以及数据来源与覆盖范围。
    void AppendSummarySection(html::Writer& writer, const ReportData& data)
    {
        writer.raw(QStringLiteral("<section id=\"summary\"><h2>") + writer.label(QStringLiteral("概要与结论")) + QStringLiteral("</h2>\n"));
        // 1) 总体判定：只按命中规则的最高级别；数据不完整时加注。
        const auto [verdictSource, verdictClass] = VerdictSource(data.verdict); // 判定源文与样式。
        QString verdict = writer.tr(verdictSource); // 判定文字。
        if (data.incomplete)
        {
            verdict += writer.tr(QStringLiteral("（数据不完整）"));
        }
        writer.raw(QStringLiteral("<div class=\"%1\">").arg(verdictClass) + writer.text(verdict) + QStringLiteral("</div>\n"));
        if (data.verdict == ReportVerdict::RulesNotRun)
        {
            writer.note(data.coverage.behaviorState == SegmentBehaviorState::Failed
                ? writer.text(writer.tr(QStringLiteral("规则文件没有读取成功（%1）。")).arg(data.coverage.behaviorError))
                : writer.label(QStringLiteral("这次读取没有运行规则。")), true);
        }
        else
        {
            writer.note(writer.label(QStringLiteral("判定只依据命中规则的最高级别。")));
        }
        if (data.coverage.behaviorError.startsWith(QLatin1String("rules-profile-invalid-entry")))
        {
            writer.note(writer.label(QStringLiteral("请在规则管理中检查对应条目，修正后重新读取采样。")));
        }
        if (data.coverage.legacyRules)
        {
            writer.note(writer.label(QStringLiteral("已合并旧版默认规则中的重复项，磁盘文件未改动。")));
        }
        // 2) 概要表。
        writer.raw(QStringLiteral("<table class=\"kv\"><tbody>\n"));
        AppendTargetRows(writer, data);
        AppendCaptureRows(writer, data);
        writer.raw(QStringLiteral("</tbody></table>\n"));
        if (data.target.file.computed)
        {
            writer.note(writer.text(writer.tr(QStringLiteral("导出时按当前磁盘文件计算（%1），文件在采样之后可能已被修改。"))
                .arg(ReportFiletimeText(data.target.file.computedUtc))));
        }
        // 3) 数据来源与覆盖范围。
        const auto& coverage = data.coverage; // 覆盖范围。
        writer.raw(QStringLiteral("<h3>") + writer.label(QStringLiteral("数据来源与覆盖范围")) + QStringLiteral("</h3>\n"));
        writer.note(writer.text(EndText(writer, coverage.end)), coverage.end != SegmentEnd::Complete);
        // 终段已通过核验也可能记有错误或采集缺口，摘要单列这些限制。
        if (!coverage.captureLimitations.isEmpty())
        {
            QStringList limits; // 仅翻译内部登记的状态键。
            for (const auto& key : coverage.captureLimitations)
            {
                limits.append(writer.tr(html::LookupSource(html::kCaptureLimits, key)));
            }
            writer.note(writer.text(writer.tr(QStringLiteral("采集限制：%1。")).arg(limits.join(QStringLiteral(" / ")))), true);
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
        if (data.capture.apiPlanJson.isEmpty() && data.capture.etwPlanJson.isEmpty())
        {
            writer.note(writer.label(QStringLiteral("采样没有保存采集计划，监控方式与计划时长未记录。")));
        }
        writer.raw(QStringLiteral("</section>\n"));
    }

    // AppendTechnicalSection：身份、读取结果、规则身份与原始回执。
    void AppendTechnicalSection(html::Writer& writer, const ReportData& data)
    {
        const auto& identity = data.identity; // 身份。
        const auto& coverage = data.coverage; // 覆盖范围。
        writer.raw(QStringLiteral("<section id=\"technical\"><h2>") + writer.label(QStringLiteral("技术信息")) + QStringLiteral("</h2>\n"));
        writer.raw(QStringLiteral("<table class=\"kv\"><tbody>\n"));
        // 1) 身份。
        writer.row(writer.label(QStringLiteral("项目标题")), writer.value(identity.projectTitle));
        writer.row(writer.label(QStringLiteral("项目 UUID")), writer.value(identity.projectId), true);
        writer.row(writer.label(QStringLiteral("项目清单")), writer.value(identity.manifestPath), true);
        writer.row(writer.label(QStringLiteral("采样标题")), writer.value(identity.sampleTitle));
        writer.row(writer.label(QStringLiteral("采样 UUID")), writer.value(identity.sampleId), true);
        writer.row(writer.label(QStringLiteral("采样创建时间")), writer.time(identity.sampleCreatedUtc));
        writer.row(writer.label(QStringLiteral("采样描述散列")), writer.value(identity.sampleDescriptionHash), true);
        if (!identity.sampleNotes.isEmpty())
        {
            writer.row(writer.label(QStringLiteral("采样备注")), writer.value(identity.sampleNotes));
        }
        writer.row(writer.label(QStringLiteral("机器标识")), writer.value(identity.machineId), true);
        writer.row(writer.label(QStringLiteral("启动标识")), writer.value(identity.bootId), true);
        writer.row(writer.label(QStringLiteral("报告生成时间")), writer.time(identity.generatedUtc));
        // 2) 读取结果。
        QString end = writer.text(ReportEndKey(coverage.end)); // 终态键。
        if (coverage.osError != 0)
        {
            end = writer.text(writer.tr(QStringLiteral("%1（错误 %2）")).arg(ReportEndKey(coverage.end)).arg(coverage.osError));
        }
        writer.row(writer.label(QStringLiteral("读取结果")), end, true);
        writer.row(writer.label(QStringLiteral("已核验的段")), writer.text(writer.tr(QStringLiteral("已核验到第 %1 段")).arg(coverage.lastVerifiedOrdinal)));
        if (coverage.failedOrdinal != 0)
        {
            writer.row(writer.label(QStringLiteral("无法核验的段")), QString::number(coverage.failedOrdinal));
        }
        // 3) 规则身份：回放用当前规则，采集时的规则单列。
        writer.row(writer.label(QStringLiteral("回放规则集")), writer.value(coverage.replayPresetSet), true);
        writer.row(writer.label(QStringLiteral("回放规则摘要")), writer.value(coverage.replaySourceSha256), true);
        writer.row(writer.label(QStringLiteral("采集时规则集")), writer.value(coverage.recordedPresetSet), true);
        writer.row(writer.label(QStringLiteral("采集时规则摘要")), writer.value(coverage.recordedSourceSha256), true);
        if (!coverage.behaviorError.isEmpty())
        {
            writer.row(writer.label(QStringLiteral("规则诊断")), writer.value(coverage.behaviorError), true);
        }
        // 4) 落地文件与采集完整性原文。
        writer.row(writer.label(QStringLiteral("落地文件")), QString::number(coverage.fileArtifacts));
        writer.row(writer.label(QStringLiteral("选定文件引用")), QString::number(coverage.selectedFileReferences));
        if (!coverage.fileArtifactError.isEmpty())
        {
            writer.row(writer.label(QStringLiteral("落地文件读取失败")), writer.value(coverage.fileArtifactError), true);
        }
        if (!coverage.captureIntegrityJson.isEmpty())
        {
            writer.row(writer.label(QStringLiteral("采集完整性")), writer.value(coverage.captureIntegrityJson), true);
        }
        writer.raw(QStringLiteral("</tbody></table>\n"));
        // 5) 各通道行数与 IOC 统计遍历的行数。
        writer.raw(QStringLiteral("<table><thead><tr><th>") + writer.label(QStringLiteral("通道")) + QStringLiteral("</th><th>")
            + writer.label(QStringLiteral("记录数")) + QStringLiteral("</th><th>") + writer.label(QStringLiteral("IOC 统计遍历"))
            + QStringLiteral("</th></tr></thead><tbody>\n"));
        for (const auto& lane : coverage.lanes)
        {
            writer.raw(QStringLiteral("<tr><td>") + writer.text(LaneLabel(writer, lane.lane, coverage.primaryLaneKind))
                + QStringLiteral("</td><td class=\"num\">") + QString::number(lane.rows) + QStringLiteral("</td><td class=\"num\">")
                + QString::number(lane.visited) + QStringLiteral("</td></tr>\n"));
        }
        writer.raw(QStringLiteral("</tbody></table>\n</section>\n"));
    }
}

// 唯一的不可信文本出口：逐字符转义，危险与不可见字符替换为可见标记。
QString ReportHtmlText(const QString& value)
{
    QString out; // 结果。
    out.reserve(value.size() + value.size() / 8 + 8);
    for (qsizetype index = 0; index < value.size(); ++index)
    {
        const char16_t code = value.at(index).unicode(); // 当前 UTF-16 单元。
        // 1) 代理项：成对保留，孤立的替换为标记。
        if (QChar::isHighSurrogate(code))
        {
            if (index + 1 < value.size() && QChar::isLowSurrogate(value.at(index + 1).unicode()))
            {
                out += value.at(index);
                out += value.at(index + 1);
                ++index;
                continue;
            }
            out += Marker(code);
            continue;
        }
        if (QChar::isLowSurrogate(code))
        {
            out += Marker(code);
            continue;
        }
        // 2) HTML 特殊字符（含单引号）。
        switch (code)
        {
        case u'&': out += QStringLiteral("&amp;"); continue;
        case u'<': out += QStringLiteral("&lt;"); continue;
        case u'>': out += QStringLiteral("&gt;"); continue;
        case u'"': out += QStringLiteral("&quot;"); continue;
        case u'\'': out += QStringLiteral("&#39;"); continue;
        default: break;
        }
        // 3) 控制字符（保留制表、换行、回车）、DEL、C1 控制字符、双向与零宽字符。
        const bool control = (code < 0x20 && code != u'\t' && code != u'\n' && code != u'\r')
            || code == 0x7F || (code >= 0x80 && code <= 0x9F);
        if (control || IsBidiOrInvisible(code))
        {
            out += Marker(code);
            continue;
        }
        out += value.at(index);
    }
    return out;
}

namespace html
{
    Writer::Writer(const ks::i18n::SourceTextSnapshot& texts)
        : m_texts(texts)
    {
    }

    // 翻译固定源文（词条快照在中文界面原样返回）。
    QString Writer::tr(const QString& source) const
    {
        return m_texts.sourceText(source);
    }

    // 语言标识以 zh 开头视为中文；快照没有语言时按中文源文显示。
    bool Writer::chinese() const
    {
        const auto language = m_texts.languageId(); // 冻结的语言标识。
        return language.isEmpty() || language.startsWith(QLatin1String("zh"), Qt::CaseInsensitive);
    }

    QString Writer::label(const QString& source) const
    {
        return ReportHtmlText(tr(source));
    }

    QString Writer::text(const QString& plain) const
    {
        return ReportHtmlText(plain);
    }

    // 超长时在代理项边界截断，说明文字在转义之后追加（它来自词条，不来自样本）。
    QString Writer::value(const QString& untrusted, qsizetype limit) const
    {
        if (untrusted.isEmpty())
        {
            return QStringLiteral("—");
        }
        if (untrusted.size() <= limit)
        {
            return ReportHtmlText(untrusted);
        }
        qsizetype cut = limit; // 截断位置。
        if (cut > 0 && QChar::isHighSurrogate(untrusted.at(cut - 1).unicode()))
        {
            --cut;
        }
        return ReportHtmlText(untrusted.left(cut)) + QStringLiteral("<span class=\"trunc\">")
            + label(QStringLiteral("（已截断，完整值见 JSON）")) + QStringLiteral("</span>");
    }

    QString Writer::time(quint64 filetime) const
    {
        const auto utcText = ReportFiletimeText(filetime); // UTC 文本。
        return utcText.isEmpty() ? label(QStringLiteral("未知")) : ReportHtmlText(utcText);
    }

    // FILETIME 显示 UTC；有身份的 QPC 显示原始刻度；没有时间显示“未知”。
    QString Writer::clock(const ReportClock& point) const
    {
        if (point.key == QLatin1String("filetime"))
        {
            return time(point.value);
        }
        if (!point.key.isEmpty())
        {
            return ReportHtmlText(QStringLiteral("QPC ") + QString::number(point.value));
        }
        return label(QStringLiteral("未知"));
    }

    QString Writer::severityBadge(int severity) const
    {
        const int level = severity < 0 ? 0 : severity > 3 ? 3 : severity; // 规范化级别。
        const QString source = level == 3 ? QStringLiteral("高危") : level == 2 ? QStringLiteral("中危")
            : level == 1 ? QStringLiteral("低危") : QStringLiteral("未分级"); // 级别源文。
        return QStringLiteral("<span class=\"badge-sev%1\">").arg(level) + label(source) + QStringLiteral("</span>");
    }

    // 类别键查表翻译，未登记的归入“其他事件”。
    QString Writer::categoryLabel(const QString& key) const
    {
        const auto source = LookupSource(kCategoryTexts, key); // 登记的源文。
        return label(source.isEmpty() ? QStringLiteral("其他事件") : source);
    }

    // 操作类键查表翻译，未登记的归入“其他”。
    QString Writer::operationLabel(const QString& key) const
    {
        const auto source = LookupSource(kOperationTexts, key); // 登记的源文。
        return label(source.isEmpty() ? QStringLiteral("其他") : source);
    }

    // 稳定事件键翻译；API 导出名、ETW 事件名、TCP/UDP 原样显示。
    QString Writer::eventLabel(const ReportEventRef& event) const
    {
        const auto source = LookupSource(kEventTexts, event.event); // 登记的源文。
        return source.isEmpty() ? value(event.event, 512) : label(source);
    }

    QString Writer::processLabel(quint32 pid, const QString& name) const
    {
        const auto pidText = pid != 0 ? QStringLiteral("PID ") + QString::number(pid) : QString(); // PID 文本。
        if (name.isEmpty())
        {
            return pidText.isEmpty() ? label(QStringLiteral("未知")) : ReportHtmlText(pidText);
        }
        return value(name, 512) + (pidText.isEmpty() ? QString()
            : QStringLiteral("<br><span class=\"small\">") + ReportHtmlText(pidText) + QStringLiteral("</span>"));
    }

    void Writer::note(const QString& escapedText, bool warning)
    {
        m_out += QStringLiteral("<p class=\"%1\">").arg(warning ? QStringLiteral("note-warn") : QStringLiteral("note"))
            + escapedText + QStringLiteral("</p>\n");
    }

    void Writer::row(const QString& escapedLabel, const QString& escapedValue, bool monospace)
    {
        m_out += QStringLiteral("<tr><th>") + escapedLabel
            + (monospace ? QStringLiteral("</th><td class=\"v\">") : QStringLiteral("</th><td>"))
            + escapedValue + QStringLiteral("</td></tr>\n");
    }

    void Writer::raw(const QString& markup)
    {
        m_out += markup;
    }

    QString& Writer::out()
    {
        return m_out;
    }

    // 数据没有覆盖全部记录时的统一说明（时间线、汇总、IOC 共用）。
    void AppendWindowOnlyNote(Writer& writer, const ReportData& data)
    {
        if (data.coverage.iocFromWindowOnly)
        {
            writer.note(writer.text(writer.tr(QStringLiteral("采样没有完整读取，这一块只来自最近窗口内的 %1 条记录。"))
                .arg(data.coverage.rowsVisited)), true);
        }
        if (data.coverage.iocUnavailable)
        {
            writer.note(writer.label(QStringLiteral("采样数据损坏或无法核验，这一块没有统计。")), true);
        }
    }
}

// 组装整份文档：文档头（CSP、样式）→ 页头 → 四块正文 → 技术信息 → 页脚。
QByteArray BuildBehaviorReportHtml(const ReportData& data, const ks::i18n::SourceTextSnapshot& texts)
{
    html::Writer writer(texts); // 书写器。
    // 1) 文档头：CSP 禁止脚本与一切外部资源，只允许内嵌样式。
    writer.raw(QStringLiteral("<!DOCTYPE html>\n<html lang=\"%1\">\n").arg(SafeLanguage(texts.languageId())));
    writer.raw(QStringLiteral("<head>\n<meta charset=\"utf-8\">\n"));
    writer.raw(QStringLiteral("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:\">\n"));
    writer.raw(QStringLiteral("<meta name=\"referrer\" content=\"no-referrer\">\n"));
    writer.raw(QStringLiteral("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"));
    writer.raw(QStringLiteral("<title>") + writer.text(writer.tr(QStringLiteral("KSword 行为分析报告")) + QStringLiteral(" · ")
        + data.identity.sampleTitle) + QStringLiteral("</title>\n"));
    writer.raw(QStringLiteral("<style>") + QString::fromUtf8(kStyleSheet) + QStringLiteral("</style>\n</head>\n<body>\n<main>\n"));
    // 2) 正文。
    AppendHeader(writer, data);
    AppendSummarySection(writer, data);
    html::AppendProcessSection(writer, data);
    html::AppendRulesSection(writer, data);
    html::AppendIocSection(writer, data);
    AppendTechnicalSection(writer, data);
    // 3) 页脚。
    writer.raw(QStringLiteral("<footer>") + writer.label(QStringLiteral("这份报告不含脚本，可直接打印或另存为 PDF。"))
        + QStringLiteral("</footer>\n</main>\n</body>\n</html>\n"));
    return writer.out().toUtf8();
}
}
