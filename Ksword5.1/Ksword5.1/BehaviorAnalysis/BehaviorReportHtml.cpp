#include "BehaviorReportHtmlParts.h"

#include <QChar>

#include <algorithm>
#include <utility>

// ============================================================
// BehaviorReportHtml.cpp
// 作用：HTML 报告的转义出口、书写器、共用单元格、内嵌样式、页头、“技术信息”一节与整份文档的组装。
// 约定：
// - 源码里的标记字面量一律以 '<' 开头，样本内容只经 ReportHtmlText / Writer::value 进入元素文本或属性；
// - 不输出 <script>，CSP 禁止一切外部资源；图表是内嵌 SVG，悬停说明用 <title>，不依赖脚本；
// - 固定浅色、打印友好；级别与类别都用文字 + 颜色双编码，颜色只画在圆点、色块上，文字用正文颜色。
// ============================================================

namespace ks::behavior_analysis::report
{
namespace
{
    // kStyleSheet：内嵌样式（系统字体、浅色、打印时去背景、表头重复、行不跨页）。
    // 类别颜色按固定顺序取自已校验的分类色板（文件、注册表、网络、进程、服务、内存、线程），“其他”用中性灰。
    const char kStyleSheet[] = R"KSCSS(
:root{color-scheme:light;--surface:#fff;--page:#f4f5f7;--ink:#191919;--ink2:#5b6475;--grid:#e7e7e7;--axis:#c2c2c2;
--accent:#257de0;--context:#b8bec9;--crit:#dc3c3d;--soft:#f6f7fa;--link:#2452b8}
*{box-sizing:border-box}
body{margin:0;background:var(--page);color:var(--ink);font:14px/1.55 "Segoe UI","Microsoft YaHei",system-ui,sans-serif}
main{max-width:1240px;margin:0 auto;padding:24px}
header,section{background:var(--surface);border-radius:8px;padding:20px 24px;margin:0 0 16px}
h1{font-size:22px;margin:0 0 6px}
h2{font-size:18px;margin:0 0 12px;padding-bottom:6px;border-bottom:1px solid #d9dde5}
h3{font-size:15px;margin:20px 0 8px}
h4{font-size:14px;margin:0 0 6px}
p{margin:4px 0}
a{color:var(--link)}
.meta{color:var(--ink2);font-size:13px}
nav{display:flex;flex-wrap:wrap;gap:6px 18px;margin-top:10px;font-size:13px}
nav a{text-decoration:none}
table{border-collapse:collapse;width:100%;margin:6px 0 10px;font-size:13px}
th,td{border-bottom:1px solid var(--grid);padding:6px 8px;text-align:left;vertical-align:top}
thead th{background:var(--soft);color:var(--ink2);font-weight:600;border-bottom:1px solid var(--axis)}
tbody tr:hover{background:#fafbfc}
table.kv>tbody>tr>th{width:170px;color:var(--ink2);font-weight:600}
table.inner{margin:0;width:auto}
table.inner td{border:none;padding:0 16px 0 0}
.v{white-space:pre-wrap;overflow-wrap:anywhere;word-break:break-all;font-family:Consolas,"Courier New",monospace;font-size:12.5px}
.num{text-align:right;white-space:nowrap;font-variant-numeric:tabular-nums}
.small,.muted{color:var(--ink2);font-size:12px}
.alias{display:block;color:var(--ink2);font-size:11.5px}
.note,.note-warn{color:#4a5263;background:var(--soft);border-left:3px solid #9aa3b5;padding:6px 10px;margin:8px 0;font-size:13px}
.note-warn{border-left-color:#c27b00;background:#fff8e8;color:#5a3d00}
.verdict-sev3,.verdict-sev2,.verdict-sev1,.verdict-sev0,.verdict-clear{padding:12px 16px;border-radius:8px;border:2px solid;margin-bottom:12px;font-size:18px;font-weight:700}
.verdict-sub{display:block;font-size:13px;font-weight:400;margin-top:2px}
.badge-sev3,.badge-sev2,.badge-sev1,.badge-sev0{display:inline-block;padding:0 8px;border-radius:10px;font-size:12px;font-weight:600;border:1px solid;white-space:nowrap}
.verdict-sev3,.badge-sev3{color:#a11616;border-color:#d64545;background:#fdecec}
.verdict-sev2,.badge-sev2{color:#8a4b00;border-color:#d98a1c;background:#fff3e0}
.verdict-sev1,.badge-sev1{color:#6b5d00;border-color:#c9b12a;background:#fffbe0}
.verdict-sev0,.badge-sev0{color:#3f4a5c;border-color:#9aa3b5;background:#f1f3f7}
.verdict-clear{color:#1f5f3a;border-color:#5aa77a;background:#eaf6ef}
.trunc{color:#8a4b00;font-family:"Segoe UI","Microsoft YaHei",sans-serif;font-size:12px;white-space:normal}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:4px 0 16px}
.tile{background:var(--soft);border-radius:8px;padding:10px 14px}
.tile .k{display:block;color:var(--ink2);font-size:12.5px}
.tile .n{display:block;font-size:24px;font-weight:600;line-height:1.3}
.tile .s{display:block;color:var(--ink2);font-size:12px}
.cols{display:grid;grid-template-columns:minmax(0,3fr) minmax(0,2fr);gap:24px}
@media (max-width:900px){.cols{grid-template-columns:minmax(0,1fr)}}
ul.hl{list-style:none;padding:0;margin:0}
ul.hl li{padding:8px 0 8px 14px;border-bottom:1px solid var(--grid);position:relative}
ul.hl li::before{content:"";position:absolute;left:0;top:15px;width:6px;height:6px;border-radius:50%;background:var(--accent)}
ul.hl li.sev3::before{background:var(--crit)}
ul.hl li.quiet::before{background:var(--context)}
ul.hl .ex{display:block;font-family:Consolas,"Courier New",monospace;font-size:12.5px;color:var(--ink2);overflow-wrap:anywhere}
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:6px;vertical-align:0}
.chip{display:inline-block;padding:0 7px;margin:1px 2px 1px 0;border-radius:9px;font-size:12px;background:#eef1f6;color:#3f4a5c;white-space:nowrap}
.chip-warn{background:#fff3e0;color:#8a4b00}
.ibar{display:inline-block;width:64px;height:6px;background:#eef1f6;border-radius:3px;vertical-align:middle;margin-left:8px}
.ibar>span{display:block;height:6px;border-radius:0 3px 3px 0;background:var(--accent)}
.chart svg{display:block;width:100%;height:auto}
.legend{display:flex;flex-wrap:wrap;gap:6px 18px;font-size:12.5px;color:var(--ink2);margin:6px 0 2px}
.sw{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:6px;vertical-align:-1px}
.cbar{display:grid;grid-template-columns:130px minmax(0,1fr) 96px;align-items:center;gap:10px;margin:5px 0;font-size:13px}
.track{display:flex;gap:2px;height:12px}
.seg{height:12px;min-width:0}
.seg:last-child{border-radius:0 4px 4px 0}
.seg.n{background:var(--accent)}
.seg.r{background:var(--context)}
details{margin:8px 0}
summary{cursor:pointer;color:var(--link);font-size:13.5px}
tr.hit td:first-child{box-shadow:inset 3px 0 0 var(--crit)}
ul.tree{list-style:none;padding-left:20px;margin:2px 0;border-left:1px dotted #c3c9d4}
ul.treeroot{list-style:none;padding-left:0;margin:4px 0}
ul.tree li,ul.treeroot li{margin:4px 0}
.pname{font-weight:600}
.targetmark{color:var(--link);font-weight:700}
.hit{border:1px solid var(--grid);border-radius:8px;padding:10px 12px;margin:8px 0;break-inside:avoid}
ol.basis{margin:4px 0;padding-left:22px}
footer{color:var(--ink2);font-size:12px;text-align:center;padding:8px 0 16px}
ol.story{list-style:none;margin:10px 0;padding:0;position:relative}
ol.story::before{content:"";position:absolute;left:101px;top:6px;bottom:6px;width:2px;background:#d5dae3}
li.st{display:grid;grid-template-columns:88px 24px minmax(0,1fr);column-gap:4px;padding:5px 0}
.st-t{font:12px Consolas,"Courier New",monospace;color:var(--ink2);text-align:right;padding-top:4px;white-space:nowrap}
.st-dot{width:12px;height:12px;border-radius:50%;background:#fff;border:2px solid #9aa3b5;margin:5px 0 0 5px;position:relative;z-index:1}
li.sev3>.st-dot{border-color:var(--crit);background:var(--crit)}
li.sev2>.st-dot{border-color:#d98a1c;background:#d98a1c}
li.sev1>.st-dot{border-color:#c9b12a}
.st-b{position:relative;min-width:0}
.st-b::before{content:"";position:absolute;left:-14px;top:12px;width:12px;border-top:2px solid #d5dae3}
a.st-h{display:inline-block;text-decoration:none;color:var(--ink);font-weight:600;padding:2px 10px;border-radius:6px;background:var(--soft);overflow-wrap:anywhere}
a.st-h:hover{background:#e6edfb}
li.sev3 a.st-h{background:#fdecec}
li.sev2 a.st-h{background:#fff3e0}
.st-c{display:inline-block;font-size:11.5px;font-weight:600;color:#fff;background:#6b7588;border-radius:4px;padding:0 6px;margin-right:6px;vertical-align:1px}
.st-c.c-net{background:#00866b}
.st-c.c-mem{background:#c0392b}
.st-c.c-file{background:#1f6fd1}
.st-c.c-reg{background:#c85a17}
.st-c.c-proc{background:#8a6a00}
.st-c.c-svc{background:#b5457d}
.st-c.c-thr{background:#5a3fd0}
.st-c.c-rule{background:#a11616}
.st-p{margin-left:10px;color:var(--ink2);font-size:12px;white-space:nowrap}
ul.st-sub{list-style:none;margin:3px 0 4px 12px;padding:0 0 0 14px;border-left:1px solid #c3c9d4}
ul.st-sub>li{position:relative;padding:1px 0 1px 4px;font-size:13px;overflow-wrap:anywhere}
ul.st-sub>li::before{content:"";position:absolute;left:-14px;top:11px;width:12px;border-top:1px solid #c3c9d4}
a.bt-open{display:inline-block;margin-top:6px;padding:4px 12px;border:1px solid var(--accent);border-radius:6px;text-decoration:none;font-weight:600}
.bt{display:none}
.bt:target,.bt:has(:target){display:block;position:fixed;inset:0;z-index:20;margin:0;border-radius:0;background:rgba(20,24,33,.55);overflow:auto;padding:24px}
.bt-panel{max-width:1240px;margin:0 auto;background:var(--surface);border-radius:8px;padding:16px 24px}
.bt-top{display:flex;justify-content:space-between;align-items:center;gap:12px}
.bt-top h2{flex:1}
a.bt-close{text-decoration:none;font-weight:600;padding:2px 10px;border:1px solid #c3c9d4;border-radius:6px}
ul.bt-tree,ul.bt-tree ul{list-style:none;margin:0;padding-left:18px}
ul.bt-tree{padding-left:0}
ul.bt-tree li{position:relative;padding-left:14px;margin:2px 0}
ul.bt-tree ul>li::before{content:"";position:absolute;left:0;top:0;bottom:0;border-left:1px solid #c3c9d4}
ul.bt-tree ul>li::after{content:"";position:absolute;left:0;top:13px;width:12px;border-top:1px solid #c3c9d4}
ul.bt-tree ul>li:last-child::before{bottom:auto;height:13px}
ul.bt-tree summary{color:var(--ink);font-size:13.5px}
ul.bt-tree li.sev3>details>summary,ul.bt-tree li.sev3>.bt-leaf{color:#a11616}
ul.bt-tree li.sev2>details>summary,ul.bt-tree li.sev2>.bt-leaf{color:#8a4b00}
ul.bt-tree li:target>details>summary,ul.bt-tree li:target>.bt-leaf{outline:2px solid var(--accent);outline-offset:2px;border-radius:4px}
.bt-leaf{font-size:13px;overflow-wrap:anywhere}
code.cmd{display:inline-block;margin:2px 0;padding:2px 8px;border-radius:4px;background:var(--soft);font:12.5px Consolas,"Courier New",monospace;overflow-wrap:anywhere}
.score{float:right;font-size:30px;line-height:1.1;font-weight:700}
.score small{font-size:13px;font-weight:400}
details.sig{border:1px solid var(--grid);border-left:4px solid #9aa3b5;border-radius:6px;padding:8px 12px;margin:8px 0;break-inside:avoid}
details.sig>summary{color:var(--ink);font-size:14px}
details.sig3{border-left-color:var(--crit)}
details.sig2{border-left-color:#d98a1c}
details.sig1{border-left-color:#c9b12a}
details.sig:target{outline:2px solid var(--accent)}
a.chip{text-decoration:none}
a.chip.sig3{background:#fdecec;color:#a11616}
a.chip.sig2{background:#fff3e0;color:#8a4b00}
a.chip.sig1{background:#fffbe0;color:#6b5d00}
.atk{display:grid;grid-auto-flow:column;grid-auto-columns:minmax(136px,1fr);gap:10px;overflow-x:auto;padding-bottom:6px}
.atk-col h4{font-size:13px;padding:4px 8px;background:var(--soft);border-radius:6px;text-align:center}
.atk-c{display:block;margin:0 0 6px;padding:6px 8px;border:1px solid #9aa3b5;border-radius:6px;background:#f1f3f7;color:var(--ink);font-size:12.5px;line-height:1.4;text-decoration:none;overflow-wrap:anywhere}
.atk-c b{display:block;font:600 12px Consolas,"Courier New",monospace}
.atk-c.sig3{background:#fdecec;border-color:#d64545}
.atk-c.sig2{background:#fff3e0;border-color:#d98a1c}
.atk-c.sig1{background:#fffbe0;border-color:#c9b12a}
.shots{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:14px;margin-top:10px}
.shots figure{margin:0;break-inside:avoid}
.shots img{display:block;width:100%;height:170px;object-fit:contain;background:var(--soft);border-radius:6px}
.shots figcaption{margin-top:4px;font-size:12.5px;overflow-wrap:anywhere}
.shots figure:target{grid-column:1/-1}
.shots figure:target img{height:auto;max-width:100%;width:auto}
.shot-close{display:none}
.shots figure:target .shot-close{display:inline}
@page{size:A4;margin:14mm}
@media print{
body{background:#fff;font-size:11pt}
main{max-width:none;padding:0}
header,section{padding:0;margin:0 0 14px;border-radius:0}
nav{display:none}
thead{display:table-header-group}
tr,.hit,li,.tile{break-inside:avoid}
h2,h3,h4{break-after:avoid}
section{break-before:page}
section#summary{break-before:auto}
.note,.note-warn,thead th{background:none}
.bt{display:block;position:static;background:none;padding:0}
.bt-panel{padding:0}
a.bt-close,a.bt-open{display:none}
.atk{display:flex;flex-wrap:wrap}
.atk-col{width:30%}
ol.story::before{background:#999}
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

    // AppendHeader：标题、采样与项目、生成时间、目录。
    void AppendHeader(html::Writer& writer, const ReportData& data)
    {
        const auto& identity = data.identity; // 身份。
        writer.raw(QStringLiteral("<header><h1>") + writer.label(QStringLiteral("KSword 行为分析报告")) + QStringLiteral("</h1>\n"));
        writer.raw(QStringLiteral("<p class=\"meta\">") + writer.text(writer.tr(QStringLiteral("采样：%1")).arg(identity.sampleTitle))
            + QStringLiteral(" · ") + writer.text(writer.tr(QStringLiteral("项目：%1")).arg(identity.projectTitle)) + QStringLiteral("</p>\n"));
        QString generated = writer.tr(QStringLiteral("生成时间：%1")).arg(ReportFiletimeText(identity.generatedUtc)); // 生成时间行。
        if (!identity.productVersion.isEmpty())
        {
            generated += QStringLiteral(" · ") + writer.tr(QStringLiteral("KSword 版本：%1")).arg(identity.productVersion);
        }
        writer.raw(QStringLiteral("<p class=\"meta\">") + writer.text(generated) + QStringLiteral("</p>\n"));
        // 目录：锚点是固定标识，不含样本内容。
        const std::pair<const char*, QString> links[] = {
            {"summary", QStringLiteral("概要")},
            {"story", QStringLiteral("行为概览")},
            {"screenshots", QStringLiteral("窗口截图")},
            {"rules", QStringLiteral("行为签名")},
            {"attack", QStringLiteral("ATT&CK")},
            {"memory", QStringLiteral("内存与代码执行")},
            {"timeline", QStringLiteral("时间线")},
            {"network", QStringLiteral("网络")},
            {"process", QStringLiteral("进程")},
            {"files", QStringLiteral("文件分析")},
            {"objects", QStringLiteral("文件与系统活动")},
            {"iocs", QStringLiteral("IOC 清单")},
            {"bt", QStringLiteral("完整行为树")},
            {"technical", QStringLiteral("技术信息")}}; // 锚点与标题。
        QString nav = QStringLiteral("<nav>"); // 目录。
        for (const auto& [anchor, title] : links)
        {
            if (qstrcmp(anchor, "screenshots") == 0 && data.screenshots.empty() && !data.screenshotsDamaged)
            {
                continue; // 没有截图时不出现这一节，目录里也不列。
            }
            nav += QStringLiteral("<a href=\"#") + QLatin1String(anchor) + QStringLiteral("\">") + writer.label(title) + QStringLiteral("</a>");
        }
        writer.raw(nav + QStringLiteral("</nav></header>\n"));
    }

    // AppendTechnicalSection：身份、读取结果、规则身份与原始回执，默认折叠。
    void AppendTechnicalSection(html::Writer& writer, const ReportData& data)
    {
        const auto& identity = data.identity; // 身份。
        const auto& coverage = data.coverage; // 覆盖范围。
        writer.raw(QStringLiteral("<section id=\"technical\"><h2>") + writer.label(QStringLiteral("技术信息")) + QStringLiteral("</h2>\n"));
        writer.raw(QStringLiteral("<details><summary>") + writer.label(QStringLiteral("展开身份、读取结果与规则版本"))
            + QStringLiteral("</summary>\n<table class=\"kv\"><tbody>\n"));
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
        if (coverage.replayDisabledRuleCount > 0)
        {
            // 规则选择器：停用的规则 ID 与来源逐项列出，条数包含来源规则包里被停用的规则。
            QStringList parts = coverage.replayDisabledRules; // 停用项原文。
            for (const auto& source : coverage.replayDisabledSources)
            {
                parts << writer.tr(QStringLiteral("来源 %1")).arg(source);
            }
            writer.row(writer.label(QStringLiteral("停用的规则")),
                writer.text(writer.tr(QStringLiteral("%1 条没有运行")).arg(coverage.replayDisabledRuleCount)) + QStringLiteral("<br>")
                    + writer.value(parts.join(QStringLiteral(", "))), true);
        }
        writer.row(writer.label(QStringLiteral("采集时规则集")), writer.value(coverage.recordedPresetSet), true);
        writer.row(writer.label(QStringLiteral("采集时规则摘要")), writer.value(coverage.recordedSourceSha256), true);
        if (!coverage.behaviorError.isEmpty())
        {
            writer.row(writer.label(QStringLiteral("规则诊断")), writer.value(coverage.behaviorError), true);
        }
        // 4) 路径换算、落地文件与采集完整性原文。
        if (!data.volumeMap.empty())
        {
            QStringList pairs; // 设备卷 → 盘符。
            for (const auto& [volume, drive] : data.volumeMap)
            {
                pairs.append(volume + QStringLiteral(" → ") + drive);
            }
            writer.row(writer.label(QStringLiteral("路径换算")), writer.value(pairs.join(QLatin1Char('\n'))), true);
        }
        writer.row(writer.label(QStringLiteral("落地文件")), QString::number(coverage.fileArtifacts));
        if (!coverage.fileArtifactError.isEmpty())
        {
            writer.row(writer.label(QStringLiteral("落地文件读取失败")), writer.value(coverage.fileArtifactError), true);
        }
        if (!coverage.captureIntegrityJson.isEmpty())
        {
            writer.row(writer.label(QStringLiteral("采集完整性")), writer.value(coverage.captureIntegrityJson), true);
        }
        writer.raw(QStringLiteral("</tbody></table>\n"));
        // 5) 各通道行数与逐行统计遍历的行数。
        html::TableHead(writer, {writer.label(QStringLiteral("通道")), writer.label(QStringLiteral("记录数")),
            writer.label(QStringLiteral("逐行统计"))});
        for (const auto& lane : coverage.lanes)
        {
            writer.raw(QStringLiteral("<tr>") + html::Cell(writer.text(LaneLabel(writer, lane.lane, coverage.primaryLaneKind)))
                + html::NumCell(lane.rows) + html::NumCell(lane.visited) + QStringLiteral("</tr>\n"));
        }
        writer.raw(QStringLiteral("</tbody></table>\n</details>\n</section>\n"));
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

    const ks::i18n::SourceTextSnapshot& Writer::texts() const
    {
        return m_texts;
    }

    void Writer::setTimeOrigin(quint64 filetime)
    {
        m_origin = filetime;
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

    // 相对时间：不足一小时写 +M:SS.mmm，否则写 +H:MM:SS；早于原点时写负号。
    QString Writer::relative(const ReportClock& point) const
    {
        if (point.key != QLatin1String("filetime") || point.value == 0 || m_origin == 0)
        {
            return clock(point);
        }
        const bool before = point.value < m_origin; // 早于原点。
        const quint64 milliseconds = (before ? m_origin - point.value : point.value - m_origin) / 10000ULL; // 偏移毫秒。
        const quint64 seconds = milliseconds / 1000ULL; // 整秒。
        QString offset; // 偏移文本。
        if (seconds < 3600ULL)
        {
            offset = QStringLiteral("%1:%2.%3").arg(seconds / 60ULL).arg(seconds % 60ULL, 2, 10, QLatin1Char('0'))
                .arg(milliseconds % 1000ULL, 3, 10, QLatin1Char('0'));
        }
        else
        {
            offset = ReportDurationText(milliseconds);
        }
        return QStringLiteral("<span class=\"num\" title=\"") + ReportHtmlText(ReportFiletimeText(point.value))
            + QStringLiteral("\">") + (before ? QStringLiteral("−") : QStringLiteral("+")) + offset + QStringLiteral("</span>");
    }

    // 千位分隔：每三位插一个逗号。
    QString Writer::number(quint64 value)
    {
        const auto digits = QString::number(value); // 原数字。
        QString out; // 结果。
        for (qsizetype index = 0; index < digits.size(); ++index)
        {
            if (index > 0 && (digits.size() - index) % 3 == 0)
            {
                out += QLatin1Char(',');
            }
            out += digits.at(index);
        }
        return out;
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

    QString Writer::categoryTag(const QString& key) const
    {
        return QStringLiteral("<span class=\"dot\" style=\"background:") + ActivityCategoryColor(ReportActivityCategoryIndex(key))
            + QStringLiteral("\"></span>") + categoryLabel(key);
    }

    // 操作类键查表翻译，未登记的归入“其他”。
    QString Writer::operationLabel(const QString& key) const
    {
        const auto source = LookupSource(kOperationTexts, key); // 登记的源文。
        return label(source.isEmpty() ? QStringLiteral("其他") : source);
    }

    QString Writer::operationList(const QStringList& keys) const
    {
        QStringList labels; // 去重后的名称。
        for (const auto& key : keys)
        {
            const auto name = operationLabel(key); // 名称。
            if (!labels.contains(name))
            {
                labels.append(name);
            }
        }
        return labels.isEmpty() ? QStringLiteral("—") : labels.join(label(QStringLiteral("、")));
    }

    QString Writer::sourceList(const QStringList& keys) const
    {
        QStringList labels; // 名称。
        for (const auto& key : keys)
        {
            const auto source = LookupSource(kSourceTexts, key); // 登记的源文。
            labels.append(source.isEmpty() ? text(key) : label(source));
        }
        return labels.isEmpty() ? QStringLiteral("—") : labels.join(QStringLiteral(" · "));
    }

    QString Writer::reasonLabel(const QString& key) const
    {
        const auto source = LookupSource(kReasonTexts, key); // 登记的源文。
        return source.isEmpty() ? text(key) : label(source);
    }

    QString Writer::scopeChip(const QString& key) const
    {
        const auto source = LookupSource(kScopeTexts, key); // 登记的源文。
        if (source.isEmpty())
        {
            return QString();
        }
        const bool remote = key == QLatin1String("public") || key == QLatin1String("host"); // 公网或主机名。
        return QStringLiteral("<span class=\"chip") + (remote ? QStringLiteral(" chip-warn") : QString()) + QStringLiteral("\">")
            + label(source) + QStringLiteral("</span>");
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

    // 比例细条：宽度按百分比取整，最少 2%，让非零值总能看见。
    QString Writer::inlineBar(quint64 value, quint64 maximum)
    {
        if (maximum == 0 || value == 0)
        {
            return QString();
        }
        const auto percent = (std::max)(quint64(2), (value * 100ULL + maximum / 2) / maximum); // 百分比。
        return QStringLiteral("<span class=\"ibar\"><span style=\"width:%1%\"></span></span>").arg((std::min)(percent, quint64(100)));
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

    void TableHead(Writer& writer, const QStringList& labels, const QString& cls)
    {
        QString head = cls.isEmpty() ? QStringLiteral("<table><thead><tr>")
            : QStringLiteral("<table class=\"") + cls + QStringLiteral("\">") + QStringLiteral("<thead><tr>"); // 表头。
        for (const auto& label : labels)
        {
            head += QStringLiteral("<th>") + label + QStringLiteral("</th>");
        }
        writer.raw(head + QStringLiteral("</tr></thead><tbody>\n"));
    }

    QString Cell(const QString& escaped)
    {
        return QStringLiteral("<td>") + escaped + QStringLiteral("</td>");
    }

    QString MonoCell(const QString& escaped)
    {
        return QStringLiteral("<td class=\"v\">") + escaped + QStringLiteral("</td>");
    }

    QString NumCell(quint64 value)
    {
        return QStringLiteral("<td class=\"num\">") + Writer::number(value) + QStringLiteral("</td>");
    }

    // 类别颜色：文件、注册表、网络、进程、服务、内存、线程取分类色板前七个槽位，“其他”用中性灰。
    QString ActivityCategoryColor(std::size_t index)
    {
        static const char* const kColors[kReportActivityCategories] = {"#257de0", "#f47230", "#00b894", "#f2a600",
            "#ee7fac", "#008a17", "#6a4ce2", "#9aa3b5"}; // 固定顺序。
        return QString::fromLatin1(kColors[index < kReportActivityCategories ? index : kReportActivityCategories - 1]);
    }

    // 数据没有覆盖全部记录时的统一说明（活动图、时间线、清单共用）。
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

// 组装整份文档：文档头（CSP、样式）→ 页头 → 概要 → 行为概览 → 窗口截图 → 行为签名 → ATT&CK → 内存与代码执行 → 时间线 → 网络 → 进程 →
// 文件与系统活动 → IOC → 操作统计 → 技术信息 → 完整行为树（浮层，打印时展开）→ 页脚。
QByteArray BuildBehaviorReportHtml(const ReportData& data, const ks::i18n::SourceTextSnapshot& texts)
{
    html::Writer writer(texts); // 书写器。
    writer.setTimeOrigin(data.capture.startUtc != 0 ? data.capture.startUtc : data.capture.firstEventUtc);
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
    html::AppendOverviewSection(writer, data);
    html::AppendStorySection(writer, data);
    html::AppendScreenshotsSection(writer, data);
    html::AppendRulesSection(writer, data);
    html::AppendAttackSection(writer, data);
    html::AppendMemorySection(writer, data);
    html::AppendTimelineSection(writer, data);
    html::AppendNetworkSection(writer, data);
    html::AppendProcessSection(writer, data);
    html::AppendFilesSection(writer, data);
    html::AppendObjectsSection(writer, data);
    html::AppendIocSection(writer, data);
    html::AppendActivitySection(writer, data);
    AppendTechnicalSection(writer, data);
    html::AppendBehaviorTree(writer, data);
    // 3) 页脚。
    writer.raw(QStringLiteral("<footer>") + writer.label(QStringLiteral("这份报告不含脚本，可直接打印或另存为 PDF。"))
        + QStringLiteral("</footer>\n</main>\n</body>\n</html>\n"));
    return writer.out().toUtf8();
}
}
