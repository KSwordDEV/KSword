#include "BehaviorReportHtmlParts.h"

#include <map>
#include <vector>

// ============================================================
// BehaviorReportHtmlCharts.cpp
// 作用：HTML 报告的“操作统计”一节：按类别与操作分类的明细表（默认折叠）。
// 说明：早先这里有按时间分桶的柱状图与类别横条，只是把计数画成图形，读者从中看不出行为之间的关系，
//       已由“行为概览”（时间主线 + 后果分支）和“完整行为树”取代；数字仍能在这张表里读到。
// ============================================================

namespace ks::behavior_analysis::report::html
{
// 操作统计：明细表（折叠）+ 网络流记录数。
void AppendActivitySection(Writer& writer, const ReportData& data)
{
    writer.raw(QStringLiteral("<section id=\"stats\"><h2>") + writer.label(QStringLiteral("操作统计")) + QStringLiteral("</h2>\n"));
    AppendWindowOnlyNote(writer, data);
    if (data.summary.empty())
    {
        writer.note(writer.label(QStringLiteral("没有可统计的记录。")));
        writer.raw(QStringLiteral("</section>\n"));
        return;
    }
    writer.raw(QStringLiteral("<details><summary>") + writer.label(QStringLiteral("按操作分类的明细（表格）")) + QStringLiteral("</summary>\n"));
    TableHead(writer, {writer.label(QStringLiteral("类别")), writer.label(QStringLiteral("操作")), writer.label(QStringLiteral("次数")),
        writer.label(QStringLiteral("值得关注")), writer.label(QStringLiteral("原操作"))});
    for (const auto& row : data.summary)
    {
        QStringList operations; // 原操作键 ×次数。
        for (const auto& [operation, count] : row.operations)
        {
            operations.append(operation + QStringLiteral(" ×") + QString::number(count));
        }
        writer.raw(QStringLiteral("<tr>") + Cell(writer.categoryTag(row.category)) + Cell(writer.operationLabel(row.operationClass))
            + NumCell(row.count) + NumCell(row.notable)
            + QStringLiteral("<td class=\"v small\">") + writer.value(operations.join(QStringLiteral(", ")), 2048) + QStringLiteral("</td></tr>\n"));
    }
    writer.raw(QStringLiteral("</tbody></table>\n</details>\n"));
    writer.note(writer.text(writer.tr(QStringLiteral("网络流记录 %1 条。")).arg(Writer::number(data.networkFlows))));
    if (data.coverage.untimedRows != 0)
    {
        writer.raw(QStringLiteral("<p class=\"small\">") + writer.text(writer.tr(QStringLiteral("有 %1 条记录没有墙上时间。"))
            .arg(Writer::number(data.coverage.untimedRows))) + QStringLiteral("</p>\n"));
    }
    writer.raw(QStringLiteral("</section>\n"));
}
}
