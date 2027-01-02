#include "BehaviorReportHtmlParts.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <map>
#include <vector>

// ============================================================
// BehaviorReportHtmlCharts.cpp
// 作用：HTML 报告的“活动概览”一节：
// - 活动图：按时间分桶的柱状图，值得关注的记录（强调蓝）贴着基线，常见系统活动（中性灰）叠在上面，
//   规则命中在顶部单独一行用红点标出；每根柱子的悬停说明用 SVG <title>，不需要脚本；
// - 类别分布：每个类别一根横条（从大到小），蓝色部分是值得关注的记录；
// - 按操作分类的明细表：图的表格版本（默认折叠），数字都能在这里读到。
// 图形规格：柱宽不超过 24px，顶端 4px 圆角、基线端方角；叠放的两段之间留 2px 间隙；网格与坐标轴是 1px 实线。
// ============================================================

namespace ks::behavior_analysis::report::html
{
namespace
{
    // 画布与边距（SVG 用户单位，宽度随容器缩放）。
    constexpr double kWidth = 1000.0;   // 画布宽。
    constexpr double kHeight = 210.0;   // 画布高。
    constexpr double kLeft = 56.0;      // 左边距（纵轴刻度）。
    constexpr double kRight = 12.0;     // 右边距。
    constexpr double kTop = 26.0;       // 上边距（规则命中一行）。
    constexpr double kBottom = 26.0;    // 下边距（横轴刻度）。
    constexpr double kBarCap = 24.0;    // 柱宽上限。
    constexpr double kGap = 2.0;        // 叠放与相邻柱之间的间隙。

    // Fmt：坐标保留一位小数，避免输出过长。
    QString Fmt(double value)
    {
        return QString::number(value, 'f', 1);
    }

    // NiceStep：把纵轴最大值分成 4 格时的整齐步长（1、2、5 乘 10 的幂）。
    quint64 NiceStep(quint64 maximum)
    {
        const double raw = (std::max)(1.0, static_cast<double>(maximum) / 4.0); // 原始步长。
        const double magnitude = std::pow(10.0, std::floor(std::log10(raw))); // 数量级。
        const double residual = raw / magnitude; // 归一化后的步长。
        const double nice = residual <= 1.0 ? 1.0 : residual <= 2.0 ? 2.0 : residual <= 5.0 ? 5.0 : 10.0; // 整齐倍数。
        return (std::max)(quint64(1), static_cast<quint64>(nice * magnitude));
    }

    // CompactNumber：刻度用的紧凑写法（1,000 以下原样，其余 1.2K、3.4M）。
    QString CompactNumber(quint64 value)
    {
        if (value < 10000ULL)
        {
            return Writer::number(value);
        }
        if (value < 1000000ULL)
        {
            return QString::number(static_cast<double>(value) / 1000.0, 'g', 3) + QLatin1Char('K');
        }
        return QString::number(static_cast<double>(value) / 1000000.0, 'g', 3) + QLatin1Char('M');
    }

    // OffsetText：相对时间原点的偏移（+M:SS 或 +H:MM:SS），语言无关的纯文本。
    QString OffsetText(quint64 filetime, quint64 origin)
    {
        const bool before = filetime < origin; // 早于原点。
        const quint64 seconds = (before ? origin - filetime : filetime - origin) / 10000000ULL; // 偏移秒。
        const QString body = seconds < 3600ULL
            ? QStringLiteral("%1:%2").arg(seconds / 60ULL).arg(seconds % 60ULL, 2, 10, QLatin1Char('0'))
            : ReportDurationText(seconds * 1000ULL); // 偏移文本。
        return (before ? QStringLiteral("−") : QStringLiteral("+")) + body;
    }

    // BucketWidthText：桶宽的文字（已翻译）。
    QString BucketWidthText(const Writer& writer, quint64 bucket100ns)
    {
        const double milliseconds = static_cast<double>(bucket100ns) / 10000.0; // 毫秒。
        if (milliseconds < 1000.0)
        {
            return writer.tr(QStringLiteral("%1 毫秒")).arg(QString::number(milliseconds, 'g', 4));
        }
        if (milliseconds < 60000.0)
        {
            return writer.tr(QStringLiteral("%1 秒")).arg(QString::number(milliseconds / 1000.0, 'g', 3));
        }
        return writer.tr(QStringLiteral("%1 分钟")).arg(QString::number(milliseconds / 60000.0, 'g', 3));
    }

    // TopRoundedBar：顶端圆角、基线端方角的柱子路径。
    QString TopRoundedBar(double x, double y, double width, double height, const QString& fill)
    {
        const double radius = (std::min)({4.0, width / 2.0, height / 2.0}); // 圆角半径。
        if (radius < 0.5)
        {
            return QStringLiteral("<rect x=\"%1\" y=\"%2\" width=\"%3\" height=\"%4\" fill=\"%5\"/>")
                .arg(Fmt(x), Fmt(y), Fmt(width), Fmt(height), fill);
        }
        return QStringLiteral("<path d=\"M%1 %2V%3Q%1 %4 %5 %4H%6Q%7 %4 %7 %3V%2Z\" fill=\"%8\"/>")
            .arg(Fmt(x), Fmt(y + height), Fmt(y + radius), Fmt(y), Fmt(x + radius), Fmt(x + width - radius), Fmt(x + width), fill);
    }

    // AppendActivityChart：活动图（SVG）与图例。
    void AppendActivityChart(Writer& writer, const ReportData& data, quint64 origin)
    {
        const auto& activity = data.activity; // 活动图数据。
        const std::size_t count = activity.counts.size(); // 桶数。
        // 1) 每桶合计与纵轴范围。
        std::vector<quint64> totals(count, 0); // 每桶记录数。
        quint64 maximum = 0; // 最大桶。
        quint64 hitTotal = 0; // 命中合计。
        for (std::size_t index = 0; index < count; ++index)
        {
            for (const auto value : activity.counts[index])
            {
                totals[index] += value;
            }
            maximum = (std::max)(maximum, totals[index]);
            hitTotal += activity.hits[index];
        }
        const quint64 step = NiceStep(maximum); // 纵轴步长。
        const quint64 yMax = step * 4; // 纵轴最大值。
        const double plotWidth = kWidth - kLeft - kRight; // 绘图区宽。
        const double plotHeight = kHeight - kTop - kBottom; // 绘图区高。
        const double baseline = kTop + plotHeight; // 基线 y。
        const double slot = plotWidth / static_cast<double>(count); // 每桶宽度。
        const double barWidth = (std::max)(1.0, (std::min)(kBarCap, slot - kGap)); // 柱宽。
        const auto scale = [&](quint64 value) { return plotHeight * static_cast<double>(value) / static_cast<double>(yMax); };
        QString svg = QStringLiteral("<div class=\"chart\"><svg viewBox=\"0 0 %1 %2\" role=\"img\" aria-label=\"")
            .arg(Fmt(kWidth), Fmt(kHeight)) + writer.label(QStringLiteral("按时间分布的记录数")) + QStringLiteral("\">"); // 画布。
        // 2) 网格与纵轴刻度（1px 实线，颜色比表面深一级）。
        for (int tick = 0; tick <= 4; ++tick)
        {
            const double y = baseline - scale(step * static_cast<quint64>(tick)); // 刻度 y。
            svg += QStringLiteral("<line x1=\"%1\" y1=\"%2\" x2=\"%3\" y2=\"%2\" stroke=\"%4\" stroke-width=\"1\"/>")
                .arg(Fmt(kLeft), Fmt(y), Fmt(kWidth - kRight), tick == 0 ? QStringLiteral("#c2c2c2") : QStringLiteral("#e7e7e7"));
            svg += QStringLiteral("<text x=\"%1\" y=\"%2\" text-anchor=\"end\" font-size=\"11\" fill=\"#5b6475\">%3</text>")
                .arg(Fmt(kLeft - 8), Fmt(y + 4), CompactNumber(step * static_cast<quint64>(tick)));
        }
        // 3) 每桶：透明热区 + 悬停说明 + 值得关注（贴基线）+ 常见活动（上段，留 2px 间隙）。
        for (std::size_t index = 0; index < count; ++index)
        {
            const double x = kLeft + slot * static_cast<double>(index) + (slot - barWidth) / 2.0; // 柱左。
            const quint64 notable = (std::min)(activity.notable[index], totals[index]); // 值得关注。
            const quint64 routine = totals[index] - notable; // 常见活动。
            const quint64 begin = activity.startUtc + activity.bucket100ns * index; // 桶起点。
            const QString tip = writer.tr(QStringLiteral("%1 至 %2：共 %3 条，值得关注 %4 条，规则命中 %5 条"))
                .arg(OffsetText(begin, origin), OffsetText(begin + activity.bucket100ns, origin), Writer::number(totals[index]),
                    Writer::number(notable), Writer::number(activity.hits[index])); // 悬停说明。
            svg += QStringLiteral("<g><title>") + writer.text(tip) + QStringLiteral("</title>");
            svg += QStringLiteral("<rect x=\"%1\" y=\"%2\" width=\"%3\" height=\"%4\" fill=\"transparent\"/>")
                .arg(Fmt(kLeft + slot * static_cast<double>(index)), Fmt(kTop), Fmt(slot), Fmt(plotHeight));
            const double notableHeight = notable == 0 ? 0.0 : (std::max)(2.0, scale(notable)); // 蓝段高度（非零至少 2px）。
            const double routineHeight = routine == 0 ? 0.0 : (std::max)(1.0, scale(routine) - (notable == 0 ? 0.0 : kGap)); // 灰段高度。
            if (routine == 0 && notable != 0)
            {
                svg += TopRoundedBar(x, baseline - notableHeight, barWidth, notableHeight, QStringLiteral("#257de0"));
            }
            else if (notable != 0)
            {
                svg += QStringLiteral("<rect x=\"%1\" y=\"%2\" width=\"%3\" height=\"%4\" fill=\"#257de0\"/>")
                    .arg(Fmt(x), Fmt(baseline - notableHeight), Fmt(barWidth), Fmt(notableHeight));
            }
            if (routine != 0)
            {
                const double top = baseline - notableHeight - (notable == 0 ? 0.0 : kGap) - routineHeight; // 灰段顶。
                svg += TopRoundedBar(x, top, barWidth, routineHeight, QStringLiteral("#b8bec9"));
            }
            svg += QStringLiteral("</g>");
            // 规则命中：顶部一行的红点（带 2px 表面色描边）。
            if (activity.hits[index] != 0)
            {
                svg += QStringLiteral("<circle cx=\"%1\" cy=\"%2\" r=\"4\" fill=\"#dc3c3d\" stroke=\"#fff\" stroke-width=\"2\"><title>")
                    .arg(Fmt(x + barWidth / 2.0), Fmt(kTop / 2.0))
                    + writer.text(writer.tr(QStringLiteral("规则命中 %1 条")).arg(Writer::number(activity.hits[index])))
                    + QStringLiteral("</title></circle>");
            }
        }
        // 4) 横轴刻度：约 6 个，写相对开始时间的偏移。
        const std::size_t labels = (std::min)(count, std::size_t(6)); // 刻度数。
        for (std::size_t label = 0; label < labels; ++label)
        {
            const std::size_t index = labels == 1 ? 0 : label * (count - 1) / (labels - 1); // 刻度所在的桶。
            const double x = kLeft + slot * (static_cast<double>(index) + 0.5); // 刻度 x。
            const QString anchor = label == 0 ? QStringLiteral("start") : label + 1 == labels ? QStringLiteral("end") : QStringLiteral("middle"); // 对齐。
            svg += QStringLiteral("<text x=\"%1\" y=\"%2\" text-anchor=\"%3\" font-size=\"11\" fill=\"#5b6475\">%4</text>")
                .arg(Fmt(label == 0 ? kLeft : label + 1 == labels ? kWidth - kRight : x), Fmt(kHeight - 8), anchor,
                    writer.text(OffsetText(activity.startUtc + activity.bucket100ns * index, origin)));
        }
        writer.raw(svg + QStringLiteral("</svg></div>\n"));
        // 5) 图例：两段颜色与命中红点都配文字。
        QString legend = QStringLiteral("<div class=\"legend\"><span><span class=\"sw\" style=\"background:#257de0\"></span>")
            + writer.label(QStringLiteral("值得关注")) + QStringLiteral("</span><span><span class=\"sw\" style=\"background:#b8bec9\"></span>")
            + writer.label(QStringLiteral("常见系统活动")) + QStringLiteral("</span>"); // 图例。
        if (hitTotal != 0)
        {
            legend += QStringLiteral("<span><span class=\"sw\" style=\"background:#dc3c3d;border-radius:50%\"></span>")
                + writer.label(QStringLiteral("规则命中")) + QStringLiteral("</span>");
        }
        writer.raw(legend + QStringLiteral("</div>\n"));
        writer.raw(QStringLiteral("<p class=\"small\">") + writer.text(writer.tr(
            QStringLiteral("横轴是相对开始时间的偏移，每根柱子代表 %1；把鼠标停在柱子上可以看到具体数字。"))
            .arg(BucketWidthText(writer, activity.bucket100ns))) + QStringLiteral("</p>\n"));
    }

    // CategoryTotal：一个类别的合计。
    struct CategoryTotal
    {
        QString key;         // 类别键。
        quint64 total = 0;   // 记录数。
        quint64 notable = 0; // 值得关注。
    };

    // AppendCategoryBars：类别分布横条（从多到少），蓝色部分是值得关注的记录。
    void AppendCategoryBars(Writer& writer, const ReportData& data)
    {
        std::map<QString, CategoryTotal> byCategory; // 类别 → 合计。
        for (const auto& row : data.summary)
        {
            auto& total = byCategory[row.category]; // 合计。
            total.key = row.category;
            total.total += row.count;
            total.notable += row.notable;
        }
        std::vector<CategoryTotal> sorted; // 从多到少。
        for (auto& [key, total] : byCategory)
        {
            Q_UNUSED(key);
            sorted.push_back(total);
        }
        std::stable_sort(sorted.begin(), sorted.end(), [](const CategoryTotal& left, const CategoryTotal& right)
        {
            return left.total > right.total;
        });
        if (sorted.empty())
        {
            return;
        }
        const quint64 maximum = sorted.front().total; // 最长条。
        writer.raw(QStringLiteral("<h3>") + writer.label(QStringLiteral("类别分布")) + QStringLiteral("</h3>\n"));
        QString bars; // 横条。
        for (const auto& category : sorted)
        {
            const double notable = 100.0 * static_cast<double>(category.notable) / static_cast<double>(maximum); // 蓝段百分比。
            const double routine = 100.0 * static_cast<double>(category.total - category.notable) / static_cast<double>(maximum); // 灰段百分比。
            const QString tip = writer.tr(QStringLiteral("共 %1 条，值得关注 %2 条"))
                .arg(Writer::number(category.total), Writer::number(category.notable)); // 悬停说明。
            bars += QStringLiteral("<div class=\"cbar\" title=\"") + writer.text(tip) + QStringLiteral("\">") + QStringLiteral("<span>")
                + writer.categoryTag(category.key) + QStringLiteral("</span><span class=\"track\">");
            if (category.notable != 0)
            {
                bars += QStringLiteral("<span class=\"seg n\" style=\"width:%1%\"></span>").arg(Fmt((std::max)(0.5, notable)));
            }
            if (category.total > category.notable)
            {
                bars += QStringLiteral("<span class=\"seg r\" style=\"width:%1%\"></span>").arg(Fmt((std::max)(0.5, routine)));
            }
            bars += QStringLiteral("</span><span class=\"num\">") + Writer::number(category.total) + QStringLiteral("</span></div>");
        }
        writer.raw(bars + QStringLiteral("\n"));
    }

    // AppendSummaryTable：按类别与操作分类的明细表（图的表格版本）。
    void AppendSummaryTable(Writer& writer, const ReportData& data)
    {
        if (data.summary.empty())
        {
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
    }
}

// 活动概览：活动图 → 类别分布 → 明细表。
void AppendActivitySection(Writer& writer, const ReportData& data)
{
    writer.raw(QStringLiteral("<section id=\"activity\"><h2>") + writer.label(QStringLiteral("活动概览")) + QStringLiteral("</h2>\n"));
    AppendWindowOnlyNote(writer, data);
    const quint64 origin = data.capture.startUtc != 0 ? data.capture.startUtc : data.activity.startUtc; // 时间原点。
    if (data.activity.counts.empty())
    {
        writer.note(writer.label(QStringLiteral("采样里没有带时间的记录，无法画活动图。")));
    }
    else
    {
        AppendActivityChart(writer, data, origin);
    }
    if (data.coverage.untimedRows != 0)
    {
        writer.raw(QStringLiteral("<p class=\"small\">") + writer.text(writer.tr(QStringLiteral("有 %1 条记录没有墙上时间，没有画进活动图。"))
            .arg(Writer::number(data.coverage.untimedRows))) + QStringLiteral("</p>\n"));
    }
    AppendCategoryBars(writer, data);
    AppendSummaryTable(writer, data);
    writer.raw(QStringLiteral("</section>\n"));
}
}
