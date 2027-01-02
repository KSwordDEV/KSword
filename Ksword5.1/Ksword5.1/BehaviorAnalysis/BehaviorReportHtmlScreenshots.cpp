#include "../Framework.h"
#include "BehaviorReportHtmlParts.h"

// ============================================================
// BehaviorReportHtmlScreenshots.cpp
// 作用：HTML 报告的“窗口截图”一节。图像编码后写在网页里，报告仍是单个文件；
// 点图片放大靠锚点 :target 实现，不使用脚本。没有截图时整节不出现。
// ============================================================

namespace ks::behavior_analysis::report::html
{
void AppendScreenshotsSection(Writer& writer, const ReportData& data)
{
    if (data.screenshots.empty() && !data.screenshotsDamaged)
    {
        return;
    }
    writer.raw(QStringLiteral("<section id=\"screenshots\"><h2>") + writer.label(QStringLiteral("窗口截图")) + QStringLiteral("</h2>\n"));
    writer.raw(QStringLiteral("<p class=\"meta\">")
        + writer.label(QStringLiteral("采集期间目标程序显示过的窗口，按时间排列，画面没有变化时不重复保存。点图片放大。")) + QStringLiteral("</p>\n"));
    writer.raw(QStringLiteral("<div class=\"shots\">\n"));
    std::size_t shown = 0; // 已显示张数。
    for (const auto& shot : data.screenshots)
    {
        if (shot.png.isEmpty())
        {
            continue;
        }
        ++shown;
        const auto anchor = QStringLiteral("shot-") + QString::number(shot.ordinal); // 放大用的锚点。
        const auto title = shot.title.isEmpty() ? writer.label(QStringLiteral("无标题窗口")) : writer.value(shot.title, 160); // 窗口标题。
        writer.raw(QStringLiteral("<figure id=\"") + anchor + QStringLiteral("\"><a href=\"#") + anchor + QStringLiteral("\">") + QStringLiteral("<img alt=\"") + writer.label(QStringLiteral("窗口截图"))
            + QStringLiteral("\" src=\"data:image/png;base64,") + QString::fromLatin1(shot.png.toBase64()) + QStringLiteral("\"></a>\n"));
        // 图片说明：时间、窗口标题、所属进程与原始尺寸。
        writer.raw(QStringLiteral("<figcaption><b>") + writer.relative(ReportClock{QStringLiteral("filetime"), shot.time}) + QStringLiteral("</b> ") + title
            + QStringLiteral("<span class=\"alias\">") + writer.processLabel(shot.pid, shot.processName) + QStringLiteral(" · ")
            + QString::number(shot.width) + QStringLiteral("×") + QString::number(shot.height) + QStringLiteral("</span><a class=\"shot-close\" href=\"#screenshots\">")
            + writer.label(QStringLiteral("收起")) + QStringLiteral("</a></figcaption></figure>\n"));
    }
    writer.raw(QStringLiteral("</div>\n"));
    if (shown < data.screenshots.size())
    {
        writer.note(writer.text(writer.tr(QStringLiteral("共 %1 张截图，网页里显示 %2 张，其余的在项目文件里。")).arg(data.screenshots.size()).arg(shown)));
    }
    if (data.screenshotsDamaged)
    {
        writer.note(writer.label(QStringLiteral("有截图读取失败或内容与保存时不一致，没有显示。")), true);
    }
    writer.raw(QStringLiteral("</section>\n"));
}
}
