#include "../Framework.h"
#include "BehaviorAnalysisPropagationLegend.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/MainSurfaceStyle.h"
#include "../theme.h"

#include <QEvent>
#include <QPainter>
#include <QSizePolicy>
#include <algorithm>

namespace ks::behavior_analysis
{
namespace
{
    using ks::i18n::sourceText;

    constexpr int kSampleWidth = 28; // 每项线型样例的长度。
    constexpr int kSampleGap = 6; // 样例与文字之间的间距。
    constexpr int kEntryGap = 16; // 相邻两项之间的间距，大于项内间距以区分分组。
    constexpr int kRowGap = 4; // 换行后两行之间的间距。

    // LegendTextColor：
    // - 作用：返回图例文字颜色，对页面可能出现的几层底色都保持 4.5:1；
    // - 返回：校准后的次级文字颜色。
    QColor LegendTextColor()
    {
        const auto colors = ks::ui::MainWindowSurfaceColors(); // 图例所在页面的固定表面层级。
        const QColor backgrounds[]{colors.canvas, colors.toolbar, colors.content}; // 页根、工具带和内容面。
        return KswordTheme::EnsureTextContrastForBackgrounds(KswordTheme::TextSecondaryColor(), backgrounds, 3);
    }
}

    // 输入线型与实际底色，返回统一画笔；颜色取次级文字色并保证图形对比度。
    QPen PropagationLinePen(PropagationLineKind kind, const QColor& background)
    {
        const QColor color = KswordTheme::EnsureTextContrast(
            KswordTheme::TextSecondaryColor(), background, 3.0); // 线条至少 3:1。
        switch (kind)
        {
        case PropagationLineKind::Confirmed:
            return QPen(color, 1.5, Qt::SolidLine);
        case PropagationLineKind::CallOnly:
            return QPen(color, 1.5, Qt::DashLine);
        default:
            return QPen(color, 1.2, Qt::DotLine);
        }
    }

    // 创建图例并生成首帧文字；尺寸随文字自然变化，宽度跟随父布局。
    PropagationLegend::PropagationLegend(QWidget* parent)
        : QWidget(parent)
    {
        QSizePolicy policy(QSizePolicy::Preferred, QSizePolicy::Preferred); // 高度按宽度换行计算。
        policy.setHeightForWidth(true);
        setSizePolicy(policy);
        updateText();
    }

    // 图例换行后高度依赖宽度，布局需要据此分配。
    bool PropagationLegend::hasHeightForWidth() const
    {
        return true;
    }

    // 输入可用宽度，返回换行后的总高度。
    int PropagationLegend::heightForWidth(int width) const
    {
        return layoutEntries(width, nullptr);
    }

    // 首选尺寸：三项排在一行时的宽度。
    QSize PropagationLegend::sizeHint() const
    {
        int width = 0; // 单行排列所需总宽度。
        for (const auto& entry : m_entries)
        {
            width += kSampleWidth + kSampleGap + fontMetrics().horizontalAdvance(entry.text) + kEntryGap;
        }
        width = std::max(0, width - kEntryGap);
        return QSize(width, layoutEntries(width, nullptr));
    }

    // 最小尺寸：最宽的一项能完整显示，其余换行。
    QSize PropagationLegend::minimumSizeHint() const
    {
        int widest = 0; // 单项最大宽度。
        for (const auto& entry : m_entries)
        {
            widest = std::max(widest, kSampleWidth + kSampleGap + fontMetrics().horizontalAdvance(entry.text));
        }
        return QSize(std::min(widest, 160), fontMetrics().height());
    }

    // 输入宽度，逐项排布并在放不下时换行；positions 返回每项左上角。
    int PropagationLegend::layoutEntries(int width, QList<QPoint>* positions) const
    {
        const int lineHeight = fontMetrics().height(); // 每行高度跟随应用字体。
        int x = 0; // 当前行已占用宽度。
        int y = 0; // 当前行顶部。
        for (const auto& entry : m_entries)
        {
            const int entryWidth = kSampleWidth + kSampleGap + fontMetrics().horizontalAdvance(entry.text); // 本项宽度。
            if (x > 0 && x + entryWidth > width)
            {
                x = 0;
                y += lineHeight + kRowGap;
            }
            if (positions)
            {
                positions->append(QPoint(x, y));
            }
            x += entryWidth + kEntryGap;
        }
        return m_entries.isEmpty() ? 0 : y + lineHeight;
    }

    // 绘制线型样例与文字；颜色每次绘制时读取，换肤无需重建控件。
    void PropagationLegend::paintEvent(QPaintEvent*)
    {
        QPainter painter(this); // 图例只有线条和文字，不绘制底色。
        painter.setRenderHint(QPainter::Antialiasing);
        QList<QPoint> positions; // 本次宽度下每项的位置。
        layoutEntries(width(), &positions);
        const int lineHeight = fontMetrics().height(); // 文字行高，样例画在行中线上。
        const QColor background = ks::ui::MainWindowSurfaceColors().canvas; // 线条对比度按页根底色校准。
        const QColor textColor = LegendTextColor(); // 说明文字颜色。
        for (qsizetype index = 0; index < m_entries.size() && index < positions.size(); ++index)
        {
            const auto& entry = m_entries.at(index); // 当前图例项。
            const QPoint origin = positions.at(index); // 当前项左上角。
            const int middle = origin.y() + lineHeight / 2; // 样例线所在高度。
            painter.setPen(PropagationLinePen(entry.kind, background));
            painter.drawLine(QPoint(origin.x(), middle), QPoint(origin.x() + kSampleWidth, middle));
            painter.setPen(textColor);
            const QRect textBox(origin.x() + kSampleWidth + kSampleGap, origin.y(),
                fontMetrics().horizontalAdvance(entry.text) + 2, lineHeight); // 文字区域。
            painter.drawText(textBox, Qt::AlignLeft | Qt::AlignVCenter, entry.text);
        }
    }

    // 语言或字体变化时重排；调色板变化只需重绘。
    void PropagationLegend::changeEvent(QEvent* event)
    {
        QWidget::changeEvent(event);
        if (event->type() == QEvent::LanguageChange || event->type() == QEvent::FontChange)
        {
            updateText();
        }
        else if (event->type() == QEvent::PaletteChange || event->type() == QEvent::ApplicationPaletteChange)
        {
            update();
        }
    }

    // 生成三项说明，并把完整说明同步到无障碍名称与悬停提示。
    void PropagationLegend::updateText()
    {
        m_entries = {
            Entry{PropagationLineKind::Confirmed, sourceText(QStringLiteral("实线 已确认目标执行或文件已保存"))},
            Entry{PropagationLineKind::CallOnly, sourceText(QStringLiteral("虚线 只记录到调用"))},
            Entry{PropagationLineKind::Membership, sourceText(QStringLiteral("点线 线程所属进程"))}
        };
        setAccessibleName(sourceText(QStringLiteral("关系图图例")));
        setToolTip(sourceText(QStringLiteral("虚线表示只记录到调用，没有确认目标真的执行；线上文字为调用类型和次数。")));
        updateGeometry();
        update();
    }
}
