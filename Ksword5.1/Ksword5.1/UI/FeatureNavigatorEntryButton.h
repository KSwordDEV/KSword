#pragma once

// ============================================================
// FeatureNavigatorEntryButton.h
// 作用：功能目录的二级行，三种：
// - Entry：精选条目。单行名称（常规字重、主文字色），右侧只画“高危”（错误色文字，不画胶囊）
//   与“实验室”以外分组的“实验”（警告色）；“需驱动”不画，只进悬停提示与筛选文本。
//   筛选框有内容时（setSummaryLineVisible(true)）在名称下显示一行省略的用途说明（次级色）。
// - Page：“全部页面”的页面行。单行；树状时显示叶子名、按深度缩进，筛选时显示完整路径。
// - Term：术语行。术语（常规字重、主文字色）+ 下方换行释义（次级色），高度按宽度计算（heightForWidth 缓存）。
// 底面：共享详情导航主题（ApplyDetailNavigationButtonTheme）+ QSS 追加 margin:1px 0，相邻两条高亮之间留 2px；
//   当前页为共享 Navigation 选中态 + DemiBold。颜色按 FlatButtonColorsForState(FeatureNavigatorButtonPalette(this), …)
//   在绘制时求值，热换肤与深浅主题自动跟随。
// 几何：由轨道绝对定位；文字起点 setTextX 为行内坐标（条目/术语 16，页面 12 + 12·(深度 − 1)）。
// 约束：不需要 Q_OBJECT；类型判断用 dynamic_cast。实现文件：UI/FeatureNavigatorEntryButton.cpp（B 组）。
// ============================================================

#include <QSize>
#include <QString>
#include <QToolButton>
#include <QVector>
#include <QtGlobal>

class QEvent;
class QPaintEvent;

namespace ks::ui
{
    class FeatureNavigatorEntryButton final : public QToolButton
    {
    public:
        // TagKind：文字标签的语义，决定标签颜色与是否绘制。
        enum class TagKind
        {
            HighRisk,     // HighRisk：高危，错误色，总是绘制。
            Experimental, // Experimental：实验，警告色，只在 setExperimentalTagDrawn(true) 时绘制。
            NeedsDriver   // NeedsDriver：需驱动，从不绘制（只进提示与筛选文本）。
        };

        // Tag：一枚文字标签。
        struct Tag
        {
            QString text;                        // text：标签文字（当前语言）。
            TagKind kind = TagKind::NeedsDriver; // kind：标签语义。
        };

        // Kind：行种类，决定行高、文字右侧预留与绘制内容。
        enum class Kind
        {
            Entry, // Entry：精选条目（可选一行说明）。
            Page,  // Page：全部页面的页面行（单行）。
            Term   // Term：术语行（术语 + 换行释义）。
        };

        // 构造函数作用：创建行并接入共享详情导航主题（追加 margin:1px 0）、可选中（只标当前页）、
        //      Qt::StrongFocus、手形光标；宽度策略 Ignored，Term 开启 heightForWidth。
        // 入参 parent：父控件（轨道）；kind：行种类，默认 Entry（兼容旧的单参数调用）。
        explicit FeatureNavigatorEntryButton(QWidget* parent, Kind kind = Kind::Entry);

        // kind 作用：返回构造时的行种类。
        Kind kind() const;

        // setEntryText 作用：设置名称、标签与说明，并作废高度缓存（签名不变）。
        // 入参 title：名称（Page 为叶子名或完整路径）；tags：全部标签（是否绘制由本控件按种类决定）；
        //      summary：Entry 的用途说明 / Term 的释义 / Page 为空。内容未变时直接返回，不触发重绘。
        // 副作用：setText(title)、无障碍名 = title、无障碍描述 = summary。
        void setEntryText(const QString& title, const QVector<Tag>& tags, const QString& summary);

        // title / summary 作用：返回当前名称与说明（供筛选与无障碍）。
        QString title() const;
        QString summary() const;

        // setTextX / textX 作用：设置/读取文字起点（行内坐标）。变化时重绘并作废高度缓存（影响 Term 换行宽度）。
        void setTextX(int x);
        int textX() const;

        // setSummaryLineVisible / isSummaryLineVisible 作用：Entry 是否在名称下显示一行省略说明（筛选时为真）。
        // 变化时作废高度缓存；对 Page/Term 无效。
        void setSummaryLineVisible(bool visible);
        bool isSummaryLineVisible() const;

        // setExperimentalTagDrawn / isExperimentalTagDrawn 作用：是否绘制“实验”标签（“实验室”分组内的条目传 false）。
        void setExperimentalTagDrawn(bool drawn);
        bool isExperimentalTagDrawn() const;

        // rowHeight 作用：给定行宽下的行高。
        // Entry：ChildRowHeight，显示说明行时为 ChildRowHeightWithSummary；Page：ChildRowHeight；
        // Term：上下留白 + 术语一行 + 行距 + 释义按 (width − textX − 8) 换行的高度，带宽度缓存。
        // 入参 width：行宽（Wc − 50 或 Wc − 62）；返回：逻辑像素。
        int rowHeight(int width) const;

        // setPaintOpacity / paintOpacity 作用：设置/读取整行绘制透明度（子项从分组行下方滑出时 smoothstep(0, 1, e_g)）。
        // 变化小于 1/255 时不重绘。
        void setPaintOpacity(qreal opacity);
        qreal paintOpacity() const;

        // sizeHint / minimumSizeHint 作用：按常用侧栏宽度给出建议尺寸（行不进布局，仅供查询）。
        QSize sizeHint() const override;
        QSize minimumSizeHint() const override;

        // hasHeightForWidth / heightForWidth 作用：Term 返回 true / rowHeight(width)；其它种类 heightForWidth 同样返回 rowHeight。
        bool hasHeightForWidth() const override;
        int heightForWidth(int width) const override;

    protected:
        // paintEvent 作用：整行乘 paintOpacity；共享主题画底面（清掉文字和图标）→ 名称（当前页 DemiBold，
        //      右侧为绘制的标签让位后省略）→ 右对齐标签（右缘距行右缘 10，EnsureTextContrast(语义色, 行底, 4.5)）
        //      → Entry 说明行或 Term 换行释义（FeatureNavigatorReadableText(TextSecondaryColor, 行底)）。
        void paintEvent(QPaintEvent* event) override;

        // changeEvent 作用：字体变化时作废高度缓存。
        void changeEvent(QEvent* event) override;

        // nextCheckState 作用：故意留空——选中态代表“当前页”，由页面快照设置，点击只发出跳转。
        void nextCheckState() override;

    private:
        // summaryTextHeight 作用：释义在给定文字宽度下换行后的高度（与绘制同一组换行标志）。
        int summaryTextHeight(int textWidth) const;

        // invalidateHeightCache 作用：作废高度缓存并 updateGeometry。
        void invalidateHeightCache();

        // textRightInset 作用：文字区右缘到行右缘的距离（Entry/Page = kTagRightInset，Term = kTermTextRightInset）。
        int textRightInset() const;

        // drawnTags 作用：按种类与 m_experimentalTagDrawn 过滤出需要绘制的标签（只含高危与允许的实验）。
        QVector<Tag> drawnTags() const;

        Kind m_kind = Kind::Entry;            // m_kind：行种类。
        QString m_title;                      // m_title：名称（当前语言）。
        QVector<Tag> m_tags;                  // m_tags：全部标签（绘制时再过滤）。
        QString m_summary;                    // m_summary：说明或释义（当前语言）。
        int m_textX = 16;                     // m_textX：文字起点（行内坐标），默认 kChildTextInset。
        bool m_summaryLineVisible = false;    // m_summaryLineVisible：Entry 是否显示一行说明。
        bool m_experimentalTagDrawn = true;   // m_experimentalTagDrawn：是否绘制“实验”标签。
        qreal m_paintOpacity = 1.0;           // m_paintOpacity：整行绘制透明度。
        mutable int m_cachedWidth = -1;       // m_cachedWidth：高度缓存对应的行宽，-1 表示无缓存。
        mutable int m_cachedHeight = 0;       // m_cachedHeight：缓存的行高。
    };
}
