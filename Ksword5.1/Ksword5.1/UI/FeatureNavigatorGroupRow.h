#pragma once

// ============================================================
// FeatureNavigatorGroupRow.h
// 作用：功能目录的一级行（分组行）与“全部页面”里的 Dock 节点行。
// - Section：18px 分组图标（行内 x=7）+ DemiBold 主文字色名称（行内 x=41）+ 右侧次级色计数与折角；
//   窄栏时轨道把行宽压到 32，只露出图标方块；名称、计数、折角按 setLabelOpacity(a(p)) 显现，
//   名称另有 −6·(1 − a) 的横向偏移；
// - DockNode：无图标，名称在行内 x=16（绝对 56），DemiBold；计数与折角同 Section；作为子项淡入时用 setPaintOpacity。
// 底面：共享 Navigation 外观（ApplyFlatButtonTheme(Neutral, Navigation) + QSS border-radius:5px），
//   paintEvent 先让共享主题画底面（清掉文字和图标），再自绘图标、名称、计数与折角。
// 选中态：只表示“当前页在此组内且子项看不见”，由轨道按 含当前页 && e_g < 0.5 设置；点击不切换（nextCheckState 为空）。
// 提示：窄栏态提示 = 分组名（悬停即可学会图标含义）；面板态提示 = setPanelToolTip 的文字；
//   无障碍名始终是分组名，无障碍描述“%1 项”（由所有者经 setAccessibleDescription 设置）。
// 约束：不需要 Q_OBJECT；点击由所有者连接 QAbstractButton::clicked；几何由轨道绝对定位，不进 QLayout。
// 实现文件：UI/FeatureNavigatorGroupRow.cpp（B 组）。
// ============================================================

#include <QPointF>
#include <QRect>
#include <QSize>
#include <QString>
#include <QToolButton>
#include <QtGlobal>

class QColor;
class QEvent;
class QPainter;
class QPaintEvent;

namespace ks::ui
{
    class FeatureNavigatorGroupRow final : public QToolButton
    {
    public:
        // Kind：行的种类。
        enum class Kind
        {
            Section, // Section：一级分组行（7 个分组、术语、全部页面），有图标。
            DockNode // DockNode：“全部页面”树里的 Dock 节点行，无图标，位于子项列。
        };

        // 构造函数作用：创建行并接入共享 Navigation 主题（含 5px 圆角）、可选中、键盘焦点跟踪
        //      （TrackFlatButtonKeyboardFocus）、Qt::StrongFocus、文字+图标都由自绘承担。
        // 入参 parent：父控件（轨道）；kind：种类；key：Section 为分区编号，DockNode 为 1000 + Dock 序号。
        FeatureNavigatorGroupRow(QWidget* parent, Kind kind, int key);

        // key / kind 作用：返回构造时登记的键与种类。
        int key() const;
        Kind kind() const;

        // setTitle / title 作用：设置/读取名称（当前语言）。设置时同步无障碍名并刷新提示，内容不变时不重绘。
        void setTitle(const QString& title);
        QString title() const;

        // setIconPath / iconPath 作用：设置/读取图标资源路径（仅 Section 使用）。
        // 设置时内部调用 SetThemeButtonIcon(this, QIcon(path))，绘制时用 icon().paint 保留主题图标按真实状态校准。
        void setIconPath(const QString& path);
        QString iconPath() const;

        // setCount 作用：设置计数与是否显示（分组折叠或筛选时显示，筛选时为命中数）。
        // 入参 count：数量；visible：是否画在折角左侧。内容不变时不重绘。
        void setCount(int count, bool visible);
        int count() const;
        bool isCountVisible() const;

        // setOpenness / openness 作用：设置/读取折角展开度 o（0 向右、1 向下，旋转 90°·o）。
        void setOpenness(qreal openness);
        qreal openness() const;

        // setLabelOpacity / labelOpacity 作用：设置/读取名称、计数、折角的显现透明度 a(p)；
        //      名称横向偏移 −6·(1 − a)。图标与底面不受影响。变化小于 1/255 时不重绘。
        void setLabelOpacity(qreal opacity);
        qreal labelOpacity() const;

        // setPaintOpacity / paintOpacity 作用：设置/读取整行绘制透明度（DockNode 作为子项淡入时使用；
        //      Section 平时为 1，筛选无命中的分区在色带过渡中按存在度 1 − u(p) 淡出/淡入）。
        void setPaintOpacity(qreal opacity);
        qreal paintOpacity() const;

        // setRailPresentation / isRailPresentation 作用：切换窄栏/面板两种提示文字（只改提示，不改绘制）。
        void setRailPresentation(bool rail);
        bool isRailPresentation() const;

        // setPanelToolTip 作用：设置面板态提示（默认由所有者设为“展开或收起此分组”；“全部页面”为专用文字）。
        // 入参 toolTip：提示文字；为空时面板态提示回退为名称。
        void setPanelToolTip(const QString& toolTip);

        // rowHeight 作用：本行高度。Section 为 GroupRowHeight，DockNode 为 ChildRowHeight（与子项节奏一致）。
        int rowHeight() const;

        // sizeHint / minimumSizeHint 作用：给出 (32, rowHeight()) 的建议尺寸；行不进布局，仅供查询。
        QSize sizeHint() const override;
        QSize minimumSizeHint() const override;

    protected:
        // paintEvent 作用：共享主题画底面 → 图标（Section，行内 x=7，18px）→ 名称（DemiBold，按 a 透明与偏移，
        //      右侧为计数与折角让位后省略）→ 计数（右缘距行右缘 28）→ 折角（中心距行右缘 14）。整行乘 paintOpacity。
        // 颜色：底面与名称按 FlatButtonColorsForState(FeatureNavigatorButtonPalette(this), Neutral, Navigation,
        //      FeatureNavigatorRowState(...))；计数用 FeatureNavigatorReadableText(TextSecondaryColor, 行底)；
        //      折角 EnsureTextContrast(Blend(底, 文字, 150), 底, 3.0)。
        void paintEvent(QPaintEvent* event) override;

        // changeEvent 作用：字体变化时 updateGeometry 并重绘（行高随字体变化）。
        void changeEvent(QEvent* event) override;

        // nextCheckState 作用：故意留空——选中态只由轨道按当前页设置，点击只发出 clicked。
        void nextCheckState() override;

    private:
        // refreshToolTip 作用：按 m_rail 设置提示（窄栏 = 名称；面板 = m_panelToolTip，空时为名称）。
        void refreshToolTip();

        // titleInset 作用：名称在行内的起点（Section 41，DockNode 16），未含显现偏移。
        int titleInset() const;

        // iconRect 作用：图标矩形（行内 x=7，纵向居中，18×18）；DockNode 返回空矩形。
        QRect iconRect() const;

        // trailingWidth 作用：右侧计数与折角占用的宽度（从行右缘算起），名称据此省略。
        int trailingWidth() const;

        // chevronCenter 作用：折角中心（行内坐标，x = width() − 14，纵向居中）。
        QPointF chevronCenter() const;

        // paintChevron 作用：画小号空心折角（与参数页折角同风格），按 m_openness 旋转 0..90°。
        // 入参 painter：已开始的画家；color：折角颜色。
        void paintChevron(QPainter& painter, const QColor& color) const;

        Kind m_kind = Kind::Section;   // m_kind：行种类。
        int m_key = 0;                 // m_key：分区编号或 Dock 通道键。
        QString m_title;               // m_title：名称（当前语言）。
        QString m_iconPath;            // m_iconPath：图标资源路径（Section）。
        QString m_panelToolTip;        // m_panelToolTip：面板态提示。
        int m_count = 0;               // m_count：计数。
        bool m_countVisible = false;   // m_countVisible：是否显示计数。
        qreal m_openness = 0.0;        // m_openness：折角展开度 o。
        qreal m_labelOpacity = 1.0;    // m_labelOpacity：名称/计数/折角显现透明度 a。
        qreal m_paintOpacity = 1.0;    // m_paintOpacity：整行绘制透明度。
        bool m_rail = true;            // m_rail：是否窄栏态（只影响提示）。
    };
}
