#pragma once

// ============================================================
// FeatureNavigatorTrack.h
// 作用：功能目录滚动区里的绝对定位轨道（QScrollArea 的 widget，widgetResizable=false）。
// - 按流式布局摆放分组行、子项行（条目、术语、Dock 节点、筛选时的扁平页面行）与嵌套页面行；
// - 自绘引导线、当前页强调段与参考区分隔线；
// - 窄栏态（p=0）分组行位于 g·(H_G + 4)，参考区（术语、全部页面）贴视口底部；面板态按流式位置排列，
//   两者之间按 u(p) 插值，分组行位置在两种状态间连续。
// 流式布局（O(行数)，只遍历自身向量）：
//   y = 0；对每个可见分区 g：rowTop = y；y += H_G + 4；e_g = (筛选且 openWhenFiltering ? 1 : o_g)·u(p)；
//   子项区高 C_g = 2 + Σ子项高 + 6（Dock 节点：节点高 + e_dock·Σ页面高）；y += e_g·C_g；
//   子项 k 的 top = rowTop + H_G + e_g·(2 + Σ_{j<k} H_j)；第一个参考分区之前 y += 12 + 1 + 11（分隔线在 y + 12）。
//   筛选无命中的分区（filteredOut）：存在度 f = 1 − u(p)，只放分组行（整行透明度 f），y += f·(H_G + 4)；f = 0 时整区隐藏。
//   这样窄栏保留的筛选文字在展开首帧/收起末帧切换生效时，图标不会瞬间消失或跳位。
// 驱动：本体每帧（或静止时数据变化后）构造 FeatureNavigatorTrackFrame 调 relayout。
// 约束：不需要 Q_OBJECT；不用 findChildren、不触发 QLayout；行控件父控件是本轨道，
//   但生命周期由本体（分组行、条目、术语）与 FeatureNavigatorPageTree（Dock 节点、页面行）负责，本轨道只持 QPointer。
// 实现文件：UI/FeatureNavigatorTrack.cpp（B 组）。
// ============================================================

#include <QPointer>
#include <QRect>
#include <QVector>
#include <QWidget>
#include <QtGlobal>

#include <functional>

class QAbstractButton;
class QPaintEvent;
class QRegion;

namespace ks::ui
{
    class FeatureNavigatorGroupRow;

    // FeatureNavigatorTrackLeaf：Dock 节点下的一条树状页面行（绝对 x = 52，行宽 Wc − 62，引导线 x = 46）。
    struct FeatureNavigatorTrackLeaf
    {
        QPointer<QAbstractButton> row; // row：页面行（FeatureNavigatorEntryButton，Kind::Page）。
        int height = 0;                // height：行高（单行，ChildRowHeight）。
        bool visible = false;          // visible：逻辑可见（数据决定）；实际显隐由轨道按 e_dock 决定。
        bool current = false;          // current：是否当前页（画强调段）。
    };

    // FeatureNavigatorTrackChild：分区下的一条子项（绝对 x = 40，行宽 Wc − 50，引导线 x = 23）。
    struct FeatureNavigatorTrackChild
    {
        QPointer<QAbstractButton> row;            // row：条目、术语、Dock 节点或筛选时的扁平页面行。
        int height = 0;                           // height：当前宽度下的行高（由提供方按行宽求出）。
        bool visible = false;                     // visible：逻辑可见（筛选、可用性决定）；实际显隐由轨道按 e_g 决定。
        bool current = false;                     // current：是否当前页（画引导线强调段）。
        int nestedKey = -1;                       // nestedKey：Dock 节点的分组通道键（1000 + 序号）；-1 表示普通子项。
        QVector<FeatureNavigatorTrackLeaf> nested; // nested：Dock 节点下的页面行（只在 nestedKey ≥ 0 时有意义）。
    };

    // FeatureNavigatorTrackSection：一个分区（8 个分组、术语、全部页面）。
    struct FeatureNavigatorTrackSection
    {
        int key = 0;                                   // key：分区编号（0..7、100、101），也是分组通道键。
        QPointer<FeatureNavigatorGroupRow> header;     // header：分组行（绝对 x = 7，宽 lerp(32, Wc − 17, a)）。
        int headerHeight = 0;                          // headerHeight：分组行高 H_G（GroupRowHeight）。
        bool visible = true;                           // visible：分区是否参与显示（窄栏也不显示的分区为 false）。
        // filteredOut：筛选生效且本分区无命中，但窄栏会显示它（visible 仍为 true）。色带过渡中分组行按 1 − u(p)
        //      淡出/淡入并让出高度，与窄栏首末帧一致；静止展开（u = 1）时整区隐藏。
        bool filteredOut = false;
        bool reference = false;                        // reference：术语、全部页面——窄栏贴底，且之前画分隔线。
        bool openWhenFiltering = true;                 // openWhenFiltering：筛选时是否视为展开；折叠的“全部页面”不参与筛选，填 false。
        bool containsCurrent = false;                  // containsCurrent：分区含当前页；分组行 checked = 含当前页 && e_g < 0.5。
        QVector<FeatureNavigatorTrackChild> children;  // children：子项，按显示顺序。
    };

    // FeatureNavigatorTrackFrame：一次布局的输入。
    struct FeatureNavigatorTrackFrame
    {
        qreal band = 0.0;                    // band：色带进度 p（0 窄栏，1 展开）。
        int width = 0;                       // width：内容目标宽度 Wc（轨道自身宽度也设为它）。
        int viewportHeight = 0;              // viewportHeight：滚动区视口高度 Hv（窄栏贴底位置用）。
        int minimumHeight = 0;               // minimumHeight：轨道最小高度；过渡中由本体传 s(p) + Hv，静止时传 0。
        bool filtering = false;              // filtering：筛选中，openWhenFiltering 为真的分区展开度视为 1、不插值。
        std::function<qreal(int)> openness;  // openness：按通道键返回展开度 o（分区或 Dock 节点）；为空时按 1 处理。
    };

    class FeatureNavigatorTrack final : public QWidget
    {
    public:
        // 构造函数作用：创建透明、不铺底的轨道。入参 parent：父控件（本体；随后由 QScrollArea::setWidget 接管）。
        explicit FeatureNavigatorTrack(QWidget* parent);

        // setSections 作用：整体替换分区数据。行集合（行指针序列）变化时重新排 z 序：先 raise 全部子项与页面行，
        //      再 raise 分组行，使子项从分组行下方滑出，并隐藏不再出现在新数据里的旧行（例如退出筛选后的扁平页面行）；
        //      行集合未变时只更新数据，不 raise。不立即重排，需随后调 relayout。
        // 入参 sections：按显示顺序的分区（8 组在前，参考分区在后）。
        void setSections(QVector<FeatureNavigatorTrackSection> sections);

        // setFocusChainHead 作用：登记焦点链起点（本体的筛选框）。行集合变化时，全部行（分组行 → 子项 → 页面行，
        //      不论当前是否可见）按显示顺序接在它之后，Tab 与无鼠标模式的控件顺序随显示顺序；隐藏的行由 Tab 自动跳过。
        // 入参 head：起点控件，须与各行同属一个窗口；传 nullptr 表示不调整焦点链。不立即重排，下次行集合变化时生效。
        void setFocusChainHead(QWidget* head);

        // section 作用：按分区编号取可修改/只读的分区数据（就地改 visible、containsCurrent 等后调 relayout）。
        // 入参 key：分区编号；返回：找不到时为 nullptr。
        FeatureNavigatorTrackSection* section(int key);
        const FeatureNavigatorTrackSection* section(int key) const;

        // sections 作用：返回全部分区数据（只读）。
        const QVector<FeatureNavigatorTrackSection>& sections() const;

        // setEmptyLabel 作用：登记空结果提示（QLabel，父控件为本轨道）及其是否显示。
        // 位置：8 个分组之后、参考区分隔线之前，x = 48，宽 Wc − 48 − 10，高按 heightForWidth。不立即重排。
        void setEmptyLabel(QWidget* label, bool visible);

        // relayout 作用：按 frame 计算并应用全部几何：分组行 geometry、setLabelOpacity(a)、setOpenness(o)、checked；
        //      子项/页面行 geometry、setPaintOpacity(子项透明度)，e = 0 的行 hide()；位置未变的行跳过 setGeometry；
        //      轨道高度 = max(流式高度, frame.minimumHeight)，宽度 = frame.width；只 update 引导线与分隔线所在窄条。
        // 入参 frame：本次布局输入。调用方式：本体 applyMotionFrame 每帧调用；静止时数据变化后调用。
        void relayout(const FeatureNavigatorTrackFrame& frame);

        // rowTopAtEnd 作用：不移动任何控件，按 endFrame 计算 row（分组行、子项或页面行）的 top，用于求滚动目标。
        // 入参 row：目标行；endFrame：终态输入（通常 band = 1）。返回：轨道坐标 top；row 不在本轨道或不可见时返回 -1。
        int rowTopAtEnd(const QWidget* row, const FeatureNavigatorTrackFrame& endFrame) const;

        // flowHeight 作用：不移动任何控件，按 frame 计算流式内容高度（含底部留白），用于求终态最大滚动值。
        int flowHeight(const FeatureNavigatorTrackFrame& frame) const;

        // contentHeight 作用：上一次 relayout 得到的流式内容高度。
        int contentHeight() const;

        // keyboardOrder 作用：方向键顺序。railPresentation 为 true 时返回可见分组行（含参考分区）；
        //      否则返回实际可见且可用的子项行（条目、术语、Dock 节点、页面行），按显示顺序，不含分组行。
        QVector<QAbstractButton*> keyboardOrder(bool railPresentation) const;

        // displayOrder 作用：面板态全部实际可见且可用的行（分组行 + 子项 + 页面行）按显示顺序，供分组行上 ↑↓ 移动。
        QVector<QAbstractButton*> displayOrder() const;

        // parentRowOf 作用：子项所属分组行、页面行所属 Dock 节点行（← 键使用）。
        // 入参 row：任一行；返回：上一级行，分组行本身或找不到时返回 nullptr。
        QAbstractButton* parentRowOf(const QWidget* row) const;

        // sectionKeyOf 作用：行所在分区编号（分组行、子项、页面行均可）。找不到返回 -1。
        int sectionKeyOf(const QWidget* row) const;

        // currentRow 作用：第一条逻辑可见的当前页行（子项或页面行），没有时返回 nullptr；用于求“当前条目”滚动目标。
        const QWidget* currentRow() const;

    protected:
        // paintEvent 作用：只画引导线（FeatureNavigatorGuideColor）、当前页强调段（FeatureNavigatorCurrentMarkerColor）
        //      与参考区分隔线；各自乘记录的透明度。行底面与文字由行控件自己画。
        void paintEvent(QPaintEvent* event) override;

    private:
        // Decoration：一段需要自绘的竖线或强调段（轨道坐标）。
        struct Decoration
        {
            QRect rect;            // rect：线段矩形（引导线宽 1，强调段宽 2）。
            qreal opacity = 1.0;   // opacity：绘制透明度（随子项透明度）。
            bool marker = false;   // marker：true 为当前页强调段，false 为引导线。
        };

        // RowPlacement：一行的计算结果。
        struct RowPlacement
        {
            QAbstractButton* row = nullptr; // row：行控件（计算时从 QPointer 取出，同一次调用内有效）。
            QRect geometry;                 // geometry：目标几何（轨道坐标）。
            qreal opacity = 1.0;            // opacity：子项/页面行绘制透明度；分组行为 a(p)。
            qreal presence = 1.0;           // presence：分组行整行绘制透明度（筛选无命中的分区在过渡中为 1 − u(p)，其余为 1）。
            qreal openness = 0.0;           // openness：分组行/Dock 节点折角展开度 o。
            bool shown = false;             // shown：是否显示（e = 0 或分区不可见时为 false）。
            bool header = false;            // header：是否分组行（应用 setLabelOpacity/setOpenness/checked）。
            bool dockNode = false;          // dockNode：是否 Dock 节点行（应用 setPaintOpacity/setOpenness/checked）。
            bool checked = false;           // checked：分组行/Dock 节点行选中态（含当前页 && 展开度 < 0.5）。
        };

        // RailPlan：窄栏态（p = 0）参考分区（术语、全部页面）的贴底位置。
        struct RailPlan
        {
            QVector<int> tops;   // tops：按 m_sections 下标记录参考分区的行顶，非参考分区为 0。
            int minimumTop = 0;  // minimumTop：参考分区允许的最高位置 = 最后一个分组行底 + 12（没有分组时为 0）。
        };

        // LayoutResult：一次布局的完整结果。
        struct LayoutResult
        {
            QVector<RowPlacement> rows;        // rows：全部行（含隐藏行），按显示顺序。
            QVector<Decoration> decorations;   // decorations：引导线与强调段。
            QRect separator;                   // separator：参考区分隔线矩形，空矩形表示不画。
            qreal separatorOpacity = 0.0;      // separatorOpacity：分隔线透明度 a(p)。
            QRect emptyLabelGeometry;          // emptyLabelGeometry：空结果提示几何。
            bool emptyLabelShown = false;      // emptyLabelShown：是否显示空结果提示。
            int flowHeight = 0;                // flowHeight：流式内容高度（含底部留白）。
        };

        // computeLayout 作用：纯计算（const，不改控件），relayout、rowTopAtEnd、flowHeight 共用同一套公式。
        // 入参 frame：布局输入；返回：完整结果。
        LayoutResult computeLayout(const FeatureNavigatorTrackFrame& frame) const;

        // applyLayout 作用：把结果应用到控件（跳过未变的几何与透明度），记录自绘数据并按新旧自绘区域局部 update。
        void applyLayout(const LayoutResult& layout);

        // restackRows 作用：先 raise 子项与页面行，再 raise 分组行（只在行集合变化时调用）。
        void restackRows();

        // rebuildFocusChain 作用：从 m_focusChainHead 起，按显示顺序逐对 QWidget::setTabOrder 串起全部行
        //      （只在行集合变化时调用；不接受焦点的行跳过）。
        void rebuildFocusChain();

        // hasSameRows 作用：sections 的行指针序列是否与当前 m_sections 完全相同（决定是否 restack）。
        bool hasSameRows(const QVector<FeatureNavigatorTrackSection>& sections) const;

        // decorationRegion 作用：一组自绘数据覆盖的区域（引导线、强调段、分隔线外扩 1px），用于局部 update。
        QRegion decorationRegion(const QVector<Decoration>& decorations, const QRect& separator) const;

        // opennessFor 作用：从 frame 取通道展开度；frame.openness 为空时返回 fallback。
        static qreal opennessFor(const FeatureNavigatorTrackFrame& frame, int key, qreal fallback);

        // railPlan 作用：按视口高度求窄栏态参考分区的贴底行顶：最后一个参考分区底边 = Hv − 6，
        //      其余依次向上留 4；与分组行重叠时改为排在最后一个分组行之后 12。
        // 入参 viewportHeight：滚动区视口高度 Hv。返回：贴底位置与允许的最高位置。
        RailPlan railPlan(int viewportHeight) const;

        // appendHiddenRows 作用：把一个不显示的分区（分组行、子项、页面行）全部记为隐藏。
        // 入参 rows：输出的行结果；section：不显示的分区。
        static void appendHiddenRows(QVector<RowPlacement>& rows, const FeatureNavigatorTrackSection& section);

        // appendHiddenChild 作用：把一条不显示的子项及其嵌套页面行记为隐藏。
        // 入参 rows：输出的行结果；child：不显示的子项。
        static void appendHiddenChild(QVector<RowPlacement>& rows, const FeatureNavigatorTrackChild& child);

        QVector<FeatureNavigatorTrackSection> m_sections; // m_sections：分区数据（按显示顺序）。
        QPointer<QWidget> m_emptyLabel;                   // m_emptyLabel：空结果提示（不拥有）。
        QPointer<QWidget> m_focusChainHead;               // m_focusChainHead：焦点链起点（筛选框，不拥有）。
        bool m_emptyLabelVisible = false;                 // m_emptyLabelVisible：空结果提示是否应显示。
        QVector<Decoration> m_decorations;                // m_decorations：上一次布局的引导线与强调段。
        QRect m_separator;                                // m_separator：上一次布局的分隔线矩形。
        qreal m_separatorOpacity = 0.0;                   // m_separatorOpacity：上一次布局的分隔线透明度。
        int m_contentHeight = 0;                          // m_contentHeight：上一次布局的流式内容高度。
    };
}
