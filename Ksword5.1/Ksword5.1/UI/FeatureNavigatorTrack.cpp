#include "FeatureNavigatorTrack.h"

// ============================================================
// FeatureNavigatorTrack.cpp
// 作用：功能目录滚动区里的绝对定位轨道实现：流式布局、窄栏贴底、引导线/强调段/分隔线自绘、方向键顺序。
// 约束：只遍历自身向量，不用 findChildren，不触发 QLayout；位置未变的行跳过 setGeometry，
//      自绘只 update 引导线与分隔线所在的窄条。
// ============================================================

#include "FeatureNavigatorEntryButton.h"
#include "FeatureNavigatorGroupRow.h"
#include "FeatureNavigatorMetrics.h"
#include "FeatureNavigatorSurface.h"

#include <QAbstractButton>
#include <QPaintEvent>
#include <QPainter>
#include <QRegion>
#include <QSet>

#include <algorithm>
#include <cmath>

namespace ks::ui
{
    namespace
    {
        // roundToInt 作用：把 qreal 四舍五入成 int（/W3 下避免隐式窄化）。
        // 入参 value：浮点值；返回：最接近的整数。
        int roundToInt(const qreal value)
        {
            return static_cast<int>(std::lround(value));
        }

        // headerHeightOf 作用：分区分组行高：优先用提供方给出的 headerHeight，否则向行控件询问。
        // 入参 section：分区；header：已取出的分组行（非空）。返回：逻辑像素高度。
        int headerHeightOf(const FeatureNavigatorTrackSection& section, const FeatureNavigatorGroupRow* header)
        {
            if (section.headerHeight > 0)
            {
                return section.headerHeight;
            }
            return header != nullptr ? header->rowHeight() : navmetrics::kMinimumGroupRowHeight;
        }

        // markerRect 作用：当前页强调段矩形：以引导线 x 为中心宽 2，行上下各内缩 4。
        // 入参 guideX：引导线 x；top/height：行几何。返回：强调段矩形，行太矮时为空矩形。
        QRect markerRect(const int guideX, const int top, const int height)
        {
            const int markerHeight = height - navmetrics::kCurrentMarkerInset * 2;
            if (markerHeight <= 0)
            {
                return QRect();
            }
            return QRect(guideX - 1, top + navmetrics::kCurrentMarkerInset,
                navmetrics::kCurrentMarkerThickness, markerHeight);
        }

        // guideRect 作用：竖直引导线矩形（宽 1）。入参 x：横坐标；top：起点；bottom：终点（不含）。
        // 返回：bottom 不大于 top 时为空矩形。
        QRect guideRect(const int x, const int top, const int bottom)
        {
            if (bottom <= top)
            {
                return QRect();
            }
            return QRect(x, top, navmetrics::kGuideThickness, bottom - top);
        }
    }

    FeatureNavigatorTrack::FeatureNavigatorTrack(QWidget* parent)
        : QWidget(parent)
    {
        // 轨道透明、不铺底，露出宿主色带；行底面与文字由行控件自己画。
        setAttribute(Qt::WA_StyledBackground, false);
        setAutoFillBackground(false);
    }

    void FeatureNavigatorTrack::setSections(QVector<FeatureNavigatorTrackSection> sections)
    {
        // 行指针序列不变时只替换数据（筛选、可用性、当前页、行高变化都走这里），不重排 z 序。
        const bool sameRows = hasSameRows(sections);
        if (!sameRows)
        {
            // ---- 收集新数据里的全部行，用于隐藏被移除的旧行 ----
            QSet<const QWidget*> retained;   // retained：新数据仍引用的行。
            for (const FeatureNavigatorTrackSection& section : sections)
            {
                retained.insert(section.header.data());
                for (const FeatureNavigatorTrackChild& child : section.children)
                {
                    retained.insert(child.row.data());
                    for (const FeatureNavigatorTrackLeaf& leaf : child.nested)
                    {
                        retained.insert(leaf.row.data());
                    }
                }
            }

            // ---- 旧数据里不再出现的行立即隐藏（轨道之后不会再定位它们）----
            for (const FeatureNavigatorTrackSection& section : m_sections)
            {
                for (const FeatureNavigatorTrackChild& child : section.children)
                {
                    QAbstractButton* row = child.row.data();   // row：旧子项行。
                    if (row != nullptr && !retained.contains(row) && !row->isHidden())
                    {
                        row->hide();
                    }
                    for (const FeatureNavigatorTrackLeaf& leaf : child.nested)
                    {
                        QAbstractButton* leafRow = leaf.row.data();   // leafRow：旧页面行。
                        if (leafRow != nullptr && !retained.contains(leafRow) && !leafRow->isHidden())
                        {
                            leafRow->hide();
                        }
                    }
                }
            }
        }

        // ---- 替换数据；行集合变化时重新排 z 序，并按显示顺序重串焦点链 ----
        m_sections = std::move(sections);
        if (!sameRows)
        {
            restackRows();
            rebuildFocusChain();
        }
    }

    void FeatureNavigatorTrack::setFocusChainHead(QWidget* head)
    {
        // 只登记；下次行集合变化（setSections）时生效。
        m_focusChainHead = head;
    }

    FeatureNavigatorTrackSection* FeatureNavigatorTrack::section(const int key)
    {
        // 线性查找：分区只有 10 个。
        for (FeatureNavigatorTrackSection& candidate : m_sections)
        {
            if (candidate.key == key)
            {
                return &candidate;
            }
        }
        return nullptr;
    }

    const FeatureNavigatorTrackSection* FeatureNavigatorTrack::section(const int key) const
    {
        // 只读版本，与可修改版本同一查找规则。
        for (const FeatureNavigatorTrackSection& candidate : m_sections)
        {
            if (candidate.key == key)
            {
                return &candidate;
            }
        }
        return nullptr;
    }

    const QVector<FeatureNavigatorTrackSection>& FeatureNavigatorTrack::sections() const
    {
        return m_sections;
    }

    void FeatureNavigatorTrack::setEmptyLabel(QWidget* label, const bool visible)
    {
        // 只登记，不立即重排；本体随后调用 relayout。
        m_emptyLabel = label;
        m_emptyLabelVisible = visible;
    }

    void FeatureNavigatorTrack::relayout(const FeatureNavigatorTrackFrame& frame)
    {
        // ---- 纯计算 ----
        const LayoutResult layout = computeLayout(frame);

        // ---- 先定轨道尺寸（滚动区据此更新范围），再把结果应用到行 ----
        const int trackWidth = std::max(0, frame.width);                                  // trackWidth：轨道宽 = Wc。
        const int trackHeight = std::max(layout.flowHeight, std::max(0, frame.minimumHeight)); // trackHeight：轨道高。
        if (size() != QSize(trackWidth, trackHeight))
        {
            resize(trackWidth, trackHeight);
        }
        applyLayout(layout);
        m_contentHeight = layout.flowHeight;
    }

    int FeatureNavigatorTrack::rowTopAtEnd(const QWidget* row, const FeatureNavigatorTrackFrame& endFrame) const
    {
        if (row == nullptr)
        {
            return -1;
        }
        // 同一套公式算终态，不移动任何控件。
        const LayoutResult layout = computeLayout(endFrame);
        for (const RowPlacement& placement : layout.rows)
        {
            if (placement.row == row)
            {
                return placement.shown ? placement.geometry.top() : -1;
            }
        }
        return -1;
    }

    int FeatureNavigatorTrack::flowHeight(const FeatureNavigatorTrackFrame& frame) const
    {
        return computeLayout(frame).flowHeight;
    }

    int FeatureNavigatorTrack::contentHeight() const
    {
        return m_contentHeight;
    }

    QVector<QAbstractButton*> FeatureNavigatorTrack::keyboardOrder(const bool railPresentation) const
    {
        QVector<QAbstractButton*> order;   // order：按显示顺序的可聚焦行。
        for (const FeatureNavigatorTrackSection& section : m_sections)
        {
            // ---- 窄栏：只在可见分组行（含参考分区）之间移动 ----
            if (railPresentation)
            {
                FeatureNavigatorGroupRow* header = section.header.data();
                if (header != nullptr && !header->isHidden() && header->isEnabled())
                {
                    order.append(header);
                }
                continue;
            }

            // ---- 面板：只收实际可见且可用的子项与页面行，不含分组行 ----
            for (const FeatureNavigatorTrackChild& child : section.children)
            {
                QAbstractButton* row = child.row.data();
                if (row != nullptr && !row->isHidden() && row->isEnabled())
                {
                    order.append(row);
                }
                for (const FeatureNavigatorTrackLeaf& leaf : child.nested)
                {
                    QAbstractButton* leafRow = leaf.row.data();
                    if (leafRow != nullptr && !leafRow->isHidden() && leafRow->isEnabled())
                    {
                        order.append(leafRow);
                    }
                }
            }
        }
        return order;
    }

    QVector<QAbstractButton*> FeatureNavigatorTrack::displayOrder() const
    {
        QVector<QAbstractButton*> order;   // order：分组行 + 子项 + 页面行，按显示顺序。
        for (const FeatureNavigatorTrackSection& section : m_sections)
        {
            // 分组行在前，随后是它的子项与嵌套页面行。
            FeatureNavigatorGroupRow* header = section.header.data();
            if (header != nullptr && !header->isHidden() && header->isEnabled())
            {
                order.append(header);
            }
            for (const FeatureNavigatorTrackChild& child : section.children)
            {
                QAbstractButton* row = child.row.data();
                if (row != nullptr && !row->isHidden() && row->isEnabled())
                {
                    order.append(row);
                }
                for (const FeatureNavigatorTrackLeaf& leaf : child.nested)
                {
                    QAbstractButton* leafRow = leaf.row.data();
                    if (leafRow != nullptr && !leafRow->isHidden() && leafRow->isEnabled())
                    {
                        order.append(leafRow);
                    }
                }
            }
        }
        return order;
    }

    QAbstractButton* FeatureNavigatorTrack::parentRowOf(const QWidget* row) const
    {
        if (row == nullptr)
        {
            return nullptr;
        }
        // 子项 → 分组行；页面行 → Dock 节点行；分组行本身没有上一级。
        for (const FeatureNavigatorTrackSection& section : m_sections)
        {
            for (const FeatureNavigatorTrackChild& child : section.children)
            {
                if (child.row.data() == row)
                {
                    return section.header.data();
                }
                for (const FeatureNavigatorTrackLeaf& leaf : child.nested)
                {
                    if (leaf.row.data() == row)
                    {
                        return child.row.data();
                    }
                }
            }
        }
        return nullptr;
    }

    int FeatureNavigatorTrack::sectionKeyOf(const QWidget* row) const
    {
        if (row == nullptr)
        {
            return -1;
        }
        // 分组行、子项、页面行都归属所在分区。
        for (const FeatureNavigatorTrackSection& section : m_sections)
        {
            if (section.header.data() == row)
            {
                return section.key;
            }
            for (const FeatureNavigatorTrackChild& child : section.children)
            {
                if (child.row.data() == row)
                {
                    return section.key;
                }
                for (const FeatureNavigatorTrackLeaf& leaf : child.nested)
                {
                    if (leaf.row.data() == row)
                    {
                        return section.key;
                    }
                }
            }
        }
        return -1;
    }

    const QWidget* FeatureNavigatorTrack::currentRow() const
    {
        // 按显示顺序找第一条逻辑可见的当前页行；Dock 节点只代表“含当前页”，取它下面的页面行。
        for (const FeatureNavigatorTrackSection& section : m_sections)
        {
            if (!section.visible)
            {
                continue;
            }
            for (const FeatureNavigatorTrackChild& child : section.children)
            {
                if (!child.visible || child.row.isNull())
                {
                    continue;
                }
                if (child.nestedKey < 0 && child.current)
                {
                    return child.row.data();
                }
                for (const FeatureNavigatorTrackLeaf& leaf : child.nested)
                {
                    if (leaf.visible && leaf.current && !leaf.row.isNull())
                    {
                        return leaf.row.data();
                    }
                }
            }
        }
        return nullptr;
    }

    void FeatureNavigatorTrack::paintEvent(QPaintEvent* event)
    {
        // 没有任何自绘数据时直接返回，避免无谓取色。
        if (m_decorations.isEmpty() && (m_separator.isEmpty() || m_separatorOpacity <= 0.0))
        {
            return;
        }
        const QRect dirty = event != nullptr ? event->rect() : rect();   // dirty：本次需要重绘的区域。
        QPainter painter(this);

        // ---- 颜色在绘制时求值，热换肤与透明模式自动跟随 ----
        const QColor guideColor = FeatureNavigatorGuideColor(this);           // guideColor：引导线与分隔线颜色。
        const QColor markerColor = FeatureNavigatorCurrentMarkerColor(this);  // markerColor：当前页强调段颜色。

        // ---- 参考区分隔线：只占文字列，透明度随 a(p) ----
        if (!m_separator.isEmpty() && m_separatorOpacity > 0.0 && m_separator.intersects(dirty))
        {
            painter.setOpacity(m_separatorOpacity);
            painter.fillRect(m_separator, guideColor);
        }

        // ---- 先画引导线，再画强调段（强调段盖在引导线上）----
        for (const Decoration& decoration : m_decorations)
        {
            if (decoration.marker || decoration.opacity <= 0.0 || !decoration.rect.intersects(dirty))
            {
                continue;
            }
            painter.setOpacity(decoration.opacity);
            painter.fillRect(decoration.rect, guideColor);
        }
        for (const Decoration& decoration : m_decorations)
        {
            if (!decoration.marker || decoration.opacity <= 0.0 || !decoration.rect.intersects(dirty))
            {
                continue;
            }
            painter.setOpacity(decoration.opacity);
            painter.fillRect(decoration.rect, markerColor);
        }
    }

    FeatureNavigatorTrack::RailPlan FeatureNavigatorTrack::railPlan(const int viewportHeight) const
    {
        RailPlan plan;
        plan.tops.fill(0, m_sections.size());

        // ---- 窄栏态分组行依次排列：g·(H_G + 4)，记下最后一个分组行底 ----
        int railY = 0;            // railY：窄栏态下一行的顶边。
        int groupsBottom = 0;     // groupsBottom：最后一个可见分组行底边。
        bool anyGroup = false;    // anyGroup：是否有可见的非参考分区。
        for (const FeatureNavigatorTrackSection& section : m_sections)
        {
            const FeatureNavigatorGroupRow* header = section.header.data();
            if (section.reference || !section.visible || header == nullptr)
            {
                continue;
            }
            const int headerHeight = headerHeightOf(section, header);
            groupsBottom = railY + headerHeight;
            railY += headerHeight + navmetrics::kRowGap;
            anyGroup = true;
        }
        plan.minimumTop = anyGroup ? groupsBottom + navmetrics::kReferenceGap : 0;

        // ---- 参考分区自下而上贴底：最后一个底边 = Hv − 6，其余向上留 4 ----
        int nextBottom = viewportHeight - navmetrics::kBottomMargin;   // nextBottom：下一个参考分区的底边。
        int firstReference = -1;                                       // firstReference：最上面的参考分区下标。
        for (int index = static_cast<int>(m_sections.size()) - 1; index >= 0; --index)
        {
            const FeatureNavigatorTrackSection& section = m_sections[index];
            const FeatureNavigatorGroupRow* header = section.header.data();
            if (!section.reference || !section.visible || header == nullptr)
            {
                continue;
            }
            const int headerHeight = headerHeightOf(section, header);
            plan.tops[index] = nextBottom - headerHeight;
            nextBottom = plan.tops[index] - navmetrics::kRowGap;
            firstReference = index;
        }

        // ---- 与分组行重叠：改排在最后一个分组行之后 12，可用滚轮滚动 ----
        if (firstReference >= 0 && plan.tops[firstReference] < plan.minimumTop)
        {
            int top = plan.minimumTop;   // top：顺排时下一个参考分区的行顶。
            for (int index = 0; index < m_sections.size(); ++index)
            {
                const FeatureNavigatorTrackSection& section = m_sections[index];
                const FeatureNavigatorGroupRow* header = section.header.data();
                if (!section.reference || !section.visible || header == nullptr)
                {
                    continue;
                }
                plan.tops[index] = top;
                top += headerHeightOf(section, header) + navmetrics::kRowGap;
            }
        }
        return plan;
    }

    FeatureNavigatorTrack::LayoutResult FeatureNavigatorTrack::computeLayout(const FeatureNavigatorTrackFrame& frame) const
    {
        LayoutResult result;
        result.rows.reserve(m_sections.size() * 8);

        // ---- 派生量（§3.2）：a(p) 文字显现，u(p) 子项展开 ----
        const qreal band = std::clamp(frame.band, 0.0, 1.0);             // band：色带进度 p。
        const qreal labelReveal = navmetrics::LabelReveal(band);          // labelReveal：a(p)。
        const qreal childReveal = navmetrics::ChildReveal(band);          // childReveal：u(p)。
        const int layoutWidth = std::max(0, frame.width);                       // layoutWidth：Wc。
        const int groupWidth = navmetrics::GroupRowWidth(band, layoutWidth);    // groupWidth：分组行宽 lerp(32, Wc − 17, a)。
        const int childWidth = navmetrics::ChildRowWidth(layoutWidth);          // childWidth：子项行宽 Wc − 50。
        const int nestedWidth = navmetrics::NestedRowWidth(layoutWidth);        // nestedWidth：页面行宽 Wc − 62。
        const int textColumnWidth = std::max(0,
            layoutWidth - navmetrics::kTitleX - navmetrics::kContentRightMargin); // textColumnWidth：文字列宽（分隔线、空提示）。
        const RailPlan rail = railPlan(frame.viewportHeight);             // rail：窄栏贴底位置。

        // ---- 流式布局游标 ----
        int y = 0;                      // y：流式布局下一分区的顶边。
        int maxBottom = 0;              // maxBottom：已显示内容的最低底边。
        bool separatorPlaced = false;   // separatorPlaced：参考区分隔线是否已处理。
        bool anyAbove = false;          // anyAbove：参考区之前是否已有可见内容（分组或空提示）。
        bool emptyPlaced = false;       // emptyPlaced：空结果提示是否已处理。
        int referenceOrdinal = 0;       // referenceOrdinal：已放置的参考分区个数。

        // placeEmptyLabel 作用：在 8 个分组之后、分隔线之前放置空结果提示（只处理一次）。
        const auto placeEmptyLabel = [&]()
        {
            if (emptyPlaced)
            {
                return;
            }
            emptyPlaced = true;
            QWidget* label = m_emptyLabel.data();
            if (label == nullptr || !m_emptyLabelVisible)
            {
                return;
            }
            int labelHeight = label->heightForWidth(textColumnWidth);   // labelHeight：按文字列宽换行后的高度。
            if (labelHeight <= 0)
            {
                labelHeight = label->sizeHint().height();
            }
            result.emptyLabelGeometry = QRect(navmetrics::kTitleX, y, textColumnWidth, labelHeight);
            result.emptyLabelShown = true;
            maxBottom = std::max(maxBottom, y + labelHeight);
            y += labelHeight + navmetrics::kRowGap;
            anyAbove = true;
        };

        for (int index = 0; index < m_sections.size(); ++index)
        {
            const FeatureNavigatorTrackSection& section = m_sections[index];
            FeatureNavigatorGroupRow* header = section.header.data();
            if (!section.visible || header == nullptr)
            {
                appendHiddenRows(result.rows, section);
                continue;
            }

            // ---- 第一个参考分区之前：空提示，然后 12 + 分隔线 1 + 11 ----
            if (section.reference && !separatorPlaced)
            {
                placeEmptyLabel();
                separatorPlaced = true;
                if (anyAbove)
                {
                    y += navmetrics::kReferenceGap;
                    result.separator = QRect(navmetrics::kTitleX, y, textColumnWidth, navmetrics::kSeparatorThickness);
                    result.separatorOpacity = labelReveal;
                    y += navmetrics::kSeparatorThickness + navmetrics::kReferenceGapBelowSeparator;
                }
            }

            // ---- 分组行位置：普通分区即流式位置；参考分区在窄栏贴底位置与流式位置之间按 u(p) 插值 ----
            const int headerHeight = headerHeightOf(section, header);   // headerHeight：H_G。
            int rowTop = y;                                             // rowTop：分组行顶边。
            if (section.reference)
            {
                // 第一个参考分区的下限从“分组后 12”插值到流式位置，之后的参考分区不得压住上一个分区。
                const qreal floorTop = referenceOrdinal == 0
                    ? navmetrics::Lerp(static_cast<qreal>(rail.minimumTop), static_cast<qreal>(y), childReveal)
                    : static_cast<qreal>(y);
                const qreal lerpTop = navmetrics::Lerp(static_cast<qreal>(rail.tops[index]), static_cast<qreal>(y), childReveal);
                rowTop = roundToInt(std::max(lerpTop, floorTop));
                ++referenceOrdinal;
            }

            // ---- 展开度：筛选时参与筛选的分区视为 1（折叠的“全部页面”仍取逻辑展开度）；e_g = o_g·u(p) ----
            const qreal openness = frame.filtering && section.openWhenFiltering
                ? 1.0
                : std::clamp(opennessFor(frame, section.key, 1.0), 0.0, 1.0);   // openness：o_g。
            const qreal expansion = openness * childReveal;                       // expansion：e_g。
            const qreal childOpacity = navmetrics::ChildOpacity(expansion);       // childOpacity：子项透明度。

            // ---- 分组行：x 永远 7；宽度随 a(p)；选中 = 含当前页 && e_g < 0.5 ----
            RowPlacement headerPlacement;
            headerPlacement.row = header;
            headerPlacement.geometry = QRect(navmetrics::kIconCellLeft, rowTop, groupWidth, headerHeight);
            headerPlacement.opacity = labelReveal;
            headerPlacement.openness = openness;
            headerPlacement.shown = true;
            headerPlacement.header = true;
            headerPlacement.checked = section.containsCurrent && expansion < navmetrics::kGroupCheckedThreshold;
            result.rows.append(headerPlacement);
            maxBottom = std::max(maxBottom, rowTop + headerHeight);

            // ---- 子项：top = rowTop + H_G + e_g·(2 + Σ前面子项高) ----
            const int childBase = rowTop + headerHeight;   // childBase：分组行底。
            qreal offset = navmetrics::kGapAfterHeader;    // offset：当前子项相对 childBase 的未缩放偏移。
            int visibleChildren = 0;                       // visibleChildren：逻辑可见的子项数。
            int lastCenter = -1;                           // lastCenter：最后一条已显示子项的竖直中点。
            for (const FeatureNavigatorTrackChild& child : section.children)
            {
                QAbstractButton* row = child.row.data();
                if (row == nullptr || !child.visible)
                {
                    appendHiddenChild(result.rows, child);
                    continue;
                }
                const bool shown = expansion > 0.0;                                  // shown：e_g > 0 才显示。
                const int top = childBase + roundToInt(expansion * offset);          // top：子项顶边。
                RowPlacement placement;
                placement.row = row;
                placement.geometry = QRect(navmetrics::kChildBackgroundLeft, top, childWidth, child.height);
                placement.opacity = childOpacity;
                placement.shown = shown;
                qreal extent = static_cast<qreal>(child.height);   // extent：本子项（含嵌套页面）的未缩放高度。

                if (child.nestedKey >= 0)
                {
                    // ---- Dock 节点：节点高 + e_dock·Σ页面高；选中 = 含当前页 && e_dock < 0.5 ----
                    const qreal dockOpenness = std::clamp(opennessFor(frame, child.nestedKey, 1.0), 0.0, 1.0);
                    placement.dockNode = true;
                    placement.openness = dockOpenness;
                    placement.checked = child.current && dockOpenness < navmetrics::kGroupCheckedThreshold;
                    result.rows.append(placement);
                    if (shown && placement.checked)
                    {
                        const QRect marker = markerRect(navmetrics::kIconCenterX, top, child.height);
                        if (!marker.isEmpty())
                        {
                            result.decorations.append(Decoration{marker, childOpacity, true});
                        }
                    }

                    // ---- 页面行：绝对 x = 52，引导线 x = 46 ----
                    const qreal leafExpansion = expansion * dockOpenness;                 // leafExpansion：页面行展开度。
                    const qreal leafOpacity = navmetrics::ChildOpacity(leafExpansion);    // leafOpacity：页面行透明度。
                    qreal leafOffset = 0.0;    // leafOffset：页面行相对 Dock 节点底的未缩放偏移。
                    int lastLeafCenter = -1;   // lastLeafCenter：最后一条已显示页面行的竖直中点。
                    for (const FeatureNavigatorTrackLeaf& leaf : child.nested)
                    {
                        QAbstractButton* leafRow = leaf.row.data();
                        if (leafRow == nullptr || !leaf.visible)
                        {
                            RowPlacement hiddenLeaf;
                            hiddenLeaf.row = leafRow;
                            result.rows.append(hiddenLeaf);
                            continue;
                        }
                        const int leafTop = childBase + roundToInt(
                            expansion * (offset + static_cast<qreal>(child.height) + dockOpenness * leafOffset));
                        RowPlacement leafPlacement;
                        leafPlacement.row = leafRow;
                        leafPlacement.geometry = QRect(navmetrics::kNestedBackgroundLeft, leafTop, nestedWidth, leaf.height);
                        leafPlacement.opacity = leafOpacity;
                        leafPlacement.shown = leafExpansion > 0.0;
                        result.rows.append(leafPlacement);
                        if (leafPlacement.shown)
                        {
                            maxBottom = std::max(maxBottom, leafTop + leaf.height);
                            lastLeafCenter = leafTop + leaf.height / 2;
                            if (leaf.current)
                            {
                                const QRect marker = markerRect(navmetrics::kNestedGuideX, leafTop, leaf.height);
                                if (!marker.isEmpty())
                                {
                                    result.decorations.append(Decoration{marker, leafOpacity, true});
                                }
                            }
                        }
                        leafOffset += static_cast<qreal>(leaf.height);
                    }
                    extent += dockOpenness * leafOffset;

                    // 页面行引导线：从 Dock 节点底画到最后一条已显示页面行的中点。
                    const QRect nestedGuide = guideRect(navmetrics::kNestedGuideX, top + child.height, lastLeafCenter);
                    if (lastLeafCenter >= 0 && !nestedGuide.isEmpty())
                    {
                        result.decorations.append(Decoration{nestedGuide, leafOpacity, false});
                    }
                }
                else
                {
                    // ---- 普通子项：当前页在引导线上画 2px 强调段 ----
                    result.rows.append(placement);
                    if (shown && child.current)
                    {
                        const QRect marker = markerRect(navmetrics::kIconCenterX, top, child.height);
                        if (!marker.isEmpty())
                        {
                            result.decorations.append(Decoration{marker, childOpacity, true});
                        }
                    }
                }

                // ---- 累计偏移与引导线终点 ----
                if (shown)
                {
                    maxBottom = std::max(maxBottom, top + child.height);
                    lastCenter = top + child.height / 2;
                }
                ++visibleChildren;
                offset += extent;
            }

            // ---- 分组引导线：从分组行底 + 2 画到本组最后一条已显示子项的中点 ----
            if (visibleChildren > 0 && lastCenter >= 0)
            {
                const QRect guide = guideRect(navmetrics::kIconCenterX, childBase + navmetrics::kGuideTopGap, lastCenter);
                if (!guide.isEmpty())
                {
                    result.decorations.append(Decoration{guide, childOpacity, false});
                }
            }

            // ---- 下一分区：y = rowTop + H_G + 4 + e_g·C_g，C_g = 2 + Σ子项高 + 6 ----
            const qreal contentExtent = visibleChildren > 0 ? offset + navmetrics::kGapAfterLastChild : 0.0;
            y = childBase + navmetrics::kRowGap + roundToInt(expansion * contentExtent);
            if (!section.reference)
            {
                anyAbove = true;
            }
        }

        // ---- 没有参考分区时空提示放在最后；流式高度含底部留白 ----
        placeEmptyLabel();
        result.flowHeight = maxBottom > 0 ? maxBottom + navmetrics::kBottomMargin : 0;
        return result;
    }

    void FeatureNavigatorTrack::applyLayout(const LayoutResult& layout)
    {
        // ---- 行：先定几何再显示，避免在旧位置闪一帧；位置未变的行跳过 setGeometry ----
        for (const RowPlacement& placement : layout.rows)
        {
            QAbstractButton* row = placement.row;
            if (row == nullptr)
            {
                continue;
            }
            if (!placement.shown)
            {
                if (!row->isHidden())
                {
                    row->hide();
                }
                continue;
            }
            if (row->geometry() != placement.geometry)
            {
                row->setGeometry(placement.geometry);
            }

            // ---- 视觉状态由轨道统一设置（单一拥有者）----
            if (placement.header || placement.dockNode)
            {
                auto* groupRow = dynamic_cast<FeatureNavigatorGroupRow*>(row);   // groupRow：分组行或 Dock 节点行。
                if (groupRow != nullptr)
                {
                    if (placement.header)
                    {
                        groupRow->setLabelOpacity(placement.opacity);
                    }
                    else
                    {
                        groupRow->setPaintOpacity(placement.opacity);
                    }
                    groupRow->setOpenness(placement.openness);
                    if (groupRow->isChecked() != placement.checked)
                    {
                        groupRow->setChecked(placement.checked);
                    }
                }
            }
            else if (auto* entry = dynamic_cast<FeatureNavigatorEntryButton*>(row))
            {
                entry->setPaintOpacity(placement.opacity);
            }
            if (row->isHidden())
            {
                row->show();
            }
        }

        // ---- 空结果提示 ----
        if (QWidget* label = m_emptyLabel.data())
        {
            if (layout.emptyLabelShown)
            {
                if (label->geometry() != layout.emptyLabelGeometry)
                {
                    label->setGeometry(layout.emptyLabelGeometry);
                }
                if (label->isHidden())
                {
                    label->show();
                }
            }
            else if (!label->isHidden())
            {
                label->hide();
            }
        }

        // ---- 自绘数据：没有变化时不重绘；变化时只 update 新旧窄条 ----
        bool decorationsChanged = layout.decorations.size() != m_decorations.size()
            || layout.separator != m_separator
            || std::abs(layout.separatorOpacity - m_separatorOpacity) > 0.0;
        for (int index = 0; !decorationsChanged && index < layout.decorations.size(); ++index)
        {
            const Decoration& next = layout.decorations[index];
            const Decoration& previous = m_decorations[index];
            decorationsChanged = next.rect != previous.rect || next.marker != previous.marker
                || std::abs(next.opacity - previous.opacity) > 0.0;
        }
        if (!decorationsChanged)
        {
            return;
        }
        QRegion dirty = decorationRegion(m_decorations, m_separator);   // dirty：旧自绘区域。
        dirty += decorationRegion(layout.decorations, layout.separator);
        m_decorations = layout.decorations;
        m_separator = layout.separator;
        m_separatorOpacity = layout.separatorOpacity;
        if (!dirty.isEmpty())
        {
            update(dirty);
        }
    }

    void FeatureNavigatorTrack::restackRows()
    {
        // 页面行最先 raise，其次子项（含 Dock 节点），分组行最后：下一级总是从上一级下面滑出来。
        for (const FeatureNavigatorTrackSection& section : m_sections)
        {
            for (const FeatureNavigatorTrackChild& child : section.children)
            {
                for (const FeatureNavigatorTrackLeaf& leaf : child.nested)
                {
                    if (QAbstractButton* leafRow = leaf.row.data())
                    {
                        leafRow->raise();
                    }
                }
            }
        }
        for (const FeatureNavigatorTrackSection& section : m_sections)
        {
            for (const FeatureNavigatorTrackChild& child : section.children)
            {
                if (QAbstractButton* row = child.row.data())
                {
                    row->raise();
                }
            }
        }
        for (const FeatureNavigatorTrackSection& section : m_sections)
        {
            if (FeatureNavigatorGroupRow* header = section.header.data())
            {
                header->raise();
            }
        }
    }

    void FeatureNavigatorTrack::rebuildFocusChain()
    {
        // 起点未登记时保持 Qt 默认焦点链（后建的行排在窗口焦点链末尾）。
        QWidget* previous = m_focusChainHead.data();   // previous：焦点链上一个已就位的控件。
        if (previous == nullptr)
        {
            return;
        }

        // chainAfter 作用：把 row 接在 previous 之后并前移游标；setTabOrder 对 NoFocus 控件不生效，直接跳过。
        // 入参 row：要接入的行（可为空）。
        const auto chainAfter = [&previous](QWidget* row)
        {
            if (row == nullptr || row->focusPolicy() == Qt::NoFocus)
            {
                return;
            }
            QWidget::setTabOrder(previous, row);
            previous = row;
        };

        // ---- 显示顺序：分组行 → 子项 → 嵌套页面行；隐藏的行同样接入，显示后无需再调整 ----
        for (const FeatureNavigatorTrackSection& section : m_sections)
        {
            chainAfter(section.header.data());
            for (const FeatureNavigatorTrackChild& child : section.children)
            {
                chainAfter(child.row.data());
                for (const FeatureNavigatorTrackLeaf& leaf : child.nested)
                {
                    chainAfter(leaf.row.data());
                }
            }
        }
    }

    bool FeatureNavigatorTrack::hasSameRows(const QVector<FeatureNavigatorTrackSection>& sections) const
    {
        // 逐级比较行指针序列：分区数、分组行、子项数与子项行、页面行数与页面行。
        if (sections.size() != m_sections.size())
        {
            return false;
        }
        for (int sectionIndex = 0; sectionIndex < sections.size(); ++sectionIndex)
        {
            const FeatureNavigatorTrackSection& next = sections[sectionIndex];
            const FeatureNavigatorTrackSection& previous = m_sections[sectionIndex];
            if (next.header.data() != previous.header.data() || next.children.size() != previous.children.size())
            {
                return false;
            }
            for (int childIndex = 0; childIndex < next.children.size(); ++childIndex)
            {
                const FeatureNavigatorTrackChild& nextChild = next.children[childIndex];
                const FeatureNavigatorTrackChild& previousChild = previous.children[childIndex];
                if (nextChild.row.data() != previousChild.row.data()
                    || nextChild.nested.size() != previousChild.nested.size())
                {
                    return false;
                }
                for (int leafIndex = 0; leafIndex < nextChild.nested.size(); ++leafIndex)
                {
                    if (nextChild.nested[leafIndex].row.data() != previousChild.nested[leafIndex].row.data())
                    {
                        return false;
                    }
                }
            }
        }
        return true;
    }

    QRegion FeatureNavigatorTrack::decorationRegion(const QVector<Decoration>& decorations, const QRect& separator) const
    {
        // 每段外扩 1px，覆盖抗锯齿与高 DPI 取整误差。
        QRegion region;
        for (const Decoration& decoration : decorations)
        {
            if (!decoration.rect.isEmpty())
            {
                region += decoration.rect.adjusted(-1, -1, 1, 1);
            }
        }
        if (!separator.isEmpty())
        {
            region += separator.adjusted(-1, -1, 1, 1);
        }
        return region;
    }

    qreal FeatureNavigatorTrack::opennessFor(const FeatureNavigatorTrackFrame& frame, const int key, const qreal fallback)
    {
        // 回调为空时按调用方给出的回退值处理（通常为 1，即展开）。
        return frame.openness ? frame.openness(key) : fallback;
    }

    void FeatureNavigatorTrack::appendHiddenRows(QVector<RowPlacement>& rows, const FeatureNavigatorTrackSection& section)
    {
        // 分组行与全部子项、页面行都记为隐藏。
        RowPlacement headerPlacement;
        headerPlacement.row = section.header.data();
        headerPlacement.header = true;
        rows.append(headerPlacement);
        for (const FeatureNavigatorTrackChild& child : section.children)
        {
            appendHiddenChild(rows, child);
        }
    }

    void FeatureNavigatorTrack::appendHiddenChild(QVector<RowPlacement>& rows, const FeatureNavigatorTrackChild& child)
    {
        // 子项本身与它的嵌套页面行一起隐藏。
        RowPlacement childPlacement;
        childPlacement.row = child.row.data();
        rows.append(childPlacement);
        for (const FeatureNavigatorTrackLeaf& leaf : child.nested)
        {
            RowPlacement leafPlacement;
            leafPlacement.row = leaf.row.data();
            rows.append(leafPlacement);
        }
    }
}
