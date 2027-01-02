#include "PageTourListSteps.h"

// ============================================================
// PageTourListSteps.cpp
// 作用：列表页骨架三步（筛选标签 → 判定列 → 原因与建议）的目标查找与步骤组装。
// - 查找：从筛选标签向上逐层寻找包含主列表的页面，只读已创建的控件；
// - 判定列：使用判定委托（VerdictBadgeDelegate）的列，光圈覆盖表头这一节与当前可见的行区域；
// - 说明条：objectName "ksVerdictGuidanceStrip"，选中被标出的行之前是隐藏的，此时光圈落在主列表上；
//   用户关闭了原因与建议（全局偏好）时不追加这一步。
// ============================================================

#include "VerdictGuidanceStrip.h"
#include "VerdictPresentation.h"

#include <QAbstractItemModel>
#include <QAbstractItemView>
#include <QHeaderView>
#include <QList>
#include <QPoint>
#include <QPointer>
#include <QRect>
#include <QSize>
#include <QTableView>
#include <QTreeView>
#include <QWidget>

namespace
{
    // kMinListViewWidth / kMinListViewHeight：视为“主列表”的视图最小尺寸，排除小型辅助列表。
    constexpr int kMinListViewWidth = 120;
    constexpr int kMinListViewHeight = 80;

    // ListPageTargets：一次列表页三步要用到的控件（均为弱引用，控件销毁后自动置空）。
    struct ListPageTargets
    {
        QPointer<QWidget> filterBar;              // filterBar：页面的筛选标签。
        QPointer<QAbstractItemView> primaryView;  // primaryView：页面的主列表（优先带判定列的那张）。
        QPointer<QAbstractItemView> verdictView;  // verdictView：带判定列的列表；页面没有判定列时为空。
        int verdictColumn = -1;                   // verdictColumn：判定列的逻辑列号，-1 表示没有。
        QPointer<QWidget> guidanceStrip;          // guidanceStrip：表格下方的原因与建议说明条（选中被标出的行前隐藏）。
    };

    // isListViewCandidate：
    // - 作用：判断视图能否作为页面主列表（可见、不是表头、尺寸足够）；
    // - 传入 view：候选视图；
    // - 传出：可以作为主列表时返回 true。
    bool isListViewCandidate(const QAbstractItemView* view)
    {
        return view != nullptr
            && qobject_cast<const QHeaderView*>(view) == nullptr
            && view->isVisible()
            && view->width() >= kMinListViewWidth
            && view->height() >= kMinListViewHeight;
    }

    // verdictColumnOf：
    // - 作用：找视图里使用判定委托（VerdictBadgeDelegate）的列；
    // - 传入 view：列表视图；
    // - 传出：判定列逻辑列号；没有模型或没有判定列时返回 -1。
    int verdictColumnOf(const QAbstractItemView* view)
    {
        if (view == nullptr || view->model() == nullptr)
        {
            return -1;
        }
        const int columnCount = view->model()->columnCount(); // 模型顶层列数。
        for (int column = 0; column < columnCount; ++column)
        {
            if (dynamic_cast<ks::ui::VerdictBadgeDelegate*>(view->itemDelegateForColumn(column)) != nullptr)
            {
                return column;
            }
        }
        return -1;
    }

    // horizontalHeaderOf：
    // - 作用：取列表视图的水平表头（表格取 horizontalHeader，树取 header）；
    // - 传入 view：列表视图；
    // - 传出：表头；其他视图类型返回 nullptr。
    QHeaderView* horizontalHeaderOf(QAbstractItemView* view)
    {
        if (auto* const table = qobject_cast<QTableView*>(view))
        {
            return table->horizontalHeader();
        }
        if (auto* const tree = qobject_cast<QTreeView*>(view))
        {
            return tree->header();
        }
        return nullptr;
    }

    // columnRectInHost：
    // - 作用：求判定列（表头这一节 + 当前可见的行区域）在宿主坐标系中的矩形；
    // - 传入 host：引导宿主；view：带判定列的视图；column：判定列逻辑列号；
    // - 传出：矩形；列被隐藏、宽度为零或视图不在宿主内时返回空矩形（该步骤随之跳过）。
    QRect columnRectInHost(QWidget* host, QAbstractItemView* view, const int column)
    {
        if (host == nullptr || view == nullptr || column < 0 || !host->isAncestorOf(view))
        {
            return QRect();
        }
        QHeaderView* const header = horizontalHeaderOf(view);
        if (header == nullptr || header->isSectionHidden(column) || header->sectionSize(column) <= 0)
        {
            return QRect();
        }

        // 表头节的横向位置以表头视口为基准；表头隐藏时改用列表视口顶部作为上沿。
        const int sectionLeft = header->sectionViewportPosition(column); // 判定列在表头视口内的左边界。
        const int sectionWidth = header->sectionSize(column);            // 判定列宽度。
        QWidget* const viewport = view->viewport();
        const QPoint topLeft = header->isVisible()
            ? header->viewport()->mapTo(host, QPoint(sectionLeft, 0))
            : viewport->mapTo(host, QPoint(sectionLeft, 0));
        const QPoint viewportBottom = viewport->mapTo(host, QPoint(0, viewport->height()));
        const int height = viewportBottom.y() - topLeft.y(); // 从表头上沿到可见行底部的高度。
        if (height <= 0)
        {
            return QRect();
        }
        return QRect(topLeft, QSize(sectionWidth, height));
    }

    // collectListPageTargets：
    // - 作用：从筛选标签向上逐层寻找包含主列表的页面，收集三步要用的控件；
    // - 传入 filterBar：可见的筛选标签；contentRoot：查找范围上限（可为空）；
    // - 传出：目标集合；找不到主列表时只有 filterBar 有值。
    ListPageTargets collectListPageTargets(QWidget* filterBar, QWidget* contentRoot)
    {
        ListPageTargets targets;
        targets.filterBar = filterBar;
        if (filterBar == nullptr)
        {
            return targets;
        }

        // ---- 逐层向上：第一层出现可用列表的祖先就是页面范围 ----
        QWidget* pageScope = nullptr; // 找到主列表的那一层祖先。
        for (QWidget* scope = filterBar->parentWidget(); scope != nullptr; scope = scope->parentWidget())
        {
            QAbstractItemView* largestView = nullptr; // 本层面积最大的候选列表。
            int largestArea = 0;                      // 最大候选列表的面积。
            const QList<QAbstractItemView*> views = scope->findChildren<QAbstractItemView*>();
            for (QAbstractItemView* view : views)
            {
                if (!isListViewCandidate(view))
                {
                    continue;
                }
                // 带判定列的列表优先作为判定列步骤与主列表。
                const int column = verdictColumnOf(view);
                if (column >= 0 && targets.verdictView.isNull())
                {
                    targets.verdictView = view;
                    targets.verdictColumn = column;
                }
                const int area = view->width() * view->height();
                if (area > largestArea)
                {
                    largestView = view;
                    largestArea = area;
                }
            }
            if (largestView != nullptr)
            {
                targets.primaryView = !targets.verdictView.isNull() ? targets.verdictView.data() : largestView;
                pageScope = scope;
                break;
            }
            if (scope == contentRoot)
            {
                break;
            }
        }

        // ---- 说明条：先在页面范围内找，找不到再在整个查找范围里找 ----
        if (pageScope != nullptr)
        {
            targets.guidanceStrip = pageScope->findChild<QWidget*>(QStringLiteral("ksVerdictGuidanceStrip"));
        }
        if (targets.guidanceStrip.isNull() && contentRoot != nullptr)
        {
            targets.guidanceStrip = contentRoot->findChild<QWidget*>(QStringLiteral("ksVerdictGuidanceStrip"));
        }
        return targets;
    }
}

namespace ks::ui
{
    QWidget* FindVisibleListFilterBar(QWidget* const scope)
    {
        if (scope == nullptr)
        {
            return nullptr;
        }
        // 同一 Dock 里可能有多个页面各带一个筛选标签：只取当前可见的那一个。
        const QList<QWidget*> bars = scope->findChildren<QWidget*>(QStringLiteral("ksResultFilterBar"));
        for (QWidget* const bar : bars)
        {
            if (bar != nullptr && bar->isVisible() && !bar->visibleRegion().isEmpty())
            {
                return bar;
            }
        }
        return nullptr;
    }

    void AppendListSkeletonTourSteps(QVector<SpotlightStep>& steps, QWidget* const filterBar, QWidget* const contentRoot)
    {
        if (filterBar == nullptr)
        {
            return;
        }
        const ListPageTargets targets = collectListPageTargets(filterBar, contentRoot);

        // ---- 1. 筛选标签 ----
        const QPointer<QWidget> barTarget = targets.filterBar; // 筛选标签的弱引用。
        SpotlightStep filterStep;
        filterStep.id = QStringLiteral("list_pages_filter");
        filterStep.target = [barTarget]() -> QWidget*
        {
            return barTarget.data();
        };
        filterStep.titleSource = QStringLiteral("筛选标签");
        filterStep.bodySource = QStringLiteral("标签带计数，点“需关注”只看值得检查的条目。");
        steps.append(filterStep);

        // ---- 2. 判定列：只在带判定列的页面出现；列被隐藏或滚出视口时自动跳过 ----
        if (!targets.verdictView.isNull() && targets.verdictColumn >= 0)
        {
            const QPointer<QAbstractItemView> verdictView = targets.verdictView; // 带判定列的视图。
            const int verdictColumn = targets.verdictColumn;                    // 判定列逻辑列号。
            SpotlightStep verdictStep;
            verdictStep.id = QStringLiteral("list_pages_verdict");
            verdictStep.target = [verdictView]() -> QWidget*
            {
                return verdictView.data();
            };
            verdictStep.rect = [verdictView, verdictColumn](QWidget* host) -> QRect
            {
                return columnRectInHost(host, verdictView.data(), verdictColumn);
            };
            verdictStep.padding = 2;
            verdictStep.titleSource = QStringLiteral("判定列");
            verdictStep.bodySource = QStringLiteral("判定列标出结论：红色高危，橙色可疑；窄列里是图标，悬停看原因。");
            steps.append(verdictStep);
        }

        // ---- 3. 原因与建议：说明条可见时指向它，否则指向主列表；两者都没有时居中说明 ----
        // 用户已关闭说明条（全局偏好）时这一步的说法不成立，直接跳过。
        if (!VerdictGuidancePreference::instance().isGuidanceVisible())
        {
            return;
        }
        const QPointer<QWidget> guidanceStrip = targets.guidanceStrip;        // 表格下方的说明条。
        const QPointer<QAbstractItemView> primaryView = targets.primaryView;  // 页面主列表。
        SpotlightStep guidanceStep;
        guidanceStep.id = QStringLiteral("list_pages_guidance");
        if (!guidanceStrip.isNull() || !primaryView.isNull())
        {
            guidanceStep.target = [guidanceStrip, primaryView]() -> QWidget*
            {
                if (!guidanceStrip.isNull() && guidanceStrip->isVisible())
                {
                    return guidanceStrip.data();
                }
                return primaryView.data();
            };
        }
        guidanceStep.titleSource = QStringLiteral("原因与建议");
        guidanceStep.bodySource = QStringLiteral("选中被标出的行，表格下方会写明原因和处理建议。");
        steps.append(guidanceStep);
    }
}
