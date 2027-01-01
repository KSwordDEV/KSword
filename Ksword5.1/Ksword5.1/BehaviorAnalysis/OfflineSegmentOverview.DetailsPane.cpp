#include "../Framework.h"
#include "OfflineSegmentOverview.h"

#include "../UI/StructuredFieldView.h"

#include <QEvent>
#include <QFontMetrics>
#include <QHBoxLayout>
#include <QList>
#include <QPointer>
#include <QSizePolicy>
#include <QSplitter>
#include <QVBoxLayout>
#include <QWidget>
#include <algorithm>

// ============================================================
// OfflineSegmentOverview.DetailsPane.cpp
// 作用：“监控与事件”页事件表下方的详情槽（整体交给共享 DetailLayoutHost 折叠、展开或移到右侧）：
// 1) 左列“记录详情”：共享字段视图（标题、搜索、复制、导出、字段树）；“转到…”与网络记录导出
//    作为字段视图的工具行前置控件，和搜索框同排，不再单独占一行；
// 2) 右列“相关对象”：事件与发起方/目标节点、可能的执行路径及断点草稿按钮（createObjectEvidence），
//    这一列自带滚动，详情槽较矮时内容不互相挤压遮挡；
// 3) 两列之间用分隔条，用户可拖动；详情槽变窄（如“详情在右侧”方案）时改为上下排列。
// 调用方式：构造函数建好事件区纵向分隔器后调用 createDetailsPane(vertical)，
//          再把返回的详情槽交给 DetailLayoutRegistry::registerStructuredHost。
// ============================================================

namespace ks::behavior_analysis
{
    namespace
    {
        // DetailColumnsOrientation：
        // - 作用：监听详情两列分隔器的宽度：够宽时左右排列，太窄时上下排列；只改方向与两列比例，不动子控件；
        // - 调用方式：new DetailColumnsOrientation(splitter)，对象挂在分隔器下，随分隔器一起销毁；
        // - 首次布局的尺寸事件早于首帧绘制，首帧即是正确方向。
        class DetailColumnsOrientation final : public QObject
        {
        public:
            // 构造：记住分隔器并安装尺寸事件过滤器。入参 splitter：详情两列分隔器（非空）。
            explicit DetailColumnsOrientation(QSplitter* splitter)
                : QObject(splitter), m_splitter(splitter)
            {
                splitter->installEventFilter(this);
            }

        protected:
            // 只处理分隔器自身的尺寸变化；事件继续交给分隔器正常处理。
            bool eventFilter(QObject* watched, QEvent* event) override
            {
                if (watched == m_splitter && event->type() == QEvent::Resize)
                {
                    applyOrientation();
                }
                return QObject::eventFilter(watched, event);
            }

        private:
            // 按当前宽度决定方向；换方向时按默认比例重新分配两列，避免沿用另一方向的像素尺寸。
            void applyOrientation()
            {
                if (m_splitter.isNull())
                {
                    return;
                }
                // 阈值随字体变化：约 90 个字符宽以下两列并排会过窄；加 6 个字符的回差，避免在阈值附近来回切换。
                const int unit = std::max(1, m_splitter->fontMetrics().horizontalAdvance(QLatin1Char('0'))); // 一个数字的宽度。
                const int narrow = unit * 90; // 窄于此宽度改为上下排列。
                const int wide = narrow + unit * 6; // 宽于此宽度恢复左右排列。
                const int width = m_splitter->width(); // 分隔器当前宽度。
                const Qt::Orientation current = m_splitter->orientation(); // 当前方向。
                Qt::Orientation wanted = current; // 本次应采用的方向。
                if (current == Qt::Horizontal && width < narrow)
                {
                    wanted = Qt::Vertical;
                }
                else if (current == Qt::Vertical && width >= wide)
                {
                    wanted = Qt::Horizontal;
                }
                if (wanted == current)
                {
                    return;
                }
                m_splitter->setOrientation(wanted);
                // 左右排列：记录详情 3 份、相关对象 2 份；上下排列：记录详情在上占多数。
                m_splitter->setSizes(wanted == Qt::Horizontal ? QList<int>{600, 400} : QList<int>{650, 350});
            }

            QPointer<QSplitter> m_splitter; // 被监听的详情两列分隔器。
        };
    }

    // 创建详情槽：动作组 → 记录详情（字段视图）→ 相关对象，两列放进可拖动的分隔器。
    // 入参 vertical：事件区与详情共用的纵向分隔器；返回：已加入 vertical 的详情槽。
    QWidget* OfflineSegmentOverview::createDetailsPane(QSplitter* vertical)
    {
        auto* detailsPane = new QWidget(vertical); // 详情槽：共享详情宿主折叠、展开或移到右侧的整体单位。
        detailsPane->setObjectName(QStringLiteral("aa_archive_details_pane"));
        auto* detailsLayout = new QVBoxLayout(detailsPane); // 只承载两列分隔器；滚动责任在字段视图与相关对象列内部。
        detailsLayout->setContentsMargins(0, 0, 0, 0);
        detailsLayout->setSpacing(0);

        // 1) 动作组：“转到…”与网络记录导出，由字段视图放在搜索框左侧的同一行；两者都不可用时整组隐藏。
        //    先挂在详情槽下，交给字段视图后随它的工具行排列（不能以分隔器为父对象，否则会被当成第三列）。
        m_detailActions = new QWidget(detailsPane);
        m_detailActions->setObjectName(QStringLiteral("aa_archive_detail_actions"));
        auto* actionsRow = new QHBoxLayout(m_detailActions); // 两组动作间距 8px，外侧留白由字段视图工具行负责。
        actionsRow->setContentsMargins(0, 0, 0, 0);
        actionsRow->setSpacing(8);
        actionsRow->addWidget(createTargetActions(m_detailActions)); // “转到…”：与事件表右键同一组跳转动作。
        actionsRow->addWidget(createNetworkExportActions(m_detailActions)); // 网络记录的 PCAP / JSONL 导出。
        m_detailActions->hide(); // 选中记录后由 updateTargetActions 按两组动作的显隐决定。

        // 2) 记录详情：共享字段视图，标题“记录详情”在上，动作组、搜索、复制与导出同排，字段树占其余高度。
        m_details = new ks::ui::StructuredFieldView(detailsPane, m_detailActions);
        m_details->setObjectName(QStringLiteral("aa_archive_event_details"));
        m_details->setValueModelProjection();
        m_details->setHiddenProjectionDeferred();

        // 3) 相关对象：事件节点、可能的执行路径与断点草稿按钮；这一列自带滚动。
        QWidget* relatedObjects = createObjectEvidence(detailsPane);

        // 4) 两列分隔器：宽时左右排列，窄时上下排列；两列都不能被拖到消失。
        auto* columns = new QSplitter(Qt::Horizontal, detailsPane); // 左“记录详情”、右“相关对象”。
        columns->setObjectName(QStringLiteral("aa_archive_detail_columns"));
        columns->setChildrenCollapsible(false);
        columns->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding); // 固定尺寸策略，换方向时不随 Qt 转置。
        // 展开后的详情至少约 10 行文字高：标题、搜索行和几行字段始终可见，拖动分隔条也不会压成一条。
        // 共享详情宿主收起详情或播放展开动画时会临时放开详情槽的高度限制，这个下限只在静止展开时生效。
        columns->setMinimumHeight(columns->fontMetrics().lineSpacing() * 10);
        columns->addWidget(m_details);
        columns->addWidget(relatedObjects);
        columns->setStretchFactor(0, 3);
        columns->setStretchFactor(1, 2);
        columns->setSizes({600, 400});
        new DetailColumnsOrientation(columns); // 随分隔器销毁。
        detailsLayout->addWidget(columns, 1);
        vertical->addWidget(detailsPane);
        return detailsPane;
    }
}
