#include "../Framework.h"
#include "BehaviorAnalysisPropagationItems.h"
#include "../UI/MainSurfaceStyle.h"
#include "../UI/ShortcutRegistry.h"
#include "../theme.h"

#include <QContextMenuEvent>
#include <QGraphicsScene>
#include <QGraphicsSceneMouseEvent>
#include <QKeyEvent>
#include <QPainter>
#include <QShortcut>
#include <algorithm>
#include <utility>

namespace ks::behavior_analysis
{
    // 创建节点或线上标签；可聚焦、可选中，悬停显示完整说明。
    PropagationEvidenceItem::PropagationEvidenceItem(QRectF rect, QString text, QString tooltip,
        std::function<void()> open, bool label)
        : m_rect(rect), m_text(std::move(text)), m_open(std::move(open)), m_label(label)
    {
        setFlags(ItemIsFocusable | ItemIsSelectable);
        setAcceptHoverEvents(true);
        setToolTip(std::move(tooltip));
    }

    // 返回固定局部包围盒，留出 2px 给选中边框。
    QRectF PropagationEvidenceItem::boundingRect() const
    {
        return m_rect.adjusted(-2, -2, 2, 2);
    }

    // 使用动态主题token，文字与图形按实际底色校准对比。
    void PropagationEvidenceItem::paint(QPainter* painter, const QStyleOptionGraphicsItem*, QWidget*)
    {
        const auto colors = ks::ui::MainWindowSurfaceColors(); // 固定内容层级，不随父容器抬亮。
        const auto background = isSelected() ? colors.header : colors.content; // 选择保留中性实底。
        const auto foreground = KswordTheme::EnsureTextContrast(KswordTheme::TextPrimaryColor(), background);
        painter->setRenderHint(QPainter::Antialiasing);
        painter->setBrush(background);
        painter->setPen(QPen(isSelected() || hasFocus()
            ? KswordTheme::EnsureTextContrast(KswordTheme::PrimaryAccentColor(), background, 3.0)
            : colors.border, isSelected() ? 2.0 : 1.0));
        if (m_label)
        {
            // 线上标签只铺底色，不绘制独立节点边框。
            painter->fillRect(m_rect, background);
        }
        else
        {
            painter->drawRoundedRect(m_rect, 8, 8);
        }
        painter->setPen(foreground);
        // 缓存文本逐行省略，完整内容保留在悬停提示和回调中。
        const auto lines = m_text.split(u'\n'); // 节点与标签最多两行。
        const qreal lineHeight = painter->fontMetrics().height(); // 使用应用字体而非另设代码字体。
        qreal top = m_rect.center().y() - lineHeight * lines.size() / 2; // 自然行高垂直居中。
        for (const auto& line : lines)
        {
            painter->drawText(QRectF(m_rect.left() + 12, top, m_rect.width() - 24, lineHeight),
                Qt::AlignCenter, painter->fontMetrics().elidedText(line, Qt::ElideRight,
                    qRound(m_rect.width() - 24)));
            top += lineHeight;
        }
    }

    // 单击与方向键共用：只改变图内选区和工具条目标，不定位事件、不执行现场控制。
    void PropagationEvidenceItem::activate(bool toggle)
    {
        const auto selected = objectSelected; // 回调可能改变视图，提前复制节点和函数。
        const auto context = objectContext;
        const auto selection = selectionOnly; // 先复制，允许通知中替换工作台。
        const bool selecting = !toggle || !isSelected(); // Ctrl重复点击只取消该图元。
        if (!toggle && scene())
        {
            scene()->clearSelection();
        }
        setSelected(selecting);
        setFocus(Qt::OtherFocusReason);
        if (selection)
        {
            selection(); // 用户手动选择后，换肤与增量刷新不再跳回先前的事件。
        }
        if (context && selected)
        {
            selected(*context, selecting);
        }
    }

    // 双击与 Enter：先确保选中，再定位到事件并回到主窗口；回调最后执行，之后不再访问成员。
    void PropagationEvidenceItem::open()
    {
        const auto callback = m_open; // 复制回调，宿主可能在回调中重建图元。
        if (!isSelected())
        {
            activate(false);
        }
        if (callback)
        {
            callback();
        }
    }

    // 事件表反向定位后，将去重实例节点的定位入口绑定到这一次精确原包。
    void PropagationEvidenceItem::setSourceAction(std::function<void()> callback)
    {
        m_open = std::move(callback);
    }

    // 单击只选中；拖拽画布由视图负责，不变更节点实例。线上标签不参与 Ctrl 增减选。
    void PropagationEvidenceItem::mousePressEvent(QGraphicsSceneMouseEvent* event)
    {
        if (event->button() == Qt::LeftButton)
        {
            event->accept();
            activate(!m_label && event->modifiers().testFlag(Qt::ControlModifier));
            return;
        }
        QGraphicsItem::mousePressEvent(event);
    }

    // 左键选择已在press处理；消费release，避免Qt默认选择逻辑再次修改Ctrl增减选结果。
    void PropagationEvidenceItem::mouseReleaseEvent(QGraphicsSceneMouseEvent* event)
    {
        if (event->button() == Qt::LeftButton)
        {
            event->accept();
            return;
        }
        QGraphicsItem::mouseReleaseEvent(event);
    }

    // 左键双击定位到事件；Ctrl 双击只按单击规则增减选。
    void PropagationEvidenceItem::mouseDoubleClickEvent(QGraphicsSceneMouseEvent* event)
    {
        if (event->button() == Qt::LeftButton && !event->modifiers().testFlag(Qt::ControlModifier))
        {
            event->accept();
            open();
            return;
        }
        QGraphicsItem::mouseDoubleClickEvent(event);
    }

    // 返回 10px 宽的线条轮廓，鼠标停在线上即可看到说明。
    QPainterPath PropagationEdgePathItem::shape() const
    {
        QPainterPathStroker stroker; // 只覆盖线条附近的命中带。
        stroker.setWidth(10);
        return stroker.createStroke(path());
    }

    // 创建画布并登记“全选当前页节点”快捷键，作用域仅限画布持有焦点时。
    PropagationGraphView::PropagationGraphView(QWidget* parent)
        : ks::ui::PanZoomGraphicsView(parent)
    {
        auto* selectAll = new QShortcut(QKeySequence::SelectAll, this); // 仅本画布持有焦点时可全选。
        selectAll->setContext(Qt::WidgetShortcut);
        ks::ui::ShortcutRegistry::instance().bindShortcut(QStringLiteral("behavior-analysis.graph.select-all"),
            QStringLiteral("全选当前页关系图节点"), QStringLiteral("行为分析关系图"), selectAll);
        QObject::connect(selectAll, &QShortcut::activated, this, [this]()
        {
            for (auto* item : navigation)
            {
                item->setSelected(true); // 不调用activate，不改变原包、当前对象或原owner状态。
            }
            if (selectionOnly)
            {
                selectionOnly();
            }
        });
    }

    // 鼠标命中真实节点；菜单键使用当前焦点对象。右键未选中的节点时先单独选中它。
    void PropagationGraphView::contextMenuEvent(QContextMenuEvent* event)
    {
        auto* item = dynamic_cast<PropagationEvidenceItem*>(event->reason() == QContextMenuEvent::Keyboard
            ? scene()->focusItem() : itemAt(event->pos())); // 当前实际对象图元。
        if (item && (item->fileOrdinal || item->objectContext) && !item->isSelected())
        {
            scene()->clearSelection(); // 与资源管理器一致：右键未选中的项只作用于它自己。
            item->setSelected(true);
            if (selectionOnly)
            {
                selectionOnly();
            }
        }
        if (item && item->fileOrdinal && fileMenu)
        {
            const auto point = event->reason() == QContextMenuEvent::Keyboard
                ? viewport()->mapToGlobal(mapFromScene(item->sceneBoundingRect().center())) : event->globalPos();
            event->accept();
            fileMenu(*item->fileOrdinal, point);
            return;
        }
        if (!item || !item->objectContext || !objectMenu)
        {
            QGraphicsView::contextMenuEvent(event);
            return;
        }
        auto context = *item->objectContext; // 菜单持有完整冻结值，不持有图元指针。
        context.screenPosition = event->reason() == QContextMenuEvent::Keyboard
            ? viewport()->mapToGlobal(mapFromScene(item->sceneBoundingRect().center())) : event->globalPos();
        item->setFocus(Qt::OtherFocusReason);
        event->accept();
        objectMenu(std::move(context));
    }

    // 方向键与空格只选择；Enter 定位到事件并回到主窗口。
    void PropagationGraphView::keyPressEvent(QKeyEvent* event)
    {
        const int key = event->key(); // 当前按键。
        if (key == Qt::Key_Return || key == Qt::Key_Enter)
        {
            auto* focused = dynamic_cast<PropagationEvidenceItem*>(scene() ? scene()->focusItem() : nullptr); // 当前焦点图元。
            if (focused)
            {
                event->accept();
                focused->open();
                return;
            }
        }
        // 方向键、Home/End 与空格在本页节点间移动选择。
        if (!navigation.empty() && (key == Qt::Key_Down || key == Qt::Key_Up ||
            key == Qt::Key_Home || key == Qt::Key_End || key == Qt::Key_Space))
        {
            auto found = std::find(navigation.begin(), navigation.end(), scene()->focusItem()); // 当前来源焦点。
            std::size_t index = found == navigation.end() ? 0 : static_cast<std::size_t>(found - navigation.begin());
            if (key == Qt::Key_Down && found != navigation.end())
            {
                index = (index + 1) % navigation.size();
            }
            if (key == Qt::Key_Up)
            {
                index = (index + navigation.size() - 1) % navigation.size();
            }
            if (key == Qt::Key_Home)
            {
                index = 0;
            }
            if (key == Qt::Key_End)
            {
                index = navigation.size() - 1;
            }
            auto* item = navigation[index]; // 选择前完成滚动。
            ensureVisible(item, 24, 24);
            event->accept();
            item->activate();
            return;
        }
        QGraphicsView::keyPressEvent(event);
    }
}
