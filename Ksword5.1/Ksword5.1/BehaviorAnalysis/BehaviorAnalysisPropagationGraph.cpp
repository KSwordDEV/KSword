#include "../Framework.h"
#include "BehaviorAnalysisPropagationGraph.h"
#include "BehaviorAnalysisPropagationProjection.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/MainSurfaceStyle.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/StructuredFieldView.h"
#include "../UI/DetailDialogChrome.h"
#include "../UI/ThemedMessageBox.h"
#include "../UI/PanZoomGraphicsView.h"
#include "../UI/ThemeAccentIcon.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/ShortcutRegistry.h"
#include "../theme.h"

#include <QApplication>
#include <QClipboard>
#include <QContextMenuEvent>
#include <QDialog>
#include <QMenu>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTimer>
#include <QBoxLayout>
#include <QEvent>
#include <QGraphicsItem>
#include <QGraphicsScene>
#include <QGraphicsSceneMouseEvent>
#include <QGraphicsView>
#include <QKeyEvent>
#include <QLabel>
#include <QMap>
#include <QSet>
#include <QPainter>
#include <QPainterPath>
#include <QSpinBox>
#include <QToolButton>
#include <QSignalBlocker>
#include <QShowEvent>
#include <QShortcut>
#include <QStringList>
#include <QWheelEvent>
#include <algorithm>
#include <cmath>
#include <map>
#include <utility>

namespace ks::behavior_analysis
{
namespace
{
    using ks::i18n::sourceText;
    using HistoryEntry = Ksword::Evidence::NativeExecutionHistoryEntry;
    constexpr std::size_t kPageRelations = 64; // 单页几何与图元有界，剩余关系可通过页码访问。

    // 节点始终显示PID/TID；未知名称明确保留，不查询现场进程。
    QString NodeText(const PropagationNode& node)
    {
        const auto identity = node.tid
            ? QStringLiteral("PID %1 · TID %2").arg(node.pid).arg(node.tid)
            : QStringLiteral("PID %1").arg(node.pid); // 进程与线程编号空间明确区分。
        return identity + u'\n' + (node.name.isEmpty()
            ? sourceText(QStringLiteral("名称未采集")) : node.name);
    }

    // 图元只绘制缓存文字；选择由原包/历史回调拥有，布局不产生业务结论。
    class EvidenceItem final : public QGraphicsItem
    {
    public:
        std::optional<PropagationObjectContext> objectContext; // 仅对象节点具有菜单身份，关系标签不借用PID。
        std::optional<quint64> fileOrdinal; // 文件落地只按本采样raw-file证据ID定位，不获得进程控制资格。
        std::function<void(const PropagationObjectContext&, bool)> objectSelected; // 冻结对象及其增减选状态，不执行系统控制。
        std::function<void()> selectionOnly; // Ctrl增减选撤下旧原包定位，不触发来源跳转。
        QString selectionKey; // 同采样重画使用真实实例或来源坐标恢复选区，不使用图元地址。
        // rect是内部专业画布尺寸，text/tooltip来自本次快照，activate只选择冻结来源。
        EvidenceItem(QRectF rect, QString text, QString tooltip, std::function<void()> activate, bool label = false)
            : m_rect(rect), m_text(std::move(text)), m_activate(std::move(activate)), m_label(label)
        {
            setFlags(ItemIsFocusable | ItemIsSelectable);
            setAcceptHoverEvents(true);
            setToolTip(std::move(tooltip));
        }

        // 返回固定局部包围盒；主题刷新不修改几何或重建业务投影。
        QRectF boundingRect() const override
        {
            return m_rect.adjusted(-2, -2, 2, 2);
        }

        // 使用动态主题token，文字与图形按实际底色校准对比。
        void paint(QPainter* painter, const QStyleOptionGraphicsItem*, QWidget*) override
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
                // 过程只是箭头上的文字；选中仍有底色，但不绘制独立节点边框。
                painter->fillRect(m_rect, background);
            }
            else
            {
                painter->drawRoundedRect(m_rect, 8, 8);
            }
            painter->setPen(foreground);
            // 缓存文本逐行省略，完整来源保留在tooltip和回调中。
            const auto lines = m_text.split(u'\n'); // 节点与来源标签最多两行。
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

        // 鼠标与键盘共用激活函数，先更新选择，回调最后执行以允许宿主切换页面。
        void activate(bool toggle = false)
        {
            const auto callback = m_activate; // 复制回调，避免宿主销毁图元后再访问成员。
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
            if (toggle && selection)
            {
                selection(); // 多选只修改图内选区，不能经事件表反向定位再次清选。
            }
            if (context && selected)
            {
                selected(*context, selecting);
            }
            if (!toggle && callback)
            {
                callback();
            }
        }

        // 事件表反向定位后，将去重实例节点的查看入口绑定到这一次精确原包。
        void setSourceAction(std::function<void()> callback)
        {
            m_activate = std::move(callback);
        }

    protected:
        // 单击选择来源；拖拽画布由视图滚动条负责，不变更节点实例。
        void mousePressEvent(QGraphicsSceneMouseEvent* event) override
        {
            if (event->button() == Qt::LeftButton)
            {
                event->accept();
                activate(event->modifiers().testFlag(Qt::ControlModifier));
                return;
            }
            QGraphicsItem::mousePressEvent(event);
        }

        // 左键选择已在press处理；消费release，避免Qt默认选择逻辑再次修改Ctrl增减选结果。
        void mouseReleaseEvent(QGraphicsSceneMouseEvent* event) override
        {
            if (event->button() == Qt::LeftButton)
            {
                event->accept();
                return;
            }
            QGraphicsItem::mouseReleaseEvent(event);
        }

    private:
        QRectF m_rect; // 局部节点或来源标签尺寸。
        QString m_text; // 只在快照/语言改变时生成的标签。
        std::function<void()> m_activate; // 原包或原生历史的冻结选择入口。
        bool m_label = false; // 箭头文字不作为独立过程节点绘制。
    };

    // 共用画布负责平移缩放，本层只保留节点菜单和按真实来源顺序的键盘选择。
    class GraphView final : public ks::ui::PanZoomGraphicsView
    {
    public:
        explicit GraphView(QWidget* parent) : ks::ui::PanZoomGraphicsView(parent)
        {
            auto* selectAll = new QShortcut(QKeySequence::SelectAll, this); // 仅本画布持有焦点时可全选。
            selectAll->setContext(Qt::WidgetShortcut);
            ks::ui::ShortcutRegistry::instance().bindShortcut(QStringLiteral("behavior-analysis.graph.select-all"),
                QStringLiteral("全选当前页传播图节点"), QStringLiteral("行为分析传播图"), selectAll);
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

        std::vector<EvidenceItem*> navigation; // 本页可选来源，随场景重建统一清除。
        std::function<void(PropagationObjectContext)> objectMenu; // 对象右键与键盘菜单的唯一接线。
        std::function<void(quint64, const QPoint&)> fileMenu; // 已归档文件节点的导出菜单。
        std::function<void()> selectionOnly; // 全选只更新选区并取消旧原包重定位。

    protected:
        // 鼠标命中真实节点；菜单键使用当前焦点对象，不用邻近请求代替对象选择。
        void contextMenuEvent(QContextMenuEvent* event) override
        {
            auto* item = dynamic_cast<EvidenceItem*>(event->reason() == QContextMenuEvent::Keyboard
                ? scene()->focusItem() : itemAt(event->pos())); // 当前实际对象图元。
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

        // 键盘选择与点击一样只回到历史来源，不执行现场控制。
        void keyPressEvent(QKeyEvent* event) override
        {
            if (!navigation.empty() && (event->key() == Qt::Key_Down || event->key() == Qt::Key_Up ||
                event->key() == Qt::Key_Home || event->key() == Qt::Key_End ||
                event->key() == Qt::Key_Return || event->key() == Qt::Key_Enter || event->key() == Qt::Key_Space))
            {
                auto found = std::find(navigation.begin(), navigation.end(), scene()->focusItem()); // 当前来源焦点。
                std::size_t index = found == navigation.end() ? 0 : static_cast<std::size_t>(found - navigation.begin());
                if (event->key() == Qt::Key_Down && found != navigation.end())
                {
                    index = (index + 1) % navigation.size();
                }
                if (event->key() == Qt::Key_Up)
                {
                    index = (index + navigation.size() - 1) % navigation.size();
                }
                if (event->key() == Qt::Key_Home)
                {
                    index = 0;
                }
                if (event->key() == Qt::Key_End)
                {
                    index = navigation.size() - 1;
                }
                auto* item = navigation[index]; // 激活前完成滚动，避免回调销毁后的访问。
                ensureVisible(item, 24, 24);
                event->accept();
                item->activate();
                return;
            }
            QGraphicsView::keyPressEvent(event);
        }

    };
}

    class BehaviorAnalysisPropagationGraph::Impl
    {
    public:
        BehaviorAnalysisPropagationGraph* owner; // Qt外壳唯一宿主，不创建独立窗口。
        GraphView* view; // 拥有专业滚动和键盘选择的画布视图。
        QGraphicsScene* scene; // 只持有本页图元，切页时清理。
        QLabel* status; // 窗口范围、空态和历史读取状态。
        QSpinBox* page; // 明确翻页，避免静默裁剪大量关系。
        QToolButton* zoomIn; // 使用现有库放大图标，不增加新的矢量资源。
        QToolButton* zoomOut; // 缩小当前画布，真实比例由共用视图约束。
        QToolButton* fit; // 将当前页全部节点纳入可见范围，不改分页或筛选。
        QToolButton* close; // 全屏图的固定返回入口；关闭独立宿主，不销毁快照或改变采样。
        QPushButton* zoom; // 展示当前比例，单击回到100%，保留视口中心。
        bool resetCamera = true; // 首帧或换采样时回到可读左上，增量与换肤保持用户视角。
        std::shared_ptr<const SegmentSnapshot> snapshot; // 所有回调来源的不可变生命周期。
        std::shared_ptr<const std::vector<PropagationRelation>> relations =
            std::make_shared<const std::vector<PropagationRelation>>(); // 完整关系只共享后台投影，翻页和换肤不复制历史正文。
        struct Connection
        {
            std::size_t source = 0; // 首条真实关系索引，仅作为节点菜单的代表来源。
            bool matched = false; // 该实例对是否包含共享核心已匹配的独立观察。
        };
        std::vector<Connection> connections; // 图面按有方向的完整实例对合并，原始关系仍保留在relations。
        std::vector<std::size_t> relationConnections; // 每条原关系到图面分组的映射，选中晚到调用仍能定位正确页面。
        bool pendingDraw = true; // 隐藏图只记一次待绘状态，不随每次归档更新重建图元。
        PacketCallback packetCallback; // 回到原包的宿主入口。
        HistoryCallback historyCallback; // 回到独立原生历史的宿主入口。
        PropagationObjectMenuCallbacks objectCallbacks; // 原控制器的资格查询与操作入口。
        FileExportCallback fileExport; // 主工作台异步导出原归档，图不进行文件I/O。
        QPointer<QMenu> activeMenu; // 切快照和销毁时关闭旧菜单，不留下旧实例操作入口。
        QString selectedNodeKey; // 当前对象的已采实例键，同采样增量保留工具条目标。
        std::optional<SegmentRowAnchor> selectedPacket; // 当前事件的精确来源，节点去重与换肤不得改回首次请求。

        // 创建专业图共享外壳；页根6px留白只由共享入口拥有。
        explicit Impl(BehaviorAnalysisPropagationGraph* widget) : owner(widget)
        {
            auto* layout = new QVBoxLayout(owner); // 单行状态和操作，其余空间交给关系画布。
            layout->setSpacing(6);
            auto* row = new QHBoxLayout; // 自然高度状态与紧凑页码。
            status = new QLabel(owner);
            status->setTextFormat(Qt::PlainText);
            status->setWordWrap(true); // 真实读取失败允许换行，常规说明移到悬停。
            row->addWidget(status, 1);
            page = new QSpinBox(owner);
            page->setRange(1, 1);
            row->addWidget(page);
            view = new GraphView(owner); // 相机与导航按钮共用此唯一视图。
            const auto iconButton = [&](const QString& path) {
                auto* button = new QToolButton(owner); // 简单图标动作由共享主题拥有各交互状态。
                button->setToolButtonStyle(Qt::ToolButtonIconOnly);
                ks::ui::SetThemeButtonIcon(button, QIcon(path));
                KswordTheme::ApplyCompactIconButtonMetrics(button);
                row->addWidget(button);
                return button;
            };
            zoomOut = iconButton(QStringLiteral(":/Icon/graph_zoom_out.svg"));
            zoom = new QPushButton(QStringLiteral("100%"), owner);
            row->addWidget(zoom);
            zoomIn = iconButton(QStringLiteral(":/Icon/graph_zoom_in.svg"));
            fit = iconButton(QStringLiteral(":/Icon/titlebar_maximize.svg"));
            close = iconButton(QStringLiteral(":/Icon/titlebar_close.svg"));
            close->setObjectName(QStringLiteral("aa_propagation_close"));
            QObject::connect(close, &QToolButton::clicked, owner, [this]() { owner->window()->close(); });
            ks::ui::NormalizeToolbarRow(row);
            view->zoomChanged = [this](qreal scale) { zoom->setText(QStringLiteral("%1%").arg(qRound(scale * 100))); };
            QObject::connect(zoomOut, &QToolButton::clicked, view, [this]() { view->zoomBy(1.0 / 1.2); });
            QObject::connect(zoomIn, &QToolButton::clicked, view, [this]() { view->zoomBy(1.2); });
            QObject::connect(zoom, &QPushButton::clicked, view, [this]() { view->resetZoom(); });
            QObject::connect(fit, &QToolButton::clicked, view, [this]() { view->fitContent(); });
            layout->addLayout(row);
            scene = new QGraphicsScene(owner);
            view->setScene(scene);
            view->selectionOnly = [this]() { selectedPacket.reset(); }; // 多选不由单个事件来源覆盖。
            view->objectMenu = [this](PropagationObjectContext context) { popupObject(std::move(context)); };
            view->fileMenu = [this](quint64 ordinal, const QPoint& point) { popupFile(ordinal, point); };
            layout->addWidget(view, 1);
            ks::ui::StyleWorkspacePage(owner, 6);
            ks::ui::StylePrimaryContentPanel(view, false);
            QObject::connect(page, &QSpinBox::valueChanged, owner, [this]() {
                selectedPacket.reset(); // 用户主动翻页后，换肤不能跳回先前事件所在页。
                selectedNodeKey.clear(); // 新页尚未选择对象，工具条不得沿用上一页的实例目标。
                if (objectCallbacks.selected)
                {
                    objectCallbacks.selected({});
                }
                resetCamera = true;
                draw(false);
            });
            draw();
        }

        // 输入当前完整投影；只合并图面上的相同有向实例对，不改变原包、历史及动作身份。
        void groupConnections()
        {
            connections.clear();
            relationConnections.clear();
            std::map<std::pair<QString, QString>, std::size_t> groups; // 缺失端点为空，弱实例仍使用原包隔离键。
            const auto& relations = *this->relations;
            for (std::size_t index = 0; index < relations.size(); ++index)
            {
                const auto& relation = relations[index]; // 原关系继续供精确来源选择，不复制或合并其观察正文。
                const auto key = std::make_pair(relation.actor ? relation.actor->key : QString{},
                    relation.target ? relation.target->key : relation.key);
                const auto [group, inserted] = groups.try_emplace(key, connections.size()); // 方向及创建代次都参与分组。
                if (inserted)
                {
                    connections.push_back(Connection{index, false});
                }
                connections[group->second].matched |= !relation.observations.empty();
                relationConnections.push_back(group->second);
            }
        }

        // 强对象引用只能由原字典解析，逐项比对实例后才适配采样内ObjectMenuRef。
        std::optional<ObjectMenuRef> objectReference(const PropagationObjectContext& context)
        {
            if (!objectCallbacks.resolveObject || !context.snapshot)
            {
                return {};
            }
            const auto subject = objectCallbacks.resolveObject(context); // 原所有者提供的字典解析值。
            if (!subject || !subject->isValid() || subject->sample.projectId != QUuid(context.snapshot->projectId) ||
                subject->sample.sampleId != QUuid(context.snapshot->sampleId) ||
                subject->process.pid != context.node.pid || subject->process.createTime100ns != context.node.processCreation ||
                bool(subject->thread) != bool(context.node.tid))
            {
                return {};
            }
            if (subject->thread && (subject->thread->tid != context.node.tid ||
                subject->thread->createTime100ns != context.node.threadCreation))
            {
                return {};
            }
            return ObjectMenuRef{subject->sample, context.node.tid ? ObjectMenuKind::Thread : ObjectMenuKind::Process,
                subject->thread ? subject->thread->objectId : subject->process.objectId};
        }

        // 资格查询不做I/O。活采也经归档前缀发布，是否活动只能由原owner范围与会话判断。
        PropagationObjectCapabilities capabilities(const PropagationObjectContext& context)
        {
            auto result = objectCallbacks.capabilities ? objectCallbacks.capabilities(context)
                : PropagationObjectCapabilities{}; // 原owner当前发布的资格快照。
            const auto instance = PropagationStrongInstanceKey(context.node.pid, context.node.processCreation,
                context.node.tid, context.node.threadCreation); // 与原owner共用完整实例键。
            const bool strong = !instance.isEmpty() && instance == context.node.key;
            const bool authorized = strong && context.snapshot &&
                snapshot == context.snapshot && !result.ownerSession.isEmpty() &&
                result.projectId == context.snapshot->projectId && result.sampleId == context.snapshot->sampleId &&
                !result.sampleId.isEmpty() && result.nodeKey == context.node.key && bool(objectCallbacks.execute);
            for (std::size_t index = 0; index < result.actions.size(); ++index)
            {
                auto& action = result.actions[index]; // 每个动作独立说明实际依赖。
                action.available = action.available && authorized;
                if (!action.available && action.reason.isEmpty())
                {
                    action.reason = sourceText(QStringLiteral("原会话尚未授权此实例的该操作。"));
                }
            }
            return result;
        }

        // 默认详情复用共享字段文档与详情框架，不查询现场、不把历史打开成当前PID。
        void showFrozenDetails(const PropagationObjectContext& context)
        {
            ks::ui::FieldDocument document; // 详情、复制与导出共用一份规范文档。
            document.title = context.node.tid ? QStringLiteral("线程实例详情") : QStringLiteral("进程实例详情");
            document.section(QStringLiteral("已采实例身份"));
            document.field(QStringLiteral("PID"), QString::number(context.node.pid));
            document.field(QStringLiteral("进程创建 FILETIME"), QString::number(context.node.processCreation));
            if (context.node.tid)
            {
                document.field(QStringLiteral("TID"), QString::number(context.node.tid));
                document.field(QStringLiteral("线程创建 FILETIME"), QString::number(context.node.threadCreation));
            }
            document.field(QStringLiteral("已采名称"), context.node.name.isEmpty()
                ? QStringLiteral("名称未采集") : context.node.name, context.node.name.isEmpty());
            document.field(QStringLiteral("项目 ID"), context.snapshot->projectId);
            document.field(QStringLiteral("采样 ID"), context.snapshot->sampleId);
            document.note(QStringLiteral("详情仅使用所选节点的已采值；现场操作须由原会话单独授权。"));
            auto* dialog = new QDialog(owner, Qt::Window); // 普通独立详情窗，关闭自动销毁。
            dialog->setAttribute(Qt::WA_DeleteOnClose);
            dialog->setWindowTitle(sourceText(document.title));
            auto* layout = new QVBoxLayout(dialog); // 共享详情框架拥有后续卡片投影和留白。
            auto* fields = new ks::ui::StructuredFieldView(dialog);
            fields->setDocument(document);
            layout->addWidget(fields);
            ks::ui::ConfigureDetailDialogRoot(dialog);
            ks::ui::ApplyDetailDialogChrome(dialog); // 明确不透明背景及热主题拥有者。
            dialog->resize(640, 480);
            dialog->show();
        }

        // 文件节点菜单只导出本次采样已有内容；完整性由共享读侧和最终导出器再次核验。
        void popupFile(quint64 ordinal, const QPoint& point)
        {
            if (!snapshot)
            {
                return;
            }
            const auto found = std::find_if(snapshot->fileArtifacts.cbegin(), snapshot->fileArtifacts.cend(),
                [ordinal](const auto& artifact) { return artifact.ordinal == ordinal; });
            if (found == snapshot->fileArtifacts.cend())
            {
                return;
            }
            if (activeMenu)
            {
                activeMenu->close();
            }
            auto* menu = new QMenu(owner); // 显式不透明菜单和全部交互状态，避免继承透明背景。
            activeMenu = menu;
            menu->setStyleSheet(KswordTheme::ContextMenuStyle());
            menu->setToolTipsVisible(true);
            QObject::connect(menu, &QMenu::aboutToHide, menu, &QObject::deleteLater);
            const auto frozen = snapshot; // 延迟触发仍绑定本次原采样，不使用页面后来选择。
            bindMenuInteraction(menu); // 文件菜单也阻止本次关联表/图被后台前缀更新替换。
            const auto callback = fileExport; // 导出回调独立于图元寿命。
            for (const bool xorEncoded : {false, true})
            {
                const auto label = sourceText(xorEncoded ? QStringLiteral("XOR 后导出，密码：ksword") : QStringLiteral("导出此文件"));
                auto* action = menu->addAction(label);
                action->setEnabled(found->complete && bool(callback));
                action->setToolTip(found->complete ? label : QString::fromStdString(found->state));
                QObject::connect(action, &QAction::triggered, owner, [callback, frozen, ordinal, xorEncoded]()
                {
                    if (callback)
                    {
                        callback(frozen, ordinal, xorEncoded);
                    }
                });
            }
            menu->popup(point);
        }

        // 输入本图菜单，开始/结束工作台原提交屏障；不停止采集，也不另缓存证据快照。
        void bindMenuInteraction(QMenu* menu)
        {
            const auto interaction = objectCallbacks.menuInteraction; // 借用同一屏障入口，关闭时不依赖图元仍存活。
            if (interaction)
            {
                interaction(true);
                QObject::connect(menu, &QMenu::aboutToHide, owner, [interaction]() { interaction(false); });
            }
        }

        // 真正弹出可用菜单；动作关闭菜单后执行，重新核对快照和原owner会话。
        void popupObject(PropagationObjectContext context)
        {
            selectedNodeKey = context.node.key; // 右键与普通选择保留同一对象键。
            if (objectCallbacks.selected)
            {
                objectCallbacks.selected(context); // 右键目标也成为工具条当前对象，不使用上一选中行。
            }
            if (!context.snapshot)
            {
                return;
            }
            if (activeMenu)
            {
                activeMenu->close();
            }
            const auto offered = capabilities(context); // 打开菜单时冻结原owner授权代次。
            auto* menu = new QMenu(owner); // 复用共享明确不透明菜单配方及全部文字状态。
            activeMenu = menu;
            menu->setStyleSheet(KswordTheme::ContextMenuStyle());
            menu->setToolTipsVisible(true);
            bindMenuInteraction(menu);
            QObject::connect(menu, &QMenu::aboutToHide, menu, &QObject::deleteLater);
            menu->addAction(NodeText(context.node).replace(u'\n', QStringLiteral(" · ")))->setEnabled(false);
            // 输入现有文字、原动作回调和可选资源路径，返回带主题图标与悬停释义的同一菜单动作。
            const auto add = [&](const QString& label, std::function<void()> callback, const char* icon = nullptr) {
                auto* action = icon
                    ? menu->addAction(ks::ui::MakeThemeAccentIcon(QIcon(QString::fromLatin1(icon))), label)
                    : menu->addAction(label); // 只使用现有资源库图标，普通证据动作保持文字。
                action->setToolTip(label);
                QObject::connect(action, &QAction::triggered, owner, [this, callback = std::move(callback)]() {
                    QTimer::singleShot(0, owner, callback);
                });
                return action;
            };
            menu->addSeparator();
            add(sourceText(context.node.tid ? QStringLiteral("线程实例详情") : QStringLiteral("进程实例详情")),
                [this, context]() { showFrozenDetails(context); });
            add(sourceText(QStringLiteral("复制实例标识")), [context]() {
                const QJsonObject object{ // 无损十进制字符串，不伪造采样内objectId。
                    {QStringLiteral("projectId"), context.snapshot->projectId},
                    {QStringLiteral("sampleId"), context.snapshot->sampleId},
                    {QStringLiteral("pid"), QString::number(context.node.pid)},
                    {QStringLiteral("processCreationFileTime"), QString::number(context.node.processCreation)},
                    {QStringLiteral("tid"), QString::number(context.node.tid)},
                    {QStringLiteral("threadCreationFileTime"), QString::number(context.node.threadCreation)}};
                QApplication::clipboard()->setText(QString::fromUtf8(QJsonDocument(object).toJson(QJsonDocument::Indented)));
            });
            if (context.history || context.packet)
            {
                add(sourceText(QStringLiteral("查看节点原始证据")), [this, context]() {
                    if (!canLocateSource(context.snapshot, context.history.has_value() && bool(historyCallback)))
                    {
                        return; // 菜单排队后切换采样不能把旧历史覆盖到新采样详情。
                    }
                    if (context.history && historyCallback)
                    {
                        const auto callback = historyCallback; // 回调可能销毁工作台，调用后立即结束。
                        callback(*context.history);
                    }
                    else if (context.packet && packetCallback)
                    {
                        const auto callback = packetCallback;
                        callback(*context.packet);
                    }
                });
            }
            if (objectCallbacks.evidenceMenu && objectReference(context))
            {
                add(sourceText(QStringLiteral("采样对象证据菜单…")), [this, context]() {
                    const auto reference = objectReference(context); // 点击时再次解析同一强对象。
                    if (reference && objectCallbacks.evidenceMenu)
                    {
                        objectCallbacks.evidenceMenu->popup(context.screenPosition, *reference);
                    }
                });
            }
            menu->addSeparator();
            const std::array<QString, 7> labels{QStringLiteral("打开当前实例详情"), QStringLiteral("挂起选中"),
                QStringLiteral("恢复选中"), QStringLiteral("R0 内存 Dump…"), QStringLiteral("R3 内存 Dump…"),
                QStringLiteral("取消追踪选中"), QStringLiteral("继续追踪选中")}; // 顺序与公开动作枚举一致。
            const std::array<const char*, 7> icons{
                ":/Icon/process_details.svg", ":/Icon/process_suspend.svg", ":/Icon/process_resume.svg",
                ":/Icon/behavior_analysis_memory_dump.svg", ":/Icon/behavior_analysis_memory_dump.svg",
                ":/Icon/behavior_analysis_untrack.svg", ":/Icon/process_start.svg"}; // 复用工作台工具条和现有资源库。
            for (std::size_t index = 0; index < labels.size(); ++index)
            {
                const auto operation = static_cast<PropagationObjectAction>(index); // 此菜单项的实际原owner操作。
                const auto& capability = offered.actions[index]; // 对应动作的独立可用性与原因。
                auto* action = add(sourceText(labels[index]), [this, context, operation, session = offered.ownerSession]() {
                    const auto current = capabilities(context); // 执行前拒绝切样本、换owner和实例失效。
                    const auto& state = current.actions[static_cast<std::size_t>(operation)];
                    if (!state.available || current.ownerSession != session)
                    {
                        ks::ui::OpenThemedTextMessage(owner, QMessageBox::Information,
                            sourceText(QStringLiteral("对象操作不可用")), state.reason.isEmpty()
                                ? sourceText(QStringLiteral("原会话或实例资格已变化，请重新打开菜单。")) : state.reason);
                        return;
                    }
                    const auto execute = objectCallbacks.execute; // 交回原控制入口，不创建第二会话。
                    execute(context, operation, session);
                }, icons[index]);
                action->setEnabled(capability.available);
                action->setToolTip(capability.available ? sourceText(labels[index]) : capability.reason);
            }
            // 禁用项的理由始终可见，键盘用户无须依赖禁用菜单项tooltip。
            add(sourceText(QStringLiteral("查看操作状态")), [this, context]() {
                const auto state = capabilities(context); // 状态说明也使用最新原owner资格。
                QStringList reasons;
                for (const auto& capability : state.actions)
                {
                    if (!capability.available && !reasons.contains(capability.reason))
                    {
                        reasons.append(capability.reason);
                    }
                }
                ks::ui::OpenThemedTextMessage(owner, QMessageBox::Information,
                    sourceText(QStringLiteral("查看操作状态")), reasons.isEmpty()
                        ? sourceText(QStringLiteral("当前原会话已授权菜单中的可用操作。")) : reasons.join(u'\n'));
            });
            menu->popup(context.screenPosition);
        }

        // 输入冻结来源及是否自持历史正文；返回能否在当前视图定位，拒绝时复用原菜单反馈。
        bool canLocateSource(const std::shared_ptr<const SegmentSnapshot>& source, bool independentHistory)
        {
            // 原包坐标依赖原窗口；完整历史正文可跨同采样前缀更新，但不能跨目录或采样。
            if (source && snapshot && (snapshot == source || (independentHistory &&
                !source->projectId.isEmpty() && !source->sampleId.isEmpty() &&
                snapshot->path == source->path && snapshot->projectId == source->projectId &&
                snapshot->sampleId == source->sampleId && snapshot->sampleDescriptionHash == source->sampleDescriptionHash)))
            {
                return true;
            }
            ks::ui::OpenThemedTextMessage(owner, QMessageBox::Information,
                sourceText(QStringLiteral("查看节点原始证据")),
                sourceText(QStringLiteral("归档证据已变化，请重新打开对象菜单。")));
            return false;
        }

        // 将冻结来源转换为宿主选择函数；复制回调和值，调用后不访问this。
        std::function<void()> packetAction(SegmentRowAnchor anchor)
        {
            const auto source = snapshot; // 原包坐标只在其原快照范围解释，不能套用到跟随后的采样。
            return [this, anchor, source]() {
                if (!canLocateSource(source, false))
                {
                    return;
                }
                const auto callback = packetCallback; // 宿主可能在回调中替换整个工作台。
                if (callback)
                {
                    callback(anchor);
                }
            };
        }

        // 历史值拥有完整来源文档，即使已超出事件表窗口仍能显示详情。
        std::function<void()> historyAction(HistoryEntry entry)
        {
            const auto source = snapshot; // 正文独立持有，定位范围仍属于原项目、采样及档案目录。
            return [this, source, entry = std::move(entry)]() {
                if (!canLocateSource(source, true))
                {
                    return;
                }
                const auto callback = historyCallback; // 不捕获外部可变树项或行下标。
                if (callback)
                {
                    selectedPacket.reset(); // 独立原生历史与事件表原包选择具有不同来源身份。
                    callback(entry);
                }
            };
        }

        // 画布只添加当前页缓存图元；不使用定时器或逐帧扫描。
        EvidenceItem* item(QPointF position, QSizeF size, const QString& text,
            const QString& tooltip, std::function<void()> callback, bool navigable, QString selectionKey,
            bool label = false)
        {
            auto* result = new EvidenceItem(QRectF(QPointF(), size), text, tooltip, std::move(callback), label);
            result->selectionKey = std::move(selectionKey);
            result->selectionOnly = view->selectionOnly;
            result->setPos(position);
            result->setZValue(1);
            scene->addItem(result);
            if (navigable)
            {
                view->navigation.push_back(result);
            }
            return result;
        }

        // 输入两个真实节点端点和匹配状态；只绘制关系方向，不创建方法标签或修改证据。
        void edge(QPointF from, QPointF to, bool matched)
        {
            QPainterPath path(from); // 水平弯曲路由不携带时间或因果判断。
            const qreal bend = std::max(40.0, std::abs(to.x() - from.x()) / 2); // 对象之间的弯曲距离。
            path.cubicTo(from + QPointF(bend, 0), to - QPointF(bend, 0), to);
            const auto colors = ks::ui::MainWindowSurfaceColors(); // 图形对比至少3:1。
            const auto color = KswordTheme::EnsureTextContrast(KswordTheme::TextSecondaryColor(), colors.content, 3.0);
            auto* line = scene->addPath(path, QPen(color, 1.5, matched ? Qt::SolidLine : Qt::DashLine));
            line->setZValue(-1);
            // 箭头只指示原请求的目标方向，不表示请求导致执行。
            QPolygonF arrow;
            arrow << to << to + QPointF(-8, -4) << to + QPointF(-8, 4);
            scene->addPolygon(arrow, QPen(color), QBrush(color))->setZValue(-1);
        }

        // 根据当前页实例关系布图；方法与观察正文保留在来源详情，不再逐项创建画布标签。
        void draw(bool preserveSelection = true)
        {
            if (!owner->isVisible())
            {
                pendingDraw = true; // 关闭图窗后事件采样仍推进，只延后专业图元构建。
                return;
            }
            pendingDraw = false;
            const auto& relations = *this->relations; // 本轮绘制借用同一不可变关系集合，只有当前页创建图元。
            QSet<QString> selectedKeys; // 同采样、同页重画保留全部选区，不用单个工具条目标代替。
            QString focusKey; // 键盘导航焦点也按同一真实来源恢复。
            if (preserveSelection)
            {
                for (auto* item : view->navigation)
                {
                    if (item->isSelected())
                    {
                        selectedKeys.insert(item->selectionKey);
                    }
                    if (item->hasFocus())
                    {
                        focusKey = item->selectionKey;
                    }
                }
            }
            if (activeMenu)
            {
                activeMenu->close(); // 快照/页码/主题变化后不让旧菜单继续持有旧图元选择。
            }
            view->navigation.clear();
            scene->clear();
            owner->setAccessibleName(sourceText(QStringLiteral("进程线程传播图")));
            view->setAccessibleName(sourceText(QStringLiteral("进程线程传播图")));
            page->setAccessibleName(sourceText(QStringLiteral("传播图页码")));
            page->setToolTip(sourceText(QStringLiteral("切换保留窗口中的传播关系页")));
            status->setToolTip(sourceText(QStringLiteral("同一实例关系合并显示，调用方法和独立观察可在事件列表及来源详情中查看。")));
            view->setToolTip(sourceText(QStringLiteral("虚线：原请求；实线：已匹配独立观察（不代表执行因果）。拖动空白或按住中键平移，滚轮缩放；方向键选择，Enter查看来源。")));
            const std::array<std::pair<QAbstractButton*, QString>, 5> tools{{
                {zoomOut, QStringLiteral("缩小关系图")}, {zoomIn, QStringLiteral("放大关系图")},
                {zoom, QStringLiteral("恢复关系图为100%")}, {fit, QStringLiteral("适应当前页全部关系")},
                {close, QStringLiteral("返回事件列表")}}}; // 每个图标均有悬停与无障碍释义。
            for (const auto& [button, label] : tools)
            {
                button->setToolTip(sourceText(label));
                button->setAccessibleName(sourceText(label));
            }
            const auto begin = static_cast<std::size_t>(page->value() - 1) * kPageRelations; // 当前页首项。
            const auto fileCount = snapshot ? snapshot->fileArtifacts.size() : 0; // 文件证据与关系共同分页，不一次绘制全样本。
            const auto total = connections.size() + fileCount; // 按合并后的关系分页，不让重复方法占据整页。
            const auto end = std::min(total, begin + kPageRelations); // 明确有界末项。
            if (!snapshot)
            {
                status->setText(sourceText(QStringLiteral("加载采样以查看传播关系。")));
            }
            else if (!total)
            {
                status->setText(sourceText(QStringLiteral("当前保留窗口没有可显示的强实例传播请求或原生观察。")));
            }
            else
            {
                status->setText(sourceText(QStringLiteral("当前保留窗口：%1 项关系/观察/来源 · 显示 %2–%3"))
                    .arg(static_cast<qulonglong>(total)).arg(static_cast<qulonglong>(begin + 1))
                    .arg(static_cast<qulonglong>(end)));
            }
            // 历史来源状态独立于API，不把读取失败和正确空集合合并。
            if (snapshot && snapshot->nativeExecution.state != Ksword::Evidence::NativeHistoryState::Complete)
            {
                const auto state = snapshot->nativeExecution.state; // 独立历史读取实际状态。
                status->setText(status->text() + u'\n' + (state == Ksword::Evidence::NativeHistoryState::Failed
                    ? sourceText(QStringLiteral("原生历史读取失败；图仅显示当前已保留来源。"))
                    : state == Ksword::Evidence::NativeHistoryState::Limited
                        ? sourceText(QStringLiteral("原生历史达到读取限额。"))
                        : state == Ksword::Evidence::NativeHistoryState::Canceled
                            ? sourceText(QStringLiteral("原生历史读取已取消。"))
                            : sourceText(QStringLiteral("原生历史尚未读取。"))));
            }
            if (snapshot && !snapshot->fileArtifactError.isEmpty())
            {
                status->setText(status->text() + u'\n' + snapshot->fileArtifactError); // 文件lane故障独立可见。
            }
            page->setVisible(total > kPageRelations);
            const auto colors = ks::ui::MainWindowSurfaceColors(); // 自绘专业画布保持不透明阅读底色。
            view->setBackgroundBrush(colors.content);
            QMap<QString, EvidenceItem*> nodes; // 同页完整实例键去重，左右角色不按PID合并。
            QSet<QString> ownership; // 每个真实线程实例只绘制一次所属进程边。
            int actorCount = 0; // 左列已排实例数。
            int targetCount = 0; // 右列已排实例数。
            const auto addNode = [&](const PropagationNode& node, bool actor,
                const std::function<void()>& callback) -> EvidenceItem* {
                const auto found = nodes.constFind(node.key); // 同一实例在不同角色仍是同一节点。
                if (found != nodes.cend())
                {
                    return found.value();
                }
                const int slot = actor ? actorCount++ : targetCount++; // 两列独立自然密度。
                const auto text = NodeText(node); // 已采名称和编号，不从布局推定关系。
                auto* added = item(QPointF(actor ? 16 : 740, 24 + slot * 100), QSizeF(240, 64),
                    text, text + QStringLiteral("\nFILETIME %1 / %2").arg(node.processCreation).arg(node.threadCreation),
                    callback, true, QStringLiteral("node/") + node.key);
                nodes.insert(node.key, added);
                return added;
            };
            for (std::size_t index = begin; index < std::min(end, connections.size()); ++index) // 每页最多64个实例关系。
            {
                const auto& connection = connections[index]; // 每对实例只画一次边，具体调用保留在事件表。
                const auto& relation = relations[connection.source]; // 菜单代表来源仍是该关系的原始坐标。
                const auto packet = relation.packet ? packetAction(*relation.packet) : std::function<void()>{};
                const auto history = relation.observations.empty()
                    ? std::function<void()>{} : historyAction(relation.observations.front());
                EvidenceItem* actor = relation.actor ? addNode(*relation.actor, true, packet) : nullptr;
                EvidenceItem* target = relation.target ? addNode(*relation.target, false, history ? history : packet) : nullptr;
                const auto bindContext = [&](EvidenceItem* object, const PropagationNode& node) {
                    if (object && !object->objectContext)
                    {
                        object->objectContext = PropagationObjectContext{node, snapshot, {}, relation.packet,
                            relation.observations.empty() ? std::optional<HistoryEntry>{}
                                : std::optional<HistoryEntry>{relation.observations.front()}};
                        object->objectSelected = [this](const PropagationObjectContext& selected, bool selecting)
                        {
                            if (!selecting && selectedNodeKey != selected.node.key)
                            {
                                return; // 取消非当前对象不改变仍被选中的工具条目标。
                            }
                            selectedNodeKey = selecting ? selected.node.key : QString{}; // 当前对象取消时撤下现场动作。
                            if (objectCallbacks.selected)
                            {
                                objectCallbacks.selected(selecting ? selected : PropagationObjectContext{});
                            }
                        };
                        if (node.key == selectedNodeKey)
                        {
                            if (objectCallbacks.selected)
                            {
                                objectCallbacks.selected(*object->objectContext); // 将工具条重新绑定本次不可变证据。
                            }
                        }
                    }
                }; // 同页去重节点保留首次真实来源，菜单不按行位置猜对象。
                if (relation.actor)
                {
                    bindContext(actor, *relation.actor);
                }
                if (relation.target)
                {
                    bindContext(target, *relation.target);
                }
                if (relation.target && relation.target->tid && relation.target->processCreation &&
                    relation.target->threadCreation && !ownership.contains(relation.target->key))
                {
                    // 原线程字段明确声明所属进程实例，连接同一实例后续作为调用方的分支。
                    auto process = *relation.target; // 同一进程代次的进程节点，不按PID查询或跨代次合并。
                    process.tid = 0;
                    process.threadCreation = 0;
                    process.key = PropagationStrongInstanceKey(process.pid, process.processCreation);
                    auto* parent = addNode(process, false, history ? history : packet); // 原实例的进程归属节点。
                    bindContext(parent, process);
                    auto* membership = scene->addLine(QLineF(parent->sceneBoundingRect().center(),
                        target->sceneBoundingRect().center()), QPen(colors.border, 1.0, Qt::DotLine));
                    membership->setToolTip(sourceText(QStringLiteral("线程所属进程（同一创建代次）")));
                    membership->setZValue(-2);
                    ownership.insert(relation.target->key);
                }
                if (actor && target && actor != target && relation.kind != -2)
                {
                    // 图面只保留对象与方向，取消每次调用的方法卡片及观察标记，避免文字撑长画布。
                    edge(actor->sceneBoundingRect().center() + QPointF(120, 0),
                        target->sceneBoundingRect().center() - QPointF(120, 0), connection.matched);
                }
            }
            qreal y = 24 + targetCount * 100; // 文件节点接在已有目标节点之后，不与线程或进程重叠。
            for (std::size_t index = std::max(begin, connections.size()); index < end; ++index)
            {
                const auto& artifact = snapshot->fileArtifacts.at(index - connections.size()); // 唯一raw-file证据坐标。
                const auto& source = artifact.observation.source; // 只连接已采进程强实例，缺线程代次时不猜线程。
                PropagationNode process; // 文件写入观察来源，不推断其执行或传播因果。
                process.pid = source.pid;
                process.processCreation = source.processCreation100ns;
                process.key = PropagationStrongInstanceKey(process.pid, process.processCreation);
                for (const auto& row : snapshot->rows)
                {
                    if (row.pid == source.pid && row.processCreationFileTime == source.processCreation100ns)
                    {
                        process.name = row.processName; // 同一创建代次的已采名称，不查询现场进程。
                        break;
                    }
                }
                const auto anchor = SegmentRowAnchor{source.stream == "raw-etw"
                    ? Ksword::BehaviorAnalysis::ProjectEvidenceLane::MixedEtw : Ksword::BehaviorAnalysis::ProjectEvidenceLane::Primary,
                    source.segmentOrdinal, source.recordSequence}; // 点击回到原成功文件事实。
                auto* actor = addNode(process, true, packetAction(anchor));
                const auto name = artifact.fileName.empty() ? QString::fromStdString(artifact.observation.operation)
                    : QString::fromUtf8(artifact.fileName.data(), static_cast<qsizetype>(artifact.fileName.size()));
                const auto text = name + u'\n' + sourceText(QStringLiteral("已采 %1 字节")).arg(artifact.sampledBytes);
                auto* file = item(QPointF(740, y), QSizeF(280, 68), text,
                    QString::fromStdString(artifact.observation.path) + u'\n' + QString::fromStdString(artifact.state),
                    packetAction(anchor), true, QStringLiteral("file/%1").arg(artifact.ordinal));
                file->fileOrdinal = artifact.ordinal;
                edge(actor->sceneBoundingRect().center() + QPointF(120, 0), QPointF(740, y + 34), true);
                y += 100; // 自然文件行高，长文件名通过tooltip保留完整路径。
            }
            for (auto* item : view->navigation)
            {
                item->setSelected(selectedKeys.contains(item->selectionKey)); // 恢复多选不触发来源或控制回调。
                if (!focusKey.isEmpty() && item->selectionKey == focusKey)
                {
                    item->setFocus(Qt::OtherFocusReason);
                }
            }
            view->setContentBounds(scene->itemsBoundingRect().adjusted(-16, -16, 16, 16), resetCamera);
            resetCamera = false; // 内容边界与导航留白分开，缩放和平移不触发业务投影。
        }
    };

    // 主协调创建组件后直接加入行为分析页的伸缩布局即可。
    BehaviorAnalysisPropagationGraph::BehaviorAnalysisPropagationGraph(QWidget* parent)
        : QWidget(parent)
    {
        // 先完成空unique_ptr成员初始化，再创建会触发字体/主题事件的共享外壳。
        m_impl = std::make_unique<Impl>(this);
    }

    // 私有模型先销毁；Qt父子所有权负责视图和场景，不留下后台任务。
    BehaviorAnalysisPropagationGraph::~BehaviorAnalysisPropagationGraph() = default;

    // 快照更新保留当前页码；不同采样重置页码与缩放，避免身份穿越。
    void BehaviorAnalysisPropagationGraph::setSnapshot(std::shared_ptr<const SegmentSnapshot> snapshot)
    {
        if (m_impl->snapshot == snapshot)
        {
            return;
        }
        const bool sameSample = snapshot && m_impl->snapshot && snapshot->path == m_impl->snapshot->path &&
            snapshot->projectId == m_impl->snapshot->projectId &&
            snapshot->sampleId == m_impl->snapshot->sampleId &&
            snapshot->sampleDescriptionHash == m_impl->snapshot->sampleDescriptionHash; // 页码及选择只能在相同证据范围复用。
        m_impl->snapshot = std::move(snapshot);
        m_impl->relations = m_impl->snapshot && m_impl->snapshot->propagationRelations
            ? m_impl->snapshot->propagationRelations
            : std::make_shared<const std::vector<PropagationRelation>>(m_impl->snapshot
                ? ProjectPropagationGraph(*m_impl->snapshot) : std::vector<PropagationRelation>{}); // 旧实时值入口没有历史投影时保持原语义。
        m_impl->groupConnections(); // 原始关系到显示分组的映射随同一快照一次重建。
        const QSignalBlocker blocked(m_impl->page); // 页码范围更新只重画一次。
        const auto files = m_impl->snapshot ? m_impl->snapshot->fileArtifacts.size() : 0; // 文件证据纳入同一有界分页。
        m_impl->page->setMaximum(std::max(1, static_cast<int>((m_impl->connections.size() + files + kPageRelations - 1) / kPageRelations)));
        if (!sameSample)
        {
            m_impl->selectedNodeKey.clear(); // 跨采样不能继承对象操作目标。
            m_impl->selectedPacket.reset(); // 原包坐标只在它所属的采样内有效。
            m_impl->page->setValue(1);
            m_impl->resetCamera = true;
        }
        m_impl->draw(sameSample);
        if (m_impl->selectedPacket)
        {
            selectPacket(*m_impl->selectedPacket, false); // 快照换代恢复精确来源，普通翻页仍由用户决定。
        }
    }

    // 输入原包物理坐标，定位已有关系；普通事件可定位同一已采强进程，不用现场PID补身份。
    bool BehaviorAnalysisPropagationGraph::selectPacket(SegmentRowAnchor packet, bool reveal)
    {
        if (!m_impl->snapshot)
        {
            return false;
        }
        m_impl->selectedPacket = packet; // 保留事件表实际选择，不能由合并实例的第一条关系替代。
        const auto& relations = *m_impl->relations; // 当前快照唯一投影，不重新读档或重算关系。
        QString sourceNodeKey; // 普通事件没有传播请求时，只选择其自身已采强进程。
        auto relation = std::find_if(relations.cbegin(), relations.cend(), [&](const auto& entry)
        {
            return entry.packet && *entry.packet == packet;
        });
        if (relation == relations.cend())
        {
            const auto& rows = m_impl->snapshot->rows; // 普通API/ETW也可使用已采进程创建身份定位。
            const auto row = std::find_if(rows.cbegin(), rows.cend(), [&](const auto& entry)
            {
                return RowAnchor(entry) == packet;
            });
            if (row != rows.cend() && row->pid && row->processCreationFileTime)
            {
                const auto key = PropagationStrongInstanceKey(*row->pid, *row->processCreationFileTime); // 禁止仅按PID匹配。
                sourceNodeKey = key;
                relation = std::find_if(relations.cbegin(), relations.cend(), [&](const auto& entry)
                {
                    return (entry.actor && entry.actor->key == key) || (entry.target && entry.target->key == key);
                });
            }
        }
        if (relation == relations.cend())
        {
            m_impl->selectedNodeKey.clear(); // 没有强实例的事件撤下旧对象工具条，不能保留无关现场动作。
            m_impl->scene->clearSelection();
            if (m_impl->objectCallbacks.selected)
            {
                m_impl->objectCallbacks.selected({});
            }
            return false;
        }
        // 图点击原包后会回到此处；已选actor/target仍属于同关系时保留，避免点击actor却跳到target。
        const auto key = m_impl->selectedNodeKey; // 进入本次选择前的已采对象键。
        if (!sourceNodeKey.isEmpty())
        {
            m_impl->selectedNodeKey = sourceNodeKey; // 不能把普通来源事件错误选择为同一关系的目标进程。
        }
        else if ((!relation->actor || relation->actor->key != key) && (!relation->target || relation->target->key != key))
        {
            const auto& node = relation->target ? relation->target : relation->actor; // 请求优先定位明确目标，来源项定位调用方。
            m_impl->selectedNodeKey = node ? node->key : QString();
        }
        const auto index = static_cast<std::size_t>(relation - relations.cbegin()); // 关系页和文件页沿用原分页顺序。
        const auto page = static_cast<int>(m_impl->relationConnections[index] / kPageRelations) + 1; // 原包映射到合并后的同一实例组。
        if (m_impl->page->value() != page)
        {
            const QSignalBlocker blocked(m_impl->page); // 页码设置只绘制一次，不重复触发valueChanged。
            m_impl->page->setValue(page);
            m_impl->resetCamera = true; // 显式跨页定位才重置，不让普通事件选择冲掉用户平移。
            m_impl->draw();
        }
        if (m_impl->pendingDraw)
        {
            if (m_impl->objectCallbacks.selected)
            {
                m_impl->objectCallbacks.selected({}); // 隐藏图还未补绘，不能从旧图元借用上个快照的操作目标。
            }
            return true;
        }
        m_impl->scene->clearSelection();
        for (auto* item : m_impl->view->navigation)
        {
            if (item->objectContext && item->objectContext->node.key == m_impl->selectedNodeKey)
            {
                item->objectContext->packet = packet; // 节点菜单查看来源与当前事件行完全相同。
                item->objectContext->history.reset(); // 当前选择是原包，不借同进程另一关系的独立执行历史。
                item->setSourceAction(m_impl->packetAction(packet)); // 点击/Enter也回到本次精确原包。
                item->setSelected(true); // 不调用activate，不抢键盘焦点或递归回到事件表。
                if (reveal)
                {
                    m_impl->view->ensureVisible(item, 24, 24);
                }
                if (m_impl->objectCallbacks.selected)
                {
                    m_impl->objectCallbacks.selected(*item->objectContext); // 工具条绑定定位后的同一冻结对象。
                }
                return true;
            }
        }
        return false;
    }

    // 回调在调用时取当前宿主接线，现有图元无须重建。
    void BehaviorAnalysisPropagationGraph::setSelectionCallbacks(PacketCallback packet, HistoryCallback history)
    {
        m_impl->packetCallback = std::move(packet);
        m_impl->historyCallback = std::move(history);
    }

    // 不替换图/原owner；新的回调直接影响下次菜单和动作资格回读。
    void BehaviorAnalysisPropagationGraph::setObjectMenuCallbacks(PropagationObjectMenuCallbacks callbacks)
    {
        if (m_impl->activeMenu)
        {
            m_impl->activeMenu->close();
        }
        m_impl->objectCallbacks = std::move(callbacks);
    }

    // 主工作台登记同一采样文件导出器；图菜单只传不可变快照和原证据ID。
    void BehaviorAnalysisPropagationGraph::setFileExportCallback(FileExportCallback callback)
    {
        m_impl->fileExport = std::move(callback);
    }

    // 首次打开及隐藏后重开都在显示时补绘最新快照；相同采样保留缩放、页码及精确原包选择。
    void BehaviorAnalysisPropagationGraph::showEvent(QShowEvent* event)
    {
        QWidget::showEvent(event);
        if (m_impl && m_impl->pendingDraw)
        {
            m_impl->draw();
            if (m_impl->selectedPacket)
            {
                selectPacket(*m_impl->selectedPacket, false);
            }
        }
    }

    // 主题和语言事件只重新生成显示；不改变证据投影或执行任何现场操作。
    void BehaviorAnalysisPropagationGraph::changeEvent(QEvent* event)
    {
        QWidget::changeEvent(event);
        if (m_impl && (event->type() == QEvent::PaletteChange || event->type() == QEvent::ApplicationPaletteChange ||
            event->type() == QEvent::LanguageChange || event->type() == QEvent::FontChange))
        {
            m_impl->draw();
            if (m_impl->selectedPacket)
            {
                selectPacket(*m_impl->selectedPacket, false); // 换肤只恢复来源与高亮，不调用原包回调。
            }
        }
    }
}
