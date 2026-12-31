#include "../Framework.h"
#include "BehaviorAnalysisPropagationGraph.h"
#include "BehaviorAnalysisPropagationProjection.h"
#include "BehaviorAnalysisPropagationItems.h"
#include "BehaviorAnalysisPropagationLegend.h"
#include "BehaviorAnalysisPropagationMenu.h"
#include "BehaviorAnalysisPropagationText.h"
#include "OfflineSegmentFiles.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/MainSurfaceStyle.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/ThemedMessageBox.h"
#include "../UI/PageTour.h"
#include "../UI/ThemeAccentIcon.h"
#include "../UI/ToolbarMetrics.h"
#include "../theme.h"

#include <QBoxLayout>
#include <QEvent>
#include <QFont>
#include <QGraphicsItem>
#include <QGraphicsScene>
#include <QGraphicsSimpleTextItem>
#include <QLabel>
#include <QMap>
#include <QMenu>
#include <QPainterPath>
#include <QPushButton>
#include <QSet>
#include <QShowEvent>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QStringList>
#include <QToolButton>
#include <algorithm>
#include <array>
#include <cmath>
#include <map>
#include <utility>

namespace ks::behavior_analysis
{
namespace
{
    using ks::i18n::sourceText;
    using HistoryEntry = Ksword::Evidence::NativeExecutionHistoryEntry;
    constexpr std::size_t kPageRelations = 64; // 每页最多 64 项，几何与图元有界，其余通过翻页查看。
    constexpr qreal kActorColumn = 16; // 左列“发起方”节点的横坐标。
    constexpr qreal kTargetColumn = 740; // 右列“目标”节点的横坐标。
    constexpr qreal kFirstRow = 48; // 第一行节点的纵坐标，上方留给两列标题。
    constexpr qreal kRowStep = 100; // 相邻节点行距。
    constexpr std::size_t kTooltipEntries = 10; // 线条悬停提示最多逐条列出的调用类型数。

    // FileSourceAnchor：
    // - 作用：把落地文件记录的来源坐标转成事件表原包坐标；
    // - 入参 artifact：采样中的落地文件记录；
    // - 返回：写入该文件的原成功事件的坐标。
    SegmentRowAnchor FileSourceAnchor(const Ksword::BehaviorAnalysis::FileArtifact& artifact)
    {
        const auto& source = artifact.observation.source; // 原API或ETW记录的物理坐标。
        return SegmentRowAnchor{source.stream == "raw-etw"
            ? Ksword::BehaviorAnalysis::ProjectEvidenceLane::MixedEtw : Ksword::BehaviorAnalysis::ProjectEvidenceLane::Primary,
            source.segmentOrdinal, source.recordSequence};
    }

    // ProblemCodeSuffix：
    // - 作用：把读取失败的原始码拼成末尾括号，如“（Win32 5 · nativeStoreRead）”；
    // - 入参 nativeError：Win32 错误码；detail：内部阶段码，可为空；
    // - 返回：括号文字；两者都没有时返回空串。
    QString ProblemCodeSuffix(std::uint32_t nativeError, const char* detail)
    {
        QStringList codes; // 依次为 Win32 码与内部阶段码。
        if (nativeError)
        {
            codes.append(QStringLiteral("Win32 %1").arg(nativeError));
        }
        if (detail && *detail)
        {
            codes.append(QString::fromLatin1(detail));
        }
        return codes.isEmpty() ? QString() : sourceText(QStringLiteral("（%1）")).arg(codes.join(QStringLiteral(" · ")));
    }
}

    class BehaviorAnalysisPropagationGraph::Impl
    {
    public:
        BehaviorAnalysisPropagationGraph* owner; // Qt外壳唯一宿主，不创建独立窗口。
        PropagationGraphView* view; // 拥有专业滚动和键盘选择的画布视图。
        QGraphicsScene* scene; // 只持有本页图元，切页时清理。
        QLabel* status; // 数量、空态和读取失败说明。
        QPushButton* retry; // 读取失败或取消时出现的“重新读取”。
        QToolButton* previousPage; // 上一页。
        QLabel* pageLabel; // 页码前的“第”。
        QSpinBox* page; // 当前页码，可直接输入。
        QLabel* pageCountLabel; // 页码后的“/ N 页”。
        QToolButton* nextPage; // 下一页。
        QToolButton* zoomIn; // 使用现有库放大图标，不增加新的矢量资源。
        QToolButton* zoomOut; // 缩小当前画布，真实比例由共用视图约束。
        QToolButton* fit; // 将当前页全部节点纳入可见范围，不改分页或筛选。
        QPushButton* zoom; // 展示当前比例，单击回到100%，保留视口中心。
        PropagationLegend* legend; // 工具行下方的常驻图例。
        bool resetCamera = true; // 首帧或换采样时回到可读左上，增量与换肤保持用户视角。
        std::shared_ptr<const SegmentSnapshot> snapshot; // 所有回调来源的不可变生命周期。
        std::shared_ptr<const std::vector<PropagationRelation>> relations =
            std::make_shared<const std::vector<PropagationRelation>>(); // 完整关系只共享后台投影，翻页和换肤不复制历史正文。
        struct EdgeEntry
        {
            int kind = -1; // 关系类型编号。
            QString api; // 原调用导出名。
            std::size_t count = 0; // 同一对节点间该组合出现次数。
        };
        struct Connection
        {
            std::size_t source = 0; // 首条真实关系索引，仅作为节点菜单的代表来源。
            bool matched = false; // 该实例对是否包含共享核心已匹配的独立观察。
            std::vector<EdgeEntry> entries; // 按首次出现顺序汇总的“类型 + API”及次数，供线上标签使用。
        };
        std::vector<Connection> connections; // 图面按有方向的完整实例对合并，原始关系仍保留在relations。
        std::vector<std::size_t> relationConnections; // 每条原关系到图面分组的映射，选中晚到调用仍能定位正确页面。
        bool pendingDraw = true; // 隐藏图只记一次待绘状态，不随每次归档更新重建图元。
        PacketCallback packetCallback; // 回到原包的宿主入口。
        HistoryCallback historyCallback; // 回到独立原生历史的宿主入口。
        PropagationObjectMenuCallbacks objectCallbacks; // 原控制器的资格查询与操作入口。
        FileExportCallback fileExport; // 主工作台异步导出原归档，图不进行文件I/O。
        RetryCallback retryCallback; // “重新读取”按钮调用的宿主入口。
        QPointer<QMenu> activeMenu; // 切快照和销毁时关闭旧菜单，不留下旧实例操作入口。
        QString selectedNodeKey; // 当前对象的已采实例键，同采样增量保留工具条目标。
        std::optional<SegmentRowAnchor> selectedPacket; // 当前事件的精确来源，节点去重与换肤不得改回首次请求。

        // 创建专业图共享外壳；页根6px留白只由共享入口拥有。
        explicit Impl(BehaviorAnalysisPropagationGraph* widget) : owner(widget)
        {
            auto* layout = new QVBoxLayout(owner); // 工具行、图例，其余空间交给关系画布。
            layout->setSpacing(6);
            auto* row = new QHBoxLayout; // 自然高度状态、翻页与缩放。
            // 输入资源路径，返回加入工具行的纯图标按钮；悬停释义在 retranslate 中设置。
            const auto iconButton = [&](const QString& path) {
                auto* button = new QToolButton(owner); // 简单图标动作由共享主题拥有各交互状态。
                button->setToolButtonStyle(Qt::ToolButtonIconOnly);
                ks::ui::SetThemeButtonIcon(button, QIcon(path));
                KswordTheme::ApplyCompactIconButtonMetrics(button);
                row->addWidget(button);
                return button;
            };
            status = new QLabel(owner);
            status->setTextFormat(Qt::PlainText);
            status->setWordWrap(true); // 读取失败允许换行，常规说明移到悬停。
            row->addWidget(status, 1);
            retry = new QPushButton(owner);
            retry->setObjectName(QStringLiteral("aa_propagation_retry"));
            retry->setVisible(false);
            row->addWidget(retry);
            // 翻页：上一页 / 第 [n] / N 页 / 下一页，只在超过一页时出现。
            previousPage = iconButton(QStringLiteral(":/Icon/file_nav_back.svg"));
            pageLabel = new QLabel(owner);
            row->addWidget(pageLabel);
            page = new QSpinBox(owner);
            page->setRange(1, 1);
            pageLabel->setBuddy(page);
            row->addWidget(page);
            pageCountLabel = new QLabel(owner);
            row->addWidget(pageCountLabel);
            nextPage = iconButton(QStringLiteral(":/Icon/file_nav_forward.svg"));
            // 缩放：缩小 / 比例 / 放大 / 适应窗口。
            view = new PropagationGraphView(owner); // 相机与导航按钮共用此唯一视图。
            view->setObjectName(QStringLiteral("aa_propagation_canvas"));
            zoomOut = iconButton(QStringLiteral(":/Icon/graph_zoom_out.svg"));
            zoom = new QPushButton(QStringLiteral("100%"), owner);
            row->addWidget(zoom);
            zoomIn = iconButton(QStringLiteral(":/Icon/graph_zoom_in.svg"));
            fit = iconButton(QStringLiteral(":/Icon/graph_zoom_fit.svg"));
            fit->setObjectName(QStringLiteral("aa_propagation_fit"));
            ks::ui::NormalizeToolbarRow(row);
            view->zoomChanged = [this](qreal scale) { zoom->setText(QStringLiteral("%1%").arg(qRound(scale * 100))); };
            QObject::connect(zoomOut, &QToolButton::clicked, view, [this]() { view->zoomBy(1.0 / 1.2); });
            QObject::connect(zoomIn, &QToolButton::clicked, view, [this]() { view->zoomBy(1.2); });
            QObject::connect(zoom, &QPushButton::clicked, view, [this]() { view->resetZoom(); });
            QObject::connect(fit, &QToolButton::clicked, view, [this]() { view->fitContent(); });
            QObject::connect(previousPage, &QToolButton::clicked, page, [this]() { page->setValue(page->value() - 1); });
            QObject::connect(nextPage, &QToolButton::clicked, page, [this]() { page->setValue(page->value() + 1); });
            QObject::connect(retry, &QPushButton::clicked, owner, [this]()
            {
                const auto callback = retryCallback; // 宿主重新读档可能替换快照，先复制回调。
                if (callback)
                {
                    callback();
                }
            });
            layout->addLayout(row);
            legend = new PropagationLegend(owner);
            legend->setObjectName(QStringLiteral("aa_propagation_legend"));
            layout->addWidget(legend);
            scene = new QGraphicsScene(owner);
            view->setScene(scene);
            view->selectionOnly = [this]() { selectedPacket.reset(); }; // 手动选择不由单个事件来源覆盖。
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
            retranslate();
            draw();
            // 关系图窗口首次打开时的逐步引导：图例 → 右键节点 → 缩放与适应窗口（步骤登记在引导表，页 id 为空）。
            ks::ui::InstallPageTourHost(owner->window(), QStringLiteral("behavior_analysis_graph"), {});
        }

        // 设置当前语言的按钮释义、无障碍名称与悬停提示；语言变化时调用。
        void retranslate()
        {
            owner->setAccessibleName(sourceText(QStringLiteral("关系图")));
            view->setAccessibleName(sourceText(QStringLiteral("关系图")));
            view->setToolTip(sourceText(QStringLiteral("拖动空白处或按住中键平移，滚轮缩放。单击选中节点，双击或按 Enter 回到事件列表定位。")));
            status->setToolTip(sourceText(QStringLiteral("同一对进程或线程之间的多次调用合并成一条线，线上写调用类型和次数。")));
            retry->setText(sourceText(QStringLiteral("重新读取")));
            retry->setToolTip(sourceText(QStringLiteral("重新读取这次采样的全部记录。")));
            pageLabel->setText(sourceText(QStringLiteral("第")));
            page->setAccessibleName(sourceText(QStringLiteral("关系图页码")));
            page->setToolTip(sourceText(QStringLiteral("关系较多时分页显示，每页最多 64 项。")));
            // 每个图标按钮都有悬停与无障碍释义。
            const std::array<std::pair<QAbstractButton*, QString>, 6> tools{{
                {previousPage, sourceText(QStringLiteral("上一页"))}, {nextPage, sourceText(QStringLiteral("下一页"))},
                {zoomOut, sourceText(QStringLiteral("缩小关系图"))}, {zoomIn, sourceText(QStringLiteral("放大关系图"))},
                {zoom, sourceText(QStringLiteral("恢复为 100%"))}, {fit, sourceText(QStringLiteral("适应窗口：缩放到能看到本页全部节点"))}}};
            for (const auto& [button, label] : tools)
            {
                button->setToolTip(label);
                button->setAccessibleName(label);
            }
            updateStatus();
        }

        // 根据当前快照、页码与读取状态更新状态行、翻页控件和“重新读取”按钮；不重建图元。
        void updateStatus()
        {
            const auto fileCount = snapshot ? snapshot->fileArtifacts.size() : 0; // 文件证据与关系共同分页。
            const auto total = connections.size() + fileCount; // 按合并后的关系分页。
            const auto begin = static_cast<std::size_t>(page->value() - 1) * kPageRelations; // 当前页首项。
            const auto end = std::min(total, begin + kPageRelations); // 当前页末项。
            QStringList lines; // 第一行为数量或空态，其后为读取问题。
            if (!snapshot)
            {
                lines.append(sourceText(QStringLiteral("还没有加载采样。")));
            }
            else if (!total)
            {
                lines.append(sourceText(QStringLiteral("此采样中没有可画出的进程、线程或文件关系。")));
            }
            else if (total > kPageRelations)
            {
                lines.append(sourceText(QStringLiteral("共 %1 项，本页显示第 %2–%3 项"))
                    .arg(static_cast<qulonglong>(total)).arg(static_cast<qulonglong>(begin + 1))
                    .arg(static_cast<qulonglong>(end)));
            }
            else
            {
                lines.append(sourceText(QStringLiteral("共 %1 项")).arg(static_cast<qulonglong>(total)));
            }
            // 执行确认记录的读取结果独立于调用记录，失败与正确的空结果分开写。
            bool failed = false; // 是否出现可通过重新读取恢复的问题。
            const QString retryHint = retryCallback
                ? sourceText(QStringLiteral("可点“重新读取”重试。")) : QString(); // 只有按钮存在时才提示。
            if (snapshot && snapshot->nativeExecution.state != Ksword::Evidence::NativeHistoryState::Complete)
            {
                using State = Ksword::Evidence::NativeHistoryState;
                const auto state = snapshot->nativeExecution.state; // 执行确认记录的读取结果。
                const auto& problem = snapshot->nativeExecution.problem; // 失败时的原始错误。
                if (state == State::Failed)
                {
                    lines.append(sourceText(QStringLiteral("执行确认记录读取失败，图中只有调用记录（虚线）。"))
                        + retryHint + ProblemCodeSuffix(problem.nativeError, problem.detail));
                    failed = true;
                }
                else if (state == State::Canceled)
                {
                    lines.append(sourceText(QStringLiteral("执行确认记录读取已取消。")) + retryHint);
                    failed = true;
                }
                else if (state == State::Limited)
                {
                    lines.append(sourceText(QStringLiteral("执行确认记录太多，只读取了一部分。")));
                }
                else
                {
                    lines.append(sourceText(QStringLiteral("没有读取执行确认记录，调用关系都显示为虚线。")));
                }
            }
            if (snapshot && !snapshot->fileArtifactError.isEmpty())
            {
                lines.append(FileArtifactErrorText(snapshot->fileArtifactError)); // 落地文件读取问题独立可见。
                failed = true;
            }
            status->setText(lines.join(u'\n'));
            retry->setVisible(failed && bool(retryCallback));
            // 翻页控件只在超过一页时出现，首末页时对应按钮禁用。
            const bool paged = total > kPageRelations; // 是否需要翻页。
            const std::array<QWidget*, 5> pager{previousPage, pageLabel, page, pageCountLabel, nextPage};
            for (auto* widget : pager)
            {
                widget->setVisible(paged);
            }
            pageCountLabel->setText(sourceText(QStringLiteral("/ %1 页")).arg(page->maximum()));
            previousPage->setEnabled(page->value() > page->minimum());
            nextPage->setEnabled(page->value() < page->maximum());
        }

        // 输入当前完整投影；只合并图面上的相同有向实例对，并汇总每对之间的调用类型与次数。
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
                    connections.push_back(Connection{index, false, {}});
                }
                auto& connection = connections[group->second]; // 本关系所属的图面分组。
                connection.matched |= !relation.observations.empty();
                // 同一“类型 + API”只累加次数，供线上标签显示“远程创建线程 ×3（CreateRemoteThread）”。
                const auto entry = std::find_if(connection.entries.begin(), connection.entries.end(),
                    [&relation](const EdgeEntry& candidate) { return candidate.kind == relation.kind && candidate.api == relation.api; });
                if (entry != connection.entries.end())
                {
                    ++entry->count;
                }
                else
                {
                    connection.entries.push_back(EdgeEntry{relation.kind, relation.api, 1});
                }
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
                    action.reason = context.node.tid
                        ? sourceText(QStringLiteral("此线程不在当前监控中，只能查看记录。"))
                        : sourceText(QStringLiteral("此进程不在当前监控中，只能查看记录。"));
                }
            }
            return result;
        }

        // 输入右键节点的实例键，返回它所在选区内的对象节点数；未在选区内时按单个对象计。
        int selectedObjectCount(const QString& key) const
        {
            int count = 0; // 选区内的对象节点数，文件与线上标签不计。
            bool includesTarget = false; // 右键节点是否在选区内。
            for (auto* item : view->navigation)
            {
                if (item->isSelected() && item->objectContext)
                {
                    ++count;
                    includesTarget = includesTarget || item->objectContext->node.key == key;
                }
            }
            return includesTarget ? std::max(count, 1) : 1;
        }

        // 关闭关系图窗口并激活打开它的主窗口；与按 Esc 相同，图的选择、页码和缩放保留。
        void returnToMainWindow()
        {
            QWidget* graphWindow = owner->window(); // 关系图所在的独立窗口。
            QWidget* opener = graphWindow && graphWindow != owner ? graphWindow->parentWidget() : nullptr; // 打开关系图的页面。
            QWidget* host = opener ? opener->window() : nullptr; // 主窗口或浮动停靠窗口。
            if (!host || host == graphWindow)
            {
                return;
            }
            graphWindow->close(); // 关系图窗口挡在主窗口前面，先收起才能看到事件列表。
            host->raise();
            host->activateWindow();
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
            bindMenuInteraction(menu); // 文件菜单也阻止本次关联表/图被后台前缀更新替换。
            const auto frozen = snapshot; // 延迟触发仍绑定本次原采样，不使用页面后来选择。
            const auto callback = fileExport; // 导出回调独立于图元寿命。
            PropagationFileMenuHandlers handlers; // 菜单各项的执行入口。
            handlers.exportFile = [callback, frozen, ordinal](bool xorEncoded)
            {
                if (callback)
                {
                    callback(frozen, ordinal, xorEncoded);
                }
            };
            handlers.locate = packetAction(FileSourceAnchor(*found));
            BuildPropagationFileMenu(menu, owner, *found, bool(callback), handlers);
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

        // 菜单“定位到事件”：回到节点的来源记录，成功后关闭关系图窗口并回到主窗口。
        void locateContext(const PropagationObjectContext& context)
        {
            if (!canLocateSource(context.snapshot, context.history.has_value() && bool(historyCallback)))
            {
                return; // 菜单排队后切换采样不能把旧历史覆盖到新采样详情。
            }
            const QPointer<BehaviorAnalysisPropagationGraph> guard(owner); // 回调可能销毁工作台。
            if (context.history && historyCallback)
            {
                const auto callback = historyCallback;
                callback(*context.history);
            }
            else if (context.packet && packetCallback)
            {
                const auto callback = packetCallback;
                callback(*context.packet);
            }
            else
            {
                return;
            }
            if (guard)
            {
                returnToMainWindow();
            }
        }

        // 菜单单目标操作：执行前重新核对快照、监控会话和实例，拒绝时说明下一步。
        void executeAction(const PropagationObjectContext& context, PropagationObjectAction operation, const QString& session)
        {
            const auto current = capabilities(context); // 执行前拒绝切样本、换owner和实例失效。
            const auto& state = current.actions[static_cast<std::size_t>(operation)];
            if (!state.available || current.ownerSession != session)
            {
                ks::ui::OpenThemedTextMessage(owner, QMessageBox::Information,
                    sourceText(QStringLiteral("无法执行此操作")), state.reason.isEmpty()
                        ? sourceText(QStringLiteral("监控状态已变化，请重新右键打开菜单。")) : state.reason);
                return;
            }
            const auto execute = objectCallbacks.execute; // 交回原控制入口，不创建第二会话。
            if (execute)
            {
                execute(context, operation, session);
            }
        }

        // 弹出节点菜单；内容由共享菜单构建函数填充，动作关闭菜单后执行并重新核对。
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
            PropagationNodeMenuRequest request; // 打开菜单时一次冻结的全部输入。
            request.context = context;
            request.capabilities = capabilities(context);
            request.selectedObjects = selectedObjectCount(context.node.key);
            request.canLocate = (context.history && historyCallback) || (context.packet && packetCallback);
            if (objectCallbacks.populateEvidenceMenu || objectCallbacks.evidenceMenu)
            {
                request.evidence = objectReference(context);
            }
            auto* menu = new QMenu(owner); // 复用共享明确不透明菜单配方及全部文字状态。
            activeMenu = menu;
            menu->setStyleSheet(KswordTheme::ContextMenuStyle());
            menu->setToolTipsVisible(true);
            bindMenuInteraction(menu);
            QObject::connect(menu, &QMenu::aboutToHide, menu, &QObject::deleteLater);
            // 菜单各项回到图内入口执行，图负责再次核对监控会话。
            PropagationNodeMenuHandlers handlers;
            handlers.locate = [this, context]() { locateContext(context); };
            const auto session = request.capabilities.ownerSession; // 打开菜单时的监控会话代次。
            handlers.execute = [this, context, session](PropagationObjectAction operation)
            {
                executeAction(context, operation, session);
            };
            if (objectCallbacks.populateEvidenceMenu)
            {
                handlers.populateEvidence = objectCallbacks.populateEvidenceMenu;
            }
            else if (objectCallbacks.evidenceMenu)
            {
                handlers.popupEvidence = [this, context](const ObjectMenuRef&)
                {
                    const auto reference = objectReference(context); // 点击时再次解析同一强对象。
                    if (reference && objectCallbacks.evidenceMenu)
                    {
                        objectCallbacks.evidenceMenu->popup(context.screenPosition, *reference);
                    }
                };
            }
            BuildPropagationNodeMenu(menu, owner, request, handlers);
            menu->popup(context.screenPosition);
        }

        // 输入冻结来源及是否自持历史正文；返回能否在当前视图定位，拒绝时说明下一步。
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
                sourceText(QStringLiteral("定位到事件")),
                sourceText(QStringLiteral("采样数据已更新，请重新选中节点后再试。")));
            return false;
        }

        // 将冻结来源转换为双击/Enter 的定位函数：定位成功后关闭关系图并回到主窗口。
        std::function<void()> packetAction(SegmentRowAnchor anchor)
        {
            const auto source = snapshot; // 原包坐标只在其原快照范围解释，不能套用到跟随后的采样。
            const QPointer<BehaviorAnalysisPropagationGraph> guard(owner); // 回调后确认图仍存在。
            return [this, anchor, source, guard]() {
                if (!canLocateSource(source, false))
                {
                    return;
                }
                const auto callback = packetCallback; // 宿主可能在回调中替换整个工作台。
                if (!callback)
                {
                    return;
                }
                callback(anchor);
                if (guard)
                {
                    returnToMainWindow();
                }
            };
        }

        // 历史值拥有完整来源文档，即使已超出事件表窗口仍能显示详情。
        std::function<void()> historyAction(HistoryEntry entry)
        {
            const auto source = snapshot; // 正文独立持有，定位范围仍属于原项目、采样及档案目录。
            const QPointer<BehaviorAnalysisPropagationGraph> guard(owner); // 回调后确认图仍存在。
            return [this, source, guard, entry = std::move(entry)]() {
                if (!canLocateSource(source, true))
                {
                    return;
                }
                const auto callback = historyCallback; // 不捕获外部可变树项或行下标。
                if (!callback)
                {
                    return;
                }
                selectedPacket.reset(); // 独立原生历史与事件表原包选择具有不同来源身份。
                callback(entry);
                if (guard)
                {
                    returnToMainWindow();
                }
            };
        }

        // 画布只添加当前页缓存图元；不使用定时器或逐帧扫描。
        PropagationEvidenceItem* item(QPointF position, QSizeF size, const QString& text,
            const QString& tooltip, std::function<void()> callback, bool navigable, QString selectionKey,
            bool label = false)
        {
            auto* result = new PropagationEvidenceItem(QRectF(QPointF(), size), text, tooltip, std::move(callback), label);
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

        // 输入两个端点、线型和悬停说明；画一条带箭头的弯曲连线，箭头只表示调用指向的目标。
        void edge(QPointF from, QPointF to, PropagationLineKind kind, const QString& tooltip)
        {
            QPainterPath path(from); // 水平弯曲路由不携带时间或因果判断。
            const qreal bend = std::max(40.0, std::abs(to.x() - from.x()) / 2); // 对象之间的弯曲距离。
            path.cubicTo(from + QPointF(bend, 0), to - QPointF(bend, 0), to);
            const auto colors = ks::ui::MainWindowSurfaceColors(); // 图形对比至少3:1。
            const QPen pen = PropagationLinePen(kind, colors.content); // 与图例同一套画笔。
            auto* line = new PropagationEdgePathItem(path);
            line->setPen(pen);
            line->setToolTip(tooltip);
            line->setZValue(-1);
            scene->addItem(line);
            QPolygonF arrow; // 箭头只指示原请求的目标方向，不表示请求导致执行。
            arrow << to << to + QPointF(-8, -4) << to + QPointF(-8, 4);
            auto* head = scene->addPolygon(arrow, QPen(pen.color()), QBrush(pen.color()));
            head->setZValue(-1);
            head->setToolTip(tooltip);
        }

        // 在连线中点放一个可选中的短标签；与已放标签重叠时逐行下移，双击定位到代表事件。
        void edgeLabel(QPointF from, QPointF to, const QString& text, const QString& tooltip,
            std::function<void()> open, const QString& key, std::vector<QRectF>& placed)
        {
            const auto metrics = owner->fontMetrics(); // 标签尺寸跟随应用字体。
            const qreal width = std::min<qreal>(metrics.horizontalAdvance(text) + 24, 260); // 过长时省略，完整内容在提示里。
            const qreal height = metrics.height() + 8; // 单行加上下留白。
            const QPointF center = (from + to) / 2; // 对称三次曲线的中点。
            QRectF box(center.x() - width / 2, center.y() - height / 2, width, height); // 标签候选位置。
            for (int attempt = 0; attempt < 12; ++attempt)
            {
                const bool overlap = std::any_of(placed.cbegin(), placed.cend(), [&box](const QRectF& other)
                {
                    return other.adjusted(-2, -2, 2, 2).intersects(box);
                });
                if (!overlap)
                {
                    break;
                }
                box.translate(0, height + 4);
            }
            placed.push_back(box);
            auto* label = item(box.topLeft(), box.size(), text, tooltip, std::move(open), false, key, true);
            // 选中线上标签时没有对象被选中：同时撤下工具条的操作目标，避免对看不见的节点执行动作。
            label->selectionOnly = [this]()
            {
                selectedPacket.reset();
                selectedNodeKey.clear();
                if (objectCallbacks.selected)
                {
                    objectCallbacks.selected({});
                }
            };
        }

        // 输入一组连线的汇总，返回线上标签与悬停说明（逐类列出、线型含义和操作提示）。
        std::pair<QString, QString> connectionText(const Connection& connection) const
        {
            if (connection.entries.empty())
            {
                return {};
            }
            const auto top = std::max_element(connection.entries.cbegin(), connection.entries.cend(),
                [](const EdgeEntry& left, const EdgeEntry& right) { return left.count < right.count; }); // 次数最多的一类。
            QString label = PropagationEdgeEntryText(top->kind, top->api, top->count); // 线上只写最多的一类。
            if (connection.entries.size() > 1)
            {
                label = sourceText(QStringLiteral("%1 等 %2 类")).arg(label)
                    .arg(static_cast<qulonglong>(connection.entries.size()));
            }
            QStringList lines; // 悬停提示：每类一行。
            for (std::size_t index = 0; index < connection.entries.size() && index < kTooltipEntries; ++index)
            {
                const auto& entry = connection.entries[index];
                lines.append(PropagationEdgeEntryText(entry.kind, entry.api, entry.count));
            }
            if (connection.entries.size() > kTooltipEntries)
            {
                lines.append(sourceText(QStringLiteral("另有 %1 类调用"))
                    .arg(static_cast<qulonglong>(connection.entries.size() - kTooltipEntries)));
            }
            lines.append(connection.matched
                ? sourceText(QStringLiteral("实线：已确认目标执行。"))
                : sourceText(QStringLiteral("虚线：只记录到调用，没有确认目标执行。")));
            lines.append(sourceText(QStringLiteral("双击标签定位到第一条调用记录。")));
            return {label, lines.join(u'\n')};
        }

        // 根据当前页实例关系布图；线上标注调用类型与次数，完整调用正文保留在事件列表。
        void draw(bool preserveSelection = true)
        {
            updateStatus(); // 状态行与翻页在隐藏时也保持最新。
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
            const auto begin = static_cast<std::size_t>(page->value() - 1) * kPageRelations; // 当前页首项。
            const auto fileCount = snapshot ? snapshot->fileArtifacts.size() : 0; // 文件证据与关系共同分页，不一次绘制全样本。
            const auto total = connections.size() + fileCount; // 按合并后的关系分页，不让重复方法占据整页。
            const auto end = std::min(total, begin + kPageRelations); // 明确有界末项。
            const auto colors = ks::ui::MainWindowSurfaceColors(); // 自绘专业画布保持不透明阅读底色。
            view->setBackgroundBrush(colors.content);
            // 两列标题：左列为发起调用的一方，右列为被调用的目标与落地文件。
            if (snapshot && total)
            {
                QFont headerFont = owner->font(); // 标题沿用应用字体，只加粗。
                headerFont.setBold(true);
                const QColor headerColor = KswordTheme::EnsureTextContrast(KswordTheme::TextSecondaryColor(), colors.content);
                for (const auto& [x, text] : {std::make_pair(kActorColumn, sourceText(QStringLiteral("发起方"))),
                    std::make_pair(kTargetColumn, sourceText(QStringLiteral("目标")))})
                {
                    auto* header = scene->addSimpleText(text, headerFont);
                    header->setBrush(headerColor);
                    header->setPos(x, 12);
                }
            }
            QMap<QString, PropagationEvidenceItem*> nodes; // 同页完整实例键去重，左右角色不按PID合并。
            QSet<QString> ownership; // 每个真实线程实例只绘制一次所属进程边。
            std::vector<QRectF> labelBoxes; // 本页已放置的线上标签，避免互相遮挡。
            int actorCount = 0; // 左列已排实例数。
            int targetCount = 0; // 右列已排实例数。
            const auto addNode = [&](const PropagationNode& node, bool actor,
                const std::function<void()>& callback) -> PropagationEvidenceItem* {
                const auto found = nodes.constFind(node.key); // 同一实例在不同角色仍是同一节点。
                if (found != nodes.cend())
                {
                    return found.value();
                }
                const int slot = actor ? actorCount++ : targetCount++; // 两列独立自然密度。
                const auto text = PropagationNodeLabel(node); // 已采名称和编号，不从布局推定关系。
                const auto tooltip = text + u'\n' + PropagationNodeTimeText(node) + u'\n'
                    + sourceText(QStringLiteral("双击定位到事件，右键查看更多操作。")); // 启动时间显示为本地时间。
                auto* added = item(QPointF(actor ? kActorColumn : kTargetColumn, kFirstRow + slot * kRowStep), QSizeF(240, 64),
                    text, tooltip, callback, true, QStringLiteral("node/") + node.key);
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
                PropagationEvidenceItem* actor = relation.actor ? addNode(*relation.actor, true, packet) : nullptr;
                PropagationEvidenceItem* target = relation.target ? addNode(*relation.target, false, history ? history : packet) : nullptr;
                const auto bindContext = [&](PropagationEvidenceItem* object, const PropagationNode& node) {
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
                    QPainterPath membershipPath(parent->sceneBoundingRect().center()); // 进程到所属线程的直线。
                    membershipPath.lineTo(target->sceneBoundingRect().center());
                    auto* membership = new PropagationEdgePathItem(membershipPath); // 点线，悬停说明所属关系。
                    membership->setPen(PropagationLinePen(PropagationLineKind::Membership, colors.content));
                    membership->setToolTip(sourceText(QStringLiteral("点线：线程所属进程（同一次启动）。")));
                    membership->setZValue(-2);
                    scene->addItem(membership);
                    ownership.insert(relation.target->key);
                }
                if (actor && target && actor != target && relation.kind != -2)
                {
                    // 每对实例只画一条线，线上标签写最多的一类调用及次数。
                    const auto from = actor->sceneBoundingRect().center() + QPointF(120, 0); // 发起方右缘。
                    const auto to = target->sceneBoundingRect().center() - QPointF(120, 0); // 目标左缘。
                    const auto [label, tooltip] = connectionText(connection);
                    edge(from, to, connection.matched ? PropagationLineKind::Confirmed : PropagationLineKind::CallOnly, tooltip);
                    if (!label.isEmpty())
                    {
                        edgeLabel(from, to, label, tooltip, packet ? packet : history,
                            QStringLiteral("edge/%1").arg(static_cast<qulonglong>(index)), labelBoxes);
                    }
                }
            }
            qreal y = kFirstRow + targetCount * kRowStep; // 文件节点接在已有目标节点之后，不与线程或进程重叠。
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
                const auto anchor = FileSourceAnchor(artifact); // 双击回到原成功文件事实。
                auto* actor = addNode(process, true, packetAction(anchor));
                const auto name = artifact.fileName.empty() ? sourceText(QStringLiteral("未记录文件名"))
                    : QString::fromUtf8(artifact.fileName.data(), static_cast<qsizetype>(artifact.fileName.size()));
                const auto state = PropagationFileStateText(artifact); // 已保存 / 读取中 / 失败：原因。
                const auto text = name + u'\n' + (artifact.complete
                    ? sourceText(QStringLiteral("已保存 %1 字节")).arg(artifact.sampledBytes) : state);
                const auto path = QString::fromStdString(artifact.observation.path); // 原完整路径。
                const auto tooltip = (path.isEmpty() ? sourceText(QStringLiteral("未记录文件路径")) : path) + u'\n' + state
                    + u'\n' + sourceText(QStringLiteral("双击定位到写入事件，右键导出或在文件页定位。"));
                auto* file = item(QPointF(kTargetColumn, y), QSizeF(280, 68), text, tooltip,
                    packetAction(anchor), true, QStringLiteral("file/%1").arg(artifact.ordinal));
                file->fileOrdinal = artifact.ordinal;
                // 文件已完整保存画实线，否则虚线；线上写“写入文件 / 复制文件”。
                const auto from = actor->sceneBoundingRect().center() + QPointF(120, 0); // 写入进程右缘。
                const QPointF to(kTargetColumn, y + 34); // 文件节点左缘中点。
                const auto operation = PropagationFileOperationText(artifact); // 线上动作标签。
                const auto edgeTooltip = operation + u'\n' + state;
                edge(from, to, artifact.complete ? PropagationLineKind::Confirmed : PropagationLineKind::CallOnly, edgeTooltip);
                edgeLabel(from, to, operation, edgeTooltip, packetAction(anchor),
                    QStringLiteral("file-edge/%1").arg(artifact.ordinal), labelBoxes);
                y += kRowStep; // 自然文件行高，长文件名通过tooltip保留完整路径。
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
                item->objectContext->packet = packet; // 节点菜单定位与当前事件行完全相同。
                item->objectContext->history.reset(); // 当前选择是原包，不借同进程另一关系的独立执行历史。
                item->setSourceAction(m_impl->packetAction(packet)); // 双击/Enter也回到本次精确原包。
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

    // 登记“重新读取”入口后立即刷新按钮可见性，不重建图元。
    void BehaviorAnalysisPropagationGraph::setRetryCallback(RetryCallback callback)
    {
        m_impl->retryCallback = std::move(callback);
        m_impl->updateStatus();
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
            if (event->type() == QEvent::LanguageChange)
            {
                m_impl->retranslate(); // 按钮释义与状态行跟随新语言。
            }
            m_impl->draw();
            if (m_impl->selectedPacket)
            {
                selectPacket(*m_impl->selectedPacket, false); // 换肤只恢复来源与高亮，不调用原包回调。
            }
        }
    }
}
