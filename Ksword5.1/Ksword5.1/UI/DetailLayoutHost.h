#pragma once

// ============================================================
// DetailLayoutHost.h
// 作用：
// - 把严格命中页面的“数据视图 + CodeEditorWidget”统一适配为四种详情布局；
// - 页面仍负责生成详情文本，本类只负责布局、展开状态和文本镜像；
// - 使用 QPersistentModelIndex 跟踪源项，行内详情只修改视图几何，不改业务模型。
// ============================================================

#include "../SettingsDock/AppearanceSettings.h"
#include "StructuredFieldView.h"

#include <QList>
#include <QHash>
#include <QMetaObject>
#include <QObject>
#include <QPersistentModelIndex>
#include <QPointer>
#include <QString>
#include <QVariant>
#include <QtGlobal>
#include <functional>

class CodeEditorWidget;
struct CodeEditorReadOnlyViewState;
class QAbstractItemView;
class QAbstractItemDelegate;
class QAbstractItemModel;
class QDialog;
class QEvent;
class QSplitter;
class QToolButton;
class QTreeWidgetItem;
class QWidget;

namespace ks::ui
{
    class DetailSidePanel;
    class EmbeddedRowDelegate;

    // 页面明确给出三个布局对象，宿主不猜测祖先、不替换业务主面板。
    struct DetailPaneBinding
    {
        QSplitter* splitter = nullptr; // 页面拥有的分隔器，可在构造末尾挂载面板。
        QWidget* mainPane = nullptr;   // 直接承载数据视图的完整主面板。
        QWidget* detailPane = nullptr; // 直接承载原详情编辑器的完整详情槽。
    };

    // DetailLayoutHost：单个页面的详情布局控制器。
    // 调用方式：页面完成表格和 CodeEditorWidget 创建后交给 DetailLayoutRegistry 注册。
    class DetailLayoutHost final : public QObject
    {
    public:
        // 构造函数：记录视图、详情编辑器和页面宿主，在页面构造结束后延迟建立统一分隔器。
        // 入参 tableView/detailEditor/ownerWidget：数据视图、原详情控件和页面宿主。
        DetailLayoutHost(
            QAbstractItemView* tableView,
            CodeEditorWidget* detailEditor,
            QWidget* ownerWidget);
        // 新页面使用显式布局入口；暂未加入 splitter 的面板延迟到构造结束后绑定。
        DetailLayoutHost(
            QAbstractItemView* tableView,
            CodeEditorWidget* detailEditor,
            QWidget* ownerWidget,
            const DetailPaneBinding& binding);
        DetailLayoutHost(QAbstractItemView* view, StructuredFieldView* fields, QWidget* owner);
        DetailLayoutHost(QAbstractItemView* view, StructuredFieldView* fields, QWidget* owner,
            const DetailPaneBinding& binding);
        ~DetailLayoutHost() override;

        // setTableView / setDetailEditor：供注册表或页面在延迟创建控件后重新绑定。
        // 入参为目标控件；无业务返回值。
        void setTableView(QAbstractItemView* tableView);
        void setDetailEditor(CodeEditorWidget* detailEditor);
        bool bindPanels(const DetailPaneBinding& binding);
        bool bindModel(QAbstractItemModel* model);
        bool hasExplicitBinding() const;
        bool isBound() const;
        // 通用表视图支持逻辑行高；普通树视图回退到可见右侧槽，不改业务模型 sizeHint。
        bool supportsInlineDetails() const;
        ks::settings::DetailDisplayScheme requestedScheme() const;
        ks::settings::DetailDisplayScheme effectiveScheme() const;

        // applyScheme：切换当前页面布局；会清理旧模式的临时行内视图/窗口状态。
        void applyScheme(ks::settings::DetailDisplayScheme scheme);
        // Optional page-owned visibility gate; the requested global scheme is retained.
        void setDetailsEnabled(bool enabled);
        void setBottomDetailWeight(int weight);
        // setBottomExpandOnRowClick：下方折叠方案里，用户单击行时是否自动展开详情（默认 true）。
        // 调用方式：登记后由页面调用一次；传 false 时详情只由箭头栏展开，已展开时单击行照常切换内容。
        // 只影响下方折叠方案的用户单击；showDetailsForIndex 这类页面主动请求仍会展开。
        void setBottomExpandOnRowClick(bool expand);
        // showDetailsForIndex：页面主动显示某行详情；开关关闭时补一次展开，开关打开时与单击完全相同。
        // 这是用户路径：动画开启时下方详情平滑展开。
        void showDetailsForIndex(const QModelIndex& index)
        {
            handleViewClicked(QPersistentModelIndex(index));
            if (!m_bottomExpandOnRowClick && m_detailsEnabled && index.isValid())
            {
                updateBottomExpanded(true, true);
            }
        }

        // setAdaptiveSidePanel：页面选择“自适应详情”，只在全局方案为“下方折叠”时生效：
        // 主窗口未最大化、屏幕右侧放得下面板且用户未关闭时，详情在主窗口右侧外伸出的面板里显示；否则保持下方折叠。
        // pageKey：持久化键，如 "process.list"（不含 / 或 \）。调用：登记宿主后调用一次。
        // 实现：DetailLayoutHost.Adaptive.cpp；收起/关闭状态在登记时读取，只在用户操作时写回。
        // 右侧面板接管期间：行点击与 showDetailsForIndex 都只更新面板内容，不改变面板的收起状态；
        // 面板已收起为把手时页面主动请求不会自动展开，由用户点把手展开（推广到调用 showDetailsForIndex 的页面前需复核）。
        // 限制：面板只在所属页面可见时出现，但两个启用自适应的页面同时可见（例如并排停靠）时，
        // 两个宿主会在主窗口右缘同一位置各建一个面板且互不协调；推广到多个页面前需先补单面板仲裁规则。
        void setAdaptiveSidePanel(const QString& pageKey);
        // sidePanelActive：详情当前是否由主窗口右侧外伸面板承载（此时下方详情槽与箭头栏隐藏）。
        bool sidePanelActive() const { return m_sideActive; }

        // clearEmbeddedDetails：移除所有行内详情并恢复原行高及delegate。
        void clearEmbeddedDetails();

        // prepareDataRebuild：页面重建表格数据前调用；取消旧排队点击并清理行内详情。
        void prepareDataRebuild();

        // detailEditor：返回当前页面原始 CodeEditorWidget，供注册表去重。
        CodeEditorWidget* detailEditor() const;
        StructuredFieldView* structuredView() const;
        QWidget* detailWidget() const;

    protected:
        // eventFilter：监听独立窗口激活状态，按要求切换 100%/30% 不透明度。
        bool eventFilter(QObject* watchedObject, QEvent* eventObject) override;

    private:
        // EmbeddedEntry：保存一个源行与其行内详情控件的稳定对应关系。
        struct EmbeddedEntry
        {
            QPersistentModelIndex sourceIndex;
            QPointer<CodeEditorWidget> textEditor;
            QPointer<StructuredFieldView> fieldView;
            QPointer<QWidget> editorWidget;
            QTreeWidgetItem* treeSourceItem = nullptr;
            int originalRowHeight = -1;
            int detailHeight = 128;
            QVariant originalSizeHint;
            FieldDocument document;
            QString detailText;
            StructuredFieldView::Presentation presentation = StructuredFieldView::Presentation::Sections;
            std::shared_ptr<const StructuredFieldViewState> fieldState;
            std::shared_ptr<const CodeEditorReadOnlyViewState> textState;
            bool structured = false;
        };

        // 构造后在首显/可见布局边界准备统一分隔器和箭头；排队处理尚未挂载的面板。
        // 文本、点击与业务内容仍由既有连接及页面管理。
        void initializeHostUi();
        void prepareHostUi();
        void scheduleHostUiInitialization();
        void initializeConnections();

        // ensureManagedSplitter：复用既有分隔器或把直接布局中的表格/详情包装进新分隔器。
        void ensureManagedSplitter();
        // 旧 registerHost 唯一允许推断父布局的兼容适配层。
        void resolveCompatiblePanels();
        void observeModel();
        void disconnectViewBindings();
        void applyRightStrategy(bool changed);
        void applyInlineStrategy(bool changed);
        void applyFloatingStrategy(bool changed);
        // applyBottomStrategy：下方折叠方案；side 为 true 时详情交给右侧外伸面板，下方详情槽与箭头栏隐藏。
        void applyBottomStrategy(bool changed, bool side);
        bool applyLayoutStep(std::function<void()> step);

        // updateBottomExpanded：更新下方详情显隐、箭头方向和默认分隔比例。
        // animated：只由用户路径（箭头、单击行、showDetailsForIndex）传 true；结构路径保持瞬时。
        // 右侧面板接管时直接返回：行点击不改变右侧面板的收起状态。
        void updateBottomExpanded(bool expanded, bool animated = false);
        void setManagedSplitterSizes(int tableSize, int toggleSize, int detailSize);

        // ---- 自适应右侧面板（实现：DetailLayoutHost.Adaptive.cpp） ----
        // sidePresentationWanted：此刻是否应由右侧面板承载详情（含用户关闭状态）；无副作用。
        bool sidePresentationWanted() const;
        // sideConditionsMet：窗口条件是否允许右侧面板；ignoreClosed 为 true 时不看用户关闭状态（供“在右侧显示”按钮判断）。
        bool sideConditionsMet(bool ignoreClosed) const;
        // adaptiveHostWindow：页面所在顶层窗口；只有无边框主窗口返回非空，ADS 浮动容器等返回空。
        QWidget* adaptiveHostWindow() const;
        // syncSidePresentation：布局决定后同步“在右侧显示”按钮，并排队同步面板窗口；未启用自适应时什么都不做。
        void syncSidePresentation();
        // ensureAdaptiveObserver：创建观察对象，并把事件过滤器绑定到当前页面、顶层窗口与屏幕。
        void ensureAdaptiveObserver();
        // ensureDetailShortcuts：在表格与详情所在分隔器上登记“展开或收起当前行详情”“在列表与详情之间切换焦点”两个快捷键
        // （只建一次，分隔器换了才重建）。
        void ensureDetailShortcuts();
        // adaptiveSidePanel：当前右侧面板窗口；未启用自适应或面板尚未创建时返回空。
        DetailSidePanel* adaptiveSidePanel() const;
        // handleAdaptiveEvent：页面/顶层窗口事件入口（显隐、移动、缩放、窗口状态）。
        void handleAdaptiveEvent(QObject* watched, QEvent* event);
        // scheduleAdaptiveRefresh：排队重新判断；debounced 为 true 时等移动/缩放停止约 180ms 后再判断。
        void scheduleAdaptiveRefresh(bool debounced);
        // refreshAdaptivePresentation：重新判断右侧/下方；需要换布局时走 applyScheme，否则只同步面板。
        void refreshAdaptivePresentation();
        // scheduleSidePanelSync / syncSidePanelWindow：排队 / 立即按当前状态显示、收起或移除面板窗口。
        void scheduleSidePanelSync();
        void syncSidePanelWindow(bool animate);
        // updateSideReopenButton：箭头栏右端“在右侧显示详情”按钮的创建与显隐。
        void updateSideReopenButton();
        // setSidePanelCollapsed / setSidePanelClosed：用户收起/展开、关闭/重新打开面板；变化时写回设置。
        void setSidePanelCollapsed(bool collapsed);
        void setSidePanelClosed(bool closed);
        // writeSidePanelSetting：按键模板（含 %1 = 页面键）写入布尔设置；救援实例与未变化时不写。
        void writeSidePanelSetting(const QString& keyPattern, bool value) const;

        // ---- 详情键盘动作（实现：DetailLayoutHost.Keyboard.cpp；快捷键由 Adaptive.cpp 创建） ----
        // toggleDetailsFromShortcut：右侧面板在展开与收起为把手之间切换，下方折叠时展开或收起下方详情。
        void toggleDetailsFromShortcut();
        // switchDetailFocusFromShortcut：在列表与详情之间移动键盘焦点；程序只在这里主动激活右侧面板（收起时先展开），
        // 焦点已在面板里时交回主窗口表格；下方折叠时在表格与下方详情之间移动（收起时先展开）。
        void switchDetailFocusFromShortcut();

        // ---- 下方详情展开/收起动画（实现：DetailLayoutHost.Motion.cpp） ----
        // startBottomMotion：开始或反向一次动画；动画关闭、不可见或无需移动时返回 false，调用方瞬时落定。
        // 返回 true 表示动画已接管（或宿主在同步回调中失效），调用方直接返回。
        bool startBottomMotion(bool expanded);
        // stopBottomMotion：停止动画并恢复详情槽原尺寸策略，不落定终态（由调用方的瞬时路径落定）。
        void stopBottomMotion();
        // bottomMotionValid / applyBottomMotionFrame / finishBottomMotion：逐帧校验、推进与收尾。
        bool bottomMotionValid() const;
        void applyBottomMotionFrame();
        void finishBottomMotion();

        // handleViewClicked：按当前方案处理一次用户行点击；下方折叠方案是否展开受 m_bottomExpandOnRowClick 约束。
        void handleViewClicked(const QPersistentModelIndex& sourceIndex);

        // handleDetailChanged：同步原详情文本到当前行内视图或独立窗口。
        void handleDetailChanged(const QString& detailText);
        void handleFieldDocumentChanged();

        // toggleEmbeddedDetail：为当前源行显示或移除统一只读报告详情。
        void toggleEmbeddedDetail(const QPersistentModelIndex& sourceIndex);

        // insertTableEmbeddedDetail / insertTreeEmbeddedDetail：
        // 只扩展源行的视图高度并覆盖只读文本框，不向业务模型插入任何行或节点。
        void insertTableEmbeddedDetail(const QPersistentModelIndex& sourceIndex, const QString& detailText);
        void insertTreeEmbeddedDetail(const QPersistentModelIndex& sourceIndex, const QString& detailText);

        // installEmbeddedRowDelegate / restoreEmbeddedRowDelegate：
        // Embedded模式按需绘制指示器；退出模式/模型生命周期时恢复原delegate。
        void installEmbeddedRowDelegate();
        void restoreEmbeddedRowDelegate();

        // embeddedOriginalRowHeight：按当前绘制索引返回展开前行高，非展开行返回 -1。
        int embeddedOriginalRowHeight(const QModelIndex& modelIndex) const;

        // removeEmbeddedEntry：移除指定源行的行内详情；返回 true 表示已找到并移除。
        bool removeEmbeddedEntry(const QPersistentModelIndex& sourceIndex);

        // 指示器只由delegate绘制，业务模型DecorationRole始终保持原值。
        void updateEmbeddedEditorGeometries();
        void flushEmbeddedEditorGeometries();
        QList<QPersistentModelIndex> visibleEmbeddedRows() const;
        bool realizeEmbeddedEntry(const std::shared_ptr<EmbeddedEntry>& entry);
        void releaseEmbeddedEditor(const std::shared_ptr<EmbeddedEntry>& entry);
        void trimEmbeddedEditorPool();
        void restoreEmbeddedEntryLayout(const EmbeddedEntry& entry);
        void refreshEmbeddedIndicators();
        void scheduleEmbeddedIndicatorRefresh();
        void setSourceExpandedIndicator(const QPersistentModelIndex& sourceIndex, bool expanded);

        // showFloatingWindow / destroyFloatingWindow：管理当前页面唯一的非模态详情窗口。
        void showFloatingWindow();
        void destroyFloatingWindow();

        QPointer<QAbstractItemView> m_tableView;       // m_tableView：页面原始表格或树。
        QPointer<CodeEditorWidget> m_detailEditor;     // m_detailEditor：页面原始详情编辑器。
        QPointer<StructuredFieldView> m_structuredView;
        QPointer<QWidget> m_ownerWidget;               // m_ownerWidget：生命周期宿主。
        QPointer<QSplitter> m_splitter;                // m_splitter：统一承载表格和原详情区。
        QPointer<QWidget> m_tablePane;                 // m_tablePane：分隔器中承载业务表格的完整面板。
        QPointer<QWidget> m_detailPane;                // m_detailPane：分隔器中的完整详情面板。
        QPointer<QSplitter> m_requestedSplitter;       // 显式布局构造期间的分隔器。
        QPointer<QWidget> m_requestedMainPane;         // 显式主面板，禁止退回祖先推断。
        QPointer<QWidget> m_requestedDetailPane;       // 显式详情槽，禁止接管整个页面。
        QPointer<QAbstractItemModel> m_observedModel;  // 当前 signal 所属模型。
        QList<QMetaObject::Connection> m_viewConnections; // 点击、滚动等视图连接句柄。
        QList<QMetaObject::Connection> m_modelConnections; // 换模型时明确断开的连接句柄。
        QMetaObject::Connection m_editorConnection;    // 原详情文本镜像连接。
        QMetaObject::Connection m_toggleConnection;    // 箭头连接，不用动态属性去重。
        QPointer<QWidget> m_toggleBar;                  // m_toggleBar：占满页面宽度的箭头承载条，避免固定宽按钮压窄分隔器。
        QPointer<QToolButton> m_toggleButton;           // m_toggleButton：下方折叠方案的箭头按钮。
        QPointer<QDialog> m_floatingWindow;             // m_floatingWindow：当前页面唯一详情窗口。
        QPointer<StructuredFieldView> m_floatingFields;
        QPointer<CodeEditorWidget> m_floatingEditor;    // m_floatingEditor：独立窗口中的只读镜像编辑器。
        QPointer<QAbstractItemDelegate> m_embeddedSourceDelegate; // m_embeddedSourceDelegate：行内展开前页面正在使用的 delegate。
        QPointer<EmbeddedRowDelegate> m_embeddedRowDelegate; // m_embeddedRowDelegate：限制展开行源单元格绘制区域的包装 delegate。
        struct EmbeddedDelegateBinding
        {
            QPointer<QAbstractItemDelegate> source;
            QPointer<EmbeddedRowDelegate> wrapper;
        };
        QHash<int, EmbeddedDelegateBinding> m_embeddedColumnDelegates;
        QHash<QPersistentModelIndex, std::shared_ptr<EmbeddedEntry>> m_embeddedEntries;         // m_embeddedEntries：当前已展开的多行详情。
        QSet<QPersistentModelIndex> m_activeEmbeddedRows;
        QList<QPointer<CodeEditorWidget>> m_textEditorPool;
        QList<QPointer<StructuredFieldView>> m_fieldEditorPool;
        bool m_embeddedGeometryScheduled = false;
        quint64 m_embeddedRevision = 0;
        bool m_embeddedTreeUniformRowsCaptured = false;
        bool m_embeddedTreeUniformRows = false;
        QList<EmbeddedEntry> m_layoutRestorations;       // 排序后再按重映射索引还原逻辑行高。
        ks::settings::DetailDisplayScheme m_scheme =
            ks::settings::DetailDisplayScheme::BottomCollapsed;
        ks::settings::DetailDisplayScheme m_requestedScheme =
            ks::settings::DetailDisplayScheme::BottomCollapsed; // 保留全局请求，能力回退不改设置。
        bool m_preparingHostUi = false;                 // Coalesce synchronous layout/show reentry.
        bool m_constructing = true;                     // 构造期间只排队，避免 Show 回调销毁半构造宿主。
        int m_bottomDetailWeight = 250;
        bool m_bottomExpanded = false;                  // m_bottomExpanded：下方详情是否展开。
        bool m_bottomExpandOnRowClick = true;           // m_bottomExpandOnRowClick：下方折叠方案中用户单击行是否自动展开详情。
        bool m_detailsEnabled = true;
        bool m_explicitBinding = false;                 // 是否启用页面显式布局契约。
        quint64 m_bindingGeneration = 0;                // 取消换布局/模型前 queued 点击。
        quint64 m_hostUiInitializationGeneration = 0;    // Invalidate a consumed queued initialization.
        bool m_hostUiInitializationScheduled = false;   // m_hostUiInitializationScheduled：页面构造结束后的延迟初始化是否已排队。
        bool m_indicatorRefreshScheduled = false;       // 合并当前可见视口的指示器刷新。
        bool m_embeddedIndicatorsDirty = true;          // 隐藏视图只记录脏状态，Show首帧前安装delegate。
        QString m_adaptivePageKey;                      // 自适应右侧面板的持久化页面键；为空表示页面未启用。
        QPointer<QObject> m_adaptiveObserver;           // 观察页面/顶层窗口/屏幕并持有右侧面板的子对象（Adaptive.cpp）。
        QPointer<QObject> m_bottomMotion;               // 下方详情动画状态子对象（Motion.cpp）。
        bool m_sideActive = false;                      // 右侧面板当前是否承载详情；切换不推进 m_bindingGeneration。
        bool m_sidePanelClosed = false;                 // 用户已关闭右侧面板（持久化），之后保持下方折叠。
        bool m_sidePanelCollapsed = false;              // 用户已把右侧面板收起为把手（持久化）。
    };
}
