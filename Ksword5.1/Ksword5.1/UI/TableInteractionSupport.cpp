#include "TableInteractionSupport.h"
#include "TableCompleteExport.h"
#include "PageNavigationCatalog.h"
#include "./ToolbarMetrics.h"
#include "./FlatButtonTheme.h"

#include "../Internationalization/LanguageManager.h"
#include "../theme.h"
#include "TableFreezeSupport.h"
#include "TableHeaderSortingSupport.h"
#include "TableSnapshotCompare.h"
#include "CompleteExportCapture.h"
#include "AsyncOperation.h"
#include "TableSearchSupport.h"
#include "VisibleTableWidget.h"
#include "ResultTableHost.h"
#include "UiCommitCoordinator.h"
#include "TablePresentation.h"
// TableActionProgress：操作条内唯一进度行（快照、冻结、比对与完整复制/导出共用）。
#include "TableActionProgress.h"
#include "InlineProgressStrip.h"

#include <QAbstractItemModel>
#include <QAbstractItemView>
#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QContextMenuEvent>
#include <QDateTime>
#include <QEvent>
#include <QDynamicPropertyChangeEvent>
#include <QFileDialog>
#include <QFileInfo>
#include <QFrame>
#include <QHash>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QTreeView>
#include <QIcon>
#include <QItemSelectionModel>
#include <QKeyEvent>
#include <QKeySequence>
#include <QLabel>
#include <QComboBox>
#include <QMenu>
#include <QMessageBox>
#include <QMetaObject>
#include <QPalette>
#include <QPersistentModelIndex>
#include <QPointer>
#include <QPushButton>
#include <QSaveFile>
#include <QScrollArea>
#include <QScrollBar>
#include <QSignalBlocker>
#include <QSizePolicy>
#include <QSpinBox>
#include <QStringConverter>
#include <QTableView>
#include <QTextStream>
#include <QTimer>
#include <QToolButton>
#include <QVariant>
#include <QVector>
#include <QWheelEvent>
#include <QWidget>
#include <QWidgetAction>

#include <algorithm>
#include <memory>
#include <utility>

namespace
{
    using ks::ui::TableComparisonModel;
    using ks::ui::TableComparisonResult;
    using ks::ui::TableFrozenPaneController;
    using ks::ui::TablePausedSnapshotModel;
    using ks::ui::TableSnapshot;
    using ks::ui::TableSnapshotCaptureLimits;
    using ks::ui::TableSnapshotColumn;
    using ks::ui::TableSnapshotCompareEngine;
    using ks::ui::TableSnapshotComparisonLimits;
    using ks::ui::TableSnapshotRetentionLimits;
    using ks::ui::TableSnapshotRetentionResult;
    using ks::ui::TableActionBarMode;

    constexpr char kInstalledProperty[] = "KSWORD_TABLE_INTERACTION_SUPPORT_INSTALLED";
    constexpr char kActionBarProperty[] = "KSWORD_TABLE_INTERACTION_ACTION_BAR";
    constexpr char kInitialConfigurationProperty[] = "ksword_table_interaction_initial_configuration_done";
    constexpr char kInitialPaintWaitingProperty[] = "ksword_table_interaction_initial_paint_waiting";
    constexpr char kInitialPaintReleasedProperty[] = "ksword_table_interaction_initial_paint_released";

    QEvent::Type initialTablePaintReadyEventType()
    {
        static const auto type = static_cast<QEvent::Type>(QEvent::registerEventType());
        return type;
    }
    constexpr char kStandardContextMenuProperty[] = "KSWORD_TABLE_INTERACTION_STANDARD_CONTEXT_MENU";
    constexpr char kComparisonActiveProperty[] = "KSWORD_TABLE_INTERACTION_COMPARISON_ACTIVE";
    constexpr char kSearchTargetPrefixProperty[] = "ksword_compact_search_target_prefix";
    constexpr char kCopyAllSource[] = "复制全表";
    constexpr char kExportSource[] = "导出";
    constexpr char kCopyAllTargetSuffix[] = "_copy_all";
    constexpr char kExportTargetSuffix[] = "_export";
    constexpr int kActionBarHeight = 32;
    constexpr quint64 kBytesPerMiB = 1024ULL * 1024ULL;
    constexpr TableSnapshotCaptureLimits kSnapshotCaptureLimits{};
    constexpr TableSnapshotComparisonLimits kSnapshotComparisonLimits{};
    constexpr TableSnapshotRetentionLimits kSnapshotRetentionLimits{};

    // 菜单来源仍由表格过滤器识别，状态和异步提交队列统一交给协调器。
    void beginItemViewContextMenu(QAbstractItemView* itemView)
    {
        if (auto* const coordinator = ks::ui::UiCommitCoordinator::forApplication())
        {
            coordinator->beginContextMenu(itemView);
        }
    }

    void endItemViewContextMenu(QAbstractItemView* itemView)
    {
        if (auto* const coordinator = ks::ui::UiCommitCoordinator::forApplication())
        {
            coordinator->endContextMenu(itemView);
        }
    }

    QString localizedSourceText(const char* sourceText)
    {
        return ks::i18n::sourceText(QString::fromUtf8(sourceText));
    }

    QTableView* tableForEventObject(QObject* watchedObject)
    {
        if (QTableView* tableView = qobject_cast<QTableView*>(watchedObject))
        {
            return tableView;
        }

        QTableView* tableView = qobject_cast<QTableView*>(watchedObject != nullptr
            ? watchedObject->parent()
            : nullptr);
        if (tableView != nullptr && watchedObject == tableView->viewport())
        {
            return tableView;
        }
        return nullptr;
    }

    // itemViewForEventObject 作用：
    // - 把 QTableView/QTreeView 本体、viewport 或其 QHeaderView 统一还原为业务视图；
    // - 仅用于菜单生命周期屏障，不改变全局表格操作栏的适用范围。
    QAbstractItemView* itemViewForEventObject(QObject* watchedObject)
    {
        QHeaderView* headerView = qobject_cast<QHeaderView*>(watchedObject);
        if (headerView == nullptr)
        {
            QHeaderView* parentHeader = qobject_cast<QHeaderView*>(
                watchedObject != nullptr ? watchedObject->parent() : nullptr);
            if (parentHeader != nullptr && watchedObject == parentHeader->viewport())
            {
                headerView = parentHeader;
            }
        }
        if (headerView != nullptr)
        {
            if (QAbstractItemView* parentItemView =
                    qobject_cast<QAbstractItemView*>(headerView->parent()))
            {
                return parentItemView;
            }
        }

        if (QAbstractItemView* itemView = qobject_cast<QAbstractItemView*>(watchedObject))
        {
            return itemView;
        }

        QAbstractItemView* itemView = qobject_cast<QAbstractItemView*>(
            watchedObject != nullptr ? watchedObject->parent() : nullptr);
        if (itemView != nullptr && watchedObject == itemView->viewport())
        {
            return itemView;
        }
        return nullptr;
    }

    /*
     * 复制、导出、快照比对都只取"可见"行列，而冻结是靠 setRowHidden/setColumnHidden
     * 实现的，与筛选共用同一个状态位。若不区分，用户特意钉住的行列反而会从导出的
     * 取证数据里消失，且没有任何提示。这里只把真正被筛掉的算作不可见。
     */
    bool isRowHiddenByFilter(const QTableView* tableView, const int row)
    {
        if (tableView == nullptr)
        {
            return false;
        }
        return ks::ui::IsTableRowExcludedByFilter(tableView, row);
    }

    bool isColumnHiddenByFilter(const QTableView* tableView, const int column)
    {
        if (tableView == nullptr)
        {
            return false;
        }
        return tableView->isColumnHidden(column) && !ks::ui::isColumnHiddenByFreeze(tableView, column);
    }

    QVector<int> selectedVisibleRows(QTableView* tableView, const bool includeCurrentFallback)
    {
        QVector<int> rowList;
        if (tableView == nullptr || tableView->model() == nullptr || tableView->selectionModel() == nullptr)
        {
            return rowList;
        }

        // This helper belongs only to the explicit freeze-selected action.
        // Copy/export and menu eligibility never materialize a selected cell list.
        QVector<std::pair<int, int>> intervals;
        const auto ranges = tableView->selectionModel()->selection();
        for (const auto& range : ranges)
            if (range.isValid() && range.parent() == tableView->rootIndex())
                intervals.push_back({range.top(), range.bottom()});
        std::sort(intervals.begin(), intervals.end());
        int emittedThrough = -1;
        for (const auto& interval : intervals)
        {
            // Merge row ranges before visiting rows. Disjoint column ranges can
            // select the same rows many times without multiplying row work.
            const int first = std::max(interval.first, emittedThrough + 1);
            for (int row = first; row <= interval.second; ++row)
                if (!isRowHiddenByFilter(tableView, row)) rowList.push_back(row);
            emittedThrough = std::max(emittedThrough, interval.second);
        }

        if (rowList.isEmpty() && includeCurrentFallback)
        {
            const QModelIndex currentIndex = tableView->currentIndex();
            if (currentIndex.isValid() && !isRowHiddenByFilter(tableView, currentIndex.row()))
            {
                rowList.push_back(currentIndex.row());
            }
        }
        return rowList;
    }

    void copySelectedRowsToClipboard(QTableView* tableView)
    { ks::ui::CopyCompleteTableRows(tableView, ks::ui::CompleteTableScope::Selected); }

    void copyVisibleRowsToClipboard(QTableView* tableView)
    { ks::ui::CopyCompleteTableRows(tableView, ks::ui::CompleteTableScope::All); }

    void copySelectedTreeRowsToClipboard(QTreeView* treeView)
    { ks::ui::CopyCompleteTreeRows(treeView); }

    void exportTableToTsv(QTableView* tableView)
    { ks::ui::ExportCompleteTableRows(tableView, ks::ui::CompleteTableScope::All, QStringLiteral("table_export_")); }

    void exportSelectedRowsToTsv(QTableView* tableView)
    { ks::ui::ExportCompleteTableRows(tableView, ks::ui::CompleteTableScope::Selected, QStringLiteral("table_selected_export_")); }

    // ComparisonTableView 同时用于比对视图和冻结视图。它继承表格外框宿主，
    // 因此冻结视图期间同样能像实时表一样预留冻结窗格所需的视口空间。
    class ComparisonTableView final
        : public ks::ui::visible_table_detail::TableChromeHostView<QTableView>
    {
    public:
        // 内部视图只提供结果和冻结空间，复制/导出/返回统一交给源表操作条。
        explicit ComparisonTableView(QWidget* parent)
            : TableChromeHostView<QTableView>(parent)
        {
            setProperty(ks::ui::InheritedTableActionBarProperty, true);
            ks::ui::SetTableActionBarMode(this, TableActionBarMode::None);
        }

    protected:
        void wheelEvent(QWheelEvent* eventObject) override
        {
            if (eventObject == nullptr)
            {
                return;
            }

            const QPoint pixelDeltaPoint = eventObject->pixelDelta();
            const QPoint angleDeltaPoint = eventObject->angleDelta();
            const bool horizontal = eventObject->modifiers().testFlag(Qt::ShiftModifier) ||
                std::abs(pixelDeltaPoint.x()) > std::abs(pixelDeltaPoint.y()) ||
                std::abs(angleDeltaPoint.x()) > std::abs(angleDeltaPoint.y());
            QScrollBar* scrollBar = horizontal ? horizontalScrollBar() : verticalScrollBar();
            if (scrollBar == nullptr || scrollBar->minimum() == scrollBar->maximum())
            {
                QTableView::wheelEvent(eventObject);
                return;
            }

            const int pixelDelta = horizontal
                ? (pixelDeltaPoint.x() != 0 ? pixelDeltaPoint.x() : pixelDeltaPoint.y())
                : (pixelDeltaPoint.y() != 0 ? pixelDeltaPoint.y() : pixelDeltaPoint.x());
            if (pixelDelta != 0)
            {
                scrollBar->setValue(std::clamp(
                    scrollBar->value() - pixelDelta,
                    scrollBar->minimum(),
                    scrollBar->maximum()));
                eventObject->accept();
                return;
            }

            const int angleDelta = horizontal
                ? (angleDeltaPoint.x() != 0 ? angleDeltaPoint.x() : angleDeltaPoint.y())
                : (angleDeltaPoint.y() != 0 ? angleDeltaPoint.y() : angleDeltaPoint.x());
            if (angleDelta == 0)
            {
                QTableView::wheelEvent(eventObject);
                return;
            }

            const int wheelSteps = angleDelta / 120 != 0
                ? angleDelta / 120
                : (angleDelta > 0 ? 1 : -1);
            const int distance = std::max(24, scrollBar->singleStep() * 3);
            scrollBar->setValue(std::clamp(
                scrollBar->value() - wheelSteps * distance,
                scrollBar->minimum(),
                scrollBar->maximum()));
            eventObject->accept();
        }

    };

    class TableActionBar final : public QFrame
    {
    public:
        explicit TableActionBar(QTableView* tableView, const TableActionBarMode mode)
            : QFrame(tableView)
            , m_table(tableView)
            , m_mode(mode)
        {
            setObjectName(QString::fromLatin1(kActionBarProperty));
            setFrameShape(QFrame::NoFrame);
            setFixedHeight(kActionBarHeight);
            setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);

            // 表格操作条会同时出现在 Dock 与普通 QDialog 中，不能继续继承宿主的
            // QPushButton/QToolButton 几何样式。普通弹窗主题会为按钮增加较大的
            // padding 和粗体，曾导致插件管理页的同一套操作按钮明显大于进程页，
            // 甚至挤压 32px 高的操作条。这里用 palette 角色建立自包含的紧凑基线，
            // 保证换肤仍然生效，同时让所有 TableActionBarHost 的外观完全一致。
            setStyleSheet(QStringLiteral(
                "QFrame#KSWORD_TABLE_INTERACTION_ACTION_BAR{"
                "  background-color:palette(base);"
                "  border:none;"
                "}"
                "QWidget[ksword_main_surface_hierarchy=\"false\"] QFrame#KSWORD_TABLE_INTERACTION_ACTION_BAR{"
                "  background-color:transparent;"
                "}"
                "QFrame#KSWORD_TABLE_INTERACTION_ACTION_BAR QToolButton{"
                "  min-height:20px;"
                "  padding:2px 7px;"
                "  border-radius:3px;"
                "  font-weight:400;"
                "}"
                "QFrame#KSWORD_TABLE_INTERACTION_ACTION_BAR QScrollArea,"
                "QFrame#KSWORD_TABLE_INTERACTION_ACTION_BAR QScrollArea::viewport{"
                "  background-color:transparent !important;"
                "  border:none !important;"
                "}"
                "QFrame#KSWORD_TABLE_INTERACTION_ACTION_BAR QCheckBox{"
                "  background-color:transparent !important;"
                "  font-weight:400;"
                "}") + ks::ui::BuildFlatButtonStyle(
                    ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid));

            auto* layout = new QHBoxLayout(this);
            layout->setContentsMargins(4, 2, 4, 2);
            layout->setSpacing(4);

            m_copyAllButton = createButton(kCopyAllSource, QStringLiteral(":/Icon/log_copy.svg"));
            m_exportButton = createButton(kExportSource, QStringLiteral(":/Icon/log_export.svg"));
            setSearchTargetPrefix(tableView->property(kSearchTargetPrefixProperty).toString());
            m_freezePaneButton = createButton("冻结");
            m_freezePaneButton->setObjectName(QStringLiteral("ksword_table_freeze_button"));
            m_freezePaneButton->setMinimumSize(68, 28);
            m_freezePaneButton->setToolTip(localizedSourceText(
                "冻结选中的行或列：行会钉在列标题正下方，列会固定在行表头右侧；支持一次冻结多选行"));
            m_pauseRefreshButton = createButton("冻结视图");
            m_pauseRefreshButton->setCheckable(true);
            layout->addWidget(m_copyAllButton);
            layout->addWidget(m_exportButton);
            layout->addWidget(m_freezePaneButton);
            layout->addWidget(m_pauseRefreshButton);

            m_frozenPaneController = new TableFrozenPaneController(this);
            m_frozenPaneController->setTargetTable(m_table.data());

            m_freezePaneMenu = new QMenu(m_freezePaneButton);
            m_freezePaneMenu->setStyleSheet(KswordTheme::ContextMenuStyle());
            m_freezePaneButton->setMenu(m_freezePaneMenu);
            m_freezePaneButton->setPopupMode(QToolButton::InstantPopup);

            m_snapshotScrollArea = new QScrollArea(this);
            m_snapshotScrollArea->setFrameShape(QFrame::NoFrame);
            m_snapshotScrollArea->setWidgetResizable(false);
            m_snapshotScrollArea->setHorizontalScrollBarPolicy(Qt::ScrollBarAsNeeded);
            m_snapshotScrollArea->setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
            m_snapshotScrollArea->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
            m_snapshotScrollArea->setMinimumWidth(96);
            m_snapshotScrollArea->setFixedHeight(kActionBarHeight - 4);
            m_snapshotContent = new QWidget(m_snapshotScrollArea);
            m_snapshotLayout = new QHBoxLayout(m_snapshotContent);
            m_snapshotLayout->setContentsMargins(0, 0, 0, 0);
            m_snapshotLayout->setSpacing(2);
            m_snapshotScrollArea->setWidget(m_snapshotContent);
            layout->addWidget(m_snapshotScrollArea, 1);
            connect(m_snapshotScrollArea->horizontalScrollBar(), &QScrollBar::rangeChanged,
                this, [this]() { scheduleSnapshotLayout(); });

            m_addSnapshotButton = createButton("增加快照");
            m_cleanupButton = createButton("清理");
            m_doneCleanupButton = createButton("完成");
            m_deleteSelectedButton = createButton("清理选中");
            m_clearAllButton = createButton("清除全部");
            layout->addWidget(m_addSnapshotButton);
            layout->addWidget(m_cleanupButton);
            layout->addWidget(m_doneCleanupButton);
            layout->addWidget(m_deleteSelectedButton);
            layout->addWidget(m_clearAllButton);

            m_differenceOnlyCheckBox = new QCheckBox(localizedSourceText("只显示差异项"), this);
            m_differenceOnlyCheckBox->setChecked(true);
            m_ignoreColumnsButton = createButton("忽略列");
            layout->addWidget(m_differenceOnlyCheckBox);
            layout->addWidget(m_ignoreColumnsButton);

            m_currentViewButton = createButton("当前视图");
            m_currentViewButton->setCheckable(true);
            m_compareViewButton = createButton("比对视图");
            m_compareViewButton->setCheckable(true);
            layout->addWidget(m_currentViewButton);
            layout->addWidget(m_compareViewButton);

            // 窄分栏只保留常用操作，其余动作进菜单；不能把所有按钮压成无意义省略号。
            m_moreButton = createButton("更多");
            m_moreButton->setObjectName(QStringLiteral("ksword_table_more_actions"));
            m_moreButton->setToolTip(localizedSourceText("表格操作"));
            m_moreMenu = new QMenu(m_moreButton);
            m_moreMenu->setStyleSheet(KswordTheme::ContextMenuStyle());
            m_moreButton->setMenu(m_moreMenu);
            m_moreButton->setPopupMode(QToolButton::InstantPopup);
            layout->addWidget(m_moreButton);
            m_moreButton->hide();
            // 进度行插在“更多”之前：快照、冻结、比对与完整复制/导出共用这一条，首次使用时才创建。
            // 显隐事件交给本操作条，窄表格仍按原规则收纳次要按钮。
            m_progress = std::make_unique<ks::ui::TableActionProgress>(this, layout, m_moreButton, this);
            // 此处是已经明确选择显示的表格操作条；尺寸与页面工具行使用同一规则。
            ks::ui::NormalizeToolbarRow(layout);
            connect(m_moreMenu, &QMenu::aboutToShow, this, [this]()
            {
                populateMoreMenu();
            });

            connect(m_copyAllButton, &QToolButton::clicked, this, [this]()
                {
                    if (!ks::ui::IsTablePresentationPreparing(m_table.data()))
                        copyVisibleRowsToClipboard(activeTableView());
                });
            connect(m_exportButton, &QToolButton::clicked, this, [this]()
                {
                    if (!ks::ui::IsTablePresentationPreparing(m_table.data()))
                        exportTableToTsv(activeTableView());
                });
            connect(m_freezePaneMenu, &QMenu::aboutToShow, this, [this]()
                {
                    const QPointer<TableActionBar> alive(this);
                    ensureFreezeMenuContents();
                    if (!alive) return;
                    // ContextMenuStyle includes sampled theme colors. Refresh before
                    // native Show begins, never from a Show/Resize event filter.
                    const QString menuStyle = KswordTheme::ContextMenuStyle();
                    if (m_freezePaneMenu->styleSheet() != menuStyle) m_freezePaneMenu->setStyleSheet(menuStyle);
                    if (!alive) return;
                    if (!m_freezeMenuBarrierActive)
                    {
                        m_freezeMenuBarrierActive = true;
                        m_freezeMenuSource = m_table;
                        beginItemViewContextMenu(m_freezeMenuSource.data());
                        if (!alive) return;
                    }
                    updateFreezePaneMenu();
                });
            connect(m_freezePaneMenu, &QMenu::aboutToHide, this, [this]()
                {
                    closeFreezeMenuBarrier();
                });
            connect(m_pauseRefreshButton, &QToolButton::toggled, this, [this](const bool checked)
                {
                    setRefreshPaused(checked);
                });
            connect(m_addSnapshotButton, &QToolButton::clicked, this, [this]()
                {
                    addSnapshot();
                });
            connect(m_cleanupButton, &QToolButton::clicked, this, [this]()
                {
                    enterCleanupMode();
                });
            connect(m_doneCleanupButton, &QToolButton::clicked, this, [this]()
                {
                    leaveCleanupMode();
                });
            connect(m_deleteSelectedButton, &QToolButton::clicked, this, [this]()
                {
                    deleteSelectedSnapshots();
                });
            connect(m_clearAllButton, &QToolButton::clicked, this, [this]()
                {
                    clearAllSnapshots();
                });
            connect(m_differenceOnlyCheckBox, &QCheckBox::toggled, this, [this](const bool checked)
                {
                    if (!m_comparisonModel.isNull())
                    {
                        m_comparisonModel->setShowDifferencesOnly(checked);
                        // 差异为空时不能复制，切回全部结果后须恢复源条动作的真实可用性。
                        updateControls();
                    }
                });
            connect(m_ignoreColumnsButton, &QToolButton::clicked, this, [this]()
                {
                    showIgnoredColumnsMenu();
                });
            connect(m_currentViewButton, &QToolButton::clicked, this, [this]()
                {
                    showCurrentView();
                });
            connect(m_compareViewButton, &QToolButton::clicked, this, [this]()
                {
                    showComparisonView();
                });

            m_table->installEventFilter(this);
            if (m_table->viewport()) m_table->viewport()->installEventFilter(this);
            rebuildSnapshotControls();
            updateControls();
        }

        ~TableActionBar() override
        {
            m_snapshotClosing = true;
            if (m_snapshotCapture) m_snapshotCapture->close();
            if (m_snapshotOperation) m_snapshotOperation->close();
            releaseSnapshotCaptureLease();
            closeFreezeMenuBarrier();
        }

    protected:
        bool eventFilter(QObject* source, QEvent* event) override
        {
            if (event && event->type() == QEvent::KeyPress
                && static_cast<QKeyEvent*>(event)->key() == Qt::Key_Escape
                && (m_snapshotCaptureInProgress || m_pauseCaptureInProgress || m_comparisonInProgress))
            {
                cancelSnapshotWork();
                return true;
            }
            // 进度行显示或隐藏后重新分配可见动作：它会占用操作条宽度，窄表格需重新收纳次要按钮。
            if (m_progress && source == m_progress->strip() && event != nullptr
                && (event->type() == QEvent::Show || event->type() == QEvent::Hide))
            {
                applyModeVisibility();
                return QFrame::eventFilter(source, event);
            }
            // 完整复制/导出控制器经视图属性发布进度：只同步进度行，不触发冻结按钮刷新。
            if (m_progress && (source == m_table || source == activeTableView()) && event != nullptr
                && event->type() == QEvent::DynamicPropertyChange
                && static_cast<QDynamicPropertyChangeEvent*>(event)->propertyName() == ks::ui::CompleteExportProgressProperty)
            {
                m_progress->syncExport(qobject_cast<QAbstractItemView*>(source));
                return QFrame::eventFilter(source, event);
            }
            // Frozen sections are already published by the controller after model
            // resets/inserts/removes. Observe that state without polling or repolishing.
            if ((source == m_table || source == activeTableView()) && event != nullptr && event->type() == QEvent::DynamicPropertyChange)
            {
                if (static_cast<QDynamicPropertyChangeEvent*>(event)->propertyName()
                    == ks::ui::TableRowFilterRevisionProperty
                    || static_cast<QDynamicPropertyChangeEvent*>(event)->propertyName() == ks::ui::CompleteExportBusyProperty
                    || static_cast<QDynamicPropertyChangeEvent*>(event)->propertyName() == ks::ui::CompleteExportPreparingProperty
                    || static_cast<QDynamicPropertyChangeEvent*>(event)->propertyName() == ks::ui::TablePresentationPreparingProperty) updateControls();
                else updateFreezeButton();
            }
            return QFrame::eventFilter(source, event);
        }

        void changeEvent(QEvent* eventObject) override
        {
            QFrame::changeEvent(eventObject);
            if (eventObject != nullptr && m_snapshotScrollArea != nullptr
                && (eventObject->type() == QEvent::FontChange || eventObject->type() == QEvent::StyleChange))
                scheduleSnapshotLayout();
            if (eventObject == nullptr || eventObject->type() != QEvent::LanguageChange)
            {
                return;
            }

            m_copyAllButton->setText(localizedSourceText(kCopyAllSource));
            m_exportButton->setText(localizedSourceText(kExportSource));
            if (m_freezeRowsSpin != nullptr)
            {
                m_freezeRowsLabel->setText(localizedSourceText("前面的行"));
                m_freezeColumnsLabel->setText(localizedSourceText("前面的列"));
                m_applyFreezeCountsButton->setText(localizedSourceText("应用冻结"));
                for (QSpinBox* spin : {m_freezeRowsSpin, m_freezeColumnsSpin})
                    spin->setToolTip(localizedSourceText("数量按照当前可见顺序；冻结区域最多占用视口的一半。"));
            }
            m_freezePaneButton->setToolTip(localizedSourceText(
                "冻结选中的行或列：行会钉在列标题正下方，列会固定在行表头右侧；支持一次冻结多选行"));
            if (m_unfreezeAllAction != nullptr)
            {
                m_freezeCurrentRowAction->setText(localizedSourceText("冻结选中行"));
                m_freezeCurrentColumnAction->setText(localizedSourceText("冻结选中列"));
                m_freezeCurrentCellAction->setText(localizedSourceText("冻结选中行列"));
                m_unfreezeRowsAction->setText(localizedSourceText("取消冻结行"));
                m_unfreezeColumnsAction->setText(localizedSourceText("取消冻结列"));
                m_unfreezeAllAction->setText(localizedSourceText("取消全部冻结"));
            }
            m_cleanupButton->setText(localizedSourceText("清理"));
            m_doneCleanupButton->setText(localizedSourceText("完成"));
            m_deleteSelectedButton->setText(localizedSourceText("清理选中"));
            m_clearAllButton->setText(localizedSourceText("清除全部"));
            m_differenceOnlyCheckBox->setText(localizedSourceText("只显示差异项"));
            m_ignoreColumnsButton->setText(localizedSourceText("忽略列"));
            m_currentViewButton->setText(localizedSourceText("当前视图"));
            m_compareViewButton->setText(localizedSourceText("比对视图"));
            m_moreButton->setText(localizedSourceText("更多"));
            m_moreButton->setToolTip(localizedSourceText("表格操作"));
            updateControls();
        }

    public:
        void setSearchTargetPrefix(const QString& prefix)
        {
            if (prefix.isEmpty()) return;
            m_copyAllButton->setObjectName(prefix + QLatin1String(kCopyAllTargetSuffix));
            m_exportButton->setObjectName(prefix + QLatin1String(kExportTargetSuffix));
        }

        void setMode(const TableActionBarMode mode)
        {
            if (m_mode == mode)
            {
                applyModeVisibility();
                return;
            }

            m_mode = mode;
            updateControls();
            updatePosition();
        }

        void updatePosition()
        {
            if (m_table.isNull())
            {
                return;
            }

            updateSnapshotContentSize();
            const bool actionBarVisible = m_mode != TableActionBarMode::None;
            auto* host = ks::ui::TableActionBarHostFor(m_table.data());
            if (host != nullptr) host->setTopActionBarHeight(actionBarVisible ? height() : 0);
            // 冻结窗格会改变视口边距，操作条位置依赖那个结果，所以必须先刷新冻结窗格。
            if (m_frozenPaneController != nullptr)
            {
                m_frozenPaneController->refreshGeometry();
            }
            if (host != nullptr)
            {
                setVisible(actionBarVisible);
                if (actionBarVisible)
                {
                    setGeometry(host->topActionBarGeometry());
                    raise();
                }
            }
            hideSourceViewportWidgets();
            updateComparisonOverlayGeometry();
        }

    protected:
        // 表格或分栏宽度改变时重新分配可见动作，不改变业务可用性。
        void resizeEvent(QResizeEvent* event) override
        {
            QFrame::resizeEvent(event);
            if (m_moreButton != nullptr)
            {
                applyModeVisibility();
            }
        }

    private:
        QToolButton* createButton(const char* text, const QString& iconPath = QString())
        {
            auto* button = new QToolButton(this);
            button->setText(localizedSourceText(text));
            button->setAutoRaise(true);
            button->setSizePolicy(QSizePolicy::Minimum, QSizePolicy::Fixed);
            button->setToolButtonStyle(Qt::ToolButtonTextOnly);
            if (!iconPath.isEmpty())
            {
                button->setIcon(QIcon(iconPath));
            }
            ks::ui::NormalizeToolbarControl(button);
            return button;
        }

        QToolButton* createSnapshotButton(const TableSnapshot& snapshot, const bool checked)
        {
            auto* button = new QToolButton(m_snapshotContent);
            button->setText(snapshot.label + (snapshot.isTruncated() ? QStringLiteral("*") : QString()));
            button->setCheckable(true);
            button->setChecked(checked);
            button->setAutoRaise(false);
            button->setMinimumWidth(28);
            QString tooltip = localizedSourceText("快照 %1：保留 %2 行，估算 %3 MiB。")
                .arg(snapshot.label)
                .arg(snapshot.rows.size())
                .arg(QString::number(
                    static_cast<double>(snapshot.estimatedBytes) / kBytesPerMiB,
                    'f',
                    2));
            if (snapshot.isTruncated())
            {
                tooltip += QLatin1Char('\n')
                    + localizedSourceText("该快照仅覆盖源表前 %1 个扫描行；保留部分仍可用于比较，未覆盖行不会参与结果。")
                        .arg(snapshot.visitedSourceRows);
            }
            button->setToolTip(tooltip);
            // 快照仍通过 checked 标识当前帧；保留紧凑工具条几何，去掉单独线框。
            button->setStyleSheet(ks::ui::BuildFlatButtonStyle(
                ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid)
                + QStringLiteral("QToolButton{padding:2px 7px;border-radius:3px;}"));
            return button;
        }

        QTableView* activeTableView() const
        {
            if (!m_comparisonOverlay.isNull())
            {
                return m_comparisonOverlay.data();
            }
            return m_pauseOverlay.isNull() ? m_table.data() : m_pauseOverlay.data();
        }

        void ensureFreezeMenuContents()
        {
            if (m_unfreezeAllAction != nullptr) return;
            auto* freezeCountsWidget = new QWidget(m_freezePaneMenu);
            auto* freezeCountsLayout = new QGridLayout(freezeCountsWidget);
            freezeCountsLayout->setContentsMargins(10, 8, 10, 8);
            freezeCountsLayout->setHorizontalSpacing(10);
            freezeCountsLayout->setVerticalSpacing(6);
            m_freezeRowsLabel = new QLabel(localizedSourceText("前面的行"), freezeCountsWidget);
            m_freezeColumnsLabel = new QLabel(localizedSourceText("前面的列"), freezeCountsWidget);
            m_freezeRowsSpin = new QSpinBox(freezeCountsWidget);
            m_freezeColumnsSpin = new QSpinBox(freezeCountsWidget);
            m_freezeRowsSpin->setObjectName(QStringLiteral("ksword_table_freeze_row_count"));
            m_freezeColumnsSpin->setObjectName(QStringLiteral("ksword_table_freeze_column_count"));
            for (QSpinBox* spin : {m_freezeRowsSpin, m_freezeColumnsSpin})
            {
                spin->setRange(0, 0);
                spin->setMinimumSize(72, 28);
                spin->setToolTip(localizedSourceText("数量按照当前可见顺序；冻结区域最多占用视口的一半。"));
            }
            m_freezeRowsLabel->setBuddy(m_freezeRowsSpin);
            m_freezeColumnsLabel->setBuddy(m_freezeColumnsSpin);
            m_applyFreezeCountsButton = new QPushButton(localizedSourceText("应用冻结"), freezeCountsWidget);
            m_applyFreezeCountsButton->setObjectName(QStringLiteral("ksword_table_apply_freeze_counts"));
            m_applyFreezeCountsButton->setMinimumHeight(28);
            freezeCountsLayout->addWidget(m_freezeRowsLabel, 0, 0);
            freezeCountsLayout->addWidget(m_freezeRowsSpin, 0, 1);
            freezeCountsLayout->addWidget(m_freezeColumnsLabel, 1, 0);
            freezeCountsLayout->addWidget(m_freezeColumnsSpin, 1, 1);
            freezeCountsLayout->addWidget(m_applyFreezeCountsButton, 2, 0, 1, 2);
            auto* freezeCountsAction = new QWidgetAction(m_freezePaneMenu);
            freezeCountsAction->setDefaultWidget(freezeCountsWidget);
            m_freezePaneMenu->addAction(freezeCountsAction);
            m_freezePaneMenu->addSeparator();
            m_freezeCurrentRowAction = m_freezePaneMenu->addAction(
                localizedSourceText("冻结选中行"));
            m_freezeCurrentColumnAction = m_freezePaneMenu->addAction(
                localizedSourceText("冻结选中列"));
            m_freezeCurrentCellAction = m_freezePaneMenu->addAction(
                localizedSourceText("冻结选中行列"));
            m_freezePaneMenu->addSeparator();
            m_unfreezeRowsAction = m_freezePaneMenu->addAction(
                localizedSourceText("取消冻结行"));
            m_unfreezeColumnsAction = m_freezePaneMenu->addAction(
                localizedSourceText("取消冻结列"));
            m_unfreezeAllAction = m_freezePaneMenu->addAction(
                localizedSourceText("取消全部冻结"));
            connect(m_applyFreezeCountsButton, &QPushButton::clicked, this, [this]()
                {
                    applyFreezeCounts();
                    m_freezePaneMenu->hide();
                });
            connect(m_freezeCurrentRowAction, &QAction::triggered, this, [this]()
                {
                    freezeToCurrentIndex(true, false);
                });
            connect(m_freezeCurrentColumnAction, &QAction::triggered, this, [this]()
                {
                    freezeToCurrentIndex(false, true);
                });
            connect(m_freezeCurrentCellAction, &QAction::triggered, this, [this]()
                {
                    freezeToCurrentIndex(true, true);
                });
            connect(m_unfreezeRowsAction, &QAction::triggered, this, [this]()
                {
                    m_frozenPaneController->clearFrozenRows();
                    updatePosition();
                    updateControls();
                });
            connect(m_unfreezeColumnsAction, &QAction::triggered, this, [this]()
                {
                    m_frozenPaneController->clearFrozenColumns();
                    updatePosition();
                    updateControls();
                });
            connect(m_unfreezeAllAction, &QAction::triggered, this, [this]()
                {
                    m_frozenPaneController->clearFrozenPanes();
                    updatePosition();
                    updateControls();
                });
        }

        void updateFreezePaneMenu()
        {
            if (m_unfreezeAllAction == nullptr)
            {
                updateFreezeButton();
                return;
            }
            QTableView* tableView = activeTableView();
            const QModelIndex currentIndex =
                tableView != nullptr ? tableView->currentIndex() : QModelIndex();
            if (tableView != nullptr && m_frozenPaneController->targetTable() != tableView)
            {
                m_frozenPaneController->setTargetTable(tableView);
            }
            const bool currentAvailable =
                !m_inComparison &&
                !m_pauseCaptureInProgress &&
                m_frozenPaneController->canFreeze() &&
                currentIndex.isValid();

            const bool countsAvailable = !m_inComparison && !m_pauseCaptureInProgress
                && !m_snapshotCaptureInProgress && !m_comparisonInProgress
                && tableView != nullptr && tableView->model() != nullptr
                && m_frozenPaneController->canFreeze();
            const QSignalBlocker rowsBlocker(m_freezeRowsSpin);
            const QSignalBlocker columnsBlocker(m_freezeColumnsSpin);
            m_freezeRowsSpin->setRange(0, countsAvailable ? tableView->model()->rowCount() : 0);
            m_freezeColumnsSpin->setRange(0, countsAvailable ? tableView->model()->columnCount() : 0);
            m_freezeRowsSpin->setValue(m_frozenPaneController->frozenRowCount());
            m_freezeColumnsSpin->setValue(m_frozenPaneController->frozenColumnCount());
            m_freezeRowsSpin->setEnabled(countsAvailable);
            m_freezeColumnsSpin->setEnabled(countsAvailable);
            m_applyFreezeCountsButton->setEnabled(countsAvailable);

            m_freezeCurrentRowAction->setEnabled(currentAvailable);
            m_freezeCurrentColumnAction->setEnabled(currentAvailable);
            m_freezeCurrentCellAction->setEnabled(currentAvailable);
            m_unfreezeRowsAction->setEnabled(m_frozenPaneController->frozenRowCount() > 0);
            m_unfreezeColumnsAction->setEnabled(m_frozenPaneController->frozenColumnCount() > 0);
            m_unfreezeAllAction->setEnabled(
                m_frozenPaneController->frozenRowCount() > 0 ||
                m_frozenPaneController->frozenColumnCount() > 0);
            updateFreezeButton();
        }

        void closeFreezeMenuBarrier()
        {
            if (!m_freezeMenuBarrierActive) return;
            m_freezeMenuBarrierActive = false;
            endItemViewContextMenu(m_freezeMenuSource.data());
            m_freezeMenuSource.clear();
        }

        void updateFreezeButton()
        {
            if (m_freezePaneButton == nullptr || m_frozenPaneController == nullptr) return;
            const int rows = m_frozenPaneController->frozenRowCount();
            const int columns = m_frozenPaneController->frozenColumnCount();
            m_freezePaneButton->setText(rows == 0 && columns == 0
                ? localizedSourceText("冻结")
                : localizedSourceText("冻结（%1 行 / %2 列）").arg(rows).arg(columns));
            m_freezePaneButton->setProperty("ksword_frozen_rows", rows);
            m_freezePaneButton->setProperty("ksword_frozen_columns", columns);
        }

        void applyFreezeCounts()
        {
            if (ks::ui::IsTablePresentationPreparing(m_table.data())) return;
            QTableView* tableView = activeTableView();
            if (m_inComparison || m_pauseCaptureInProgress || m_snapshotCaptureInProgress || m_comparisonInProgress
                || tableView == nullptr || tableView->model() == nullptr) return;
            if (m_frozenPaneController->targetTable() != tableView)
                m_frozenPaneController->setTargetTable(tableView);
            if (!m_frozenPaneController->canFreeze()) return;
            // Keep business-hidden sections hidden. Existing frozen sections remain
            // eligible when changing the counts; visual order follows the current headers.
            QList<int> rows;
            QList<int> columns;
            const int requestedRows = m_freezeRowsSpin->value();
            const int requestedColumns = m_freezeColumnsSpin->value();
            for (int visual = 0; visual < tableView->verticalHeader()->count() && rows.size() < requestedRows; ++visual)
            {
                const int logical = tableView->verticalHeader()->logicalIndex(visual);
                if (logical >= 0 && !isRowHiddenByFilter(tableView, logical)) rows.append(logical);
            }
            for (int visual = 0; visual < tableView->horizontalHeader()->count() && columns.size() < requestedColumns; ++visual)
            {
                const int logical = tableView->horizontalHeader()->logicalIndex(visual);
                if (logical >= 0 && !isColumnHiddenByFilter(tableView, logical)) columns.append(logical);
            }
            m_frozenPaneController->clearFrozenPanes();
            m_frozenPaneController->freezeRows(rows);
            m_frozenPaneController->freezeColumns(columns);
            updatePosition();
            updateControls();
        }

        // freezeToCurrentIndex 作用：
        // - 行方向：把选中的行（多选全部生效，未选中回落到当前行）钉到列表头正下方；
        // - 列方向：把当前单元格所在列固定到行表头右侧；
        // - 只冻结选中的行列本身；其余内容——包括它们上方/左侧的行列——照常滚动；
        // - freezeRows/freezeColumns 控制本次只修改哪一个方向。
        void freezeToCurrentIndex(const bool freezeRows, const bool freezeColumns)
        {
            if (ks::ui::IsTablePresentationPreparing(m_table.data())) return;
            QTableView* tableView = activeTableView();
            if (m_inComparison || tableView == nullptr || tableView->model() == nullptr ||
                !tableView->currentIndex().isValid())
            {
                return;
            }

            if (m_frozenPaneController->targetTable() != tableView)
            {
                m_frozenPaneController->setTargetTable(tableView);
            }
            if (!m_frozenPaneController->canFreeze())
            {
                return;
            }

            const QModelIndex currentIndex = tableView->currentIndex();
            if (freezeRows)
            {
                const QVector<int> selectedRows = selectedVisibleRows(tableView, true);
                m_frozenPaneController->freezeRows(
                    QList<int>(selectedRows.cbegin(), selectedRows.cend()));
            }
            if (freezeColumns)
            {
                m_frozenPaneController->freezeColumns({ currentIndex.column() });
            }
            updatePosition();
            updateControls();
        }

        void configurePausedOverlay(
            ComparisonTableView* pausedView,
            const TableSnapshot& snapshot)
        {
            if (pausedView == nullptr || m_table.isNull() || m_pauseModel.isNull())
            {
                return;
            }

            QTableView* sourceTable = m_table.data();
            pausedView->setModel(m_pauseModel);
            pausedView->setSelectionMode(QAbstractItemView::ExtendedSelection);
            pausedView->setSelectionBehavior(sourceTable->selectionBehavior());
            pausedView->setEditTriggers(QAbstractItemView::NoEditTriggers);
            pausedView->setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);
            pausedView->setHorizontalScrollMode(QAbstractItemView::ScrollPerPixel);
            pausedView->setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOn);
            pausedView->setHorizontalScrollBarPolicy(Qt::ScrollBarAsNeeded);
            pausedView->verticalScrollBar()->setSingleStep(
                std::max(20, sourceTable->verticalScrollBar()->singleStep()));
            pausedView->horizontalScrollBar()->setSingleStep(
                std::max(20, sourceTable->horizontalScrollBar()->singleStep()));
            pausedView->setAlternatingRowColors(sourceTable->alternatingRowColors());
            pausedView->setShowGrid(sourceTable->showGrid());
            pausedView->setGridStyle(sourceTable->gridStyle());
            pausedView->setTextElideMode(sourceTable->textElideMode());
            pausedView->setWordWrap(false);
            pausedView->setSortingEnabled(false);
            pausedView->setFrameShape(QFrame::NoFrame);
            pausedView->setFocusPolicy(Qt::StrongFocus);
            pausedView->setFont(sourceTable->font());
            pausedView->setPalette(sourceTable->palette());
            pausedView->setAutoFillBackground(true);
            pausedView->viewport()->setAutoFillBackground(true);
            pausedView->viewport()->setPalette(sourceTable->viewport()->palette());

            pausedView->verticalHeader()->setVisible(
                !sourceTable->verticalHeader()->isHidden());
            pausedView->verticalHeader()->setMinimumSectionSize(
                sourceTable->verticalHeader()->minimumSectionSize());
            pausedView->verticalHeader()->setDefaultSectionSize(
                sourceTable->verticalHeader()->defaultSectionSize());
            pausedView->horizontalHeader()->setSectionsMovable(false);
            pausedView->horizontalHeader()->setSectionsClickable(false);
            pausedView->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
            pausedView->horizontalHeader()->setStretchLastSection(
                sourceTable->horizontalHeader()->stretchLastSection());
            ks::ui::CopyTablePresentation(sourceTable, pausedView);

            for (int columnIndex = 0; columnIndex < snapshot.visibleColumns.size(); ++columnIndex)
            {
                const int sourceColumn = snapshot.visibleColumns.at(columnIndex).sourceColumn;
                const int sourceWidth =
                    sourceColumn >= 0 &&
                    sourceTable->model() != nullptr &&
                    sourceColumn < sourceTable->model()->columnCount()
                    ? sourceTable->columnWidth(sourceColumn)
                    : sourceTable->horizontalHeader()->defaultSectionSize();
                pausedView->setColumnWidth(columnIndex, std::max(32, sourceWidth));
            }

            const QModelIndex sourceCurrentIndex = sourceTable->currentIndex();
            if (sourceCurrentIndex.isValid())
            {
                int pausedRow = -1;
                int pausedColumn = -1;
                for (int rowIndex = 0; rowIndex < snapshot.rows.size(); ++rowIndex)
                {
                    if (snapshot.rows.at(rowIndex).sourceRow == sourceCurrentIndex.row())
                    {
                        pausedRow = rowIndex;
                        break;
                    }
                }
                for (int columnIndex = 0;
                    columnIndex < snapshot.visibleColumns.size();
                    ++columnIndex)
                {
                    if (snapshot.visibleColumns.at(columnIndex).sourceColumn ==
                        sourceCurrentIndex.column())
                    {
                        pausedColumn = columnIndex;
                        break;
                    }
                }
                if (pausedRow >= 0 && pausedColumn >= 0)
                {
                    pausedView->setCurrentIndex(m_pauseModel->index(pausedRow, pausedColumn));
                }
            }
        }

        struct ComparisonInput
        {
            TableSnapshot earlier, later;
            QSet<int> ignored;
        };

        void ensureSnapshotOperations()
        {
            if (!m_snapshotCapture)
            {
                m_snapshotCapture = new ks::ui::CompleteExportCapture(this);
                // 采集按批在 UI 线程推进；把已访问行数交给操作条进度行（内部节流）。
                m_snapshotCapture->setProgressCallback([this](const ks::ui::CompleteExportCaptureStatus& status)
                {
                    if (m_progress) m_progress->reportCapture(status);
                });
            }
            if (m_snapshotOperation) return;
            m_snapshotOperation = new ks::ui::AsyncOperation(this);
            m_snapshotOperation->setStateChangedCallback([this]()
            {
                if (m_snapshotClosing || m_cancelingSnapshotWork) return;
                // Delivery may be dropped while the owner still exists. Release
                // only the UI busy state; no source/business work is restarted.
                if (!m_snapshotOperation->isBusy() && !m_snapshotCapture->isBusy())
                {
                    m_snapshotCaptureInProgress = m_pauseCaptureInProgress = m_comparisonInProgress = false;
                    // 回执丢失时同样收起进度行，避免停留在运行状态。
                    if (m_progress) m_progress->finishLocalWork();
                    const QPointer<TableActionBar> alive(this);
                    releaseSnapshotCaptureLease();
                    if (alive) updateControls();
                }
            });
        }

        void beginSnapshotCaptureLease()
        {
            m_snapshotCoordinator = ks::ui::UiCommitCoordinator::forApplication();
            if (m_snapshotCoordinator && !m_snapshotCaptureLease)
            { m_snapshotCaptureLease = true; m_snapshotCoordinator->beginValueCapture(m_table); }
        }

        void releaseSnapshotCaptureLease()
        {
            if (!m_snapshotCaptureLease) return;
            m_snapshotCaptureLease = false;
            if (m_snapshotCoordinator) m_snapshotCoordinator->endValueCapture(m_table);
        }

        void cancelSnapshotWork()
        {
            const QPointer<TableActionBar> alive(this);
            m_cancelingSnapshotWork = true;
            if (m_snapshotCapture) m_snapshotCapture->cancel();
            if (m_snapshotOperation) m_snapshotOperation->cancel();
            releaseSnapshotCaptureLease();
            if (!alive) return;
            m_cancelingSnapshotWork = false;
            m_snapshotCaptureInProgress = m_pauseCaptureInProgress = m_comparisonInProgress = false;
            // 取消后收起进度行；完成回调在取消期间会直接返回，不会再收尾。
            if (m_progress) m_progress->finishLocalWork();
            updateControls();
        }

        bool pauseRefresh()
        {
            if (ks::ui::IsTablePresentationPreparing(m_table.data())) return false;
            if (m_refreshPaused)
            {
                return true;
            }
            if (m_table.isNull() || m_table->model() == nullptr ||
                m_inComparison || m_pauseCaptureInProgress || m_snapshotCaptureInProgress || m_comparisonInProgress)
            {
                return false;
            }

            const QPointer<TableActionBar> actionBarGuard(this);
            const QPointer<QTableView> tableGuard(m_table);
            const QPointer<QAbstractItemModel> modelGuard(m_table->model());
            m_pauseCaptureInProgress = true;
            updateControls();
            if (!actionBarGuard) return false;
            ensureSnapshotOperations();
            beginSnapshotCaptureLease();
            if (!actionBarGuard) return false;
            // 冻结视图同样逐行采集：进度行显示已采集行数，可随时取消。
            if (m_progress)
            {
                m_progress->beginLocalWork(ks::ui::TableActionProgressOwner::Freeze, [this]() { cancelSnapshotWork(); });
            }
            const auto finished = [this, actionBarGuard, tableGuard, modelGuard](TableSnapshot snapshot)
            {
                if (!actionBarGuard || m_snapshotClosing || m_cancelingSnapshotWork) return;
                // 冻结采集已结束：先收起进度行。
                if (m_progress) m_progress->finishLocalWork();
                releaseSnapshotCaptureLease();
                if (!actionBarGuard) return;
                m_pauseCaptureInProgress = false;
                if (tableGuard.isNull() || modelGuard.isNull() ||
                    m_table != tableGuard || tableGuard->model() != modelGuard ||
                    snapshot.sourceInvalidated)
                {
                    QMessageBox::warning(
                        this,
                        localizedSourceText("冻结视图失败"),
                        localizedSourceText("表格在捕获期间已重建，请重试。"));
                    if (actionBarGuard) updateControls();
                    return;
                }

                if (snapshot.isTruncated())
                {
                    QMessageBox::warning(
                        this,
                        localizedSourceText("冻结视图已截断"),
                        localizedSourceText(
                            "表格规模超过冻结视图快照的安全上限，当前冻结视图保留 %1/%2 行和 %3/%4 列；恢复实时视图后可回到完整实时表格。")
                            .arg(snapshot.rows.size())
                            .arg(snapshot.sourceRowCount)
                            .arg(snapshot.visibleColumns.size())
                            .arg(snapshot.sourceColumnCount));
                    if (actionBarGuard.isNull() || tableGuard.isNull() ||
                        modelGuard.isNull() || m_table != tableGuard ||
                        tableGuard->model() != modelGuard)
                    {
                        if (actionBarGuard) updateControls();
                        return;
                    }
                }

                m_pauseModel = new TablePausedSnapshotModel(snapshot, this);
                auto* pausedView = new ComparisonTableView(m_table.data());
                m_pauseOverlay = pausedView;
                configurePausedOverlay(pausedView, snapshot);
                pausedView->installEventFilter(this);

                m_frozenPaneController->setTargetTable(nullptr);
                suspendOriginalTablePainting();
                m_refreshPaused = true;
                pausedView->show();
                updatePosition();
                pausedView->raise();
                pausedView->setFocus(Qt::OtherFocusReason);
                m_frozenPaneController->setTargetTable(pausedView);
                updateControls();
                return;
            };
            if (!TableSnapshotCompareEngine::captureAsync(m_table, m_snapshotCapture, m_snapshotOperation,
                localizedSourceText("视图已冻结"), 0, finished, kSnapshotCaptureLimits))
            { TableSnapshot failed; failed.sourceInvalidated = true; finished(std::move(failed)); }
            return true;
        }

        void resumeRefresh()
        {
            if (!m_refreshPaused && m_pauseOverlay.isNull())
            {
                return;
            }

            m_frozenPaneController->setTargetTable(nullptr);
            if (!m_pauseOverlay.isNull())
            {
                m_pauseOverlay->hide();
                m_pauseOverlay->deleteLater();
                m_pauseOverlay.clear();
            }
            resumeOriginalTablePainting();
            if (!m_pauseModel.isNull())
            {
                m_pauseModel->deleteLater();
                m_pauseModel.clear();
            }

            m_refreshPaused = false;
            m_frozenPaneController->setTargetTable(m_table.data());
            {
                const QSignalBlocker blocker(m_pauseRefreshButton);
                m_pauseRefreshButton->setChecked(false);
            }
            updatePosition();
            updateControls();
        }

        void setRefreshPaused(const bool paused)
        {
            if (paused)
            {
                if (!pauseRefresh())
                {
                    const QSignalBlocker blocker(m_pauseRefreshButton);
                    m_pauseRefreshButton->setChecked(false);
                    updateControls();
                }
                return;
            }
            resumeRefresh();
        }

        const TableSnapshot* snapshotForSequence(const quint64 sequence) const
        {
            const auto iterator = std::find_if(
                m_snapshots.cbegin(),
                m_snapshots.cend(),
                [sequence](const TableSnapshot& snapshot)
                {
                    return snapshot.sequence == sequence;
                });
            return iterator == m_snapshots.cend() ? nullptr : &*iterator;
        }

        QVector<const TableSnapshot*> selectedSnapshots() const
        {
            QVector<const TableSnapshot*> result;
            result.reserve(m_selectedSnapshotSequences.size());
            for (const quint64 sequence : m_selectedSnapshotSequences)
            {
                if (const TableSnapshot* snapshot = snapshotForSequence(sequence))
                {
                    result.push_back(snapshot);
                }
            }
            return result;
        }

        void addSnapshot()
        {
            if (ks::ui::IsTablePresentationPreparing(m_table.data())) return;
            if (m_table.isNull() ||
                m_inComparison ||
                m_snapshotCaptureInProgress || m_pauseCaptureInProgress || m_comparisonInProgress ||
                m_table->model() == nullptr)
            {
                return;
            }

            const quint64 sequence = m_nextSnapshotOrdinal++;
            const QString label = TableSnapshotCompareEngine::snapshotLabelForOrdinal(sequence);
            const QPointer<TableActionBar> actionBarGuard(this);
            m_snapshotCaptureInProgress = true;
            updateControls();

            if (!actionBarGuard) return;
            ensureSnapshotOperations();
            beginSnapshotCaptureLease();
            if (!actionBarGuard) return;
            // 操作条进度行显示“正在采集快照”与已采集行数，取消按钮与 Esc 走同一入口。
            if (m_progress)
            {
                m_progress->beginLocalWork(ks::ui::TableActionProgressOwner::Snapshot, [this]() { cancelSnapshotWork(); });
            }
            const auto finished = [this, actionBarGuard](TableSnapshot snapshot)
            {
                if (!actionBarGuard || m_snapshotClosing || m_cancelingSnapshotWork) return;
                // 采集与整理已结束：先收起进度行，再处理提示框等后续步骤。
                if (m_progress) m_progress->finishLocalWork();
                releaseSnapshotCaptureLease();
                if (!actionBarGuard) return;
                m_snapshotCaptureInProgress = false;
                if (snapshot.sourceInvalidated)
                {
                    updateControls();
                    QMessageBox::warning(
                        this,
                        localizedSourceText("快照采集限制"),
                        localizedSourceText("采集期间源表已关闭，或其数据、布局、表头可见状态发生变化。本次快照已整份丢弃；请在源表稳定后重试。"));
                    return;
                }

                m_snapshots.push_back(std::move(snapshot));
                const TableSnapshot& retainedSnapshot = m_snapshots.back();

                QStringList limitMessages;
                bool retainedPartialSnapshot = false;
                if (retainedSnapshot.truncatedByRowLimit)
                {
                    retainedPartialSnapshot = true;
                    limitMessages.push_back(
                        localizedSourceText("快照 %1 已截断：源表共 %2 行，仅访问 %3 行并保留 %4 行。")
                            .arg(retainedSnapshot.label)
                            .arg(retainedSnapshot.sourceRowCount)
                            .arg(retainedSnapshot.visitedSourceRows)
                            .arg(retainedSnapshot.rows.size()));
                    limitMessages.push_back(
                        localizedSourceText("已达到单份快照的 %1 行硬上限。")
                            .arg(kSnapshotCaptureLimits.maximumRows));
                }
                if (retainedSnapshot.truncatedByColumnLimit)
                {
                    retainedPartialSnapshot = true;
                    limitMessages.push_back(
                        localizedSourceText("快照 %1 仅扫描源表前 %2/%3 列，并保留其中 %4 个可见列。")
                            .arg(retainedSnapshot.label)
                            .arg(retainedSnapshot.visitedSourceColumns)
                            .arg(retainedSnapshot.sourceColumnCount)
                            .arg(retainedSnapshot.visibleColumns.size()));
                    limitMessages.push_back(
                        localizedSourceText("已达到单份快照的 %1 列硬上限。")
                            .arg(kSnapshotCaptureLimits.maximumColumns));
                }
                if (retainedSnapshot.truncatedByByteLimit)
                {
                    retainedPartialSnapshot = true;
                    limitMessages.push_back(
                        localizedSourceText("已达到单份快照的 %1 MiB 估算内存硬上限。")
                            .arg(kSnapshotCaptureLimits.maximumEstimatedBytes / kBytesPerMiB));
                }
                if (retainedSnapshot.truncatedByValueLimit)
                {
                    retainedPartialSnapshot = true;
                    limitMessages.push_back(
                        localizedSourceText("快照 %1 中有 %2 个表头值和 %3 个单元格值超过单值上限，另有 %4 个不支持的显示值类型；相关值已截断或留空。")
                            .arg(retainedSnapshot.label)
                            .arg(retainedSnapshot.truncatedHeaderValueCount)
                            .arg(retainedSnapshot.truncatedCellValueCount)
                            .arg(retainedSnapshot.unsupportedDisplayValueCount));
                    limitMessages.push_back(
                        localizedSourceText("单个表头最多保留 %1 个字符，单个单元格最多保留 %2 个字符。")
                            .arg(kSnapshotCaptureLimits.maximumHeaderCharacters)
                            .arg(kSnapshotCaptureLimits.maximumCellCharacters));
                }

                const TableSnapshotRetentionResult retention =
                    TableSnapshotCompareEngine::enforceRetentionLimits(
                        m_snapshots,
                        kSnapshotRetentionLimits);
                if (!retention.evictedLabels.isEmpty())
                {
                    limitMessages.push_back(
                        localizedSourceText("为满足最多 %1 份快照、总估算内存不超过 %2 MiB 的硬上限，已淘汰最旧的 %3 份快照：%4。")
                            .arg(kSnapshotRetentionLimits.maximumSnapshots)
                            .arg(kSnapshotRetentionLimits.maximumEstimatedBytes / kBytesPerMiB)
                            .arg(retention.evictedLabels.size())
                            .arg(retention.evictedLabels.join(QStringLiteral(", "))));
                }
                if (retainedPartialSnapshot)
                {
                    limitMessages.push_back(
                        localizedSourceText("已保留的部分仍可继续参与快照比较。"));
                }

                pruneSnapshotSelections();
                rebuildSnapshotControls();
                updateControls();
                if (!limitMessages.isEmpty())
                {
                    QMessageBox::information(
                        this,
                        localizedSourceText("快照采集限制"),
                        limitMessages.join(QStringLiteral("\n\n")));
                }
            };
            if (!TableSnapshotCompareEngine::captureAsync(m_table, m_snapshotCapture, m_snapshotOperation,
                label, sequence, finished, kSnapshotCaptureLimits))
            { TableSnapshot failed; failed.sourceInvalidated = true; finished(std::move(failed)); }
        }

        void enterCleanupMode()
        {
            showCurrentView();
            m_cleanupMode = true;
            m_cleanupSelections.clear();
            rebuildSnapshotControls();
            updateControls();
        }

        void leaveCleanupMode()
        {
            m_cleanupMode = false;
            m_cleanupSelections.clear();
            rebuildSnapshotControls();
            updateControls();
        }

        void deleteSelectedSnapshots()
        {
            if (m_cleanupSelections.isEmpty())
            {
                QMessageBox::information(
                    this,
                    localizedSourceText("清理快照"),
                    localizedSourceText("没有选中的快照。"));
                return;
            }

            const int count = m_cleanupSelections.size();
            if (QMessageBox::question(
                    this,
                    localizedSourceText("清理快照"),
                    localizedSourceText("确定清理选中的 %1 份快照吗？").arg(count),
                    QMessageBox::Yes | QMessageBox::No,
                    QMessageBox::No) != QMessageBox::Yes)
            {
                return;
            }

            m_snapshots.erase(
                std::remove_if(
                    m_snapshots.begin(),
                    m_snapshots.end(),
                    [this](const TableSnapshot& snapshot)
                    {
                        return m_cleanupSelections.contains(snapshot.sequence);
                    }),
                m_snapshots.end());
            pruneSnapshotSelections();
            m_cleanupSelections.clear();
            rebuildSnapshotControls();
            updateControls();
        }

        void clearAllSnapshots()
        {
            if (m_snapshots.isEmpty())
            {
                return;
            }

            const int count = m_snapshots.size();
            if (QMessageBox::question(
                    this,
                    localizedSourceText("清理快照"),
                    localizedSourceText("确定清除该表的全部 %1 份快照吗？").arg(count),
                    QMessageBox::Yes | QMessageBox::No,
                    QMessageBox::No) != QMessageBox::Yes)
            {
                return;
            }

            showCurrentView();
            m_snapshots.clear();
            m_selectedSnapshotSequences.clear();
            m_cleanupSelections.clear();
            rebuildSnapshotControls();
            updateControls();
        }

        void pruneSnapshotSelections()
        {
            m_selectedSnapshotSequences.erase(
                std::remove_if(
                    m_selectedSnapshotSequences.begin(),
                    m_selectedSnapshotSequences.end(),
                    [this](const quint64 sequence)
                    {
                        return snapshotForSequence(sequence) == nullptr;
                    }),
                m_selectedSnapshotSequences.end());
        }

        void rebuildSnapshotControls()
        {
            while (QLayoutItem* item = m_snapshotLayout->takeAt(0))
            {
                delete item->widget();
                delete item;
            }
            m_snapshotButtons.clear();

            for (const TableSnapshot& snapshot : m_snapshots)
            {
                QToolButton* button = createSnapshotButton(
                    snapshot,
                    m_cleanupMode
                        ? m_cleanupSelections.contains(snapshot.sequence)
                        : m_selectedSnapshotSequences.contains(snapshot.sequence));
                if (m_cleanupMode)
                {
                    connect(button, &QToolButton::toggled, this, [this, sequence = snapshot.sequence](const bool checked)
                        {
                            if (checked)
                            {
                                m_cleanupSelections.insert(sequence);
                            }
                            else
                            {
                                m_cleanupSelections.remove(sequence);
                            }
                            updateControls();
                        });
                }
                else
                {
                    connect(button, &QToolButton::toggled, this, [this, sequence = snapshot.sequence](const bool checked)
                        {
                            selectSnapshot(sequence, checked);
                        });
                }
                m_snapshotLayout->addWidget(button);
                m_snapshotButtons.insert(snapshot.sequence, button);
            }
            m_snapshotLayout->addStretch(1);
            updateSnapshotContentSize();
            scheduleSnapshotLayout();
        }

        void scheduleSnapshotLayout()
        {
            if (m_snapshotLayoutPending) return;
            m_snapshotLayoutPending = true;
            QTimer::singleShot(0, this, [this]()
                {
                    m_snapshotLayoutPending = false;
                    updatePosition();
                });
        }

        void updateSnapshotContentSize()
        {
            if (m_snapshotContent == nullptr || m_snapshotLayout == nullptr ||
                m_snapshotScrollArea == nullptr)
            {
                return;
            }

            m_snapshotLayout->invalidate();
            m_snapshotLayout->activate();
            QSize desiredSize = m_snapshotLayout->sizeHint().expandedTo(
                m_snapshotLayout->minimumSize());
            desiredSize.setWidth(std::max(1, desiredSize.width()));
            const bool needsHorizontalBar = m_mode == TableActionBarMode::Full
                && !m_snapshotButtons.isEmpty()
                && desiredSize.width() > m_snapshotScrollArea->viewport()->width();
            const int horizontalBarHeight = needsHorizontalBar
                ? std::max(0, m_snapshotScrollArea->horizontalScrollBar()->sizeHint().height()) : 0;
            const int frameHeight = m_snapshotScrollArea->frameWidth() * 2;
            const int stripHeight = std::max(kActionBarHeight - 4,
                desiredSize.height() + horizontalBarHeight + frameHeight);
            if (m_snapshotScrollArea->height() != stripHeight) m_snapshotScrollArea->setFixedHeight(stripHeight);
            const QMargins margins = layout()->contentsMargins();
            const int baseHeight = std::max(kActionBarHeight, QFontMetrics(font()).height() + 16);
            const int barHeight = m_mode == TableActionBarMode::Full
                ? std::max(baseHeight, stripHeight + margins.top() + margins.bottom()) : baseHeight;
            if (height() != barHeight) setFixedHeight(barHeight);
            desiredSize.setHeight(std::max(
                desiredSize.height(),
                stripHeight - horizontalBarHeight - frameHeight));
            if (m_snapshotContent->minimumSize() != desiredSize) m_snapshotContent->setMinimumSize(desiredSize);
            if (m_snapshotContent->size() != desiredSize) m_snapshotContent->resize(desiredSize);
        }

        void selectSnapshot(const quint64 sequence, const bool checked)
        {
            if (m_inComparison)
            {
                showCurrentView();
            }

            if (checked)
            {
                if (!m_selectedSnapshotSequences.contains(sequence))
                {
                    m_selectedSnapshotSequences.push_back(sequence);
                }
                if (m_selectedSnapshotSequences.size() > 2)
                {
                    m_selectedSnapshotSequences = { sequence };
                }
            }
            else
            {
                m_selectedSnapshotSequences.removeAll(sequence);
            }

            for (auto iterator = m_snapshotButtons.begin(); iterator != m_snapshotButtons.end(); ++iterator)
            {
                if (iterator.value() != nullptr)
                {
                    const QSignalBlocker blocker(iterator.value());
                    iterator.value()->setChecked(m_selectedSnapshotSequences.contains(iterator.key()));
                }
            }
            updateControls();
        }

        void hideSourceViewportWidgets()
        {
            if (!m_originalTablePaintingSuspended || m_table.isNull() ||
                m_table->viewport() == nullptr)
            {
                return;
            }

            for (QWidget* childWidget : m_table->viewport()->findChildren<QWidget*>(
                    QString(),
                    Qt::FindDirectChildrenOnly))
            {
                if (childWidget != nullptr && !childWidget->isHidden())
                {
                    childWidget->hide();
                    const bool alreadyTracked = std::any_of(
                        m_hiddenSourceViewportWidgets.cbegin(),
                        m_hiddenSourceViewportWidgets.cend(),
                        [childWidget](const QPointer<QWidget>& guardedWidget)
                        {
                            return guardedWidget.data() == childWidget;
                        });
                    if (!alreadyTracked)
                    {
                        m_hiddenSourceViewportWidgets.push_back(childWidget);
                    }
                }
            }
        }

        void suspendOriginalTablePainting()
        {
            if (m_table.isNull() || m_originalTablePaintingSuspended)
            {
                return;
            }

            QTableView* tableView = m_table.data();
            m_originalTablePaintingSuspended = true;
            m_originalHorizontalHeaderHidden = tableView->horizontalHeader()->isHidden();
            m_originalVerticalHeaderHidden = tableView->verticalHeader()->isHidden();
            m_originalHorizontalScrollBarPolicy = tableView->horizontalScrollBarPolicy();
            m_originalVerticalScrollBarPolicy = tableView->verticalScrollBarPolicy();
            m_originalViewportOpaquePaint = tableView->viewport()->testAttribute(Qt::WA_OpaquePaintEvent);
            m_hiddenSourceViewportWidgets.clear();

            tableView->setProperty(
                ks::ui::visible_table_detail::ComparisonSourceActiveProperty,
                true);
            tableView->viewport()->setAttribute(Qt::WA_OpaquePaintEvent, false);
            hideSourceViewportWidgets();
            tableView->horizontalHeader()->hide();
            tableView->verticalHeader()->hide();
            tableView->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
            tableView->setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
            tableView->viewport()->update();
        }

        void resumeOriginalTablePainting()
        {
            if (!m_originalTablePaintingSuspended)
            {
                return;
            }

            if (!m_table.isNull())
            {
                QTableView* tableView = m_table.data();
                tableView->setProperty(
                    ks::ui::visible_table_detail::ComparisonSourceActiveProperty,
                    false);
                tableView->setHorizontalScrollBarPolicy(m_originalHorizontalScrollBarPolicy);
                tableView->setVerticalScrollBarPolicy(m_originalVerticalScrollBarPolicy);
                tableView->horizontalHeader()->setHidden(m_originalHorizontalHeaderHidden);
                tableView->verticalHeader()->setHidden(m_originalVerticalHeaderHidden);
                tableView->viewport()->setAttribute(
                    Qt::WA_OpaquePaintEvent,
                    m_originalViewportOpaquePaint);
                for (const QPointer<QWidget>& guardedWidget : m_hiddenSourceViewportWidgets)
                {
                    if (!guardedWidget.isNull())
                    {
                        guardedWidget->show();
                    }
                }
                tableView->doItemsLayout();
                tableView->viewport()->update();
            }

            m_hiddenSourceViewportWidgets.clear();
            m_originalTablePaintingSuspended = false;
        }

        void configureComparisonOverlay(
            ComparisonTableView* comparisonView,
            const TableComparisonResult& comparison)
        {
            if (comparisonView == nullptr || m_table.isNull())
            {
                return;
            }

            QTableView* sourceTable = m_table.data();
            comparisonView->setModel(m_comparisonModel);
            comparisonView->setSelectionMode(QAbstractItemView::ExtendedSelection);
            comparisonView->setSelectionBehavior(QAbstractItemView::SelectRows);
            comparisonView->setEditTriggers(QAbstractItemView::NoEditTriggers);
            comparisonView->setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);
            comparisonView->setHorizontalScrollMode(QAbstractItemView::ScrollPerPixel);
            comparisonView->setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOn);
            comparisonView->setHorizontalScrollBarPolicy(Qt::ScrollBarAsNeeded);
            comparisonView->verticalScrollBar()->setSingleStep(std::max(20, sourceTable->verticalScrollBar()->singleStep()));
            comparisonView->horizontalScrollBar()->setSingleStep(std::max(20, sourceTable->horizontalScrollBar()->singleStep()));
            comparisonView->setAlternatingRowColors(sourceTable->alternatingRowColors());
            comparisonView->setShowGrid(sourceTable->showGrid());
            comparisonView->setGridStyle(sourceTable->gridStyle());
            comparisonView->setTextElideMode(sourceTable->textElideMode());
            comparisonView->setWordWrap(false);
            comparisonView->setSortingEnabled(false);
            comparisonView->setFrameShape(QFrame::NoFrame);
            comparisonView->setFocusPolicy(Qt::StrongFocus);
            comparisonView->setFont(sourceTable->font());
            comparisonView->setAutoFillBackground(false);
            comparisonView->setPalette(sourceTable->palette());
            if (comparisonView->viewport() != nullptr)
            {
                comparisonView->viewport()->setAutoFillBackground(false);
                comparisonView->viewport()->setPalette(sourceTable->viewport()->palette());
            }

            comparisonView->verticalHeader()->hide();
            const int readableRowHeight = std::max(
                sourceTable->verticalHeader()->defaultSectionSize(),
                comparisonView->fontMetrics().lineSpacing() + 8);
            comparisonView->verticalHeader()->setMinimumSectionSize(readableRowHeight);
            comparisonView->verticalHeader()->setDefaultSectionSize(readableRowHeight);
            comparisonView->horizontalHeader()->setSectionsMovable(false);
            comparisonView->horizontalHeader()->setSectionsClickable(false);
            comparisonView->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
            comparisonView->horizontalHeader()->setStretchLastSection(
                sourceTable->horizontalHeader()->stretchLastSection());
            ks::ui::CopyTablePresentation(sourceTable, comparisonView);

            comparisonView->setColumnWidth(0, 56);
            for (int columnIndex = 0; columnIndex < comparison.columns.size(); ++columnIndex)
            {
                const int sourceColumn = comparison.columns.at(columnIndex).sourceColumn;
                const int sourceWidth = sourceColumn >= 0 && sourceColumn < sourceTable->model()->columnCount()
                    ? sourceTable->columnWidth(sourceColumn)
                    : sourceTable->horizontalHeader()->defaultSectionSize();
                comparisonView->setColumnWidth(columnIndex + 1, std::max(48, sourceWidth));
            }
        }

        void showComparisonLimitWarning(const TableComparisonResult& comparison)
        {
            if (!comparison.isTruncated() || comparison.cancelled)
            {
                return;
            }

            QStringList reasons;
            if (comparison.truncatedByResultByteLimit)
            {
                reasons.push_back(
                    localizedSourceText("比较结果达到 %1 MiB 独立估算内存硬上限。")
                        .arg(kSnapshotComparisonLimits.maximumEstimatedBytes / kBytesPerMiB));
            }
            if (comparison.truncatedByTemporaryByteLimit)
            {
                reasons.push_back(
                    localizedSourceText("比较临时索引达到 %1 MiB 估算内存硬上限。")
                        .arg(kSnapshotComparisonLimits.maximumTemporaryEstimatedBytes / kBytesPerMiB));
            }
            if (comparison.truncatedByWorkLimit)
            {
                reasons.push_back(
                    localizedSourceText("比较达到 %1 个单元工作量硬上限。")
                        .arg(kSnapshotComparisonLimits.maximumWorkUnits));
            }

            QMessageBox::warning(
                this,
                localizedSourceText("快照比较限制"),
                localizedSourceText("比较已按硬预算提前停止；当前视图仅包含停止前生成的部分结果。")
                    + QStringLiteral("\n\n")
                    + reasons.join(QLatin1Char('\n')));
        }

        void showComparisonView()
        {
            if (ks::ui::IsTablePresentationPreparing(m_table.data())) return;
            if (m_table.isNull() ||
                m_cleanupMode ||
                m_comparisonInProgress || m_snapshotCaptureInProgress || m_pauseCaptureInProgress ||
                m_selectedSnapshotSequences.size() != 2)
            {
                return;
            }

            const QPointer<TableActionBar> actionBarGuard(this);
            const QPointer<QTableView> tableGuard(m_table);
            const QPointer<QAbstractItemModel> modelGuard(m_table->model());
            const auto sourceStillValid = [actionBarGuard, tableGuard, modelGuard]()
            {
                return !actionBarGuard.isNull() &&
                    !tableGuard.isNull() &&
                    !modelGuard.isNull() &&
                    actionBarGuard->m_table == tableGuard &&
                    tableGuard->model() == modelGuard;
            };

            QVector<const TableSnapshot*> snapshots = selectedSnapshots();
            if (snapshots.size() != 2)
            {
                pruneSnapshotSelections();
                updateControls();
                return;
            }

            const TableSnapshot* earlier = snapshots.at(0);
            const TableSnapshot* later = snapshots.at(1);
            if (earlier->sequence > later->sequence)
            {
                std::swap(earlier, later);
            }

            if (earlier->isTruncated() || later->isTruncated())
            {
                QStringList snapshotCoverage;
                for (const TableSnapshot* snapshot : { earlier, later })
                {
                    if (snapshot != nullptr && snapshot->isTruncated())
                    {
                        snapshotCoverage.push_back(
                            localizedSourceText("快照 %1：扫描源表前 %2/%3 行，保留 %4 行；扫描前 %5/%6 列，保留 %7 个可见列。")
                                .arg(snapshot->label)
                                .arg(snapshot->visitedSourceRows)
                                .arg(snapshot->sourceRowCount)
                                .arg(snapshot->rows.size())
                                .arg(snapshot->visitedSourceColumns)
                                .arg(snapshot->sourceColumnCount)
                                .arg(snapshot->visibleColumns.size()));
                    }
                }
                QMessageBox::warning(
                    this,
                    localizedSourceText("截断快照比较"),
                    localizedSourceText("所选快照包含截断数据。比对仅覆盖各快照已扫描并保留的行与列；未覆盖内容不会出现在结果中。")
                        + QStringLiteral("\n\n")
                        + snapshotCoverage.join(QLatin1Char('\n')));
                if (!sourceStillValid())
                {
                    return;
                }

                // The nested modal event loop may have changed the snapshot store
                // without destroying the table. Re-resolve both selections before
                // using their addresses again.
                snapshots = selectedSnapshots();
                if (snapshots.size() != 2)
                {
                    pruneSnapshotSelections();
                    updateControls();
                    return;
                }
                earlier = snapshots.at(0);
                later = snapshots.at(1);
                if (earlier->sequence > later->sequence)
                {
                    std::swap(earlier, later);
                }
            }

            if (m_inComparison)
            {
                showCurrentView();
            }

            m_ignoredSourceColumns = TableSnapshotCompareEngine::defaultIgnoredColumnIndexes(*earlier);
            m_ignoredSourceColumns.unite(TableSnapshotCompareEngine::defaultIgnoredColumnIndexes(*later));
            m_comparisonInProgress = true;
            updateControls();
            if (!actionBarGuard) return;
            ensureSnapshotOperations();
            // 比对总量无法预先得知：进度行显示忙碌滑块与用时，可取消。
            if (m_progress)
            {
                m_progress->beginLocalWork(ks::ui::TableActionProgressOwner::Compare, [this]() { cancelSnapshotWork(); });
            }
            m_snapshotOperation->submit<ComparisonInput, TableComparisonResult>({*earlier, *later, m_ignoredSourceColumns},
                [](const ComparisonInput& value, const ks::ui::AsyncOperationToken& token)
                { return TableSnapshotCompareEngine::compare(value.earlier, value.later, value.ignored,
                    {}, kSnapshotComparisonLimits, [&token]() { return token.isCanceled(); }); },
                [this, actionBarGuard, sourceStillValid](const TableComparisonResult& comparison, std::uint64_t)
                {
                    if (actionBarGuard.isNull())
                    {
                        return true;
                    }
                    // 比对结果已返回：收起进度行，再按原流程处理。
                    if (m_progress) m_progress->finishLocalWork();
                    m_comparisonInProgress = false;
                    if (!m_selectedSnapshotSequences.contains(comparison.earlierSnapshot.sequence)
                        || !m_selectedSnapshotSequences.contains(comparison.laterSnapshot.sequence))
                    { updateControls(); return true; }
                    if (m_ignoredSourceColumns != comparison.ignoredSourceColumns)
                    {
                        updateControls();
                        if (m_inComparison) QTimer::singleShot(0, this, [this]() { refreshComparison(); });
                        return true;
                    }
                    if (!sourceStillValid() || comparison.cancelled)
                    {
                        updateControls();
                        return true;
                    }
                    showComparisonLimitWarning(comparison);
                    if (actionBarGuard.isNull())
                    {
                        return true;
                    }
                    if (!sourceStillValid())
                    {
                        updateControls();
                        return true;
                    }
                    m_comparisonModel = new TableComparisonModel(comparison, this);
                    m_comparisonModel->setShowDifferencesOnly(m_differenceOnlyCheckBox->isChecked());

                    auto* comparisonView = new ComparisonTableView(m_table.data());
                    m_comparisonOverlay = comparisonView;
                    configureComparisonOverlay(comparisonView, comparison);
                    comparisonView->installEventFilter(this);
                    comparisonView->setProperty(kComparisonActiveProperty, true);

                    m_frozenPaneController->setTargetTable(nullptr);
                    suspendOriginalTablePainting();
                    m_inComparison = true;
                    comparisonView->show();
                    updatePosition();
                    comparisonView->raise();
                    comparisonView->setFocus(Qt::OtherFocusReason);
                    updateControls();
                    return true;
                },
                [this, actionBarGuard](std::exception_ptr)
                {
                    if (actionBarGuard)
                    {
                        // 比对失败同样收起进度行。
                        if (m_progress) m_progress->finishLocalWork();
                        m_comparisonInProgress = false;
                        updateControls();
                    }
                });
        }

        void showCurrentView()
        {
            if (m_comparisonInProgress) cancelSnapshotWork();
            if (!m_inComparison)
            {
                return;
            }

            if (!m_comparisonOverlay.isNull())
            {
                m_comparisonOverlay->setProperty(kComparisonActiveProperty, false);
                m_comparisonOverlay->hide();
                m_comparisonOverlay->deleteLater();
                m_comparisonOverlay.clear();
            }
            resumeOriginalTablePainting();
            if (!m_comparisonModel.isNull())
            {
                m_comparisonModel->deleteLater();
                m_comparisonModel.clear();
            }

            m_inComparison = false;
            m_frozenPaneController->setTargetTable(m_table.data());
            updatePosition();
            updateControls();
        }

        void refreshComparison()
        {
            if (!m_inComparison ||
                m_comparisonInProgress ||
                m_comparisonModel.isNull() ||
                m_selectedSnapshotSequences.size() != 2)
            {
                return;
            }
            const QVector<const TableSnapshot*> snapshots = selectedSnapshots();
            if (snapshots.size() != 2)
            {
                return;
            }
            const TableSnapshot* earlier = snapshots.at(0);
            const TableSnapshot* later = snapshots.at(1);
            if (earlier->sequence > later->sequence)
            {
                std::swap(earlier, later);
            }
            const QPointer<TableActionBar> actionBarGuard(this);
            m_comparisonInProgress = true;
            updateControls();
            if (!actionBarGuard) return;
            ensureSnapshotOperations();
            // 重新比对（例如调整忽略列后）同样显示忙碌进度行，可取消。
            if (m_progress)
            {
                m_progress->beginLocalWork(ks::ui::TableActionProgressOwner::Compare, [this]() { cancelSnapshotWork(); });
            }
            m_snapshotOperation->submit<ComparisonInput, TableComparisonResult>({*earlier, *later, m_ignoredSourceColumns},
                [](const ComparisonInput& value, const ks::ui::AsyncOperationToken& token)
                { return TableSnapshotCompareEngine::compare(value.earlier, value.later, value.ignored,
                    {}, kSnapshotComparisonLimits, [&token]() { return token.isCanceled(); }); },
                [this, actionBarGuard](const TableComparisonResult& comparison, std::uint64_t)
                {
                    if (actionBarGuard.isNull())
                    {
                        return true;
                    }
                    // 重新比对结果已返回：收起进度行。
                    if (m_progress) m_progress->finishLocalWork();
                    m_comparisonInProgress = false;
                    if (!m_selectedSnapshotSequences.contains(comparison.earlierSnapshot.sequence)
                        || !m_selectedSnapshotSequences.contains(comparison.laterSnapshot.sequence))
                    { updateControls(); return true; }
                    if (m_ignoredSourceColumns != comparison.ignoredSourceColumns)
                    {
                        updateControls();
                        if (m_inComparison) QTimer::singleShot(0, this, [this]() { refreshComparison(); });
                        return true;
                    }
                    if (comparison.cancelled || m_table.isNull() || m_comparisonModel.isNull())
                    {
                        updateControls();
                        return true;
                    }
                    showComparisonLimitWarning(comparison);
                    if (actionBarGuard.isNull())
                    {
                        return true;
                    }
                    if (m_table.isNull() || m_comparisonModel.isNull())
                    {
                        updateControls();
                        return true;
                    }
                    m_comparisonModel->setComparison(comparison);
                    m_comparisonModel->setShowDifferencesOnly(m_differenceOnlyCheckBox->isChecked());
                    updateControls();
                    return true;
                },
                [this, actionBarGuard](std::exception_ptr)
                {
                    if (actionBarGuard)
                    {
                        // 重新比对失败同样收起进度行。
                        if (m_progress) m_progress->finishLocalWork();
                        m_comparisonInProgress = false;
                        updateControls();
                    }
                });
        }

        void showIgnoredColumnsMenu()
        {
            if (!m_inComparison || m_comparisonModel.isNull())
            {
                return;
            }

            QMenu menu(this);
            menu.addSection(localizedSourceText("当前比对的忽略列"));
            const QStringList keywords = TableSnapshotCompareEngine::defaultIgnoredColumnKeywords();
            const TableComparisonResult& comparison = m_comparisonModel->comparison();
            QHash<QAction*, int> columnActions;
            for (const TableSnapshotColumn& column : comparison.columns)
            {
                QStringList matchedKeywords;
                for (const QString& keyword : keywords)
                {
                    if (column.headerText.contains(keyword, Qt::CaseInsensitive))
                    {
                        matchedKeywords.push_back(keyword);
                    }
                }

                QString title = column.headerText.isEmpty()
                    ? localizedSourceText("列 %1").arg(column.sourceColumn + 1)
                    : column.headerText;
                if (!matchedKeywords.isEmpty())
                {
                    title += QStringLiteral("  ")
                        + localizedSourceText("自动匹配：%1").arg(matchedKeywords.join(QStringLiteral(", ")));
                }
                QAction* action = menu.addAction(title);
                action->setCheckable(true);
                action->setChecked(m_ignoredSourceColumns.contains(column.sourceColumn));
                columnActions.insert(action, column.sourceColumn);
            }

            QAction* selectedAction = menu.exec(m_ignoreColumnsButton->mapToGlobal(
                QPoint(0, m_ignoreColumnsButton->height())));
            if (selectedAction == nullptr || !columnActions.contains(selectedAction))
            {
                return;
            }

            const int sourceColumn = columnActions.value(selectedAction);
            if (selectedAction->isChecked())
            {
                m_ignoredSourceColumns.insert(sourceColumn);
            }
            else
            {
                m_ignoredSourceColumns.remove(sourceColumn);
            }
            refreshComparison();
        }

        void updateComparisonOverlayGeometry()
        {
            if (m_table.isNull() ||
                (m_comparisonOverlay.isNull() && m_pauseOverlay.isNull()))
            {
                return;
            }

            const int frameWidth = m_table->frameWidth();
            const int top = std::max(frameWidth, geometry().bottom() + 1);
            QTableView* overlayView = !m_comparisonOverlay.isNull()
                ? m_comparisonOverlay.data()
                : m_pauseOverlay.data();
            overlayView->setGeometry(
                frameWidth,
                top,
                std::max(0, m_table->width() - frameWidth * 2),
                std::max(0, m_table->height() - top - frameWidth));
            overlayView->raise();
            raise();
        }

        void applyModeVisibility()
        {
            const bool actionBarVisible = m_mode != TableActionBarMode::None;
            const bool fullMode = m_mode == TableActionBarMode::Full;
            m_copyAllButton->setVisible(actionBarVisible);
            m_exportButton->setVisible(actionBarVisible);
            // 比对结果不支持冻结实时采集或重新快照，避免展示一排永久禁用的无效动作。
            m_freezePaneButton->setVisible(fullMode && !m_inComparison);
            m_pauseRefreshButton->setVisible(fullMode && !m_inComparison);
            m_snapshotScrollArea->setVisible(fullMode);
            m_addSnapshotButton->setVisible(fullMode && !m_inComparison);
            m_cleanupButton->setVisible(fullMode && !m_cleanupMode);
            m_doneCleanupButton->setVisible(fullMode && m_cleanupMode);
            m_deleteSelectedButton->setVisible(fullMode && m_cleanupMode);
            m_clearAllButton->setVisible(fullMode && m_cleanupMode);
            m_differenceOnlyCheckBox->setVisible(fullMode && m_inComparison);
            m_ignoreColumnsButton->setVisible(fullMode && m_inComparison);
            m_currentViewButton->setVisible(fullMode);
            m_compareViewButton->setVisible(fullMode);
            arrangeResponsiveActions();
        }

        // 使用每个动作的自然文字宽度计算阈值，兼容翻译与字号，不靠固定断点猜布局。
        void arrangeResponsiveActions()
        {
            if (m_moreButton == nullptr)
            {
                return;
            }
            m_moreButton->hide();
            m_overflowButtons.clear();
            const bool full = m_mode == TableActionBarMode::Full;
            if (!full)
            {
                return;
            }
            int requiredWidth = 8;
            for (int index = 0; index < layout()->count(); ++index)
            {
                QWidget* widget = layout()->itemAt(index)->widget();
                if (widget != nullptr && !widget->isHidden())
                {
                    requiredWidth += (widget == m_snapshotScrollArea ? 96 : widget->sizeHint().width()) + 4;
                }
            }
            if (requiredWidth <= width())
            {
                return;
            }
            // 保留复制/导出/冻结；快照与对比动作以完整文字进入同一个入口。
            const auto moveToMenu = [this](QAbstractButton* button)
            {
                if (button != nullptr && !button->isHidden())
                {
                    m_overflowButtons.append(button);
                    button->hide();
                }
            };
            moveToMenu(m_pauseRefreshButton);
            m_snapshotScrollArea->hide();
            for (const auto& snapshot : std::as_const(m_snapshots))
            {
                if (QToolButton* button = m_snapshotButtons.value(snapshot.sequence, nullptr))
                {
                    m_overflowButtons.append(button);
                }
            }
            const QList<QAbstractButton*> secondaryActions{m_addSnapshotButton,
                m_cleanupButton, m_doneCleanupButton, m_deleteSelectedButton, m_clearAllButton,
                m_differenceOnlyCheckBox, m_ignoreColumnsButton, m_currentViewButton, m_compareViewButton};
            for (QAbstractButton* button : secondaryActions)
            {
                // 比对模式保留明确的退出入口；其他次要动作在窄栏进入菜单。
                if (m_inComparison && button == m_currentViewButton)
                {
                    continue;
                }
                moveToMenu(button);
            }
            // stripWidth：进度行显示时至少占用的宽度；主动作阈值必须算上它，否则窄表格会被进度行挤出可视区域。
            const ks::ui::InlineProgressStrip* const progressStrip = m_progress ? m_progress->strip() : nullptr;
            const int stripWidth = (progressStrip != nullptr && !progressStrip->isHidden())
                ? progressStrip->minimumSizeHint().width() + 4
                : 0;
            const int primaryWidth = m_copyAllButton->sizeHint().width() + m_exportButton->sizeHint().width()
                + (m_freezePaneButton->isHidden() ? 0 : m_freezePaneButton->sizeHint().width())
                + (m_inComparison ? m_currentViewButton->sizeHint().width() : 0)
                + m_moreButton->sizeHint().width() + stripWidth + 24;
            if (primaryWidth > width())
            {
                moveToMenu(m_freezePaneButton);
            }
            if (width() < m_copyAllButton->sizeHint().width() + m_exportButton->sizeHint().width()
                + (m_inComparison ? m_currentViewButton->sizeHint().width() : 0)
                + m_moreButton->sizeHint().width() + stripWidth + 20)
            {
                moveToMenu(m_exportButton);
            }
            m_moreButton->show();
        }

        // 菜单项只转发原按钮，沿用 disabled/checked/业务连接，不复制快照或修改表格模型。
        void populateMoreMenu()
        {
            m_moreMenu->clear();
            m_moreMenu->setStyleSheet(KswordTheme::ContextMenuStyle());
            for (const QPointer<QAbstractButton>& button : std::as_const(m_overflowButtons))
            {
                if (button.isNull())
                {
                    continue;
                }
                QAction* action = m_moreMenu->addAction(button->icon(), button->text());
                action->setEnabled(button->isEnabled());
                action->setCheckable(button->isCheckable());
                action->setChecked(button->isChecked());
                action->setToolTip(button->toolTip());
                if (button == m_freezePaneButton)
                {
                    action->setMenu(m_freezePaneMenu);
                }
                else
                {
                    connect(action, &QAction::triggered, this, [button]()
                    {
                        if (!button.isNull())
                        {
                            button->click();
                        }
                    });
                }
            }
        }

        void updateControls()
        {
            const bool presentationReady = !ks::ui::IsTablePresentationPreparing(m_table.data());
            setEnabled(presentationReady);
            const bool hasSnapshots = !m_snapshots.isEmpty();
            const bool exactlyTwoSnapshotsSelected = m_selectedSnapshotSequences.size() == 2;
            QTableView* activeTable = activeTableView();
            const bool hasVisibleRows = presentationReady && activeTable != nullptr &&
                activeTable->model() != nullptr &&
                ks::ui::HasTableRowsPassingFilters(activeTable) &&
                activeTable->model()->columnCount() > 0;
            const bool projectionReady = !ks::ui::IsTableRowFilterProjectionPending(activeTable);
            const bool controlsAvailable = presentationReady &&
                !m_snapshotCaptureInProgress &&
                !m_comparisonInProgress &&
                !m_pauseCaptureInProgress;
            const bool exportBusy = activeTable && activeTable->property(ks::ui::CompleteExportBusyProperty).toBool();
            m_copyAllButton->setEnabled(controlsAvailable && projectionReady && hasVisibleRows && !exportBusy);
            m_exportButton->setEnabled(controlsAvailable && projectionReady && hasVisibleRows && !exportBusy);
            m_freezePaneButton->setEnabled(
                controlsAvailable && projectionReady &&
                !m_inComparison &&
                activeTable != nullptr &&
                activeTable->model() != nullptr);
            updateFreezeButton();
            m_pauseRefreshButton->setText(localizedSourceText(
                m_pauseCaptureInProgress
                    ? "正在冻结…"
                    : (m_refreshPaused ? "恢复实时视图" : "冻结视图")));
            m_pauseRefreshButton->setToolTip(localizedSourceText(
                m_refreshPaused
                    ? "恢复实时视图并显示后台更新后的最新结果"
                    : "冻结当前表格内容；后台采集继续运行，恢复后显示最新结果"));
            {
                const QSignalBlocker blocker(m_pauseRefreshButton);
                m_pauseRefreshButton->setChecked(
                    m_refreshPaused || m_pauseCaptureInProgress);
            }
            m_pauseRefreshButton->setEnabled(
                presentationReady && !m_pauseCaptureInProgress &&
                !m_snapshotCaptureInProgress &&
                !m_comparisonInProgress &&
                !m_cleanupMode &&
                !m_inComparison &&
                m_table != nullptr &&
                m_table->model() != nullptr);
            m_addSnapshotButton->setText(localizedSourceText(
                m_snapshotCaptureInProgress ? "正在采集…" : "增加快照"));
            m_addSnapshotButton->setEnabled(
                controlsAvailable && projectionReady &&
                !m_cleanupMode &&
                !m_inComparison &&
                !m_refreshPaused &&
                m_table != nullptr &&
                m_table->model() != nullptr);
            m_cleanupButton->setVisible(!m_cleanupMode);
            // 清理入口本身会先退出比对，仍由源条持有原快照，允许直接管理这些快照。
            m_cleanupButton->setEnabled(controlsAvailable && hasSnapshots);
            m_doneCleanupButton->setVisible(m_cleanupMode);
            m_doneCleanupButton->setEnabled(controlsAvailable);
            m_deleteSelectedButton->setVisible(m_cleanupMode);
            m_deleteSelectedButton->setEnabled(
                controlsAvailable &&
                m_cleanupMode &&
                !m_cleanupSelections.isEmpty());
            m_clearAllButton->setVisible(m_cleanupMode);
            m_clearAllButton->setEnabled(controlsAvailable && m_cleanupMode && hasSnapshots);
            m_differenceOnlyCheckBox->setVisible(m_inComparison);
            m_differenceOnlyCheckBox->setEnabled(controlsAvailable);
            m_ignoreColumnsButton->setVisible(m_inComparison);
            m_ignoreColumnsButton->setEnabled(controlsAvailable);
            m_currentViewButton->setEnabled(controlsAvailable && m_inComparison);
            m_currentViewButton->setChecked(!m_inComparison);
            m_compareViewButton->setEnabled(
                controlsAvailable &&
                !m_cleanupMode &&
                !m_refreshPaused &&
                exactlyTwoSnapshotsSelected);
            m_compareViewButton->setChecked(m_inComparison);
            for (QToolButton* snapshotButton : std::as_const(m_snapshotButtons))
            {
                if (snapshotButton != nullptr)
                {
                    snapshotButton->setEnabled(controlsAvailable);
                }
            }
            applyModeVisibility();
        }

        std::unique_ptr<ks::ui::TableActionProgress> m_progress; // 操作条唯一进度行的管理者（快照/冻结/比对/导出）。
        ks::ui::CompleteExportCapture* m_snapshotCapture = nullptr;
        ks::ui::AsyncOperation* m_snapshotOperation = nullptr;
        QPointer<ks::ui::UiCommitCoordinator> m_snapshotCoordinator;
        bool m_snapshotCaptureLease = false;
        bool m_snapshotClosing = false;
        bool m_cancelingSnapshotWork = false;
        QPointer<QTableView> m_table;
        QToolButton* m_moreButton = nullptr; // 自适应收纳入口，窄表格才显示。
        QMenu* m_moreMenu = nullptr; // 按需重建的动作镜像，原按钮继续持有业务状态。
        QList<QPointer<QAbstractButton>> m_overflowButtons; // 当前被收纳的原控件，销毁后自动失效。
        QPointer<QTableView> m_comparisonOverlay;
        QPointer<TableComparisonModel> m_comparisonModel;
        QPointer<QTableView> m_pauseOverlay;
        QPointer<TablePausedSnapshotModel> m_pauseModel;
        TableFrozenPaneController* m_frozenPaneController = nullptr;
        QVector<TableSnapshot> m_snapshots;
        QVector<quint64> m_selectedSnapshotSequences;
        QSet<quint64> m_cleanupSelections;
        QSet<int> m_ignoredSourceColumns;
        QHash<quint64, QToolButton*> m_snapshotButtons;
        QVector<QPointer<QWidget>> m_hiddenSourceViewportWidgets;
        quint64 m_nextSnapshotOrdinal = 0;
        Qt::ScrollBarPolicy m_originalHorizontalScrollBarPolicy = Qt::ScrollBarAsNeeded;
        Qt::ScrollBarPolicy m_originalVerticalScrollBarPolicy = Qt::ScrollBarAsNeeded;
        bool m_originalTablePaintingSuspended = false;
        bool m_originalHorizontalHeaderHidden = false;
        bool m_originalVerticalHeaderHidden = false;
        bool m_originalViewportOpaquePaint = false;
        bool m_cleanupMode = false;
        bool m_inComparison = false;
        bool m_refreshPaused = false;
        bool m_snapshotCaptureInProgress = false;
        bool m_comparisonInProgress = false;
        bool m_pauseCaptureInProgress = false;
        bool m_snapshotLayoutPending = false;
        TableActionBarMode m_mode = TableActionBarMode::Full;
        QToolButton* m_copyAllButton = nullptr;
        QToolButton* m_exportButton = nullptr;
        QToolButton* m_freezePaneButton = nullptr;
        QToolButton* m_pauseRefreshButton = nullptr;
        QMenu* m_freezePaneMenu = nullptr;
        QPointer<QAbstractItemView> m_freezeMenuSource;
        bool m_freezeMenuBarrierActive = false;
        QLabel* m_freezeRowsLabel = nullptr;
        QLabel* m_freezeColumnsLabel = nullptr;
        QSpinBox* m_freezeRowsSpin = nullptr;
        QSpinBox* m_freezeColumnsSpin = nullptr;
        QPushButton* m_applyFreezeCountsButton = nullptr;
        QAction* m_freezeCurrentRowAction = nullptr;
        QAction* m_freezeCurrentColumnAction = nullptr;
        QAction* m_freezeCurrentCellAction = nullptr;
        QAction* m_unfreezeRowsAction = nullptr;
        QAction* m_unfreezeColumnsAction = nullptr;
        QAction* m_unfreezeAllAction = nullptr;
        QToolButton* m_addSnapshotButton = nullptr;
        QToolButton* m_cleanupButton = nullptr;
        QToolButton* m_doneCleanupButton = nullptr;
        QToolButton* m_deleteSelectedButton = nullptr;
        QToolButton* m_clearAllButton = nullptr;
        QToolButton* m_ignoreColumnsButton = nullptr;
        QToolButton* m_currentViewButton = nullptr;
        QToolButton* m_compareViewButton = nullptr;
        QCheckBox* m_differenceOnlyCheckBox = nullptr;
        QScrollArea* m_snapshotScrollArea = nullptr;
        QWidget* m_snapshotContent = nullptr;
        QHBoxLayout* m_snapshotLayout = nullptr;
    };

    TableActionBar* actionBarForTable(QTableView* tableView)
    {
        if (tableView == nullptr)
        {
            return nullptr;
        }
        return dynamic_cast<TableActionBar*>(tableView->findChild<QObject*>(
            QString::fromLatin1(kActionBarProperty),
            Qt::FindDirectChildrenOnly));
    }

    void installActionBar(QTableView* tableView)
    {
        if (tableView == nullptr || ks::ui::TableActionBarHostFor(tableView) == nullptr)
        {
            return;
        }
        const TableActionBarMode mode = ks::ui::EffectiveTableActionBarMode(tableView);
        TableActionBar* actionBar = actionBarForTable(tableView);
        if (actionBar == nullptr)
        {
            if (mode == TableActionBarMode::None)
            {
                ks::ui::TableActionBarHostFor(tableView)->setTopActionBarHeight(0);
                return;
            }
            actionBar = new TableActionBar(tableView, mode);
        }
        actionBar->setMode(mode);
        actionBar->updatePosition();
    }

    // applyContextMenuStyle 作用：为全局创建或扩展的菜单补齐不透明主题样式。
    void applyContextMenuStyle(QMenu* menu)
    {
        if (menu != nullptr && menu->styleSheet().trimmed().isEmpty())
        {
            menu->setStyleSheet(KswordTheme::ContextMenuStyle());
        }
    }

    // 输入菜单、表格和右键单元格；补缺失能力，行操作继续使用已有共享实现。
    void populateTableContextActions(
        QMenu* menu,
        QTableView* tableView,
        const QModelIndex& clickedIndex)
    {
        const QPointer<QTableView> guardedTable(tableView); // 保护菜单打开期间的来源表。
        // exportDisabled：表格声明 ksword_table_export_disabled 时不提供共享导出
        // （例如持久化内容管理器，避免文件对话框写注册表）；属性默认不存在，其余表格行为不变。
        const bool exportDisabled = tableView != nullptr
            && tableView->property("ksword_table_export_disabled").toBool();
        // exportRows：共享导出回调；关闭导出时保持为空，共享菜单据此不追加导出项。
        std::function<void()> exportRows;
        if (!exportDisabled)
        {
            exportRows = [guardedTable]()
            {
                if (!guardedTable.isNull())
                {
                    exportSelectedRowsToTsv(guardedTable.data());
                }
            };
        }
        ks::ui::PopulateTableContextMenu(
            menu,
            tableView,
            clickedIndex,
            tableView && tableView->selectionModel() &&
                (tableView->selectionModel()->hasSelection() ||
                    (tableView->currentIndex().isValid() && !isRowHiddenByFilter(tableView, tableView->currentIndex().row()))),
            [guardedTable]()
            {
                if (!guardedTable.isNull())
                {
                    copySelectedRowsToClipboard(guardedTable.data());
                }
            },
            std::move(exportRows));
    }

    // showStandardTableContextMenu 作用：显示无业务右键表格使用的单元格/行复制和导出菜单。
    void showStandardTableContextMenu(
        QTableView* tableView,
        const QPoint& globalPosition,
        const QModelIndex& clickedIndex)
    {
        if (tableView == nullptr)
        {
            return;
        }

        QMenu menu(tableView);
        menu.setProperty(kStandardContextMenuProperty, true);
        applyContextMenuStyle(&menu);
        populateTableContextActions(&menu, tableView, clickedIndex);
        menu.exec(globalPosition);
    }

    // appendTableContextActions 作用：向业务右键菜单补齐未声明的共享复制和导出能力。
    void appendTableContextActions(
        QMenu* menu,
        QTableView* contextTableView,
        const QModelIndex& clickedIndex)
    {
        if (menu == nullptr || menu->property(kStandardContextMenuProperty).toBool())
        {
            return;
        }
        populateTableContextActions(menu, contextTableView, clickedIndex);
    }

    void selectContextRow(QTableView* tableView, const QModelIndex& clickedIndex)
    {
        if (tableView == nullptr || !clickedIndex.isValid() || tableView->selectionModel() == nullptr)
        {
            return;
        }

        if (!isRowHiddenByFilter(tableView, clickedIndex.row()) &&
            tableView->selectionModel()->rowIntersectsSelection(clickedIndex.row(), clickedIndex.parent()))
        {
            tableView->selectionModel()->setCurrentIndex(clickedIndex, QItemSelectionModel::NoUpdate);
            return;
        }

        tableView->selectionModel()->setCurrentIndex(
            clickedIndex,
            QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
    }

    // 全局发现只是兼容适配层；实际模型、列能力由每张表的宿主维护。
    void configureTable(QTableView* tableView)
    {
        const QPointer<QTableView> target(tableView);
        if (auto* const host = ks::ui::ResultTableHost::ensure(tableView))
        {
            host->refresh();
        }
        // 宿主只初始化一次交互，后续 Resize/LayoutRequest 仍需同步操作条几何。
        // 沿用合并队列，等原生视口/表头/冻结区域完成布局后再定位，不重配模型或主题。
        if (target)
        {
            if (TableActionBar* actionBar = actionBarForTable(target.data()))
            {
                actionBar->updatePosition();
            }
        }
    }

    class GlobalTableInteractionSupportFilter final : public QObject
    {
    public:
        explicit GlobalTableInteractionSupportFilter(QObject* parentObject)
            : QObject(parentObject)
        {
        }

        // Keep discovery and later resize work outside Show/repolish recursion.
        // The ordinary-window paint gate below lets this original queue finish
        // before drawing a newly visible table with its final reserved space.
        void scheduleTableConfiguration(QTableView* tableView)
        {
            if (!tableView) return;
            if (!tableView->property(kInitialConfigurationProperty).toBool()) m_hasInitialPending = true;
            const auto previous = m_pendingTables.constFind(tableView);
            if (previous != m_pendingTables.cend() && previous.value()) return;
            const QPointer<QTableView> guardedTable(tableView);
            m_pendingTables.insert(tableView, guardedTable);
            // 队列由映射独立跟踪，避免每次排队都向应用事件过滤器发送属性变化。
            QTimer::singleShot(0, this, [this, guardedTable, tableView]()
            {
                const auto pending = m_pendingTables.constFind(tableView);
                if (pending == m_pendingTables.cend() || pending.value() != guardedTable) return;
                m_pendingTables.remove(tableView);
                if (guardedTable)
                {
                    configureTable(guardedTable.data());
                }
            });
        }

    protected:
        bool eventFilter(QObject* watchedObject, QEvent* eventObject) override
        {
            if (eventObject == nullptr)
            {
                return QObject::eventFilter(watchedObject, eventObject);
            }

            if (eventObject->type() == initialTablePaintReadyEventType())
            {
                const QPointer<QWidget> window(qobject_cast<QWidget*>(watchedObject));
                if (window)
                {
                    window->setProperty(kInitialPaintWaitingProperty, false);
                    if (window) window->setProperty(kInitialPaintReleasedProperty, true);
                    if (window && window->isWindow() && window->isVisible())
                        QCoreApplication::postEvent(window.data(), new QEvent(QEvent::UpdateRequest),
                            Qt::LowEventPriority);
                }
                return true;
            }

            if (eventObject->type() == QEvent::UpdateRequest)
            {
                auto* window = qobject_cast<QWidget*>(watchedObject);
                if (window && window->isWindow() && window->isVisible()
                    && window->windowType() != Qt::Popup && window->windowType() != Qt::ToolTip)
                {
                    if (deferPendingConfigurations(window)) return true;
                }
            }

            if (eventObject->type() == QEvent::Show)
            {
                // shownMenu 用途：识别业务代码刚刚显示的右键菜单。
                QMenu* shownMenu = qobject_cast<QMenu*>(watchedObject);
                if (shownMenu != nullptr)
                {
                    // contextItemView 用途：绑定当前菜单到最近一次表格或树右键来源。
                    QAbstractItemView* contextItemView = m_pendingContextItemView.data();
                    QTableView* contextTableView =
                        qobject_cast<QTableView*>(contextItemView);
                    // 表头菜单只使用刷新屏障；列显隐/排序菜单不混入正文复制项。
                    if (m_pendingContextIsTableBody)
                    {
                        appendTableContextActions(shownMenu, contextTableView, m_pendingContextCell);
                    }
                    if (contextItemView != nullptr)
                    {
                        // 同一个菜单对象一次显示只登记一次；Hide/销毁都会解除刷新屏障。
                        if (!m_openContextMenuItemViews.contains(shownMenu))
                        {
                            m_openContextMenuItemViews.insert(shownMenu, contextItemView);
                            beginItemViewContextMenu(contextItemView);

                            // 菜单可被不同视图复用；销毁时读取当下映射，避免旧连接解除新视图深度。
                            QObject::connect(
                                shownMenu,
                                &QObject::destroyed,
                                this,
                                [this, shownMenu]()
                                {
                                    const auto menuIterator =
                                        m_openContextMenuItemViews.find(shownMenu);
                                    if (menuIterator != m_openContextMenuItemViews.end())
                                    {
                                        const QPointer<QAbstractItemView> guardedItemView =
                                            menuIterator.value();
                                        m_openContextMenuItemViews.erase(menuIterator);
                                        endItemViewContextMenu(guardedItemView.data());
                                    }
                                });
                        }
                        m_pendingContextItemView.clear();
                        m_pendingContextCell = QPersistentModelIndex();
                        m_pendingContextIsTableBody = false;
                        ++m_pendingContextSequence;
                    }
                }
            }
            else if (eventObject->type() == QEvent::Hide)
            {
                // hiddenMenu 用途：业务菜单退出嵌套事件循环后释放对应表格的 UI 提交屏障。
                QMenu* hiddenMenu = qobject_cast<QMenu*>(watchedObject);
                if (hiddenMenu != nullptr)
                {
                    const auto menuIterator = m_openContextMenuItemViews.find(hiddenMenu);
                    if (menuIterator != m_openContextMenuItemViews.end())
                    {
                        const QPointer<QAbstractItemView> guardedItemView = menuIterator.value();
                        m_openContextMenuItemViews.erase(menuIterator);
                        endItemViewContextMenu(guardedItemView.data());
                    }
                }
            }

            const QEvent::Type eventType = eventObject->type(); // 只处理会影响表格的事件。
            switch (eventType)
            {
            case QEvent::ContextMenu:
            case QEvent::Paint:
            case QEvent::UpdateRequest:
            case QEvent::Show:
            case QEvent::Polish:
            case QEvent::LayoutRequest:
            case QEvent::StyleChange:
            case QEvent::Resize:
            case QEvent::KeyPress:
                break;
            default:
                return false;
            }

            // 普通布局、按键和绘制不需要查找右键菜单的来源视图。
            QAbstractItemView* const contextItemView = eventType == QEvent::ContextMenu
                ? itemViewForEventObject(watchedObject) : nullptr;
            if (contextItemView != nullptr)
            {
                // 业务菜单显示前记录来源；QTableView 与 QTreeView 共用同一生命周期屏障。
                m_pendingContextItemView = contextItemView;
                QTableView* contextTable = tableForEventObject(watchedObject); // 表头与正文分开。
                m_pendingContextIsTableBody = contextTable != nullptr;
                m_pendingContextCell = QPersistentModelIndex();
                if (contextTable != nullptr)
                {
                    const auto* contextEvent = static_cast<QContextMenuEvent*>(eventObject);
                    const QPoint position = watchedObject == contextTable
                        ? contextTable->viewport()->mapFrom(contextTable, contextEvent->pos())
                        : contextEvent->pos(); // 转成视口坐标再命中实际列。
                    m_pendingContextCell = contextEvent->reason() == QContextMenuEvent::Keyboard
                        ? contextTable->currentIndex() : contextTable->indexAt(position);
                }
                ++m_pendingContextSequence;
                const unsigned long long pendingContextSequence = m_pendingContextSequence;
                QTimer::singleShot(0, this, [this, pendingContextSequence]()
                    {
                        if (m_pendingContextSequence == pendingContextSequence)
                        {
                            m_pendingContextItemView.clear();
                            m_pendingContextCell = QPersistentModelIndex();
                            m_pendingContextIsTableBody = false;
                        }
                    });
            }

            QTableView* tableView = tableForEventObject(watchedObject);
            if (tableView == nullptr)
            {
                // 树形视图不适用下面那条按扁平行号工作的表格路径，但 Ctrl+C 不该因此变成死键。
                // 全局表格设施此前只认 QTableView，于是句柄树、设备树、内核对象树、文件占用树等
                // 一大批列表按 Ctrl+C 毫无反应——用户对着一张能多选的列表复制不出任何东西。
                if (eventType == QEvent::KeyPress)
                {
                    auto* treeKeyEvent = static_cast<QKeyEvent*>(eventObject);
                    if (treeKeyEvent->matches(QKeySequence::Copy))
                    {
                        if (QTreeView* treeView =
                                qobject_cast<QTreeView*>(itemViewForEventObject(watchedObject)))
                        {
                            copySelectedTreeRowsToClipboard(treeView);
                            treeKeyEvent->accept();
                            return true;
                        }
                    }
                }
                return QObject::eventFilter(watchedObject, eventObject);
            }

            if ((eventType == QEvent::Paint || eventType == QEvent::UpdateRequest) &&
                watchedObject == tableView->viewport() && tableView->property(
                    ks::ui::visible_table_detail::ComparisonSourceActiveProperty).toBool())
            {
                if (TableActionBar* actionBar = actionBarForTable(tableView))
                {
                    actionBar->updatePosition();
                }
            }
            if (eventType == QEvent::ContextMenu && tableView->property(kComparisonActiveProperty).toBool())
            {
                auto* contextMenuEvent = static_cast<QContextMenuEvent*>(eventObject);
                const QModelIndex clickedIndex = m_pendingContextCell; // 比对视图也复制实际命中格。
                selectContextRow(tableView, clickedIndex);
                showStandardTableContextMenu(tableView, contextMenuEvent->globalPos(), clickedIndex);
                contextMenuEvent->accept();
                return true;
            }
            if (eventType == QEvent::Show ||
                eventType == QEvent::Polish ||
                eventType == QEvent::LayoutRequest ||
                eventType == QEvent::StyleChange ||
                eventType == QEvent::Resize)
            {
                scheduleTableConfiguration(tableView);
            }
            else if (eventType == QEvent::KeyPress)
            {
                auto* keyEvent = static_cast<QKeyEvent*>(eventObject);
                if (keyEvent->matches(QKeySequence::Copy))
                {
                    copySelectedRowsToClipboard(tableView);
                    keyEvent->accept();
                    return true;
                }
                if ((keyEvent->key() == Qt::Key_Return ||
                        keyEvent->key() == Qt::Key_Enter ||
                        keyEvent->key() == Qt::Key_Space) &&
                    tableView->property(kComparisonActiveProperty).toBool())
                {
                    keyEvent->accept();
                    return true;
                }
            }
            else if (eventType == QEvent::ContextMenu)
            {
                auto* contextMenuEvent = static_cast<QContextMenuEvent*>(eventObject);
                const QModelIndex clickedIndex = m_pendingContextCell; // 空白点击保持无效，键盘用当前格。
                selectContextRow(tableView, clickedIndex);

                // 在事件发生时判断当前策略，不能在构造期把 Default 改成 Custom
                // 并接上通用菜单：页面随后接入的业务菜单会被先弹出的复制菜单遮住。
                if (tableView->contextMenuPolicy() == Qt::DefaultContextMenu)
                {
                    showStandardTableContextMenu(tableView, contextMenuEvent->globalPos(), clickedIndex);
                    contextMenuEvent->accept();
                    return true;
                }
            }

            return QObject::eventFilter(watchedObject, eventObject);
        }

    private:
        bool deferPendingConfigurations(QWidget* window)
        {
            bool initialPending = false;
            bool unfinished = false;
            if (m_hasInitialPending)
            {
                for (const auto& table : m_pendingTables)
                {
                    if (!table || table->property(kInitialConfigurationProperty).toBool()) continue;
                    unfinished = true;
                    if (table->isVisible() && table->window() == window && table->model()
                        && ks::ui::TableActionBarHostFor(table.data())
                        && ks::ui::EffectiveTableActionBarMode(table.data()) != TableActionBarMode::None
                        && !table->property("KSWORD_TABLE_INTERACTION_FROZEN_PANE_AUXILIARY").toBool()
                        && !table->property("ksword_detail_keep_layout").toBool()
                        && !ks::ui::PreservesCustomTablePresentation(table.data()))
                    {
                        initialPending = true;
                        break;
                    }
                }
            }
            m_hasInitialPending = unfinished;
            const QPointer<QWidget> scope(window);
            if (!initialPending)
            {
                if (window->property(kInitialPaintWaitingProperty).toBool())
                    window->setProperty(kInitialPaintWaitingProperty, false);
                if (scope && window->property(kInitialPaintReleasedProperty).toBool())
                    window->setProperty(kInitialPaintReleasedProperty, false);
                return scope.isNull();
            }
            // Never wait for business/model results or keep delaying a refused
            // configuration. One queue boundary releases this batch even if a
            // callback leaves a new discovery request pending.
            if (window->property(kInitialPaintReleasedProperty).toBool()) return false;
            if (!window->property(kInitialPaintWaitingProperty).toBool())
            {
                window->setProperty(kInitialPaintWaitingProperty, true);
                if (scope)
                    QCoreApplication::postEvent(scope.data(), new QEvent(initialTablePaintReadyEventType()),
                        Qt::LowEventPriority);
            }
            return true;
        }

        QHash<QTableView*, QPointer<QTableView>> m_pendingTables; // Existing requests only; no widget-tree scan.
        bool m_hasInitialPending = false; // Hot refresh queues do not scan on every window update.

        // m_pendingContextItemView 用途：保存当前业务右键菜单应绑定的表格或树来源。
        QPointer<QAbstractItemView> m_pendingContextItemView;
        QPersistentModelIndex m_pendingContextCell; // 本次正文右键的单元格身份。
        bool m_pendingContextIsTableBody = false; // 防止给表头/工具菜单添加单元格动作。
        // m_pendingContextSequence 用途：区分连续右键事件，保证延迟清理仅影响同一次事件。
        unsigned long long m_pendingContextSequence = 0ULL;
        // m_openContextMenuItemViews 用途：把当前可见业务菜单绑定到触发它的表格或树。
        QHash<QMenu*, QPointer<QAbstractItemView>> m_openContextMenuItemViews;
    };
}

namespace ks::ui
{
    QVector<PageSearchBodyText> ColdCompactTableActionBody(const QString& targetPrefix)
    {
        if (targetPrefix.isEmpty()) return {};
        return {
            {localizedSourceText(kCopyAllSource), targetPrefix + QLatin1String(kCopyAllTargetSuffix), {}, true},
            {localizedSourceText(kExportSource), targetPrefix + QLatin1String(kExportTargetSuffix), {}, true}
        };
    }

    void SetCompactTableSearchTargetPrefix(QTableView* tableView, const QString& targetPrefix)
    {
        if (!tableView || targetPrefix.isEmpty()) return;
        const QPointer<QTableView> owner(tableView);
        tableView->setProperty(kSearchTargetPrefixProperty, targetPrefix);
        if (owner)
            if (auto* bar = actionBarForTable(owner.data())) bar->setSearchTargetPrefix(targetPrefix);
    }

    // 宿主复用原有功能实现，避免迁移时丢失冻结、暂停、快照比较或搜索能力。
    bool IsTablePresentationPreparing(const QTableView* tableView)
    {
        for (const QWidget* owner = tableView; owner != nullptr; owner = owner->parentWidget())
            if (owner->property(TablePresentationPreparingProperty).toBool()) return true;
        return false;
    }

    void ConfigureResultTableInteractions(
        QTableView* tableView,
        const ResultTableCapabilities& capabilities)
    {
        if (tableView == nullptr || tableView->model() == nullptr)
        {
            return;
        }
        const QPointer<QTableView> target(tableView);
        ApplyTablePresentation(tableView, capabilities.normalizeHeader);
        auto* const tableWidget = qobject_cast<QTableWidget*>(tableView);
        if (capabilities.headerClickSorting.has_value())
        {
            SetTableHeaderClickSortingEnabled(tableWidget, *capabilities.headerClickSorting);
        }
        InstallTableHeaderClickSorting(tableWidget);
        if (capabilities.actionBar.has_value())
        {
            SetTableActionBarMode(tableView, *capabilities.actionBar);
        }
        installActionBar(tableView);
        InstallTableSearchSupport(tableView);
        RefreshTableSearchSupport(tableView);
        if (target) target->setProperty(kInitialConfigurationProperty, true);
    }

    void OpenProcessDetailByPid(const quint32 pid)
    {
        if (pid == 0U)
        {
            return;
        }

        for (QWidget* topLevelWidget : QApplication::topLevelWidgets())
        {
            if (topLevelWidget != nullptr &&
                QMetaObject::invokeMethod(
                    topLevelWidget,
                    "openProcessDetailByPid",
                    Qt::QueuedConnection,
                    Q_ARG(quint32, pid)))
            {
                return;
            }
        }
    }

    void OpenProcessDetailByIdentity(
        const quint32 pid,
        const quint64 creationTime100ns)
    {
        // 历史记录不得静默退化为纯 PID，否则 PID 复用后可能打开无关进程。
        if (pid == 0U || creationTime100ns == 0U)
        {
            return;
        }

        // topLevelWidget：逐个寻找拥有 identity-aware 槽的主窗口实例。
        for (QWidget* topLevelWidget : QApplication::topLevelWidgets())
        {
            if (topLevelWidget != nullptr &&
                QMetaObject::invokeMethod(
                    topLevelWidget,
                    "openProcessDetailByIdentity",
                    Qt::QueuedConnection,
                    Q_ARG(quint32, pid),
                    Q_ARG(quint64, creationTime100ns)))
            {
                return;
            }
        }
    }

    void InstallGlobalTableInteractionSupport(QApplication* appInstance)
    {
        if (appInstance == nullptr || appInstance->property(kInstalledProperty).toBool())
        {
            return;
        }

        ks::ui::UiCommitCoordinator::forApplication(appInstance);
        InstallGlobalTablePresentation(appInstance);
        auto* filter = new GlobalTableInteractionSupportFilter(appInstance);
        appInstance->installEventFilter(filter);
        appInstance->setProperty(kInstalledProperty, true);

        for (QWidget* widget : appInstance->allWidgets())
        {
            filter->scheduleTableConfiguration(qobject_cast<QTableView*>(widget));
        }
    }

    bool DeferTableUiCommitIfContextMenuOpen(
        QObject* owner,
        const QString& commitKey,
        const QList<QTableView*>& tableList,
        std::function<void()> commitAction)
    {
        QList<QAbstractItemView*> itemViewList;
        itemViewList.reserve(tableList.size());
        for (QTableView* tableView : tableList)
        {
            itemViewList.push_back(tableView);
        }
        UiCommitCoordinator* const coordinator = UiCommitCoordinator::forApplication();
        return coordinator != nullptr && coordinator->deferIfBlocked(
            owner, commitKey, itemViewList, std::move(commitAction));
    }

    bool IsTableUiCommitBlockedByContextMenu(
        const QList<QTableView*>& tableList)
    {
        QList<QAbstractItemView*> itemViewList;
        itemViewList.reserve(tableList.size());
        for (QTableView* tableView : tableList)
        {
            itemViewList.push_back(tableView);
        }
        return IsItemViewUiCommitBlockedByContextMenu(itemViewList);
    }

    bool DeferTablePresentationIfValueCaptureOpen(
        QObject* owner,
        const QString& commitKey,
        const QList<QTableView*>& tableList,
        std::function<void()> commitAction)
    {
        QList<QAbstractItemView*> views;
        views.reserve(tableList.size());
        for (QTableView* const table : tableList) views.append(table);
        auto* const coordinator = UiCommitCoordinator::forApplication();
        return coordinator != nullptr && coordinator->deferPresentationIfBlocked(
            owner, commitKey, views, std::move(commitAction));
    }

    bool DeferItemViewUiCommitIfContextMenuOpen(
        QObject* owner,
        const QString& commitKey,
        const QList<QAbstractItemView*>& itemViewList,
        std::function<void()> commitAction)
    {
        UiCommitCoordinator* const coordinator = UiCommitCoordinator::forApplication();
        return coordinator != nullptr && coordinator->deferIfBlocked(
            owner, commitKey, itemViewList, std::move(commitAction));
    }

    bool DeferUiCommitIfComboBoxPopupOpen(
        QObject* owner,
        const QString& commitKey,
        std::function<void()> commitAction)
    {
        // 视图集合留空：该入口不重建表格，屏障只由下拉框弹层和左 Ctrl 决定。
        UiCommitCoordinator* const coordinator = UiCommitCoordinator::forApplication();
        return coordinator != nullptr && coordinator->deferIfBlocked(
            owner, commitKey, {}, std::move(commitAction));
    }

    bool IsItemViewUiCommitBlockedByContextMenu(
        const QList<QAbstractItemView*>& itemViewList)
    {
        UiCommitCoordinator* const coordinator = UiCommitCoordinator::forApplication();
        return coordinator != nullptr && coordinator->isBlocked(itemViewList);
    }
}
