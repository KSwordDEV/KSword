#include "../UI/KeyboardItemActivation.h"
#include "../UI/StructuredFieldView.h"
#include "ServiceDock.Internal.h"
#include "../UI/PageControlStyle.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/FlowLayout.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/VisibleTableWidget.h"
#include "../UI/TableInteractionSupport.h"
#include "../UI/TableRowFilterSupport.h"
#include "../Internationalization/LanguageManager.h"
#include "../theme.h"

using namespace service_dock_detail;

namespace
{
    class ServiceNameItem final : public QTableWidgetItem
    {
    public:
        explicit ServiceNameItem(const QString& text) : QTableWidgetItem(text)
        { setFlags(flags() & ~Qt::ItemIsEditable); setToolTip(text); }
        bool operator<(const QTableWidgetItem& other) const override
        {
            if (tableWidget() && tableWidget()->property("service_preset_sort").toBool())
                return data(Qt::UserRole + 93).toInt() < other.data(Qt::UserRole + 93).toInt();
            return QTableWidgetItem::operator<(other);
        }
    };

    // createServiceTable 作用：创建服务主列表控件并配置列结构。
    QTableWidget* createServiceTable(QWidget* parentWidget)
    {
        QTableWidget* tableWidget = new ks::ui::VisibleTableWidget(parentWidget);
        // 服务现场清单有运行状态及配置变化，需要保留完整快照/对比能力。
        ks::ui::SetTableActionBarMode(tableWidget, ks::ui::TableActionBarMode::Full);
        tableWidget->setColumnCount(ServiceDock::toServiceColumn(ServiceDock::ServiceColumn::Count));
        tableWidget->setHorizontalHeaderLabels({
            QStringLiteral("服务名"),
            QStringLiteral("显示名"),
            QStringLiteral("状态"),
            QStringLiteral("启动类型"),
            QStringLiteral("PID"),
            QStringLiteral("账户"),
            QStringLiteral("风险")
            });
        tableWidget->setSelectionBehavior(QAbstractItemView::SelectRows);
        tableWidget->setSelectionMode(QAbstractItemView::SingleSelection);
        tableWidget->setEditTriggers(QAbstractItemView::NoEditTriggers);
        tableWidget->setContextMenuPolicy(Qt::CustomContextMenu);
        tableWidget->setAlternatingRowColors(true);
        tableWidget->setWordWrap(false);
        tableWidget->verticalHeader()->setVisible(false);
        tableWidget->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
        tableWidget->horizontalHeader()->setSectionResizeMode(
            ServiceDock::toServiceColumn(ServiceDock::ServiceColumn::Risk),
            QHeaderView::Stretch);
        tableWidget->setColumnWidth(ServiceDock::toServiceColumn(ServiceDock::ServiceColumn::Name), 180);
        tableWidget->setColumnWidth(ServiceDock::toServiceColumn(ServiceDock::ServiceColumn::DisplayName), 220);
        tableWidget->setColumnWidth(ServiceDock::toServiceColumn(ServiceDock::ServiceColumn::State), 100);
        tableWidget->setColumnWidth(ServiceDock::toServiceColumn(ServiceDock::ServiceColumn::StartType), 120);
        tableWidget->setColumnWidth(ServiceDock::toServiceColumn(ServiceDock::ServiceColumn::Pid), 80);
        tableWidget->setColumnWidth(ServiceDock::toServiceColumn(ServiceDock::ServiceColumn::Account), 190);
        return tableWidget;
    }

    // createReadOnlyEditorPage 作用：创建“只读文本编辑器页签”。


    // makeVerticalSeparator 作用：生成工具栏纵向分隔线，提升视觉层次。
    // 调用方式：在两组工具控件之间 addWidget；传入 parentWidget 为工具栏容器，返回占位控件。
    QWidget* makeVerticalSeparator(QWidget* parentWidget)
    {
        // hostWidget：与工具按钮等高的占位；换行布局按行顶对齐，由它保证细线上下居中。
        QWidget* hostWidget = new QWidget(parentWidget);
        hostWidget->setFixedSize(1, 28);

        // lineWidget：实际可见的 20px 细线。
        QWidget* lineWidget = new QWidget(hostWidget);
        lineWidget->setGeometry(0, 4, 1, 20);
        // 分隔线用动态 token 取色，主题切换时无需重新下发样式。
        lineWidget->setStyleSheet(
            QStringLiteral("background-color:%1;").arg(KswordTheme::BorderHex()));
        return hostWidget;
    }

    // buildDetailSectionText 作用：用统一标题包裹一段详情文本，便于合并多个主题块。

}

int ServiceDock::toServiceColumn(const ServiceColumn column)
{
    return static_cast<int>(column);
}

void ServiceDock::initializeUi()
{
    m_rootLayout = new QVBoxLayout(this);
    m_rootLayout->setContentsMargins(6, 6, 6, 6);
    ks::ui::StyleWorkspaceContentFrame(this); // 服务主页面直接承接ADS导航，使用页根外角。
    m_rootLayout->setSpacing(6);

    initializeToolbar();
    initializeContent();

    m_rootLayout->addWidget(m_toolbarWidget, 0);
    m_rootLayout->addWidget(m_contentSplitter, 1);
}

void ServiceDock::initializeToolbar()
{
    m_toolbarWidget = new QWidget(this);
    // 控件间距 8px、行距 6px；宽度不够时整项换到下一行，按钮文字不被裁切。
    m_toolbarLayout = new ks::ui::FlowLayout(m_toolbarWidget, 0, 8, 6);

    // 基础刷新按钮组：
    // - 全量刷新与当前服务刷新拆分，避免误触全局重扫。
    m_refreshAllButton = new QToolButton(m_toolbarWidget);
    m_refreshAllButton->setIcon(createBlueIcon(":/Icon/process_refresh.svg", KswordTheme::CompactIconSize()));
    KswordTheme::ApplyCompactIconButtonMetrics(m_refreshAllButton);
    m_refreshAllButton->setToolTip(QStringLiteral("刷新全部服务列表"));

    m_refreshCurrentButton = new QToolButton(m_toolbarWidget);
    m_refreshCurrentButton->setIcon(createBlueIcon(":/Icon/process_details.svg", KswordTheme::CompactIconSize()));
    KswordTheme::ApplyCompactIconButtonMetrics(m_refreshCurrentButton);
    m_refreshCurrentButton->setToolTip(QStringLiteral("刷新当前选中服务详情"));

    // 服务控制按钮组：
    // - 全部使用图标按钮；
    // - 具体释义通过 tooltip 提示。
    m_startButton = new QToolButton(m_toolbarWidget);
    m_startButton->setIcon(createBlueIcon(":/Icon/process_start.svg", KswordTheme::CompactIconSize()));
    KswordTheme::ApplyCompactIconButtonMetrics(m_startButton);
    m_startButton->setToolTip(QStringLiteral("启动当前服务"));

    m_stopButton = new QToolButton(m_toolbarWidget);
    m_stopButton->setIcon(createBlueIcon(":/Icon/process_terminate.svg", KswordTheme::CompactIconSize()));
    KswordTheme::ApplyCompactIconButtonMetrics(m_stopButton);
    m_stopButton->setToolTip(QStringLiteral("停止当前服务（高风险动作）"));

    m_pauseButton = new QToolButton(m_toolbarWidget);
    m_pauseButton->setIcon(createBlueIcon(":/Icon/process_pause.svg", KswordTheme::CompactIconSize()));
    KswordTheme::ApplyCompactIconButtonMetrics(m_pauseButton);
    m_pauseButton->setToolTip(QStringLiteral("暂停当前服务"));

    m_continueButton = new QToolButton(m_toolbarWidget);
    m_continueButton->setIcon(createBlueIcon(":/Icon/process_resume.svg", KswordTheme::CompactIconSize()));
    KswordTheme::ApplyCompactIconButtonMetrics(m_continueButton);
    m_continueButton->setToolTip(QStringLiteral("继续当前服务"));

    // 快捷筛选按钮组：
    // - 使用短文本筛选片，避免把“启动/停止服务”的动作图标复用成筛选含义；
    // - checkable 形式可直观看到过滤状态。
    m_runningOnlyButton = new QToolButton(m_toolbarWidget);
    m_runningOnlyButton->setCheckable(true);
    m_runningOnlyButton->setText(QStringLiteral("运行中"));
    m_runningOnlyButton->setToolButtonStyle(Qt::ToolButtonTextOnly);
    m_runningOnlyButton->setFixedHeight(28);
    m_runningOnlyButton->setToolTip(QStringLiteral("仅显示运行中服务"));

    m_autoStartOnlyButton = new QToolButton(m_toolbarWidget);
    m_autoStartOnlyButton->setCheckable(true);
    m_autoStartOnlyButton->setText(QStringLiteral("仅自动启动"));
    m_autoStartOnlyButton->setToolButtonStyle(Qt::ToolButtonTextOnly);
    m_autoStartOnlyButton->setFixedHeight(28);
    m_autoStartOnlyButton->setToolTip(QStringLiteral("仅显示自动启动服务"));

    m_riskOnlyButton = new QToolButton(m_toolbarWidget);
    m_riskOnlyButton->setCheckable(true);
    m_riskOnlyButton->setText(QStringLiteral("风险"));
    m_riskOnlyButton->setToolButtonStyle(Qt::ToolButtonTextOnly);
    m_riskOnlyButton->setFixedHeight(28);
    m_riskOnlyButton->setToolTip(QStringLiteral("仅显示带风险标签的服务"));

    // 文本过滤与排序：
    // - 关键词覆盖服务名/显示名/描述/路径/账户；
    // - 排序模式用于快速调整关注视角。
    m_filterEdit = new QLineEdit(m_toolbarWidget);
    m_filterEdit->setPlaceholderText(QStringLiteral("过滤：服务名/显示名/描述/路径/账户"));
    m_filterEdit->setToolTip(QStringLiteral("支持关键字模糊匹配"));
    ks::ui::StyleSearchField(m_filterEdit);
    m_filterEdit->setMinimumWidth(220); // 换行布局按最小宽度给位置，保证占位说明大体可读。

    m_sortCombo = new QComboBox(m_toolbarWidget);
    ks::ui::StylePrimaryCombo(m_sortCombo);
    m_sortCombo->addItem(QStringLiteral("名称升序"), static_cast<int>(SortMode::NameAsc));
    m_sortCombo->addItem(QStringLiteral("运行中优先"), static_cast<int>(SortMode::StatePriority));
    m_sortCombo->addItem(QStringLiteral("自动启动优先"), static_cast<int>(SortMode::StartTypePriority));
    m_sortCombo->setToolTip(QStringLiteral("切换服务列表排序方式"));

    // 启动类型修改控件：
    // - 标签写明这里修改所选服务，与左侧的筛选、排序区分；
    // - 通过下拉选择目标类型，右侧“应用”按钮执行变更；
    // - 三个控件放进同一容器，换行时保持相邻。
    QWidget* startTypeGroup = new QWidget(m_toolbarWidget);
    QHBoxLayout* startTypeLayout = new QHBoxLayout(startTypeGroup);
    startTypeLayout->setContentsMargins(0, 0, 0, 0);

    // startTypeLabel：启动类型下拉框的可见名称。
    QLabel* startTypeLabel = new QLabel(QStringLiteral("启动类型"), startTypeGroup);

    m_startTypeCombo = new QComboBox(startTypeGroup);
    startTypeLabel->setBuddy(m_startTypeCombo);
    ks::ui::StylePrimaryCombo(m_startTypeCombo);
    m_startTypeCombo->setToolTip(QStringLiteral("选择要应用到当前服务的启动类型"));
    m_startTypeCombo->addItem(QStringLiteral("自动"));
    m_startTypeCombo->setItemData(0, static_cast<qulonglong>(SERVICE_AUTO_START), Qt::UserRole);
    m_startTypeCombo->setItemData(0, false, Qt::UserRole + 1);
    m_startTypeCombo->addItem(QStringLiteral("自动(延迟)"));
    m_startTypeCombo->setItemData(1, static_cast<qulonglong>(SERVICE_AUTO_START), Qt::UserRole);
    m_startTypeCombo->setItemData(1, true, Qt::UserRole + 1);
    m_startTypeCombo->addItem(QStringLiteral("手动"));
    m_startTypeCombo->setItemData(2, static_cast<qulonglong>(SERVICE_DEMAND_START), Qt::UserRole);
    m_startTypeCombo->setItemData(2, false, Qt::UserRole + 1);
    m_startTypeCombo->addItem(QStringLiteral("禁用"));
    m_startTypeCombo->setItemData(3, static_cast<qulonglong>(SERVICE_DISABLED), Qt::UserRole);
    m_startTypeCombo->setItemData(3, false, Qt::UserRole + 1);

    m_applyStartTypeButton = new QToolButton(startTypeGroup);
    m_applyStartTypeButton->setIcon(createBlueIcon(":/Icon/service_apply.svg", KswordTheme::CompactIconSize()));
    m_applyStartTypeButton->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    ks::i18n::LanguageManager::instance().bindText(
        m_applyStartTypeButton, QStringLiteral("settings.apply"), QStringLiteral("应用"));
    m_applyStartTypeButton->setToolTip(QStringLiteral("应用当前启动类型修改"));

    startTypeLayout->addWidget(startTypeLabel);
    startTypeLayout->addWidget(m_startTypeCombo);
    startTypeLayout->addWidget(m_applyStartTypeButton);
    ks::ui::NormalizeToolbarRow(startTypeLayout);

    m_summaryLabel = new QLabel(QStringLiteral("状态：等待首次刷新"), m_toolbarWidget);
    m_summaryLabel->setWordWrap(true);
    m_summaryLabel->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    // 状态文字与同一行按钮等高，单行时与按钮文字垂直对齐。
    m_summaryLabel->setMinimumHeight(28);

    m_toolbarLayout->addWidget(m_refreshAllButton);
    m_toolbarLayout->addWidget(m_refreshCurrentButton);
    m_toolbarLayout->addWidget(makeVerticalSeparator(m_toolbarWidget));
    m_toolbarLayout->addWidget(m_startButton);
    m_toolbarLayout->addWidget(m_stopButton);
    m_toolbarLayout->addWidget(m_pauseButton);
    m_toolbarLayout->addWidget(m_continueButton);
    m_toolbarLayout->addWidget(makeVerticalSeparator(m_toolbarWidget));
    m_toolbarLayout->addWidget(m_runningOnlyButton);
    m_toolbarLayout->addWidget(m_autoStartOnlyButton);
    m_toolbarLayout->addWidget(m_riskOnlyButton);
    m_toolbarLayout->addWidget(m_filterEdit);
    m_toolbarLayout->addWidget(m_sortCombo);
    m_toolbarLayout->addWidget(makeVerticalSeparator(m_toolbarWidget));
    m_toolbarLayout->addWidget(startTypeGroup);
    m_toolbarLayout->addExpandingWidget(m_summaryLabel, 260);
    ks::ui::NormalizeToolbarLayout(m_toolbarLayout);
    // 宽窗保持单行、窄窗按项换行；细分隔线把服务控制、列表筛选和启动类型修改分成三组。
    ks::ui::StylePrimaryToolbar(m_toolbarWidget);
    m_toolbarLayout->setContentsMargins(6, 3, 6, 3);
    for (QToolButton* button : {m_refreshAllButton, m_refreshCurrentButton,
        m_startButton, m_pauseButton, m_continueButton, m_applyStartTypeButton,
        m_runningOnlyButton, m_autoStartOnlyButton, m_riskOnlyButton})
    {
        ks::ui::ApplyFlatButtonTheme(button, ks::ui::FlatButtonTone::Neutral,
            ks::ui::FlatButtonAppearance::Solid);
    }
    ks::ui::ApplyFlatButtonTheme(m_stopButton, ks::ui::FlatButtonTone::Danger,
        ks::ui::FlatButtonAppearance::Solid);
}

void ServiceDock::initializeContent()
{
    m_contentSplitter = new QSplitter(Qt::Horizontal, this);
    m_contentSplitter->setChildrenCollapsible(false);

    QWidget* leftPanelWidget = new QWidget(m_contentSplitter);
    QVBoxLayout* leftPanelLayout = new QVBoxLayout(leftPanelWidget);
    leftPanelLayout->setContentsMargins(0, 0, 0, 0);
    leftPanelLayout->setSpacing(4);

    m_serviceTable = createServiceTable(leftPanelWidget);
    leftPanelLayout->addWidget(m_serviceTable, 1);

    QWidget* rightPanelWidget = new QWidget(m_contentSplitter);
    QVBoxLayout* rightPanelLayout = new QVBoxLayout(rightPanelWidget);
    rightPanelLayout->setContentsMargins(0, 0, 0, 0);
    rightPanelLayout->setSpacing(4);

    m_detailTabWidget = new QTabWidget(rightPanelWidget);
    ks::ui::StylePageTabs(m_detailTabWidget);
    initializeDetailTabs();
    rightPanelLayout->addWidget(m_detailTabWidget, 1);

    m_contentSplitter->addWidget(leftPanelWidget);
    m_contentSplitter->addWidget(rightPanelWidget);
    m_contentSplitter->setStretchFactor(0, 3);
    m_contentSplitter->setStretchFactor(1, 2);
}

void ServiceDock::initializeConnections()
{
    connect(m_refreshAllButton, &QToolButton::clicked, this, [this]()
        {
            requestAsyncRefresh(true);
        });
    connect(m_refreshCurrentButton, &QToolButton::clicked, this, [this]()
        {
            refreshSelectedService();
        });

    connect(m_startButton, &QToolButton::clicked, this, [this]()
        {
            startSelectedService();
        });
    connect(m_stopButton, &QToolButton::clicked, this, [this]()
        {
            stopSelectedService();
        });
    connect(m_pauseButton, &QToolButton::clicked, this, [this]()
        {
            pauseSelectedService();
        });
    connect(m_continueButton, &QToolButton::clicked, this, [this]()
        {
            continueSelectedService();
        });
    connect(m_applyStartTypeButton, &QToolButton::clicked, this, [this]()
        {
            applySelectedStartType();
        });

    m_filterDebounceTimer = new QTimer(this);
    m_filterDebounceTimer->setSingleShot(true);
    m_filterDebounceTimer->setInterval(120);
    connect(m_filterDebounceTimer, &QTimer::timeout, this, &ServiceDock::applyServiceTableFilter);
    connect(m_filterEdit, &QLineEdit::textChanged, this, [this](const QString&) { m_filterDebounceTimer->start(); });
    connect(m_sortCombo, QOverload<int>::of(&QComboBox::currentIndexChanged), this, [this](const int)
        {
            rebuildServiceTable();
        });
    connect(m_runningOnlyButton, &QToolButton::toggled, this, [this](const bool)
        {
            applyServiceTableFilter();
        });
    connect(m_autoStartOnlyButton, &QToolButton::toggled, this, [this](const bool)
        {
            applyServiceTableFilter();
        });
    connect(m_riskOnlyButton, &QToolButton::toggled, this, [this](const bool)
        {
            applyServiceTableFilter();
        });

    connect(m_serviceTable, &QWidget::customContextMenuRequested, this, [this](const QPoint& localPos)
        {
            showServiceContextMenu(localPos);
        });
    connect(m_serviceTable, &QTableWidget::itemSelectionChanged, this, [this]()
        {
            onServiceSelectionChanged();
        });
    ks::ui::InstallKeyboardItemActivation(m_serviceTable);
    connect(m_serviceTable, &QTableWidget::cellDoubleClicked, this, [this](const int row, const int)
        {
            if (row >= 0)
            {
                refreshSelectedService();
            }
        });

}

void ServiceDock::rebuildServiceTable(const bool preserveDetailEdits)
{
    if (m_serviceTable == nullptr)
    {
        return;
    }

    if (!isVisible()) { m_serviceRowsDirty = true; return; }
    const QPointer<ServiceDock> guarded(this);
    if (ks::ui::DeferTableUiCommitIfContextMenuOpen(this, QStringLiteral("service-table-rebuild"), {m_serviceTable},
        [guarded, preserveDetailEdits]() { if (guarded) guarded->rebuildServiceTable(preserveDetailEdits); })) return;
    m_serviceRowsDirty = false;
    if (m_filterDebounceTimer) m_filterDebounceTimer->stop();
    const QSignalBlocker selectionBlocker(m_serviceTable);
    // 先记录旧选择，重建后按服务短名恢复选择，避免刷新导致用户焦点丢失。
    const QString previousSelectedServiceName = selectedServiceName();

    std::vector<int> visibleIndexList;
    visibleIndexList.reserve(m_serviceList.size());
    for (int index = 0; index < static_cast<int>(m_serviceList.size()); ++index)
    {
        const ServiceEntry& entry = m_serviceList[static_cast<std::size_t>(index)];
        visibleIndexList.push_back(index);
    }

    std::sort(
        visibleIndexList.begin(),
        visibleIndexList.end(),
        [this](const int leftIndex, const int rightIndex)
        {
            const ServiceEntry& leftEntry = m_serviceList[static_cast<std::size_t>(leftIndex)];
            const ServiceEntry& rightEntry = m_serviceList[static_cast<std::size_t>(rightIndex)];
            return serviceLessThan(leftEntry, rightEntry);
        });

    const QIcon runningIcon = createBlueIcon(":/Icon/process_start.svg");
    const QIcon stoppedIcon = createBlueIcon(":/Icon/process_pause.svg");
    QSet<QString> wantedNames;
    for (const auto& entry : m_serviceList) wantedNames.insert(entry.serviceNameText.toCaseFolded());
    for (int row = m_serviceTable->rowCount() - 1; row >= 0; --row)
    {
        const auto* item = m_serviceTable->item(row, toServiceColumn(ServiceColumn::Name));
        if (!item || !wantedNames.contains(item->data(kServiceNameRole).toString().toCaseFolded()))
            m_serviceTable->removeRow(row);
    }
    QHash<QString, int> rowByName;
    for (int row = 0; row < m_serviceTable->rowCount(); ++row)
        rowByName.insert(m_serviceTable->item(row, toServiceColumn(ServiceColumn::Name))->data(kServiceNameRole).toString().toCaseFolded(), row);
    for (int rank = 0; rank < static_cast<int>(visibleIndexList.size()); ++rank)
    {
        const int sourceIndex = visibleIndexList[static_cast<std::size_t>(rank)];
        const ServiceEntry& entry = m_serviceList[static_cast<std::size_t>(sourceIndex)];
        const QString key = entry.serviceNameText.toCaseFolded();
        int rowIndex = rowByName.value(key, -1);
        if (rowIndex < 0)
        {
            rowIndex = m_serviceTable->rowCount();
            m_serviceTable->insertRow(rowIndex);
            rowByName.insert(key, rowIndex);
        }

        const auto assignCell = [this, rowIndex](const ServiceColumn column, const QString& text) {
            auto* cell = m_serviceTable->item(rowIndex, toServiceColumn(column));
            if (!cell)
            {
                cell = column == ServiceColumn::Name ? static_cast<QTableWidgetItem*>(new ServiceNameItem(text)) : createReadOnlyItem(text);
                m_serviceTable->setItem(rowIndex, toServiceColumn(column), cell);
            }
            else if (cell->text() != text) { cell->setText(text); cell->setToolTip(text); }
            return cell;
        };
        auto* nameItem = assignCell(ServiceColumn::Name, entry.serviceNameText);
        nameItem->setData(kServiceNameRole, entry.serviceNameText);
        nameItem->setData(Qt::UserRole + 91, sourceIndex);
        nameItem->setData(Qt::UserRole + 93, rank);
        const bool running = entry.currentState == SERVICE_RUNNING;
        if (nameItem->data(Qt::UserRole + 92).isNull() || nameItem->data(Qt::UserRole + 92).toBool() != running)
        {
            nameItem->setIcon(running ? runningIcon : stoppedIcon);
            nameItem->setData(Qt::UserRole + 92, running);
        }
        assignCell(ServiceColumn::DisplayName, entry.displayNameText);
        assignCell(ServiceColumn::State, entry.stateText);
        assignCell(ServiceColumn::StartType, entry.startTypeText);
        assignCell(ServiceColumn::Pid, entry.processId == 0 ? QStringLiteral("-") : QString::number(entry.processId));
        assignCell(ServiceColumn::Account, entry.accountText);
        assignCell(ServiceColumn::Risk, entry.riskSummaryText);

        // 基础高亮策略：
        // - 运行中：绿色弱高亮；
        // - 自动启动：蓝色弱高亮；
        // - Pending：橙色弱高亮。
        QColor rowColor;
        if (entry.currentState == SERVICE_RUNNING)
        {
            rowColor = KswordTheme::WithAlpha(KswordTheme::SuccessColor(), 70);
        }
        else if (isServiceStatePending(entry.currentState))
        {
            rowColor = KswordTheme::WithAlpha(KswordTheme::WarningColor(), 70);
        }
        else if (entry.startTypeValue == SERVICE_AUTO_START)
        {
            rowColor = KswordTheme::WithAlpha(
                KswordTheme::AccentColor(KswordTheme::AccentRole::Blue), 45);
        }
        if (entry.hasRisk)
        {
            rowColor = KswordTheme::WithAlpha(KswordTheme::ErrorColor(), 68);
        }

        const QBrush background = rowColor.isValid() ? QBrush(rowColor) : QBrush();
        for (int columnIndex = 0; columnIndex < toServiceColumn(ServiceColumn::Count); ++columnIndex)
        {
            auto* rowItem = m_serviceTable->item(rowIndex, columnIndex);
            if (rowItem && rowItem->background() != background) rowItem->setBackground(background);
        }
    }

    m_serviceTable->setProperty("service_preset_sort", true);
    m_serviceTable->sortItems(toServiceColumn(ServiceColumn::Name), Qt::AscendingOrder);
    m_serviceTable->setProperty("service_preset_sort", false);

    // 重建后恢复选择：
    // - 优先恢复旧服务；
    // - 若旧服务不存在则选第一行。
    bool restoredSelection = false;
    if (!previousSelectedServiceName.isEmpty())
    {
        for (int rowIndex = 0; rowIndex < m_serviceTable->rowCount(); ++rowIndex)
        {
            QTableWidgetItem* nameItem = m_serviceTable->item(rowIndex, toServiceColumn(ServiceColumn::Name));
            if (nameItem == nullptr)
            {
                continue;
            }

            const QString rowServiceName = nameItem->data(kServiceNameRole).toString();
            if (QString::compare(rowServiceName, previousSelectedServiceName, Qt::CaseInsensitive) == 0)
            {
                m_serviceTable->selectRow(rowIndex);
                restoredSelection = true;
                break;
            }
        }
    }
    if (!restoredSelection && m_serviceTable->rowCount() > 0)
    {
        m_serviceTable->selectRow(0);
    }

    applyServiceTableFilter();
    if (!preserveDetailEdits) syncToolbarStateWithSelection(false);
    if (!preserveDetailEdits || previousSelectedServiceName.compare(selectedServiceName(), Qt::CaseInsensitive) != 0) updateDetailViewsFromSelection();
}

void ServiceDock::applyServiceTableFilter()
{
    if (!m_serviceTable) return;
    if (!isVisible()) { m_serviceRowsDirty = true; return; }
    const QPointer<ServiceDock> guarded(this);
    if (ks::ui::DeferTableUiCommitIfContextMenuOpen(this, QStringLiteral("service-table-filter"), {m_serviceTable},
        [guarded]() { if (guarded) guarded->applyServiceTableFilter(); })) return;
    const QString previous = selectedServiceName();
    QSignalBlocker blocked(m_serviceTable);
    m_visibleServiceCount = 0;
    QSet<QPersistentModelIndex> excludedRows;
    for (int row = 0; row < m_serviceTable->rowCount(); ++row)
    {
        auto* item = m_serviceTable->item(row, toServiceColumn(ServiceColumn::Name));
        const int index = item ? item->data(Qt::UserRole + 91).toInt() : -1;
        const bool visible = index >= 0 && index < static_cast<int>(m_serviceList.size()) &&
            entryMatchesCurrentFilter(m_serviceList[static_cast<std::size_t>(index)]);
        if (!visible) excludedRows.insert(QPersistentModelIndex(m_serviceTable->model()->index(row, 0)));
        else ++m_visibleServiceCount;
    }
    ks::ui::ApplyTableRowFilter(m_serviceTable, excludedRows);
    int firstVisible = -1;
    for (int row = 0; row < m_serviceTable->rowCount(); ++row)
        if (!ks::ui::IsTableRowExcludedByFilter(m_serviceTable, row)) { firstVisible = row; break; }
    if (m_serviceTable->currentRow() < 0 || ks::ui::IsTableRowExcludedByFilter(m_serviceTable, m_serviceTable->currentRow()))
    {
        if (firstVisible >= 0) m_serviceTable->selectRow(firstVisible);
        else { m_serviceTable->clearSelection(); m_serviceTable->setCurrentCell(-1, -1); }
    }
    updateSummaryText();
    const bool sameSelection = !previous.isEmpty() && previous.compare(selectedServiceName(), Qt::CaseInsensitive) == 0;
    syncToolbarStateWithSelection(sameSelection);
    if (!sameSelection) updateDetailViewsFromSelection();
}

bool ServiceDock::entryMatchesCurrentFilter(const ServiceEntry& entry) const
{
    if ((m_runningOnlyButton != nullptr)
        && m_runningOnlyButton->isChecked()
        && entry.currentState != SERVICE_RUNNING)
    {
        return false;
    }

    if ((m_autoStartOnlyButton != nullptr)
        && m_autoStartOnlyButton->isChecked()
        && entry.startTypeValue != SERVICE_AUTO_START)
    {
        return false;
    }

    if ((m_riskOnlyButton != nullptr)
        && m_riskOnlyButton->isChecked()
        && !entry.hasRisk)
    {
        return false;
    }

    const QString keywordText = (m_filterEdit != nullptr) ? m_filterEdit->text().trimmed() : QString();
    if (keywordText.isEmpty())
    {
        return true;
    }

    const QString haystackText =
        entry.serviceNameText + QLatin1Char('\n')
        + entry.displayNameText + QLatin1Char('\n')
        + entry.descriptionText + QLatin1Char('\n')
        + entry.imagePathText + QLatin1Char('\n')
        + entry.commandLineText + QLatin1Char('\n')
        + entry.accountText + QLatin1Char('\n')
        + entry.sourceStatusText + QLatin1Char('\n')
        + entry.riskSummaryText;
    return haystackText.contains(keywordText, Qt::CaseInsensitive);
}

bool ServiceDock::serviceLessThan(const ServiceEntry& left, const ServiceEntry& right) const
{
    const SortMode sortMode = (m_sortCombo == nullptr)
        ? SortMode::NameAsc
        : static_cast<SortMode>(m_sortCombo->currentData().toInt());

    if (sortMode == SortMode::StatePriority)
    {
        const bool leftRunning = left.currentState == SERVICE_RUNNING;
        const bool rightRunning = right.currentState == SERVICE_RUNNING;
        if (leftRunning != rightRunning)
        {
            return leftRunning;
        }

        const bool leftPending = isServiceStatePending(left.currentState);
        const bool rightPending = isServiceStatePending(right.currentState);
        if (leftPending != rightPending)
        {
            return leftPending;
        }
    }
    else if (sortMode == SortMode::StartTypePriority)
    {
        const bool leftAuto = left.startTypeValue == SERVICE_AUTO_START;
        const bool rightAuto = right.startTypeValue == SERVICE_AUTO_START;
        if (leftAuto != rightAuto)
        {
            return leftAuto;
        }

        if (left.startTypeValue != right.startTypeValue)
        {
            return left.startTypeValue < right.startTypeValue;
        }
    }

    const int displayCompareResult = QString::compare(left.displayNameText, right.displayNameText, Qt::CaseInsensitive);
    if (displayCompareResult != 0)
    {
        return displayCompareResult < 0;
    }

    return QString::compare(left.serviceNameText, right.serviceNameText, Qt::CaseInsensitive) < 0;
}

void ServiceDock::updateSummaryText()
{
    if (m_summaryLabel == nullptr)
    {
        return;
    }

    int runningCount = 0;
    int autoStartCount = 0;
    int riskCount = 0;
    int registryOnlyCount = 0;
    int scmOnlyCount = 0;
    for (const ServiceEntry& entry : m_serviceList)
    {
        if (entry.currentState == SERVICE_RUNNING)
        {
            ++runningCount;
        }
        if (entry.startTypeValue == SERVICE_AUTO_START)
        {
            ++autoStartCount;
        }
        if (entry.hasRisk)
        {
            ++riskCount;
        }
        if (entry.registryScanCompleted
            && !entry.scmRecordPresent
            && entry.registryKeyPresent)
        {
            ++registryOnlyCount;
        }
        if (entry.registryScanCompleted
            && entry.scmRecordPresent
            && !entry.registryKeyPresent)
        {
            ++scmOnlyCount;
        }
    }

    const int visibleCount = m_visibleServiceCount;
    m_summaryLabel->setText(
        QStringLiteral("状态：总计 %1，运行中 %2，自动启动 %3，风险 %4，幽灵 %5，SCM 异常 %6，当前可见 %7")
        .arg(m_serviceList.size())
        .arg(runningCount)
        .arg(autoStartCount)
        .arg(riskCount)
        .arg(registryOnlyCount)
        .arg(scmOnlyCount)
        .arg(visibleCount));
}

QString ServiceDock::selectedServiceName() const
{
    if (m_serviceTable == nullptr)
    {
        return QString();
    }

    const int currentRow = m_serviceTable->currentRow();
    if (currentRow < 0)
    {
        return QString();
    }

    QTableWidgetItem* nameItem = m_serviceTable->item(currentRow, toServiceColumn(ServiceColumn::Name));
    if (nameItem == nullptr)
    {
        return QString();
    }

    return nameItem->data(kServiceNameRole).toString().trimmed();
}

void ServiceDock::syncToolbarStateWithSelection(const bool preserveEdits)
{
    const int selectedIndex = findServiceIndexByName(selectedServiceName());
    const bool hasSelection = selectedIndex >= 0 && selectedIndex < static_cast<int>(m_serviceList.size());

    if (!hasSelection)
    {
        m_refreshCurrentButton->setEnabled(false);
        m_startButton->setEnabled(false);
        m_stopButton->setEnabled(false);
        m_pauseButton->setEnabled(false);
        m_continueButton->setEnabled(false);
        m_applyStartTypeButton->setEnabled(false);
        m_startTypeCombo->setEnabled(false);
        if (m_generalStartButton != nullptr) { m_generalStartButton->setEnabled(false); }
        if (m_generalStopButton != nullptr) { m_generalStopButton->setEnabled(false); }
        if (m_generalPauseButton != nullptr) { m_generalPauseButton->setEnabled(false); }
        if (m_generalContinueButton != nullptr) { m_generalContinueButton->setEnabled(false); }
        // 未选中服务时同样要说明原因，避免用户对着一排灰按钮猜。
        const QString noSelectionText = QStringLiteral("请先在列表中选择一个服务");
        m_startButton->setToolTip(noSelectionText);
        m_stopButton->setToolTip(noSelectionText);
        m_pauseButton->setToolTip(noSelectionText);
        m_continueButton->setToolTip(noSelectionText);
        m_applyStartTypeButton->setToolTip(noSelectionText);
        return;
    }

    const ServiceEntry& selectedEntry = m_serviceList[static_cast<std::size_t>(selectedIndex)];
    const bool scmRecordPresent = selectedEntry.scmRecordPresent;
    const bool pendingState = scmRecordPresent
        && isServiceStatePending(selectedEntry.currentState);
    const bool canPauseContinue = (selectedEntry.controlsAccepted & SERVICE_ACCEPT_PAUSE_CONTINUE) != 0;

    m_refreshCurrentButton->setEnabled(true);
    m_startButton->setEnabled(scmRecordPresent
        && !pendingState
        && (selectedEntry.currentState == SERVICE_STOPPED || selectedEntry.currentState == SERVICE_PAUSED));
    m_stopButton->setEnabled(scmRecordPresent
        && !pendingState
        && (selectedEntry.currentState == SERVICE_RUNNING || selectedEntry.currentState == SERVICE_PAUSED));

    // 选中服务后恢复常规 tooltip；过渡态则说明正在切换，
    // 否则未选中分支写入的“请先选择一个服务”会一直残留。
    if (!scmRecordPresent)
    {
        const QString unavailableText = QStringLiteral("该条目未出现在 SCM 枚举中，仅提供注册表取证与删除操作");
        m_startButton->setToolTip(unavailableText);
        m_stopButton->setToolTip(unavailableText);
        m_applyStartTypeButton->setToolTip(unavailableText);
    }
    else if (pendingState)
    {
        const QString pendingText = QStringLiteral("服务正在切换状态，请等待完成");
        m_startButton->setToolTip(pendingText);
        m_stopButton->setToolTip(pendingText);
        m_applyStartTypeButton->setToolTip(pendingText);
    }
    else
    {
        m_startButton->setToolTip(m_startButton->isEnabled()
            ? QStringLiteral("启动当前服务")
            : QStringLiteral("仅在服务已停止或已暂停时可启动"));
        m_stopButton->setToolTip(m_stopButton->isEnabled()
            ? QStringLiteral("停止当前服务（高风险动作）")
            : QStringLiteral("仅在服务正在运行或已暂停时可停止"));
        m_applyStartTypeButton->setToolTip(QStringLiteral("应用当前启动类型修改"));
    }
    m_pauseButton->setEnabled(scmRecordPresent
        && !pendingState
        && selectedEntry.currentState == SERVICE_RUNNING
        && canPauseContinue);
    m_continueButton->setEnabled(scmRecordPresent
        && !pendingState
        && selectedEntry.currentState == SERVICE_PAUSED
        && canPauseContinue);

    // 置灰必须说明原因：这两个按钮有三个互相独立的置灰来源
    //（服务不支持暂停/继续、正处于过渡态、当前状态不符），
    // 而 tooltip 此前恒为“暂停当前服务”。用户只看到灰按钮，
    // 会反复换选服务、反复等待，却永远等不到它可用。
    if (!scmRecordPresent)
    {
        const QString unavailableText = QStringLiteral("该条目未出现在 SCM 枚举中，无法执行服务控制");
        m_pauseButton->setToolTip(unavailableText);
        m_continueButton->setToolTip(unavailableText);
    }
    else if (!canPauseContinue)
    {
        const QString unsupportedText = QStringLiteral("该服务不支持暂停/继续");
        m_pauseButton->setToolTip(unsupportedText);
        m_continueButton->setToolTip(unsupportedText);
    }
    else if (pendingState)
    {
        const QString pendingText = QStringLiteral("服务正在切换状态，请等待完成");
        m_pauseButton->setToolTip(pendingText);
        m_continueButton->setToolTip(pendingText);
    }
    else
    {
        m_pauseButton->setToolTip(m_pauseButton->isEnabled()
            ? QStringLiteral("暂停当前服务")
            : QStringLiteral("仅在服务正在运行时可暂停"));
        m_continueButton->setToolTip(m_continueButton->isEnabled()
            ? QStringLiteral("继续当前服务")
            : QStringLiteral("仅在服务已暂停时可继续"));
    }
    m_applyStartTypeButton->setEnabled(scmRecordPresent && !pendingState && !m_configPendingReceipt);
    m_startTypeCombo->setEnabled(scmRecordPresent && !pendingState);
    if (m_generalStartButton != nullptr) { m_generalStartButton->setEnabled(m_startButton->isEnabled()); }
    if (m_generalStopButton != nullptr) { m_generalStopButton->setEnabled(m_stopButton->isEnabled()); }
    if (m_generalPauseButton != nullptr) { m_generalPauseButton->setEnabled(m_pauseButton->isEnabled()); }
    if (m_generalContinueButton != nullptr) { m_generalContinueButton->setEnabled(m_continueButton->isEnabled()); }

    if (preserveEdits) return;
    if (!m_detailUiSyncInProgress && m_generalStartTypeCombo != nullptr)
    {
        const QSignalBlocker blocker(m_generalStartTypeCombo);
        const int generalStartTypeIndex = m_generalStartTypeCombo->findData(static_cast<qulonglong>(selectedEntry.startTypeValue));
        if (generalStartTypeIndex >= 0)
        {
            m_generalStartTypeCombo->setCurrentIndex(generalStartTypeIndex);
        }
    }

    const QSignalBlocker startTypeBlocker(m_startTypeCombo);
    const int toolbarStartTypeIndex = m_startTypeCombo->findData(static_cast<qulonglong>(selectedEntry.startTypeValue), Qt::UserRole);
    if (toolbarStartTypeIndex >= 0)
    {
        m_startTypeCombo->setCurrentIndex(toolbarStartTypeIndex);
    }
}

int ServiceDock::findServiceIndexByName(const QString& serviceNameText) const
{
    if (serviceNameText.trimmed().isEmpty())
    {
        return -1;
    }

    return m_serviceIndexByName.value(serviceNameText.toCaseFolded(), -1);
}

void ServiceDock::onServiceSelectionChanged()
{
    updateDetailViewsFromSelection();
    syncToolbarStateWithSelection();
}

ks::ui::FieldDocument ServiceDock::buildAuditTabText(const ServiceEntry& entry, const int visibleCount, const std::function<bool()>& shouldStop)
{
    ks::ui::FieldDocument document;
    document.section(QStringLiteral("独立来源"));
    document.field(QStringLiteral("交叉比对"), entry.sourceStatusText, true);
    document.field(QStringLiteral("SCM 枚举"), entry.scmRecordPresent ? QStringLiteral("存在") : QStringLiteral("未发现"), true);
    document.field(QStringLiteral("注册表键"), entry.registryKeyPresent ? QStringLiteral("存在") : QStringLiteral("未发现"), true);
    const auto appendSection = [&document](const QString& title, const ks::ui::FieldDocument& content) {
        ks::ui::FieldNode section;
        section.kind = ks::ui::FieldNode::Kind::Section;
        section.name = title;
        section.children = content.nodes;
        document.nodes.append(std::move(section));
    };
    if (shouldStop()) return {};
    appendSection(QStringLiteral("触发器"), buildTriggerDetailText(entry, shouldStop));
    if (shouldStop()) return {};
    appendSection(QStringLiteral("安全"), buildSecurityDetailText(entry, shouldStop));
    appendSection(QStringLiteral("风险"), buildRiskDetailText(entry));
    appendSection(QStringLiteral("导出"), buildExportDetailText(entry, visibleCount));
    return document;
}

QString ServiceDock::buildBasicInfoText(const ServiceEntry& entry) const
{
    QString detailText;
    detailText += QStringLiteral("服务名：%1\n").arg(entry.serviceNameText);
    detailText += QStringLiteral("来源交叉验证：%1\n").arg(entry.sourceStatusText);
    detailText += QStringLiteral("显示名：%1\n").arg(entry.displayNameText);
    detailText += QStringLiteral("状态：%1\n").arg(entry.stateText);
    detailText += QStringLiteral("PID：%1\n").arg(entry.processId == 0 ? QStringLiteral("-") : QString::number(entry.processId));
    detailText += QStringLiteral("启动类型：%1\n").arg(entry.startTypeText);
    detailText += QStringLiteral("延迟自动启动：%1\n").arg(entry.delayedAutoStart ? QStringLiteral("是") : QStringLiteral("否"));
    detailText += QStringLiteral("服务类型：%1\n").arg(entry.serviceTypeText);
    detailText += QStringLiteral("错误控制：%1\n").arg(entry.errorControlText);
    detailText += QStringLiteral("启动账户：%1\n").arg(entry.accountText);
    detailText += QStringLiteral("镜像路径：%1\n").arg(entry.imagePathText);
    detailText += QStringLiteral("ServiceDll：%1\n").arg(entry.serviceDllPathText.isEmpty() ? QStringLiteral("未配置") : entry.serviceDllPathText);
    detailText += QStringLiteral("BinaryPath：%1\n").arg(entry.commandLineText);
    detailText += QStringLiteral("描述：%1\n").arg(entry.descriptionText);
    detailText += QStringLiteral("风险摘要：%1\n").arg(entry.riskSummaryText);
    return detailText;
}

QString ServiceDock::buildConfigInfoText(const ServiceEntry& entry) const
{
    QString detailText;
    detailText += QStringLiteral("dwStartType：%1\n").arg(entry.startTypeValue);
    detailText += QStringLiteral("dwServiceType：%1\n").arg(entry.serviceTypeValue);
    detailText += QStringLiteral("dwErrorControl：%1\n").arg(entry.errorControlValue);
    detailText += QStringLiteral("当前状态值：%1\n").arg(entry.currentState);
    detailText += QStringLiteral("可接受控制位：%1\n").arg(entry.controlsAccepted);
    detailText += QStringLiteral("启动类型文本：%1\n").arg(entry.startTypeText);
    detailText += QStringLiteral("服务类型文本：%1\n").arg(entry.serviceTypeText);
    detailText += QStringLiteral("错误控制文本：%1\n").arg(entry.errorControlText);
    detailText += QStringLiteral("账户：%1\n").arg(entry.accountText);
    detailText += QStringLiteral("描述：%1\n").arg(entry.descriptionText);
    return detailText;
}
