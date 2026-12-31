// ============================================================
// StartupDock.SelectionActions.cpp
// 作用：
// 1) 工具栏“启用 / 禁用 / 删除所选”三个图标按钮的创建、灰显与悬停说明；
// 2) 按钮直接调用右键菜单使用的同一套处理函数，确认框、忙碌检查与回执都相同；
// 3) 选中变化、换分类、列表重建与操作开始 / 结束时刷新按钮状态。
// ============================================================

#include "StartupDock.Internal.h"

#include "../UI/FlatButtonTheme.h"
#include "../UI/TableRowFilterSupport.h"
#include "../UI/ThemeAccentIcon.h"

#include <algorithm>

using namespace startup_dock_detail;

void StartupDock::initializeSelectionActionButtons()
{
    // createActionButton：创建一个与刷新 / 导出 / 复制同尺寸的图标按钮，语义色由调用方指定。
    // 入参 iconPath：Qt 资源里的单色 SVG；tone：普通动作用中性色，删除用危险色。
    // 返回：初始灰显、尚未接信号的按钮，所有者为工具行容器。
    const auto createActionButton = [this](const char* iconPath, const ks::ui::FlatButtonTone tone)
    {
        auto* const button = new QPushButton(m_toolbarWidget);
        button->setFixedSize(28, 28);
        ks::ui::ApplyFlatButtonTheme(button, tone, ks::ui::FlatButtonAppearance::Solid);
        // 图标按按钮实际底色校准颜色，危险底色上的删除图标同样清楚可辨。
        ks::ui::SetThemeButtonIcon(button, QIcon(QString::fromLatin1(iconPath)));
        button->setEnabled(false);
        return button;
    };

    // 三个按钮与右键菜单使用相同的图标：启用 = 播放，禁用 = 暂停，删除 = 垃圾桶。
    m_enableSelectedButton = createActionButton(":/Icon/process_start.svg", ks::ui::FlatButtonTone::Neutral);
    m_disableSelectedButton = createActionButton(":/Icon/process_pause.svg", ks::ui::FlatButtonTone::Neutral);
    m_deleteSelectedButton = createActionButton(":/Icon/log_clear.svg", ks::ui::FlatButtonTone::Danger);
    // 首次写入悬停说明：此时列表尚未加载，按钮灰显并说明原因。
    refreshSelectionActionButtons();
}

void StartupDock::connectSelectionActionButtons()
{
    if (m_enableSelectedButton == nullptr || m_disableSelectedButton == nullptr || m_deleteSelectedButton == nullptr)
    {
        return;
    }

    // 1) 点击：每次点击都重新冻结当前选中条目，再交给右键菜单同一套处理函数。
    connect(m_enableSelectedButton, &QPushButton::clicked, this, [this]()
        {
            runSelectionAction(StartupSelectionAction::Enable);
        });
    connect(m_disableSelectedButton, &QPushButton::clicked, this, [this]()
        {
            runSelectionAction(StartupSelectionAction::Disable);
        });
    connect(m_deleteSelectedButton, &QPushButton::clicked, this, [this]()
        {
            runSelectionAction(StartupSelectionAction::Delete);
        });

    // 2) 选中变化：每张分类表格与高级注册表树都刷新按钮状态。
    for (QTableWidget* table : {m_allTable, m_logonTable, m_servicesTable, m_driversTable,
             m_tasksTable, m_imageHijackTable, m_wmiTable, m_hiddenTable})
    {
        if (table != nullptr)
        {
            connect(table, &QTableWidget::itemSelectionChanged, this, [this]()
                {
                    refreshSelectionActionButtons();
                });
        }
    }
    if (m_registryTree != nullptr)
    {
        connect(m_registryTree, &QTreeWidget::itemSelectionChanged, this, [this]()
            {
                refreshSelectionActionButtons();
            });
    }

    // 3) 换分类：按钮改为针对新分类里的选中条目。
    if (m_sideTabWidget != nullptr)
    {
        connect(m_sideTabWidget, &QTabWidget::currentChanged, this, [this](int)
            {
                refreshSelectionActionButtons();
            });
    }
    refreshSelectionActionButtons();
}

StartupDock::StartupSelectionSnapshot StartupDock::captureSelectionSnapshot() const
{
    // snapshot：本次读取结果；没有可操作条目时只填原因。
    StartupSelectionSnapshot snapshot;
    const StartupCategory category = currentCategory();

    // 1) 列表仍在更新：与右键菜单一样暂不提供操作。
    if (!isCategoryProjectionReady(category))
    {
        snapshot.emptyReason = ks::i18n::sourceText(QStringLiteral("列表正在更新，完成后再操作"));
        return snapshot;
    }

    // 2) 高级注册表树：单选，只有具体启动项节点可以操作，位置节点与占位节点不行。
    if (category == StartupCategory::Registry)
    {
        snapshot.fromRegistryTree = true;
        // selectedItems：树当前被选中的节点（单选，最多一个）。
        const QList<QTreeWidgetItem*> selectedItems = m_registryTree != nullptr
            ? m_registryTree->selectedItems()
            : QList<QTreeWidgetItem*>{};
        const QTreeWidgetItem* const treeItem = selectedItems.isEmpty() ? nullptr : selectedItems.front();
        if (treeItem == nullptr)
        {
            snapshot.emptyReason = ks::i18n::sourceText(QStringLiteral("先在列表中选中启动项"));
            return snapshot;
        }
        const StartupTreeNodeKind nodeKind = static_cast<StartupTreeNodeKind>(
            treeItem->data(0, kStartupTreeNodeKindRole).toInt());
        if (nodeKind != StartupTreeNodeKind::Entry)
        {
            snapshot.emptyReason = ks::i18n::sourceText(QStringLiteral("选中的是注册表位置，请选中其中的启动项"));
            return snapshot;
        }
        const int entryIndex = findEntryIndexByRegistryTreeItem(treeItem);
        if (entryIndex < 0 || entryIndex >= static_cast<int>(m_entryList.size()))
        {
            snapshot.emptyReason = ks::i18n::sourceText(QStringLiteral("先在列表中选中启动项"));
            return snapshot;
        }
        snapshot.entryIndices.push_back(entryIndex);
        return snapshot;
    }

    // 3) 分类表格：支持多选；被表格筛选藏起的行不参与，按行号顺序收集。
    QTableWidget* const tableWidget = currentCategoryTable();
    QItemSelectionModel* const selectionModel = tableWidget != nullptr ? tableWidget->selectionModel() : nullptr;
    if (selectionModel != nullptr)
    {
        // selectedRowList：可见的选中行号。
        std::vector<int> selectedRowList;
        const QModelIndexList selectedRowIndexList = selectionModel->selectedRows();
        selectedRowList.reserve(static_cast<std::size_t>(selectedRowIndexList.size()));
        for (const QModelIndex& selectedRowIndex : selectedRowIndexList)
        {
            if (!ks::ui::IsTableRowExcludedByFilter(tableWidget, selectedRowIndex.row()))
            {
                selectedRowList.push_back(selectedRowIndex.row());
            }
        }
        std::sort(selectedRowList.begin(), selectedRowList.end());
        // 行号换成条目下标；落表与选中不同步的行（下标无效）直接跳过。
        for (const int row : selectedRowList)
        {
            const int entryIndex = findEntryIndexByTableRow(category, row);
            if (entryIndex >= 0 && entryIndex < static_cast<int>(m_entryList.size()))
            {
                snapshot.entryIndices.push_back(entryIndex);
            }
        }
    }
    if (snapshot.entryIndices.empty())
    {
        snapshot.emptyReason = ks::i18n::sourceText(QStringLiteral("先在列表中选中启动项"));
    }
    return snapshot;
}

QString StartupDock::selectionActionBlockReason(
    const StartupSelectionAction action,
    const StartupSelectionSnapshot& snapshot) const
{
    // 1) 已有启动项修改正在执行：与右键菜单一样暂不允许再提交。
    if (m_startupActionInProgress.load())
    {
        return ks::i18n::sourceText(QStringLiteral("上一个启动项操作还没完成，请稍候"));
    }
    // 2) 没有可操作的选中条目：沿用读取时写好的原因。
    if (snapshot.entryIndices.empty())
    {
        return snapshot.emptyReason.isEmpty()
            ? ks::i18n::sourceText(QStringLiteral("先在列表中选中启动项"))
            : snapshot.emptyReason;
    }

    // 3) 删除：所选条目都必须支持删除（与删除处理函数的检查相同）。
    if (action == StartupSelectionAction::Delete)
    {
        for (const int entryIndex : snapshot.entryIndices)
        {
            const StartupEntry& entry = m_entryList.at(entryIndex);
            if (!entry.canDelete || !entry.backendEntry.canDelete)
            {
                return ks::i18n::sourceText(QStringLiteral("所选的“%1”不支持删除")).arg(entry.itemNameText);
            }
        }
        return QString();
    }

    // 4) 启用 / 禁用：已处于目标状态的条目会被跳过；其余条目都必须支持该动作，且至少有一项需要改变。
    const bool targetEnabled = action == StartupSelectionAction::Enable;
    bool anyNeedsChange = false; // anyNeedsChange：是否至少有一项当前不在目标状态。
    for (const int entryIndex : snapshot.entryIndices)
    {
        const StartupEntry& entry = m_entryList.at(entryIndex);
        if (entry.enabled == targetEnabled)
        {
            continue;
        }
        anyNeedsChange = true;
        const bool actionSupported = targetEnabled
            ? entry.backendEntry.canEnable
            : entry.backendEntry.canDisable;
        if (!actionSupported)
        {
            return targetEnabled
                ? ks::i18n::sourceText(QStringLiteral("所选的“%1”不支持启用")).arg(entry.itemNameText)
                : ks::i18n::sourceText(QStringLiteral("所选的“%1”不支持禁用")).arg(entry.itemNameText);
        }
    }
    if (!anyNeedsChange)
    {
        return targetEnabled
            ? ks::i18n::sourceText(QStringLiteral("所选启动项都已启用"))
            : ks::i18n::sourceText(QStringLiteral("所选启动项都已禁用"));
    }
    return QString();
}

void StartupDock::refreshSelectionActionButtons()
{
    if (m_enableSelectedButton == nullptr || m_disableSelectedButton == nullptr
        || m_deleteSelectedButton == nullptr || m_destroying.load())
    {
        return;
    }
    const StartupSelectionSnapshot snapshot = captureSelectionSnapshot();

    // pendingCount：启用 / 禁用时真正需要改变状态的条目数（已处于目标状态的会被处理函数跳过）。
    const auto pendingCount = [this, &snapshot](const bool targetEnabled) -> qsizetype
    {
        qsizetype count = 0;
        for (const int entryIndex : snapshot.entryIndices)
        {
            if (m_entryList.at(entryIndex).enabled != targetEnabled)
            {
                ++count;
            }
        }
        return count;
    };

    // applyState：设置一个按钮的可用状态与两行悬停说明（第一行是动作，第二行是影响或不可用的原因）；
    // 状态与说明没有变化时不重写，避免选中拖动时反复刷新控件。
    const auto applyState = [](QPushButton* button, const QString& actionTitle,
        const QString& blockReason, const QString& readyDetail)
    {
        // buttonEnabled：没有阻止原因即可用；hoverText：两行悬停说明。
        const bool buttonEnabled = blockReason.isEmpty();
        const QString hoverText = actionTitle + QLatin1Char('\n') + (buttonEnabled ? readyDetail : blockReason);
        if (button->isEnabled() != buttonEnabled)
        {
            button->setEnabled(buttonEnabled);
        }
        if (button->toolTip() != hoverText)
        {
            button->setToolTip(hoverText);
        }
    };

    // 三个按钮分别按自己的规则判断；说明文字随当前语言生成。
    applyState(
        m_enableSelectedButton,
        ks::i18n::sourceText(QStringLiteral("启用所选启动项")),
        selectionActionBlockReason(StartupSelectionAction::Enable, snapshot),
        ks::i18n::sourceText(QStringLiteral("将启用 %1 项，执行前会再次确认")).arg(pendingCount(true)));
    applyState(
        m_disableSelectedButton,
        ks::i18n::sourceText(QStringLiteral("禁用所选启动项")),
        selectionActionBlockReason(StartupSelectionAction::Disable, snapshot),
        ks::i18n::sourceText(QStringLiteral("将禁用 %1 项，之后可以重新启用")).arg(pendingCount(false)));
    applyState(
        m_deleteSelectedButton,
        ks::i18n::sourceText(QStringLiteral("删除所选启动项")),
        selectionActionBlockReason(StartupSelectionAction::Delete, snapshot),
        ks::i18n::sourceText(QStringLiteral("将永久删除 %1 项及其来源记录，执行前会再次确认"))
            .arg(static_cast<qsizetype>(snapshot.entryIndices.size())));
}

void StartupDock::runSelectionAction(const StartupSelectionAction action)
{
    // 1) 点击时重新冻结所选条目并复核：悬停之后列表可能已经更新。
    const StartupSelectionSnapshot snapshot = captureSelectionSnapshot();
    if (!selectionActionBlockReason(action, snapshot).isEmpty())
    {
        // 已不满足条件：只刷新按钮，灰显原因写在悬停说明里。
        refreshSelectionActionButtons();
        return;
    }

    // 2) 复制条目快照：处理函数会弹确认框，期间列表可能重建，必须使用此刻冻结的条目。
    std::vector<StartupEntry> entryList;
    entryList.reserve(snapshot.entryIndices.size());
    for (const int entryIndex : snapshot.entryIndices)
    {
        entryList.push_back(m_entryList.at(entryIndex));
    }

    // 3) 调用右键菜单使用的同一套处理函数：注册表树走单项函数，分类表格走批量函数（单项时自动转单项）。
    const QPointer<StartupDock> guarded(this);
    if (snapshot.fromRegistryTree)
    {
        if (action == StartupSelectionAction::Delete)
        {
            deleteStartupEntry(std::move(entryList.front()));
        }
        else
        {
            setStartupEntryEnabled(std::move(entryList.front()), action == StartupSelectionAction::Enable);
        }
    }
    else
    {
        if (action == StartupSelectionAction::Delete)
        {
            deleteStartupEntries(std::move(entryList));
        }
        else
        {
            setStartupEntriesEnabled(std::move(entryList), action == StartupSelectionAction::Enable);
        }
    }

    // 4) 处理函数可能已取消、开始执行或报告忙碌：按最新状态刷新按钮。
    if (!guarded)
    {
        return;
    }
    refreshSelectionActionButtons();
}
