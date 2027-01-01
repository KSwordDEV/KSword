#include "../Internationalization/LanguageManager.h"
#include "../UI/AdaptivePageScroll.h"
#include "../Framework/DestructiveActionConfirmation.h"
#include "../UI/ThemeBinding.h"
#include <QResizeEvent>
#include <QStyle>
#include "RegistryDock.h"
#include "../UI/ShortcutRegistry.h"
#include "RegistryNavigationSchema.h"
#include "../UI/AsyncOperation.h"
#include "RegistryValueEditorWidget.h"
#include "RegistryWorkbenchAccess.h"
#include "RegistryDocument.h"
#include "RegistryDocumentApply.h"
#include "RegistryValueTransactions.h"
#include "../UI/FlowLayout.h"
#include "../UI/InlineProgressRun.h" // ks::ui::BeginInlineProgressRun：待应用页提交与恢复的进度行轮次管理
#include "../UI/InlineProgressStrip.h" // ks::ui::InlineProgressStrip：待应用页的共享页内进度行
#include "../UI/ProgressStripSlot.h" // ks::ui::EnsureProgressStripSlot：把进度行插在待应用列表上方
#include "../UI/VisibleTableWidget.h"
#include "../UI/TableInteractionSupport.h"
#include "../UI/TableRowFilterSupport.h"
#include "../UI/PageControlStyle.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/UI_All.h"
#include "../theme.h"

#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QCompleter>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFileDialog>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QPointer>
#include <QPushButton>
#include <QScrollArea>
#include <QSettings>
#include <QShortcut>
#include <QSignalBlocker>
#include <QSplitter>
#include <QStringListModel>
#include <QTabBar>
#include <QTabWidget>
#include <QTableWidget>
#include <QThreadPool>
#include <QToolButton>
#include <QTreeWidget>
#include <QTimer>
#include <QVBoxLayout>
#include <utility>

namespace
{
    // kPendingProgressSlot：待应用页“应用暂存 / 恢复上次提交”共用进度行的槽位标识。
    constexpr const char* kPendingProgressSlot = "registry_pending_apply";

    // beginPendingProgressRun 作用：在待应用列表上方的进度行开始一轮提交或恢复（总量未知，显示忙碌滑块）。
    // 调用方式：applyPendingChanges / restoreLastChanges 提交事务前在 UI 线程调用。
    // 传入：changesTable 为待应用列表（进度行插在它上方）；owner 为所有者标签；stageSource 为阶段中文源文。
    // 传出：进度行弱引用写入 stripOut，返回本轮轮次号；列表尚未创建时返回 0。
    quint64 beginPendingProgressRun(QWidget* changesTable, const QString& owner, const QString& stageSource,
        QPointer<ks::ui::InlineProgressStrip>* stripOut)
    {
        // host / layout：待应用页容器及其纵向布局；进度行插在列表所在位置之前。
        QWidget* const host = changesTable != nullptr ? changesTable->parentWidget() : nullptr;
        auto* const layout = host != nullptr ? qobject_cast<QBoxLayout*>(host->layout()) : nullptr;
        ks::ui::InlineProgressStrip* strip = ks::ui::FindProgressStripSlot(host, kPendingProgressSlot);
        if (strip == nullptr && layout != nullptr)
        {
            strip = ks::ui::EnsureProgressStripSlot(host, layout, layout->indexOf(changesTable), kPendingProgressSlot);
        }
        if (stripOut != nullptr)
        {
            *stripOut = strip;
        }
        return ks::ui::BeginInlineProgressRun(strip, owner, stageSource, 0);
    }

    // finishPendingProgressRun 作用：结束待应用页进度行的给定轮次；轮次已过期或进度行已销毁时不动。
    // 传入：strip 为进度行弱引用；run 为该轮轮次号。
    void finishPendingProgressRun(const QPointer<ks::ui::InlineProgressStrip>& strip, const quint64 run)
    {
        if (!strip.isNull())
        {
            ks::ui::FinishInlineProgressRun(strip.data(), run);
        }
    }

    QString locationLabel(const QString& path)
    {
        const qsizetype slash = path.lastIndexOf(QLatin1Char('\\'));
        return slash < 0 ? path : path.mid(slash + 1);
    }

    QString sourceLabel(const int viewBits, const bool useR0)
    {
        return useR0 ? ks::i18n::sourceText(QStringLiteral("R0 / 本机视图"))
            : viewBits == 32 ? ks::i18n::sourceText(QStringLiteral("Win32 / 32 位视图"))
            : viewBits == 64 ? ks::i18n::sourceText(QStringLiteral("Win32 / 64 位视图"))
            : ks::i18n::sourceText(QStringLiteral("Win32 / 本机视图"));
    }

    // 输入待显示的菜单，设置当前主题的背景、文字、选中态与禁用态。
    // 子菜单在创建后同样调用，避免依赖父容器或应用的默认菜单样式。
    void applyWorkbenchMenuTheme(QMenu& menu)
    {
        menu.setStyleSheet(KswordTheme::ContextMenuStyle());
        menu.setToolTipsVisible(true);
    }
}

RegistryAccessContext RegistryDock::accessContext() const
{
    return accessContextForPath(m_currentPath);
}

RegistryAccessContext RegistryDock::accessContextForPath(const QString& path) const
{
    const bool merged = path.compare(QStringLiteral("HKEY_CLASSES_ROOT"), Qt::CaseInsensitive) == 0
        || path.startsWith(QStringLiteral("HKEY_CLASSES_ROOT\\"), Qt::CaseInsensitive);
    return RegistryAccessContext{m_viewBits, !merged && shouldUseRegistryR0()};
}

void RegistryDock::initializeWorkbenchControls()
{
    // 主Tab承接方形工作区；右侧结果Tab稍后与搜索区衔接，不再重复内缩。
    ks::ui::StyleSquarePageTabsFrame(m_registryTabWidget);
    const auto fallbackIcon = [](QPushButton* button, QStyle::StandardPixmap icon) {
        if (button->icon().pixmap(button->iconSize()).isNull()) button->setIcon(button->style()->standardIcon(icon));
    };
    fallbackIcon(m_backButton, QStyle::SP_ArrowBack);
    fallbackIcon(m_forwardButton, QStyle::SP_ArrowForward);
    fallbackIcon(m_refreshButton, QStyle::SP_BrowserReload);
    for (auto* button : {m_searchButton, m_stopSearchButton})
    {
        button->setMinimumWidth(0);
        button->setMaximumWidth(QWIDGETSIZE_MAX);
        button->setText(button->toolTip());
    }
    // 位置标签与新建入口共用一行；加号独立于可滚动标签，窄窗口也不会被挤出。
    QWidget* locationTabRow = new QWidget(m_registryEditorPage); // 标签栏行的宿主。
    auto* locationTabLayout = new QHBoxLayout(locationTabRow);   // 保留加号固定宽度的横向布局。
    locationTabLayout->setContentsMargins(0, 0, 0, 0);
    locationTabLayout->setSpacing(4);
    m_locationTabs = new QTabBar(locationTabRow);
    m_locationTabs->setExpanding(false);
    m_locationTabs->setUsesScrollButtons(true);
    m_locationTabs->setTabsClosable(true);
    m_locationTabs->setMovable(true);
    ks::ui::StylePageTabBar(m_locationTabs);
    m_locationTabs->setProperty("ks_i18n_preserve_data_text", true);
    m_locationTabs->addTab(QStringLiteral("HKEY_CURRENT_USER"));
    m_locationTabs->setTabData(0, QVariantList{QStringLiteral("HKEY_CURRENT_USER"), m_viewBits});
    locationTabLayout->addWidget(m_locationTabs, 1);
    // 点击沿用原有新标签流程，保留当前路径与尚未提交的编辑草稿。
    auto* addTabButton = new QToolButton(locationTabRow); // 始终可见的 Tab 新建按钮。
    addTabButton->setObjectName(QStringLiteral("registry_workbench_add_tab"));
    addTabButton->setText(QStringLiteral("+"));
    addTabButton->setAutoRaise(true);
    KswordTheme::ApplyCompactIconButtonMetrics(addTabButton);
    ks::i18n::LanguageManager::instance().bindToolTip(addTabButton,
        QStringLiteral("registry.workbench.new_tab"), QStringLiteral("新标签"));
    addTabButton->setAccessibleName(ks::i18n::sourceText(QStringLiteral("新标签")));
    connect(addTabButton, &QToolButton::clicked, this, [this]()
    {
        addLocationTab(m_currentPath);
    });
    locationTabLayout->addWidget(addTabButton);
    ks::ui::NormalizeToolbarControl(addTabButton);
    locationTabLayout->setSpacing(8);
    m_registryEditorLayout->insertWidget(0, locationTabRow);
    m_favoritePaths = QSettings().value(QStringLiteral("RegistryWorkbench/Favorites")).toStringList();

    QWidget* commands = new QWidget(m_registryEditorPage);
    auto* commandLayout = new ks::ui::FlowLayout(commands, 0, 8, 8);
    for (auto* button : {m_newKeyButton, m_newValueButton, m_renameButton,
        m_deleteButton, m_importButton, m_exportButton})
    {
        m_toolBarLayout->removeWidget(button);
        button->setMinimumWidth(0);
        button->setMaximumWidth(QWIDGETSIZE_MAX);
        button->setText(button->toolTip());
        commandLayout->addWidget(button);
        ks::ui::NormalizeToolbarControl(button);
    }
    auto* navigation = new QPushButton(QStringLiteral("收藏 / 历史"), commands);
    commandLayout->addWidget(navigation);
    connect(navigation, &QPushButton::clicked, this, &RegistryDock::showNavigationMenu);
    auto* details = new QPushButton(QStringLiteral("详情"), commands);
    m_detailToggle = details;
    details->setCheckable(true);
    details->setChecked(true);
    commandLayout->addWidget(details);
    auto* more = new QPushButton(QStringLiteral("更多"), commands);
    commandLayout->addWidget(more);
    connect(more, &QPushButton::clicked, this, [this, more]() {
        QMenu menu(this);
        applyWorkbenchMenuTheme(menu);
        menu.setObjectName(QStringLiteral("registry_workbench_more_menu"));
        auto* backup = menu.addAction(QStringLiteral("备份完整子树"));
        auto* restore = menu.addAction(QStringLiteral("恢复原始备份"));
        menu.addSeparator();
        auto* permissions = menu.addAction(QStringLiteral("键权限"));
        auto* hive = menu.addAction(QStringLiteral("打开离线 Hive 工作副本"));
        // 与值表右键菜单同名：只在 KSword 里查看文件属性或定位关联键，不运行文件。
        auto* related = menu.addAction(QStringLiteral("查看值中文件属性 / 定位关联键"));
        QAction* selected = menu.exec(more->mapToGlobal(QPoint(0, more->height())));
        if (selected == backup) backupCurrentKey();
        else if (selected == restore) restoreBackup();
        else if (selected == permissions) showKeyPermissions();
        else if (selected == hive) openOfflineHive();
        else if (selected == related) openRelatedItem();
    });
    m_viewCombo = new QComboBox(m_toolBarWidget);
    ks::ui::StylePrimaryCombo(m_viewCombo);
    m_viewCombo->addItem(QStringLiteral("本机视图"), 0);
    m_viewCombo->addItem(QStringLiteral("32 位视图"), 32);
    m_viewCombo->addItem(QStringLiteral("64 位视图"), 64);
    m_toolBarLayout->removeWidget(m_driverRegistryModeLabel);
    commandLayout->addWidget(m_viewCombo);
    commandLayout->addWidget(m_driverRegistryModeLabel);
    ks::ui::NormalizeToolbarControl(navigation);
    ks::ui::NormalizeToolbarControl(details);
    ks::ui::NormalizeToolbarControl(more);
    ks::ui::NormalizeToolbarControl(m_viewCombo);
    m_pathEdit->setMinimumWidth(0);
    m_pathEdit->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Fixed);
    ks::ui::IsolateMinimumSize(m_registryTabWidget);
    m_registryEditorLayout->insertWidget(2, commands);

    QWidget* searchPanel = new QWidget(m_registryEditorPage);
    auto* searchLayout = new ks::ui::FlowLayout(searchPanel, 0, 8, 8);
    m_filterEdit = new QLineEdit(searchPanel);
    // 当前注册表值列表的本地过滤独立于完整注册表查询，二者均保留各自信号。
    ks::ui::StyleSearchField(m_filterEdit);
    m_filterEdit->setPlaceholderText(QStringLiteral("过滤当前值列表"));
    m_filterEdit->setClearButtonEnabled(true);
    m_filterEdit->setMinimumWidth(160);
    searchLayout->addWidget(m_filterEdit);
    m_toolBarLayout->removeWidget(m_searchEdit);
    m_toolBarLayout->removeWidget(m_searchButton);
    m_toolBarLayout->removeWidget(m_stopSearchButton);
    m_searchEdit->setPlaceholderText(QStringLiteral("注册表搜索 / hex:字节"));
    m_searchEdit->setClearButtonEnabled(true);
    ks::ui::StyleSearchField(m_searchEdit);
    m_searchEdit->setMinimumWidth(160);
    searchLayout->addWidget(m_searchEdit);
    m_searchScopeCombo = new QComboBox(searchPanel);
    // 逐页引导目标：注册表搜索范围。
    m_searchScopeCombo->setProperty("ks_tour_target", QStringLiteral("ks_registry_search_scope"));
    ks::ui::StylePrimaryCombo(m_searchScopeCombo);
    m_searchScopeCombo->addItem(QStringLiteral("当前子树"), 1);
    m_searchScopeCombo->addItem(QStringLiteral("当前键"), 0);
    m_searchScopeCombo->addItem(QStringLiteral("全部根键"), 2);
    searchLayout->addWidget(m_searchScopeCombo);
    m_searchTypeCombo = new QComboBox(searchPanel);
    ks::ui::StylePrimaryCombo(m_searchTypeCombo);
    m_searchTypeCombo->addItem(QStringLiteral("全部类型"), -1);
    for (const DWORD type : {REG_SZ, REG_EXPAND_SZ, REG_MULTI_SZ, REG_DWORD, REG_QWORD, REG_BINARY, REG_NONE})
        m_searchTypeCombo->addItem(valueTypeToText(type), static_cast<int>(type));
    searchLayout->addWidget(m_searchTypeCombo);
    m_matchKeysCheck = new QCheckBox(QStringLiteral("键名"), searchPanel);
    m_matchNamesCheck = new QCheckBox(QStringLiteral("值名"), searchPanel);
    m_matchDataCheck = new QCheckBox(QStringLiteral("数据"), searchPanel);
    m_matchCaseCheck = new QCheckBox(QStringLiteral("区分大小写"), searchPanel);
    m_matchExactCheck = new QCheckBox(QStringLiteral("完全匹配"), searchPanel);
    for (auto* check : {m_matchKeysCheck, m_matchNamesCheck, m_matchDataCheck}) check->setChecked(true);
    for (auto* check : {m_matchKeysCheck, m_matchNamesCheck, m_matchDataCheck, m_matchCaseCheck, m_matchExactCheck})
    {
        searchLayout->addWidget(check);
        ks::ui::NormalizeToolbarControl(check);
    }
    searchLayout->addWidget(m_searchButton);
    searchLayout->addWidget(m_stopSearchButton);
    // 逐个登记这一行的实际搜索控件，路径/数值输入不应用搜索外观。
    ks::ui::NormalizeToolbarControl(m_searchScopeCombo);
    ks::ui::NormalizeToolbarControl(m_searchTypeCombo);
    ks::ui::NormalizeToolbarControl(m_searchButton);
    ks::ui::NormalizeToolbarControl(m_stopSearchButton);
    // 搜索选项和树/结果分割器直接相连，保留位置导航、命令行和底部状态栏间距。
    QWidget* const registryResults = new QWidget(m_registryEditorPage);
    auto* const registryResultsLayout = new QVBoxLayout(registryResults);
    registryResultsLayout->setContentsMargins(0, 0, 0, 0);
    registryResultsLayout->setSpacing(0);
    m_registryEditorLayout->removeWidget(m_mainSplitter);
    registryResultsLayout->addWidget(searchPanel);
    m_searchRequestLabel = new QLabel(registryResults);
    m_searchRequestLabel->setObjectName(QStringLiteral("registry_search_request"));
    m_searchRequestLabel->setTextFormat(Qt::PlainText);
    m_searchRequestLabel->setWordWrap(true);
    m_searchRequestLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_searchRequestLabel->setMinimumWidth(0);
    m_searchRequestLabel->hide();
    registryResultsLayout->addWidget(m_searchRequestLabel);
    registryResultsLayout->addWidget(m_mainSplitter, 1);
    m_registryEditorLayout->insertWidget(3, registryResults, 1);
    ks::ui::StyleJoinedResultTabs(m_rightTabWidget, searchPanel);
    searchLayout->setContentsMargins(6, 3, 6, 3);
    // 等命令/搜索按钮迁出并补齐文字后，再固定导航行几何，避免文字动作被误判为图标按钮。
    ks::ui::NormalizeToolbarRow(m_toolBarLayout);

    m_detailScroll = new QScrollArea(m_mainSplitter);
    // 逐页引导目标：值详情窗格。
    m_detailScroll->setProperty("ks_tour_target", QStringLiteral("ks_registry_value_detail"));
    m_detailScroll->setWidgetResizable(true);
    m_detailScroll->setMinimumWidth(0);
    QWidget* detail = new QWidget;
    auto* detailLayout = new QVBoxLayout(detail);
    detailLayout->setContentsMargins(8, 8, 8, 8);
    m_editorContextLabel = new QLabel(QStringLiteral("选择一个值查看完整数据。"), detail);
    m_editorContextLabel->setProperty("ks_i18n_preserve_data_text", true);
    m_editorContextLabel->setWordWrap(true);
    m_editorContextLabel->setTextFormat(Qt::PlainText);
    detailLayout->addWidget(m_editorContextLabel);
    m_editorSourceLabel = new QLabel(detail);
    m_editorSourceLabel->setTextFormat(Qt::PlainText);
    detailLayout->addWidget(m_editorSourceLabel);
    m_valueEditor = new RegistryValueEditorWidget(detail);
    m_valueEditor->hide();
    detailLayout->addWidget(m_valueEditor, 1);
    m_editorStatusLabel = new QLabel(detail);
    m_editorStatusLabel->setWordWrap(true);
    m_editorStatusLabel->setTextFormat(Qt::PlainText);
    detailLayout->addWidget(m_editorStatusLabel);
    auto* detailActions = new ks::ui::FlowLayout(nullptr, 0, 8, 8);
    m_stageButton = new QPushButton(QStringLiteral("暂存修改"), detail);
    m_discardButton = new QPushButton(QStringLiteral("放弃修改"), detail);
    auto* fullEditor = new QPushButton(QStringLiteral("完整编辑窗"), detail);
    detailActions->addWidget(m_stageButton);
    detailActions->addWidget(m_discardButton);
    detailActions->addWidget(fullEditor);
    ks::ui::NormalizeToolbarControl(m_stageButton);
    ks::ui::NormalizeToolbarControl(m_discardButton);
    ks::ui::NormalizeToolbarControl(fullEditor);
    detailLayout->addLayout(detailActions);
    auto* draftHint = new QLabel(QStringLiteral("离开已修改值时自动暂存；应用暂存后才写入。"), detail);
    draftHint->setWordWrap(true);
    draftHint->setTextFormat(Qt::PlainText);
    detailLayout->addWidget(draftHint);
    m_detailScroll->setWidget(detail);
    m_mainSplitter->addWidget(m_detailScroll);
    m_mainSplitter->setStretchFactor(0, 0);
    m_mainSplitter->setStretchFactor(1, 1);
    m_mainSplitter->setStretchFactor(2, 0);
    m_keyTree->setMinimumWidth(120);
    m_mainSplitter->setSizes({240, 760, 340});
    m_keyTree->installEventFilter(this);
    m_valueTable->installEventFilter(this);
    // This producer owns every business hide through the canonical identity layer.
    ks::ui::SetTableRowFilterBusinessOwnership(m_valueTable,
        ks::ui::TableRowFilterBusinessOwnership::ExclusiveSharedIdentity);
    m_keyTree->setProperty("ks_i18n_preserve_model_data", true);
    connect(details, &QPushButton::toggled, m_detailScroll, &QWidget::setVisible);
    connect(m_valueTable, &QTableWidget::currentItemChanged, this,
        [this](QTableWidgetItem*, QTableWidgetItem*) { loadSelectedValue(); });
    connect(m_stageButton, &QPushButton::clicked, this, &RegistryDock::stageEditorValue);
    connect(m_discardButton, &QPushButton::clicked, this, &RegistryDock::discardEditorValue);
    connect(fullEditor, &QPushButton::clicked, this, &RegistryDock::editSelectedValue);
    connect(m_valueEditor, &RegistryValueEditorWidget::draftChanged, this, [this]() {
        RegistryValueDraft draft;
        QString error;
        const bool valid = m_editorReady && m_valueEditor->value(&draft, &error);
        m_stageButton->setEnabled(valid && m_valueEditor->isModified() && !m_applyingChanges);
        m_discardButton->setEnabled(m_editorReady && m_valueEditor->isModified() && !m_applyingChanges);
        m_editorStatusLabel->setText(valid ? (m_valueEditor->isModified()
            ? QStringLiteral("有未暂存修改") : QStringLiteral("与读取基线一致")) : ks::i18n::packedSourceText(error));
    });
    m_stageButton->setEnabled(false);
    m_discardButton->setEnabled(false);

    QWidget* changes = new QWidget(m_rightTabWidget);
    auto* changesLayout = new QVBoxLayout(changes);
    changesLayout->setContentsMargins(0, 0, 0, 0);
    auto* changesActions = new ks::ui::FlowLayout(nullptr, 0, 8, 8);
    m_applyChangesButton = new QPushButton(QStringLiteral("应用暂存"), changes);
    // 逐页引导目标：应用暂存按钮。
    m_applyChangesButton->setProperty("ks_tour_target", QStringLiteral("ks_registry_apply_pending"));
    auto* clearChanges = new QPushButton(QStringLiteral("清空草稿"), changes);
    auto* restoreChanges = new QPushButton(QStringLiteral("恢复上次提交"), changes);
    changesActions->addWidget(m_applyChangesButton);
    changesActions->addWidget(clearChanges);
    changesActions->addWidget(restoreChanges);
    ks::ui::NormalizeToolbarControl(m_applyChangesButton);
    ks::ui::NormalizeToolbarControl(clearChanges);
    ks::ui::NormalizeToolbarControl(restoreChanges);
    changesLayout->addLayout(changesActions);
    m_changesTable = new ks::ui::VisibleTableWidget(changes);
    // 逐页引导目标：待应用修改列表。
    m_changesTable->setProperty("ks_tour_target", QStringLiteral("ks_registry_pending_table"));
    m_changesTable->setColumnCount(6);
    m_changesTable->setHorizontalHeaderLabels({QStringLiteral("路径"), QStringLiteral("名称"),
        QStringLiteral("原值"), QStringLiteral("新值"), QStringLiteral("来源 / 视图"), QStringLiteral("结果")});
    m_changesTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_changesTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_changesTable->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    m_changesTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    changesLayout->addWidget(m_changesTable, 1);
    m_navigationTabs.add(ks::registry_navigation::Definitions[ks::registry_navigation::Pending], m_rightTabWidget, changes);
    for (auto* table : {m_valueTable, m_searchResultTable, m_changesTable})
    {
        table->setProperty("ks_i18n_preserve_model_data", true);
        table->setShowGrid(false);
        table->verticalHeader()->setDefaultSectionSize(28);
    }
    // 值列表/搜索结果只需紧凑导出；待应用队列已有事务操作，隐藏重复通用栏。
    ks::ui::SetTableActionBarMode(m_valueTable, ks::ui::TableActionBarMode::Compact);
    ks::ui::SetTableActionBarMode(m_searchResultTable, ks::ui::TableActionBarMode::Compact);
    ks::ui::SetTableActionBarMode(m_changesTable, ks::ui::TableActionBarMode::None);
    connect(m_applyChangesButton, &QPushButton::clicked, this, &RegistryDock::applyPendingChanges);
    connect(clearChanges, &QPushButton::clicked, this, [this]() {
        if (m_applyingChanges) return;
        // 清空会丢弃所有尚未应用的修改且无法找回：队列非空时先确认。
        if (!m_pendingChanges.empty()
            && !ks::ui::confirmDestructiveAction(
                this,
                QStringLiteral("registry-pending-clear"),
                ks::i18n::sourceText(QStringLiteral("清空待应用修改")),
                ks::i18n::sourceText(QStringLiteral("%1 项尚未应用的注册表修改"))
                    .arg(static_cast<qulonglong>(m_pendingChanges.size())),
                ks::i18n::sourceText(QStringLiteral(
                    "这些修改还没有写入注册表，清空后无法找回。注册表本身不会被改动。"))))
        {
            return;
        }
        m_pendingChanges.clear();
        discardEditorValue();
        updatePendingChanges();
    });
    connect(restoreChanges, &QPushButton::clicked, this, &RegistryDock::restoreLastChanges);
    connect(m_filterEdit, &QLineEdit::textChanged, this, &RegistryDock::filterCurrentValues);
    connect(m_searchEdit, &QLineEdit::textChanged, this, [this] { updateSearchRequestSummary(); });
    for (auto* combo : {m_searchScopeCombo, m_searchTypeCombo})
        connect(combo, &QComboBox::currentIndexChanged, this, [this] { updateSearchRequestSummary(); });
    for (auto* check : {m_matchKeysCheck, m_matchNamesCheck, m_matchDataCheck, m_matchCaseCheck, m_matchExactCheck})
        connect(check, &QCheckBox::toggled, this, [this] { updateSearchRequestSummary(); });
    connect(m_rightTabWidget, &QTabWidget::currentChanged, this, [this] { updateSearchRequestSummary(); });
    connect(m_viewCombo, &QComboBox::currentIndexChanged, this, [this]() {
        navigateToPath(m_currentPath, false, m_viewCombo->currentData().toInt());
    });
    connect(m_locationTabs, &QTabBar::currentChanged, this, [this](int index) {
        if (index < 0) return;
        const QVariantList location = m_locationTabs->tabData(index).toList();
        if (location.size() == 2) navigateToPath(location.at(0).toString(), true, location.at(1).toInt());
    });
    connect(m_locationTabs, &QTabBar::tabCloseRequested, this, [this](int index) {
        if (m_locationTabs->count() > 1 && preserveEditorDraft()) m_locationTabs->removeTab(index);
    });
    auto addShortcut = [this](const QKeySequence& keys, const std::function<void()>& callback) {
        auto* shortcut = new QShortcut(keys, m_registryEditorPage);
        shortcut->setContext(Qt::WidgetWithChildrenShortcut);
        ks::ui::ShortcutRegistry::instance().bindDefaultShortcut(QStringLiteral("registry"), shortcut);
        connect(shortcut, &QShortcut::activated, this, callback);
    };
    addShortcut(QKeySequence(QStringLiteral("Ctrl+L")), [this]() { m_pathEdit->setFocus(); m_pathEdit->selectAll(); });
    addShortcut(QKeySequence(QStringLiteral("F2")), [this]() { renameSelectedObject(); });
    addShortcut(QKeySequence(QStringLiteral("F5")), [this]() { refreshCurrentKey(true); });
    addShortcut(QKeySequence(QStringLiteral("Ctrl+T")), [this]() { addLocationTab(m_currentPath); });
    addShortcut(QKeySequence(QStringLiteral("Ctrl+S")), [this]() { applyPendingChanges(); });
    updatePendingChanges();
}

bool RegistryDock::eventFilter(QObject* watched, QEvent* event)
{
    if (watched == m_valueTable && event->type() == QEvent::Show && m_deferredValueListing)
    {
        auto listing = std::move(m_deferredValueListing);
        const int offset = m_deferredValueOffset;
        const quint64 generation = m_deferredValueGeneration;
        const QString selectedName = std::move(m_deferredValueSelection);
        const QPointer<RegistryDock> guarded(this);
        QTimer::singleShot(0, this, [guarded, listing = std::move(listing), offset, generation, selectedName]() {
            if (guarded) guarded->appendValueRows(listing, offset, generation, selectedName);
        });
    }
    if (event->type() == QEvent::FocusIn)
    {
        if (watched == m_keyTree) m_valuesActive = false;
        else if (watched == m_valueTable) m_valuesActive = true;
    }
    return QWidget::eventFilter(watched, event);
}

void RegistryDock::resizeEvent(QResizeEvent* event)
{
    QWidget::resizeEvent(event);
    if (!m_detailToggle) return;
    m_detailScroll->setVisible(width() >= 900 && m_detailToggle->isChecked());
    m_keyTree->setVisible(width() >= 520);
}

bool RegistryDock::preserveEditorDraft()
{
    if (!m_editorReady || !m_valueEditor->isModified()) return true;
    RegistryValueDraft draft;
    QString error;
    if (!m_valueEditor->value(&draft, &error))
    {
        m_editorStatusLabel->setText(error);
        updateStatusBar(QStringLiteral("请修正或放弃当前输入后再切换。"));
        return false;
    }
    return stageEditorValue();
}

void RegistryDock::loadSelectedValue()
{
    if (!preserveEditorDraft())
    {
        QSignalBlocker blocked(m_valueTable);
        for (int row = 0; row < m_valueTable->rowCount(); ++row)
            if (m_valueTable->item(row, 0)->data(Qt::UserRole).toString() == m_editorName)
            { m_valueTable->selectRow(row); break; }
        return;
    }
    const int row = m_valueTable->currentRow();
    auto* nameItem = row < 0 ? nullptr : m_valueTable->item(row, 0);
    if (!nameItem) return;
    const QString path = m_currentPath;
    const QString name = nameItem->data(Qt::UserRole).toString();
    const RegistryAccessContext context = accessContext();
    const quint64 generation = ++m_editorGeneration;
    m_editorReady = false;
    m_valueEditor->hide();
    m_stageButton->setEnabled(false);
    m_discardButton->setEnabled(false);
    m_editorContextLabel->setText(path);
    m_editorSourceLabel->setText(sourceLabel(context.viewBits, context.useR0));
    m_editorStatusLabel->setText(QStringLiteral("正在读取完整值…"));
    const QPointer<RegistryDock> guarded(this);
    const auto dispatcher = m_uiDispatcher;
    QThreadPool::globalInstance()->start([guarded, dispatcher, path, name, context, generation]() {
        RegistryValueState value;
        QString error;
        const bool ok = RegistryWorkbenchAccess::read(path, name, context, &value, &error);
        dispatcher->post([guarded, path, name, context, generation, value, error, ok]() {
            if (!guarded || guarded->m_editorGeneration != generation || guarded->m_currentPath != path
                || guarded->m_viewBits != context.viewBits) return;
            if (!ok || !value.exists || !value.complete)
            {
                guarded->m_editorStatusLabel->setText(error.isEmpty() ? QStringLiteral("值不存在或数据不完整，无法编辑。") : ks::i18n::packedSourceText(error));
                return;
            }
            guarded->m_editorPath = path;
            guarded->m_editorName = name;
            guarded->m_editorOriginalType = value.type;
            guarded->m_editorOriginalData = value.data;
            guarded->m_editorViewBits = context.viewBits;
            guarded->m_editorUseR0 = context.useR0;
            RegistryValueState displayed = value;
            for (const auto& change : guarded->m_pendingChanges)
                if (change.keyPath.compare(path, Qt::CaseInsensitive) == 0
                    && change.name.compare(name, Qt::CaseInsensitive) == 0
                    && change.viewBits == context.viewBits && change.useR0 == context.useR0 && !change.deleteValue)
                { displayed.type = change.afterType; displayed.data = change.afterData; break; }
            guarded->m_valueEditor->setValue(path, name, displayed.type, displayed.data);
            guarded->m_valueEditor->show();
            guarded->m_editorReady = true;
            guarded->m_editorStatusLabel->setText(displayed.data == value.data
                ? QStringLiteral("已读取完整原值") : QStringLiteral("显示已暂存草稿，尚未应用"));
        });
    });
}

bool RegistryDock::stageEditorValue()
{
    if (!m_editorReady || m_applyingChanges) return false;
    RegistryValueDraft draft;
    QString error;
    if (!m_valueEditor->value(&draft, &error)) { m_editorStatusLabel->setText(error); return false; }
    PendingValueChange change;
    change.keyPath = m_editorPath;
    change.name = m_editorName;
    change.beforeExists = true;
    change.beforeType = m_editorOriginalType;
    change.beforeData = m_editorOriginalData;
    change.afterType = draft.type;
    change.afterData = draft.data;
    change.viewBits = m_editorViewBits;
    change.useR0 = m_editorUseR0;
    qsizetype existingIndex = -1;
    for (qsizetype index = 0; index < m_pendingChanges.size(); ++index)
    {
        const auto& existing = m_pendingChanges.at(index);
        if (existing.keyPath.compare(change.keyPath, Qt::CaseInsensitive) == 0
            && existing.name.compare(change.name, Qt::CaseInsensitive) == 0
            && existing.viewBits == change.viewBits && existing.useR0 == change.useR0)
        {
            change.beforeExists = existing.beforeExists;
            change.beforeType = existing.beforeType;
            change.beforeData = existing.beforeData;
            existingIndex = index;
            break;
        }
    }
    if (!change.beforeExists || change.afterType != change.beforeType || change.afterData != change.beforeData)
    {
        qsizetype bytes = change.beforeData.size() + change.afterData.size();
        for (qsizetype i = 0; i < m_pendingChanges.size(); ++i)
            if (i != existingIndex) bytes += m_pendingChanges.at(i).beforeData.size() + m_pendingChanges.at(i).afterData.size();
        if ((existingIndex < 0 && m_pendingChanges.size() >= 1024) || bytes > 64 * 1024 * 1024)
        { m_editorStatusLabel->setText(QStringLiteral("暂存达到容量上限，请先应用或清空。")); return false; }
        if (existingIndex >= 0) m_pendingChanges[existingIndex] = change;
        else m_pendingChanges.push_back(change);
    }
    else if (existingIndex >= 0) m_pendingChanges.removeAt(existingIndex);
    m_valueEditor->setValue(m_editorPath, m_editorName, draft.type, draft.data);
    m_editorStatusLabel->setText(QStringLiteral("已暂存，尚未写入注册表"));
    updatePendingChanges();
    return true;
}

void RegistryDock::discardEditorValue()
{
    if (!m_editorReady || m_applyingChanges) return;
    for (qsizetype i = m_pendingChanges.size(); i > 0; --i)
    {
        const auto& change = m_pendingChanges.at(i - 1);
        if (change.keyPath.compare(m_editorPath, Qt::CaseInsensitive) == 0
            && change.name.compare(m_editorName, Qt::CaseInsensitive) == 0
            && change.viewBits == m_editorViewBits && change.useR0 == m_editorUseR0)
            m_pendingChanges.removeAt(i - 1);
    }
    m_valueEditor->setValue(m_editorPath, m_editorName, m_editorOriginalType, m_editorOriginalData);
    m_editorStatusLabel->setText(QStringLiteral("已放弃当前值修改"));
    updatePendingChanges();
}

void RegistryDock::updatePendingChanges()
{
    // 键/值读取或变更进行期间 m_applyingChanges 保持为 true；复位后（成功、失败、未取得回执或提交被拒绝）
    // finishLegacyMutation 都会调用本函数，在此统一收起变更进度行（进度行不属于变更时不受影响）。
    if (!m_applyingChanges)
    {
        finishLegacyMutationProgress();
    }
    if (!m_changesTable) return;
    m_changesTable->setRowCount(static_cast<int>(m_pendingChanges.size()));
    for (qsizetype i = 0; i < m_pendingChanges.size(); ++i)
    {
        const auto& change = m_pendingChanges.at(i);
        const QStringList cells{change.keyPath, change.name.isEmpty() ? ks::i18n::sourceText(QStringLiteral("(默认)")) : change.name,
            change.beforeExists ? formatValueData(change.beforeType, change.beforeData) : ks::i18n::sourceText(QStringLiteral("不存在")),
            change.deleteValue ? ks::i18n::sourceText(QStringLiteral("删除值")) : formatValueData(change.afterType, change.afterData),
            sourceLabel(change.viewBits, change.useR0), change.result.isEmpty() ? ks::i18n::sourceText(QStringLiteral("待应用")) : ks::i18n::packedSourceText(change.result)};
        for (int column = 0; column < cells.size(); ++column)
            m_changesTable->setItem(static_cast<int>(i), column, new QTableWidgetItem(cells.at(column)));
    }
    m_rightTabWidget->setTabText(2, ks::i18n::sourceText(QStringLiteral("待应用 (%1)")).arg(m_pendingChanges.size()));
    m_applyChangesButton->setEnabled(!m_pendingChanges.isEmpty() && !m_applyingChanges);
}

ks::ui::AsyncOperation& RegistryDock::applyOperation()
{
    if (!m_applyOperation)
    {
        m_applyOperation = std::make_unique<ks::ui::AsyncOperation>(this);
        m_applyOperation->setStateChangedCallback([this] {
            if (m_applyingChanges && !m_applyOperation->isBusy() && !m_applyReceipt) finishApplyWithoutReceipt();
        });
    }
    return *m_applyOperation;
}

void RegistryDock::finishApplyWithoutReceipt()
{
    // 未取得回执（投递丢失、拒绝或异常）也表示本次提交/恢复已结束：收起待应用页进度行。
    if (m_changesTable != nullptr)
    {
        ks::ui::InlineProgressStrip* const pendingStrip =
            ks::ui::FindProgressStripSlot(m_changesTable->parentWidget(), kPendingProgressSlot);
        ks::ui::FinishInlineProgressOwner(pendingStrip, QStringLiteral("registry_pending_apply"));
        ks::ui::FinishInlineProgressOwner(pendingStrip, QStringLiteral("registry_pending_restore"));
    }
    m_applyingChanges = false;
    m_valueEditor->setEnabled(true);
    m_viewCombo->setEnabled(true);
    m_editorReady = false;
    m_valueEditor->hide();
    updatePendingChanges();
    updateStatusBar(QStringLiteral("注册表操作未取得完整回执；请刷新后核对。"));
}

RegistryDock::PendingApplyResult RegistryDock::applyPendingValueBatch(const QVector<PendingValueChange>& changes,
    const std::shared_ptr<std::atomic_bool>& closed)
{
    PendingApplyResult output;
    for (qsizetype index = 0; index < changes.size(); ++index)
    {
        auto change = changes.at(index); // 每项草稿保留各自的原始目标、视图和通道。
        if (closed->load())
        {
            for (; index < changes.size(); ++index) output.remaining.push_back(changes.at(index));
            break; // 取消不丢弃还没执行的草稿。
        }
        const RegistryAccessContext context{change.viewBits, change.useR0};
        const RegistryApplyValueState before{change.beforeExists, change.beforeType, change.beforeData};
        const RegistryApplyValueState after{!change.deleteValue, change.afterType, change.afterData};
        RegistryApplyResult result; // 共用状态机检查原值、处理取消并记录真实回读。
        const bool ok = RegistryValueTransactions::apply(change.keyPath, change.name,
            before, after, context, result, closed.get());
        if (ok)
        {
            change.result = QStringLiteral("已应用并回读验证");
            output.applied.push_back(change);
            output.recoverable.push_back(change);
        }
        else
        {
            change.result = result.error.isEmpty()
                ? QStringLiteral("回读不一致，请重新读取后核对") : result.error;
            // 只有成功且实际回读过的回执才能用于自动恢复，失败的未知写入保留诊断。
            output.remaining.push_back(change);
        }
    }
    return output;
}

void RegistryDock::applyPendingChanges()
{
    if (m_applyingChanges || !preserveEditorDraft() || m_pendingChanges.isEmpty()) return;
    auto& operation = applyOperation();
    m_applyingChanges = true;
    m_applyReceipt = false;
    m_valueEditor->setEnabled(false);
    m_viewCombo->setEnabled(false);
    m_applyChangesButton->setEnabled(false);
    // applyStrip / applyRun：待应用列表上方的进度行；提交按项写入并逐项回读，事务进行中不提供取消，
    // 未执行的草稿只在窗口关闭时保留为草稿。
    QPointer<ks::ui::InlineProgressStrip> applyStrip;
    const quint64 applyRun = beginPendingProgressRun(m_changesTable, QStringLiteral("registry_pending_apply"),
        QStringLiteral("正在应用暂存修改"), &applyStrip);
    struct Request { QVector<PendingValueChange> changes; std::shared_ptr<std::atomic_bool> closed; };
    const auto ticket = operation.submitTransaction<Request, PendingApplyResult>({m_pendingChanges, m_operationsClosed},
        [](const Request& request) { return applyPendingValueBatch(request.changes, request.closed); },
        [this, applyStrip, applyRun](const PendingApplyResult& result, std::uint64_t) {
            // 提交已结束：收起本轮进度行。
            finishPendingProgressRun(applyStrip, applyRun);
            m_applyReceipt = true;
            m_applyingChanges = false;
            m_valueEditor->setEnabled(true);
            m_viewCombo->setEnabled(true);
            m_pendingChanges = result.remaining;
            m_lastChanges = result.recoverable;
            m_lastDocumentResult.reset();
            m_editorReady = false;
            m_valueEditor->hide();
            updatePendingChanges();
            refreshValueTable();
            updateStatusBar(QStringLiteral("提交完成：成功 %1 项，未完成 %2 项。")
                .arg(result.applied.size()).arg(result.remaining.size()));
            return true;
        }, [this, applyStrip, applyRun](std::exception_ptr)
        {
            // 提交异常：收起本轮进度行后按“未取得回执”收尾。
            finishPendingProgressRun(applyStrip, applyRun);
            m_applyReceipt = true;
            finishApplyWithoutReceipt();
        });
    if (!ticket)
    {
        // 提交被拒绝：不会有结果回调，收起进度行。
        finishPendingProgressRun(applyStrip, applyRun);
        finishApplyWithoutReceipt();
    }
}

void RegistryDock::restoreLastChanges()
{
    if (m_applyingChanges || !preserveEditorDraft()) return;
    if (!m_pendingChanges.isEmpty())
    { QMessageBox::information(this, QStringLiteral("恢复"), QStringLiteral("请先处理当前暂存修改。")); return; }
    if (m_lastDocumentResult)
    {
        if (!m_lastDocumentResult->canUndo)
        { QMessageBox::information(this, QStringLiteral("恢复"), QStringLiteral("本次操作不支持自动撤销，请使用修改前的原始备份进行合并恢复。")); return; }
        m_applyingChanges = true;
        m_viewCombo->setEnabled(false);
        m_valueEditor->setEnabled(false);
        m_applyChangesButton->setEnabled(false);
        m_documentCancel = std::make_shared<std::atomic_bool>(false);
        const auto cancel = m_documentCancel;
        const auto previous = m_lastDocumentResult;
        auto& operation = applyOperation();
        m_applyReceipt = false;
        // restoreStrip / restoreRun：待应用列表上方的进度行；恢复逐项回写，停止后已恢复的项保留，
        // 未恢复部分仍记录在本次结果里，可以再次执行“恢复上次提交”。
        QPointer<ks::ui::InlineProgressStrip> restoreStrip;
        const quint64 restoreRun = beginPendingProgressRun(m_changesTable, QStringLiteral("registry_pending_restore"),
            QStringLiteral("正在恢复上次提交"), &restoreStrip);
        if (!restoreStrip.isNull() && restoreRun != 0)
        {
            restoreStrip->setCancelToolTip(ks::i18n::sourceText(QStringLiteral("恢复完当前项后停止，可再次执行恢复")));
            restoreStrip->setCancelHandler([cancel]() {
                cancel->store(true);
            });
        }
        struct Request { std::shared_ptr<RegistryApplyResult> previous; std::shared_ptr<std::atomic_bool> cancel; };
        const auto ticket = operation.submitTransaction<Request, std::shared_ptr<RegistryApplyResult>>({previous, cancel},
            [](const Request& request) {
                auto result = std::make_shared<RegistryApplyResult>();
                RegistryDocumentApplyService::undoAccess(*request.previous, *result, request.cancel.get());
                return result;
            }, [this, restoreStrip, restoreRun](const std::shared_ptr<RegistryApplyResult>& result, std::uint64_t) {
                // 恢复已结束（完成或停止）：收起本轮进度行。
                finishPendingProgressRun(restoreStrip, restoreRun);
                m_applyReceipt = true;
                m_applyingChanges = false;
                m_viewCombo->setEnabled(true);
                m_valueEditor->setEnabled(true);
                m_editorReady = false;
                m_valueEditor->hide();
                m_lastChanges.clear();
                m_lastDocumentResult = result->completed ? nullptr : result;
                updatePendingChanges();
                refreshCurrentKey(true);
                updateStatusBar(result->completed ? QStringLiteral("上次提交已恢复并回读验证。")
                    : QStringLiteral("恢复未全部完成：%1").arg(result->error));
                return true;
            }, [this](std::exception_ptr) { m_applyReceipt = true; finishApplyWithoutReceipt(); });
        if (!ticket) finishApplyWithoutReceipt();
        return;
    }
    if (m_lastChanges.isEmpty()) return;
    for (auto it = m_lastChanges.crbegin(); it != m_lastChanges.crend(); ++it)
    {
        PendingValueChange restore = *it;
        restore.beforeExists = !it->deleteValue;
        restore.beforeType = it->afterType;
        restore.beforeData = it->afterData;
        restore.deleteValue = !it->beforeExists;
        restore.afterType = it->beforeType;
        restore.afterData = it->beforeData;
        restore.result.clear();
        m_pendingChanges.push_back(restore);
    }
    updatePendingChanges();
    m_rightTabWidget->setCurrentIndex(2);
}

void RegistryDock::filterCurrentValues()
{
    filterValueRows(0, m_valueTable->rowCount(), true);
}

void RegistryDock::filterValueRows(const int firstRow, const int endRow, const bool replaceFilter)
{
    const QString query = m_filterEdit->text();
    QSet<QPersistentModelIndex> excluded, included;
    for (int row = firstRow; row < endRow; ++row)
    {
        bool match = query.isEmpty();
        for (int column = 0; !match && column < m_valueTable->columnCount(); ++column)
            if (auto* item = m_valueTable->item(row, column)) match = item->text().contains(query, Qt::CaseInsensitive);
        const QPersistentModelIndex identity = m_valueTable->model()->index(row, 0, m_valueTable->rootIndex());
        if (!match) excluded.insert(identity);
        else if (!replaceFilter) included.insert(identity);
    }
    if (replaceFilter)
        ks::ui::ApplyTableRowFilterIncrementally(m_valueTable, excluded);
    else
        ks::ui::ApplyTableRowFilterDelta(m_valueTable, excluded, included);
}

void RegistryDock::appendValueRows(const std::shared_ptr<const RegistryKeyListing>& listing,
    int offset, quint64 generation, const QString& selectedName)
{
    if (generation != m_valueLoadGeneration) return;
    if (!m_valueTable->isVisible())
    {
        // Keep the full canonical listing; hidden value pages do not materialize more cells.
        auto retired = std::exchange(m_deferredValueListing, listing);
        if (retired && retired != listing)
            QThreadPool::globalInstance()->start([retired = std::move(retired)]() {});
        m_deferredValueOffset = offset;
        m_deferredValueGeneration = generation;
        m_deferredValueSelection = selectedName;
        return;
    }
    const QPointer<RegistryDock> guarded(this);
    if (ks::ui::DeferTableUiCommitIfContextMenuOpen(this, QStringLiteral("registry-value-batch"),
        {m_valueTable}, [guarded, listing, offset, generation, selectedName]() {
            if (guarded) guarded->appendValueRows(listing, offset, generation, selectedName);
        })) return;
    const int count = static_cast<int>(listing->values.size());
    const int end = qMin(offset + 300, count);
    {
        QSignalBlocker blocked(m_valueTable);
        m_valueTable->setUpdatesEnabled(false);
        m_valueTable->setRowCount(end);
        for (int row = offset; row < end; ++row)
        {
            const auto& value = listing->values.at(row);
            auto* name = new QTableWidgetItem(value.name.isEmpty() ? ks::i18n::sourceText(QStringLiteral("(默认)")) : value.name);
            name->setData(Qt::UserRole, value.name);
            name->setData(Qt::UserRole + 1, value.type);
            name->setData(Qt::UserRole + 2, value.requiredBytes);
            name->setData(Qt::UserRole + 3, value.complete);
            m_valueTable->setItem(row, 0, name);
            m_valueTable->setItem(row, 1, new QTableWidgetItem(valueTypeToText(value.type)));
            QString preview = formatValueData(value.type, value.data);
            if (!value.complete) preview += ks::i18n::sourceText(QStringLiteral(" <摘要 %1/%2 字节>")).arg(value.data.size()).arg(value.requiredBytes);
            auto* dataItem = new QTableWidgetItem(preview); // 值预览单元格，不与 QWidget::data 混名。
            dataItem->setToolTip(ks::i18n::sourceText(QStringLiteral("完整长度：%1 字节；选择后按实际通道读取完整数据。"))
                .arg(value.requiredBytes));
            m_valueTable->setItem(row, 2, dataItem);
        }
        m_valueTable->setUpdatesEnabled(true);
    }
    filterValueRows(offset, end);
    if (end < count)
    {
        QTimer::singleShot(0, this, [guarded, listing, end, generation, selectedName]() {
            if (guarded) guarded->appendValueRows(listing, end, generation, selectedName);
        });
        return;
    }
    // 值列表状态：一个值也没有时在列表区域写明（完整读取为“没有值”，不完整则写明结果不完整），
    // 与读取失败区分开；有值时隐藏状态说明。
    if (count == 0)
    {
        showValueListEmpty(listing->complete, listing->warning);
    }
    else
    {
        clearValueListState();
    }
    updateStatusBar(listing->complete ? QStringLiteral("已加载 %1 个值。选择后读取完整数据。").arg(count)
        : QStringLiteral("已加载 %1 个值，结果不完整：%2").arg(count).arg(listing->warning));
    int selectedRow = -1;
    for (int row = 0; row < count; ++row)
        if (m_valueTable->item(row, 0)->data(Qt::UserRole).toString() == selectedName)
        { selectedRow = row; break; }
    if (selectedRow < 0)
        for (int row = 0; row < count; ++row) if (!ks::ui::IsTableRowExcludedByFilter(m_valueTable, row)) { selectedRow = row; break; }
    if (selectedRow >= 0)
    {
        QSignalBlocker blocked(m_valueTable);
        m_valueTable->selectRow(selectedRow);
    }
    if (selectedRow >= 0) loadSelectedValue();
    else m_editorContextLabel->setText(ks::i18n::sourceText(QStringLiteral("当前键没有可见值。")));
}

void RegistryDock::addLocationTab(const QString& path)
{
    if (!preserveEditorDraft()) return;
    const int index = m_locationTabs->addTab(locationLabel(path));
    m_locationTabs->setTabData(index, QVariantList{path, m_viewBits});
    m_locationTabs->setTabToolTip(index, path + QLatin1Char('\n') + m_viewCombo->currentText());
    m_locationTabs->setCurrentIndex(index);
}

void RegistryDock::showNavigationMenu()
{
    QMenu menu(this);
    applyWorkbenchMenuTheme(menu);
    menu.setObjectName(QStringLiteral("registry_workbench_navigation_menu"));
    QAction* toggle = menu.addAction(m_favoritePaths.contains(m_currentPath)
        ? QStringLiteral("移除当前收藏") : QStringLiteral("收藏当前键"));
    menu.addSeparator();
    for (const QString& path : m_favoritePaths)
    { auto* action = menu.addAction(path); action->setData(path); }
    menu.addSeparator();
    auto* history = menu.addMenu(QStringLiteral("最近访问"));
    applyWorkbenchMenuTheme(*history);
    history->setObjectName(QStringLiteral("registry_workbench_history_menu"));
    const qsizetype count = static_cast<qsizetype>(m_navigationHistory.size());
    for (qsizetype i = count; i > qMax<qsizetype>(0, count - 20); --i)
    {
        const NavigationLocation& location = m_navigationHistory.at(static_cast<size_t>(i - 1));
        const QString view = m_viewCombo->itemText(m_viewCombo->findData(location.viewBits));
        QString label = location.path;
        label.replace(QLatin1Char('&'), QStringLiteral("&&"));
        auto* action = history->addAction(label + QLatin1Char('\t') + view);
        action->setData(location.path);
        action->setProperty("registryViewBits", location.viewBits);
    }
    QAction* selected = menu.exec(QCursor::pos());
    if (selected == toggle)
    {
        if (!m_favoritePaths.removeAll(m_currentPath)) m_favoritePaths.push_back(m_currentPath);
        QSettings().setValue(QStringLiteral("RegistryWorkbench/Favorites"), m_favoritePaths);
    }
    else if (selected && !selected->data().toString().isEmpty())
    {
        const QVariant view = selected->property("registryViewBits");
        navigateToPath(selected->data().toString(), true, view.isValid() ? view.toInt() : -1);
    }
}
