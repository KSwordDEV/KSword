
#include "KernelDock.h"
#include "KernelNavigationCatalog.h"
#include "../UI/TableContextMenu.h"
#include "../UI/TableInteractionSupport.h"
#include "../UI/TableRowFilterSupport.h"
#include "../UI/AsyncOperation.h"
#include "../UI/PageControlStyle.h"
#include "../UI/LazyPageContent.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/VisibleTableWidget.h"
#include "../UI/ThemeBinding.h"
#include "../UI/ThemeAccentIcon.h"
#include "../UI/FeatureRiskTabMarker.h" // 高危/实验页签的统一警告图标（按功能目录标签取）。
#include "../UI/ThemeItemForeground.h"
#include "../UI/InlineProgressStripHost.h" // 页内进度行登记：对象命名空间、原子表、历史 NtQuery 三页的刷新进度。

// ============================================================
// KernelDock.cpp
// 作用说明：
// 1) 实现内核 Dock 的顶层页签 UI（对象命名空间 / 原子表 / SSDT / 历史 NtQuery / 驱动回调）；
// 2) 实现异步刷新、筛选、详情联动与右键菜单；
// 3) 具体底层枚举逻辑放在 Worker 文件，当前文件仅做界面和交互编排。
// ============================================================

#include "../UI/StructuredFieldView.h"
#include "../UI/DetailLayoutRegistry.h"
#include "KernelBaseNamedObjectsTab.h"
#include "KernelDockCidTab.h"
#include "KernelDescriptorTableTab.h"
#include "KernelSlatIommuAuditTab.h"
#include "KernelTextIntegrityTab.h"
#include "KernelVbsPostureTab.h"
#include "KernelDockIpcTab.h"
#include "KernelDeviceDriverObjectsTab.h"
#include "KernelDriverStartIoTab.h"
#include "KernelIoTimerTab.h"
#include "KernelIoctlAuditTab.h"
#include "KernelIoctlDecoderTab.h"
#include "KernelKnowledgeTab.h"
#include "KernelObjectDirectoryDeepTab.h"
#include "KernelObjectTypeMatrixTab.h"
#include "KernelObjectTypeProcedureTab.h"
#include "KernelPatchHookAuditTab.h"
#include "KernelPlatformAuditTab.h"
#include "KernelShadowComparisonTab.h"
#include "../MiscDock/HvciBypass/HvciBypassPage.h"
#include "../MiscDock/HvciBypass/RxpfPage.h"
#include "KernelSymbolicLinkTab.h"
#include "KernelThreadAuditTab.h"
#include "../SettingsDock/AppearanceSettings.h"
#include "../theme.h"

#include <QAbstractItemView>
#include <QAction>
#include <QApplication>
#include <QClipboard>
#include <QComboBox>
#include <QCoreApplication>
#include <QDir>
#include <QEvent>
#include <QEventLoop>
#include <QFileInfo>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QIcon>
#include <QItemSelectionModel>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QModelIndex>
#include <QPainter>
#include <QPixmap>
#include <QProgressBar>
#include <QPushButton>
#include <QSplitter>
#include <QShowEvent>
#include <QSvgRenderer>
#include <QTableWidget>
#include <QTabWidget>
#include <QTimer>
#include <QTreeWidget>
#include <QVBoxLayout>

using ksword::kernel_dock_internal::kernelText;

namespace
{
    // blueButtonStyle：
    // - 作用：统一图标按钮样式（带悬停与按下态）。
    QString blueButtonStyle()
    {
        return KswordTheme::ThemedButtonStyle();
    }

    // blueInputStyle：
    // - 作用：统一筛选输入框样式。
    QString blueInputStyle()
    {
        return QStringLiteral(
            "QLineEdit{border:1px solid %2;border-radius:2px;background:transparent;/* %3 */color:%4;padding:2px 6px;}"
            "QLineEdit:focus{border:1px solid %1;}")
            .arg(KswordTheme::PrimaryBlueHex)
            .arg(KswordTheme::BorderHex())
            .arg(KswordTheme::SurfaceHex())
            .arg(KswordTheme::TextPrimaryHex());
    }

    // headerStyle：
    // - 作用：统一表头样式，强化列标题可读性。

    // itemSelectionStyle：
    // - 作用：统一表格/树控件选中高亮为主题蓝，避免系统默认配色差异。
    QString itemSelectionStyle()
    {
        return QStringLiteral(
            "QTreeWidget::item:selected{background:%1;color:palette(highlighted-text);}")
            .arg(KswordTheme::PrimaryBlueHex);
    }

    // tableRowAsTsv：
    // - 输入 tableWidget 为只读表格，rowIndex 为当前可视行；
    // - 处理：按列顺序提取单元格文本，空值用 <空> 占位，字段使用 Tab 分隔；
    // - 返回：适合粘贴到文本编辑器或电子表格的 TSV；输入无效时返回空字符串。
    QString tableRowAsTsv(const QTableWidget* tableWidget, const int rowIndex)
    {
        if (tableWidget == nullptr || rowIndex < 0 || rowIndex >= tableWidget->rowCount())
        {
            return QString();
        }

        QStringList fieldList;
        fieldList.reserve(tableWidget->columnCount());
        for (int columnIndex = 0; columnIndex < tableWidget->columnCount(); ++columnIndex)
        {
            const QTableWidgetItem* cellItem = tableWidget->item(rowIndex, columnIndex);
            fieldList.push_back(cellItem != nullptr && !cellItem->text().trimmed().isEmpty()
                ? cellItem->text()
                : kernelText("kernel.main.placeholder.empty", QStringLiteral("<空>")));
        }
        return fieldList.join('\t');
    }

    // showCopyRowContextMenu：
    // - 输入 tableWidget 为目标表格，localPosition 为右键位置，selectClickedRow 控制是否同步当前行；
    // - 处理：显示显式主题样式菜单，并将当前/点击行复制为 TSV；
    // - 返回：无返回值；剪贴板不可用或行无效时静默跳过。
    void showCopyRowContextMenu(
        QTableWidget* tableWidget,
        const QPoint& localPosition,
        const bool selectClickedRow)
    {
        if (tableWidget == nullptr)
        {
            return;
        }

        const QModelIndex clickedIndex = tableWidget->indexAt(localPosition);
        int rowIndex = clickedIndex.isValid() ? clickedIndex.row() : tableWidget->currentRow();
        if (selectClickedRow && clickedIndex.isValid())
        {
            tableWidget->setCurrentCell(clickedIndex.row(), clickedIndex.column());
            rowIndex = clickedIndex.row();
        }

        QMenu contextMenu(tableWidget);
        contextMenu.setStyleSheet(KswordTheme::ContextMenuStyle());

        QAction* copyRowAction = contextMenu.addAction(
            QIcon(QStringLiteral(":/Icon/process_copy_row.svg")),
            kernelText("kernel.main.menu.copy_row", QStringLiteral("复制当前行")));
        // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
        ks::ui::SetTableContextActionRole(copyRowAction, ks::ui::TableContextActionRole::CopyRows);
        copyRowAction->setEnabled(rowIndex >= 0 && !ks::ui::IsTableRowExcludedByFilter(tableWidget, rowIndex));

        const QAction* selectedAction = contextMenu.exec(tableWidget->viewport()->mapToGlobal(localPosition));
        if (selectedAction != copyRowAction || rowIndex < 0
            || ks::ui::IsTableRowExcludedByFilter(tableWidget, rowIndex))
        {
            return;
        }

        QClipboard* clipboard = QApplication::clipboard();
        const QString rowText = tableRowAsTsv(tableWidget, rowIndex);
        if (clipboard != nullptr && !rowText.isEmpty())
        {
            clipboard->setText(rowText);
        }
    }

    // statusLabelStyle：
    // - 作用：统一状态标签的颜色与字重。
    QString statusLabelStyle(const QString& colorHex)
    {
        return QStringLiteral("color:%1;font-weight:600;").arg(colorHex);
    }

    // ObjectNamespaceColumn：对象命名空间树列索引。
    enum class ObjectNamespaceColumn : int
    {
        Name = 0,
        Type,
        PathOrScope,
        Status,
        SymbolicTarget,
        Count
    };

    // AtomColumn：原子表列索引。
    enum class AtomColumn : int
    {
        Value = 0,
        Hex,
        Name,
        Source,
        Status,
        Count
    };

    // NtQueryColumn：历史 NtQuery 表列索引。
    enum class NtQueryColumn : int
    {
        Category = 0,
        Function,
        QueryItem,
        Status,
        Summary,
        Count
    };

    // tabIcon：
    // - 作用：返回普通 Tab 图标，保持未选中态与项目图标资源一致。
    // - 变量 iconPath：图标资源路径，统一放在调用点便于审阅。
    QIcon tabIcon(const QString& iconPath)
    {
        // 父子两层均为中性底，原 SVG 交由绘制时校准，保留高 DPI 矢量轮廓。
        return ks::ui::MakeThemeTabAccentIcon(QIcon(iconPath), QColor());
    }

    // selectedTabIcon：
    // - 作用：保留选中态入口，但不再沿用实心强调按钮的深色 OnAccent 配方。
    QIcon selectedTabIcon(const QString& iconPath)
    {
        return ks::ui::MakeThemeTabAccentIcon(QIcon(iconPath), QColor());
    }

    // kVbsPostureTabIconPath：VBS/HVCI 只读体检页签图标（盾牌轮廓），与旁边两个高危实验页的警告图标区分开。
    constexpr char kVbsPostureTabIconPath[] = ":/Icon/process_uncritical.svg";

    // kHvciBypassFallbackIconPath / kRxpfFallbackIconPath：功能目录没给两个实验页标风险时沿用的原图标。
    constexpr char kHvciBypassFallbackIconPath[] = ":/Icon/process_priority.svg";
    constexpr char kRxpfFallbackIconPath[] = ":/Icon/development/terminal_line.svg";

    // miscDuplicateRiskTabIcon：
    // - 作用：内核 › 杂项里与杂项 Dock 同名的实验页（HVCI 绕过、RXPF 模拟）使用的页签图标；
    //   按功能目录里杂项那一项的“高危 / 实验”标签取统一标识图标，两处入口看到的是同一个警告图标；
    // - 调用方式：由下面的 hvciBypassTabIcon / rxpfTabIcon 调用；
    // - 入参 miscPageId：功能目录里杂项 Dock 的页 id（如 "misc.hvci"）；fallbackIconPath：目录没标时使用的原图标；
    // - 返回：已按当前主题校准的页签图标。
    QIcon miscDuplicateRiskTabIcon(const char* miscPageId, const char* fallbackIconPath)
    {
        // riskIcon：目录标为高危时为警告图标，只标实验时为实验室图标，没标时为原图标。
        const QIcon riskIcon = ks::ui::FeatureRiskTabIcon(
            "misc",
            miscPageId,
            QIcon(QString::fromLatin1(fallbackIconPath)));
        return ks::ui::MakeThemeTabAccentIcon(riskIcon, QColor());
    }

    // hvciBypassTabIcon：
    // - 作用：内核 › 杂项 › HVCI 绕过 页签图标（与杂项 Dock 同名页同一标识）；
    // - 调用方式：页签创建与 updateTabIconContrast 的普通态、选中态重绘都调用这一处；
    // - 返回：已按当前主题校准的页签图标。
    QIcon hvciBypassTabIcon()
    {
        return miscDuplicateRiskTabIcon("misc.hvci", kHvciBypassFallbackIconPath);
    }

    // rxpfTabIcon：
    // - 作用：内核 › 杂项 › RXPF 模拟 页签图标（与杂项 Dock 同名页同一标识）；
    // - 调用方式：同 hvciBypassTabIcon；
    // - 返回：已按当前主题校准的页签图标。
    QIcon rxpfTabIcon()
    {
        return miscDuplicateRiskTabIcon("misc.rxpf", kRxpfFallbackIconPath);
    }

}

KernelDock::KernelDock(QWidget* parent)
    : QWidget(parent)
{
    kLogEvent initEvent;
    info << initEvent << "[KernelDock] 构造开始，准备初始化五页内核视图。" << eol;

    m_navigationRegistry = new ksword::kernel_navigation::Registry(this);
    initializeUi();
    initializeConnections();

    // 首屏页必须同步初始化：
    // - KernelDock 常被 ADS 恢复为当前 Dock，此时 show/currentChanged 时序可能不会再触发内部页初始化；
    // - 只初始化当前页，不会全量构建其它重页面，能彻底避免“内核 Dock 黑屏/无 UI”。
    ensureTabInitialized(m_tabWidget != nullptr ? m_tabWidget->currentIndex() : -1);

    // 再保留一次 0ms 兜底，覆盖主题/ADS 延迟恢复导致 currentIndex 稍后改变的情况。
    QTimer::singleShot(0, this, [this]() {
        ensureTabInitialized(m_tabWidget != nullptr ? m_tabWidget->currentIndex() : -1);
    });

    info << initEvent << "[KernelDock] 构造完成。" << eol;
}


KernelDock::~KernelDock()
{
    // Close GUI delivery before member caches and source identities are destroyed.
    for (auto& operation : m_kernelActionOperations)
        if (operation) operation->close();
}


ks::ui::PageNavigationCatalog KernelDock::navigationCatalog(const KernelDock* existing)
{
    return existing != nullptr && existing->m_navigationRegistry != nullptr
        ? existing->m_navigationRegistry->snapshot()
        : ksword::kernel_navigation::catalog();
}

QWidget* KernelDock::activateNavigationDescriptor(const QString& id)
{
    if (m_navigationRegistry == nullptr) return nullptr;
    const auto resolved = ks::ui::ResolvePageNavigationCatalog(navigationCatalog(this), QStringLiteral("Kernel"));
    if (!resolved) return nullptr;
    auto target = std::find_if(resolved->cbegin(), resolved->cend(), [&id](const auto& entry) {
        return entry.page.id == id;
    });
    if (target == resolved->cend() || !target->page.visible || !target->page.enabled) return nullptr;
    QStringList chain;
    QString current = id;
    while (!current.isEmpty())
    {
        const auto* spec = ksword::kernel_navigation::definition(current);
        if (spec == nullptr) return nullptr;
        chain.prepend(current);
        current = QString::fromLatin1(spec->parent);
    }
    const QPointer<KernelDock> guard(this);
    using Binding = ksword::kernel_navigation::Registry::Binding;
    QVector<Binding> selectedChain;
    const auto available = [](const Binding& binding) {
        if (binding.tabs.isNull() || binding.page.isNull()) return false;
        const int index = binding.tabs->indexOf(binding.page);
        return index >= 0 && binding.tabs->isTabVisible(index)
            && binding.tabs->isTabEnabled(index);
    };
    const auto bindingCurrent = [&available](const Binding& binding) {
        return available(binding) && binding.tabs->currentWidget() == binding.page;
    };
    const auto chainCurrent = [&selectedChain, &bindingCurrent]() {
        return std::all_of(selectedChain.cbegin(), selectedChain.cend(), bindingCurrent);
    };
    for (const QString& key : chain)
    {
        // The previous selection synchronously exposes its real child factory.
        ensureCurrentTabReadyForDisplay();
        if (guard.isNull() || !chainCurrent()) return nullptr;
        const auto binding = m_navigationRegistry->binding(key);
        if (!available(binding)) return nullptr;
        binding.tabs->setCurrentIndex(binding.tabs->indexOf(binding.page));
        if (guard.isNull() || !bindingCurrent(binding) || !chainCurrent()) return nullptr;
        selectedChain.push_back(binding);
        ensureCurrentTabReadyForDisplay();
        if (guard.isNull() || !chainCurrent()) return nullptr;
    }
    return !selectedChain.isEmpty() && chainCurrent() ? selectedChain.constLast().page.data() : nullptr;
}

ks::ui::PageNavigationCatalog KernelDock::selfDriverNavigationCatalog(const KernelDock* existing)
{
    auto pages = ksword::kernel_navigation::selfDriverCatalog();
    if (existing == nullptr) return pages;
    const auto tabs = existing->m_selfDriverNavigationTabs;
    const auto widgets = existing->m_selfDriverNavigationPages;
    for (int row = 0; row < pages.size(); ++row)
    {
        auto& page = pages[row];
        const int index = tabs != nullptr && widgets[row] != nullptr ? tabs->indexOf(widgets[row]) : -1;
        if (index < 0) { page.visible = false; page.enabled = false; page.current = false; continue; }
        page.title = tabs->tabText(index);
        page.searchTexts.append(tabs->tabToolTip(index));
        page.visible = tabs->isTabVisible(index);
        page.enabled = tabs->isTabEnabled(index);
        page.current = tabs->currentWidget() == widgets[row];
    }
    return pages;
}

QWidget* KernelDock::activateSelfDriverNavigationDescriptor(const QString& id)
{
    const auto pages = selfDriverNavigationCatalog(this);
    const auto target = std::find_if(pages.cbegin(), pages.cend(), [&id](const auto& page) { return page.id == id; });
    if (target == pages.cend() || !target->visible || !target->enabled) return nullptr;
    const auto widgets = m_selfDriverNavigationPages;
    const QPointer<KernelDock> guard(this);
    const auto tabs = m_selfDriverNavigationTabs;
    const QPointer<QWidget> page(widgets[static_cast<std::size_t>(target - pages.cbegin())]);
    const auto available = [&tabs, &page]() {
        if (tabs.isNull() || page.isNull()) return false;
        const int index = tabs->indexOf(page);
        return index >= 0 && tabs->isTabVisible(index) && tabs->isTabEnabled(index);
    };
    if (!available()) return nullptr;
    tabs->setCurrentIndex(tabs->indexOf(page));
    if (guard.isNull() || m_selfDriverNavigationTabs != tabs || !available() || tabs->currentWidget() != page) return nullptr;
    ensureSelfDriverCurrentTabRefreshed();
    return !guard.isNull() && m_selfDriverNavigationTabs == tabs && available() && tabs->currentWidget() == page ? page.data() : nullptr;
}

QWidget* KernelDock::kswordSelfDriverPage() const
{
    // 返回非拥有指针：页面业务状态仍由当前 KernelDock 实例维护。
    return m_selfDriverPage;
}

bool KernelDock::eventFilter(QObject* watched, QEvent* event)
{
    if (watched == m_minifilterCallbackTree && event != nullptr
        && (event->type() == QEvent::Show || event->type() == QEvent::ShowToParent))
        prepareMinifilterCallbackTree();
    if (watched == m_selfDriverPage &&
        event != nullptr &&
        (event->type() == QEvent::Show ||
         event->type() == QEvent::ShowToParent))
    {
        ensureSelfDriverCurrentTabRefreshed();
    }
    return QWidget::eventFilter(watched, event);
}

void KernelDock::applyKernelResultFilter(KernelResultTable* table, QLineEdit* edit, const int separatorRow)
{
    applyKernelResultFilterAsync(table, edit, separatorRow);
}

int KernelDock::firstKernelResultRow(const KernelResultTable* table) const
{
    if (table != nullptr)
        for (int row = 0; row < table->rowCount(); ++row)
            if (!ks::ui::IsTableRowExcludedByFilter(table, row)) return row;
    return -1;
}

void KernelDock::changeEvent(QEvent* event)
{
    QWidget::changeEvent(event);
    if (event == nullptr || (event->type() != QEvent::PaletteChange
        && event->type() != QEvent::ApplicationPaletteChange) || m_itemThemeRefreshScheduled)
    {
        return;
    }
    // 退出 palette 传播栈后仅更新已标记项；保留当前节点、展开层级和筛选快照。
    m_itemThemeRefreshScheduled = true;
    QTimer::singleShot(0, this, [this]() {
        ks::ui::RefreshThemeItemForegrounds(m_objectNamespaceTree);
        m_itemThemeRefreshScheduled = false;
    });
}

void KernelDock::showEvent(QShowEvent* event)
{
    QWidget::showEvent(event);

    // ADS 恢复布局后，KernelDock 的内部 QTabWidget 可能已经显示但首页尚未初始化。
    // showEvent 里做幂等兜底，保证当前内部页至少有真实 UI 内容。
    ensureCurrentTabReadyForDisplay();
    // Keep the last Show fallback at its original queue position. Older queued
    // checks are redundant, while ADS may restore the active branch in between.
    const quint64 fallbackRevision = ++m_displayFallbackRevision;
    QTimer::singleShot(0, this, [this, fallbackRevision]() {
        if (fallbackRevision == m_displayFallbackRevision)
            ensureCurrentTabReadyForDisplay();
    });
}

void KernelDock::ensureCurrentTabReadyForDisplay()
{
    if (m_tabWidget == nullptr)
    {
        return;
    }

    // ADS restoreState 会恢复外层 Dock 激活状态，但不一定会再次触发内部 QTabWidget
    // currentChanged。这里由 MainWindow/showEvent 主动调用，确保当前页已有真实子控件。
    const bool created = ensureTabInitialized(m_tabWidget->currentIndex());
    // Keep first-display sizing and actual lazy construction notifications.
    // Qt already invalidates geometry for real style/font/size/layout changes.
    if (!created && m_displayGeometryPrepared) return;
    m_displayGeometryPrepared = true;
    m_tabWidget->updateGeometry();
    m_tabWidget->update();
    updateGeometry();
    update();
}

// focusProcessProtectTab / focusProcessProtectTarget 定义在 KernelDock.CallbackIntercept.cpp：
// 切到“进程保护”子页和预填目标都要调用回调页控制器，而控制器类只在那个文件里完整定义。

QString KernelDock::displayStateSummary() const
{
    if (m_tabWidget == nullptr)
    {
        return QStringLiteral("tabWidget=null");
    }

    QWidget* currentPage = m_tabWidget->currentWidget();
    const QSize tabSize = m_tabWidget->size();
    const QSize pageSize = currentPage != nullptr ? currentPage->size() : QSize();
    const int pageChildCount = currentPage != nullptr
        ? currentPage->findChildren<QWidget*>(QString(), Qt::FindDirectChildrenOnly).size()
        : 0;
    const int innerTabCount = m_objectNamespaceInnerTabWidget != nullptr
        ? m_objectNamespaceInnerTabWidget->count()
        : -1;

    // 返回值保持单行，便于日志面板和文件日志直接 grep KernelDockRepair。
    return QStringLiteral(
        "tabCount=%1,current=%2,tabSize=%3x%4,page=%5,pageVisible=%6,pageSize=%7x%8,"
        "pageChildren=%9,objectNsReady=%10,innerTabs=%11")
        .arg(m_tabWidget->count())
        .arg(m_tabWidget->currentIndex())
        .arg(tabSize.width())
        .arg(tabSize.height())
        .arg(currentPage != nullptr ? currentPage->objectName() : QStringLiteral("<null>"))
        .arg(currentPage != nullptr && currentPage->isVisible() ? QStringLiteral("true") : QStringLiteral("false"))
        .arg(pageSize.width())
        .arg(pageSize.height())
        .arg(pageChildCount)
        .arg(m_objectNamespaceTabInitialized ? QStringLiteral("true") : QStringLiteral("false"))
        .arg(innerTabCount);
}

void KernelDock::initializeUi()
{
    // objectName 是 MainWindow 全局 QSS 的锚点
    // （ads--CDockWidget#ksDock_kernel QWidget#KernelDockRoot ...），必须最先设置。
    setObjectName(QStringLiteral("KernelDockRoot"));

    // 这里刻意不设 styleSheet，也不设 autoFillBackground / WA_StyledBackground：
    // 背景透明与否由 MainWindow 单点决定（判据是“背景图已就绪 或 窗口启用了透明背景”），
    // 通过全局 QSS 与挂载时的属性设置下发，主题或外观变更时会整体重建。
    //
    // 这里曾经自带一份规则完全相同、只是选择器前缀不同的实现，判据却只检查“背景图文件是否存在”，
    // 且路径只按 exe 目录解析。于是“开了透明窗口背景但没有背景图”这一最常见的配置被判成不透明；
    // 而控件自身的 styleSheet 优先级高于祖先，这份错判会把全局 QSS 的正确规则整个压掉，
    // 表现就是内核页在大多数情况下都不透明（issue #161）。判据只保留一处，才不会再次跑偏。

    m_rootLayout = new QVBoxLayout(this);
    m_rootLayout->setContentsMargins(0, 0, 0, 0); // 嵌套分类只由实际内容层提供外围留白。
    m_rootLayout->setSpacing(4);

    // 初始化进度条默认隐藏，仅在惰性 Tab 开始构建时短暂显示。
    m_tabInitializingStatusLabel = new QLabel(kernelText("kernel.main.status.ready", QStringLiteral("页面就绪")), this);
    m_tabInitializingStatusLabel->setStyleSheet(statusLabelStyle(KswordTheme::TextSecondaryHex()));
    m_tabInitializingStatusLabel->setVisible(false);

    m_tabInitializingProgressBar = new QProgressBar(this);
    m_tabInitializingProgressBar->setRange(0, 0);
    m_tabInitializingProgressBar->setFixedHeight(4);
    m_tabInitializingProgressBar->setTextVisible(false);
    m_tabInitializingProgressBar->setVisible(false);
    m_tabInitializingProgressBar->setStyleSheet(QStringLiteral(
        "QProgressBar{border:none;background:%1;border-radius:1px;}"
        "QProgressBar::chunk{background:%2;border-radius:1px;}")
        .arg(KswordTheme::BorderHex())
        .arg(KswordTheme::PrimaryBlueHex));
    m_rootLayout->addWidget(m_tabInitializingStatusLabel, 0);
    m_rootLayout->addWidget(m_tabInitializingProgressBar, 0);

    m_tabWidget = new QTabWidget(this);
    // 主Tab承接方形工作区；纯分类子Tab按单一承载关系继承这层外围过渡。
    ks::ui::StyleSquarePageTabsFrame(m_tabWidget);
    ks::ui::InstallParentTabTransition(m_tabWidget);
    m_tabWidget->setIconSize(QSize(16, 16));
    m_rootLayout->addWidget(m_tabWidget, 1);

    m_objectNamespacePage = new QWidget(m_tabWidget);
    m_atomPage = new QWidget(m_tabWidget);
    m_ioManagementPage = new QWidget(m_tabWidget);
    m_miscPage = new QWidget(m_tabWidget);
    m_miscLayout = new QVBoxLayout(m_miscPage);
    m_miscLayout->setContentsMargins(4, 4, 4, 4);
    m_miscLayout->setSpacing(0);
    m_miscInnerTabWidget = new QTabWidget(m_miscPage);
    ks::ui::StyleChildPageTabs(m_miscInnerTabWidget);
    ks::ui::StylePageTabsContentFrame(m_miscInnerTabWidget);
    m_miscInnerTabWidget->setIconSize(QSize(16, 16));
    m_miscLayout->addWidget(m_miscInnerTabWidget, 1);

    m_ntQueryPage = new QWidget(m_miscInnerTabWidget);
    m_timerDpcPage = new QWidget(m_tabWidget);
    m_crossViewPage = new QWidget(m_tabWidget);
    m_ipcPage = new QWidget(m_tabWidget);
    // 两页仅为惰性业务组件的转交壳；让共享外框归一化真实内容，避免多算一层留白。
    m_crossViewPage->setProperty("ksword_page_frame_host", true);
    m_ipcPage->setProperty("ksword_page_frame_host", true);

    // 内核审计与回调聚合页：
    // - 仅改变四个现有业务页面的 UI 层级；
    // - 页面对象和初始化/刷新函数保持原样，避免业务逻辑漂移。
    m_kernelAuditPage = new QWidget(m_tabWidget);
    m_kernelAuditLayout = new QVBoxLayout(m_kernelAuditPage);
    m_kernelAuditLayout->setContentsMargins(4, 4, 4, 4);
    m_kernelAuditInnerTabWidget = new QTabWidget(m_kernelAuditPage);
    ks::ui::StyleChildPageTabs(m_kernelAuditInnerTabWidget);
    ks::ui::StylePageTabsContentFrame(m_kernelAuditInnerTabWidget);
    m_kernelAuditInnerTabWidget->setIconSize(QSize(16, 16));
    m_kernelAuditLayout->addWidget(m_kernelAuditInnerTabWidget, 1);
    m_inlineHookPage = new QWidget(m_kernelAuditInnerTabWidget);
    m_iatEatHookPage = new QWidget(m_kernelAuditInnerTabWidget);
    m_callbackEnumPage = new QWidget(m_kernelAuditInnerTabWidget);
    m_callbackInterceptPage = new QWidget(m_kernelAuditInnerTabWidget);

    // “Ksword自身驱动”容器不加入 KernelDock 顶层；
    // MainWindow 会把整个容器交给 DriverDock，原业务方法仍由 KernelDock 执行。
    m_selfDriverPage = new QWidget(this);
    // DriverDock is lazy-loaded. Keep this transfer-only container hidden until
    // it is reparented into DriverDock's tab widget, otherwise it appears at
    // KernelDock's top-left corner when KernelDock becomes visible first.
    m_selfDriverPage->hide();
    m_selfDriverPage->installEventFilter(this);
    m_selfDriverLayout = new QVBoxLayout(m_selfDriverPage);
    m_selfDriverLayout->setContentsMargins(4, 4, 4, 4);
    m_selfDriverInnerTabWidget = new QTabWidget(m_selfDriverPage);
    ks::ui::StyleChildPageTabs(m_selfDriverInnerTabWidget);
    ks::ui::StylePageTabsContentFrame(m_selfDriverInnerTabWidget);
    m_selfDriverInnerTabWidget->setIconSize(QSize(16, 16));
    m_selfDriverLayout->addWidget(m_selfDriverInnerTabWidget, 1);
    m_driverStatusPage = new QWidget(m_selfDriverInnerTabWidget);

    m_objectNamespaceTabIndex = ksword::kernel_navigation::addTab(m_tabWidget, m_objectNamespacePage,
        tabIcon(QStringLiteral(":/Icon/process_tree.svg")),
        "object");
    m_tabWidget->setTabToolTip(m_objectNamespaceTabIndex, kernelText("kernel.main.tab.object_namespace.tooltip", QStringLiteral("对象管理器命名空间遍历（默认页）")));

    m_atomTabIndex = ksword::kernel_navigation::addTab(m_tabWidget, m_atomPage,
        tabIcon(QStringLiteral(":/Icon/process_threads.svg")),
        "atom");
    m_tabWidget->setTabToolTip(m_atomTabIndex, kernelText("kernel.main.tab.atom.tooltip", QStringLiteral("遍历全局原子范围并提供校验操作")));

    m_ntQueryTabIndex = ksword::kernel_navigation::addTab(m_miscInnerTabWidget, m_ntQueryPage,
        tabIcon(QStringLiteral(":/Icon/process_details.svg")),
        "misc.ntquery");
    m_miscInnerTabWidget->setTabToolTip(m_ntQueryTabIndex, kernelText("kernel.main.tab.nt_query.tooltip", QStringLiteral("旧版内核 NtQuery 信息页")));

    m_miscTabIndex = ksword::kernel_navigation::addTab(m_tabWidget, m_miscPage,
        tabIcon(QStringLiteral(":/Icon/process_details.svg")),
        "misc");
    // 悬停说明点明这里还有两个高危实验页（与杂项中的同名页相同），进入前心里有数。
    m_tabWidget->setTabToolTip(
        m_miscTabIndex,
        ks::i18n::sourceText(QStringLiteral(
            "历史 NtQuery、内核知识、代码完整性、VBS/HVCI，以及“HVCI 绕过”“RXPF 模拟”两个高危实验页")));

    // I/O 管理把原顶层 SSDT、SSSDT、IDT/GDT 收拢为横向子页，并追加 IOCTLS 解码器。
    m_ioManagementTabIndex = ksword::kernel_navigation::addTab(m_tabWidget, m_ioManagementPage,
        tabIcon(QStringLiteral(":/Icon/process_details.svg")),
        "io");
    m_tabWidget->setTabToolTip(
        m_ioManagementTabIndex,
        kernelText(
            "kernel.main.tab.io_management.tooltip",
            QStringLiteral("集中查看 SSDT、ShadowSSDT、IDT、GDT 并解析 IOCTL 控制码")));
    initializeIoManagementTab();

    m_inlineHookTabIndex = ksword::kernel_navigation::addTab(m_kernelAuditInnerTabWidget, m_inlineHookPage,
        tabIcon(QStringLiteral(":/Icon/process_critical.svg")),
        "audit.inline");
    m_kernelAuditInnerTabWidget->setTabToolTip(m_inlineHookTabIndex, kernelText("kernel.main.tab.inline_hook.tooltip", QStringLiteral("扫描内核模块导出函数开头的跳转补丁，可用 NOP 覆盖选中项")));

    m_iatEatHookTabIndex = ksword::kernel_navigation::addTab(m_kernelAuditInnerTabWidget, m_iatEatHookPage,
        tabIcon(QStringLiteral(":/Icon/process_details.svg")),
        "audit.iat");
    m_kernelAuditInnerTabWidget->setTabToolTip(m_iatEatHookTabIndex, kernelText("kernel.main.tab.iat_eat.tooltip", QStringLiteral("检测内核模块导入表和导出表可疑目标指针")));

    m_callbackEnumTabIndex = ksword::kernel_navigation::addTab(m_kernelAuditInnerTabWidget, m_callbackEnumPage,
        tabIcon(QStringLiteral(":/Icon/process_list.svg")),
        "audit.callbacks");
    m_kernelAuditInnerTabWidget->setTabToolTip(
        m_callbackEnumTabIndex,
        kernelText(
            "kernel.main.tab.callback_enum.tooltip",
            QStringLiteral("遍历 KswordARK 可见的系统回调、minifilter 和 System Informer DynData 诊断项")));

    m_callbackTabIndex = ksword::kernel_navigation::addTab(m_kernelAuditInnerTabWidget, m_callbackInterceptPage,
        tabIcon(QStringLiteral(":/Icon/process_critical.svg")),
        "audit.intercept");
    m_kernelAuditInnerTabWidget->setTabToolTip(
        m_callbackTabIndex,
        kernelText(
            "kernel.main.tab.callback.tooltip",
            QStringLiteral("驱动回调拦截规则管理与询问事件处理")));

    // 统一 Patch/Hook 审计页——聚合全部 hook 类型的一键扫描。
    m_patchHookAuditTabIndex = ksword::kernel_navigation::addTab(m_kernelAuditInnerTabWidget, new KernelPatchHookAuditTab(m_kernelAuditInnerTabWidget),
        tabIcon(QStringLiteral(":/Icon/process_critical.svg")),
        "audit.unified");
    m_kernelAuditInnerTabWidget->setTabToolTip(
        m_patchHookAuditTabIndex,
        kernelText(
            "kernel.main.tab.patch_hook_audit.tooltip",
            QStringLiteral("一键扫描 Inline Hook、IAT/EAT、SSDT、ObjectType 和驱动完整性，按风险汇总")));

    // Shadow 比较页——逐条对比 SSDT / ShadowSSDT 所属模块。
    m_shadowComparisonTabIndex = ksword::kernel_navigation::addTab(m_kernelAuditInnerTabWidget, new KernelShadowComparisonTab(m_kernelAuditInnerTabWidget),
        tabIcon(QStringLiteral(":/Icon/process_details.svg")),
        "audit.shadow");
    m_kernelAuditInnerTabWidget->setTabToolTip(
        m_shadowComparisonTabIndex,
        kernelText(
            "kernel.main.tab.shadow_comparison.tooltip",
            QStringLiteral("逐条对比 SSDT 或 ShadowSSDT 服务表当前值与期望模块，高亮被修改的条目")));

    m_kernelAuditTabIndex = ksword::kernel_navigation::addTab(m_tabWidget, m_kernelAuditPage,
        tabIcon(QStringLiteral(":/Icon/process_critical.svg")),
        "audit");
    m_tabWidget->setTabToolTip(
        m_kernelAuditTabIndex,
        kernelText(
            "kernel.main.tab.audit_callbacks.tooltip",
            QStringLiteral("集中查看 Inline Hook、IAT/EAT、回调遍历和驱动回调")));

    const int halAuditTabIndex = ksword::kernel_navigation::addTab(m_tabWidget, new KernelPlatformAuditTab(KernelPlatformAuditTab::Mode::Hal, m_tabWidget),
        tabIcon(QStringLiteral(":/Icon/process_details.svg")),
        "hal");
    m_tabWidget->setTabToolTip(
        halAuditTabIndex,
        kernelText(
            "kernel.main.tab.hal_audit.tooltip",
            QStringLiteral("审计 HalDispatchTable、HalPrivateDispatchTable、HalAcpiDispatchTable 与 HalSubComponents，并受控编辑已验证函数槽")));

    const int wdfAuditTabIndex = ksword::kernel_navigation::addTab(m_tabWidget, new KernelPlatformAuditTab(KernelPlatformAuditTab::Mode::Wdf, m_tabWidget),
        tabIcon(QStringLiteral(":/Icon/process_list.svg")),
        "wdf");
    m_tabWidget->setTabToolTip(
        wdfAuditTabIndex,
        kernelText(
            "kernel.main.tab.wdf_audit.tooltip",
            QStringLiteral("审计 KMDF 绑定函数地址、模块归属/执行节一致性与 WDF 回调，并受控编辑已验证的绑定表函数槽")));

    // VT-x/EPT 页已移到顶层「虚拟化」Dock。
    // 搬家的理由不是页面归属，而是它和标题栏 HVM 右键菜单原本各握一半能力：
    // 准备/释放资源在菜单里，PREPARE/SELF_TEST/EPT 规则在这一页里，两边零
    // 交叉引用，用户在任一侧都走不完一次完整的生命周期。

    m_slatIommuTabIndex = ksword::kernel_navigation::addTab(m_tabWidget, new KernelSlatIommuAuditTab(m_tabWidget),
        tabIcon(QStringLiteral(":/Icon/process_priority.svg")),
        "slat");
    m_tabWidget->setTabToolTip(
        m_slatIommuTabIndex,
        kernelText(
            "kernel.main.tab.slat_iommu.tooltip",
            QStringLiteral("只读 EPT/NPT 虚拟-物理交叉视图、Hypervisor CPUID 与 DMAR/IVRS/IOMMU 运行时取证")));

    m_textIntegrityTabIndex = ksword::kernel_navigation::addTab(m_miscInnerTabWidget, new KernelTextIntegrityTab(m_miscInnerTabWidget),
        tabIcon(QStringLiteral(":/Icon/process_details.svg")),
        "misc.integrity");
    m_miscInnerTabWidget->setTabToolTip(
        m_textIntegrityTabIndex,
        kernelText(
            "kernel.main.tab.text_integrity.tooltip",
            QStringLiteral("把每个已加载模块的可执行节与重定位后的磁盘净映像全量逐字节比对，区分动态重定位位点与无法解释的代码改写")));

    // VBS/HVCI 是只读体检：用盾牌轮廓图标，和紧挨着的两个高危实验页（警告图标）区分开。
    m_vbsPostureTabIndex = ksword::kernel_navigation::addTab(m_miscInnerTabWidget, new KernelVbsPostureTab(m_miscInnerTabWidget),
        tabIcon(QString::fromLatin1(kVbsPostureTabIconPath)),
        "misc.vbs");
    m_miscInnerTabWidget->setTabToolTip(
        m_vbsPostureTabIndex,
        kernelText(
            "kernel.main.tab.vbs_posture.tooltip",
            QStringLiteral("区分 HVCI 策略位与运行时证据，识别「策略说开着但实际没跑」，并列出审计模式/测试签名/CI 调试等降级项")));

    // HVCI W^X 绕过实验页：standalone 页面，自管理 showEvent 首刷。
    // 与杂项中的“HVCI 绕过”是同一个页面：图标按功能目录里杂项那一项的高危/实验标签取（统一警告图标），
    // 页签位置与标题不变，老用户的入口保持原样。
    m_hvciBypassTabIndex = ksword::kernel_navigation::addTab(m_miscInnerTabWidget, new ks::misc::HvciBypassPage(m_miscInnerTabWidget),
        hvciBypassTabIcon(),
        "misc.hvci");
    // 悬停说明先写后果，再说明与杂项中的同名页相同。
    m_miscInnerTabWidget->setTabToolTip(
        m_hvciBypassTabIndex,
        ks::i18n::sourceText(QStringLiteral(
            "高危 · 实验：验证内存完整性保护能否被绕过，可能导致蓝屏或系统无法启动，建议先在虚拟机中试用；与杂项中的“HVCI 绕过”是同一个页面")));

    // RXPF 页错误模拟页：standalone 页面，自管理 showEvent 首刷。
    // 与杂项中的“RXPF 模拟”是同一个页面：图标同样按杂项那一项的目录标签取，位置与标题不变。
    m_rxpfTabIndex = ksword::kernel_navigation::addTab(m_miscInnerTabWidget, new ks::misc::RxpfPage(m_miscInnerTabWidget),
        rxpfTabIcon(),
        "misc.rxpf");
    m_miscInnerTabWidget->setTabToolTip(
        m_rxpfTabIndex,
        ks::i18n::sourceText(QStringLiteral(
            "高危 · 实验：在禁止执行的内存页上模拟执行指令，可能导致蓝屏或系统无法启动，建议先在虚拟机中试用；与杂项中的“RXPF 模拟”是同一个页面")));

    m_timerDpcTabIndex = ksword::kernel_navigation::addTab(m_tabWidget, m_timerDpcPage,
        tabIcon(QStringLiteral(":/Icon/process_threads.svg")),
        "timers");
    m_tabWidget->setTabToolTip(m_timerDpcTabIndex, kernelText("kernel.main.tab.timer_dpc.tooltip", QStringLiteral("按 CPU 只读遍历 KTIMER 表并解析关联 KDPC 例程")));

    // 工作队列线程页只使用系统线程快照、WrQueue 和可信 ActiveExWorker 标志；
    // 不读取或猜测 Critical/Delayed/HyperCritical 队列的未公开链表结构。
    m_workQueueThreadTabIndex = ksword::kernel_navigation::addTab(m_tabWidget, new KernelThreadAuditTab(KernelThreadAuditTab::Mode::WorkQueueThreads, m_tabWidget),
        tabIcon(QStringLiteral(":/Icon/process_threads.svg")),
        "workers");
    m_tabWidget->setTabToolTip(
        m_workQueueThreadTabIndex,
        kernelText(
            "kernel.main.tab.work_queue_threads.tooltip",
            QStringLiteral("基于安全线程证据审计工作队列候选、入口和模块归属")));

    m_crossViewTabIndex = ksword::kernel_navigation::addTab(m_tabWidget, m_crossViewPage,
        tabIcon(QStringLiteral(":/Icon/process_list.svg")),
        "cid");
    m_tabWidget->setTabToolTip(m_crossViewTabIndex, kernelText("kernel.main.tab.cid.tooltip", QStringLiteral("只读 CID / cross-view 证据聚合")));

    m_ipcTabIndex = ksword::kernel_navigation::addTab(m_tabWidget, m_ipcPage,
        tabIcon(QStringLiteral(":/Icon/process_details.svg")),
        "ipc");
    m_tabWidget->setTabToolTip(m_ipcTabIndex, kernelText("kernel.main.tab.ipc.tooltip", QStringLiteral("只读 NamedPipe / ALPC / 通信对象")));

    // 知识中心是纯只读页：目录和正文均由语言包驱动，站内按钮只切换到既有观察页面。
    m_knowledgeTab = new KernelKnowledgeTab(m_miscInnerTabWidget);
    m_knowledgeTab->setRouteHandler([this](const QString& routeId) {
        openKnowledgeRoute(routeId);
    });
    m_knowledgeTabIndex = ksword::kernel_navigation::addTab(m_miscInnerTabWidget, m_knowledgeTab,
        tabIcon(QStringLiteral(":/Icon/knowledge_book.svg")),
        "misc.knowledge");
    m_miscInnerTabWidget->setTabToolTip(
        m_knowledgeTabIndex,
        ks::i18n::text(QStringLiteral("kernel.knowledge.tab.tooltip")));
    ks::i18n::LanguageManager::instance().bindTab(
        m_miscInnerTabWidget,
        m_knowledgeTab,
        QStringLiteral("kernel.knowledge.tab.title"),
        QString());
    ks::i18n::LanguageManager::instance().bindTabToolTip(
        m_miscInnerTabWidget,
        m_knowledgeTab,
        QStringLiteral("kernel.knowledge.tab.tooltip"),
        QString());

    // DynData 的总览与 PDB Profile 直接成为“Ksword自身驱动”的二级页，
    // 不再保留只承载第三层页签的空“动态偏移”容器。
    initializeDynDataTab();
    m_dynDataTabInitialized = true;

    m_driverStatusTabIndex = m_selfDriverInnerTabWidget->addTab(
        m_driverStatusPage,
        tabIcon(QStringLiteral(":/Icon/process_details.svg")),
        kernelText("kernel.main.tab.driver_status.title", QStringLiteral("驱动状态")));
    m_selfDriverInnerTabWidget->setTabToolTip(
        m_driverStatusTabIndex,
        kernelText(
            "kernel.main.tab.driver_status.tooltip",
            QStringLiteral("KswordARK 驱动加载、协议、安全策略、DynData 和功能能力矩阵")));

    // 迁移页离开 KernelDock 顶层后仍需先构建真实内容；
    // 后续自动/手工刷新继续调用原成员函数，不复制驱动状态业务逻辑。
    initializeDriverStatusTab();
    m_driverStatusTabInitialized = true;
    // Transfer to DriverDock changes parentage, so bind these exact real pages once.
    m_selfDriverNavigationTabs = m_selfDriverInnerTabWidget;
    m_selfDriverNavigationPages = {m_dynDataOverviewPage, m_dynDataProfilePage, m_driverStatusPage};

    m_tabWidget->setCurrentIndex(m_objectNamespaceTabIndex);
    updateTabIconContrast();
}

void KernelDock::showTabInitializingProgress(const int tabIndex, const QString& titleText)
{
    if (m_tabInitializingProgressBar == nullptr || m_tabInitializingStatusLabel == nullptr)
    {
        return;
    }

    // 只在当前正要显示的页签上展示进度，避免后台页初始化干扰用户视线。
    if (m_tabWidget != nullptr && m_tabWidget->currentIndex() != tabIndex)
    {
        return;
    }

    m_tabInitializingStatusLabel->setText(kernelText("kernel.main.status.initializing", QStringLiteral("正在初始化 %1 页面...")).arg(titleText));
    m_tabInitializingStatusLabel->setVisible(true);
    m_tabInitializingProgressBar->setVisible(true);
    // 仅把等待反馈同步画出来，不能派发全应用事件让尚在构造的页、主题回调先绘制半成品。
    if (m_tabInitializingStatusLabel->isVisible())
    {
        m_tabInitializingStatusLabel->repaint();
    }
    if (m_tabInitializingProgressBar->isVisible())
    {
        m_tabInitializingProgressBar->repaint();
    }
}

void KernelDock::hideTabInitializingProgress()
{
    if (m_tabInitializingProgressBar != nullptr)
    {
        m_tabInitializingProgressBar->setVisible(false);
    }
    if (m_tabInitializingStatusLabel != nullptr)
    {
        m_tabInitializingStatusLabel->setVisible(false);
    }
}

void KernelDock::updateTabIconContrast()
{
    if (m_tabWidget == nullptr)
    {
        return;
    }

    // 保留原页索引与路由，普通和选中图标都按实际中性背景动态校准。
    const int currentIndex = m_tabWidget->currentIndex();
    m_tabWidget->setTabIcon(m_objectNamespaceTabIndex, tabIcon(QStringLiteral(":/Icon/process_tree.svg")));
    m_tabWidget->setTabIcon(m_atomTabIndex, tabIcon(QStringLiteral(":/Icon/process_threads.svg")));
    m_tabWidget->setTabIcon(m_miscTabIndex, tabIcon(QStringLiteral(":/Icon/process_details.svg")));
    m_tabWidget->setTabIcon(m_ioManagementTabIndex, tabIcon(QStringLiteral(":/Icon/process_details.svg")));
    m_tabWidget->setTabIcon(m_kernelAuditTabIndex, tabIcon(QStringLiteral(":/Icon/process_critical.svg")));
    m_tabWidget->setTabIcon(m_slatIommuTabIndex, tabIcon(QStringLiteral(":/Icon/process_priority.svg")));
    m_tabWidget->setTabIcon(m_timerDpcTabIndex, tabIcon(QStringLiteral(":/Icon/process_threads.svg")));
    m_tabWidget->setTabIcon(m_workQueueThreadTabIndex, tabIcon(QStringLiteral(":/Icon/process_threads.svg")));
    m_tabWidget->setTabIcon(m_crossViewTabIndex, tabIcon(QStringLiteral(":/Icon/process_list.svg")));
    m_tabWidget->setTabIcon(m_ipcTabIndex, tabIcon(QStringLiteral(":/Icon/process_details.svg")));
    if (m_miscInnerTabWidget != nullptr)
    {
        m_miscInnerTabWidget->setTabIcon(m_ntQueryTabIndex, tabIcon(QStringLiteral(":/Icon/process_details.svg")));
        m_miscInnerTabWidget->setTabIcon(m_textIntegrityTabIndex, tabIcon(QStringLiteral(":/Icon/process_details.svg")));
        // VBS/HVCI 体检用盾牌图标；两个实验页与页签创建时一致，按功能目录标签取统一警告图标。
        m_miscInnerTabWidget->setTabIcon(m_vbsPostureTabIndex, tabIcon(QString::fromLatin1(kVbsPostureTabIconPath)));
        m_miscInnerTabWidget->setTabIcon(m_hvciBypassTabIndex, hvciBypassTabIcon());
        m_miscInnerTabWidget->setTabIcon(m_rxpfTabIndex, rxpfTabIcon());
        m_miscInnerTabWidget->setTabIcon(m_knowledgeTabIndex, tabIcon(QStringLiteral(":/Icon/knowledge_book.svg")));
    }

    if (currentIndex == m_objectNamespaceTabIndex)
    {
        m_tabWidget->setTabIcon(currentIndex, selectedTabIcon(QStringLiteral(":/Icon/process_tree.svg")));
    }
    else if (currentIndex == m_atomTabIndex)
    {
        m_tabWidget->setTabIcon(currentIndex, selectedTabIcon(QStringLiteral(":/Icon/process_threads.svg")));
    }
    else if (currentIndex == m_miscTabIndex)
    {
        m_tabWidget->setTabIcon(currentIndex, selectedTabIcon(QStringLiteral(":/Icon/process_details.svg")));
    }
    else if (currentIndex == m_ioManagementTabIndex)
    {
        m_tabWidget->setTabIcon(currentIndex, selectedTabIcon(QStringLiteral(":/Icon/process_details.svg")));
    }
    else if (currentIndex == m_kernelAuditTabIndex)
    {
        m_tabWidget->setTabIcon(currentIndex, selectedTabIcon(QStringLiteral(":/Icon/process_critical.svg")));
    }
    else if (currentIndex == m_slatIommuTabIndex)
    {
        m_tabWidget->setTabIcon(currentIndex, selectedTabIcon(QStringLiteral(":/Icon/process_priority.svg")));
    }
    else if (currentIndex == m_timerDpcTabIndex)
    {
        m_tabWidget->setTabIcon(currentIndex, selectedTabIcon(QStringLiteral(":/Icon/process_threads.svg")));
    }
    else if (currentIndex == m_workQueueThreadTabIndex)
    {
        m_tabWidget->setTabIcon(currentIndex, selectedTabIcon(QStringLiteral(":/Icon/process_threads.svg")));
    }
    else if (currentIndex == m_crossViewTabIndex)
    {
        m_tabWidget->setTabIcon(currentIndex, selectedTabIcon(QStringLiteral(":/Icon/process_list.svg")));
    }
    else if (currentIndex == m_ipcTabIndex)
    {
        m_tabWidget->setTabIcon(currentIndex, selectedTabIcon(QStringLiteral(":/Icon/process_details.svg")));
    }

    if (m_miscInnerTabWidget != nullptr && m_tabWidget->currentIndex() == m_miscTabIndex)
    {
        const int miscCurrentIndex = m_miscInnerTabWidget->currentIndex();
        if (miscCurrentIndex == m_ntQueryTabIndex)
        {
            m_miscInnerTabWidget->setTabIcon(miscCurrentIndex, selectedTabIcon(QStringLiteral(":/Icon/process_details.svg")));
        }
        else if (miscCurrentIndex == m_textIntegrityTabIndex)
        {
            m_miscInnerTabWidget->setTabIcon(miscCurrentIndex, selectedTabIcon(QStringLiteral(":/Icon/process_details.svg")));
        }
        else if (miscCurrentIndex == m_vbsPostureTabIndex)
        {
            m_miscInnerTabWidget->setTabIcon(miscCurrentIndex, selectedTabIcon(QString::fromLatin1(kVbsPostureTabIconPath)));
        }
        else if (miscCurrentIndex == m_knowledgeTabIndex)
        {
            m_miscInnerTabWidget->setTabIcon(miscCurrentIndex, selectedTabIcon(QStringLiteral(":/Icon/knowledge_book.svg")));
        }
        else if (miscCurrentIndex == m_hvciBypassTabIndex)
        {
            // 选中态同样保留统一警告图标，不能在选中时退回旧图标。
            m_miscInnerTabWidget->setTabIcon(miscCurrentIndex, hvciBypassTabIcon());
        }
        else if (miscCurrentIndex == m_rxpfTabIndex)
        {
            m_miscInnerTabWidget->setTabIcon(miscCurrentIndex, rxpfTabIcon());
        }
    }
}

void KernelDock::initializeIoManagementTab()
{
    if (m_ioManagementPage == nullptr || m_ioManagementLayout != nullptr)
    {
        return;
    }

    // m_ioManagementLayout 只承载一个顶端横向 QTabWidget，避免旧顶层页面被额外边距挤压。
    m_ioManagementLayout = new QVBoxLayout(m_ioManagementPage);
    m_ioManagementLayout->setContentsMargins(4, 4, 4, 4);
    m_ioManagementLayout->setSpacing(0);

    m_ioManagementInnerTabWidget = new QTabWidget(m_ioManagementPage);
    ks::ui::StyleChildPageTabs(m_ioManagementInnerTabWidget);
    ks::ui::StylePageTabsContentFrame(m_ioManagementInnerTabWidget);
    m_ioManagementInnerTabWidget->setTabPosition(QTabWidget::North);
    m_ioManagementInnerTabWidget->setDocumentMode(true);
    m_ioManagementLayout->addWidget(m_ioManagementInnerTabWidget, 1);

    // SSDT 与 ShadowSSDT 继续复用原有页面和惰性刷新逻辑，只调整容器层级。
    m_ssdtPage = new QWidget(m_ioManagementInnerTabWidget);
    m_shadowSsdtPage = new QWidget(m_ioManagementInnerTabWidget);
    m_ioSsdtTabIndex = ksword::kernel_navigation::addTab(m_ioManagementInnerTabWidget, m_ssdtPage,
        "io.ssdt");
    m_ioShadowSsdtTabIndex = ksword::kernel_navigation::addTab(m_ioManagementInnerTabWidget, m_shadowSsdtPage,
        "io.shadow");

    // IDT/GDT 分别固定到独立实例，满足截图中的四张内核表横向切换心智模型。
    auto* idtTab = new KernelDescriptorTableTab(
        KernelDescriptorTableKind::Idt,
        m_ioManagementInnerTabWidget);
    auto* gdtTab = new KernelDescriptorTableTab(
        KernelDescriptorTableKind::Gdt,
        m_ioManagementInnerTabWidget);
    m_ioIdtTabIndex = ksword::kernel_navigation::addTab(m_ioManagementInnerTabWidget, idtTab,
        "io.idt");
    m_ioGdtTabIndex = ksword::kernel_navigation::addTab(m_ioManagementInnerTabWidget, gdtTab,
        "io.gdt");

    // IOCTLS 子页为纯 R3 解码器，不访问驱动，因此可以与其余内核表并列即时创建。
    auto* ioctlDecoderTab = new KernelIoctlDecoderTab(m_ioManagementInnerTabWidget);
    m_ioIoctlTabIndex = ksword::kernel_navigation::addTab(m_ioManagementInnerTabWidget, ioctlDecoderTab,
        "io.ioctls");

    // DriverStartIo 子页会对每个 DriverObject 发起 R0 查询，因此与其它 I/O 管理子页
    // 一样只在用户切入时采集：首刷登记进 ensureIoManagementTabInitialized，不另起一条
    // currentChanged，否则会绕开"外层页签当前可见"这道门。
    m_driverStartIoTab = new KernelDriverStartIoTab(m_ioManagementInnerTabWidget);
    m_ioStartIoTabIndex = ksword::kernel_navigation::addTab(m_ioManagementInnerTabWidget, m_driverStartIoTab,
        "io.startio");

    m_ioManagementInnerTabWidget->setTabToolTip(
        m_ioSsdtTabIndex,
        kernelText("kernel.main.tab.ssdt.tooltip", QStringLiteral("驱动侧 SSDT 服务索引遍历结果")));
    m_ioManagementInnerTabWidget->setTabToolTip(
        m_ioShadowSsdtTabIndex,
        kernelText(
            "kernel.main.tab.shadow_ssdt.tooltip",
            QStringLiteral("参考 System Informer 的 win32k/win32u shadow syscall 解析")));
    m_ioManagementInnerTabWidget->setTabToolTip(
        m_ioIdtTabIndex,
        kernelText("kernel.main.inner_tab.idt.tooltip", QStringLiteral("按 CPU 读取 IDT 与 Handler 完整性证据")));
    m_ioManagementInnerTabWidget->setTabToolTip(
        m_ioGdtTabIndex,
        kernelText("kernel.main.inner_tab.gdt.tooltip", QStringLiteral("按 CPU 读取并解码 GDT 段描述符")));
    m_ioManagementInnerTabWidget->setTabToolTip(
        m_ioIoctlTabIndex,
        kernelText("kernel.main.inner_tab.ioctls.tooltip", QStringLiteral("解析 32 位 CTL_CODE 的 Device、Function、Access 与 Method")));
    m_ioManagementInnerTabWidget->setTabToolTip(
        m_ioStartIoTabIndex,
        kernelText(
            "kernel.main.inner_tab.driver_start_io.tooltip",
            QStringLiteral("逐个读取 DriverObject->DriverStartIo，区分空值、读取失败与非空三种状态")));
    m_ioManagementInnerTabWidget->setCurrentIndex(m_ioSsdtTabIndex);
}

void KernelDock::initializeObjectNamespaceTab()
{
    if (m_objectNamespacePage == nullptr || m_objectNamespaceLayout != nullptr)
    {
        return;
    }

    m_objectNamespaceLayout = new QVBoxLayout(m_objectNamespacePage);
    m_objectNamespaceLayout->setContentsMargins(4, 4, 4, 4);
    m_objectNamespaceLayout->setSpacing(6);

    m_objectNamespaceInnerTabWidget = new QTabWidget(m_objectNamespacePage);
    ks::ui::StyleChildPageTabs(m_objectNamespaceInnerTabWidget);
    ks::ui::StylePageTabsContentFrame(m_objectNamespaceInnerTabWidget);
    m_objectNamespaceInnerTabWidget->setIconSize(QSize(16, 16));
    m_objectNamespaceLayout->addWidget(m_objectNamespaceInnerTabWidget, 1);

    m_objectNamespaceOverviewPage = new QWidget(m_objectNamespaceInnerTabWidget);
    m_objectNamespaceOverviewLayout = new QVBoxLayout(m_objectNamespaceOverviewPage);
    m_objectNamespaceOverviewLayout->setContentsMargins(4, 4, 4, 4);
    m_objectNamespaceOverviewLayout->setSpacing(6);

    ksword::kernel_navigation::addTab(m_objectNamespaceInnerTabWidget, m_objectNamespaceOverviewPage,
        tabIcon(QStringLiteral(":/Icon/process_tree.svg")),
        "object.overview");
    ksword::kernel_navigation::addTab(m_objectNamespaceInnerTabWidget, new ks::ui::LazyPageContent(m_objectNamespaceInnerTabWidget, [](QWidget* page) -> QWidget* {
            return new KernelObjectDirectoryDeepTab(page);
        }),
        tabIcon(QStringLiteral(":/Icon/process_tree.svg")),
        "object.directory");
    ksword::kernel_navigation::addTab(m_objectNamespaceInnerTabWidget, new ks::ui::LazyPageContent(m_objectNamespaceInnerTabWidget, [](QWidget* page) -> QWidget* {
            return new KernelBaseNamedObjectsTab(page);
        }),
        tabIcon(QStringLiteral(":/Icon/process_threads.svg")),
        "object.named");
    ksword::kernel_navigation::addTab(m_objectNamespaceInnerTabWidget, new ks::ui::LazyPageContent(m_objectNamespaceInnerTabWidget, [](QWidget* page) -> QWidget* {
            return new KernelSymbolicLinkTab(page);
        }),
        tabIcon(QStringLiteral(":/Icon/process_refresh.svg")),
        "object.links");
    ksword::kernel_navigation::addTab(m_objectNamespaceInnerTabWidget, new ks::ui::LazyPageContent(m_objectNamespaceInnerTabWidget, [](QWidget* page) -> QWidget* {
            return new KernelDeviceDriverObjectsTab(page);
        }),
        tabIcon(QStringLiteral(":/Icon/process_details.svg")),
        "object.drivers");
    auto* ioTimerTab = new ks::ui::LazyPageContent(m_objectNamespaceInnerTabWidget, [](QWidget* page) -> QWidget* {
        auto* content = new KernelIoTimerTab(page);
        content->requestInitialRefresh();
        return content;
    });
    const int ioTimerInnerTabIndex = ksword::kernel_navigation::addTab(m_objectNamespaceInnerTabWidget, ioTimerTab,
        tabIcon(QStringLiteral(":/Icon/process_threads.svg")),
        "object.iotimer");
    m_objectNamespaceInnerTabWidget->setTabToolTip(
        ioTimerInnerTabIndex,
        kernelText(
            "kernel.main.inner_tab.io_timer.tooltip",
            QStringLiteral("枚举 DEVICE_OBJECT.Timer，并提供经三重身份校验的公开 WDM 启动/停止操作")));
    auto* ioctlAuditTab = new ks::ui::LazyPageContent(m_objectNamespaceInnerTabWidget, [](QWidget* page) -> QWidget* {
        auto* content = new KernelIoctlAuditTab(page);
        content->requestInitialRefresh();
        return content;
    });
    ksword::kernel_navigation::addTab(m_objectNamespaceInnerTabWidget, ioctlAuditTab,
        tabIcon(QStringLiteral(":/Icon/process_list.svg")),
        "object.ioctl");
    // ObjectType 方法指针检查：只核对类型表/类型对象地址会漏掉被改写的二级方法指针（Open/Parse/...），
    // 首刷同样只在用户切入子页后才发起 R0 查询。
    auto* objectTypeProcedureTab = new ks::ui::LazyPageContent(m_objectNamespaceInnerTabWidget, [](QWidget* page) -> QWidget* {
        auto* content = new KernelObjectTypeProcedureTab(page);
        content->requestInitialRefresh();
        return content;
    });
    const int objectTypeProcedureTabIndex = ksword::kernel_navigation::addTab(m_objectNamespaceInnerTabWidget, objectTypeProcedureTab,
        tabIcon(QStringLiteral(":/Icon/process_list.svg")),
        "object.procedures");
    m_objectNamespaceInnerTabWidget->setTabToolTip(
        objectTypeProcedureTabIndex,
        kernelText(
            "kernel.main.inner_tab.object_type_procedures.tooltip",
            QStringLiteral("逐个读取 OBJECT_TYPE 里的八个方法指针并核对归属模块，布局未通过运行时自验证时如实显示检查未启用")));
    ksword::kernel_navigation::addTab(m_objectNamespaceInnerTabWidget, new ks::ui::LazyPageContent(m_objectNamespaceInnerTabWidget, [](QWidget* page) -> QWidget* {
            return new KernelObjectTypeMatrixTab(page);
        }),
        tabIcon(QStringLiteral(":/Icon/process_list.svg")),
        "object.types");

    m_objectNamespaceToolLayout = new QHBoxLayout();
    m_objectNamespaceToolLayout->setContentsMargins(0, 0, 0, 0);
    m_objectNamespaceToolLayout->setSpacing(6);

    m_refreshObjectNamespaceButton = new QPushButton(QIcon(":/Icon/process_refresh.svg"), QString(), m_objectNamespaceOverviewPage);
    // 逐页引导目标：对象命名空间刷新按钮。
    m_refreshObjectNamespaceButton->setProperty("ks_tour_target", QStringLiteral("ks_kernel_object_namespace_refresh"));
    m_refreshObjectNamespaceButton->setToolTip(kernelText("kernel.main.object_namespace.refresh.tooltip", QStringLiteral("刷新对象命名空间枚举结果")));
    m_refreshObjectNamespaceButton->setStyleSheet(blueButtonStyle());
    KswordTheme::ApplyCompactIconButtonMetrics(m_refreshObjectNamespaceButton);

    m_objectNamespaceFilterEdit = new QLineEdit(m_objectNamespaceOverviewPage);
    // 命名空间树的专用文本过滤保持原树与过滤信号。
    ks::ui::StyleSearchField(m_objectNamespaceFilterEdit);
    m_objectNamespaceFilterEdit->setPlaceholderText(kernelText("kernel.main.object_namespace.filter.placeholder", QStringLiteral("按根目录/目录路径/对象名/对象类型/状态筛选")));
    m_objectNamespaceFilterEdit->setToolTip(kernelText("kernel.main.object_namespace.filter.tooltip", QStringLiteral("输入关键字后实时过滤对象命名空间树")));
    m_objectNamespaceFilterEdit->setClearButtonEnabled(true);
    // 搜索底色由共享搜索样式管理，保留命名空间树的业务过滤。

    m_objectNamespaceStatusLabel = new QLabel(kernelText("kernel.main.object_namespace.status.waiting", QStringLiteral("状态：等待刷新")), m_objectNamespaceOverviewPage);
    m_objectNamespaceStatusLabel->setStyleSheet(statusLabelStyle(KswordTheme::TextSecondaryHex()));

    m_objectNamespaceToolLayout->addWidget(m_refreshObjectNamespaceButton, 0);
    m_objectNamespaceToolLayout->addWidget(m_objectNamespaceFilterEdit, 1);
    m_objectNamespaceToolLayout->addWidget(m_objectNamespaceStatusLabel, 0);
    ks::ui::NormalizeToolbarRow(m_objectNamespaceToolLayout);
    m_objectNamespaceOverviewLayout->addLayout(m_objectNamespaceToolLayout);

    // 刷新进度行：紧贴工具栏下方，默认隐藏不占位；整次枚举没有可报告的计数，显示忙碌滑块。
    // 枚举是一次后台调用，中途无法停止，因此不提供取消；刷新时按登记名在总览页名下取回。
    // 登记名与 KernelDock.Runtime.cpp 的 objectNamespaceProgressKey() 保持一致。
    ks::ui::InstallInlineProgressStrip(
        m_objectNamespaceOverviewPage,
        QStringLiteral("kernel_object_namespace_progress"),
        m_objectNamespaceOverviewLayout);

    QSplitter* verticalSplitter = new QSplitter(Qt::Vertical, m_objectNamespaceOverviewPage);
    m_objectNamespaceOverviewLayout->addWidget(verticalSplitter, 1);

    QSplitter* horizontalSplitter = new QSplitter(Qt::Horizontal, verticalSplitter);

    m_objectNamespaceTree = new QTreeWidget(horizontalSplitter);
    // 逐页引导目标：对象命名空间树。
    m_objectNamespaceTree->setProperty("ks_tour_target", QStringLiteral("ks_kernel_object_namespace_tree"));
    m_objectNamespaceTree->setColumnCount(static_cast<int>(ObjectNamespaceColumn::Count));
    m_objectNamespaceTree->setHeaderLabels(QStringList{
        kernelText("kernel.main.object_namespace.header.name", QStringLiteral("名称")),
        kernelText("kernel.main.object_namespace.header.type", QStringLiteral("类型")),
        kernelText("kernel.main.object_namespace.header.path_scope", QStringLiteral("路径/说明")),
        kernelText("kernel.main.object_namespace.header.status", QStringLiteral("状态")),
        kernelText("kernel.main.object_namespace.header.symbolic_target", QStringLiteral("符号链接目标"))
        });
    m_objectNamespaceTree->setSelectionMode(QAbstractItemView::SingleSelection);
    m_objectNamespaceTree->setAlternatingRowColors(true);
    ks::ui::InstallThemeItemForegroundDelegate(m_objectNamespaceTree);
    m_objectNamespaceTree->setContextMenuPolicy(Qt::CustomContextMenu);
    m_objectNamespaceTree->setStyleSheet(itemSelectionStyle());
    m_objectNamespaceTree->setUniformRowHeights(true);
    m_objectNamespaceTree->setRootIsDecorated(true);

    // 列宽策略：
    // - 初始布局仍交给全局 TableColumnAutoFit 压入可见宽度；
    // - 不强制隐藏横向滚动条，用户拖宽列后允许 Qt 按需显示。
    m_objectNamespaceTree->header()->setSectionResizeMode(QHeaderView::Stretch);
    m_objectNamespaceTree->setToolTip(kernelText("kernel.main.object_namespace.tree.tooltip", QStringLiteral("文件管理器式对象命名空间树，支持逐级展开与右键操作")));

    m_objectNamespacePropertyTable = new ks::ui::VisibleTableWidget(horizontalSplitter);
    // 所选节点的属性键值映射不需要快照或冻结操作栏。
    ks::ui::SetTableActionBarMode(m_objectNamespacePropertyTable, ks::ui::TableActionBarMode::None);
    m_objectNamespacePropertyTable->setColumnCount(2);
    m_objectNamespacePropertyTable->setHorizontalHeaderLabels(QStringList{
        kernelText("kernel.main.object_namespace.property.header", QStringLiteral("属性项")),
        kernelText("kernel.main.object_namespace.property.value", QStringLiteral("值"))
        });
    m_objectNamespacePropertyTable->setSelectionMode(QAbstractItemView::NoSelection);
    m_objectNamespacePropertyTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_objectNamespacePropertyTable->setAlternatingRowColors(true);
    m_objectNamespacePropertyTable->setContextMenuPolicy(Qt::CustomContextMenu);
    m_objectNamespacePropertyTable->setCornerButtonEnabled(false);
    m_objectNamespacePropertyTable->verticalHeader()->setVisible(false);
    m_objectNamespacePropertyTable->horizontalHeader()->setResizeContentsPrecision(100);
    m_objectNamespacePropertyTable->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    m_objectNamespacePropertyTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    m_objectNamespacePropertyTable->setColumnWidth(0, 220);
    m_objectNamespacePropertyTable->setToolTip(kernelText("kernel.main.object_namespace.property.tooltip", QStringLiteral("当前选中节点的字段详情（字段名 + 字段值）")));

    m_objectNamespaceDetailEditor = new ks::ui::StructuredFieldView(verticalSplitter);
    m_objectNamespaceDetailEditor->setObjectName(QStringLiteral("ks_object_namespace_detail_editor"));
    m_objectNamespaceDetailEditor->setDocument(ks::ui::FieldDocument{}.note(kernelText("kernel.main.object_namespace.detail.initial", QStringLiteral("请选择对象命名空间节点查看详情。"))));

    horizontalSplitter->setStretchFactor(0, 3);
    horizontalSplitter->setStretchFactor(1, 2);
    verticalSplitter->setStretchFactor(0, 4);
    verticalSplitter->setStretchFactor(1, 2);

    // 对象命名空间页连接：刷新、筛选、详情联动、右键菜单。
    connect(m_refreshObjectNamespaceButton, &QPushButton::clicked, this, [this]() {
        refreshObjectNamespaceAsync();
    });
    m_objectNamespaceFilterTimer = new QTimer(this);
    m_objectNamespaceFilterTimer->setSingleShot(true);
    m_objectNamespaceFilterTimer->setInterval(120);
    connect(m_objectNamespaceFilterTimer, &QTimer::timeout, this, [this]() {
        rebuildObjectNamespaceTable(m_objectNamespaceFilterEdit->text().trimmed());
    });
    connect(m_objectNamespaceFilterEdit, &QLineEdit::textChanged, this, [this]() {
        m_objectNamespaceFilterTimer->start();
    });
    connect(m_objectNamespaceTree, &QTreeWidget::currentItemChanged, this, [this](QTreeWidgetItem*, QTreeWidgetItem*) {
        showObjectNamespaceDetailByCurrentRow();
    });
    connect(m_objectNamespaceTree, &QTreeWidget::customContextMenuRequested, this, [this](const QPoint& localPosition) {
        showObjectNamespaceContextMenu(localPosition);
    });
    connect(m_objectNamespacePropertyTable, &QTableWidget::customContextMenuRequested, this, [this](const QPoint& localPosition) {
        showCopyRowContextMenu(m_objectNamespacePropertyTable, localPosition, false);
    });
}

void KernelDock::initializeAtomTableTab()
{
    if (m_atomPage == nullptr || m_atomLayout != nullptr)
    {
        return;
    }

    m_atomLayout = new QVBoxLayout(m_atomPage);
    m_atomLayout->setContentsMargins(4, 4, 4, 4);
    m_atomLayout->setSpacing(6);

    m_atomToolLayout = new QHBoxLayout();
    m_atomToolLayout->setContentsMargins(0, 0, 0, 0);
    m_atomToolLayout->setSpacing(6);

    m_refreshAtomButton = new QPushButton(QIcon(":/Icon/process_refresh.svg"), QString(), m_atomPage);
    // 逐页引导目标：原子表刷新按钮。
    m_refreshAtomButton->setProperty("ks_tour_target", QStringLiteral("ks_kernel_atom_refresh"));
    m_refreshAtomButton->setToolTip(kernelText("kernel.main.atom.refresh.tooltip", QStringLiteral("刷新原子表遍历结果")));
    m_refreshAtomButton->setStyleSheet(blueButtonStyle());
    KswordTheme::ApplyCompactIconButtonMetrics(m_refreshAtomButton);

    m_atomFilterEdit = new QLineEdit(m_atomPage);
    m_atomFilterEdit->setPlaceholderText(kernelText("kernel.main.atom.filter.placeholder", QStringLiteral("按 Atom 值/十六进制/名称/来源筛选")));
    m_atomFilterEdit->setToolTip(kernelText("kernel.main.atom.filter.tooltip", QStringLiteral("输入关键字后实时过滤原子表")));
    m_atomFilterEdit->setClearButtonEnabled(true);
    ks::ui::StyleSearchField(m_atomFilterEdit);

    m_atomStatusLabel = new QLabel(kernelText("kernel.main.atom.status.waiting", QStringLiteral("状态：等待刷新")), m_atomPage);
    m_atomStatusLabel->setStyleSheet(statusLabelStyle(KswordTheme::TextSecondaryHex()));

    m_atomToolLayout->addWidget(m_refreshAtomButton, 0);
    m_atomToolLayout->addWidget(m_atomFilterEdit, 1);
    m_atomToolLayout->addWidget(m_atomStatusLabel, 0);
    ks::ui::NormalizeToolbarRow(m_atomToolLayout);
    m_atomLayout->addLayout(m_atomToolLayout);

    // 刷新进度行：紧贴工具栏下方，默认隐藏不占位；原子表读取为单次后台任务，显示忙碌滑块。
    // 读取过程不检查停止标志，因此不提供取消；登记名与 KernelDock.Runtime.cpp 的 atomProgressKey() 保持一致。
    ks::ui::InstallInlineProgressStrip(
        m_atomPage,
        QStringLiteral("kernel_atom_progress"),
        m_atomLayout);

    QSplitter* splitter = new QSplitter(Qt::Vertical, m_atomPage);
    m_atomLayout->addWidget(splitter, 1);

    m_atomTable = new KernelResultTable(splitter);
    // 逐页引导目标：原子列表。
    m_atomTable->setProperty("ks_tour_target", QStringLiteral("ks_kernel_atom_table"));
    m_atomTable->preparationFailed = [this] {
        const QPointer<KernelDock> owner(this);
        m_atomRefreshRunning.store(false);
        m_refreshAtomButton->setEnabled(true);
        if (owner) m_atomStatusLabel->setText(ks::i18n::sourceText(QStringLiteral("后台任务发生异常。")));
    };
    // 原子名索引只需快速复制导出，收拢不常用的快照对比。
    ks::ui::SetTableActionBarMode(m_atomTable, ks::ui::TableActionBarMode::Compact);
    m_atomTable->setColumnCount(static_cast<int>(AtomColumn::Count));
    m_atomTable->setHorizontalHeaderLabels(QStringList{
        kernelText("kernel.main.atom.header.value", QStringLiteral("Atom值")),
        kernelText("kernel.main.atom.header.hex", QStringLiteral("十六进制")),
        kernelText("kernel.main.atom.header.name", QStringLiteral("名称")),
        kernelText("kernel.main.atom.header.source", QStringLiteral("来源")),
        kernelText("kernel.main.atom.header.status", QStringLiteral("状态"))
        });
    m_atomTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_atomTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_atomTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_atomTable->setAlternatingRowColors(true);
    m_atomTable->setContextMenuPolicy(Qt::CustomContextMenu);
    m_atomTable->setStyleSheet(itemSelectionStyle());
    m_atomTable->setCornerButtonEnabled(false);
    m_atomTable->verticalHeader()->setVisible(false);

    m_atomTable->horizontalHeader()->setResizeContentsPrecision(100);
    m_atomTable->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    m_atomTable->horizontalHeader()->setSectionResizeMode(static_cast<int>(AtomColumn::Name), QHeaderView::Stretch);
    m_atomTable->setColumnWidth(static_cast<int>(AtomColumn::Value), 110);
    m_atomTable->setColumnWidth(static_cast<int>(AtomColumn::Hex), 110);
    m_atomTable->setColumnWidth(static_cast<int>(AtomColumn::Source), 220);
    m_atomTable->setColumnWidth(static_cast<int>(AtomColumn::Status), 160);

    m_atomDetailEditor = new ks::ui::StructuredFieldView(splitter);
    m_atomDetailEditor->setDocument(ks::ui::FieldDocument{}.note(kernelText("kernel.main.atom.detail.initial", QStringLiteral("请选择一条原子记录查看详情。"))));

    splitter->setStretchFactor(0, 3);
    splitter->setStretchFactor(1, 2);

    ks::ui::DetailLayoutRegistry::registerStructuredHost(
        m_atomTable, m_atomDetailEditor, m_atomPage);
    // 自适应详情：主窗口未最大化且右侧放得下时，原子详情显示在主窗口右侧面板（标题“详情 · 原子表遍历”），否则仍在下方折叠。
    ks::ui::DetailLayoutRegistry::enableAdaptiveSidePanel(
        m_atomDetailEditor,
        QStringLiteral("kernel.atom"),
        QStringLiteral("原子表遍历"));

    // 原子表页连接：刷新、筛选、详情联动、右键菜单。
    connect(m_refreshAtomButton, &QPushButton::clicked, this, [this]() {
        refreshAtomTableAsync();
    });
    auto* atomFilterTimer = new QTimer(m_atomFilterEdit);
    atomFilterTimer->setSingleShot(true);
    atomFilterTimer->setInterval(120);
    connect(m_atomFilterEdit, &QLineEdit::textChanged, atomFilterTimer,
        [atomFilterTimer]() { atomFilterTimer->start(); });
    connect(atomFilterTimer, &QTimer::timeout, this, [this]() { rebuildAtomTable(); });
    connect(m_atomTable->selectionModel(), &QItemSelectionModel::currentChanged, this, [this]() {
        showAtomDetailByCurrentRow();
    });
    connect(m_atomTable, &QTableView::customContextMenuRequested, this, [this](const QPoint& localPosition) {
        showAtomContextMenu(localPosition);
    });
}

void KernelDock::initializeNtQueryTab()
{
    if (m_ntQueryPage == nullptr || m_ntQueryLayout != nullptr)
    {
        return;
    }

    m_ntQueryLayout = new QVBoxLayout(m_ntQueryPage);
    m_ntQueryLayout->setContentsMargins(4, 4, 4, 4);
    m_ntQueryLayout->setSpacing(6);

    m_ntQueryToolLayout = new QHBoxLayout();
    m_ntQueryToolLayout->setContentsMargins(0, 0, 0, 0);
    m_ntQueryToolLayout->setSpacing(6);

    m_refreshNtQueryButton = new QPushButton(QIcon(":/Icon/process_refresh.svg"), QString(), m_ntQueryPage);
    // 逐页引导目标：历史 NtQuery 刷新按钮。
    m_refreshNtQueryButton->setProperty("ks_tour_target", QStringLiteral("ks_kernel_nt_query_refresh"));
    m_refreshNtQueryButton->setToolTip(kernelText("kernel.main.nt_query.refresh.tooltip", QStringLiteral("刷新历史 NtQuery 信息")));
    m_refreshNtQueryButton->setStyleSheet(blueButtonStyle());
    KswordTheme::ApplyCompactIconButtonMetrics(m_refreshNtQueryButton);

    m_ntQueryStatusLabel = new QLabel(kernelText("kernel.main.nt_query.status.waiting", QStringLiteral("状态：等待刷新")), m_ntQueryPage);
    m_ntQueryStatusLabel->setStyleSheet(statusLabelStyle(KswordTheme::TextSecondaryHex()));

    m_ntQueryToolLayout->addWidget(m_refreshNtQueryButton, 0);
    m_ntQueryToolLayout->addWidget(m_ntQueryStatusLabel, 1);
    ks::ui::NormalizeToolbarRow(m_ntQueryToolLayout);
    m_ntQueryLayout->addLayout(m_ntQueryToolLayout);

    // 刷新进度行：紧贴工具栏下方，默认隐藏不占位；NtQuery 批量查询为单次后台任务，显示忙碌滑块。
    // 查询过程不检查停止标志，因此不提供取消；登记名与 KernelDock.Runtime.cpp 的 ntQueryProgressKey() 保持一致。
    ks::ui::InstallInlineProgressStrip(
        m_ntQueryPage,
        QStringLiteral("kernel_nt_query_progress"),
        m_ntQueryLayout);

    QSplitter* splitter = new QSplitter(Qt::Vertical, m_ntQueryPage);
    m_ntQueryLayout->addWidget(splitter, 1);

    m_ntQueryTable = new ks::ui::VisibleTableWidget(splitter);
    // 查询摘要已有详情联动，用紧凑操作保留复制导出。
    ks::ui::SetTableActionBarMode(m_ntQueryTable, ks::ui::TableActionBarMode::Compact);
    m_ntQueryTable->setColumnCount(static_cast<int>(NtQueryColumn::Count));
    m_ntQueryTable->setHorizontalHeaderLabels(QStringList{
        kernelText("kernel.main.nt_query.header.category", QStringLiteral("类别")),
        kernelText("kernel.main.nt_query.header.function", QStringLiteral("函数")),
        kernelText("kernel.main.nt_query.header.item", QStringLiteral("查询项")),
        kernelText("kernel.main.nt_query.header.status", QStringLiteral("状态")),
        kernelText("kernel.main.nt_query.header.summary", QStringLiteral("摘要"))
        });
    m_ntQueryTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_ntQueryTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_ntQueryTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_ntQueryTable->setAlternatingRowColors(true);
    m_ntQueryTable->setContextMenuPolicy(Qt::CustomContextMenu);
    m_ntQueryTable->setStyleSheet(itemSelectionStyle());
    m_ntQueryTable->setCornerButtonEnabled(false);
    m_ntQueryTable->verticalHeader()->setVisible(false);

    m_ntQueryTable->horizontalHeader()->setResizeContentsPrecision(100);
    m_ntQueryTable->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    m_ntQueryTable->horizontalHeader()->setSectionResizeMode(static_cast<int>(NtQueryColumn::Summary), QHeaderView::Stretch);

    m_ntQueryDetailEditor = new ks::ui::StructuredFieldView(splitter);
    m_ntQueryDetailEditor->setDocument(ks::ui::FieldDocument{}.note(kernelText("kernel.main.nt_query.detail.initial", QStringLiteral("请选择一条 NtQuery 结果查看详情。"))));

    splitter->setStretchFactor(0, 3);
    splitter->setStretchFactor(1, 2);

    ks::ui::DetailLayoutRegistry::registerStructuredHost(
        m_ntQueryTable, m_ntQueryDetailEditor, m_ntQueryPage);
    // 自适应详情：条件满足时查询详情显示在主窗口右侧面板（标题“详情 · 历史NtQuery”），否则仍在下方折叠。
    ks::ui::DetailLayoutRegistry::enableAdaptiveSidePanel(
        m_ntQueryDetailEditor,
        QStringLiteral("kernel.misc.ntquery"),
        QStringLiteral("历史NtQuery"));

    // 历史 NtQuery 页连接：刷新与详情联动。
    connect(m_refreshNtQueryButton, &QPushButton::clicked, this, [this]() {
        refreshNtQueryAsync();
    });
    connect(m_ntQueryTable, &QTableWidget::currentCellChanged, this, [this](int, int, int, int) {
        showNtQueryDetailByCurrentRow();
    });
    connect(m_ntQueryTable, &QTableWidget::customContextMenuRequested, this, [this](const QPoint& localPosition) {
        showCopyRowContextMenu(m_ntQueryTable, localPosition, true);
    });
}

void KernelDock::initializeConnections()
{
    // 顶层页签切换：按需初始化对应页面并触发首轮数据加载。
    connect(m_tabWidget, &QTabWidget::currentChanged, this, [this](const int tabIndex) {
        updateTabIconContrast();
        ensureTabInitialized(tabIndex);
    });

    // I/O 管理内部切换只初始化当前 SSDT/ShadowSSDT；IDT/GDT 由各自 showEvent 首刷。
    if (m_ioManagementInnerTabWidget != nullptr)
    {
        connect(
            m_ioManagementInnerTabWidget,
            &QTabWidget::currentChanged,
            this,
            [this](const int innerTabIndex)
            {
                if (m_tabWidget != nullptr &&
                    m_tabWidget->currentIndex() == m_ioManagementTabIndex)
                {
                    ensureIoManagementTabInitialized(innerTabIndex);
                }
            });
    }

    // 内核审计与回调内部切换继续复用原惰性初始化入口；
    // 顶层只识别聚合页，具体业务由当前二级 Tab 决定。
    if (m_kernelAuditInnerTabWidget != nullptr)
    {
        connect(
            m_kernelAuditInnerTabWidget,
            &QTabWidget::currentChanged,
            this,
            [this](const int)
            {
                if (m_tabWidget != nullptr &&
                    m_tabWidget->currentIndex() == m_kernelAuditTabIndex)
                {
                    ensureTabInitialized(m_kernelAuditTabIndex);
                }
            });
    }

    // 内核杂项二级切换只负责历史 NtQuery 的惰性初始化；知识、代码完整性和 VBS/HVCI
    // 仍由各自只读页自行管理，且不会触碰“杂项”Dock。
    if (m_miscInnerTabWidget != nullptr)
    {
        connect(
            m_miscInnerTabWidget,
            &QTabWidget::currentChanged,
            this,
            [this](const int)
            {
                updateTabIconContrast();
                if (m_tabWidget != nullptr &&
                    m_tabWidget->currentIndex() == m_miscTabIndex)
                {
                    ensureTabInitialized(m_miscTabIndex);
                }
            });
    }

    if (m_selfDriverInnerTabWidget != nullptr)
    {
        connect(
            m_selfDriverInnerTabWidget,
            &QTabWidget::currentChanged,
            this,
            [this](const int)
            {
                ensureSelfDriverCurrentTabRefreshed();
            });
    }
}

void KernelDock::ensureSelfDriverCurrentTabRefreshed()
{
    if (m_selfDriverRefreshCheckPending ||
        m_selfDriverPage == nullptr ||
        m_selfDriverInnerTabWidget == nullptr)
    {
        return;
    }
    m_selfDriverRefreshCheckPending = true;
    QTimer::singleShot(0, this, [this]()
    {
        m_selfDriverRefreshCheckPending = false;
        if (m_selfDriverPage == nullptr ||
            m_selfDriverInnerTabWidget == nullptr ||
            !m_selfDriverPage->isVisible())
        {
            return;
        }

        const int currentIndex =
            m_selfDriverInnerTabWidget->currentIndex();
        if ((currentIndex == m_dynDataTabIndex ||
                currentIndex == m_dynDataProfileTabIndex) &&
            !m_dynDataFirstRefreshTriggered)
        {
            m_dynDataFirstRefreshTriggered = true;
            refreshDynDataAsync();
        }
        else if (currentIndex == m_driverStatusTabIndex &&
                 !m_driverStatusFirstRefreshTriggered)
        {
            m_driverStatusFirstRefreshTriggered = true;
            refreshDriverStatusAsync();
        }
    });
}

void KernelDock::initializeCrossViewTab()
{
    if (m_crossViewPage == nullptr)
    {
        return;
    }

    // 只读 CID / cross-view 页直接复用独立组件，避免在主容器里再复制一套采集逻辑。
    auto* layout = new QVBoxLayout(m_crossViewPage);
    layout->setContentsMargins(4, 4, 4, 4);
    layout->setSpacing(0);

    auto* tab = new KernelDockCidTab(m_crossViewPage);
    layout->addWidget(tab, 1);
}

void KernelDock::initializeIpcTab()
{
    if (m_ipcPage == nullptr)
    {
        return;
    }

    // 只读 IPC 页直接复用独立组件，聚合 NamedPipe、ALPC 与通信端点。
    auto* layout = new QVBoxLayout(m_ipcPage);
    layout->setContentsMargins(4, 4, 4, 4);
    layout->setSpacing(0);

    auto* tab = new KernelDockIpcTab(m_ipcPage);
    layout->addWidget(tab, 1);
}

void KernelDock::openKnowledgeRoute(const QString& routeId)
{
    if (m_tabWidget == nullptr)
    {
        return;
    }

    // 路由表只列出知识中心所在 KernelDock 内已经存在的页面；
    // 切页不会自动点击刷新、修复、摘除或其它可能改变系统状态的按钮。
    int targetTabIndex = -1;
    int targetMiscInnerTabIndex = -1;
    if (routeId == QStringLiteral("object_namespace"))
    {
        targetTabIndex = m_objectNamespaceTabIndex;
    }
    else if (routeId == QStringLiteral("io_management"))
    {
        targetTabIndex = m_ioManagementTabIndex;
    }
    else if (routeId == QStringLiteral("kernel_audit"))
    {
        targetTabIndex = m_kernelAuditTabIndex;
    }
    else if (routeId == QStringLiteral("slat_iommu"))
    {
        targetTabIndex = m_slatIommuTabIndex;
    }
    else if (routeId == QStringLiteral("text_integrity"))
    {
        targetTabIndex = m_miscTabIndex;
        targetMiscInnerTabIndex = m_textIntegrityTabIndex;
    }
    else if (routeId == QStringLiteral("vbs"))
    {
        targetTabIndex = m_miscTabIndex;
        targetMiscInnerTabIndex = m_vbsPostureTabIndex;
    }
    else if (routeId == QStringLiteral("timer_dpc"))
    {
        targetTabIndex = m_timerDpcTabIndex;
    }
    else if (routeId == QStringLiteral("work_queue_threads"))
    {
        targetTabIndex = m_workQueueThreadTabIndex;
    }
    else if (routeId == QStringLiteral("cid"))
    {
        targetTabIndex = m_crossViewTabIndex;
    }
    else if (routeId == QStringLiteral("ipc"))
    {
        targetTabIndex = m_ipcTabIndex;
    }

    if (targetTabIndex >= 0)
    {
        if (targetTabIndex == m_miscTabIndex &&
            targetMiscInnerTabIndex >= 0 &&
            m_miscInnerTabWidget != nullptr)
        {
            m_miscInnerTabWidget->setCurrentIndex(targetMiscInnerTabIndex);
        }
        m_tabWidget->setCurrentIndex(targetTabIndex);
        ensureTabInitialized(targetTabIndex);
    }
}

bool KernelDock::ensureTabInitialized(const int tabIndex)
{
    QWidget* const tabPage = m_tabWidget != nullptr ? m_tabWidget->widget(tabIndex) : nullptr;
    if (tabPage == nullptr)
    {
        return false;
    }
    // 已建页只消费真实主题请求，构造守卫由实际初始化分支持有。
    if (tabPage->isVisible())
    {
        ks::ui::PrepareWidgetThemeBindingsForShow(tabPage);
    }
    if (tabIndex == m_objectNamespaceTabIndex && !m_objectNamespaceTabInitialized)
    {
        const ks::ui::ScopedWidgetThemePreparation themePreparation(tabPage);
        showTabInitializingProgress(tabIndex, kernelText("kernel.main.tab.object_namespace.title", QStringLiteral("对象命名空间")));
        initializeObjectNamespaceTab();
        m_objectNamespaceTabInitialized = true;
        hideTabInitializingProgress();
        refreshObjectNamespaceAsync();
        return true;
    }

    if (tabIndex == m_atomTabIndex && !m_atomTabInitialized)
    {
        const ks::ui::ScopedWidgetThemePreparation themePreparation(tabPage);
        showTabInitializingProgress(tabIndex, kernelText("kernel.main.progress.global_atom", QStringLiteral("全局原子表")));
        initializeAtomTableTab();
        m_atomTabInitialized = true;
        hideTabInitializingProgress();
        refreshAtomTableAsync();
        return true;
    }

    if (tabIndex == m_miscTabIndex)
    {
        const int innerTabIndex = m_miscInnerTabWidget != nullptr
            ? m_miscInnerTabWidget->currentIndex()
            : -1;
        if (innerTabIndex == m_ntQueryTabIndex && !m_ntQueryTabInitialized)
        {
            const ks::ui::ScopedWidgetThemePreparation themePreparation(tabPage);
            showTabInitializingProgress(
                tabIndex,
                kernelText("kernel.main.tab.nt_query.progress", QStringLiteral("历史 NtQuery")));
            initializeNtQueryTab();
            m_ntQueryTabInitialized = true;
            hideTabInitializingProgress();
            refreshNtQueryAsync();
            return true;
        }
        return false;
    }

    if (tabIndex == m_ioManagementTabIndex)
    {
        const int innerTabIndex = m_ioManagementInnerTabWidget != nullptr
            ? m_ioManagementInnerTabWidget->currentIndex()
            : -1;
        return ensureIoManagementTabInitialized(innerTabIndex);
    }

    if (tabIndex == m_kernelAuditTabIndex)
    {
        bool created = false;
        const int innerTabIndex = m_kernelAuditInnerTabWidget != nullptr
            ? m_kernelAuditInnerTabWidget->currentIndex()
            : -1;
        if (innerTabIndex == m_inlineHookTabIndex && !m_inlineHookTabInitialized)
        {
            const ks::ui::ScopedWidgetThemePreparation themePreparation(tabPage);
            showTabInitializingProgress(tabIndex, QStringLiteral("Inline Hook"));
            initializeInlineHookTab();
            m_inlineHookTabInitialized = true;
            created = true;
            hideTabInitializingProgress();
            refreshInlineHooksAsync();
        }
        else if (innerTabIndex == m_iatEatHookTabIndex && !m_iatEatHookTabInitialized)
        {
            const ks::ui::ScopedWidgetThemePreparation themePreparation(tabPage);
            showTabInitializingProgress(tabIndex, QStringLiteral("IAT/EAT"));
            initializeIatEatHookTab();
            m_iatEatHookTabInitialized = true;
            created = true;
            hideTabInitializingProgress();
            refreshIatEatHooksAsync();
        }
        else if (innerTabIndex == m_callbackEnumTabIndex && !m_callbackEnumTabInitialized)
        {
            const ks::ui::ScopedWidgetThemePreparation themePreparation(tabPage);
            showTabInitializingProgress(
                tabIndex,
                kernelText("kernel.main.tab.callback_enum.title", QStringLiteral("回调遍历")));
            initializeCallbackEnumTab();
            m_callbackEnumTabInitialized = true;
            created = true;
            hideTabInitializingProgress();
            refreshCallbackEnumAsync();
        }
        else if (innerTabIndex == m_callbackTabIndex && !m_callbackTabInitialized)
        {
            const ks::ui::ScopedWidgetThemePreparation themePreparation(tabPage);
            showTabInitializingProgress(
                tabIndex,
                kernelText("kernel.main.tab.callback.title", QStringLiteral("驱动回调")));
            initializeCallbackInterceptTab();
            m_callbackTabInitialized = true;
            created = true;
            hideTabInitializingProgress();
        }
        return created;
    }

    if (tabIndex == m_timerDpcTabIndex && !m_timerDpcTabInitialized)
    {
        const ks::ui::ScopedWidgetThemePreparation themePreparation(tabPage);
        showTabInitializingProgress(tabIndex, kernelText("kernel.main.tab.timer_dpc.title", QStringLiteral("定时器/DPC")));
        initializeTimerDpcTab();
        m_timerDpcTabInitialized = true;
        hideTabInitializingProgress();
        refreshTimerDpcAfterDynDataAsync();
        return true;
    }

    if (tabIndex == m_crossViewTabIndex && !m_crossViewTabInitialized)
    {
        const ks::ui::ScopedWidgetThemePreparation themePreparation(tabPage);
        showTabInitializingProgress(tabIndex, kernelText("kernel.main.tab.cid.title", QStringLiteral("CID表")));
        initializeCrossViewTab();
        m_crossViewTabInitialized = true;
        hideTabInitializingProgress();
        return true;
    }

    if (tabIndex == m_ipcTabIndex && !m_ipcTabInitialized)
    {
        const ks::ui::ScopedWidgetThemePreparation themePreparation(tabPage);
        showTabInitializingProgress(tabIndex, QStringLiteral("IPC"));
        initializeIpcTab();
        m_ipcTabInitialized = true;
        hideTabInitializingProgress();
        return true;
    }

    return false;
}

bool KernelDock::ensureIoManagementTabInitialized(const int innerTabIndex)
{
    QWidget* const tabPage = m_ioManagementInnerTabWidget != nullptr
        ? m_ioManagementInnerTabWidget->widget(innerTabIndex) : nullptr;
    if (tabPage == nullptr)
    {
        return false;
    }
    if (tabPage->isVisible())
    {
        ks::ui::PrepareWidgetThemeBindingsForShow(tabPage);
    }
    if (innerTabIndex == m_ioSsdtTabIndex && !m_ssdtTabInitialized)
    {
        const ks::ui::ScopedWidgetThemePreparation themePreparation(tabPage);
        showTabInitializingProgress(m_ioManagementTabIndex, QStringLiteral("SSDT"));
        initializeSsdtTab();
        m_ssdtTabInitialized = true;
        hideTabInitializingProgress();
        refreshSsdtAsync();
        return true;
    }

    if (innerTabIndex == m_ioShadowSsdtTabIndex && !m_shadowSsdtTabInitialized)
    {
        const ks::ui::ScopedWidgetThemePreparation themePreparation(tabPage);
        showTabInitializingProgress(m_ioManagementTabIndex, QStringLiteral("ShadowSSDT"));
        initializeShadowSsdtTab();
        m_shadowSsdtTabInitialized = true;
        hideTabInitializingProgress();
        refreshShadowSsdtAsync();
        return true;
    }

    if (innerTabIndex == m_ioStartIoTabIndex && m_driverStartIoTab != nullptr)
    {
        // requestInitialRefresh 自身幂等，重复进出该子页不会重复发起 R0 查询。
        m_driverStartIoTab->requestInitialRefresh();
    }
    return false;
}

namespace
{
    const bool kKernelNavigationRegistered = ks::ui::RegisterTypedPageNavigationCatalog<KernelDock>(QStringLiteral("kernel"));
}
