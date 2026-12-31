// KernelShadowComparisonTab.cpp
// 作用：内核 Shadow 比较页实现——逐条对比 SSDT / ShadowSSDT
// 当前值与基线（期望宿主模块），高亮被修改或重定向的服务项。

#include "KernelShadowComparisonTab.h"
#include "KernelDock.h"
#include "KernelScanProgress.h"
#include "../ArkDriverClient/ArkDriverClient.h"
#include "../UI/InlineProgressStrip.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/KernelDisassemblyDialog.h"
#include "../UI/MainWindowNavigation.h"
#include "../UI/PageControlStyle.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/VisibleTableWidget.h"
#include "../UI/TableRowFilterSupport.h"
#include "../UI/TableInteractionSupport.h"
#include "../UI/ThemeBinding.h"
#include "../UI/TablePresentation.h"
#include "../theme.h"

#include <QAbstractItemView>
#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMetaObject>
#include <QPoint>
#include <QPointer>
#include <QPushButton>
#include <QShowEvent>
#include <QTableWidget>
#include <QTimer>
#include <QScrollBar>
#include <QTableWidgetItem>
#include <QVBoxLayout>

#include <thread>
#include <algorithm>

using ksword::kernel_dock_internal::kernelText;
namespace audit = ks::kernel::audit;

namespace
{
    // 比较结果表格列序号。
    enum CompareColumn : int
    {
        ColIndex = 0,       // 服务号列。
        ColServiceName,     // 函数名列。
        ColAddress,         // 当前地址列。
        ColTableValue,      // 服务表原始值列。
        ColModule,          // 所属模块列。
        ColStatus,          // 比对状态列（正常/可疑）。
        ColCount
    };

    // readOnlyItem：创建不可编辑的表格单元格。
    QTableWidgetItem* readOnlyItem(const QString& text)
    {
        auto* item = new QTableWidgetItem(text);
        item->setFlags(item->flags() & ~Qt::ItemIsEditable);
        return item;
    }

    // 比较对象下拉值定义。
    enum CompareTarget : int
    {
        TargetSsdt = 0,        // 系统服务描述符表。
        TargetShadowSsdt = 1   // 影子系统服务描述符表。
    };

    // kShadowCompareStageCount：一次比较分三个阶段——读取模块快照、读取服务表、核对模块归属。
    constexpr int kShadowCompareStageCount = 3;

}

// ----------------------------------------------------------------
// 构造和析构
// ----------------------------------------------------------------

KernelShadowComparisonTab::KernelShadowComparisonTab(QWidget* parent)
    : QWidget(parent)
{
    initializeUi();
}

KernelShadowComparisonTab::~KernelShadowComparisonTab()
{
    // 通知后台线程尽快退出。
    if (m_cancelFlag != nullptr)
    {
        m_cancelFlag->store(true);
    }
}

// ----------------------------------------------------------------
// showEvent：首次显示时设置初始提示。
// ----------------------------------------------------------------

void KernelShadowComparisonTab::showEvent(QShowEvent* event)
{
    ks::ui::PrepareWidgetThemeBindingsForShow(this); // 首帧不沿用尚未消费的旧主题。
    QWidget::showEvent(event);
    if (!m_firstShown)
    {
        m_firstShown = true;
        m_statusLabel->setText(
            kernelText(
                "kernel.shadow_comparison.status.idle",
                QStringLiteral("选择比较对象后点击开始")));
    }
}

// ----------------------------------------------------------------
// initializeUi：构建工具栏和比较结果表格。
// ----------------------------------------------------------------

void KernelShadowComparisonTab::initializeUi()
{
    // 根布局——6px 统一边距和间距。
    auto* rootLayout = new QVBoxLayout(this);
    rootLayout->setContentsMargins(6, 6, 6, 6);
    rootLayout->setSpacing(6);

    // --- 工具栏 ---
    auto* toolbar = new QHBoxLayout();

    // 比较对象选择。
    m_targetCombo = new QComboBox(this);
    // 逐页引导目标：比较对象下拉框。
    m_targetCombo->setProperty("ks_tour_target", QStringLiteral("ks_kernel_shadow_compare_target"));
    ks::ui::StylePrimaryCombo(m_targetCombo);
    m_targetCombo->addItem(QStringLiteral("SSDT"));
    m_targetCombo->addItem(QStringLiteral("ShadowSSDT"));

    // 开始比较按钮（播放图标）。
    m_scanButton = new QPushButton(
        QIcon(QStringLiteral(":/Icon/process_start.svg")),
        QString(),
        this);
    // 逐页引导目标：开始比较按钮。
    m_scanButton->setProperty("ks_tour_target", QStringLiteral("ks_kernel_shadow_compare_scan"));
    m_scanButton->setToolTip(
        kernelText(
            "kernel.shadow_comparison.scan.tooltip",
            QStringLiteral("扫描所选服务表并逐条比对所属模块")));
    KswordTheme::ApplyCompactIconButtonMetrics(m_scanButton);

    // 取消按钮（停止图标）。
    m_cancelButton = new QPushButton(
        QIcon(QStringLiteral(":/Icon/process_stop.svg")),
        QString(),
        this);
    m_cancelButton->setToolTip(
        kernelText(
            "kernel.shadow_comparison.cancel.tooltip",
            QStringLiteral("取消比较")));
    KswordTheme::ApplyCompactIconButtonMetrics(m_cancelButton);
    m_cancelButton->setEnabled(false);

    // 只看可疑条目复选框。
    m_suspiciousOnlyCheck = new QCheckBox(
        ks::i18n::sourceText(QStringLiteral("只看可疑或未验证")),
        this);
    // 逐页引导目标：只看可疑复选框。
    m_suspiciousOnlyCheck->setProperty("ks_tour_target", QStringLiteral("ks_kernel_shadow_compare_suspicious"));
    m_suspiciousOnlyCheck->setToolTip(
        ks::i18n::sourceText(QStringLiteral("勾选后隐藏已验证正常的服务，保留可疑和未验证条目")));

    // 文本过滤输入框。
    m_filterEdit = new QLineEdit(this);
    ks::ui::StyleSearchField(m_filterEdit);
    m_filterEdit->setClearButtonEnabled(true);
    m_filterEdit->setPlaceholderText(
        kernelText(
            "kernel.shadow_comparison.filter.placeholder",
            QStringLiteral("按函数名或模块名过滤")));

    // 汇总标签。
    m_summaryLabel = new QLabel(this);
    audit::BindAuditLabel(m_summaryLabel, false);

    // 状态标签。
    m_statusLabel = new QLabel(this);
    audit::BindAuditLabel(m_statusLabel, true);

    // 将控件加入工具栏并归一化行高。
    toolbar->addWidget(m_targetCombo);
    toolbar->addWidget(m_scanButton);
    toolbar->addWidget(m_cancelButton);
    toolbar->addWidget(m_suspiciousOnlyCheck);
    toolbar->addWidget(m_filterEdit, 1);

    ks::ui::NormalizeToolbarRow(toolbar);
    rootLayout->addLayout(toolbar);
    // 状态在独立自然高度行换行，长译文不挤压工具控件或撑宽窄窗口。
    auto* statusRow = new QHBoxLayout();
    m_summaryLabel->setWordWrap(true);
    m_summaryLabel->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    m_statusLabel->setWordWrap(true);
    m_statusLabel->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    statusRow->addWidget(m_summaryLabel, 1);
    statusRow->addWidget(m_statusLabel, 1);
    rootLayout->addLayout(statusRow);

    // 扫描进度行：紧贴状态行下方，默认隐藏不占位；取消沿用工具栏的取消按钮，进度行不再放第二个取消。
    m_progressStrip = new ks::ui::InlineProgressStrip(this);
    rootLayout->addWidget(m_progressStrip);

    // --- 结果表格 ---
    m_resultTable = new ks::ui::VisibleTableWidget(this);
    ks::ui::SetTableRowFilterBusinessOwnership(m_resultTable, ks::ui::TableRowFilterBusinessOwnership::ExclusiveSharedIdentity);
    // 完整操作条用于比较结果的复制和导出。
    ks::ui::SetTableActionBarMode(
        m_resultTable, ks::ui::TableActionBarMode::Full);
    m_resultTable->setColumnCount(ColCount);
    m_resultTable->setHorizontalHeaderLabels({
        kernelText("kernel.shadow_comparison.col.index",
                   QStringLiteral("序号")),
        kernelText("kernel.shadow_comparison.col.service_name",
                   QStringLiteral("函数名")),
        kernelText("kernel.shadow_comparison.col.address",
                   QStringLiteral("当前地址")),
        kernelText("kernel.shadow_comparison.col.table_value",
                   QStringLiteral("表值")),
        kernelText("kernel.shadow_comparison.col.module",
                   QStringLiteral("所属模块")),
        kernelText("kernel.shadow_comparison.col.status",
                   QStringLiteral("状态"))
    });

    // 表格基础样式。
    m_resultTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_resultTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_resultTable->setAlternatingRowColors(true);
    m_resultTable->verticalHeader()->setVisible(false);
    m_resultTable->horizontalHeader()->setResizeContentsPrecision(100);
    m_resultTable->horizontalHeader()->setSectionResizeMode(
        QHeaderView::ResizeToContents);
    m_resultTable->horizontalHeader()->setStretchLastSection(true);
    rootLayout->addWidget(m_resultTable, 1);
    audit::InstallColumnPresets(m_resultTable, toolbar,
        {ColIndex, ColServiceName, ColModule, ColStatus},
        {ColServiceName, ColAddress, ColTableValue, ColStatus});
    // 换肤仅更新现有状态文字颜色，不触发服务枚举或模型重建。
    const QPointer<QTableWidget> themedTable(m_resultTable);
    ks::ui::BindWidgetTheme(m_resultTable, [themedTable]()
    {
        if (!themedTable)
        {
            return;
        }
        ks::ui::ApplyTablePresentation(themedTable);
        for (int row = 0; row < themedTable->rowCount(); ++row)
        {
            auto* item = themedTable->item(row, ColStatus);
            if (item != nullptr)
            {
                const auto ownership = static_cast<audit::Ownership>(item->data(Qt::UserRole).toInt());
                item->setForeground(ownership == audit::Ownership::Unexpected
                    ? QBrush(KswordTheme::ErrorColor()) : QBrush(KswordTheme::TextPrimaryColor()));
            }
        }
    });

    m_filterTimer = new QTimer(this);
    m_filterTimer->setSingleShot(true);
    m_filterTimer->setInterval(120);
    connect(m_filterTimer, &QTimer::timeout, this, [this]() { applyFilter(); });

    // --- 信号连接 ---
    connect(m_scanButton, &QPushButton::clicked,
            this, [this]() { startComparison(); });
    connect(m_cancelButton, &QPushButton::clicked,
            this, [this]() { cancelComparison(); });
    // 过滤器变更时重新填表。
    connect(m_suspiciousOnlyCheck, &QCheckBox::toggled,
            this, [this](bool) { applyFilter(); });
    connect(m_filterEdit, &QLineEdit::textChanged,
            this, [this](const QString&) { m_filterTimer->start(); });
    // 结果行右键：反汇编此处 / 转到专项页；复制与导出由共享表格菜单补齐。
    m_resultTable->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(m_resultTable, &QTableWidget::customContextMenuRequested,
            this, [this](const QPoint& position) { showResultContextMenu(position); });
    // 双击结果行：有内核地址时直接打开只读反汇编。
    connect(m_resultTable, &QTableWidget::cellDoubleClicked,
            this, [this](int row, int) { openDisassemblyForRow(row); });
}

// ----------------------------------------------------------------
// startComparison：按选定目标在后台线程扫描服务表。
// ----------------------------------------------------------------

void KernelShadowComparisonTab::startComparison()
{
    if (m_scanning)
    {
        return;
    }
    m_scanning = true;
    m_targetCombo->setEnabled(false);
    m_scanButton->setEnabled(false);
    m_cancelButton->setEnabled(true);
    m_entries.clear();
    m_filterTimer->stop();
    ks::ui::ApplyTableRowFilter(m_resultTable, {});
    m_filterActive = false;
    m_unfilteredSelection = QPersistentModelIndex();
    m_resultTable->setRowCount(0);
    m_summaryLabel->clear();
    m_summaryLabel->setToolTip(QString());
    m_statusLabel->setToolTip(QString());

    m_cancelFlag = std::make_shared<std::atomic_bool>(false);

    m_statusLabel->setText(
        kernelText(
            "kernel.shadow_comparison.status.scanning",
            QStringLiteral("正在扫描……")));

    // 记录用户选择的比较对象。
    const int target = m_targetCombo->currentIndex();
    const QPointer<KernelShadowComparisonTab> safeThis(this);
    auto cancelFlag = m_cancelFlag;

    // 扫描进度：模块快照 → 服务表 → 模块归属（按条目计数）。
    // 取消沿用工具栏按钮；工作线程在每个阶段开始前检查取消标志。
    // progressGeneration：本轮代次，结果回到 UI 线程时只结束属于本轮的进度行。
    const std::uint64_t progressGeneration = ksword::kernel_progress::beginStripRun(
        m_progressStrip,
        QStringLiteral("正在读取内核模块"),
        0);
    // progressRelay：工作线程侧节流投递器，按值移入工作线程。
    ksword::kernel_progress::ThrottledProgressRelay progressRelay(
        m_progressStrip,
        progressGeneration,
        kShadowCompareStageCount);

    std::thread([safeThis, cancelFlag, target, progressRelay, progressGeneration]() mutable
    {
        std::vector<CompareEntry> results;
        std::vector<audit::QueryIssue> issues; // 保留传输失败和未知覆盖原因。

        // 栈构造 DriverClient。
        const ksword::ark::DriverClient client;

        // 根据目标选择调用 SSDT 或 ShadowSSDT。
        const bool isShadow = (target == TargetShadowSsdt);
        const QString stage = isShadow ? QStringLiteral("ShadowSSDT") : QStringLiteral("SSDT");

        // runStages：按三个阶段依次执行；每个阶段开始前检查取消，已取消时直接返回，
        // results 与 issues 保留已经得到的部分，由 UI 线程按“已取消”展示。
        const auto runStages = [&]()
        {
            // 第 1 阶段：服务表枚举前的模块快照。
            progressRelay.report(0, 0, QStringLiteral("正在读取内核模块"), 0);
            const auto before = audit::QueryModules(); // 不信任服务行的导出源模块名。

            // 取消检查点：模块快照之后、服务表查询之前。
            if (cancelFlag->load())
            {
                return;
            }

            // 第 2 阶段：一次 IOCTL 读取所选服务表，期间没有可报告的计数。
            progressRelay.report(0, 0, QStringLiteral("正在读取服务表"), 1);
            auto result = isShadow
                ? client.enumerateShadowSsdt()
                : client.enumerateSsdt(0UL);

            // 取消检查点：服务表查询之后、第二次模块快照之前。
            if (cancelFlag->load())
            {
                return;
            }

            // 第 3 阶段：第二次模块快照后逐条核对归属；entryTotal 即进度总量。
            const qint64 entryTotal = static_cast<qint64>(result.entries.size());
            progressRelay.report(0, entryTotal, QStringLiteral("正在核对模块归属"), 2);
            const auto after = audit::QueryModules(); // 同一模块前后身份一致才允许判断正常。
            if (audit::CheckQuery(issues, stage, result.io.ok,
                result.serviceTableBase != 0 && result.serviceCountFromTable != 0
                    && result.entries.size() == result.returnedCount
                    && result.returnedCount >= result.totalCount, result.io.ntStatus, result.io.win32Error))
            {
                // 遍历所有服务表条目。
                for (const auto& e : result.entries)
                {
                    if (cancelFlag->load())
                    {
                        break;
                    }

                    CompareEntry entry;
                    entry.serviceIndex = e.serviceIndex;
                    entry.serviceName = QString::fromStdString(e.serviceName);
                    entry.serviceRoutineAddress = e.serviceRoutineAddress;
                    entry.currentTableValue = e.currentTableValue;
                    const auto owner = audit::ResolveServiceOwner(e.serviceRoutineAddress,
                        (e.flags & KSWORD_ARK_SSDT_ENTRY_FLAG_TABLE_ADDRESS_VALID) != 0,
                        isShadow, before, after);
                    entry.moduleName = QString::fromStdString(owner.moduleName);
                    entry.ownership = owner.ownership;
                    // 记录本条来自哪张服务表，跳转专项页时不读扫描后可能已改动的下拉框。
                    entry.shadow = isShadow;
                    results.push_back(std::move(entry));

                    // 每核对一条报告一次已完成数量；节流器负责合并高频更新。
                    progressRelay.report(
                        static_cast<qint64>(results.size()),
                        entryTotal,
                        QStringLiteral("正在核对模块归属"),
                        2);
                }
            }

            if (!before.available || !after.available
                || std::any_of(results.begin(), results.end(), [](const CompareEntry& entry)
                    { return entry.ownership == audit::Ownership::Unknown; }))
            {
                issues.push_back({stage, QStringLiteral("模块范围不可用或已变化"), after.status, 0});
            }
        };
        runStages();
        const bool wasCancelled = cancelFlag->load();

        // 回到 UI 线程提交结果。
        QMetaObject::invokeMethod(qApp,
            [safeThis, data = std::move(results), issues = std::move(issues), wasCancelled, progressGeneration]()
            {
                if (safeThis == nullptr)
                {
                    return;
                }
                // 结果（完成、失败或取消）已回到 UI 线程：先结束本轮进度行。
                ksword::kernel_progress::finishStripRun(safeThis->m_progressStrip, progressGeneration);
                safeThis->m_entries = std::move(data);
                safeThis->m_scanning = false;
                safeThis->m_targetCombo->setEnabled(true);
                safeThis->m_scanButton->setEnabled(true);
                safeThis->m_cancelButton->setEnabled(false);
                safeThis->populateTable();

                // 更新状态。
                if (wasCancelled)
                {
                    safeThis->m_statusLabel->setText(
                        kernelText(
                            "kernel.shadow_comparison.status.cancelled",
                            QStringLiteral("已取消")));
                }
                else
                {
                    safeThis->m_statusLabel->setText(
                        kernelText(
                            "kernel.shadow_comparison.status.done",
                            QStringLiteral("比较完成")));
                }

                if (!wasCancelled && !issues.empty())
                {
                    safeThis->m_statusLabel->setText(ks::i18n::sourceText(
                        QStringLiteral("未完成：%1 个查询失败或不完整")).arg(issues.size()));
                }
                safeThis->m_statusLabel->setToolTip(audit::IssueText(issues));
                // 未验证单独计数，零可疑不代表全部正常。
                int suspicious = 0;
                int unknown = 0;
                for (const auto& e : safeThis->m_entries)
                {
                    if (e.ownership == audit::Ownership::Unexpected)
                    {
                        ++suspicious;
                    }
                    if (e.ownership == audit::Ownership::Unknown)
                    {
                        ++unknown;
                    }
                }
                const int total =
                    static_cast<int>(safeThis->m_entries.size());
                safeThis->m_summaryLabel->setText(
                    ks::i18n::sourceText(QStringLiteral("共 %1 项，可疑 %2 项，未验证 %3 项"))
                        .arg(total).arg(suspicious).arg(unknown));
                safeThis->m_summaryLabel->setToolTip(issues.empty() ? QString()
                    : ks::i18n::sourceText(QStringLiteral("当前风险统计仅包含已获取的结果")));
            });
    }).detach();
}

// ----------------------------------------------------------------
// cancelComparison：请求取消后台扫描。
// ----------------------------------------------------------------

void KernelShadowComparisonTab::cancelComparison()
{
    if (m_cancelFlag != nullptr)
    {
        m_cancelFlag->store(true);
    }

    // 正在进行的单次查询无法中断：进度行提示会在当前查询结束后停止。
    if (m_scanning && m_progressStrip != nullptr)
    {
        m_progressStrip->setStage(QStringLiteral("正在取消，等待当前查询结束"));
    }
}

// ----------------------------------------------------------------
// populateTable：按过滤条件填充比较结果表。
// ----------------------------------------------------------------

void KernelShadowComparisonTab::populateTable()
{
    const QPointer<KernelShadowComparisonTab> guard(this);
    if (ks::ui::DeferTableUiCommitIfContextMenuOpen(this, QStringLiteral("shadow-audit-snapshot"),
        {m_resultTable}, [guard]() { if (guard) guard->populateTable(); })) return;
    m_filterTimer->stop();
    m_filterActive = false;
    m_unfilteredSelection = QPersistentModelIndex();
    ks::ui::ApplyTableRowFilter(m_resultTable, {});
    const bool sorting = m_resultTable->isSortingEnabled();
    m_resultTable->setSortingEnabled(false);
    m_resultTable->setRowCount(0);
    int row = 0;
    for (const auto& entry : m_entries)
    {
        // 插入行。
        m_resultTable->insertRow(row);
        m_resultTable->setItem(row, ColIndex,
            readOnlyItem(QString::number(entry.serviceIndex)));
        m_resultTable->setItem(row, ColServiceName,
            readOnlyItem(entry.serviceName));
        m_resultTable->setItem(row, ColAddress,
            readOnlyItem(hex64(entry.serviceRoutineAddress)));
        m_resultTable->setItem(row, ColTableValue,
            readOnlyItem(hex64(entry.currentTableValue)));
        m_resultTable->setItem(row, ColModule,
            readOnlyItem(entry.moduleName));

        // 状态列——可疑条目标红。
        const QString statusText = entry.ownership == audit::Ownership::Unknown
            ? ks::i18n::sourceText(QStringLiteral("未验证"))
            : entry.ownership == audit::Ownership::Unexpected
                ? kernelText("kernel.shadow_comparison.status.suspicious", QStringLiteral("可疑"))
                : kernelText("kernel.shadow_comparison.status.normal", QStringLiteral("正常"));
        auto* statusItem = readOnlyItem(statusText);
        statusItem->setData(Qt::UserRole, static_cast<int>(entry.ownership)); // 换肤使用稳定状态。
        if (entry.ownership == audit::Ownership::Unexpected)
        {
            statusItem->setForeground(KswordTheme::ErrorColor());
        }
        m_resultTable->setItem(row, ColStatus, statusItem);
        m_resultTable->item(row, 0)->setData(Qt::UserRole, static_cast<qulonglong>(row));
        ++row;
    }
    m_resultTable->setSortingEnabled(sorting);
    if (!m_columnsSized && !m_entries.empty())
    {
        m_resultTable->resizeColumnsToContents();
        m_resultTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
        m_columnsSized = true;
    }
    applyFilter(false);
}

void KernelShadowComparisonTab::applyFilter(const bool allowDeferred)
{
    const QPointer<KernelShadowComparisonTab> guard(this);
    if (allowDeferred && ks::ui::DeferTableUiCommitIfContextMenuOpen(this, QStringLiteral("shadow-audit-filter"),
        {m_resultTable}, [guard]() { if (guard) guard->applyFilter(); })) return;
    const bool suspiciousOnly = m_suspiciousOnlyCheck->isChecked();
    const QString textFilter = m_filterEdit->text().trimmed();
    const bool active = suspiciousOnly || !textFilter.isEmpty();
    if (active && !m_filterActive)
    {
        m_unfilteredSelection = m_resultTable->currentIndex();
        m_unfilteredHorizontalScroll = m_resultTable->horizontalScrollBar()->value();
        m_unfilteredVerticalScroll = m_resultTable->verticalScrollBar()->value();
    }
    QSet<QPersistentModelIndex> excluded;
    int firstVisible = -1;
    for (int row = 0; row < m_resultTable->rowCount(); ++row)
    {
        const auto* item = m_resultTable->item(row, 0);
        const auto sourceIndex = item != nullptr ? static_cast<std::size_t>(item->data(Qt::UserRole).toULongLong()) : m_entries.size();
        bool visible = false;
        if (sourceIndex < m_entries.size())
        {
            const auto& entry = m_entries[sourceIndex];
            visible = (!suspiciousOnly || entry.ownership != audit::Ownership::Expected)
                && (textFilter.isEmpty() || entry.serviceName.contains(textFilter, Qt::CaseInsensitive)
                    || entry.moduleName.contains(textFilter, Qt::CaseInsensitive));
        }
        if (!visible) excluded.insert(m_resultTable->model()->index(row, 0));
        else if (firstVisible < 0) firstVisible = row;
    }
    ks::ui::ApplyTableRowFilter(m_resultTable, excluded);
    if (!active && m_filterActive && m_unfilteredSelection.isValid())
        m_resultTable->setCurrentCell(m_unfilteredSelection.row(), m_unfilteredSelection.column());
    else if (m_resultTable->currentRow() < 0 || ks::ui::IsTableRowExcludedByFilter(m_resultTable, m_resultTable->currentRow()))
    {
        if (firstVisible >= 0) m_resultTable->selectRow(firstVisible);
        else { m_resultTable->setCurrentItem(nullptr); m_resultTable->clearSelection(); }
    }
    if (!active && m_filterActive)
    {
        m_resultTable->horizontalScrollBar()->setValue(m_unfilteredHorizontalScroll);
        m_resultTable->verticalScrollBar()->setValue(m_unfilteredVerticalScroll);
        m_unfilteredSelection = QPersistentModelIndex();
    }
    m_filterActive = active;
}

// ----------------------------------------------------------------
// 结果行跳转：右键菜单与双击（只读查看与页面切换，不改任何数据）
// ----------------------------------------------------------------

// buildRowJumpPlan：冻结一行的跳转信息。
// 第 0 列 UserRole 保存 m_entries 下标；新扫描结果可能已写入 m_entries
// 而表格重建仍在延后，所以再用“函数名”“当前地址”两列的显示文字核对是否仍是同一条。
KernelShadowComparisonTab::RowJumpPlan KernelShadowComparisonTab::buildRowJumpPlan(const int tableRow) const
{
    RowJumpPlan plan;
    if (tableRow < 0 || tableRow >= m_resultTable->rowCount())
    {
        return plan;
    }
    // indexItem：保存数据下标的第 0 列；nameItem / addressItem：用于一致性核对。
    const QTableWidgetItem* indexItem = m_resultTable->item(tableRow, ColIndex);
    const QTableWidgetItem* nameItem = m_resultTable->item(tableRow, ColServiceName);
    const QTableWidgetItem* addressItem = m_resultTable->item(tableRow, ColAddress);
    if (indexItem == nullptr || nameItem == nullptr || addressItem == nullptr)
    {
        return plan;
    }
    // sourceIndex：该行在 m_entries 中的下标。
    const std::size_t sourceIndex = static_cast<std::size_t>(indexItem->data(Qt::UserRole).toULongLong());
    if (sourceIndex >= m_entries.size())
    {
        return plan;
    }
    const CompareEntry& entry = m_entries[sourceIndex];
    if (nameItem->text() != entry.serviceName
        || addressItem->text() != hex64(entry.serviceRoutineAddress))
    {
        return plan;
    }

    // 核对通过：地址取“当前地址”列，专项页按本条来源的服务表决定。
    plan.rowValid = true;
    plan.address = entry.serviceRoutineAddress;
    plan.canDisassemble = ks::ui::IsKernelAddress(entry.serviceRoutineAddress);
    plan.pageId = entry.shadow ? QStringLiteral("io.shadow") : QStringLiteral("io.ssdt");
    // tableName：来源服务表名，与下拉框选项写法一致。
    const QString tableName = entry.shadow ? QStringLiteral("ShadowSSDT") : QStringLiteral("SSDT");
    plan.sourceDescription = QStringLiteral("%1 #%2 %3")
        .arg(tableName, QString::number(entry.serviceIndex), entry.serviceName);
    return plan;
}

// showResultContextMenu：比较结果表右键菜单。
// 由 customContextMenuRequested 调用；共享表格菜单在显示时追加复制单元格、复制行与导出。
void KernelShadowComparisonTab::showResultContextMenu(const QPoint& position)
{
    // clickedIndex：右键命中的单元格；点在空白处时无效，不回退到旧选中行。
    const QModelIndex clickedIndex = m_resultTable->indexAt(position);
    // plan：菜单弹出前冻结的跳转信息，菜单关闭后只读它。
    const RowJumpPlan plan = buildRowJumpPlan(clickedIndex.isValid() ? clickedIndex.row() : -1);
    // canJumpPage：命中有效行即可跳转，SSDT 与 ShadowSSDT 都有专项页。
    const bool canJumpPage = plan.rowValid && !plan.pageId.isEmpty();

    // 菜单显式使用共享不透明主题样式，深浅主题下都有实底。
    QMenu menu(this);
    menu.setStyleSheet(KswordTheme::ContextMenuStyle());
    menu.setToolTipsVisible(true);
    // disassembleAction：只读打开该服务例程地址的反汇编窗口。
    QAction* disassembleAction = menu.addAction(ks::i18n::sourceText(QStringLiteral("反汇编此处")));
    disassembleAction->setEnabled(plan.canDisassemble);
    // pageAction：切到 I/O 管理下对应的服务表页。
    QAction* pageAction = menu.addAction(ks::i18n::sourceText(QStringLiteral("转到专项页")));
    pageAction->setEnabled(canJumpPage);
    // 命中了行却没有内核地址时，用悬停说明写清原因。
    if (plan.rowValid && !plan.canDisassemble)
    {
        disassembleAction->setToolTip(ks::i18n::sourceText(QStringLiteral("此行没有可查看的内核地址")));
    }

    // selectedAction：用户选中的动作；共享复制动作自带处理，这里只响应本页两项。
    const QAction* selectedAction = menu.exec(m_resultTable->viewport()->mapToGlobal(position));
    if (selectedAction == disassembleAction && plan.canDisassemble)
    {
        ks::ui::KernelDisassemblyDialog::openKernelAddress(this, plan.address, plan.sourceDescription);
    }
    else if (selectedAction == pageAction && canJumpPage)
    {
        // 跳转异步完成；找不到主窗口时由导航入口自己记日志，本页状态保持不变。
        ks::ui::RequestFocusRegisteredPage(QStringLiteral("kernel"), plan.pageId);
    }
}

// openDisassemblyForRow：双击结果行时打开只读反汇编。
// 由 cellDoubleClicked 调用；没有内核地址的行静默忽略，双击不产生其它副作用。
void KernelShadowComparisonTab::openDisassemblyForRow(const int tableRow)
{
    // plan：被双击行的跳转信息。
    const RowJumpPlan plan = buildRowJumpPlan(tableRow);
    if (!plan.canDisassemble)
    {
        return;
    }
    ks::ui::KernelDisassemblyDialog::openKernelAddress(this, plan.address, plan.sourceDescription);
}


// ----------------------------------------------------------------
// hex64：格式化 64 位值为 "0x" 前缀十六进制。
// ----------------------------------------------------------------

QString KernelShadowComparisonTab::hex64(const std::uint64_t value)
{
    return QStringLiteral("0x%1")
        .arg(value, 16, 16, QLatin1Char('0'));
}
