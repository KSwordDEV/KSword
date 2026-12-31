// KernelPatchHookAuditTab.cpp
// 作用：统一内核修改审计页实现——后台扫描所有 hook/patch 类型并汇总展示。
// 子扫描在 KernelPatchHookAuditScan.cpp；判定列、筛选标签、说明条与摘要行在 KernelPatchHookAuditTab.Verdict.cpp。

#include "KernelPatchHookAuditTab.h"
#include "KernelDock.h"
#include "KernelScanProgress.h"
#include "../ArkDriverClient/ArkDriverClient.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/InlineProgressStrip.h"
#include "../UI/KernelDisassemblyDialog.h"
#include "../UI/MainWindowNavigation.h"
#include "../UI/PageControlStyle.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/VisibleTableWidget.h"
#include "../UI/TableRowFilterSupport.h"
#include "../UI/TableInteractionSupport.h"
#include "../UI/ThemeBinding.h"
#include "../theme.h"

#include <QAbstractItemView>
#include <QAction>
#include <QApplication>
#include <QComboBox>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QLineEdit>
#include <QMenu>
#include <QMetaObject>
#include <QPoint>
#include <QPointer>
#include <QPushButton>
#include <QShowEvent>
#include <QStringList>
#include <QTableWidget>
#include <QTimer>
#include <QScrollBar>
#include <QTableWidgetItem>
#include <QVBoxLayout>

#include <algorithm>
#include <array>
#include <thread>

using ksword::kernel_dock_internal::kernelText;
namespace audit = ks::kernel::audit;

namespace
{
    // 结果表格列序号见类内 AuditColumn（判定列追加在最后，三个实现文件共用）。

    // readOnlyItem：创建不可编辑的表格单元格。
    // - 输入 text：单元格文本。
    // - 返回：带只读标志的 QTableWidgetItem。
    QTableWidgetItem* readOnlyItem(const QString& text)
    {
        auto* item = new QTableWidgetItem(text);
        item->setFlags(item->flags() & ~Qt::ItemIsEditable);
        return item;
    }

    // kAuditStageCount：统一审计依次执行的子扫描阶段数（Inline、IAT/EAT、SSDT、ObjectType、驱动完整性）。
    constexpr int kAuditStageCount = 5;

    // auditStageSource 作用：返回某个子扫描阶段的中文源文，供进度行在 UI 线程翻译。
    // 调用方式：工作线程报告阶段时调用；只构造固定字面量，不访问语言管理器。
    // 传入：stageIndex 为从 0 开始的阶段序号。
    // 返回：阶段说明源文。
    QString auditStageSource(const int stageIndex)
    {
        switch (stageIndex)
        {
        case 0:
            return QStringLiteral("正在扫描 Inline Hook");
        case 1:
            return QStringLiteral("正在扫描 IAT/EAT");
        case 2:
            return QStringLiteral("正在扫描 SSDT 与 ShadowSSDT");
        case 3:
            return QStringLiteral("正在扫描 ObjectType 方法");
        default:
            return QStringLiteral("正在检查驱动完整性");
        }
    }

    // auditStageName 作用：返回阶段短名，复用审计类别名称，只在 UI 线程调用。
    // 传入：stageIndex 为从 0 开始的阶段序号。
    // 返回：当前语言下的阶段短名。
    QString auditStageName(const int stageIndex)
    {
        switch (stageIndex)
        {
        case 0:
            return audit::CategoryText(audit::Category::Inline);
        case 1:
            return audit::CategoryText(audit::Category::Iat)
                + QLatin1Char('/')
                + audit::CategoryText(audit::Category::Eat);
        case 2:
            return audit::CategoryText(audit::Category::Ssdt)
                + QLatin1Char('/')
                + audit::CategoryText(audit::Category::ShadowSsdt);
        case 3:
            return audit::CategoryText(audit::Category::ObjectType);
        default:
            return audit::CategoryText(audit::Category::Integrity);
        }
    }

    // stageFindingSummary 作用：把已完成阶段的可疑项数量拼成扫描中的状态文字。
    // 调用方式：UI 线程收到某阶段完成通知后调用。
    // 传入：counts 为按阶段序号保存的数量，-1 表示该阶段尚未跑完。
    // 返回：例如“已完成：Inline Hook 发现 3 项  IAT/EAT 发现 0 项”；没有完成的阶段时返回空串。
    QString stageFindingSummary(const std::vector<int>& counts)
    {
        // 逐个阶段拼接短语，未跑完的阶段跳过。
        QStringList parts;
        for (int stageIndex = 0; stageIndex < static_cast<int>(counts.size()); ++stageIndex)
        {
            if (counts[static_cast<std::size_t>(stageIndex)] < 0)
            {
                continue;
            }
            parts << ks::i18n::sourceText(QStringLiteral("%1 发现 %2 项"))
                .arg(auditStageName(stageIndex))
                .arg(counts[static_cast<std::size_t>(stageIndex)]);
        }

        // 没有已完成阶段时让调用方保留原状态文字。
        if (parts.isEmpty())
        {
            return QString();
        }
        return ks::i18n::sourceText(QStringLiteral("已完成：%1")).arg(parts.join(QStringLiteral("  ")));
    }
}

// ----------------------------------------------------------------
// 构造和析构
// ----------------------------------------------------------------

KernelPatchHookAuditTab::KernelPatchHookAuditTab(QWidget* parent)
    : QWidget(parent)
{
    // objectName：KernelDock 带筛选跳转时按名称找到本页（本类没有 Q_OBJECT，不能 qobject_cast）。
    setObjectName(QStringLiteral("ksKernelPatchHookAuditTab"));
    initializeUi();
}

KernelPatchHookAuditTab::~KernelPatchHookAuditTab()
{
    // 通知后台线程尽快退出。
    if (m_cancelFlag != nullptr)
    {
        m_cancelFlag->store(true);
    }
}

// ----------------------------------------------------------------
// showEvent：首次绘制前消费本页主题绑定（空闲提示已由摘要行在构造时给出）。
// ----------------------------------------------------------------

void KernelPatchHookAuditTab::showEvent(QShowEvent* event)
{
    ks::ui::PrepareWidgetThemeBindingsForShow(this); // 首次绘制前消费本页主题绑定。
    QWidget::showEvent(event);
}

// ----------------------------------------------------------------
// initializeUi：构建工具栏、过滤器和结果表格。
// ----------------------------------------------------------------

void KernelPatchHookAuditTab::initializeUi()
{
    // 根布局——6px 统一边距和间距。
    auto* rootLayout = new QVBoxLayout(this);
    rootLayout->setContentsMargins(6, 6, 6, 6);
    rootLayout->setSpacing(6);

    // --- 工具栏 ---
    auto* toolbar = new QHBoxLayout();

    // 开始审计按钮（播放图标）。
    m_scanButton = new QPushButton(
        QIcon(QStringLiteral(":/Icon/process_start.svg")),
        QString(),
        this);
    // 逐页引导目标：统一审计开始扫描按钮。
    m_scanButton->setProperty("ks_tour_target", QStringLiteral("ks_kernel_patch_hook_audit_scan"));
    m_scanButton->setToolTip(
        kernelText(
            "kernel.patch_hook_audit.scan.tooltip",
            QStringLiteral("一键扫描 Inline Hook、IAT/EAT、SSDT、ObjectType 和驱动完整性")));
    KswordTheme::ApplyCompactIconButtonMetrics(m_scanButton);

    // 取消按钮（停止图标）。
    m_cancelButton = new QPushButton(
        QIcon(QStringLiteral(":/Icon/process_stop.svg")),
        QString(),
        this);
    m_cancelButton->setToolTip(
        kernelText(
            "kernel.patch_hook_audit.cancel.tooltip",
            QStringLiteral("取消正在进行的审计")));
    KswordTheme::ApplyCompactIconButtonMetrics(m_cancelButton);
    m_cancelButton->setEnabled(false);

    // 类别过滤下拉框。
    m_categoryFilterCombo = new QComboBox(this);
    ks::ui::StylePrimaryCombo(m_categoryFilterCombo);
    m_categoryFilterCombo->addItem(
        kernelText("kernel.patch_hook_audit.filter.all_categories", QStringLiteral("全部类别")), -1);
    for (const auto category : {audit::Category::Inline, audit::Category::Iat, audit::Category::Eat,
        audit::Category::Ssdt, audit::Category::ShadowSsdt, audit::Category::ObjectType, audit::Category::Integrity})
    {
        m_categoryFilterCombo->addItem(audit::CategoryText(category), static_cast<int>(category));
    }

    // 原风险等级下拉框已改为筛选行上的判定标签（Critical 全部落在“需关注”，Info 落在“无法检查”）。

    // 文本过滤输入框。
    m_filterEdit = new QLineEdit(this);
    ks::ui::StyleSearchField(m_filterEdit);
    m_filterEdit->setClearButtonEnabled(true);
    m_filterEdit->setPlaceholderText(
        kernelText(
            "kernel.patch_hook_audit.filter.placeholder",
            QStringLiteral("按模块名或函数名过滤")));

    // 将控件加入工具栏并归一化行高。
    toolbar->addWidget(m_scanButton);
    toolbar->addWidget(m_cancelButton);
    toolbar->addWidget(m_categoryFilterCombo);
    toolbar->addWidget(m_filterEdit, 1);

    ks::ui::NormalizeToolbarRow(toolbar);
    rootLayout->addLayout(toolbar);
    // 筛选行：原状态行改放判定筛选标签（工具栏已较拥挤）；扫描状态与汇总计数移到表格下方的摘要行。
    auto* filterRow = new QHBoxLayout();
    filterRow->addWidget(createVerdictFilterBar());
    filterRow->addStretch(1);
    ks::ui::NormalizeToolbarRow(filterRow);
    rootLayout->addLayout(filterRow);

    // 阶段进度行：放在状态行下方，默认隐藏不占位；取消沿用工具栏的取消按钮，不再重复一个。
    m_progressStrip = new ks::ui::InlineProgressStrip(this);
    rootLayout->addWidget(m_progressStrip);

    // --- 结果表格 ---
    m_resultTable = new ks::ui::VisibleTableWidget(this);
    // 逐页引导目标：统一审计结果表。
    m_resultTable->setProperty("ks_tour_target", QStringLiteral("ks_kernel_patch_hook_audit_results"));
    ks::ui::SetTableRowFilterBusinessOwnership(m_resultTable, ks::ui::TableRowFilterBusinessOwnership::ExclusiveSharedIdentity);
    // 统一审计结果需要留存和导出。
    ks::ui::SetTableActionBarMode(
        m_resultTable, ks::ui::TableActionBarMode::Full);
    m_resultTable->setColumnCount(ColCount);
    m_resultTable->setHorizontalHeaderLabels({
        kernelText("kernel.patch_hook_audit.col.category",
                   QStringLiteral("类别")),
        kernelText("kernel.patch_hook_audit.col.module",
                   QStringLiteral("模块")),
        kernelText("kernel.patch_hook_audit.col.target",
                   QStringLiteral("目标")),
        kernelText("kernel.patch_hook_audit.col.address",
                   QStringLiteral("当前地址")),
        kernelText("kernel.patch_hook_audit.col.expected",
                   QStringLiteral("期望地址")),
        kernelText("kernel.patch_hook_audit.col.risk",
                   QStringLiteral("风险")),
        kernelText("kernel.patch_hook_audit.col.current_bytes",
                   QStringLiteral("当前字节")),
        kernelText("kernel.patch_hook_audit.col.baseline_bytes",
                   QStringLiteral("基线字节")),
        kernelText("kernel.patch_hook_audit.col.detail",
                   QStringLiteral("详情")),
        ks::i18n::sourceText(QStringLiteral("判定"))
    });

    // 表格基础样式：行选择、只读、交替行色、隐藏行号。
    m_resultTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_resultTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_resultTable->setAlternatingRowColors(true);
    m_resultTable->verticalHeader()->setVisible(false);
    m_resultTable->horizontalHeader()->setResizeContentsPrecision(100);
    m_resultTable->horizontalHeader()->setSectionResizeMode(
        QHeaderView::ResizeToContents);
    m_resultTable->horizontalHeader()->setStretchLastSection(true);
    rootLayout->addWidget(m_resultTable, 1);
    // 判定列委托与位置、主题切换重新着色、说明条与摘要行由判定骨架统一安装。
    installVerdictPanels(rootLayout);
    // 概览和地址/字节证据为互补精简列组，保留原模型与快照宿主；判定列两组都显示，否则切换预设会把它藏起来。
    audit::InstallColumnPresets(m_resultTable, toolbar,
        {ColCategory, ColVerdict, ColModule, ColTarget, ColRisk, ColDetail},
        {ColVerdict, ColTarget, ColAddress, ColExpected, ColCurrentBytes, ColBaselineBytes});

    m_filterTimer = new QTimer(this);
    m_filterTimer->setSingleShot(true);
    m_filterTimer->setInterval(120);
    connect(m_filterTimer, &QTimer::timeout, this, [this]() { applyFilter(); });

    // --- 信号连接 ---
    connect(m_scanButton, &QPushButton::clicked,
            this, [this]() { startFullAudit(); });
    connect(m_cancelButton, &QPushButton::clicked,
            this, [this]() { cancelAudit(); });
    // 过滤器变更时重新填表。
    connect(m_categoryFilterCombo,
            QOverload<int>::of(&QComboBox::currentIndexChanged),
            this, [this](int) { applyFilter(); });
    connect(m_filterEdit, &QLineEdit::textChanged,
            this, [this](const QString&) { m_filterTimer->start(); });
    // 结果行右键：反汇编此处 / 转到专项页；复制与导出由共享表格菜单补齐。
    m_resultTable->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(m_resultTable, &QTableWidget::customContextMenuRequested,
            this, [this](const QPoint& position) { showResultContextMenu(position); });
    // 双击结果行：有内核地址时直接打开只读反汇编。
    connect(m_resultTable, &QTableWidget::cellDoubleClicked,
            this, [this](int row, int) { openDisassemblyForRow(row); });

    // 首帧就给筛选标签写上计数（审计前全部为 0），摘要行显示空闲提示；表格、类别框与摘要行此时都已建好。
    refreshVerdictSummary();
}

// ----------------------------------------------------------------
// startFullAudit：在后台线程启动全类型扫描。
// ----------------------------------------------------------------

void KernelPatchHookAuditTab::startFullAudit()
{
    if (m_scanning)
    {
        return;
    }
    m_scanning = true;
    m_scanButton->setEnabled(false);
    m_cancelButton->setEnabled(true);
    m_allEntries.clear();
    m_filterTimer->stop();
    ks::ui::ApplyTableRowFilter(m_resultTable, {});
    m_filterActive = false;
    m_unfilteredSelection = QPersistentModelIndex();
    m_resultTable->setRowCount(0);

    // 创建取消标志——后台线程持有共享所有权。
    m_cancelFlag = std::make_shared<std::atomic_bool>(false);

    // 本轮计时从这里开始；摘要行切到“正在采集”，计数随清空的表格归零。
    // 上一轮的阶段文字先清掉，本轮第一个阶段完成前摘要行只显示“正在采集…”。
    m_auditTimer.start();
    m_stageSummaryText.clear();
    refreshVerdictSummary();
    refreshVerdictGuidance();

    // 阶段进度：清空上一轮的分阶段计数，进度行从第一阶段开始；总量未知时按已完成阶段比例显示。
    m_stageFindingCounts.assign(static_cast<std::size_t>(kAuditStageCount), -1);
    const std::uint64_t progressGeneration =
        ksword::kernel_progress::beginStripRun(m_progressStrip, auditStageSource(0), 0);
    ksword::kernel_progress::ThrottledProgressRelay progressRelay(
        m_progressStrip,
        progressGeneration,
        kAuditStageCount);

    // QPointer 防止 widget 被提前销毁。
    const QPointer<KernelPatchHookAuditTab> safeThis(this);
    auto cancelFlag = m_cancelFlag;

    std::thread([safeThis, cancelFlag, progressRelay, progressGeneration]() mutable
    {
        std::vector<AuditEntry> results;
        std::vector<audit::QueryIssue> issues; // 保留子查询失败和覆盖缺口。

        // SubScanFunction：子扫描函数的统一签名（static 成员，不访问页面对象）。
        using SubScanFunction = void (*)(
            std::vector<AuditEntry>&,
            const std::shared_ptr<std::atomic_bool>&,
            std::vector<audit::QueryIssue>&);
        // subScans：按原有顺序排列的子扫描，下标与 auditStageSource 的阶段序号一致。
        const std::array<SubScanFunction, kAuditStageCount> subScans{
            &KernelPatchHookAuditTab::scanInlineHooks,
            &KernelPatchHookAuditTab::scanIatEatHooks,
            &KernelPatchHookAuditTab::scanSsdtEntries,
            &KernelPatchHookAuditTab::scanObjectTypeProcedures,
            &KernelPatchHookAuditTab::scanDriverIntegrity
        };

        // 依次执行各子扫描——中途检查取消标志；每阶段开始前报告阶段，结束后送回本阶段发现数量。
        for (int stageIndex = 0; stageIndex < kAuditStageCount; ++stageIndex)
        {
            if (cancelFlag->load())
            {
                continue;
            }
            progressRelay.report(0, 0, auditStageSource(stageIndex), stageIndex);
            const std::size_t countBefore = results.size();
            subScans[static_cast<std::size_t>(stageIndex)](results, cancelFlag, issues);

            // 被取消打断的阶段不报告数量，避免把不完整的计数当作该阶段结果。
            if (cancelFlag->load())
            {
                continue;
            }
            const int stageFindings = static_cast<int>(results.size() - countBefore);
            QMetaObject::invokeMethod(qApp,
                [safeThis, progressGeneration, stageIndex, stageFindings]()
                {
                    // 页面已销毁或本轮已被取代时丢弃这次阶段通知。
                    if (safeThis == nullptr
                        || !safeThis->m_scanning
                        || !ksword::kernel_progress::isStripRunCurrent(safeThis->m_progressStrip, progressGeneration))
                    {
                        return;
                    }
                    if (stageIndex < static_cast<int>(safeThis->m_stageFindingCounts.size()))
                    {
                        safeThis->m_stageFindingCounts[static_cast<std::size_t>(stageIndex)] = stageFindings;
                    }

                    // 扫描中的摘要行显示已完成阶段各自的发现数量：先记下阶段文字，
                    // 再由 refreshVerdictSummary 写入摘要行；之后的搜索、切换类别或标签也会沿用这段文字。
                    safeThis->m_stageSummaryText = stageFindingSummary(safeThis->m_stageFindingCounts);
                    safeThis->refreshVerdictSummary();
                },
                Qt::QueuedConnection);
        }

        // 统一判定：按原始字段在后台线程算好（纯函数，不读主题），界面线程只负责写单元格与着色。
        for (AuditEntry& entry : results)
        {
            entry.verdictLevel = verdictLevelForEntry(entry);
        }
        // 排序：判定严重度高的在前，同一判定内保持原风险等级顺序（Critical 在前）。
        std::stable_sort(results.begin(), results.end(),
            [](const AuditEntry& a, const AuditEntry& b)
            {
                const int rankA = ks::ui::VerdictSeverityRank(a.verdictLevel);
                const int rankB = ks::ui::VerdictSeverityRank(b.verdictLevel);
                if (rankA != rankB)
                {
                    return rankA > rankB;
                }
                return riskSortKey(a.riskLevel) < riskSortKey(b.riskLevel);
            });

        const bool wasCancelled = cancelFlag->load();

        // 回到 UI 线程提交结果。
        QMetaObject::invokeMethod(qApp,
            [safeThis, data = std::move(results), issues = std::move(issues), wasCancelled, progressGeneration]()
            {
                if (safeThis == nullptr)
                {
                    return;
                }
                // 完成、取消或部分失败都先结束本轮阶段进度行。
                ksword::kernel_progress::finishStripRun(safeThis->m_progressStrip, progressGeneration);
                safeThis->m_allEntries = std::move(data);
                // 本轮结果的来源信息：摘要行据此写出取消、查询失败、采集时间与耗时。
                safeThis->m_lastIssues = issues;
                safeThis->m_lastCancelled = wasCancelled;
                safeThis->m_hasResult = true;
                safeThis->m_sampledAt = QDateTime::currentDateTime();
                safeThis->m_lastElapsedMs = safeThis->m_auditTimer.isValid()
                    ? safeThis->m_auditTimer.elapsed()
                    : -1;
                safeThis->m_scanning = false;
                safeThis->m_scanButton->setEnabled(true);
                safeThis->m_cancelButton->setEnabled(false);
                // 填表提交后 applyFilter 会刷新标签计数与摘要行（完成 / 不完整 / 失败）；
                // 右键菜单打开时填表会延后，摘要行保持“正在采集”直到真正提交。
                safeThis->populateTable();
            });
    }).detach();
}

// ----------------------------------------------------------------
// cancelAudit：请求取消后台扫描。
// ----------------------------------------------------------------

void KernelPatchHookAuditTab::cancelAudit()
{
    if (m_cancelFlag != nullptr)
    {
        m_cancelFlag->store(true);
    }

    // 正在进行的单次查询无法中断：进度行提示会在当前查询结束后停止。
    if (m_scanning && m_progressStrip != nullptr && m_progressStrip->isActive())
    {
        m_progressStrip->setStage(QStringLiteral("正在取消，等待当前查询结束"));
    }
}

// ----------------------------------------------------------------
// populateTable：按当前过滤条件将 m_allEntries 填入表格。
// ----------------------------------------------------------------

void KernelPatchHookAuditTab::populateTable()
{
    const QPointer<KernelPatchHookAuditTab> guard(this);
    if (ks::ui::DeferTableUiCommitIfContextMenuOpen(this, QStringLiteral("patch-audit-snapshot"),
        {m_resultTable}, [guard]() { if (guard) guard->populateTable(); })) return;
    m_filterTimer->stop();
    m_filterActive = false;
    m_unfilteredSelection = QPersistentModelIndex();
    ks::ui::ApplyTableRowFilter(m_resultTable, {});
    const bool sorting = m_resultTable->isSortingEnabled();
    m_resultTable->setSortingEnabled(false);
    m_resultTable->setRowCount(0);
    int row = 0;
    for (const auto& entry : m_allEntries)
    {
        // 通过过滤，插入行。
        m_resultTable->insertRow(row);
        m_resultTable->setItem(row, ColCategory,
                               readOnlyItem(audit::CategoryText(entry.category)));
        m_resultTable->setItem(row, ColModule,
                               readOnlyItem(entry.moduleName));
        m_resultTable->setItem(row, ColTarget,
                               readOnlyItem(entry.targetName));
        m_resultTable->setItem(row, ColAddress,
                               readOnlyItem(entry.address != 0
                                   ? hex64(entry.address)
                                   : QString()));
        m_resultTable->setItem(row, ColExpected,
                               readOnlyItem(entry.expected != 0
                                   ? hex64(entry.expected)
                                   : QString()));
        m_resultTable->setItem(row, ColRisk,
                               readOnlyItem(entry.riskLevel));
        m_resultTable->setItem(row, ColCurrentBytes,
                               readOnlyItem(entry.currentBytes));
        m_resultTable->setItem(row, ColBaselineBytes,
                               readOnlyItem(entry.baselineBytes));
        m_resultTable->setItem(row, ColDetail,
                               readOnlyItem(ks::i18n::sourceText(entry.detail)));
        m_resultTable->item(row, 0)->setData(Qt::UserRole, static_cast<qulonglong>(row));
        // 判定单元格与整行判定底色：排序关闭期间写入，行号不会被重排打乱。
        applyEntryVerdict(row, entry);
        ++row;
    }
    m_resultTable->setSortingEnabled(sorting);
    if (!m_columnsSized && !m_allEntries.empty())
    {
        m_resultTable->resizeColumnsToContents();
        m_resultTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
        m_columnsSized = true;
    }
    // applyFilter 末尾刷新标签计数与摘要行；重新填表后的选中行由它恢复，说明条随之刷新。
    applyFilter(false);
    refreshVerdictGuidance();
}

void KernelPatchHookAuditTab::applyFilter(const bool allowDeferred)
{
    // 筛选标签在结果表之前创建：表格尚未建好时没有可筛选的行。
    if (m_resultTable == nullptr || m_categoryFilterCombo == nullptr || m_filterEdit == nullptr)
    {
        return;
    }
    const QPointer<KernelPatchHookAuditTab> guard(this);
    if (allowDeferred && ks::ui::DeferTableUiCommitIfContextMenuOpen(this, QStringLiteral("patch-audit-filter"),
        {m_resultTable}, [guard]() { if (guard) guard->applyFilter(); })) return;
    const int categoryFilter = m_categoryFilterCombo->currentData().toInt();
    const QString textFilter = m_filterEdit->text().trimmed();
    // active：任一筛选条件生效（含判定标签），用于记住和恢复未筛选时的选中行与滚动位置。
    const bool active = categoryFilter >= 0 || verdictFilterActive() || !textFilter.isEmpty();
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
        const auto sourceIndex = item != nullptr ? static_cast<std::size_t>(item->data(Qt::UserRole).toULongLong()) : m_allEntries.size();
        bool visible = false;
        if (sourceIndex < m_allEntries.size())
        {
            const auto& entry = m_allEntries[sourceIndex];
            visible = (categoryFilter < 0 || static_cast<int>(entry.category) == categoryFilter)
                && (textFilter.isEmpty() || entry.moduleName.contains(textFilter, Qt::CaseInsensitive)
                    || entry.targetName.contains(textFilter, Qt::CaseInsensitive));
            // 类别与文字之外再叠加判定筛选标签：读该行判定单元格，与标签计数同一谓词。
            visible = visible && verdictRowVisible(row);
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
    // 计数按类别范围内的全部行统计（不受文字搜索影响），摘要行的“显示 N 项”取本次筛选结果。
    refreshVerdictSummary();
}

// ----------------------------------------------------------------
// 结果行跳转：右键菜单与双击（只读查看与页面切换，不改任何数据）
// ----------------------------------------------------------------

// specialPageIdForCategory：审计类别 → kernel Dock 专项页 id。
// Inline 与 IAT/EAT 各有审计页；SSDT / ShadowSSDT 对应 I/O 管理下各自的服务表页；
// ObjectType 对应方法指针页；驱动完整性混合多种来源，没有单一专项页，返回空串。
QString KernelPatchHookAuditTab::specialPageIdForCategory(const audit::Category category)
{
    switch (category)
    {
    case audit::Category::Inline:
        return QStringLiteral("audit.inline");
    case audit::Category::Iat:
    case audit::Category::Eat:
        return QStringLiteral("audit.iat");
    case audit::Category::Ssdt:
        return QStringLiteral("io.ssdt");
    case audit::Category::ShadowSsdt:
        return QStringLiteral("io.shadow");
    case audit::Category::ObjectType:
        return QStringLiteral("object.procedures");
    case audit::Category::Integrity:
        break;
    }
    return QString();
}

// buildRowJumpPlan：冻结一行的跳转信息。
// 行号到条目的核对交给 entryForRow（第 0 列下标 + “目标”“当前地址”两列显示文字一致才算同一条）：
// 新扫描结果可能已写入 m_allEntries 而表格重建仍在延后，对不上时返回无效计划。
KernelPatchHookAuditTab::RowJumpPlan KernelPatchHookAuditTab::buildRowJumpPlan(const int tableRow) const
{
    RowJumpPlan plan;
    // entryRecord：与该行显示一致的条目；为空表示没有命中行或表格与数据已不一致。
    const AuditEntry* entryRecord = entryForRow(tableRow);
    if (entryRecord == nullptr)
    {
        return plan;
    }
    const AuditEntry& entry = *entryRecord;

    // 核对通过：地址取“当前地址”列，专项页按类别决定。
    plan.rowValid = true;
    plan.address = entry.address;
    plan.canDisassemble = ks::ui::IsKernelAddress(entry.address);
    plan.pageId = specialPageIdForCategory(entry.category);
    // descriptionParts：类别 / 模块 / 目标 / 列名，空段不拼入，列名写明看的是哪个地址。
    QStringList descriptionParts;
    descriptionParts << audit::CategoryText(entry.category);
    if (!entry.moduleName.isEmpty())
    {
        descriptionParts << entry.moduleName;
    }
    if (!entry.targetName.isEmpty())
    {
        descriptionParts << entry.targetName;
    }
    descriptionParts << kernelText("kernel.patch_hook_audit.col.address", QStringLiteral("当前地址"));
    plan.sourceDescription = descriptionParts.join(QStringLiteral(" / "));
    return plan;
}

// showResultContextMenu：结果表右键菜单。
// 由 customContextMenuRequested 调用；共享表格菜单在显示时追加复制单元格、复制行与导出。
void KernelPatchHookAuditTab::showResultContextMenu(const QPoint& position)
{
    // clickedIndex：右键命中的单元格；点在空白处时无效，不回退到旧选中行。
    const QModelIndex clickedIndex = m_resultTable->indexAt(position);
    // plan：菜单弹出前冻结的跳转信息，菜单关闭后只读它。
    const RowJumpPlan plan = buildRowJumpPlan(clickedIndex.isValid() ? clickedIndex.row() : -1);
    // canJumpPage：命中有效行且该类别有专项页。
    const bool canJumpPage = plan.rowValid && !plan.pageId.isEmpty();

    // 菜单显式使用共享不透明主题样式，深浅主题下都有实底。
    QMenu menu(this);
    menu.setStyleSheet(KswordTheme::ContextMenuStyle());
    menu.setToolTipsVisible(true);
    // disassembleAction：只读打开该行地址的反汇编窗口。
    QAction* disassembleAction = menu.addAction(ks::i18n::sourceText(QStringLiteral("反汇编此处")));
    disassembleAction->setEnabled(plan.canDisassemble);
    // pageAction：切到该类结果的专项页。
    QAction* pageAction = menu.addAction(ks::i18n::sourceText(QStringLiteral("转到专项页")));
    pageAction->setEnabled(canJumpPage);
    // 命中了行却不能执行时，用悬停说明写清原因。
    if (plan.rowValid && !plan.canDisassemble)
    {
        disassembleAction->setToolTip(ks::i18n::sourceText(QStringLiteral("此行没有可查看的内核地址")));
    }
    if (plan.rowValid && !canJumpPage)
    {
        pageAction->setToolTip(ks::i18n::sourceText(QStringLiteral("此类结果没有对应的专项页")));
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
void KernelPatchHookAuditTab::openDisassemblyForRow(const int tableRow)
{
    // plan：被双击行的跳转信息。
    const RowJumpPlan plan = buildRowJumpPlan(tableRow);
    if (!plan.canDisassemble)
    {
        return;
    }
    ks::ui::KernelDisassemblyDialog::openKernelAddress(this, plan.address, plan.sourceDescription);
}
