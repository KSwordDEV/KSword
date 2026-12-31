// KernelPatchHookAuditTab.cpp
// 作用：统一内核修改审计页实现——后台扫描所有 hook/patch 类型并汇总展示。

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
#include <QLabel>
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
    // 结果表格列序号。
    enum AuditColumn : int
    {
        ColCategory = 0,    // 检测类别列。
        ColModule,          // 模块列。
        ColTarget,          // 目标标识列。
        ColAddress,         // 当前地址列。
        ColExpected,        // 期望地址列。
        ColRisk,            // 风险等级列。
        ColCurrentBytes,    // 当前字节列。
        ColBaselineBytes,   // 基线字节列。
        ColDetail,          // 详情列。
        ColCount
    };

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
// showEvent：首次显示时设置初始提示。
// ----------------------------------------------------------------

void KernelPatchHookAuditTab::showEvent(QShowEvent* event)
{
    ks::ui::PrepareWidgetThemeBindingsForShow(this); // 首次绘制前消费本页主题绑定。
    QWidget::showEvent(event);
    if (!m_firstShown)
    {
        m_firstShown = true;
        m_statusLabel->setText(
            kernelText(
                "kernel.patch_hook_audit.status.idle",
                QStringLiteral("就绪：点击开始审计")));
    }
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

    // 风险等级过滤下拉框。
    m_riskFilterCombo = new QComboBox(this);
    ks::ui::StylePrimaryCombo(m_riskFilterCombo);
    m_riskFilterCombo->addItem(
        kernelText("kernel.patch_hook_audit.filter.all_risks",
                   QStringLiteral("全部风险")));
    m_riskFilterCombo->addItem(QStringLiteral("Critical"));
    m_riskFilterCombo->addItem(QStringLiteral("Warning"));
    m_riskFilterCombo->addItem(QStringLiteral("Info"));

    // 文本过滤输入框。
    m_filterEdit = new QLineEdit(this);
    ks::ui::StyleSearchField(m_filterEdit);
    m_filterEdit->setClearButtonEnabled(true);
    m_filterEdit->setPlaceholderText(
        kernelText(
            "kernel.patch_hook_audit.filter.placeholder",
            QStringLiteral("按模块名或函数名过滤")));

    // 汇总标签——显示各风险等级计数。
    m_summaryLabel = new QLabel(this);
    audit::BindAuditLabel(m_summaryLabel, false);

    // 状态标签——显示扫描进度或空闲提示。
    m_statusLabel = new QLabel(this);
    audit::BindAuditLabel(m_statusLabel, true);

    // 将控件加入工具栏并归一化行高。
    toolbar->addWidget(m_scanButton);
    toolbar->addWidget(m_cancelButton);
    toolbar->addWidget(m_categoryFilterCombo);
    toolbar->addWidget(m_riskFilterCombo);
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
                   QStringLiteral("详情"))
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
    // 概览和地址/字节证据为互补精简列组，保留原模型与快照宿主。
    audit::InstallColumnPresets(m_resultTable, toolbar,
        {ColCategory, ColModule, ColTarget, ColRisk, ColDetail},
        {ColTarget, ColAddress, ColExpected, ColCurrentBytes, ColBaselineBytes});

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
    connect(m_riskFilterCombo,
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
    m_summaryLabel->clear();
    m_summaryLabel->setToolTip(QString());
    m_statusLabel->setToolTip(QString());

    // 创建取消标志——后台线程持有共享所有权。
    m_cancelFlag = std::make_shared<std::atomic_bool>(false);

    m_statusLabel->setText(
        kernelText(
            "kernel.patch_hook_audit.status.scanning",
            QStringLiteral("正在扫描……")));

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

                    // 扫描中的状态行显示已完成阶段各自的发现数量。
                    const QString summary = stageFindingSummary(safeThis->m_stageFindingCounts);
                    if (!summary.isEmpty())
                    {
                        safeThis->m_statusLabel->setText(summary);
                    }
                },
                Qt::QueuedConnection);
        }

        // 按风险等级排序：Critical 在前。
        std::stable_sort(results.begin(), results.end(),
            [](const AuditEntry& a, const AuditEntry& b)
            {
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
                safeThis->m_scanning = false;
                safeThis->m_scanButton->setEnabled(true);
                safeThis->m_cancelButton->setEnabled(false);
                safeThis->populateTable();

                // 更新状态文本。
                if (wasCancelled)
                {
                    safeThis->m_statusLabel->setText(
                        kernelText(
                            "kernel.patch_hook_audit.status.cancelled",
                            QStringLiteral("已取消")));
                }
                else
                {
                    safeThis->m_statusLabel->setText(
                        kernelText(
                            "kernel.patch_hook_audit.status.done",
                            QStringLiteral("扫描完成")));
                }

                // 失败/部分结果仍保留已有证据，但不能显示成全部完成。
                if (!wasCancelled && !issues.empty())
                {
                    safeThis->m_statusLabel->setText(ks::i18n::sourceText(
                        QStringLiteral("未完成：%1 个查询失败或不完整")).arg(issues.size()));
                }
                safeThis->m_statusLabel->setToolTip(audit::IssueText(issues));
                safeThis->m_summaryLabel->setToolTip(issues.empty() ? QString()
                    : ks::i18n::sourceText(QStringLiteral("当前风险统计仅包含已获取的结果")));
                // 汇总各风险等级计数。
                int critical = 0;
                int warning = 0;
                int info = 0;
                for (const auto& e : safeThis->m_allEntries)
                {
                    if (e.riskLevel == QStringLiteral("Critical"))
                    {
                        ++critical;
                    }
                    else if (e.riskLevel == QStringLiteral("Warning"))
                    {
                        ++warning;
                    }
                    else
                    {
                        ++info;
                    }
                }
                safeThis->m_summaryLabel->setText(
                    kernelText(
                        "kernel.patch_hook_audit.summary",
                        QStringLiteral("Critical: %1  Warning: %2  Info: %3"))
                        .arg(critical).arg(warning).arg(info));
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
        ++row;
    }
    m_resultTable->setSortingEnabled(sorting);
    if (!m_columnsSized && !m_allEntries.empty())
    {
        m_resultTable->resizeColumnsToContents();
        m_resultTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
        m_columnsSized = true;
    }
    applyFilter(false);
}

void KernelPatchHookAuditTab::applyFilter(const bool allowDeferred)
{
    const QPointer<KernelPatchHookAuditTab> guard(this);
    if (allowDeferred && ks::ui::DeferTableUiCommitIfContextMenuOpen(this, QStringLiteral("patch-audit-filter"),
        {m_resultTable}, [guard]() { if (guard) guard->applyFilter(); })) return;
    const int categoryFilter = m_categoryFilterCombo->currentData().toInt();
    const int riskIndex = m_riskFilterCombo->currentIndex();
    const QString riskFilter = riskIndex > 0 ? m_riskFilterCombo->currentText() : QString();
    const QString textFilter = m_filterEdit->text().trimmed();
    const bool active = categoryFilter >= 0 || !riskFilter.isEmpty() || !textFilter.isEmpty();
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
                && (riskFilter.isEmpty() || entry.riskLevel == riskFilter)
                && (textFilter.isEmpty() || entry.moduleName.contains(textFilter, Qt::CaseInsensitive)
                    || entry.targetName.contains(textFilter, Qt::CaseInsensitive));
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
// 第 0 列 UserRole 保存 m_allEntries 下标；新扫描结果可能已写入 m_allEntries
// 而表格重建仍在延后，所以再用“目标”“当前地址”两列的显示文字核对是否仍是同一条。
KernelPatchHookAuditTab::RowJumpPlan KernelPatchHookAuditTab::buildRowJumpPlan(const int tableRow) const
{
    RowJumpPlan plan;
    if (tableRow < 0 || tableRow >= m_resultTable->rowCount())
    {
        return plan;
    }
    // indexItem：保存数据下标的第 0 列；targetItem / addressItem：用于一致性核对。
    const QTableWidgetItem* indexItem = m_resultTable->item(tableRow, ColCategory);
    const QTableWidgetItem* targetItem = m_resultTable->item(tableRow, ColTarget);
    const QTableWidgetItem* addressItem = m_resultTable->item(tableRow, ColAddress);
    if (indexItem == nullptr || targetItem == nullptr || addressItem == nullptr)
    {
        return plan;
    }
    // sourceIndex：该行在 m_allEntries 中的下标。
    const std::size_t sourceIndex = static_cast<std::size_t>(indexItem->data(Qt::UserRole).toULongLong());
    if (sourceIndex >= m_allEntries.size())
    {
        return plan;
    }
    const AuditEntry& entry = m_allEntries[sourceIndex];
    // expectedAddressText：按填表规则格式化的地址文字；地址为 0 时该列为空。
    const QString expectedAddressText = entry.address != 0 ? hex64(entry.address) : QString();
    if (targetItem->text() != entry.targetName || addressItem->text() != expectedAddressText)
    {
        return plan;
    }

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


// ================================================================
// 子扫描函数——均为 static，不访问成员，可在后台线程安全调用。
// ================================================================

// ----------------------------------------------------------------
// scanInlineHooks：扫描内核 Inline Hook。
// 将 status 非 CLEAN 的条目视为可疑并追加到 out。
// ----------------------------------------------------------------

void KernelPatchHookAuditTab::scanInlineHooks(
    std::vector<AuditEntry>& out,
    const std::shared_ptr<std::atomic_bool>& cancel,
    std::vector<audit::QueryIssue>& issues)
{
    if (cancel->load())
    {
        return;
    }

    // 栈构造 DriverClient——无单例。
    const ksword::ark::DriverClient client;
    auto result = client.scanInlineHooks();
    if (!audit::CheckQuery(issues, QStringLiteral("Inline Hook"), result.io.ok,
        result.status == KSWORD_ARK_KERNEL_HOOK_STATUS_CLEAN && result.lastStatus >= 0
            && result.entries.size() == result.returnedCount
            && result.returnedCount >= result.totalCount, result.lastStatus, result.io.win32Error))
    {
        return;
    }

    if (std::any_of(result.entries.begin(), result.entries.end(), [](const auto& entry)
        { return entry.status == KSWORD_ARK_KERNEL_HOOK_STATUS_READ_FAILED; }))
    {
        issues.push_back({QStringLiteral("Inline Hook"), QStringLiteral("查询结果不完整"), result.lastStatus, 0});
    }
    for (const auto& e : result.entries)
    {
        if (cancel->load())
        {
            return;
        }
        // CLEAN 不报告；读取失败保留覆盖缺口和参考行。
        if (e.status == KSWORD_ARK_KERNEL_HOOK_STATUS_CLEAN)
        {
            continue;
        }

        AuditEntry entry;
        entry.category = audit::Category::Inline;
        entry.moduleName = QString::fromStdWString(e.moduleName);
        entry.targetName = QString::fromStdString(e.functionName);
        entry.address = e.targetAddress;
        entry.expected = e.functionAddress;
        entry.currentBytes = bytesToHex(e.currentBytes);
        entry.baselineBytes = bytesToHex(e.expectedBytes);

        // 风险分级：SUSPICIOUS 和 PATCHED 视为 Critical，其余 Warning。
        if (e.status == KSWORD_ARK_KERNEL_HOOK_STATUS_SUSPICIOUS
            || e.status == KSWORD_ARK_KERNEL_HOOK_STATUS_PATCHED)
        {
            entry.riskLevel = QStringLiteral("Critical");
        }
        else
        {
            entry.riskLevel = QStringLiteral("Warning");
        }

        // 目标模块名作为详情补充。
        entry.detail = QString::fromStdWString(e.targetModuleName);
        out.push_back(std::move(entry));
    }
}

// ----------------------------------------------------------------
// scanIatEatHooks：扫描内核 IAT/EAT 重定向。
// status 非 CLEAN 的条目视为可疑。
// ----------------------------------------------------------------

void KernelPatchHookAuditTab::scanIatEatHooks(
    std::vector<AuditEntry>& out,
    const std::shared_ptr<std::atomic_bool>& cancel,
    std::vector<audit::QueryIssue>& issues)
{
    if (cancel->load())
    {
        return;
    }

    const ksword::ark::DriverClient client;
    auto result = client.enumerateIatEatHooks();
    if (!audit::CheckQuery(issues, QStringLiteral("IAT/EAT"), result.io.ok,
        result.status == KSWORD_ARK_KERNEL_HOOK_STATUS_CLEAN && result.lastStatus >= 0
            && result.entries.size() == result.returnedCount
            && result.returnedCount >= result.totalCount, result.lastStatus, result.io.win32Error))
    {
        return;
    }

    if (std::any_of(result.entries.begin(), result.entries.end(), [](const auto& entry)
        { return entry.status == KSWORD_ARK_KERNEL_HOOK_STATUS_READ_FAILED; }))
    {
        issues.push_back({QStringLiteral("IAT/EAT"), QStringLiteral("查询结果不完整"), result.lastStatus, 0});
    }
    for (const auto& e : result.entries)
    {
        if (cancel->load())
        {
            return;
        }
        if (e.status == KSWORD_ARK_KERNEL_HOOK_STATUS_CLEAN)
        {
            continue;
        }

        AuditEntry entry;
        // IAT 和 EAT 分别标注类别。
        entry.category =
            (e.hookClass == KSWORD_ARK_IAT_EAT_HOOK_CLASS_EAT)
                ? audit::Category::Eat
                : audit::Category::Iat;
        entry.moduleName = QString::fromStdWString(e.moduleName);
        entry.targetName = QString::fromStdString(e.functionName);
        entry.address = e.currentTarget;
        entry.expected = e.expectedTarget;

        // 风险分级——与 Inline Hook 一致。
        if (e.status == KSWORD_ARK_KERNEL_HOOK_STATUS_SUSPICIOUS
            || e.status == KSWORD_ARK_KERNEL_HOOK_STATUS_PATCHED)
        {
            entry.riskLevel = QStringLiteral("Critical");
        }
        else
        {
            entry.riskLevel = QStringLiteral("Warning");
        }

        // 导入来源模块 + 目标模块。
        entry.detail = QString::fromStdWString(e.importModuleName)
            + QStringLiteral(" -> ")
            + QString::fromStdWString(e.targetModuleName);
        out.push_back(std::move(entry));
    }
}

// ----------------------------------------------------------------
// scanSsdtEntries：扫描 SSDT 和 ShadowSSDT。
// 服务例程不属于期望内核模块的条目视为可疑。
// ----------------------------------------------------------------

void KernelPatchHookAuditTab::scanSsdtEntries(
    std::vector<AuditEntry>& out,
    const std::shared_ptr<std::atomic_bool>& cancel,
    std::vector<audit::QueryIssue>& issues)
{
    if (cancel->load())
    {
        return;
    }

    const ksword::ark::DriverClient client;
    for (const bool shadow : {false, true})
    {
        if (cancel->load())
        {
            return;
        }
        const QString stage = shadow ? QStringLiteral("ShadowSSDT") : QStringLiteral("SSDT");
        const auto before = audit::QueryModules(); // 查询前冻结加载范围。
        const auto result = shadow ? client.enumerateShadowSsdt() : client.enumerateSsdt(0UL);
        const auto after = audit::QueryModules(); // 查询后排除卸载/重载后的旧范围。
        if (!audit::CheckQuery(issues, stage, result.io.ok,
            result.serviceTableBase != 0 && result.serviceCountFromTable != 0
                && result.entries.size() == result.returnedCount
                && result.returnedCount >= result.totalCount, result.io.ntStatus, result.io.win32Error))
        {
            continue;
        }
        bool unknown = false; // 无法定位的服务必须保留未知状态。
        for (const auto& source : result.entries)
        {
            if (cancel->load())
            {
                return;
            }
            const auto owner = audit::ResolveServiceOwner(source.serviceRoutineAddress,
                (source.flags & KSWORD_ARK_SSDT_ENTRY_FLAG_TABLE_ADDRESS_VALID) != 0,
                shadow, before, after);
            if (owner.ownership == audit::Ownership::Expected)
            {
                continue;
            }
            AuditEntry entry; // 导出源模块名不参与目标地址归属。
            entry.category = shadow ? audit::Category::ShadowSsdt : audit::Category::Ssdt;
            entry.moduleName = QString::fromStdString(owner.moduleName);
            entry.targetName = QString::fromStdString(source.serviceName);
            entry.address = source.serviceRoutineAddress;
            entry.riskLevel = owner.ownership == audit::Ownership::Unknown
                ? QStringLiteral("Info") : QStringLiteral("Critical");
            entry.detail = owner.ownership == audit::Ownership::Unknown
                ? QStringLiteral("未验证") : QStringLiteral("#%1").arg(source.serviceIndex);
            unknown = unknown || owner.ownership == audit::Ownership::Unknown;
            out.push_back(std::move(entry));
        }
        if (unknown || !before.available || !after.available)
        {
            issues.push_back({stage, QStringLiteral("模块范围不可用或已变化"), after.status, 0});
        }
    }
}

// ----------------------------------------------------------------
// scanObjectTypeProcedures：扫描 ObjectType 方法指针完整性。
// riskFlags 非零的条目视为可疑。
// ----------------------------------------------------------------

void KernelPatchHookAuditTab::scanObjectTypeProcedures(
    std::vector<AuditEntry>& out,
    const std::shared_ptr<std::atomic_bool>& cancel,
    std::vector<audit::QueryIssue>& issues)
{
    if (cancel->load())
    {
        return;
    }

    const ksword::ark::DriverClient client;
    auto result = client.enumObjectTypeProcedures();
    if (!audit::CheckQuery(issues, QStringLiteral("ObjectType"), result.io.ok && !result.unsupported,
        !result.truncated && !result.skippedTypes && result.lastStatus >= 0
            && result.entries.size() == result.returnedCount
            && result.status == KSWORD_ARK_OBJECT_TYPE_TABLE_STATUS_OK
            && result.layoutState == KSWORD_ARK_OBJTYPE_LAYOUT_VALIDATED,
        result.lastStatus, result.io.win32Error))
    {
        return;
    }
    if (result.layoutState != KSWORD_ARK_OBJTYPE_LAYOUT_VALIDATED)
    {
        return; // 未验证的结构不得据此给出确定的劫持结论。
    }


    // 响应级状态不影响逐条判断——只要有 entries 就处理。
    for (const auto& e : result.entries)
    {
        if (cancel->load())
        {
            return;
        }
        // 只报告有风险标志的条目。
        if (e.riskFlags == KSWORD_ARK_DRIVER_INTEGRITY_RISK_NONE)
        {
            continue;
        }

        AuditEntry entry;
        entry.category = audit::Category::ObjectType;
        entry.moduleName = QString::fromStdWString(e.ownerModule);
        entry.targetName = QString::fromStdWString(e.typeName);
        entry.address = e.targetAddress;

        // 有 detour 跳板的视为 Critical，其余 Warning。
        if (e.detourTargetAddress != 0
            || (e.riskFlags & KSWORD_ARK_DRIVER_INTEGRITY_RISK_HIDDEN_HOOK) != 0)
        {
            entry.riskLevel = QStringLiteral("Critical");
        }
        else
        {
            entry.riskLevel = QStringLiteral("Warning");
        }

        // 节名和 detour 落点作为详情。
        entry.detail = QString::fromStdWString(e.sectionName);
        if (e.detourTargetAddress != 0)
        {
            entry.detail += QStringLiteral(" detour=")
                + hex64(e.detourTargetAddress);
        }
        out.push_back(std::move(entry));
    }
}

// ----------------------------------------------------------------
// scanDriverIntegrity：查询驱动 / IDT 完整性证据。
// riskFlags 非零的证据行追加。
// ----------------------------------------------------------------

void KernelPatchHookAuditTab::scanDriverIntegrity(
    std::vector<AuditEntry>& out,
    const std::shared_ptr<std::atomic_bool>& cancel,
    std::vector<audit::QueryIssue>& issues)
{
    if (cancel->load())
    {
        return;
    }

    const ksword::ark::DriverClient client;

    // queryDriverIntegrity 聚合 DriverObject/LDR/FastIo/CPU/IDT 证据。
    auto result = client.queryDriverIntegrity();

    if (!audit::CheckQuery(issues, QStringLiteral("Driver integrity"), result.io.ok && !result.unsupported,
        result.queryStatus == KSWORD_ARK_DRIVER_INTEGRITY_STATUS_OK && result.statusFlags == 0
            && result.entries.size() == result.returnedCount
            && result.returnedCount >= result.totalCount && result.lastStatus >= 0,
        result.lastStatus, result.io.win32Error))
    {
        return;
    }

    for (const auto& e : result.entries)
    {
        if (cancel->load())
        {
            return;
        }
        // 只报告有风险标志的行。
        if (e.riskFlags == KSWORD_ARK_DRIVER_INTEGRITY_RISK_NONE)
        {
            continue;
        }

        AuditEntry entry;
        entry.category = audit::Category::Integrity;
        entry.moduleName = QString::fromStdWString(e.ownerModule);
        entry.address = e.targetAddress;

        // 高风险标志 Critical，其余 Warning。
        const bool highRisk =
            (e.riskFlags & (KSWORD_ARK_DRIVER_INTEGRITY_RISK_OUTSIDE_DRIVER_IMAGE
                | KSWORD_ARK_DRIVER_INTEGRITY_RISK_HIDDEN_HOOK
                | KSWORD_ARK_DRIVER_INTEGRITY_RISK_PROC_DETOUR
                | KSWORD_ARK_DRIVER_INTEGRITY_RISK_CPU_WP_DISABLED)) != 0;
        entry.riskLevel = highRisk
            ? QStringLiteral("Critical")
            : QStringLiteral("Warning");

        entry.detail = QString::fromStdWString(e.detail);
        out.push_back(std::move(entry));
    }
}

// ================================================================
// 工具函数
// ================================================================

// hex64：格式化 64 位值为 "0x" 前缀十六进制。
QString KernelPatchHookAuditTab::hex64(const std::uint64_t value)
{
    return QStringLiteral("0x%1")
        .arg(value, 16, 16, QLatin1Char('0'));
}

// bytesToHex：字节向量转为空格分隔的十六进制（最多显示 16 字节）。
QString KernelPatchHookAuditTab::bytesToHex(
    const std::vector<std::uint8_t>& bytes)
{
    if (bytes.empty())
    {
        return {};
    }
    QString result;
    const int limit = std::min(static_cast<int>(bytes.size()), 16);
    for (int i = 0; i < limit; ++i)
    {
        if (i > 0)
        {
            result += QLatin1Char(' ');
        }
        result += QStringLiteral("%1")
            .arg(bytes[i], 2, 16, QLatin1Char('0'));
    }
    // 超过 16 字节时追加省略号。
    if (static_cast<int>(bytes.size()) > limit)
    {
        result += QStringLiteral("...");
    }
    return result;
}

// riskSortKey：Critical=0, Warning=1, Info=2。
int KernelPatchHookAuditTab::riskSortKey(const QString& risk)
{
    if (risk == QStringLiteral("Critical"))
    {
        return 0;
    }
    if (risk == QStringLiteral("Warning"))
    {
        return 1;
    }
    return 2;
}
