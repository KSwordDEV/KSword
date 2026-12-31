#include "KernelObjectTypeProcedureTab.h"
#include "../UI/KernelAddressMenuActions.h"
#include "../UI/TableContextMenu.h"
#include "../UI/PageControlStyle.h"
#include "../UI/ToolbarMetrics.h"

#include "KernelDock.h"
#include "../ArkDriverClient/ArkDriverClient.h"
#include "../UI/DriverUnavailableNotice.h" // 驱动设备打不开时的统一用户说明。
#include "../UI/IntegrityRiskPresentation.h"
#include "../UI/TableInteractionSupport.h"
#include "../UI/VisibleTableWidget.h"
#include "../UI/InlineProgressStrip.h" // 页内进度行：读取方法指针时在工具栏下方显示忙碌滑块。
#include "KernelScanProgress.h"        // 页内进度代次：结果回到 UI 线程时只结束属于本轮的进度行。
#include "../theme.h"

#include <QAbstractItemView>
#include <QAction>
#include <QApplication>
#include <QClipboard>
#include <QEvent>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLineEdit>
#include <QMenu>
#include <QMetaObject>
#include <QModelIndex>
#include <QPointer>
#include <QPushButton>
#include <QSet>
#include <QStringList>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QVBoxLayout>

#include <algorithm>
#include <thread>
#include <utility>

using ksword::kernel_dock_internal::kernelText;

namespace
{
    // 表格列：类型索引、类型名、方法、槽位地址、目标地址、归属模块、所在节、风险、状态、判定。
    // 判定列追加在最后（逻辑列 9），显示位置由 installVerdictPanels 移到“方法”右侧。
    constexpr int kColumnCount = 10;
    constexpr int kColumnRisk = 7;

    QString buttonStyle()
    {
        return KswordTheme::ThemedButtonStyle();
    }

    QString headerStyle()
    {
        return QStringLiteral("QHeaderView::section{color:%1;background:%2;border:0;border-bottom:1px solid %3;font-weight:500;padding:4px 8px;}")
            .arg(KswordTheme::TextPrimaryHex(), KswordTheme::SurfaceAltHex(), KswordTheme::BorderHex());
    }

    QTableWidgetItem* readOnlyItem(const QString& text)
    {
        auto* item = new QTableWidgetItem(text);
        item->setFlags(item->flags() & ~Qt::ItemIsEditable);
        return item;
    }
}

KernelObjectTypeProcedureTab::KernelObjectTypeProcedureTab(QWidget* parent)
    : QWidget(parent)
{
    // 判定列必须是最后一个逻辑列：新增列只能插在它前面并同步这里的列数。
    static_assert(kVerdictColumn == kColumnCount - 1);
    // objectName：KernelDock 带筛选跳转时按名称找到本页（本类没有 Q_OBJECT，不能 qobject_cast）。
    setObjectName(QStringLiteral("ksKernelObjectTypeProcedureTab"));
    initializeUi();
}

void KernelObjectTypeProcedureTab::requestInitialRefresh()
{
    if (m_initialRefreshRequested)
    {
        return;
    }

    m_initialRefreshRequested = true;
    refreshAsync();
}

void KernelObjectTypeProcedureTab::initializeUi()
{
    auto* rootLayout = new QVBoxLayout(this);
    rootLayout->setContentsMargins(6, 6, 6, 6);
    rootLayout->setSpacing(5);

    auto* toolbar = new QHBoxLayout();
    m_refreshButton = new QPushButton(
        kernelText("kernel.object_type_proc.refresh", QStringLiteral("刷新方法指针")),
        this);
    // 逐页引导目标：方法指针刷新按钮。
    m_refreshButton->setProperty("ks_tour_target", QStringLiteral("ks_kernel_object_procedure_refresh"));
    m_refreshButton->setStyleSheet(buttonStyle());
    m_filterEdit = new QLineEdit(this);
    ks::ui::StyleSearchField(m_filterEdit);
    m_filterEdit->setClearButtonEnabled(true);
    m_filterEdit->setPlaceholderText(kernelText(
        "kernel.object_type_proc.filter.placeholder",
        QStringLiteral("筛选类型、方法、模块、地址或风险...")));
    m_filterEdit->setMinimumWidth(280);
    m_clearFilterButton = new QPushButton(
        kernelText("kernel.object_type_proc.filter.clear", QStringLiteral("清除筛选")),
        this);
    m_clearFilterButton->setStyleSheet(buttonStyle());
    toolbar->addWidget(m_refreshButton);
    toolbar->addWidget(m_filterEdit);
    toolbar->addWidget(m_clearFilterButton);
    // 判定筛选标签紧跟“清除筛选”，右侧留弹性空白；采集状态改由表格下方的摘要行显示。
    toolbar->addWidget(createVerdictFilterBar());
    toolbar->addStretch(1);
    ks::ui::NormalizeToolbarRow(toolbar);
    rootLayout->addLayout(toolbar);

    // 读取进度行：紧贴工具栏下方，默认隐藏不占位；翻页在驱动客户端内部完成，没有可报告的计数，显示忙碌滑块。
    // 单次查询无法中途停止，因此不提供取消。
    m_progressStrip = new ks::ui::InlineProgressStrip(this);
    rootLayout->addWidget(m_progressStrip);

    m_table = new ks::ui::VisibleTableWidget(this);
    // 对象方法指针属于完整性证据，需要保存前后地址。
    ks::ui::SetTableActionBarMode(m_table, ks::ui::TableActionBarMode::Full);
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setSelectionMode(QAbstractItemView::ExtendedSelection);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_table->setAlternatingRowColors(true);
    m_table->setContextMenuPolicy(Qt::CustomContextMenu);
    m_table->setStyleSheet(QStringLiteral("QTableWidget{background:transparent;color:%1;}").arg(KswordTheme::TextPrimaryHex()));
    m_table->horizontalHeader()->setStyleSheet(headerStyle());
    m_table->horizontalHeader()->setStretchLastSection(true);
    m_table->verticalHeader()->setVisible(false);
    m_table->setColumnCount(kColumnCount);
    m_table->setHorizontalHeaderLabels({
        kernelText("kernel.object_type_proc.header.type_index", QStringLiteral("类型索引")),
        kernelText("kernel.object_type_proc.header.type_name", QStringLiteral("类型名")),
        kernelText("kernel.object_type_proc.header.method", QStringLiteral("方法")),
        kernelText("kernel.object_type_proc.header.slot", QStringLiteral("槽位地址")),
        kernelText("kernel.object_type_proc.header.target", QStringLiteral("目标地址")),
        kernelText("kernel.object_type_proc.header.module", QStringLiteral("归属模块")),
        kernelText("kernel.object_type_proc.header.section", QStringLiteral("所在节")),
        kernelText("kernel.object_type_proc.header.risk", QStringLiteral("风险")),
        kernelText("kernel.object_type_proc.header.state", QStringLiteral("状态")),
        ks::i18n::sourceText(QStringLiteral("判定"))});
    rootLayout->addWidget(m_table, 1);
    // 判定列委托与位置、主题切换重新着色、说明条与摘要行都由判定骨架统一安装。
    installVerdictPanels(rootLayout);

    connect(m_refreshButton, &QPushButton::clicked, this, [this]() { refreshAsync(); });
    connect(m_filterEdit, &QLineEdit::textChanged, this, [this](const QString&) { applyFilter(); });
    connect(m_clearFilterButton, &QPushButton::clicked, this, [this]() {
        if (m_filterEdit != nullptr)
        {
            m_filterEdit->clear();
        }
    });
    connect(m_table, &QTableWidget::customContextMenuRequested, this, [this](const QPoint& position) {
        showCopyMenu(position);
    });
    // 本表原来没有双击行为：双击一行只读打开该方法指针目标地址的反汇编，空指针行不响应。
    connect(m_table, &QTableWidget::cellDoubleClicked, this, [this](const int row, const int) {
        openDisassemblyForRow(row);
    });
    applyFilter();
}

void KernelObjectTypeProcedureTab::refreshAsync()
{
    if (m_refreshRunning)
    {
        return;
    }
    m_refreshRunning = true;
    m_refreshButton->setEnabled(false);
    // 摘要行切到“正在采集”；上一轮的表格与计数保持到新结果提交。
    refreshVerdictSummary();

    // 页内进度：一次 R0 查询读取全部对象类型，没有可报告的计数，显示忙碌滑块。
    // progressGeneration：本轮代次，结果回到 UI 线程时只结束属于本轮的进度行。
    const std::uint64_t progressGeneration = ksword::kernel_progress::beginStripRun(
        m_progressStrip,
        QStringLiteral("正在读取方法指针"),
        0);

    QPointer<KernelObjectTypeProcedureTab> safeThis(this);
    std::thread([safeThis, progressGeneration]() {
        Snapshot snapshot;
        // 翻页由 ArkDriverClient 封装内部完成；layoutState 等响应级字段随结果一起带回。
        const ksword::ark::ObjectTypeProceduresResult result =
            ksword::ark::DriverClient().enumObjectTypeProcedures();
        snapshot.queryFailed = !result.io.ok;
        snapshot.unsupported = result.unsupported;
        // 打不开驱动设备时摘要行与悬停说明改用统一的用户说明，其它失败保留原诊断串。
        const QString driverIssueText = ks::ui::DriverAccessIssueText(result.io);
        snapshot.ioMessage = !driverIssueText.isEmpty()
            ? driverIssueText
            : QString::fromStdString(result.io.message);
        if (!snapshot.queryFailed)
        {
            snapshot.layoutState = result.layoutState;
            snapshot.procedureBlockOffset = result.procedureBlockOffset;
            snapshot.layoutAnchorTypes = result.layoutAnchorTypes;
            snapshot.layoutAnchorAgree = result.layoutAnchorAgree;
            snapshot.layoutReason = result.layoutReason;
            snapshot.skippedTypes = result.skippedTypes;
            snapshot.truncated = result.truncated;
            snapshot.rows.reserve(result.entries.size());
            QSet<std::uint32_t> seenTypes;
            for (const ksword::ark::ObjectTypeProcedureEntry& entry : result.entries)
            {
                ProcedureRow row;
                row.typeIndex = entry.typeIndex;
                row.typeName = QString::fromStdWString(entry.typeName);
                row.procedureKind = entry.procedureKind;
                row.riskFlags = entry.riskFlags;
                row.entryFlags = entry.entryFlags;
                row.lastStatus = static_cast<std::int32_t>(entry.lastStatus);
                row.slotAddress = entry.slotAddress;
                row.targetAddress = entry.targetAddress;
                row.detourTargetAddress = entry.detourTargetAddress;
                row.ownerModule = QString::fromStdWString(entry.ownerModule);
                row.sectionName = QString::fromStdWString(entry.sectionName);
                seenTypes.insert(entry.typeIndex);
                snapshot.rows.push_back(std::move(row));
            }
            snapshot.typeCount = static_cast<std::uint32_t>(seenTypes.size());
        }

        if (safeThis == nullptr)
        {
            return;
        }
        QMetaObject::invokeMethod(safeThis, [safeThis, progressGeneration, snapshot = std::move(snapshot)]() mutable {
            if (safeThis != nullptr)
            {
                // 结果（成功或失败）已回到 UI 线程：结束本轮进度行，后续只剩表格提交。
                ksword::kernel_progress::finishStripRun(safeThis->m_progressStrip, progressGeneration);
                safeThis->applySnapshot(std::move(snapshot));
            }
        }, Qt::QueuedConnection);
    }).detach();
}

void KernelObjectTypeProcedureTab::applySnapshot(Snapshot snapshot)
{
    const QPointer<KernelObjectTypeProcedureTab> safeThis(this);
    if (ks::ui::DeferTableUiCommitIfContextMenuOpen(
        this,
        QStringLiteral("kernel-object-type-procedure-snapshot"),
        { m_table },
        [safeThis, snapshot]() mutable
        {
            if (!safeThis.isNull())
            {
                safeThis->applySnapshot(std::move(snapshot));
            }
        }))
    {
        return;
    }

    m_refreshRunning = false;
    m_refreshButton->setEnabled(true);
    m_hasResult = true;
    m_rows = std::move(snapshot.rows);
    m_queryFailed = snapshot.queryFailed;
    m_unsupported = snapshot.unsupported;
    m_ioMessage = std::move(snapshot.ioMessage);
    m_layoutState = snapshot.layoutState;
    m_procedureBlockOffset = snapshot.procedureBlockOffset;
    m_layoutAnchorTypes = snapshot.layoutAnchorTypes;
    m_layoutAnchorAgree = snapshot.layoutAnchorAgree;
    m_layoutReason = snapshot.layoutReason;
    m_typeCount = snapshot.typeCount;
    m_truncated = snapshot.truncated;
    m_skippedTypes = snapshot.skippedTypes;
    // 采集时间：摘要行据此标明当前表格是哪一次查询的结果。
    m_sampledAt = QDateTime::currentDateTime();
    populateTable();
}

QString KernelObjectTypeProcedureTab::hex64(const std::uint64_t value)
{
    return QStringLiteral("0x%1").arg(value, 16, 16, QLatin1Char('0'));
}

QString KernelObjectTypeProcedureTab::hex32(const std::uint32_t value)
{
    return QStringLiteral("0x%1").arg(value, 8, 16, QLatin1Char('0'));
}

QString KernelObjectTypeProcedureTab::methodText(const std::uint32_t procedureKind)
{
    // 方法名就是 OBJECT_TYPE_INITIALIZER 的成员名，属于标识符，不做翻译。
    switch (procedureKind)
    {
    case KSWORD_ARK_OBJTYPE_PROC_DUMP: return QStringLiteral("Dump");
    case KSWORD_ARK_OBJTYPE_PROC_OPEN: return QStringLiteral("Open");
    case KSWORD_ARK_OBJTYPE_PROC_CLOSE: return QStringLiteral("Close");
    case KSWORD_ARK_OBJTYPE_PROC_DELETE: return QStringLiteral("Delete");
    case KSWORD_ARK_OBJTYPE_PROC_PARSE: return QStringLiteral("Parse");
    case KSWORD_ARK_OBJTYPE_PROC_SECURITY: return QStringLiteral("Security");
    case KSWORD_ARK_OBJTYPE_PROC_QUERY_NAME: return QStringLiteral("QueryName");
    case KSWORD_ARK_OBJTYPE_PROC_OKAY_TO_CLOSE: return QStringLiteral("OkayToClose");
    default: return QStringLiteral("Unknown(%1)").arg(procedureKind);
    }
}

bool KernelObjectTypeProcedureTab::layoutVerified() const
{
    return m_layoutState == KSWORD_ARK_OBJTYPE_LAYOUT_VALIDATED;
}

std::uint32_t KernelObjectTypeProcedureTab::effectiveRisk(const ProcedureRow& row) const
{
    // 布局没通过运行时自验证时，行里的地址只是参考信息：既不能当“被劫持”的证据，也不能当“干净”的证据。
    // 驱动按约定此时只会带 LAYOUT_UNVERIFIED，这里再收口一次，避免异常上报的风险位被渲染成红色告警；
    // 原始上报值仍保留在 tooltip 里，没有被静默吞掉。
    if (!layoutVerified())
    {
        return KSWORD_ARK_DRIVER_INTEGRITY_RISK_LAYOUT_UNVERIFIED;
    }
    return row.riskFlags;
}

QString KernelObjectTypeProcedureTab::stateText(const ProcedureRow& row) const
{
    // 空指针与读取失败必须分开：前者是很多类型的合法常态，后者是证据缺失。
    QString text;
    if ((row.entryFlags & KSWORD_ARK_OBJTYPE_ENTRY_FLAG_READ_FAILED) != 0U)
    {
        text = kernelText("kernel.object_type_proc.state.read_failed", QStringLiteral("读取失败"));
    }
    else if ((row.entryFlags & KSWORD_ARK_OBJTYPE_ENTRY_FLAG_NULL_POINTER) != 0U)
    {
        text = kernelText("kernel.object_type_proc.state.null", QStringLiteral("空指针"));
    }
    else if ((row.entryFlags & KSWORD_ARK_OBJTYPE_ENTRY_FLAG_IN_CORE_KERNEL) != 0U)
    {
        text = kernelText("kernel.object_type_proc.state.core_kernel", QStringLiteral("非空 · 核心内核"));
    }
    else if ((row.entryFlags & KSWORD_ARK_OBJTYPE_ENTRY_FLAG_IN_MODULE) != 0U)
    {
        text = kernelText("kernel.object_type_proc.state.external_module", QStringLiteral("非空 · 外部模块"));
    }
    else
    {
        text = kernelText("kernel.object_type_proc.state.unresolved", QStringLiteral("非空 · 模块未解析"));
    }

    if ((row.entryFlags & KSWORD_ARK_OBJTYPE_ENTRY_FLAG_DETOUR) != 0U)
    {
        text += QStringLiteral(" · ") + kernelText("kernel.object_type_proc.state.detour", QStringLiteral("入口跳板"));
    }
    if (!layoutVerified())
    {
        text += QStringLiteral(" · ") + kernelText("kernel.object_type_proc.state.reference_only", QStringLiteral("布局未验证，仅供参考"));
    }
    // TYPE_JUDGED 只在这一行所属的类型满足"类型内一致性"判据的前提时才置位（核心类型恒置位）。
    // 没置位又没有任何风险位，不代表"查过、干净"——只代表本版本对这一类型给不出硬判据，
    // 单独一行看不出这个区别，所以非空指针的"干净"行都要如实带上这句。
    else if (row.riskFlags == KSWORD_ARK_DRIVER_INTEGRITY_RISK_NONE &&
        (row.entryFlags & (KSWORD_ARK_OBJTYPE_ENTRY_FLAG_NULL_POINTER | KSWORD_ARK_OBJTYPE_ENTRY_FLAG_READ_FAILED)) == 0U &&
        (row.entryFlags & KSWORD_ARK_OBJTYPE_ENTRY_FLAG_TYPE_JUDGED) == 0U)
    {
        text += QStringLiteral(" · ") + kernelText(
            "kernel.object_type_proc.state.unjudged",
            QStringLiteral("本类型无硬判据，干净仅代表未查出问题"));
    }
    return text;
}

QString KernelObjectTypeProcedureTab::rowDetailText(const ProcedureRow& row) const
{
    const std::uint32_t risk = effectiveRisk(row);
    const bool hasDetour = (row.entryFlags & KSWORD_ARK_OBJTYPE_ENTRY_FLAG_DETOUR) != 0U;
    return ks::ui::integrity::tooltipText(risk)
        + QStringLiteral("\n")
        + kernelText(
            "kernel.object_type_proc.tooltip.detail",
            QStringLiteral("原始风险位 %1，入口跳板落点 %2，NTSTATUS %3"))
            .arg(hex32(row.riskFlags))
            .arg(hasDetour ? hex64(row.detourTargetAddress) : QStringLiteral("-"))
            .arg(hex32(static_cast<std::uint32_t>(row.lastStatus)));
}

void KernelObjectTypeProcedureTab::populateTable()
{
    m_table->setRowCount(0);
    m_table->setRowCount(static_cast<int>(m_rows.size()));
    for (int tableRow = 0; tableRow < static_cast<int>(m_rows.size()); ++tableRow)
    {
        const ProcedureRow& row = m_rows[static_cast<std::size_t>(tableRow)];
        // 空指针与读取失败都没有目标地址可展示，统一渲染成 "-"；
        // 两者的区别只由状态列承担，绝不用 0 地址冒充空值。
        const bool hasTarget =
            (row.entryFlags & (KSWORD_ARK_OBJTYPE_ENTRY_FLAG_NULL_POINTER |
                               KSWORD_ARK_OBJTYPE_ENTRY_FLAG_READ_FAILED)) == 0U;
        // typeIndexItem：第 0 列类型索引，UserRole 同时保存 m_rows 下标，供右键菜单与双击核对。
        QTableWidgetItem* typeIndexItem = readOnlyItem(QString::number(row.typeIndex));
        typeIndexItem->setData(Qt::UserRole, static_cast<qulonglong>(tableRow));
        m_table->setItem(tableRow, 0, typeIndexItem);
        m_table->setItem(tableRow, 1, readOnlyItem(row.typeName.isEmpty() ? QStringLiteral("-") : row.typeName));
        m_table->setItem(tableRow, 2, readOnlyItem(methodText(row.procedureKind)));
        m_table->setItem(tableRow, 3, readOnlyItem(row.slotAddress != 0U ? hex64(row.slotAddress) : QStringLiteral("-")));
        m_table->setItem(tableRow, 4, readOnlyItem(hasTarget ? hex64(row.targetAddress) : QStringLiteral("-")));
        m_table->setItem(tableRow, 5, readOnlyItem(row.ownerModule.isEmpty() ? QStringLiteral("-") : row.ownerModule));
        m_table->setItem(tableRow, 6, readOnlyItem(row.sectionName.isEmpty() ? QStringLiteral("-") : row.sectionName));
        m_table->setItem(tableRow, kColumnRisk, readOnlyItem(ks::ui::integrity::riskText(effectiveRisk(row))));
        m_table->setItem(tableRow, 8, readOnlyItem(stateText(row)));
        // 判定单元格、整行判定底色与每格悬停说明：本行全部单元格就位后统一写入（本页填表时不开启排序）。
        applyProcedureVerdict(tableRow, row);
    }
    m_table->resizeColumnsToContents();
    // applyFilter 末尾会刷新筛选计数与摘要行；重新填表会清空选中，说明条随之刷新。
    applyFilter();
    refreshVerdictGuidance();
}

void KernelObjectTypeProcedureTab::applyFilter()
{
    const QString filterText = m_filterEdit == nullptr ? QString() : m_filterEdit->text().trimmed();
    const bool hasFilter = !filterText.isEmpty();
    if (m_table != nullptr)
    {
        for (int row = 0; row < m_table->rowCount(); ++row)
        {
            bool matched = !hasFilter;
            for (int column = 0; !matched && column < m_table->columnCount(); ++column)
            {
                const QTableWidgetItem* item = m_table->item(row, column);
                matched = item != nullptr && item->text().contains(filterText, Qt::CaseInsensitive);
            }
            // 文字匹配之后再叠加判定筛选标签：两者都接受的行才显示。
            matched = matched && verdictRowVisible(row);
            m_table->setRowHidden(row, !matched);
        }
    }
    if (m_clearFilterButton != nullptr)
    {
        m_clearFilterButton->setEnabled(hasFilter);
    }
    // 计数按全部行统计（不受文字搜索影响），摘要行的“显示 N 项”取本次筛选后的可见行。
    refreshVerdictSummary();
}

QString KernelObjectTypeProcedureTab::tableRowText(QTableWidget* table, const int row, const bool includeHeader)
{
    if (table == nullptr || row < 0 || row >= table->rowCount())
    {
        return {};
    }
    QStringList values;
    if (includeHeader)
    {
        QStringList headerValues;
        for (int column = 0; column < table->columnCount(); ++column)
        {
            const QTableWidgetItem* headerItem = table->horizontalHeaderItem(column);
            headerValues << (headerItem == nullptr ? QString() : headerItem->text());
        }
        values << headerValues.join(QLatin1Char('\t'));
    }
    QStringList rowValues;
    for (int column = 0; column < table->columnCount(); ++column)
    {
        rowValues << (table->item(row, column) == nullptr ? QString() : table->item(row, column)->text());
    }
    values << rowValues.join(QLatin1Char('\t'));
    return values.join(QLatin1Char('\n'));
}

void KernelObjectTypeProcedureTab::showCopyMenu(const QPoint& position)
{
    if (m_table == nullptr)
    {
        return;
    }
    const QModelIndex index = m_table->indexAt(position);
    const int row = index.isValid() ? index.row() : -1;
    // jumpTarget：菜单弹出前从被右键的那一行冻结；点在空白处时为空，两项跳转动作随之禁用。
    const ks::ui::KernelAddressJumpTarget jumpTarget = buildJumpTarget(row);
    QMenu menu(this);
    // 菜单显式使用共享不透明主题样式，深浅主题下都有实底。
    menu.setStyleSheet(KswordTheme::ContextMenuStyle());
    QAction* copyRow = menu.addAction(kernelText("kernel.object_type_proc.copy_row", QStringLiteral("复制当前行")));
    // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
    ks::ui::SetTableContextActionRole(copyRow, ks::ui::TableContextActionRole::CopyRows);
    QAction* copyAll = menu.addAction(kernelText("kernel.object_type_proc.copy_all", QStringLiteral("复制全部行")));
    copyRow->setEnabled(row >= 0);
    copyAll->setEnabled(m_table->rowCount() > 0);
    // 复制动作之后追加“反汇编此处”“在驱动页定位模块”，点击处理由共享入口完成。
    ks::ui::AppendKernelAddressActions(menu, this, jumpTarget);
    QAction* selected = menu.exec(m_table->viewport()->mapToGlobal(position));
    if (selected == copyRow)
    {
        QApplication::clipboard()->setText(tableRowText(m_table, row, true));
    }
    else if (selected == copyAll)
    {
        // 只复制当前筛选下可见的行，表头只写一次。
        QStringList lines;
        for (int rowIndex = 0; rowIndex < m_table->rowCount(); ++rowIndex)
        {
            if (m_table->isRowHidden(rowIndex))
            {
                continue;
            }
            lines << tableRowText(m_table, rowIndex, lines.isEmpty());
        }
        QApplication::clipboard()->setText(lines.join(QLatin1Char('\n')));
    }
}

// buildJumpTarget：冻结一行的跳转目标。
// 行号到记录的核对交给 procedureRowAt（第 0 列下标 + 三列显示文字一致才算同一条），对不上就返回空目标。
ks::ui::KernelAddressJumpTarget KernelObjectTypeProcedureTab::buildJumpTarget(const int tableRow) const
{
    // target：返回值；默认 address=0、模块为空，菜单两项都会禁用并给出原因。
    ks::ui::KernelAddressJumpTarget target;
    // rowRecord：与该行显示一致的记录；为空表示点在空白处或表格与数据已不一致。
    const ProcedureRow* rowRecord = procedureRowAt(tableRow);
    if (rowRecord == nullptr)
    {
        return target;
    }
    const ProcedureRow& row = *rowRecord;

    // hasTarget：空指针与读取失败没有目标地址；methodName：这一行对应的 Procedure 名。
    const bool hasTarget =
        (row.entryFlags & (KSWORD_ARK_OBJTYPE_ENTRY_FLAG_NULL_POINTER |
                           KSWORD_ARK_OBJTYPE_ENTRY_FLAG_READ_FAILED)) == 0U;
    const QString methodName = methodText(row.procedureKind);

    // 核对通过：一行只对应一个 Procedure，地址取它的目标地址（方法指针当前指向的位置），模块取归属模块。
    target.address = hasTarget ? row.targetAddress : 0U;
    target.moduleText = row.ownerModule;
    // descriptionParts：类别 / 类型名 / 方法名 / 列名，空段不拼入，写清看的是哪个 Procedure。
    QStringList descriptionParts;
    descriptionParts << QStringLiteral("ObjectType");
    if (!row.typeName.isEmpty())
    {
        descriptionParts << row.typeName;
    }
    descriptionParts << methodName;
    descriptionParts << kernelText("kernel.object_type_proc.header.target", QStringLiteral("目标地址"));
    target.description = descriptionParts.join(QStringLiteral(" / "));
    return target;
}

// openDisassemblyForRow：双击结果行时只读打开反汇编。
// 由 cellDoubleClicked 调用；空指针、读取失败或核对不通过的行静默忽略，双击没有其它副作用。
void KernelObjectTypeProcedureTab::openDisassemblyForRow(const int tableRow)
{
    // target：被双击行的跳转目标；地址无效时 OpenKernelAddressDisassembly 直接返回 false。
    const ks::ui::KernelAddressJumpTarget target = buildJumpTarget(tableRow);
    ks::ui::OpenKernelAddressDisassembly(this, target);
}
