#include "KernelObjectTypeMatrixTab.h"
#include "../UI/TableContextMenu.h"
#include "../UI/PageControlStyle.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/VisibleTableWidget.h"

// ============================================================
// KernelObjectTypeMatrixTab.cpp
// 作用说明：
// 1) 展示 NtQueryObject(ObjectTypesInformation) 返回的对象类型统计；
// 2) 为每类对象补充“是否可继续枚举/应使用什么 API”的策略提示；
// 3) 页面独立异步刷新，便于挂入对象命名空间二级 Tab。
// ============================================================

#include "KernelDockQueryWorker.h"
#include "KernelScanProgress.h"        // 页内进度代次与工作线程侧阶段投递。
#include "../UI/InlineProgressStrip.h" // 页内进度行：刷新时在工具栏下方按阶段显示。
#include "../ArkDriverClient/ArkDriverClient.h"
#include "../UI/StructuredFieldView.h"
#include "../UI/DetailLayoutRegistry.h"
#include "../UI/TableInteractionSupport.h"
#include "../theme.h"

#include <QAbstractItemView>
#include <QApplication>
#include <QClipboard>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QIcon>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMetaObject>
#include <QModelIndex>
#include <QPointer>
#include <QPushButton>
#include <QStringList>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QVBoxLayout>

#include <thread>
#include <unordered_map>
#include <utility>

using ksword::kernel_dock_internal::kernelText;

namespace
{
    enum class ObjectTypeMatrixColumn : int
    {
        TypeIndex = 0,
        TypeName,
        R0Address,
        R0Validation,
        ObjectCount,
        HandleCount,
        AccessMask,
        Strategy,
        Count
    };

    QString statusLabelStyle(const QString& colorHex)
    {
        return QStringLiteral("color:%1;font-weight:600;").arg(colorHex);
    }

    QString formatR0Address(const std::uint64_t address)
    {
        if (address == 0ULL)
        {
            return QStringLiteral("-");
        }
        return QStringLiteral("0x%1")
            .arg(static_cast<qulonglong>(address), 16, 16, QChar('0'))
            .toUpper();
    }

    QString fixedR0TypeName(const wchar_t* const text, const std::size_t maxChars)
    {
        if (text == nullptr || maxChars == 0U)
        {
            return QString();
        }

        std::size_t length = 0U;
        while (length < maxChars && text[length] != L'\0')
        {
            ++length;
        }
        return QString::fromWCharArray(text, static_cast<qsizetype>(length));
    }

    QString objectTypeR0ValidationText(const KernelObjectTypeEntry& entry)
    {
        if (!entry.r0ValidationText.isEmpty())
        {
            return entry.r0ValidationText;
        }
        if (!entry.r0Present)
        {
            return kernelText("kernel.object_type.r0.validation.not_returned", QStringLiteral("R0 未返回该槽"));
        }
        if (entry.r0Status == KSWORD_ARK_OBJECT_TYPE_ENTRY_STATUS_INDEX_MISMATCH)
        {
            return kernelText("kernel.object_type.r0.validation.index_mismatch", QStringLiteral("索引不一致"));
        }
        if (entry.r0Status == KSWORD_ARK_OBJECT_TYPE_ENTRY_STATUS_READ_FAILED)
        {
            return kernelText("kernel.object_type.r0.validation.read_failed", QStringLiteral("结构读取失败"));
        }

        const bool indexMatched =
            (entry.r0FieldFlags & KSWORD_ARK_OBJECT_TYPE_ENTRY_FIELD_INDEX_MATCH) != 0UL;
        const bool nameMatched = entry.r3Present && !entry.r0TypeNameText.isEmpty() &&
            entry.typeNameText.compare(entry.r0TypeNameText, Qt::CaseInsensitive) == 0;
        if (indexMatched && (!entry.r3Present || entry.r0TypeNameText.isEmpty() || nameMatched))
        {
            return kernelText("kernel.object_type.r0.validation.matched", QStringLiteral("槽/索引/名称一致"));
        }
        if (!entry.r0TypeNameText.isEmpty() && entry.r3Present && !nameMatched)
        {
            return kernelText("kernel.object_type.r0.validation.name_mismatch", QStringLiteral("R0/R3 名称不一致"));
        }
        return kernelText("kernel.object_type.r0.validation.partial", QStringLiteral("部分验证"));
    }

    QString cellText(const KernelObjectTypeEntry& entry, const ObjectTypeMatrixColumn column)
    {
        switch (column)
        {
        case ObjectTypeMatrixColumn::TypeIndex:
            return QString::number(entry.typeIndex);
        case ObjectTypeMatrixColumn::TypeName:
            return entry.typeNameText;
        case ObjectTypeMatrixColumn::R0Address:
            return formatR0Address(entry.r0ObjectTypeAddress);
        case ObjectTypeMatrixColumn::R0Validation:
            return objectTypeR0ValidationText(entry);
        case ObjectTypeMatrixColumn::ObjectCount:
            return QString::number(entry.totalObjectCount);
        case ObjectTypeMatrixColumn::HandleCount:
            return QString::number(entry.totalHandleCount);
        case ObjectTypeMatrixColumn::AccessMask:
            return KernelObjectTypeMatrixTab::formatAccessMask(entry.validAccessMask);
        case ObjectTypeMatrixColumn::Strategy:
            return KernelObjectTypeMatrixTab::strategyForType(entry.typeNameText);
        default:
            return QString();
        }
    }
}

KernelObjectTypeMatrixTab::KernelObjectTypeMatrixTab(QWidget* parent)
    : QWidget(parent)
{
    initializeUi();
    initializeConnections();
}

void KernelObjectTypeMatrixTab::requestInitialRefresh()
{
    if (m_initialRefreshRequested)
    {
        return;
    }
    m_initialRefreshRequested = true;
    refreshAsync();
}

void KernelObjectTypeMatrixTab::initializeUi()
{
    auto* rootLayout = new QVBoxLayout(this);
    rootLayout->setContentsMargins(8, 8, 8, 8);
    rootLayout->setSpacing(6);

    auto* toolbarLayout = new QHBoxLayout();
    toolbarLayout->setContentsMargins(0, 0, 0, 0);
    toolbarLayout->setSpacing(6);

    m_refreshButton = new QPushButton(QIcon(":/Icon/process_refresh.svg"), QString(), this);
    // 逐页引导目标：对象类型刷新按钮。
    m_refreshButton->setProperty("ks_tour_target", QStringLiteral("ks_kernel_object_type_refresh"));
    KswordTheme::ApplyCompactIconButtonMetrics(m_refreshButton);
    m_refreshButton->setToolTip(kernelText("kernel.object_type.toolbar.refresh.tooltip", QStringLiteral("刷新对象类型统计")));
    m_refreshButton->setStyleSheet(KswordTheme::ThemedButtonStyle());

    m_filterEdit = new QLineEdit(this);
    ks::ui::StyleSearchField(m_filterEdit);
    m_filterEdit->setPlaceholderText(kernelText("kernel.object_type.toolbar.filter.placeholder", QStringLiteral("按类型名、编号、R0 地址或策略筛选")));
    m_filterEdit->setClearButtonEnabled(true);

    m_statusLabel = new QLabel(kernelText("kernel.object_type.status.waiting", QStringLiteral("状态：等待刷新")), this);
    m_statusLabel->setStyleSheet(statusLabelStyle(KswordTheme::TextSecondaryHex()));

    toolbarLayout->addWidget(m_refreshButton, 0);
    toolbarLayout->addWidget(m_filterEdit, 1);
    toolbarLayout->addWidget(m_statusLabel, 0);
    ks::ui::NormalizeToolbarRow(toolbarLayout);
    rootLayout->addLayout(toolbarLayout);

    // 刷新进度行：紧贴工具栏下方，默认隐藏不占位；按“读取对象类型 → 读取对象类型表”两个阶段显示。
    // 两个阶段各是一次查询，中途无法停止，因此不提供取消。
    m_progressStrip = new ks::ui::InlineProgressStrip(this);
    rootLayout->addWidget(m_progressStrip);

    m_table = new ks::ui::VisibleTableWidget(this);
    // 类型定义与数量摘要保留复制导出，将完整快照操作收拢。
    ks::ui::SetTableActionBarMode(m_table, ks::ui::TableActionBarMode::Compact);
    m_table->setColumnCount(static_cast<int>(ObjectTypeMatrixColumn::Count));
    m_table->setHorizontalHeaderLabels(QStringList{
        kernelText("kernel.object_type.header.index", QStringLiteral("类型编号")),
        kernelText("kernel.object_type.header.name", QStringLiteral("类型名")),
        kernelText("kernel.object_type.header.r0_address", QStringLiteral("R0 类型地址")),
        kernelText("kernel.object_type.header.r0_validation", QStringLiteral("R0 交叉验证")),
        kernelText("kernel.object_type.header.object_count", QStringLiteral("对象数")),
        kernelText("kernel.object_type.header.handle_count", QStringLiteral("句柄数")),
        kernelText("kernel.object_type.header.access_mask", QStringLiteral("访问掩码")),
        kernelText("kernel.object_type.header.strategy", QStringLiteral("枚举策略"))
        });
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setSelectionMode(QAbstractItemView::SingleSelection);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_table->setAlternatingRowColors(true);
    m_table->setContextMenuPolicy(Qt::CustomContextMenu);
    m_table->verticalHeader()->setVisible(false);
    m_table->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    m_table->horizontalHeader()->setSectionResizeMode(static_cast<int>(ObjectTypeMatrixColumn::Strategy), QHeaderView::Stretch);
    rootLayout->addWidget(m_table, 2);

    // 详情区用途：
    // - 输入：当前表格选中对象类型；
    // - 处理：展开访问掩码、对象/句柄数量、枚举策略和后续下钻建议；
    // - 返回：无返回值，文本写入项目统一 ks::ui::StructuredFieldView，避免这个新页只剩摘要表格。
    m_detailEditor = new ks::ui::StructuredFieldView(this);

    m_detailEditor->setDocument(ks::ui::FieldDocument{}.note(kernelText("kernel.object_type.detail.select_hint", QStringLiteral("请选择一个对象类型查看枚举策略和下钻建议。"))));
    rootLayout->addWidget(m_detailEditor, 1);

    ks::ui::DetailLayoutRegistry::registerStructuredHost(m_table, m_detailEditor, this);
    // 自适应详情：条件满足时类型详情显示在主窗口右侧面板（标题“详情 · 对象类型”），否则仍在下方折叠。
    // 本页没有自建分隔器，宿主首次布局时创建；面板与快捷键在分隔器就绪后才生效。
    ks::ui::DetailLayoutRegistry::enableAdaptiveSidePanel(
        m_detailEditor,
        QStringLiteral("kernel.object.types"),
        QStringLiteral("对象类型"));
}

void KernelObjectTypeMatrixTab::initializeConnections()
{
    connect(m_refreshButton, &QPushButton::clicked, this, [this]() {
        m_initialRefreshRequested = true;
        refreshAsync();
    });
    connect(m_filterEdit, &QLineEdit::textChanged, this, [this]() {
        rebuildTable();
    });
    connect(m_table, &QTableWidget::currentCellChanged, this, [this](const int currentRow, int, int, int) {
        updateDetailForRow(currentRow);
    });
    connect(m_table, &QTableWidget::customContextMenuRequested, this, [this](const QPoint& localPosition) {
        showContextMenu(localPosition);
    });
}

void KernelObjectTypeMatrixTab::refreshAsync()
{
    if (m_refreshing.exchange(true))
    {
        return;
    }

    m_refreshButton->setEnabled(false);
    m_statusLabel->setText(kernelText("kernel.object_type.status.refreshing", QStringLiteral("状态：刷新中...")));
    m_statusLabel->setStyleSheet(statusLabelStyle(KswordTheme::PrimaryBlueHex));

    // 页内进度：两个阶段各是一次查询，没有逐项计数，按阶段比例显示。
    // progressGeneration：本轮代次，结果回到 UI 线程时只结束属于本轮的进度行。
    const std::uint64_t progressGeneration = ksword::kernel_progress::beginStripRun(
        m_progressStrip,
        QStringLiteral("正在读取对象类型"),
        0);
    // progressRelay：工作线程侧节流投递器，分 2 个阶段，按值移入工作线程。
    ksword::kernel_progress::ThrottledProgressRelay progressRelay(
        m_progressStrip,
        progressGeneration,
        2);

    QPointer<KernelObjectTypeMatrixTab> guardThis(this);
    std::thread([guardThis, progressRelay, progressGeneration]() mutable {
        // 第 1 阶段：R3 读取对象类型统计。
        progressRelay.report(0, 0, QStringLiteral("正在读取对象类型"), 0);
        std::vector<KernelObjectTypeEntry> rows;
        QString errorText;
        const bool r3Success = runKernelTypeSnapshotTask(rows, errorText);
        R0SnapshotState r0State{};
        r0State.attempted = true;

        // 第 2 阶段：R0 读取对象类型表槽位，用于地址与索引核对。
        progressRelay.report(0, 0, QStringLiteral("正在读取对象类型表"), 1);

        /*
         * Keep the GUI R0 snapshot on the address/index evidence path. Names
         * are already supplied by the R3 namespace snapshot above; asking an
         * older driver for the optional Object Manager namespace fallback can
         * hand it a stale private-table pointer. The driver now rejects those
         * pointers as well, but omitting the optional flag keeps the GUI safe
         * when it is paired with an older VM driver during an upgrade.
         */
        const ksword::ark::ObjectTypeTableAuditResult r0Result =
            ksword::ark::DriverClient().enumObjectTypeTable(
                KSWORD_ARK_OBJECT_TYPE_TABLE_FLAG_VALIDATE_INDEX);
        r0State.transportOk = r0Result.io.ok;
        r0State.unsupported = r0Result.unsupported;
        r0State.status = r0Result.status;
        r0State.flags = r0Result.flags;
        r0State.lastStatus = r0Result.lastStatus;
        r0State.tableAddress = r0Result.tableAddress;
        r0State.snapshotHash = r0Result.snapshotHash;
        r0State.dynDataCapabilityMask = r0Result.dynDataCapabilityMask;
        r0State.otNameOffset = r0Result.otNameOffset;
        r0State.otIndexOffset = r0Result.otIndexOffset;
        r0State.returnedCount = r0Result.returnedCount;

        if (!r0Result.io.ok)
        {
            r0State.diagnosticText = r0Result.unsupported
                ? kernelText("kernel.object_type.r0.old_driver", QStringLiteral("旧驱动不支持 Object Type Table IOCTL"))
                : kernelText("kernel.object_type.r0.query_failed", QStringLiteral("R0 Object Type Table 查询失败：%1"))
                    .arg(QString::fromStdString(r0Result.io.message));
        }
        else if (r0Result.tableAddress == 0ULL)
        {
            r0State.diagnosticText = kernelText(
                "kernel.object_type.r0.table_unavailable",
                QStringLiteral("R0 未能唯一定位 ObTypeIndexTable（status=%1, NTSTATUS=0x%2）"))
                .arg(r0Result.status)
                .arg(static_cast<qulonglong>(static_cast<std::uint32_t>(r0Result.lastStatus)), 8, 16, QChar('0'))
                .toUpper();
        }
        else
        {
            r0State.diagnosticText = kernelText(
                "kernel.object_type.r0.table_loaded",
                QStringLiteral("R0 表 0x%1，返回 %2 个有效槽"))
                .arg(static_cast<qulonglong>(r0Result.tableAddress), 16, 16, QChar('0'))
                .arg(r0Result.entries.size())
                .toUpper();
        }

        const QString defaultValidation = r0State.diagnosticText;
        std::unordered_map<std::uint32_t, std::size_t> rowByTypeIndex;
        rowByTypeIndex.reserve(rows.size());
        for (std::size_t index = 0U; index < rows.size(); ++index)
        {
            rows[index].r3Present = true;
            rows[index].r0ValidationText = defaultValidation;
            rowByTypeIndex.emplace(rows[index].typeIndex, index);
        }

        for (const KSWORD_ARK_OBJECT_TYPE_TABLE_ENTRY& r0Entry : r0Result.entries)
        {
            auto found = rowByTypeIndex.find(r0Entry.typeIndex);
            if (found == rowByTypeIndex.end())
            {
                KernelObjectTypeEntry r0Only{};
                r0Only.typeIndex = r0Entry.typeIndex;
                r0Only.r3Present = false;
                r0Only.typeNameText = fixedR0TypeName(
                    r0Entry.typeName,
                    KSWORD_ARK_KERNEL_OBJECT_TYPE_NAME_CHARS);
                if (r0Only.typeNameText.isEmpty())
                {
                    r0Only.typeNameText = kernelText(
                        "kernel.object_type.r0.name_unavailable",
                        QStringLiteral("<R0 名称不可用>"));
                }
                rows.push_back(std::move(r0Only));
                found = rowByTypeIndex.emplace(
                    r0Entry.typeIndex,
                    rows.size() - 1U).first;
            }

            KernelObjectTypeEntry& target = rows[found->second];
            target.r0Present = r0Entry.objectTypeAddress != 0ULL;
            target.r0Status = r0Entry.status;
            target.r0FieldFlags = r0Entry.fieldFlags;
            target.r0LastStatus = r0Entry.lastStatus;
            target.r0ObjectTypeAddress = r0Entry.objectTypeAddress;
            target.r0IdentityHash = r0Entry.identityHash;
            target.r0TypeNameText = fixedR0TypeName(
                r0Entry.typeName,
                KSWORD_ARK_KERNEL_OBJECT_TYPE_NAME_CHARS);
            target.r0ValidationText.clear();
        }

        const bool r0HasRows = r0Result.io.ok && !r0Result.entries.empty();
        const bool success = r3Success || r0HasRows;

        KernelObjectTypeMatrixTab* const contextObject = guardThis.data();
        if (contextObject == nullptr)
        {
            return;
        }

        QMetaObject::invokeMethod(contextObject, [guardThis, progressGeneration, rows = std::move(rows), r0State = std::move(r0State), errorText, success]() mutable {
            if (guardThis == nullptr)
            {
                return;
            }
            // 结果（成功或失败）已回到 UI 线程：结束本轮进度行，后续只剩表格提交。
            ksword::kernel_progress::finishStripRun(guardThis->m_progressStrip, progressGeneration);
            guardThis->applyRefreshResult(std::move(rows), std::move(r0State), errorText, success);
        }, Qt::QueuedConnection);
    }).detach();
}

void KernelObjectTypeMatrixTab::applyRefreshResult(
    std::vector<KernelObjectTypeEntry> rows,
    R0SnapshotState r0State,
    const QString& errorText,
    const bool success)
{
    const QPointer<KernelObjectTypeMatrixTab> safeThis(this);
    if (ks::ui::DeferTableUiCommitIfContextMenuOpen(
        this,
        QStringLiteral("kernel-object-type-matrix-snapshot"),
        { m_table },
        [safeThis, rows, r0State, errorText, success]() mutable
        {
            if (!safeThis.isNull())
            {
                safeThis->applyRefreshResult(std::move(rows), std::move(r0State), errorText, success);
            }
        }))
    {
        return;
    }

    m_refreshing.store(false);
    m_refreshButton->setEnabled(true);
    m_r0State = std::move(r0State);

    if (!success)
    {
        m_rows.clear();
        m_statusLabel->setText(kernelText("kernel.object_type.status.refresh_failed", QStringLiteral("状态：刷新失败 - %1")).arg(errorText));
        m_statusLabel->setStyleSheet(statusLabelStyle(KswordTheme::ErrorHex()));
        insertDiagnosticRow(
            kernelText("kernel.object_type.placeholder.refresh_failed", QStringLiteral("<刷新失败>")),
            buildDiagnosticDetailText(kernelText("kernel.object_type.diagnostic.refresh_failed", QStringLiteral("对象类型矩阵刷新失败：%1")).arg(errorText)));
        if (m_detailEditor != nullptr)
        {
            m_detailEditor->setDocument(buildDiagnosticDetailText(kernelText("kernel.object_type.diagnostic.refresh_failed", QStringLiteral("对象类型矩阵刷新失败：%1")).arg(errorText)));
        }
        return;
    }

    m_rows = std::move(rows);
    rebuildTable();
}

void KernelObjectTypeMatrixTab::rebuildTable()
{
    if (m_table == nullptr)
    {
        return;
    }

    ks::ui::DetailLayoutRegistry::prepareDataRebuild(m_detailEditor);

    m_table->setSortingEnabled(false);
    m_table->setRowCount(0);

    std::size_t visibleCount = 0;
    for (const KernelObjectTypeEntry& entry : m_rows)
    {
        if (!rowMatchesFilter(entry))
        {
            continue;
        }

        const int rowIndex = m_table->rowCount();
        m_table->insertRow(rowIndex);
        for (int columnIndex = 0; columnIndex < static_cast<int>(ObjectTypeMatrixColumn::Count); ++columnIndex)
        {
            const auto column = static_cast<ObjectTypeMatrixColumn>(columnIndex);
            auto* item = readOnlyItem(cellText(entry, column));
            item->setData(Qt::UserRole, static_cast<qulonglong>(&entry - m_rows.data()));
            m_table->setItem(rowIndex, columnIndex, item);
        }
        ++visibleCount;
    }

    m_table->setSortingEnabled(true);
    m_statusLabel->setText(kernelText("kernel.object_type.status.summary_with_r0", QStringLiteral("状态：已加载 %1 类，显示 %2 类；%3"))
        .arg(static_cast<qulonglong>(m_rows.size()))
        .arg(static_cast<qulonglong>(visibleCount))
        .arg(m_r0State.diagnosticText));
    m_statusLabel->setStyleSheet(statusLabelStyle(
        m_r0State.tableAddress != 0ULL
            ? KswordTheme::SuccessHex()
            : KswordTheme::WarningHex()));

    if (m_table->rowCount() > 0)
    {
        const int targetRow = m_table->currentRow() >= 0 ? m_table->currentRow() : 0;
        m_table->setCurrentCell(qMin(targetRow, m_table->rowCount() - 1), 0);
        updateDetailForRow(m_table->currentRow());
    }
    else if (m_detailEditor != nullptr)
    {
        const QString reasonText = m_rows.empty()
            ? kernelText("kernel.object_type.diagnostic.no_records", QStringLiteral("NtQueryObject(ObjectTypesInformation) 未返回对象类型记录。"))
            : kernelText("kernel.object_type.diagnostic.filter_empty", QStringLiteral("当前筛选条件下没有对象类型记录。"));
        const ks::ui::FieldDocument detailText = buildDiagnosticDetailText(reasonText);
        insertDiagnosticRow(
            m_rows.empty()
                ? kernelText("kernel.object_type.placeholder.no_records", QStringLiteral("<无对象类型>"))
                : kernelText("kernel.object_type.placeholder.filter_empty", QStringLiteral("<筛选无结果>")),
            detailText);
        m_table->setCurrentCell(0, static_cast<int>(ObjectTypeMatrixColumn::TypeName));
        m_detailEditor->setDocument(detailText);
    }
}

std::size_t KernelObjectTypeMatrixTab::sourceIndexForTableRow(const int tableRow) const
{
    // sourceIndexForTableRow：
    // - 输入：当前可见表格行号；
    // - 处理：读取 UserRole 中保存的 m_rows 原始下标，兼容排序/过滤；
    // - 返回：有效 source index；失败时返回 size_t(-1)。
    if (m_table == nullptr || tableRow < 0 || tableRow >= m_table->rowCount())
    {
        return static_cast<std::size_t>(-1);
    }

    const QTableWidgetItem* item = m_table->item(tableRow, 0);
    if (item == nullptr)
    {
        return static_cast<std::size_t>(-1);
    }
    if (!item->data(Qt::UserRole + 2).toString().isEmpty())
    {
        return static_cast<std::size_t>(-1);
    }

    const qulonglong sourceIndex = item->data(Qt::UserRole).toULongLong();
    if (sourceIndex >= static_cast<qulonglong>(m_rows.size()))
    {
        return static_cast<std::size_t>(-1);
    }
    return static_cast<std::size_t>(sourceIndex);
}

ks::ui::FieldDocument KernelObjectTypeMatrixTab::buildDetailText(const KernelObjectTypeEntry& entry) const
{
    // buildDetailText：
    // - 输入：对象类型矩阵的一条源记录；
    // - 处理：把表格里的短摘要展开为可读审计说明；
    // - 返回：供 ks::ui::StructuredFieldView 展示的 R3/R0 交叉验证文本，不修改系统状态。
    ks::ui::FieldDocument lines;
    lines.section(QStringLiteral("Object Type Matrix Detail"));
    lines.field(QStringLiteral("TypeIndex"), QStringLiteral("%1").arg(entry.typeIndex));
    lines.field(QStringLiteral("TypeName"), QStringLiteral("%1").arg(entry.typeNameText));
    lines.field(QStringLiteral("TotalObjectCount"), QStringLiteral("%1").arg(entry.totalObjectCount));
    lines.field(QStringLiteral("TotalHandleCount"), QStringLiteral("%1").arg(entry.totalHandleCount));
    lines.field(QStringLiteral("ValidAccessMask"), QStringLiteral("%1").arg(formatAccessMask(entry.validAccessMask)));

    lines.section(QStringLiteral("R0 ObTypeIndexTable Evidence"));
    lines.field(QStringLiteral("R3Present"), QStringLiteral("%1").arg(entry.r3Present
        ? kernelText("kernel.object_type.value.yes", QStringLiteral("是"))
        : kernelText("kernel.object_type.value.no", QStringLiteral("否"))));
    lines.field(QStringLiteral("R0Present"), QStringLiteral("%1").arg(entry.r0Present
        ? kernelText("kernel.object_type.value.yes", QStringLiteral("是"))
        : kernelText("kernel.object_type.value.no", QStringLiteral("否"))));
    lines.field(QStringLiteral("ObTypeIndexTable"), QStringLiteral("%1").arg(formatR0Address(m_r0State.tableAddress)));
    lines.field(QStringLiteral("ObjectTypeAddress"), QStringLiteral("%1").arg(formatR0Address(entry.r0ObjectTypeAddress)));
    lines.field(QStringLiteral("R0TypeName"), QStringLiteral("%1").arg(entry.r0TypeNameText.isEmpty()
        ? kernelText("kernel.object_type.placeholder.not_available", QStringLiteral("<不可用>"))
        : entry.r0TypeNameText));
    lines.field(QStringLiteral("R0Validation"), QStringLiteral("%1").arg(objectTypeR0ValidationText(entry)));
    lines.field(QStringLiteral("R0EntryStatus"), QStringLiteral("%1").arg(entry.r0Status));
    lines.field(QStringLiteral("R0FieldFlags"), QStringLiteral("0x%1").arg(QStringLiteral("%1").arg(entry.r0FieldFlags, 8, 16, QChar('0')).toUpper()));
    lines.field(QStringLiteral("R0LastStatus"), QStringLiteral("0x%1").arg(QStringLiteral("%1").arg(static_cast<qulonglong>(static_cast<std::uint32_t>(entry.r0LastStatus)), 8, 16, QChar('0')).toUpper()));
    lines.field(QStringLiteral("R0IdentityHash"), QStringLiteral("0x%1").arg(QStringLiteral("%1").arg(static_cast<qulonglong>(entry.r0IdentityHash), 16, 16, QChar('0')).toUpper()));
    lines.field(QStringLiteral("SnapshotHash"), QStringLiteral("0x%1").arg(QStringLiteral("%1").arg(static_cast<qulonglong>(m_r0State.snapshotHash), 16, 16, QChar('0')).toUpper()));
    lines.field(QStringLiteral("OtName/OtIndex"), QStringLiteral("0x%1 / 0x%2").arg(QStringLiteral("%1").arg(m_r0State.otNameOffset, 8, 16, QChar('0')).toUpper()).arg(QStringLiteral("%1").arg(m_r0State.otIndexOffset, 8, 16, QChar('0')).toUpper()));

    lines.section(QStringLiteral("Enumeration Strategy"));
    lines.note(strategyForType(entry.typeNameText));

    lines.section(QStringLiteral("Audit Meaning"));
    lines.note(QStringLiteral("对象数用于判断该类型在 Object Manager 命名空间中的总体存在感。"));
    lines.note(QStringLiteral("句柄数用于判断用户态/内核态是否大量持有该类型对象。"));
    lines.note(QStringLiteral("访问掩码来自 NtQueryObject(ObjectTypesInformation)，用于解释该类型支持的权限位范围。"));

    lines.section(QStringLiteral("Next Step"));
    if (entry.typeNameText.compare(QStringLiteral("Directory"), Qt::CaseInsensitive) == 0)
    {
        lines.note(QStringLiteral("可切换到 Object Directory Deep 页，对目标目录做递归只读枚举。"));
    }
    else if (entry.typeNameText.compare(QStringLiteral("SymbolicLink"), Qt::CaseInsensitive) == 0)
    {
        lines.note(QStringLiteral("可在命名对象页查看符号链接目标，重点关注跨命名空间或设备路径跳转。"));
    }
    else if (entry.typeNameText.compare(QStringLiteral("Driver"), Qt::CaseInsensitive) == 0 ||
        entry.typeNameText.compare(QStringLiteral("Device"), Qt::CaseInsensitive) == 0)
    {
        lines.note(QStringLiteral("可切换到 Device/Driver Objects 页查看 DriverObject、DeviceObject 和 Major/FastIo 归属。"));
    }
    else if (entry.typeNameText.contains(QStringLiteral("Port"), Qt::CaseInsensitive))
    {
        lines.note(QStringLiteral("可切换到 IPC/ALPC/NamedPipe 页，把通信端点与进程、句柄和命名空间路径关联。"));
    }
    else
    {
        lines.note(QStringLiteral("该类型通常需要专项页或句柄表交叉验证；当前页只提供类型级只读证据。"));
    }
    return lines;
}

void KernelObjectTypeMatrixTab::updateDetailForRow(const int tableRow)
{
    // updateDetailForRow：
    // - 输入：当前可见表格行号；
    // - 处理：找到源记录并刷新详情区；
    // - 返回：无返回值，失败时给出明确提示而不是留空。
    if (m_detailEditor == nullptr)
    {
        return;
    }

    const std::size_t sourceIndex = sourceIndexForTableRow(tableRow);
    if (sourceIndex == static_cast<std::size_t>(-1))
    {
        if (m_table != nullptr && tableRow >= 0 && tableRow < m_table->rowCount())
        {
            const QTableWidgetItem* item = m_table->item(tableRow, static_cast<int>(ObjectTypeMatrixColumn::TypeIndex));
            const auto& diagnosticText = m_diagnosticDocument;
            if (!diagnosticText.isEmpty())
            {
                m_detailEditor->setDocument(diagnosticText);
                return;
            }
        }
        m_detailEditor->setDocument(ks::ui::FieldDocument{}.note(kernelText("kernel.object_type.detail.select_hint", QStringLiteral("请选择一个对象类型查看枚举策略和下钻建议。"))));
        return;
    }

    m_detailEditor->setDocument(buildDetailText(m_rows[sourceIndex]));
}

ks::ui::FieldDocument KernelObjectTypeMatrixTab::buildDiagnosticDetailText(const QString& reasonText) const
{
    // buildDiagnosticDetailText：
    // - 输入：刷新失败、源数据为空或筛选空命中的原因；
    // - 处理：补充当前筛选和本页数据来源说明；
    // - 返回：用于诊断占位行与 ks::ui::StructuredFieldView 的多行文本。
    ks::ui::FieldDocument lines;
    lines.section(QStringLiteral("Object Type Matrix Diagnostic"));
    lines.field(QStringLiteral("原因"), QStringLiteral("%1").arg(reasonText.trimmed().isEmpty()
        ? kernelText("kernel.object_type.placeholder.not_provided", QStringLiteral("<未提供>"))
        : reasonText.trimmed()));
    lines.field(QStringLiteral("当前筛选"), QStringLiteral("%1").arg(m_filterEdit != nullptr && !m_filterEdit->text().trimmed().isEmpty()
        ? m_filterEdit->text().trimmed()
        : kernelText("kernel.object_type.placeholder.no_filter", QStringLiteral("<无筛选>"))));
    lines.field(QStringLiteral("源记录总数"), QStringLiteral("%1").arg(static_cast<qulonglong>(m_rows.size())));

    lines.section(QStringLiteral("数据来源"));
    lines.note(QStringLiteral("本页合并 NtQueryObject(ObjectTypesInformation) 与 R0 ObTypeIndexTable，只读交叉验证槽地址、类型名和 TypeIndex，不修改系统对象。"));
    lines.field(QStringLiteral("R0 状态"), QStringLiteral("%1").arg(m_r0State.diagnosticText));
    lines.note(QStringLiteral("若这里没有记录，通常是 API 查询失败、权限/兼容性问题，或筛选条件过窄。"));

    lines.section(QStringLiteral("下一步"));
    lines.note(QStringLiteral("1. 清空筛选关键字，确认不是过滤导致空表。"));
    lines.note(QStringLiteral("2. 切换到 Object Directory Deep / NamedPipe / Device-Driver Objects 等专项页查看具体对象。"));
    lines.note(QStringLiteral("3. 如果刷新失败，请记录状态栏错误文本用于定位 NtQueryObject 返回状态。"));
    return lines;
}

void KernelObjectTypeMatrixTab::insertDiagnosticRow(const QString& titleText, const ks::ui::FieldDocument& detailText)
{
    // insertDiagnosticRow：
    // - 输入：表格标题和详情文本；
    // - 处理：插入一行可复制的诊断占位，并把详情放入 UserRole + 2；
    // - 返回：无返回值，仅更新 UI 表格。
    if (m_table == nullptr)
    {
        return;
    }

    m_table->setSortingEnabled(false);
    m_table->setRowCount(1);

    auto* indexItem = readOnlyItem(kernelText("kernel.object_type.placeholder.diagnostic", QStringLiteral("<诊断>")));
    m_diagnosticDocument = detailText;
    m_table->setItem(0, static_cast<int>(ObjectTypeMatrixColumn::TypeIndex), indexItem);
    m_table->setItem(0, static_cast<int>(ObjectTypeMatrixColumn::TypeName), readOnlyItem(titleText));
    m_table->setItem(0, static_cast<int>(ObjectTypeMatrixColumn::R0Address), readOnlyItem(QStringLiteral("-")));
    m_table->setItem(0, static_cast<int>(ObjectTypeMatrixColumn::R0Validation), readOnlyItem(m_r0State.diagnosticText));
    m_table->setItem(0, static_cast<int>(ObjectTypeMatrixColumn::ObjectCount), readOnlyItem(QStringLiteral("0")));
    m_table->setItem(0, static_cast<int>(ObjectTypeMatrixColumn::HandleCount), readOnlyItem(QStringLiteral("0")));
    m_table->setItem(0, static_cast<int>(ObjectTypeMatrixColumn::AccessMask), readOnlyItem(formatAccessMask(0)));
    m_table->setItem(0, static_cast<int>(ObjectTypeMatrixColumn::Strategy), readOnlyItem(kernelText("kernel.object_type.placeholder.view_diagnostic", QStringLiteral("请查看下方诊断详情"))));

    m_table->setSortingEnabled(true);
}

void KernelObjectTypeMatrixTab::showContextMenu(const QPoint& localPosition)
{
    if (m_table == nullptr)
    {
        return;
    }

    const QModelIndex clickedIndex = m_table->indexAt(localPosition);
    if (clickedIndex.isValid())
    {
        m_table->setCurrentCell(clickedIndex.row(), clickedIndex.column());
    }

    QMenu menu(this);
    menu.setStyleSheet(KswordTheme::ContextMenuStyle());
    QAction* copyRowAction = menu.addAction(
        QIcon(QStringLiteral(":/Icon/process_copy_row.svg")),
        kernelText("kernel.object_type.menu.copy_row", QStringLiteral("复制当前行")));
    // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
    ks::ui::SetTableContextActionRole(copyRowAction, ks::ui::TableContextActionRole::CopyRows);
    copyRowAction->setEnabled(m_table->currentRow() >= 0);
    const QAction* selectedAction = menu.exec(m_table->viewport()->mapToGlobal(localPosition));
    if (selectedAction == copyRowAction)
    {
        copyCurrentRow();
    }
}

void KernelObjectTypeMatrixTab::copyCurrentRow() const
{
    if (m_table == nullptr || QApplication::clipboard() == nullptr)
    {
        return;
    }

    const int rowIndex = m_table->currentRow();
    if (rowIndex < 0)
    {
        return;
    }

    QStringList fields;
    for (int columnIndex = 0; columnIndex < m_table->columnCount(); ++columnIndex)
    {
        const QTableWidgetItem* item = m_table->item(rowIndex, columnIndex);
        fields.push_back(item != nullptr ? item->text() : QString());
    }
    QApplication::clipboard()->setText(fields.join('\t'));
}

bool KernelObjectTypeMatrixTab::rowMatchesFilter(const KernelObjectTypeEntry& entry) const
{
    const QString keyword = m_filterEdit != nullptr ? m_filterEdit->text().trimmed() : QString();
    if (keyword.isEmpty())
    {
        return true;
    }

    return QString::number(entry.typeIndex).contains(keyword, Qt::CaseInsensitive)
        || entry.typeNameText.contains(keyword, Qt::CaseInsensitive)
        || entry.r0TypeNameText.contains(keyword, Qt::CaseInsensitive)
        || formatR0Address(entry.r0ObjectTypeAddress).contains(keyword, Qt::CaseInsensitive)
        || objectTypeR0ValidationText(entry).contains(keyword, Qt::CaseInsensitive)
        || strategyForType(entry.typeNameText).contains(keyword, Qt::CaseInsensitive);
}

QString KernelObjectTypeMatrixTab::strategyForType(const QString& typeNameText)
{
    if (typeNameText.compare(QStringLiteral("Directory"), Qt::CaseInsensitive) == 0)
    {
        return kernelText("kernel.object_type.strategy.directory", QStringLiteral("NtQueryDirectoryObject 可递归枚举子对象"));
    }
    if (typeNameText.compare(QStringLiteral("SymbolicLink"), Qt::CaseInsensitive) == 0)
    {
        return kernelText("kernel.object_type.strategy.symbolic_link", QStringLiteral("NtQuerySymbolicLinkObject 可解析目标"));
    }
    if (typeNameText.compare(QStringLiteral("File"), Qt::CaseInsensitive) == 0
        || typeNameText.compare(QStringLiteral("NamedPipe"), Qt::CaseInsensitive) == 0)
    {
        return kernelText("kernel.object_type.strategy.file_pipe", QStringLiteral("文件系统目录枚举，NamedPipe 走 NPFS/NtQueryDirectoryFile"));
    }
    if (typeNameText.contains(QStringLiteral("Port"), Qt::CaseInsensitive))
    {
        return kernelText("kernel.object_type.strategy.port", QStringLiteral("通信端点对象，通常是叶子；可做命名空间聚合"));
    }
    if (typeNameText.compare(QStringLiteral("Device"), Qt::CaseInsensitive) == 0
        || typeNameText.compare(QStringLiteral("Driver"), Qt::CaseInsensitive) == 0)
    {
        return kernelText("kernel.object_type.strategy.device_driver", QStringLiteral("通常是叶子对象；可做专项属性/目录聚合"));
    }
    return kernelText("kernel.object_type.strategy.generic", QStringLiteral("通常不可下钻；按类型查询属性或在专项页聚合"));
}

QString KernelObjectTypeMatrixTab::formatAccessMask(const std::uint32_t accessMask)
{
    return QStringLiteral("0x%1")
        .arg(accessMask, 8, 16, QChar('0'))
        .toUpper();
}

QTableWidgetItem* KernelObjectTypeMatrixTab::readOnlyItem(const QString& text)
{
    auto* item = new QTableWidgetItem(text);
    item->setFlags(item->flags() & ~Qt::ItemIsEditable);
    return item;
}
