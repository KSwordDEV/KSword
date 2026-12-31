#include "KernelDriverStartIoTab.h"
#include "../UI/KernelAddressMenuActions.h"
#include "../UI/TableContextMenu.h"
#include "../UI/PageControlStyle.h"
#include "../UI/ToolbarMetrics.h"

#include "KernelDeviceDriverObjectsWorker.h"
#include "KernelDock.h"
#include "KernelScanProgress.h"
#include "../ArkDriverClient/ArkDriverClient.h"
#include "../UI/DriverUnavailableNotice.h" // 驱动设备打不开时的统一用户说明。
#include "../UI/InlineProgressStrip.h"
#include "../UI/TableInteractionSupport.h"
#include "../UI/VisibleTableWidget.h"
#include "../theme.h"

#include <QAbstractItemView>
#include <QAction>
#include <QApplication>
#include <QClipboard>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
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

#include <thread>
#include <utility>

using ksword::kernel_dock_internal::kernelText;

namespace
{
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

    // kStartIoStageCount：刷新分两个阶段——枚举对象命名空间、逐个读取 DriverStartIo。
    constexpr int kStartIoStageCount = 2;
}

KernelDriverStartIoTab::KernelDriverStartIoTab(QWidget* parent)
    : QWidget(parent)
{
    initializeUi();
}

void KernelDriverStartIoTab::requestInitialRefresh()
{
    if (m_initialRefreshRequested)
    {
        return;
    }

    m_initialRefreshRequested = true;
    refreshAsync();
}

void KernelDriverStartIoTab::initializeUi()
{
    auto* rootLayout = new QVBoxLayout(this);
    rootLayout->setContentsMargins(6, 6, 6, 6);
    rootLayout->setSpacing(5);

    auto* toolbar = new QHBoxLayout();
    m_refreshButton = new QPushButton(
        kernelText("kernel.start_io.refresh", QStringLiteral("刷新 StartIo")),
        this);
    // 逐页引导目标：DriverStartIo 刷新按钮。
    m_refreshButton->setProperty("ks_tour_target", QStringLiteral("ks_kernel_start_io_refresh"));
    m_refreshButton->setStyleSheet(buttonStyle());
    m_filterEdit = new QLineEdit(this);
    ks::ui::StyleSearchField(m_filterEdit);
    m_filterEdit->setClearButtonEnabled(true);
    m_filterEdit->setPlaceholderText(kernelText(
        "kernel.start_io.filter.placeholder",
        QStringLiteral("筛选驱动、模块或地址...")));
    m_filterEdit->setMinimumWidth(280);
    m_clearFilterButton = new QPushButton(
        kernelText("kernel.start_io.filter.clear", QStringLiteral("清除筛选")),
        this);
    m_clearFilterButton->setStyleSheet(buttonStyle());
    m_statusLabel = new QLabel(
        kernelText("kernel.start_io.loading", QStringLiteral("等待查询 DriverObject->DriverStartIo。")),
        this);
    m_statusLabel->setStyleSheet(QStringLiteral("color:%1;font-weight:600;").arg(KswordTheme::TextSecondaryHex()));
    toolbar->addWidget(m_refreshButton);
    toolbar->addWidget(m_filterEdit);
    toolbar->addWidget(m_clearFilterButton);
    toolbar->addWidget(m_statusLabel, 1);
    ks::ui::NormalizeToolbarRow(toolbar);
    rootLayout->addLayout(toolbar);

    // 查询进度行：紧贴工具栏下方，默认隐藏不占位；逐个 DriverObject 查询时显示 已完成/总数。
    m_progressStrip = new ks::ui::InlineProgressStrip(this);
    rootLayout->addWidget(m_progressStrip);

    m_table = new ks::ui::VisibleTableWidget(this);
    // StartIo 入口的地址及模块变化需要完整现场对比。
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
    m_table->setColumnCount(8);
    m_table->setHorizontalHeaderLabels({
        kernelText("kernel.start_io.header.driver", QStringLiteral("DriverObject")),
        kernelText("kernel.start_io.header.object_address", QStringLiteral("对象地址")),
        kernelText("kernel.start_io.header.state", QStringLiteral("状态")),
        kernelText("kernel.start_io.header.address", QStringLiteral("StartIo 地址")),
        kernelText("kernel.start_io.header.module_base", QStringLiteral("模块基址")),
        kernelText("kernel.start_io.header.module", QStringLiteral("归属模块")),
        kernelText("kernel.start_io.header.image_path", QStringLiteral("镜像路径")),
        QStringLiteral("NTSTATUS")});
    rootLayout->addWidget(m_table, 1);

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
    // 本表原来没有双击行为：双击一行只读打开该行 StartIo 地址的反汇编，空值行不响应。
    connect(m_table, &QTableWidget::cellDoubleClicked, this, [this](const int row, const int) {
        openDisassemblyForRow(row);
    });
}

void KernelDriverStartIoTab::refreshAsync()
{
    if (m_refreshRunning)
    {
        return;
    }
    m_refreshRunning = true;
    m_refreshButton->setEnabled(false);
    m_statusLabel->setText(kernelText(
        "kernel.start_io.refreshing",
        QStringLiteral("正在枚举 DriverObject 并读取 DriverStartIo...")));

    // 查询进度：第 1 阶段枚举命名空间（总量未知），第 2 阶段逐个 DriverObject 串行查询（已完成/总数）。
    const std::uint64_t progressGeneration = ksword::kernel_progress::beginStripRun(
        m_progressStrip,
        QStringLiteral("正在枚举对象命名空间"),
        0);
    ksword::kernel_progress::ThrottledProgressRelay progressRelay(
        m_progressStrip,
        progressGeneration,
        kStartIoStageCount);

    QPointer<KernelDriverStartIoTab> safeThis(this);
    std::thread([safeThis, progressRelay, progressGeneration]() mutable {
        Snapshot snapshot;
        std::vector<KernelDeviceDriverObjectEntry> objectRows;
        QString workerError;
        progressRelay.report(0, 0, QStringLiteral("正在枚举对象命名空间"), 0);
        const bool workerOk = runKernelDeviceDriverObjectsSnapshotTask(objectRows, workerError);
        if (!workerOk)
        {
            snapshot.errorText = workerError;
        }

        ksword::ark::DriverClient client;
        if (workerOk)
        {
            // driverPaths：去重后的 DriverObject 路径，顺序与原逐行筛选一致；数量即进度总量。
            const QStringList driverPaths = ksword::kernel_progress::collectUniqueDriverObjectPaths(objectRows);
            const qint64 driverTotal = static_cast<qint64>(driverPaths.size());
            auto moduleSnapshot = client.captureDriverObjectModules();
            for (unsigned attempt = 0; attempt < 2; ++attempt)
            {
                // 第二轮只在模块列表于批量查询期间变化时发生，阶段文字说明计数为何从头开始。
                const QString stageSource = attempt == 0
                    ? QStringLiteral("正在读取 DriverStartIo")
                    : QStringLiteral("模块列表已变化，正在重新读取");
                for (qsizetype driverIndex = 0; driverIndex < driverPaths.size(); ++driverIndex)
                {
                    // 每个 DriverObject 查询前报告已完成数量；节流器负责合并高频更新。
                    progressRelay.report(static_cast<qint64>(driverIndex), driverTotal, stageSource, 1);
                    const QString& driverPath = driverPaths.at(driverIndex);

                    StartIoRow row;
                    row.driverName = driverPath;
                    // 本页只用 startIo 与 imagePath：保留默认 StartIo 读取，
                    // imagePath 只需要 INCLUDE_NAMES。不要用默认的 INCLUDE_ALL，
                    // 那会让 R0 对每个驱动走完整设备链并逐设备 ObQueryNameString，
                    // 结果全被本页丢弃。
                    const ksword::ark::DriverObjectQueryResult query =
                        client.queryDriverObject(
                            driverPath.toStdWString(),
                            KSWORD_ARK_DRIVER_OBJECT_QUERY_FLAG_INCLUDE_NAMES,
                            0UL,
                            0UL,
                            &moduleSnapshot);
                    row.lastStatus = static_cast<std::int32_t>(query.lastStatus);
                    if (!query.io.ok)
                    {
                        ++snapshot.queryFailureCount;
                        // driverIssueText：打不开驱动设备时的统一用户说明；空串时沿用原有诊断串。
                        const QString driverIssueText = ks::ui::DriverAccessIssueText(query.io);
                        row.queryError = !driverIssueText.isEmpty()
                            ? driverIssueText
                            : query.io.message.empty()
                            ? QStringLiteral("DriverObject 查询失败")
                            : QString::fromStdString(query.io.message);
                        snapshot.rows.push_back(std::move(row));
                        continue;
                    }

                    row.driverObjectAddress = query.driverObjectAddress;
                    row.imagePath = QString::fromStdWString(query.imagePath);
                    row.state = query.startIo.state;
                    row.startIoAddress = query.startIo.address;
                    row.moduleBase = query.startIo.moduleBase;
                    row.moduleName = QString::fromStdWString(query.startIo.moduleName);
                    row.flags = query.startIo.flags;
                    switch (row.state)
                    {
                    case KSWORD_ARK_DRIVER_START_IO_STATE_PRESENT:
                        ++snapshot.presentCount;
                        break;
                    case KSWORD_ARK_DRIVER_START_IO_STATE_NULL:
                        ++snapshot.nullCount;
                        break;
                    case KSWORD_ARK_DRIVER_START_IO_STATE_READ_FAILED:
                        ++snapshot.readFailedCount;
                        break;
                    default:
                        ++snapshot.notQueriedCount;
                        break;
                    }
                    snapshot.rows.push_back(std::move(row));
                }
                // 本轮全部 DriverObject 已查询完毕：立即投递满格计数。
                progressRelay.report(driverTotal, driverTotal, stageSource, 1);
                // One after-batch validation prevents changed/redacted module data from
                // labeling mixed generations. Retry once through the original R0 path.
                if (moduleSnapshot.systemInformation.empty()
                    || client.captureDriverObjectModules().systemInformation == moduleSnapshot.systemInformation) break;
                moduleSnapshot.systemInformation.clear();
                Snapshot retry;
                retry.errorText = snapshot.errorText;
                snapshot = std::move(retry);
            }
        }

        if (safeThis == nullptr)
        {
            return;
        }
        QMetaObject::invokeMethod(safeThis, [safeThis, progressGeneration, snapshot = std::move(snapshot)]() mutable {
            if (safeThis != nullptr)
            {
                // 查询结果（含失败）已回到 UI 线程：先结束本轮进度行，再提交表格。
                ksword::kernel_progress::finishStripRun(safeThis->m_progressStrip, progressGeneration);
                safeThis->applySnapshot(std::move(snapshot));
            }
        }, Qt::QueuedConnection);
    }).detach();
}

void KernelDriverStartIoTab::applySnapshot(Snapshot snapshot)
{
    const QPointer<KernelDriverStartIoTab> safeThis(this);
    if (ks::ui::DeferTableUiCommitIfContextMenuOpen(
        this,
        QStringLiteral("kernel-driver-start-io-snapshot"),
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
    m_rows = std::move(snapshot.rows);
    m_presentCount = snapshot.presentCount;
    m_nullCount = snapshot.nullCount;
    m_readFailedCount = snapshot.readFailedCount;
    m_queryFailureCount = snapshot.queryFailureCount;
    m_notQueriedCount = snapshot.notQueriedCount;
    m_errorText = std::move(snapshot.errorText);
    populateTable();
}

QString KernelDriverStartIoTab::hex64(const std::uint64_t value)
{
    return QStringLiteral("0x%1").arg(value, 16, 16, QLatin1Char('0'));
}

QString KernelDriverStartIoTab::hex32(const std::uint32_t value)
{
    return QStringLiteral("0x%1").arg(value, 8, 16, QLatin1Char('0'));
}

QString KernelDriverStartIoTab::stateText(const StartIoRow& row) const
{
    if (!row.queryError.isEmpty())
    {
        return kernelText("kernel.start_io.state.query_failed", QStringLiteral("查询失败：%1")).arg(row.queryError);
    }
    switch (row.state)
    {
    case KSWORD_ARK_DRIVER_START_IO_STATE_PRESENT:
        return (row.flags & KSWORD_ARK_DRIVER_DISPATCH_FLAG_OWN_IMAGE) != 0U
            ? kernelText("kernel.start_io.state.own_image", QStringLiteral("非空 · 本驱动镜像"))
            : ((row.flags & KSWORD_ARK_DRIVER_DISPATCH_FLAG_MODULE_RESOLVED) != 0U
                ? kernelText("kernel.start_io.state.external_module", QStringLiteral("非空 · 外部模块"))
                : kernelText("kernel.start_io.state.unresolved", QStringLiteral("非空 · 模块未解析")));
    case KSWORD_ARK_DRIVER_START_IO_STATE_NULL:
        return kernelText("kernel.start_io.state.null", QStringLiteral("空值"));
    case KSWORD_ARK_DRIVER_START_IO_STATE_READ_FAILED:
        return kernelText("kernel.start_io.state.read_failed", QStringLiteral("读取失败"));
    default:
        return kernelText("kernel.start_io.state.not_queried", QStringLiteral("未查询（驱动协议较旧）"));
    }
}

void KernelDriverStartIoTab::populateTable()
{
    m_table->setRowCount(0);
    // sourceIndex：当前行在 m_rows 中的下标；写进第 0 列 UserRole，表头排序后仍能找回原记录。
    for (std::size_t sourceIndex = 0; sourceIndex < m_rows.size(); ++sourceIndex)
    {
        const StartIoRow& row = m_rows[sourceIndex];
        // 空值与读取失败都没有地址可展示，统一渲染成 "-"；
        // 两者的区别只由状态列承担，绝不用 0 地址冒充空值。
        const bool hasAddress = row.queryError.isEmpty() &&
            row.state == KSWORD_ARK_DRIVER_START_IO_STATE_PRESENT;
        const int tableRow = m_table->rowCount();
        m_table->insertRow(tableRow);
        // driverItem：第 0 列驱动名，同时携带数据下标，供右键菜单与双击核对。
        QTableWidgetItem* driverItem = readOnlyItem(row.driverName);
        driverItem->setData(Qt::UserRole, static_cast<qulonglong>(sourceIndex));
        m_table->setItem(tableRow, 0, driverItem);
        m_table->setItem(tableRow, 1, readOnlyItem(hex64(row.driverObjectAddress)));
        m_table->setItem(tableRow, 2, readOnlyItem(stateText(row)));
        m_table->setItem(tableRow, 3, readOnlyItem(hasAddress ? hex64(row.startIoAddress) : QStringLiteral("-")));
        m_table->setItem(tableRow, 4, readOnlyItem(hasAddress ? hex64(row.moduleBase) : QStringLiteral("-")));
        m_table->setItem(tableRow, 5, readOnlyItem(row.moduleName.isEmpty() ? QStringLiteral("-") : row.moduleName));
        m_table->setItem(tableRow, 6, readOnlyItem(row.imagePath.isEmpty() ? QStringLiteral("-") : row.imagePath));
        m_table->setItem(tableRow, 7, readOnlyItem(hex32(static_cast<std::uint32_t>(row.lastStatus))));
    }
    m_table->resizeColumnsToContents();
    applyFilter();

    const QString summary = kernelText(
        "kernel.start_io.summary",
        QStringLiteral("驱动 %1 个：非空 %2，空值 %3，读取失败 %4，查询失败 %5，未查询 %6。"))
        .arg(static_cast<qulonglong>(m_rows.size()))
        .arg(m_presentCount)
        .arg(m_nullCount)
        .arg(m_readFailedCount)
        .arg(m_queryFailureCount)
        .arg(m_notQueriedCount);
    m_statusLabel->setText(m_errorText.isEmpty() ? summary : summary + QStringLiteral(" ") + m_errorText);
}

void KernelDriverStartIoTab::applyFilter()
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
            m_table->setRowHidden(row, !matched);
        }
    }
    if (m_clearFilterButton != nullptr)
    {
        m_clearFilterButton->setEnabled(hasFilter);
    }
}

QString KernelDriverStartIoTab::tableRowText(QTableWidget* table, const int row, const bool includeHeader)
{
    if (table == nullptr || row < 0 || row >= table->rowCount())
    {
        return {};
    }
    QStringList values;
    if (includeHeader)
    {
        for (int column = 0; column < table->columnCount(); ++column)
        {
            values << table->horizontalHeaderItem(column)->text();
        }
    }
    QStringList rowValues;
    for (int column = 0; column < table->columnCount(); ++column)
    {
        rowValues << (table->item(row, column) == nullptr ? QString() : table->item(row, column)->text());
    }
    values << rowValues.join(QLatin1Char('\t'));
    return values.join(QLatin1Char('\n'));
}

void KernelDriverStartIoTab::showCopyMenu(const QPoint& position)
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
    QAction* copyRow = menu.addAction(kernelText("kernel.start_io.copy_row", QStringLiteral("复制当前行")));
    // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
    ks::ui::SetTableContextActionRole(copyRow, ks::ui::TableContextActionRole::CopyRows);
    QAction* copyAll = menu.addAction(kernelText("kernel.start_io.copy_all", QStringLiteral("复制全部行")));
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
        QStringList lines;
        for (int rowIndex = 0; rowIndex < m_table->rowCount(); ++rowIndex)
        {
            lines << tableRowText(m_table, rowIndex, rowIndex == 0);
        }
        QApplication::clipboard()->setText(lines.join(QLatin1Char('\n')));
    }
}

// buildJumpTarget：冻结一行的跳转目标。
// 第 0 列 UserRole 保存 m_rows 下标；表头排序会打乱行号，所以按下标取记录后，
// 再用“DriverObject”“StartIo 地址”两列的显示文字核对仍是同一条，对不上就返回空目标。
ks::ui::KernelAddressJumpTarget KernelDriverStartIoTab::buildJumpTarget(const int tableRow) const
{
    // target：返回值；默认 address=0、模块为空，菜单两项都会禁用并给出原因。
    ks::ui::KernelAddressJumpTarget target;
    if (m_table == nullptr || tableRow < 0 || tableRow >= m_table->rowCount())
    {
        return target;
    }

    // driverItem：保存数据下标的第 0 列；addressItem：StartIo 地址列，用于一致性核对。
    const QTableWidgetItem* driverItem = m_table->item(tableRow, 0);
    const QTableWidgetItem* addressItem = m_table->item(tableRow, 3);
    if (driverItem == nullptr || addressItem == nullptr)
    {
        return target;
    }

    // indexValid：UserRole 是否存有下标；sourceIndex：该行在 m_rows 中的下标。
    bool indexValid = false;
    const qulonglong sourceIndex = driverItem->data(Qt::UserRole).toULongLong(&indexValid);
    if (!indexValid || sourceIndex >= static_cast<qulonglong>(m_rows.size()))
    {
        return target;
    }
    const StartIoRow& row = m_rows[static_cast<std::size_t>(sourceIndex)];

    // 按 populateTable 的同一规则得到期望显示文字：只有“非空”状态才有地址，其余为 "-"。
    const bool hasAddress = row.queryError.isEmpty() &&
        row.state == KSWORD_ARK_DRIVER_START_IO_STATE_PRESENT;
    // expectedAddressText：这条记录在 StartIo 地址列应显示的文字。
    const QString expectedAddressText = hasAddress ? hex64(row.startIoAddress) : QStringLiteral("-");
    if (driverItem->text() != row.driverName || addressItem->text() != expectedAddressText)
    {
        return target;
    }

    // 核对通过：地址取 StartIo 例程，模块取该地址的归属模块（未解析时为空，定位项会禁用）。
    target.address = hasAddress ? row.startIoAddress : 0U;
    target.moduleText = row.moduleName;
    // descriptionParts：类别 / 驱动对象 / 列名，空段不拼入。
    QStringList descriptionParts;
    descriptionParts << QStringLiteral("DriverStartIo");
    if (!row.driverName.isEmpty())
    {
        descriptionParts << row.driverName;
    }
    descriptionParts << kernelText("kernel.start_io.header.address", QStringLiteral("StartIo 地址"));
    target.description = descriptionParts.join(QStringLiteral(" / "));
    return target;
}

// openDisassemblyForRow：双击结果行时只读打开反汇编。
// 由 cellDoubleClicked 调用；空值、读取失败或核对不通过的行静默忽略，双击没有其它副作用。
void KernelDriverStartIoTab::openDisassemblyForRow(const int tableRow)
{
    // target：被双击行的跳转目标；地址无效时 OpenKernelAddressDisassembly 直接返回 false。
    const ks::ui::KernelAddressJumpTarget target = buildJumpTarget(tableRow);
    ks::ui::OpenKernelAddressDisassembly(this, target);
}
