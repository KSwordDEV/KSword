#include "../UI/StructuredFieldView.h"
#include "../UI/AsyncOperation.h"
#include "../UI/TableContextMenu.h"
#include "../UI/PageControlStyle.h"
#include "../UI/ToolbarMetrics.h"
#include "KernelDock.h"
#include "../UI/TableInteractionSupport.h"
#include "../UI/TableRowFilterSupport.h"

#include <memory>
#include "../UI/VisibleTableWidget.h"

#include "KernelDockSsdtWorker.h"
// KernelServiceAuditUi.h：读取已加载模块范围，用来取得服务表所在映像的加载基址。
#include "KernelServiceAuditUi.h"
#include "KernelScanProgress.h"
#include "../ArkDriverClient/ArkDriverClient.h"
#include "../UI/CodeEditorWidget.h"
#include "../UI/InlineProgressStrip.h"
#include "../UI/InlineProgressStripHost.h"
#include "../UI/DetailLayoutRegistry.h"
/* 统一入口：这一页不需要知道 GPA、EPT 叶或 ruleId。 */
#include "../UI/HvmWatchDialog.h"
// KernelAddressMenuActions.h：右键“反汇编此处”“在驱动页定位模块”与双击反汇编的共享入口。
#include "../UI/KernelAddressMenuActions.h"
#include "../theme.h"

#include <QAbstractItemView>
#include <QAction>
#include <QApplication>
#include <QBrush>
#include <QClipboard>
#include <QHeaderView>
#include <QItemSelectionModel>
#include <QHBoxLayout>
#include <QIcon>
#include <QLabel>
#include <QLineEdit>
#include <QTimer>
#include <QInputDialog>
#include <QMessageBox>
#include <QMetaObject>
#include <QMenu>
#include <QModelIndex>
#include <QPointer>
#include <QPushButton>
#include <QStringList>
#include <QSplitter>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QVBoxLayout>

#include <cstddef>
#include <cstdint>
#include <thread>

using ksword::kernel_dock_internal::kernelText;

namespace
{
    QString blueButtonStyle()
    {
        return KswordTheme::ThemedButtonStyle();
    }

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

    QString headerStyle()
    {
        return QStringLiteral(
            "QHeaderView::section{color:%1;background:%2;border:0;border-bottom:1px solid %3;font-weight:500;padding:4px 8px;}")
            .arg(KswordTheme::TextPrimaryHex())
            .arg(KswordTheme::SurfaceAltHex())
            .arg(KswordTheme::BorderHex());
    }

    QString itemSelectionStyle()
    {
        return QString();
    }

    QString statusLabelStyle(const QString& colorHex)
    {
        return QStringLiteral("color:%1;font-weight:600;").arg(colorHex);
    }

    // ssdtContextMenuStyle：
    // - 输入：无，由全局主题读取菜单背景、文字、边框与选中颜色；
    // - 处理：统一返回非透明 QMenu 样式，避免深色主题/系统主题下右键菜单不可读；
    // - 返回：可直接传给 QMenu::setStyleSheet 的样式文本。
    QString ssdtContextMenuStyle()
    {
        return KswordTheme::ContextMenuStyle();
    }

    QString safeText(const QString& valueText, const QString& fallbackText)
    {
        return valueText.trimmed().isEmpty() ? fallbackText : valueText;
    }

    QString safeText(const QString& valueText)
    {
        return safeText(valueText, kernelText("kernel.ssdt.placeholder.empty", QStringLiteral("<空>")));
    }

    QString emptyText()
    {
        return kernelText("kernel.ssdt.placeholder.empty", QStringLiteral("<空>"));
    }

    QString formatAddressHex(const std::uint64_t addressValue)
    {
        return QStringLiteral("0x%1")
            .arg(addressValue, 16, 16, QChar('0'))
            .toUpper();
    }

    // tableRowAsTsv：
    // - 输入：SSDT 表指针与可视行号；
    // - 处理：按当前表格列顺序读取可见文本，空单元格使用占位符，字段间使用 Tab；
    // - 返回：适合复制到剪贴板/表格软件的 TSV 文本；输入无效时返回空字符串。
    QString tableRowAsTsv(const KernelResultTable* tableWidget, const int rowIndex)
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
            fieldList.push_back(cellItem != nullptr ? safeText(cellItem->text()) : emptyText());
        }
        return fieldList.join('\t');
    }

    enum class SsdtColumn : int
    {
        Index = 0,
        ServiceName,
        ZwAddress,
        ServiceAddress,
        SlotAddress,
        Module,
        DiskComparison,
        Count
    };

    // ssdtProgressKey 作用：返回 SSDT 页进度行的登记名。
    // 调用方式：创建进度行与刷新时按此名在 m_ssdtPage 名下取回；小写下划线，不进入翻译审计。
    QString ssdtProgressKey()
    {
        return QStringLiteral("kernel_ssdt_progress");
    }

    // ssdtJumpTargetForRow：
    // - 作用：在弹出右键菜单或响应双击之前，把 SSDT 表格的一行冻结成
    //   “反汇编此处”“在驱动页定位模块”的跳转目标，点击时不再读表格；
    // - 调用方式：const auto target = ssdtJumpTargetForRow(m_ssdtTable, m_ssdtRows, tableRow);
    // - 入参 tableWidget：SSDT 结果表；rows：当前 SSDT 快照；
    //   tableRow：表格可视行号，-1 表示没有命中任何行；
    // - 返回：地址取“服务例程”列，模块取“模块”列；没有命中行、行被筛选隐藏，
    //   或表格与快照已对不上时 address=0，共享菜单项会自动禁用。
    ks::ui::KernelAddressJumpTarget ssdtJumpTargetForRow(
        const KernelResultTable* tableWidget,
        const KernelSnapshotRows<KernelSsdtEntry>& rows,
        const int tableRow)
    {
        // target：返回给调用方的冻结目标，默认地址为 0（菜单项禁用）。
        ks::ui::KernelAddressJumpTarget target;
        if (tableWidget == nullptr
            || tableRow < 0
            || tableRow >= tableWidget->rowCount()
            || ks::ui::IsTableRowExcludedByFilter(tableWidget, tableRow))
        {
            return target;
        }

        // indexItem：第 0 列保存快照下标；
        // serviceAddressItem / slotAddressItem：两列地址文字，用来核对表格行仍对应同一条快照。
        const QTableWidgetItem* indexItem = tableWidget->item(tableRow, static_cast<int>(SsdtColumn::Index));
        const QTableWidgetItem* serviceAddressItem = tableWidget->item(tableRow, static_cast<int>(SsdtColumn::ServiceAddress));
        const QTableWidgetItem* slotAddressItem = tableWidget->item(tableRow, static_cast<int>(SsdtColumn::SlotAddress));
        if (indexItem == nullptr || serviceAddressItem == nullptr || slotAddressItem == nullptr)
        {
            return target;
        }

        // sourceIndex：该行在 SSDT 快照中的下标。
        const std::size_t sourceIndex = static_cast<std::size_t>(indexItem->data(Qt::UserRole).toULongLong());
        if (sourceIndex >= rows.size())
        {
            return target;
        }

        // 新快照可能已写入缓存而表格仍在后台重建，用两列地址文字核对；对不上时保持 address=0。
        const KernelSsdtEntry& entry = rows[sourceIndex];
        if (serviceAddressItem->text() != formatAddressHex(entry.serviceRoutineAddress)
            || slotAddressItem->text() != formatAddressHex(entry.tableEntryAddress))
        {
            return target;
        }

        // 核对通过：地址取服务例程，模块取该例程所属模块。
        target.address = entry.serviceRoutineAddress;
        target.moduleText = entry.moduleNameText.trimmed();

        // descriptionParts：反汇编窗口的来源说明，按“类别 / 服务名 / 列名”拼接，空段不拼。
        QStringList descriptionParts;
        descriptionParts << QStringLiteral("SSDT");
        if (!entry.serviceNameText.trimmed().isEmpty())
        {
            descriptionParts << entry.serviceNameText.trimmed();
        }
        descriptionParts << kernelText("kernel.ssdt.header.service_address", QStringLiteral("服务例程"));
        target.description = descriptionParts.join(QStringLiteral(" / "));
        return target;
    }

    // ssdtSlotReadyForDiskCompare：
    // - 作用：判断一行是否同时具备内存槽值与磁盘槽值；
    // - 入参 row：一条服务表快照行；
    // - 返回：槽位地址有效、槽宽为 4 字节且两份字节都完整时为 true。
    bool ssdtSlotReadyForDiskCompare(const KernelSsdtEntry& row)
    {
        return row.cleanBaselineAvailable
            && row.tableEntryAddress != 0U
            && row.tableEntrySize == sizeof(std::uint32_t)
            && row.currentTableBytes.size() == row.tableEntrySize
            && row.cleanTableBytes.size() == row.tableEntrySize;
    }

    // ssdtDecodeSlotTarget：
    // - 作用：把内存中的编码槽值换算成服务例程地址；
    // - 入参 tableBase：服务表基址；slotValue：32 位编码槽值；
    // - 返回：服务例程地址。
    std::uint64_t ssdtDecodeSlotTarget(const std::uint64_t tableBase, const std::uint64_t slotValue)
    {
        // encodedValue：高 28 位是相对表基址的有符号偏移，低 4 位是栈参数个数。
        const std::int32_t encodedValue = static_cast<std::int32_t>(static_cast<std::uint32_t>(slotValue));
        // routineOffset：右移去掉参数个数后的偏移。
        const std::int64_t routineOffset = static_cast<std::int64_t>(encodedValue >> 4);
        return tableBase + static_cast<std::uint64_t>(routineOffset);
    }

    // ssdtDiskValueText：
    // - 作用：给磁盘槽值补上保存方式说明，避免与内存编码值直接对照时误读；
    // - 入参 row：快照行；valueText：已格式化的磁盘槽值；
    // - 返回：磁盘保存映像内偏移时附带说明，其余情况原样返回。
    QString ssdtDiskValueText(const KernelSsdtEntry& row, const QString& valueText)
    {
        if (!row.cleanTableValueIsOffset)
        {
            return valueText;
        }
        return ks::i18n::sourceText(QStringLiteral("%1（映像内偏移）")).arg(valueText);
    }

    // refreshSsdtComparisonTexts：
    // - 作用：让状态文本与详情里的“基线状态”“磁盘基线槽值”和最终比对结论保持一致；
    // - 入参 row：已写入最终比对结论的快照行；
    // - 返回：无，直接修改 row。
    void refreshSsdtComparisonTexts(KernelSsdtEntry& row)
    {
        // conclusionText：状态文本最后一段使用的结论。
        QString conclusionText = ks::i18n::sourceText(QStringLiteral("磁盘基线不可用"));
        if (row.cleanBaselineAvailable)
        {
            conclusionText = row.cleanBaselineDiffers
                ? ks::i18n::sourceText(QStringLiteral("磁盘基线差异"))
                : ks::i18n::sourceText(QStringLiteral("磁盘基线一致"));
        }

        // statusText 各段用“ | ”连接，最后一段固定是磁盘比对结论。
        const QString separatorText = QStringLiteral(" | ");
        const qsizetype separatorIndex = row.statusText.lastIndexOf(separatorText);
        if (separatorIndex >= 0)
        {
            row.statusText.truncate(separatorIndex + separatorText.size());
            row.statusText.append(conclusionText);
        }

        // 详情文档由枚举阶段生成，只替换与磁盘比对有关的两项值。
        for (ks::ui::FieldNode& node : row.detailDocument.nodes)
        {
            if (node.name == QStringLiteral("基线状态"))
            {
                node.value = row.cleanBaselineStatus;
            }
            else if (node.name == QStringLiteral("磁盘基线槽值"))
            {
                node.value = ssdtDiskValueText(row, node.value);
            }
        }
    }

    // ssdtRestoreToolTip：返回恢复按钮的默认悬停说明。
    QString ssdtRestoreToolTip()
    {
        return kernelText(
            "kernel.ssdt.toolbar.restore.tooltip",
            QStringLiteral(
                "仅当磁盘映像身份完全匹配且槽值存在差异时，按当前值比较后恢复"));
    }

    // applySsdtRestoreButtonState：
    // - 作用：按当前选中行更新恢复按钮的可用状态与悬停说明；
    // - 入参 button：恢复按钮；entry：当前选中行，没有选中时为空；pageIdle：没有刷新或恢复任务在运行；
    // - 返回：无。
    void applySsdtRestoreButtonState(
        QPushButton* const button,
        const KernelSsdtEntry* const entry,
        const bool pageIdle)
    {
        if (button == nullptr)
        {
            return;
        }
        button->setEnabled(pageIdle && entry != nullptr && ssdtSlotCanRestore(*entry));
        // encodingBlocked：磁盘槽值的编码不能直接写回；比对结论是“一致”的行同样不能恢复，也要说明原因。
        const bool encodingBlocked = entry != nullptr
            && entry->cleanTableValueIsOffset;
        button->setToolTip(encodingBlocked ? ssdtRestoreEncodingToolTip() : ssdtRestoreToolTip());
    }
}

void resolveSsdtDiskComparison(
    std::vector<KernelSsdtEntry>& rows,
    const std::uint64_t imageBase)
{
    // 先判断磁盘槽值的保存方式：与内存相同的编码值，或映像内偏移。
    // readyCount：两份槽值都齐全的行数；directMatchCount / offsetMatchCount：按两种方式解释时吻合的行数。
    std::size_t readyCount = 0U;
    std::size_t directMatchCount = 0U;
    std::size_t offsetMatchCount = 0U;
    for (const KernelSsdtEntry& row : rows)
    {
        if (!ssdtSlotReadyForDiskCompare(row))
        {
            continue;
        }
        ++readyCount;
        if (row.cleanTableBytes == row.currentTableBytes)
        {
            ++directMatchCount;
        }
        if (imageBase != 0U
            && row.cleanTableValue != 0U
            && imageBase + row.cleanTableValue
                == ssdtDecodeSlotTarget(row.serviceTableBase, row.currentTableValue))
        {
            ++offsetMatchCount;
        }
    }

    // 过半槽位吻合才认定保存方式；两种都不过半时整张表按无法比对处理，避免把编码差别报成改动。
    const bool storedAsSlotValue = directMatchCount * 2U > readyCount;
    const bool storedAsOffset = !storedAsSlotValue && offsetMatchCount * 2U > readyCount;

    for (KernelSsdtEntry& row : rows)
    {
        // comparable：本行能否得出“一致”或“不同”的结论。
        const bool comparable = ssdtSlotReadyForDiskCompare(row)
            && (storedAsSlotValue || (storedAsOffset && row.cleanTableValue != 0U));
        if (!comparable)
        {
            // 写明无法比对的原因；磁盘映像读取失败时保留原有的失败说明。
            if (!row.indexResolved)
            {
                row.cleanBaselineStatus = ks::i18n::sourceText(
                    QStringLiteral("服务索引未解析，没有可比对的槽位"));
            }
            else if (row.tableEntryAddress == 0U || row.tableEntrySize == 0U)
            {
                row.cleanBaselineStatus = ks::i18n::sourceText(
                    QStringLiteral("驱动没有读到这一槽位，无法比对"));
            }
            else if (row.cleanBaselineAvailable)
            {
                row.cleanBaselineStatus = imageBase == 0U
                    ? ks::i18n::sourceText(QStringLiteral("没有取得映像加载地址，无法比对"))
                    : ks::i18n::sourceText(QStringLiteral("磁盘槽值的编码无法识别，无法比对"));
            }
            else if (row.cleanBaselineStatus.trimmed().isEmpty())
            {
                row.cleanBaselineStatus = ks::i18n::sourceText(
                    QStringLiteral("没有取得磁盘映像，无法比对"));
            }
            row.cleanBaselineAvailable = false;
            row.cleanBaselineDiffers = false;
        }
        else if (storedAsOffset)
        {
            // diskTargetAddress：磁盘映像中该服务对应的例程地址。
            const std::uint64_t diskTargetAddress = imageBase + row.cleanTableValue;
            row.cleanTableValueIsOffset = true;
            row.cleanBaselineDiffers = diskTargetAddress
                != ssdtDecodeSlotTarget(row.serviceTableBase, row.currentTableValue);
            row.cleanBaselineStatus = row.cleanBaselineDiffers
                ? ks::i18n::sourceText(QStringLiteral("槽位与磁盘映像指向不同的服务例程，磁盘映像指向 %1"))
                    .arg(formatAddressHex(diskTargetAddress))
                : ks::i18n::sourceText(QStringLiteral("槽位与磁盘映像指向同一服务例程"));
        }
        refreshSsdtComparisonTexts(row);
    }
}

SsdtDiskComparisonCounts countSsdtDiskComparison(const std::vector<KernelSsdtEntry>& rows)
{
    // counts：逐行累加的结果。
    SsdtDiskComparisonCounts counts;
    for (const KernelSsdtEntry& row : rows)
    {
        if (!row.cleanBaselineAvailable)
        {
            ++counts.unavailable;
        }
        else if (row.cleanBaselineDiffers)
        {
            ++counts.differing;
        }
    }
    return counts;
}

QString ssdtDiskComparisonText(const KernelSsdtEntry& entry)
{
    if (!entry.cleanBaselineAvailable)
    {
        return kernelText("kernel.ssdt.disk_compare.unavailable", QStringLiteral("无法比对"));
    }
    return entry.cleanBaselineDiffers
        ? kernelText("kernel.ssdt.disk_compare.different", QStringLiteral("不同"))
        : kernelText("kernel.ssdt.disk_compare.same", QStringLiteral("一致"));
}

QColor ssdtDiskComparisonColor(const KernelSsdtEntry& entry)
{
    // colors：表格在后台线程生成单元格时取冻结的主题色。
    const ksword::kernel_dock_internal::ResultColors colors =
        ksword::kernel_dock_internal::ResultColors::current();
    if (!entry.cleanBaselineAvailable)
    {
        return colors.WarningColor();
    }
    return entry.cleanBaselineDiffers ? colors.ErrorColor() : colors.SuccessColor();
}

bool ssdtSlotCanRestore(const KernelSsdtEntry& entry)
{
    return entry.cleanBaselineAvailable
        && entry.cleanBaselineDiffers
        && !entry.cleanTableValueIsOffset
        && entry.tableEntryAddress != 0U;
}

QString ssdtRestoreEncodingToolTip()
{
    return kernelText(
        "kernel.ssdt.restore.encoding_mismatch.tooltip",
        QStringLiteral("磁盘槽值是映像内偏移，与内存编码不同，不能直接写回"));
}

void KernelDock::initializeSsdtTab()
{
    if (m_ssdtPage == nullptr || m_ssdtLayout != nullptr)
    {
        return;
    }

    m_ssdtLayout = new QVBoxLayout(m_ssdtPage);
    m_ssdtLayout->setContentsMargins(4, 4, 4, 4);
    m_ssdtLayout->setSpacing(6);

    m_ssdtToolLayout = new QHBoxLayout();
    m_ssdtToolLayout->setContentsMargins(0, 0, 0, 0);
    m_ssdtToolLayout->setSpacing(6);

    m_refreshSsdtButton = new QPushButton(QIcon(":/Icon/process_refresh.svg"), QString(), m_ssdtPage);
    // 逐页引导目标：SSDT 刷新按钮。
    m_refreshSsdtButton->setProperty("ks_tour_target", QStringLiteral("ks_kernel_ssdt_refresh"));
    m_refreshSsdtButton->setToolTip(kernelText("kernel.ssdt.toolbar.refresh.tooltip", QStringLiteral("刷新 SSDT 遍历结果")));
    m_refreshSsdtButton->setStyleSheet(blueButtonStyle());
    KswordTheme::ApplyCompactIconButtonMetrics(m_refreshSsdtButton);

    m_restoreSsdtButton = new QPushButton(
        QIcon(QStringLiteral(":/Icon/process_terminate.svg")),
        kernelText(
            "kernel.ssdt.toolbar.restore",
            QStringLiteral("恢复选中槽位")),
        m_ssdtPage);
    // 逐页引导目标：SSDT 恢复选中槽位按钮。
    m_restoreSsdtButton->setProperty("ks_tour_target", QStringLiteral("ks_kernel_ssdt_restore"));
    m_restoreSsdtButton->setToolTip(ssdtRestoreToolTip());
    m_restoreSsdtButton->setStyleSheet(blueButtonStyle());
    m_restoreSsdtButton->setEnabled(false);

    m_ssdtFilterEdit = new QLineEdit(m_ssdtPage);
    m_ssdtFilterEdit->setPlaceholderText(kernelText("kernel.ssdt.toolbar.filter.placeholder", QStringLiteral("按索引/服务名/地址/模块/比对结果筛选")));
    m_ssdtFilterEdit->setToolTip(kernelText("kernel.ssdt.toolbar.filter.tooltip", QStringLiteral("输入关键字后实时过滤 SSDT 结果")));
    m_ssdtFilterEdit->setClearButtonEnabled(true);
    ks::ui::StyleSearchField(m_ssdtFilterEdit);

    m_ssdtStatusLabel = new QLabel(kernelText("kernel.ssdt.status.waiting", QStringLiteral("状态：等待刷新")), m_ssdtPage);
    m_ssdtStatusLabel->setStyleSheet(statusLabelStyle(KswordTheme::TextSecondaryHex()));
    // 状态包含四项计数，窄窗口下允许截短，不撑宽页面；完整内容写在悬停提示里。
    m_ssdtStatusLabel->setMinimumWidth(120);

    m_ssdtToolLayout->addWidget(m_refreshSsdtButton, 0);
    m_ssdtToolLayout->addWidget(m_restoreSsdtButton, 0);
    m_ssdtToolLayout->addWidget(m_ssdtFilterEdit, 1);
    m_ssdtToolLayout->addWidget(m_ssdtStatusLabel, 0);
    ks::ui::NormalizeToolbarRow(m_ssdtToolLayout);
    m_ssdtLayout->addLayout(m_ssdtToolLayout);

    // 刷新进度行：紧贴工具栏下方，默认隐藏不占位；读取服务表与比对磁盘基线两个阶段。
    // 单次查询无法中断，因此不提供取消；刷新时按登记名在本页名下取回。
    ks::ui::InstallInlineProgressStrip(m_ssdtPage, ssdtProgressKey(), m_ssdtLayout);

    QSplitter* splitter = new QSplitter(Qt::Vertical, m_ssdtPage);
    m_ssdtLayout->addWidget(splitter, 1);

    m_ssdtTable = new KernelResultTable(splitter);
    m_ssdtTable->preparationFailed = [this] {
        const QPointer<KernelDock> owner(this);
        m_ssdtRefreshRunning.store(false);
        m_refreshSsdtButton->setEnabled(true);
        if (owner) m_ssdtStatusLabel->setText(ks::i18n::sourceText(QStringLiteral("后台任务发生异常。")));
    };
    // 服务槽值及模块归属需要保留完整性现场比较。
    ks::ui::SetTableActionBarMode(m_ssdtTable, ks::ui::TableActionBarMode::Full);
    m_ssdtTable->setColumnCount(static_cast<int>(SsdtColumn::Count));
    m_ssdtTable->setHorizontalHeaderLabels(QStringList{
        kernelText("kernel.ssdt.header.index", QStringLiteral("索引")),
        kernelText("kernel.ssdt.header.service_name", QStringLiteral("服务名")),
        kernelText("kernel.ssdt.header.zw_address", QStringLiteral("Zw导出地址")),
        kernelText("kernel.ssdt.header.service_address", QStringLiteral("服务例程")),
        kernelText("kernel.ssdt.header.slot_address", QStringLiteral("槽位地址")),
        kernelText("kernel.ssdt.header.module", QStringLiteral("模块")),
        kernelText("kernel.ssdt.header.disk_compare", QStringLiteral("与磁盘比对"))
        });
    m_ssdtTable->horizontalHeaderItem(static_cast<int>(SsdtColumn::DiskComparison))->setToolTip(kernelText(
        "kernel.ssdt.header.disk_compare.tooltip",
        QStringLiteral("比较槽位与磁盘映像指向的服务例程，筛选“不同”可只看改动项")));
    m_ssdtTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_ssdtTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_ssdtTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_ssdtTable->setAlternatingRowColors(true);
    m_ssdtTable->setStyleSheet(itemSelectionStyle());
    m_ssdtTable->setCornerButtonEnabled(false);
    m_ssdtTable->setContextMenuPolicy(Qt::CustomContextMenu);
    m_ssdtTable->verticalHeader()->setVisible(false);
    m_ssdtTable->horizontalHeader()->setStyleSheet(headerStyle());
    m_ssdtTable->horizontalHeader()->setResizeContentsPrecision(100);
    m_ssdtTable->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    m_ssdtTable->horizontalHeader()->setSectionResizeMode(static_cast<int>(SsdtColumn::ServiceName), QHeaderView::Stretch);
    m_ssdtTable->setColumnWidth(static_cast<int>(SsdtColumn::Index), 90);
    m_ssdtTable->setColumnWidth(static_cast<int>(SsdtColumn::ZwAddress), 180);
    m_ssdtTable->setColumnWidth(static_cast<int>(SsdtColumn::ServiceAddress), 180);
    m_ssdtTable->setColumnWidth(static_cast<int>(SsdtColumn::SlotAddress), 180);
    m_ssdtTable->setColumnWidth(static_cast<int>(SsdtColumn::Module), 150);
    m_ssdtTable->setColumnWidth(static_cast<int>(SsdtColumn::DiskComparison), 110);

    m_ssdtDetailEditor = new ks::ui::StructuredFieldView(splitter);

    m_ssdtDetailEditor->setDocument(ks::ui::FieldDocument{}.note(kernelText("kernel.ssdt.detail.initial", QStringLiteral("请选择一条 SSDT 记录查看详情。"))));

    splitter->setStretchFactor(0, 3);
    splitter->setStretchFactor(1, 2);

    ks::ui::DetailLayoutRegistry::registerStructuredHost(
        m_ssdtTable, m_ssdtDetailEditor, m_ssdtPage);
    // 自适应详情：条件满足时 SSDT 详情显示在主窗口右侧面板（标题“详情 · SSDT”），否则仍在下方折叠。
    ks::ui::DetailLayoutRegistry::enableAdaptiveSidePanel(
        m_ssdtDetailEditor,
        QStringLiteral("kernel.io.ssdt"),
        QStringLiteral("SSDT"));

    connect(m_refreshSsdtButton, &QPushButton::clicked, this, [this]() {
        refreshSsdtAsync();
    });
    connect(m_restoreSsdtButton, &QPushButton::clicked, this, [this]() {
        restoreSelectedSsdtBaseline();
    });
    auto* ssdtFilterTimer = new QTimer(m_ssdtFilterEdit);
    ssdtFilterTimer->setSingleShot(true);
    ssdtFilterTimer->setInterval(120);
    connect(m_ssdtFilterEdit, &QLineEdit::textChanged, ssdtFilterTimer,
        [ssdtFilterTimer]() { ssdtFilterTimer->start(); });
    connect(ssdtFilterTimer, &QTimer::timeout, this, [this]() { rebuildSsdtTable(); });
    connect(m_ssdtTable->selectionModel(), &QItemSelectionModel::currentChanged, this, [this]() {
        showSsdtDetailByCurrentRow();
        applySsdtRestoreButtonState(
            m_restoreSsdtButton,
            currentSsdtEntry(),
            !m_ssdtRefreshRunning.load()
                && (!m_kernelActionOperations[2] || !m_kernelActionOperations[2]->isBusy()));
    });
    connect(m_ssdtTable, &QTableView::customContextMenuRequested, this, [this](const QPoint& localPosition) {
        if (m_ssdtTable == nullptr)
        {
            return;
        }

        const QModelIndex clickedIndex = m_ssdtTable->indexAt(localPosition);
        if (clickedIndex.isValid())
        {
            m_ssdtTable->setCurrentCell(clickedIndex.row(), clickedIndex.column());
        }

        const int currentRow = m_ssdtTable->currentRow();
        QMenu contextMenu(m_ssdtTable);
        contextMenu.setStyleSheet(ssdtContextMenuStyle());
        // QMenu 默认不显示 QAction 的 tooltip；本菜单部分动作的说明或不可用原因写在 tooltip 里。
        contextMenu.setToolTipsVisible(true);

        QAction* copyRowAction = contextMenu.addAction(
            QIcon(QStringLiteral(":/Icon/process_copy_row.svg")),
            kernelText("kernel.ssdt.menu.copy_row", QStringLiteral("复制当前行")));
        // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
        ks::ui::SetTableContextActionRole(copyRowAction, ks::ui::TableContextActionRole::CopyRows);
        copyRowAction->setEnabled(currentRow >= 0 && !ks::ui::IsTableRowExcludedByFilter(m_ssdtTable, currentRow));

        /*
         * 监视这一项**槽位本身**的写入，不是它指向的服务例程。
         *
         * 改 SSDT 就是改槽位里那个编码值；例程被改是另一回事（那是 inline hook，
         * 该去反汇编页盯）。监视错了对象的后果不是报错，是永远等不到命中。
         */
        const KernelSsdtEntry* const watchEntry = currentSsdtEntry();
        QAction* watchAction = contextMenu.addAction(
            kernelText("kernel.ssdt.menu.hvm_watch",
                       QStringLiteral("HVM 监视：下一次写入这一槽位")));
        watchAction->setEnabled(
            watchEntry != nullptr && watchEntry->tableEntryAddress != 0U);
        watchAction->setToolTip(kernelText(
            "kernel.ssdt.menu.hvm_watch.tip",
            QStringLiteral("装一条首次访问监视，等下一次有人写这一槽位时记下访问者的 RIP、模块与地址空间。命中不阻止写入，也不会让常驻退出。")));

        /*
         * 再给一条：谁改了这张表所在页的**映射**。
         *
         * 与上一条问的不是一件事。上一条盯槽位内容，回答"谁改了这一项"；
         * 这一条盯指向 SSDT 那一页的 PTE，回答"谁把整张表重映射到别处了"——
         * 后者发生时表里一个字节都不用动，上一条永远不会响。
         */
        QAction* watchPteAction = contextMenu.addAction(
            kernelText("kernel.ssdt.menu.hvm_watch_pte",
                       QStringLiteral("HVM 监视：下一次写入这张表所在页的页表项")));
        watchPteAction->setEnabled(
            watchEntry != nullptr && watchEntry->tableEntryAddress != 0U);
        watchPteAction->setToolTip(kernelText(
            "kernel.ssdt.menu.hvm_watch_pte.tip",
            QStringLiteral("盯的不是表内容，而是指向这一页的那一项页表项。整张表被重映射走时表内容不变，只有这一项会被改。")));
        // 地址在弹菜单之前取好：exec 是嵌套事件循环，表可以在这期间被刷新掉。
        const unsigned long long ssdtEntryAddress = watchEntry != nullptr
            ? watchEntry->tableEntryAddress
            : 0ULL;
        const QString ssdtPteLabel = watchEntry != nullptr
            ? kernelText("kernel.ssdt.menu.hvm_watch_pte.label",
                         QStringLiteral("SSDT 槽位 #%1 %2 所在的表页"))
                  .arg(watchEntry->serviceIndex)
                  .arg(watchEntry->serviceNameText)
            : QString();

        // 反汇编与定位模块：弹菜单前从右键命中的那一行冻结目标；
        // 点在空白处时不回退到旧选中行，两项保持禁用。点击后的跳转由共享动作自己完成。
        const ks::ui::KernelAddressJumpTarget ssdtJumpTarget = ssdtJumpTargetForRow(
            m_ssdtTable,
            m_ssdtRows,
            clickedIndex.isValid() ? clickedIndex.row() : -1);
        ks::ui::AppendKernelAddressActions(contextMenu, this, ssdtJumpTarget);

        QAction* selectedAction = contextMenu.exec(m_ssdtTable->viewport()->mapToGlobal(localPosition));
        if (selectedAction == watchPteAction && ssdtEntryAddress != 0ULL)
        {
            ks::ui::openHvmWatchOnPte(this, ssdtEntryAddress, ssdtPteLabel);
            return;
        }
        if (selectedAction == watchAction && watchEntry != nullptr)
        {
            ks::ui::HvmWatchRequest request;
            request.virtualAddress = true;
            request.address = watchEntry->tableEntryAddress;
            // 槽宽由驱动回报（x64 上是 4 字节的编码偏移），不要写死。
            request.length = watchEntry->tableEntrySize != 0U
                ? watchEntry->tableEntrySize
                : sizeof(std::uint32_t);
            request.access = KSWORD_ARK_HVM_EPT_ACCESS_WRITE;
            request.label = kernelText(
                "kernel.ssdt.menu.hvm_watch.label",
                QStringLiteral("SSDT 槽位 #%1 %2"))
                .arg(watchEntry->serviceIndex)
                .arg(watchEntry->serviceNameText);
            ks::ui::openHvmWatch(this, request);
            return;
        }
        if (selectedAction != copyRowAction || currentRow < 0
            || ks::ui::IsTableRowExcludedByFilter(m_ssdtTable, currentRow))
        {
            return;
        }

        const QString rowText = tableRowAsTsv(m_ssdtTable, currentRow);
        QClipboard* clipboard = QApplication::clipboard();
        if (clipboard != nullptr && !rowText.isEmpty())
        {
            clipboard->setText(rowText);
        }
    });

    // 双击行：只读打开该行服务例程的反汇编。本表原先双击没有任何作用；
    // 地址按双击当时的行冻结，行与快照对不上时什么都不做。
    connect(m_ssdtTable, &QTableView::doubleClicked, this, [this](const QModelIndex& index) {
        if (m_ssdtTable == nullptr || !index.isValid())
        {
            return;
        }
        ks::ui::OpenKernelAddressDisassembly(this, ssdtJumpTargetForRow(m_ssdtTable, m_ssdtRows, index.row()));
    });
}

void KernelDock::refreshSsdtAsync()
{
    if (m_ssdtRefreshRunning.exchange(true))
    {
        kLogEvent skipEvent;
        dbg << skipEvent << "[KernelDock] SSDT 刷新被忽略：已有任务运行。" << eol;
        return;
    }

    m_refreshSsdtButton->setEnabled(false);
    m_ssdtStatusLabel->setText(kernelText("kernel.ssdt.status.refreshing", QStringLiteral("状态：刷新中...")));
    m_ssdtStatusLabel->setStyleSheet(statusLabelStyle(KswordTheme::PrimaryBlueHex));
    // 清除上一轮汇总的悬停提示，刷新失败时不留下旧计数。
    m_ssdtStatusLabel->setToolTip(QString());

    // 页内进度：读取服务表 → 比对磁盘基线，两阶段都是单次调用，按阶段比例显示。
    // ssdtProgressStrip：本页登记的进度行；页面尚未构建时为空，后续调用全部安全忽略。
    ks::ui::InlineProgressStrip* const ssdtProgressStrip =
        ks::ui::FindInlineProgressStrip(m_ssdtPage, ssdtProgressKey());
    // ssdtProgressGeneration：本轮代次，结果回到 UI 线程时只结束属于本轮的进度行。
    const std::uint64_t ssdtProgressGeneration = ksword::kernel_progress::beginStripRun(
        ssdtProgressStrip,
        QStringLiteral("正在读取服务表"),
        0);
    // ssdtProgressRelay：工作线程侧节流投递器，按值移入工作线程。
    ksword::kernel_progress::ThrottledProgressRelay ssdtProgressRelay(
        ssdtProgressStrip,
        ssdtProgressGeneration,
        kSsdtSnapshotStageCount);

    QPointer<KernelDock> guardThis(this);
    std::thread([guardThis, ssdtProgressRelay, ssdtProgressGeneration]() mutable {
        std::vector<KernelSsdtEntry> resultRows;
        QString errorText;
        const bool success = runSsdtSnapshotTask(resultRows, errorText, &ssdtProgressRelay);
        if (success)
        {
            // 磁盘上的服务表可能保存映像内偏移，取得映像加载基址后才能换算出每行的比对结论。
            // tableBase：服务表基址，各行相同；tableModule：包含服务表的已加载映像，查不到时为空。
            const std::uint64_t tableBase = resultRows.empty() ? 0ULL : resultRows.front().serviceTableBase;
            const ks::kernel::audit::ModuleSnapshot loadedModules = ks::kernel::audit::QueryModules();
            const ks::kernel::audit::ModuleRange* const tableModule = loadedModules.available
                ? ks::kernel::audit::UniqueOwner(loadedModules, tableBase)
                : nullptr;
            resolveSsdtDiskComparison(resultRows, tableModule != nullptr ? tableModule->base : 0ULL);
        }

        // 回到 UI 线程：以应用对象为投递目标，工作线程不读取页面指针。
        QMetaObject::invokeMethod(QCoreApplication::instance(), [guardThis, success, errorText, ssdtProgressGeneration, resultRows = std::move(resultRows)]() mutable {
            // 结果（成功或失败）已回到 UI 线程：结束本轮进度行，后续只剩表格提交。
            if (guardThis != nullptr)
            {
                ksword::kernel_progress::finishStripRun(
                    ks::ui::FindInlineProgressStrip(guardThis->m_ssdtPage, ssdtProgressKey()),
                    ssdtProgressGeneration);
            }
            const auto deferredRows =
                std::make_shared<std::vector<KernelSsdtEntry>>(std::move(resultRows));
            auto commitResult = [guardThis, success, errorText, deferredRows]() mutable
            {
            std::vector<KernelSsdtEntry>& resultRows = *deferredRows;
            if (guardThis == nullptr)
            {
                return;
            }

            if (!success)
            {
                guardThis->m_ssdtRefreshRunning.store(false);
                guardThis->m_refreshSsdtButton->setEnabled(true);
                guardThis->m_ssdtStatusLabel->setText(kernelText("kernel.ssdt.status.failed", QStringLiteral("状态：刷新失败")));
                guardThis->m_ssdtStatusLabel->setStyleSheet(statusLabelStyle(KswordTheme::ErrorHex()));
                guardThis->m_ssdtDetailEditor->setDocument(ks::ui::FieldDocument{}.note(errorText));
                return;
            }

            guardThis->m_ssdtRows = std::move(resultRows);
            guardThis->rebuildSsdtTable(true, [=]() {
                if (!guardThis) return;
                guardThis->m_ssdtRefreshRunning.store(false);
                guardThis->m_refreshSsdtButton->setEnabled(true);


                std::size_t unresolvedCount = 0U;
                for (const KernelSsdtEntry& entry : guardThis->m_ssdtRows)
                {
                    if (!entry.indexResolved)
                    {
                        ++unresolvedCount;
                    }
                }

                // comparison：与磁盘不同、无法比对的行数；无法比对的行单独计数，不算作一致。
                const SsdtDiskComparisonCounts comparison = countSsdtDiskComparison(guardThis->m_ssdtRows);
                // summaryText：状态栏汇总，同时写入悬停提示，窄窗口截短后仍可查看完整计数。
                const QString summaryText =
                    kernelText("kernel.ssdt.status.summary", QStringLiteral("状态：已刷新 %1 项，未解析索引 %2 项，与磁盘不同 %3 项，无法比对 %4 项"))
                    .arg(guardThis->m_ssdtRows.size())
                    .arg(unresolvedCount)
                    .arg(comparison.differing)
                    .arg(comparison.unavailable);
                guardThis->m_ssdtStatusLabel->setText(summaryText);
                guardThis->m_ssdtStatusLabel->setToolTip(summaryText);
                // allMatched：索引全部解析且每一行都与磁盘一致，此时才使用成功色。
                const bool allMatched = unresolvedCount == 0U
                    && comparison.differing == 0U
                    && comparison.unavailable == 0U;
                guardThis->m_ssdtStatusLabel->setStyleSheet(
                    statusLabelStyle(allMatched ? KswordTheme::SuccessHex() : KswordTheme::WarningHex()));

                const int firstVisibleRow = guardThis->firstKernelResultRow(guardThis->m_ssdtTable);
                if (firstVisibleRow >= 0)
                {
                    guardThis->m_ssdtTable->setCurrentCell(firstVisibleRow, 0);
                }
                else
                {
                    guardThis->m_ssdtDetailEditor->setDocument(ks::ui::FieldDocument{}.note(kernelText("kernel.ssdt.empty", QStringLiteral("当前环境未返回可见 SSDT 条目。"))));
                }
            });
            };

            if (guardThis == nullptr)
            {
                return;
            }
            if (ks::ui::DeferTableUiCommitIfContextMenuOpen(
                guardThis.data(),
                QStringLiteral("kernel-ssdt-snapshot-apply"),
                { guardThis->m_ssdtTable },
                commitResult))
            {
                return;
            }
            commitResult();
        }, Qt::QueuedConnection);
    }).detach();
}

void KernelDock::rebuildSsdtTable(const bool sourceChanged, std::function<void()> onReady)
{
    if (m_ssdtTable == nullptr)
    {
        return;
    }


    const auto searchFields = [](const KernelSsdtEntry& entry) {
        return QStringList{entry.indexResolved ? QString::number(entry.serviceIndex) : kernelText("kernel.ssdt.placeholder.unknown", QStringLiteral("<未知>")), entry.serviceNameText, formatAddressHex(entry.zwRoutineAddress), formatAddressHex(entry.serviceRoutineAddress), formatAddressHex(entry.tableEntryAddress), entry.moduleNameText, ssdtDiskComparisonText(entry)};
    };
    const QString language = ks::i18n::LanguageManager::instance().currentLanguageId();
    if (!sourceChanged && m_ssdtTable->property(KernelSearchLanguageProperty).toString() == language)
    {
        applyKernelResultFilterAsync(m_ssdtTable, m_ssdtFilterEdit);
        return;
    }

    ks::ui::DetailLayoutRegistry::prepareDataRebuild(m_ssdtDetailEditor);
    publishKernelResultRows(m_ssdtTable, m_ssdtRows.size(),
        [rows = m_ssdtRows, searchFields](KernelResultValues& values, const std::size_t sourceIndex) {
            const KernelSsdtEntry& entry = rows[sourceIndex];
            const QString indexText = entry.indexResolved
                ? QString::number(entry.serviceIndex)
                : kernelText("kernel.ssdt.placeholder.unknown", QStringLiteral("<未知>"));
            const QString zwAddressText = formatAddressHex(entry.zwRoutineAddress);
            const QString serviceAddressText = formatAddressHex(entry.serviceRoutineAddress);
            const QString slotAddressText =
                formatAddressHex(entry.tableEntryAddress);

            const int rowIndex = static_cast<int>(sourceIndex);

            auto* indexItem = new QTableWidgetItem(indexText);
            indexItem->setData(Qt::UserRole, static_cast<qulonglong>(sourceIndex));
            indexItem->setData(KernelSearchFieldsRole, searchFields(entry));
            auto* serviceNameItem = new QTableWidgetItem(safeText(entry.serviceNameText));
            auto* zwAddressItem = new QTableWidgetItem(zwAddressText);
            auto* serviceAddressItem = new QTableWidgetItem(serviceAddressText);
            auto* slotAddressItem = new QTableWidgetItem(slotAddressText);
            auto* moduleItem = new QTableWidgetItem(safeText(entry.moduleNameText));
            // comparisonItem：与磁盘比对结论，悬停显示依据或无法比对的原因。
            auto* comparisonItem = new QTableWidgetItem(ssdtDiskComparisonText(entry));
            comparisonItem->setForeground(QBrush(ssdtDiskComparisonColor(entry)));
            comparisonItem->setToolTip(
                ksword::kernel_dock_internal::resultTexts->displayText(entry.cleanBaselineStatus));

            indexItem->setFlags(indexItem->flags() & ~Qt::ItemIsEditable);
            serviceNameItem->setFlags(serviceNameItem->flags() & ~Qt::ItemIsEditable);
            zwAddressItem->setFlags(zwAddressItem->flags() & ~Qt::ItemIsEditable);
            serviceAddressItem->setFlags(serviceAddressItem->flags() & ~Qt::ItemIsEditable);
            slotAddressItem->setFlags(slotAddressItem->flags() & ~Qt::ItemIsEditable);
            moduleItem->setFlags(moduleItem->flags() & ~Qt::ItemIsEditable);
            comparisonItem->setFlags(comparisonItem->flags() & ~Qt::ItemIsEditable);

            values.setItem(rowIndex, static_cast<int>(SsdtColumn::Index), indexItem);
            values.setItem(rowIndex, static_cast<int>(SsdtColumn::ServiceName), serviceNameItem);
            values.setItem(rowIndex, static_cast<int>(SsdtColumn::ZwAddress), zwAddressItem);
            values.setItem(rowIndex, static_cast<int>(SsdtColumn::ServiceAddress), serviceAddressItem);
            values.setItem(rowIndex, static_cast<int>(SsdtColumn::SlotAddress), slotAddressItem);
            values.setItem(rowIndex, static_cast<int>(SsdtColumn::Module), moduleItem);
            values.setItem(rowIndex, static_cast<int>(SsdtColumn::DiskComparison), comparisonItem);
        }, []() {}, std::move(onReady), sourceChanged, m_ssdtFilterEdit);
}

void KernelDock::restoreSelectedSsdtBaseline()
{
    if (m_ssdtRefreshRunning.load()
        || (m_kernelActionOperations[2] && m_kernelActionOperations[2]->isBusy())) return;
    const KernelSsdtEntry* selected = currentSsdtEntry();
    if (selected == nullptr
        || !ssdtSlotCanRestore(*selected)
        || selected->tableEntrySize == 0U
        || selected->currentTableBytes.size() != selected->tableEntrySize
        || selected->cleanTableBytes.size() != selected->tableEntrySize)
    {
        QMessageBox::information(
            this,
            kernelText(
                "kernel.ssdt.restore.title",
                QStringLiteral("SSDT 槽位恢复")),
            kernelText(
                "kernel.ssdt.restore.unavailable",
                QStringLiteral(
                    "当前行没有通过映像身份校验的差异基线，不能恢复。")));
        return;
    }

    const KernelSsdtEntry snapshot = *selected;
    auto& slot = m_kernelActionOperations[2];
    if (!slot)
    {
        slot = new ks::ui::AsyncOperation(this);
        slot->setStateChangedCallback([this, operation = slot]()
        {
            const bool busy = operation && operation->isBusy();
            const bool scanning = m_ssdtRefreshRunning.load();
            m_refreshSsdtButton->setEnabled(!busy && !scanning);
            applySsdtRestoreButtonState(m_restoreSsdtButton, currentSsdtEntry(), !busy && !scanning);
        });
    }
    const QPointer<ks::ui::AsyncOperation> operation = slot;
    using Result = ksword::ark::KernelInlinePatchResult;
    const auto reportPreflightFailure = [this](const Result& preflight)
    {
        QMessageBox::critical(
            this,
            kernelText(
                "kernel.ssdt.restore.title",
                QStringLiteral("SSDT 槽位恢复")),
            kernelText(
                "kernel.ssdt.restore.preflight_failed",
                QStringLiteral(
                    "R0 恢复预检失败，未写入任何内容。\nWin32=%1\n状态=%2\nNT=0x%3"))
                .arg(preflight.io.win32Error)
                .arg(preflight.status)
                .arg(static_cast<unsigned long>(preflight.lastStatus),
                    8,
                    16,
                    QChar('0')));
    };
    const auto presentApplied = [this, expectedSize = snapshot.tableEntrySize](const Result& applied)
    {
        const QPointer<KernelDock> guard(this);
        if (!applied.io.ok
            || applied.status != KSWORD_ARK_KERNEL_HOOK_STATUS_PATCHED
            || applied.bytesPatched != expectedSize)
        {
            QMessageBox::critical(
                this,
                kernelText(
                    "kernel.ssdt.restore.title",
                    QStringLiteral("SSDT 槽位恢复")),
                kernelText(
                    "kernel.ssdt.restore.failed",
                    QStringLiteral(
                        "恢复失败或当前槽值已变化。\nWin32=%1\n状态=%2\nNT=0x%3\n写入=%4"))
                    .arg(applied.io.win32Error)
                    .arg(applied.status)
                    .arg(static_cast<unsigned long>(applied.lastStatus),
                        8,
                        16,
                        QChar('0'))
                    .arg(applied.bytesPatched));
            if (guard) refreshSsdtAsync();
            return;
        }

        QMessageBox::information(
            this,
            kernelText(
                "kernel.ssdt.restore.title",
                QStringLiteral("SSDT 槽位恢复")),
            kernelText(
                "kernel.ssdt.restore.success",
                QStringLiteral(
                    "槽位已按验证基线恢复，并已触发重新扫描。")));
        if (guard) refreshSsdtAsync();
    };
    operation->submit<KernelSsdtEntry, Result>(snapshot,
        [](const KernelSsdtEntry& value, const ks::ui::AsyncOperationToken&)
        {
            return ksword::ark::DriverClient().patchInlineHook(
                value.tableEntryAddress, KSWORD_ARK_INLINE_PATCH_MODE_RESTORE_BYTES,
                value.tableEntrySize, value.currentTableBytes, value.cleanTableBytes, 0UL);
        },
        [this, snapshot, operation, reportPreflightFailure, presentApplied](
            const Result& preflight, const std::uint64_t ticket)
        {
            if (!preflight.io.ok || preflight.status != KSWORD_ARK_KERNEL_HOOK_STATUS_FORCE_REQUIRED)
            {
                reportPreflightFailure(preflight);
                return true;
            }
            const QPointer<KernelDock> guard(this);
            const QMessageBox::StandardButton warning =
                QMessageBox::warning(
                    this,
                    kernelText(
                        "kernel.ssdt.restore.warning.title",
                        QStringLiteral("高风险内核表项恢复")),
                    kernelText(
                        "kernel.ssdt.restore.warning.body",
                        QStringLiteral(
                            "即将把 SSDT[%1] 槽位从当前编码值 0x%2 恢复为磁盘基线 0x%3。\n\n"
                            "R0 会在写入前再次逐字节比较当前值；任何并发变化都会使操作失败。"
                            "错误恢复可能立即导致系统崩溃。\n\n映像：%4"))
                        .arg(snapshot.serviceIndex)
                        .arg(static_cast<qulonglong>(snapshot.currentTableValue),
                            0,
                            16)
                        .arg(static_cast<qulonglong>(snapshot.cleanTableValue),
                            0,
                            16)
                        .arg(snapshot.cleanBaselinePath),
                    QMessageBox::Yes | QMessageBox::No,
                    QMessageBox::No);
            if (!guard || warning != QMessageBox::Yes)
            {
                return true;
            }

            // 最终确认改为直接点击：不再要求输入确认短语，默认聚焦“否”避免误触。
            const auto confirmation = QMessageBox::warning(
                this,
                kernelText(
                    "kernel.ssdt.restore.confirm.title",
                    QStringLiteral("最终确认")),
                kernelText(
                    "kernel.ssdt.restore.confirm.final",
                    QStringLiteral("确认按基线恢复该 SSDT 表项？该操作会改写内核数据。")),
                QMessageBox::Yes | QMessageBox::No,
                QMessageBox::No);
            if (!guard || confirmation != QMessageBox::Yes)
            {
                return true;
            }

            // Keep the preflight gate occupied through both modal confirmations.
            // Defer the handoff until AsyncOperation has marked this receipt deferred.
            QTimer::singleShot(0, this, [this, snapshot, operation, ticket, presentApplied]()
            {
                if (!operation || !operation->isCurrent(ticket)) return;
                operation->completeDeferred(ticket);
                if (!operation) return;
                const auto accepted = operation->submitTransaction<KernelSsdtEntry, Result>(snapshot,
                    [](const KernelSsdtEntry& value)
                    {
                        return ksword::ark::DriverClient().patchInlineHook(
                            value.tableEntryAddress, KSWORD_ARK_INLINE_PATCH_MODE_RESTORE_BYTES,
                            value.tableEntrySize, value.currentTableBytes, value.cleanTableBytes,
                            KSWORD_ARK_KERNEL_PATCH_FLAG_FORCE);
                    },
                    [presentApplied](const Result& applied, std::uint64_t)
                    {
                        presentApplied(applied);
                        return true;
                    },
                    [presentApplied](std::exception_ptr)
                    {
                        Result failed{};
                        failed.io.win32Error = ERROR_UNHANDLED_EXCEPTION;
                        presentApplied(failed);
                    });
                if (accepted != 0 && m_restoreSsdtButton) m_restoreSsdtButton->setEnabled(false);
            });
            return false;
        },
        [reportPreflightFailure](std::exception_ptr)
        {
            Result failed{};
            failed.io.win32Error = ERROR_UNHANDLED_EXCEPTION;
            reportPreflightFailure(failed);
        });
}

bool KernelDock::currentSsdtSourceIndex(std::size_t& sourceIndexOut) const
{
    sourceIndexOut = 0U;

    if (m_ssdtTable == nullptr)
    {
        return false;
    }

    const int currentRow = m_ssdtTable->currentRow();
    if (currentRow < 0 || ks::ui::IsTableRowExcludedByFilter(m_ssdtTable, currentRow))
    {
        return false;
    }

    QTableWidgetItem* indexItem = m_ssdtTable->item(currentRow, static_cast<int>(SsdtColumn::Index));
    if (indexItem == nullptr)
    {
        return false;
    }

    sourceIndexOut = static_cast<std::size_t>(indexItem->data(Qt::UserRole).toULongLong());
    return sourceIndexOut < m_ssdtRows.size();
}

const KernelSsdtEntry* KernelDock::currentSsdtEntry() const
{
    std::size_t sourceIndex = 0U;
    if (!currentSsdtSourceIndex(sourceIndex))
    {
        return nullptr;
    }
    return &m_ssdtRows[sourceIndex];
}

void KernelDock::showSsdtDetailByCurrentRow()
{
    if (m_ssdtDetailEditor == nullptr)
    {
        return;
    }

    const KernelSsdtEntry* entry = currentSsdtEntry();
    if (entry == nullptr)
    {
        m_ssdtDetailEditor->setDocument(ks::ui::FieldDocument{}.note(kernelText("kernel.ssdt.detail.initial", QStringLiteral("请选择一条 SSDT 记录查看详情。"))));
        return;
    }

    ks::ui::FieldDocument detailText;
    detailText.field(QStringLiteral("服务索引"), QStringLiteral("%1").arg(entry->indexResolved ? QString::number(entry->serviceIndex) : kernelText("kernel.ssdt.placeholder.unknown", QStringLiteral("<未知>"))));
    detailText.field(QStringLiteral("服务名"), QStringLiteral("%1").arg(safeText(entry->serviceNameText)));
    detailText.field(QStringLiteral("模块"), QStringLiteral("%1").arg(safeText(entry->moduleNameText)));
    detailText.field(QStringLiteral("Zw导出地址"), QStringLiteral("%1").arg(formatAddressHex(entry->zwRoutineAddress)));
    detailText.field(QStringLiteral("服务表基址"), QStringLiteral("%1").arg(formatAddressHex(entry->serviceTableBase)));
    detailText.field(QStringLiteral("表项服务地址"), QStringLiteral("%1").arg(formatAddressHex(entry->serviceRoutineAddress)));
    detailText.field(QStringLiteral("槽位地址"), QStringLiteral("%1").arg(formatAddressHex(entry->tableEntryAddress)));
    detailText.field(QStringLiteral("当前编码值"), QStringLiteral("0x%1").arg(QStringLiteral("%1").arg(static_cast<qulonglong>(entry->currentTableValue), 0, 16)));
    detailText.field(QStringLiteral("磁盘基线值"), ssdtDiskValueText(*entry, QStringLiteral("0x%1").arg(QStringLiteral("%1").arg(static_cast<qulonglong>(entry->cleanTableValue), 0, 16))));
    detailText.field(QStringLiteral("基线状态"), QStringLiteral("%1").arg(safeText(entry->cleanBaselineStatus)));
    detailText.field(QStringLiteral("状态"), QStringLiteral("%1").arg(safeText(entry->statusText)));
    detailText.field(QStringLiteral("标志"), QStringLiteral("0x%1").arg(QStringLiteral("%1").arg(static_cast<unsigned int>(entry->flags), 8, 16, QChar('0'))));
    detailText.section(QStringLiteral("Worker详情"));
    detailText.nodes.last().children = entry->detailDocument.nodes;

    m_ssdtDetailEditor->setDocument(detailText);
}
