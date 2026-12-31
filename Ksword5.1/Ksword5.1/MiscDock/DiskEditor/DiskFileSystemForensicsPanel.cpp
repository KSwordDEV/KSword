#include "../../UI/KeyboardItemActivation.h"
#include "DiskFileSystemForensicsPanel.h"
#include "DiskRawFileTransfer.h"
#include "DiskRawPeAnalysisDialog.h"
#include "../../UI/InlineProgressRun.h"
#include "../../UI/InlineProgressStrip.h"
#include "../../UI/NumericValueEdit.h"
#include "../../UI/ParameterForm.h"
#include "../../UI/ParameterWorkspace.h"
#include <QList>
#include "../../UI/ToolbarMetrics.h"
#include "../../UI/PrimaryPageStyle.h"
#include "../../UI/FlatButtonTheme.h"
#include "../../UI/ThemeBinding.h"
#include "../../UI/DetailDialogChrome.h"

#include "../../ArkDriverClient/ArkDriverTypes.h"
#include "../../UI/StructuredFieldView.h"
#include "../../FileDock/FilePropertyPeAnalyzer.h"
#include "../../UI/KernelDisassemblyDialog.h"
#include "../../ksword/file/pe_analyzer.h"
#include "../../theme.h"
#include "../../UI/VisibleTableWidget.h"
#include "../../UI/FlatTableModel.h"
#include <QAbstractProxyModel>
#include <QSortFilterProxyModel>
#include <QItemSelectionModel>
#include "../../UI/TablePresentation.h"
#include "../../UI/TableInteractionSupport.h"

#include <QAbstractItemView>
#include <QAction>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFileDialog>
#include <QGridLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QMenu>
#include <QMetaObject>
#include <QPointer>
#include <QPushButton>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QToolButton>
#include <QVBoxLayout>

#include <algorithm>
#include <limits>
#include <thread>
#include <utility>

namespace
{
    QString hexOffset(const std::uint64_t value)
    {
        return QStringLiteral("0x%1")
            .arg(static_cast<qulonglong>(value), 16, 16, QChar('0'))
            .toUpper();
    }

    // rawListProgressOwner：
    // - 作用：原始浏览区进度行用于“列出目录 / 上级目录”时的所有者标签（只用于轮次协商，不显示）；
    // - 传出：小写下划线形式的标签。
    QString rawListProgressOwner()
    {
        return QStringLiteral("disk_forensics_raw_list");
    }

    // rawPreviewProgressOwner：
    // - 作用：原始浏览区进度行用于“预览前 4 KiB”时的所有者标签（只用于轮次协商，不显示）；
    // - 传出：小写下划线形式的标签。
    QString rawPreviewProgressOwner()
    {
        return QStringLiteral("disk_forensics_raw_preview");
    }

    QTableWidgetItem* readOnlyItem(const QString& text)
    {
        auto* item = new QTableWidgetItem(text);
        item->setFlags(item->flags() & ~Qt::ItemIsEditable);
        return item;
    }

    QTableWidget* createTable(
        QWidget* parent,
        const QStringList& headers)
    {
        auto* table = new ks::ui::VisibleTableWidget(parent);
        table->setColumnCount(headers.size());
        table->setHorizontalHeaderLabels(headers);
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        table->setAlternatingRowColors(true);
        table->horizontalHeader()->setStretchLastSection(true);
        table->setStyleSheet(QStringLiteral(
            "QTableWidget{border:1px solid %1;border-radius:6px;"
            "background:%2;alternate-background-color:%3;color:%4;}"
            "QHeaderView::section{border:none;border-bottom:1px solid %1;"
            "background:transparent;color:%5;padding:5px;font-weight:700;}")
            .arg(KswordTheme::BorderHex())
            .arg(KswordTheme::SurfaceHex())
            .arg(KswordTheme::SurfaceAltHex())
            .arg(KswordTheme::TextPrimaryHex())
            .arg(KswordTheme::PrimaryBlueHex));
        return table;
    }

    // The model owns the complete value snapshot. Formatting happens only for requested cells.
    template<typename RowT>
    QTableView* createValueTable(QWidget* parent, const QStringList& headers,
        typename ks::ui::FlatTableModel<RowT>::DataResolver resolver,
        ks::ui::FlatTableModel<RowT>*& model)
    {
        using Model = ks::ui::FlatTableModel<RowT>;
        auto* table = new ks::ui::TableActionTableView(parent);
        std::vector<typename Model::ColumnSpec> columns;
        columns.reserve(static_cast<std::size_t>(headers.size()));
        for (const QString& header : headers)
        {
            columns.push_back({header});
        }
        model = new Model(std::move(columns), std::move(resolver), table);
        auto* proxy = new QSortFilterProxyModel(table);
        proxy->setSourceModel(model);
        table->setModel(proxy);
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        table->setAlternatingRowColors(true);
        table->horizontalHeader()->setStretchLastSection(true);
        table->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
        table->setSortingEnabled(true);
        table->sortByColumn(-1, Qt::AscendingOrder);
        ks::ui::ApplyTablePresentation(table);
        return table;
    }

    template<typename RowT>
    const RowT* valueAt(const ks::ui::FlatTableModel<RowT>* model, QModelIndex index)
    {
        while (index.isValid() && index.model() != model)
        {
            const auto* proxy = qobject_cast<const QAbstractProxyModel*>(index.model());
            if (proxy == nullptr)
            {
                return nullptr;
            }
            index = proxy->mapToSource(index);
        }
        return index.isValid() && index.model() == model ? model->rowAt(index.row()) : nullptr;
    }

    QVariant rawCell(const ks::misc::RawFileEntry& entry, const int column, const int role)
    {
        using namespace ks::misc;
        std::uint64_t firstPhysical = 0;
        bool firstPhysicalExact = false;
        if (column == 6)
        {
            for (const RawFileExtent& extent : entry.extents)
            {
                if (extent.physicalMappingExact && !extent.sparse)
                {
                    firstPhysical = extent.absoluteOffset;
                    firstPhysicalExact = true;
                    break;
                }
            }
        }
        if (role == Qt::UserRole)
        {
            if (column == 5) return QVariant::fromValue<qulonglong>(entry.metadataOffset);
            if (column == 6) return QVariant::fromValue<qulonglong>(firstPhysical);
        }
        if (role == Qt::UserRole + 1 && column == 6) return firstPhysicalExact;
        if (role != Qt::DisplayRole) return {};
        switch (column)
        {
        case 0: return entry.name;
        case 1: return DiskRawFileSystemBrowser::objectTypeText(entry.type);
        case 2: return QString::number(entry.fileSizeBytes);
        case 3: return QString::number(entry.allocatedSizeBytes);
        case 4: return QString::number(entry.objectId);
        case 5: return hexOffset(entry.metadataOffset);
        case 6: return firstPhysicalExact ? hexOffset(firstPhysical) : QStringLiteral("-");
        case 7:
        {
            QStringList texts;
            for (const RawFileExtent& extent : entry.extents)
            {
                const QString state = extent.sparse ? QStringLiteral("稀疏")
                    : extent.unwritten ? QStringLiteral("未写入")
                    : extent.compressed ? QStringLiteral("压缩") : QString();
                texts.push_back(QStringLiteral("%1:%2+%3%4")
                    .arg(hexOffset(extent.logicalOffset))
                    .arg(extent.physicalMappingExact ? hexOffset(extent.absoluteOffset) : QStringLiteral("-"))
                    .arg(static_cast<qulonglong>(extent.lengthBytes))
                    .arg(state.isEmpty() ? QString() : QStringLiteral("[%1]").arg(state)));
            }
            if (entry.extentsTruncated) texts.push_back(QStringLiteral("…[物理映射未完整展开]"));
            return texts.isEmpty() ? QStringLiteral("-") : texts.join(QStringLiteral("; "));
        }
        default: return {};
        }
    }

    QVariant extentCell(const ks::misc::PhysicalFileExtent& extent, const int column, const int role)
    {
        if (column == 4 && role == Qt::UserRole) return QVariant::fromValue<qulonglong>(extent.physicalOffset);
        if (column == 4 && role == Qt::UserRole + 1) return extent.physicalMappingExact;
        if (role != Qt::DisplayRole) return {};
        switch (column)
        {
        case 0: return extent.diskNumber >= 0 ? QStringLiteral("PhysicalDrive%1").arg(extent.diskNumber) : QStringLiteral("-");
        case 1: return hexOffset(extent.fileOffset);
        case 2: return QString::number(extent.startingVcn);
        case 3: return extent.sparse ? QStringLiteral("Sparse") : QString::number(extent.startingLcn);
        case 4: return extent.physicalMappingExact ? hexOffset(extent.physicalOffset) : QStringLiteral("-");
        case 5: return QString::number(extent.lengthBytes);
        case 6: return extent.sparse ? QStringLiteral("稀疏区间") : extent.physicalMappingExact
            ? QStringLiteral("可跳转") : QStringLiteral("多区间卷，仅返回卷内 LCN");
        default: return {};
        }
    }

    QVariant reverseCell(const ks::misc::ReverseClusterEntry& entry, const int column, const int role)
    {
        if (role != Qt::DisplayRole) return {};
        switch (column)
        {
        case 0: return QString::number(entry.cluster);
        case 1: return QString::number(entry.clusterCount);
        case 2: return entry.streamPath;
        default: return {};
        }
    }

    QVariant deletedCell(const ks::misc::DeletedDirectoryEntry& entry, const int column, const int role)
    {
        if (role != Qt::DisplayRole) return {};
        switch (column)
        {
        case 0: return entry.name;
        case 1: return entry.directoryPath;
        case 2: return QString::number(entry.fileSizeBytes);
        case 3: return QString::number(entry.firstCluster);
        case 4: return hexOffset(entry.directoryEntryOffset);
        case 5:
        {
            QStringList texts;
            for (const ks::misc::DeletedFileExtent& extent : entry.extents)
            {
                texts.push_back(QStringLiteral("%1+%2").arg(hexOffset(extent.physicalOffset))
                    .arg(static_cast<qulonglong>(extent.lengthBytes)));
            }
            return texts.isEmpty() ? QStringLiteral("-") : texts.join(QStringLiteral("; "));
        }
        case 6: return entry.exactExtents && entry.clustersCurrentlyFree && !entry.directory
            ? QStringLiteral("离线磁盘可擦除") : QStringLiteral("只读取证");
        case 7: return entry.evidenceText;
        default: return {};
        }
    }

    bool supportsRawBrowser(
        const ks::misc::ForensicFileSystemKind kind)
    {
        switch (kind)
        {
        case ks::misc::ForensicFileSystemKind::Ntfs:
        case ks::misc::ForensicFileSystemKind::Fat12:
        case ks::misc::ForensicFileSystemKind::Fat16:
        case ks::misc::ForensicFileSystemKind::Fat32:
        case ks::misc::ForensicFileSystemKind::ExFat:
        case ks::misc::ForensicFileSystemKind::ReFs:
        case ks::misc::ForensicFileSystemKind::Ext2:
        case ks::misc::ForensicFileSystemKind::Ext3:
        case ks::misc::ForensicFileSystemKind::Ext4:
        case ks::misc::ForensicFileSystemKind::Btrfs:
        case ks::misc::ForensicFileSystemKind::Apfs:
        case ks::misc::ForensicFileSystemKind::Hfs:
        case ks::misc::ForensicFileSystemKind::HfsPlus:
            return true;
        default:
            return false;
        }
    }

    QString bytePreview(const QByteArray& bytes)
    {
        QString text;
        for (qsizetype row = 0; row < bytes.size(); row += 16)
        {
            const qsizetype rowLength =
                std::min<qsizetype>(16, bytes.size() - row);
            text += QStringLiteral("%1  ")
                .arg(static_cast<qulonglong>(row), 8, 16, QChar('0'))
                .toUpper();
            QString characters;
            for (qsizetype column = 0; column < 16; ++column)
            {
                if (column < rowLength)
                {
                    const unsigned char value =
                        static_cast<unsigned char>(bytes[row + column]);
                    text += QStringLiteral("%1 ")
                        .arg(value, 2, 16, QChar('0'))
                        .toUpper();
                    characters += value >= 0x20U && value <= 0x7EU
                        ? QChar(value)
                        : QChar('.');
                }
                else
                {
                    text += QStringLiteral("   ");
                    characters += QChar(' ');
                }
            }
            text += QStringLiteral(" |%1|\n").arg(characters);
        }
        return text;
    }
}

namespace ks::misc
{
    DiskFileSystemForensicsPanel::DiskFileSystemForensicsPanel(
        SelectionProvider selectionProvider,
        JumpCallback jumpCallback,
        QWidget* parent)
        : QWidget(parent)
        , m_selectionProvider(std::move(selectionProvider))
        , m_jumpCallback(std::move(jumpCallback))
    {
        initializeUi();
        initializeConnections();
    }

    DiskFileSystemForensicsPanel::~DiskFileSystemForensicsPanel()
    {
        // 原始导出与 PE 读取只读磁盘：页面关闭即请求停止，导出的临时文件随之放弃。
        if (m_rawCancelFlag)
        {
            m_rawCancelFlag->store(true, std::memory_order_release);
        }
        // 五条进度行随本页销毁；先结束计时器，避免销毁过程中再刷新。
        for (ks::ui::InlineProgressStrip* strip : { m_rawProgressStrip, m_deletedProgressStrip, m_reverseProgressStrip,
            m_probeProgressStrip, m_extentProgressStrip })
        {
            if (strip != nullptr)
            {
                strip->finish();
            }
        }
    }

    void DiskFileSystemForensicsPanel::initializeUi()
    {
        auto* rootLayout = new QVBoxLayout(this);
        rootLayout->setContentsMargins(4, 4, 4, 4);
        rootLayout->setSpacing(6);

        auto* probeGroup = new QGroupBox(
            QStringLiteral("分区文件系统原始探测"),
            this);
        auto* probeLayout = new QVBoxLayout(probeGroup);
        auto* probeToolbar = new QGridLayout();
        m_probeButton = new QPushButton(
            QStringLiteral("探测当前分区"),
            probeGroup);
        // 逐页引导目标：探测当前分区按钮（“文件系统取证”页引导）。
        m_probeButton->setProperty("ks_tour_target", QStringLiteral("ks_misc_disk_fs_probe"));
        m_probeButton->setStyleSheet(KswordTheme::ThemedButtonStyle());
        m_probeSummaryLabel = new QLabel(
            QStringLiteral(
                "支持 NTFS、FAT12/16/32、exFAT、ReFS、Ext2/3/4、"
                "BtrFS、APFS、HFS/HFS+ 的原始只读元数据探测。"),
            probeGroup);
        m_probeSummaryLabel->setWordWrap(true);
        probeToolbar->addWidget(m_probeButton, 0, 0);
        probeToolbar->addWidget(m_probeSummaryLabel, 0, 1);
        probeLayout->addLayout(probeToolbar);
        // 探测需要读取并解析分区前部元数据，总量未知：忙碌进度与用时，默认隐藏。
        m_probeProgressStrip = new ks::ui::InlineProgressStrip(probeGroup);
        probeLayout->addWidget(m_probeProgressStrip);
        m_probeTable = createTable(probeGroup, {
            QStringLiteral("字段"),
            QStringLiteral("值"),
            QStringLiteral("绝对偏移"),
            QStringLiteral("长度"),
            QStringLiteral("说明")
            });
        // 文件系统原始字段映射不需要快照工具条。
        ks::ui::SetTableActionBarMode(m_probeTable, ks::ui::TableActionBarMode::None);
        probeLayout->addWidget(m_probeTable, 1);
        rootLayout->addWidget(probeGroup, 2);

        auto* rawGroup = new QGroupBox(
            QStringLiteral("未挂载分区原始目录与文件浏览"),
            this);
        auto* rawLayout = new QVBoxLayout(rawGroup);
        auto* rawToolbar = new QGridLayout();
        m_rawPathEdit = new QLineEdit(
            QStringLiteral("\\"),
            rawGroup);
        m_rawPathEdit->setPlaceholderText(
            QStringLiteral("分区内路径，例如 \\ 或 \\Users"));
        m_rawUpButton = new QPushButton(
            QStringLiteral("上级目录"),
            rawGroup);
        m_rawListButton = new QPushButton(
            QStringLiteral("列出目录"),
            rawGroup);
        m_rawPreviewButton = new QPushButton(
            QStringLiteral("预览前 4 KiB"),
            rawGroup);
        m_rawExportButton = new QPushButton(
            QStringLiteral("导出选中文件"),
            rawGroup);
        m_rawMoreButton = new QToolButton(rawGroup);
        m_rawMoreButton->setText(QStringLiteral("更多操作"));
        m_rawMoreButton->setPopupMode(
            QToolButton::InstantPopup);
        auto* rawMoreMenu = new QMenu(m_rawMoreButton);
        auto* rawAdvancedMenu = rawMoreMenu->addMenu(
            QStringLiteral("高级分析"));
        // 主菜单与子菜单各自绑定不透明主题，避免从专业面板继承透明底色。
        for (QMenu* menu : {rawMoreMenu, rawAdvancedMenu})
        {
            const QPointer<QMenu> safeMenu(menu);
            ks::ui::BindWidgetTheme(menu, [safeMenu]()
            {
                if (safeMenu) safeMenu->setStyleSheet(KswordTheme::ContextMenuStyle());
            });
        }
        m_rawPeAction = rawAdvancedMenu->addAction(
            QStringLiteral("分析并反汇编原始 PE…"));
        m_rawMoreButton->setMenu(rawMoreMenu);
        m_rawUpButton->setEnabled(false);
        m_rawListButton->setEnabled(false);
        m_rawPreviewButton->setEnabled(false);
        m_rawExportButton->setEnabled(false);
        m_rawPeAction->setEnabled(false);
        m_rawUpButton->setStyleSheet(KswordTheme::ThemedButtonStyle());
        m_rawListButton->setStyleSheet(KswordTheme::ThemedButtonStyle());
        m_rawPreviewButton->setStyleSheet(KswordTheme::ThemedButtonStyle());
        m_rawExportButton->setStyleSheet(KswordTheme::ThemedButtonStyle());
        m_rawMoreButton->setStyleSheet(
            KswordTheme::ThemedButtonStyle());
        m_rawSummaryLabel = new QLabel(
            QStringLiteral(
                "先探测当前分区；NTFS（含命名流/ADS）、FAT12/16/32、"
                "exFAT、ReFS、Ext2/3/4、BtrFS、APFS、HFS/HFS+ "
                "可直接浏览目录、查看物理区段并导出文件。"),
            rawGroup);
        m_rawSummaryLabel->setWordWrap(true);
        rawToolbar->addWidget(m_rawPathEdit, 0, 0);
        rawToolbar->addWidget(m_rawUpButton, 0, 1);
        rawToolbar->addWidget(m_rawListButton, 0, 2);
        rawToolbar->addWidget(m_rawPreviewButton, 0, 3);
        rawToolbar->addWidget(m_rawExportButton, 0, 4);
        rawToolbar->addWidget(m_rawMoreButton, 0, 5);
        rawToolbar->addWidget(m_rawSummaryLabel, 1, 0, 1, 6);
        rawLayout->addLayout(rawToolbar);
        // 导出与 PE 读取共用一条字节进度行（百分比 + 已读/总量 + 停止），默认隐藏。
        m_rawProgressStrip = new ks::ui::InlineProgressStrip(rawGroup);
        m_rawProgressStrip->setValueFormat(ks::ui::InlineProgressStrip::ValueFormat::Percent);
        rawLayout->addWidget(m_rawProgressStrip);
        m_rawTable = createValueTable<RawFileEntry>(rawGroup, {
            QStringLiteral("名称"),
            QStringLiteral("类型"),
            QStringLiteral("逻辑大小"),
            QStringLiteral("分配大小"),
            QStringLiteral("对象 ID"),
            QStringLiteral("元数据偏移"),
            QStringLiteral("首个物理偏移"),
            QStringLiteral("区段")
            }, rawCell, m_rawModel);
        // 逐页引导目标：原始目录与文件列表（“文件系统取证”页引导）。
        m_rawTable->setProperty("ks_tour_target", QStringLiteral("ks_misc_disk_fs_raw_table"));
        // 原始目录浏览已有专用预览/导出动作，不添加重复操作栏。
        ks::ui::SetTableActionBarMode(m_rawTable, ks::ui::TableActionBarMode::None);
        rawLayout->addWidget(m_rawTable, 1);
        rootLayout->addWidget(rawGroup, 2);

        auto* deletedGroup = new QGroupBox(
            QStringLiteral("删除目录项取证与精确区间擦除"),
            this);
        auto* deletedLayout = new QVBoxLayout(deletedGroup);
        auto* deletedToolbar = new QGridLayout();
        m_deletedScanButton = new QPushButton(
            QStringLiteral("扫描 FAT/exFAT 删除项"),
            deletedGroup);
        m_deletedEraseButton = new QPushButton(
            QStringLiteral("安全擦除选中精确区间"),
            deletedGroup);
        // 逐页引导目标：区间擦除按钮（“文件系统取证”页引导的写盘风险提示）。
        m_deletedEraseButton->setProperty("ks_tour_target", QStringLiteral("ks_misc_disk_fs_deleted_erase"));
        m_deletedEraseButton->setEnabled(false);
        m_deletedScanButton->setStyleSheet(KswordTheme::ThemedButtonStyle());
        m_deletedEraseButton->setStyleSheet(KswordTheme::ThemedButtonStyle());
        m_deletedSummaryLabel = new QLabel(
            QStringLiteral(
                "NTFS 删除项由“文件管理 → 文件恢复”扫描；"
                "此处补充 FAT12/16/32 与 exFAT，并只允许擦除已证明精确且当前空闲的离线磁盘区间。"),
            deletedGroup);
        m_deletedSummaryLabel->setWordWrap(true);
        deletedToolbar->addWidget(m_deletedScanButton, 0, 0);
        deletedToolbar->addWidget(m_deletedEraseButton, 0, 1);
        deletedToolbar->addWidget(m_deletedSummaryLabel, 0, 2);
        deletedLayout->addLayout(deletedToolbar);
        // 扫描与擦除总量事先未知，显示忙碌进度与用时，默认隐藏。
        m_deletedProgressStrip = new ks::ui::InlineProgressStrip(deletedGroup);
        deletedLayout->addWidget(m_deletedProgressStrip);
        m_deletedTable = createValueTable<DeletedDirectoryEntry>(deletedGroup, {
            QStringLiteral("名称"),
            QStringLiteral("原目录"),
            QStringLiteral("大小"),
            QStringLiteral("首簇"),
            QStringLiteral("目录项偏移"),
            QStringLiteral("精确区间"),
            QStringLiteral("擦除资格"),
            QStringLiteral("证据")
            }, deletedCell, m_deletedModel);
        // 删除目录项是一次性证据结果，保留紧凑复制导出。
        ks::ui::SetTableActionBarMode(m_deletedTable, ks::ui::TableActionBarMode::Compact);
        deletedLayout->addWidget(m_deletedTable, 1);
        rootLayout->addWidget(deletedGroup, 2);

        auto* extentGroup = new QGroupBox(
            QStringLiteral("文件物理区间与磁盘定位"),
            this);
        auto* extentLayout = new QVBoxLayout(extentGroup);
        auto* extentToolbar = new QGridLayout();
        m_filePathEdit = new QLineEdit(extentGroup);
        m_filePathEdit->setPlaceholderText(
            QStringLiteral("选择 Windows 已挂载卷中的文件或目录"));
        m_fileBrowseButton = new QPushButton(
            QStringLiteral("选择文件"),
            extentGroup);
        m_extentButton = new QPushButton(
            QStringLiteral("解析物理区间"),
            extentGroup);
        m_extentButton->setToolTip(QStringLiteral("解析所选文件在磁盘上的物理区段（扇区）位置"));
        m_fileBrowseButton->setStyleSheet(KswordTheme::ThemedButtonStyle());
        m_extentButton->setStyleSheet(KswordTheme::ThemedButtonStyle());
        extentToolbar->addWidget(m_filePathEdit, 0, 0);
        extentToolbar->addWidget(m_fileBrowseButton, 0, 1);
        extentToolbar->addWidget(m_extentButton, 0, 2);
        extentLayout->addLayout(extentToolbar);
        // 碎片多的大文件区间较多，系统查询总量未知：忙碌进度与用时，默认隐藏。
        m_extentProgressStrip = new ks::ui::InlineProgressStrip(extentGroup);
        extentLayout->addWidget(m_extentProgressStrip);
        m_extentTable = createValueTable<PhysicalFileExtent>(extentGroup, {
            QStringLiteral("磁盘"),
            QStringLiteral("文件偏移"),
            QStringLiteral("VCN"),
            QStringLiteral("LCN"),
            QStringLiteral("物理偏移"),
            QStringLiteral("长度"),
            QStringLiteral("状态")
            }, extentCell, m_extentModel);
        // 文件区间映射是静态下钻结果，不需要冻结或快照比较。
        ks::ui::SetTableActionBarMode(m_extentTable, ks::ui::TableActionBarMode::None);
        extentLayout->addWidget(m_extentTable, 1);
        rootLayout->addWidget(extentGroup, 2);

        // ---------------- 簇号反查分区 ----------------
        // 卷与簇号两个参数改用共享字段行（标签 + 一行说明），反查按钮单独一行放在字段下方，
        // 进度行与结果表跟在表单之后；表单只取自然高度，剩余高度留给结果表。
        auto* reverseGroup = new QGroupBox(
            QStringLiteral("按卷簇号反查文件流"),
            this);
        auto* reverseLayout = new QVBoxLayout(reverseGroup);
        // reverseForm：簇号反查的参数表单，归 reverseGroup 所有。
        auto* reverseForm = new ks::ui::ParameterForm(reverseGroup);
        // kReverseFieldMaximumWidth：字段最大宽度（逻辑像素），能放下完整卷 GUID 路径，
        // 宽窗口下不把短输入拉满整行。
        constexpr int kReverseFieldMaximumWidth = 480;
        reverseForm->setMaximumFieldWidth(kReverseFieldMaximumWidth);
        reverseLayout->addWidget(reverseForm);
        // 本分组与上方四个取证分组同为独立卡片（内含结果表），不在参数框架内，
        // 不套用 StyleParameterSection 的嵌入式分区外观，组框样式继续由标准主题统一接管；
        // 分区说明只需要分组已有纵向布局，插在表单上方。
        ks::ui::SetParameterSectionDescription(reverseGroup,
            QStringLiteral("查出占用指定簇的文件流，只读查询，不改动卷"));

        // m_volumePathEdit：要查询的卷，默认 C:；接受盘符、\\.\ 设备路径或 \\?\Volume{GUID}\ 形式。
        m_volumePathEdit = new QLineEdit(
            QStringLiteral("C:"),
            reverseForm);
        m_volumePathEdit->setPlaceholderText(
            QStringLiteral("卷路径，例如 C: 或 \\\\?\\Volume{GUID}\\"));
        reverseForm->addField(QStringLiteral("卷"), m_volumePathEdit,
            QStringLiteral("要查询的卷，例如 C: 或卷 GUID 路径"));

        // m_clusterEdit：逻辑簇号（LCN）。与原解析一致：不带 0x 按十进制（前导 0 也按十进制），
        // 0x 前缀按十六进制；留空或格式不对时字段下方显示校验说明，点击反查仍会弹出提示。
        m_clusterEdit = new ks::ui::NumericValueEdit(reverseForm, 10);
        m_clusterEdit->setValue(0);
        reverseForm->addField(QStringLiteral("簇号"), m_clusterEdit,
            QStringLiteral("卷内逻辑簇号（LCN），按十进制，0x 开头按十六进制"));

        // m_reverseButton：执行反查；单独占一行并保持自然宽度，不随输入框拉伸。
        m_reverseButton = new QPushButton(
            QStringLiteral("反查占用文件"),
            reverseForm);
        m_reverseButton->setToolTip(QStringLiteral("根据卷簇号（LCN）反查是哪个文件占用了该簇"));
        m_reverseButton->setStyleSheet(KswordTheme::ThemedButtonStyle());
        // reverseActionRow：按钮所在的整行容器；combineFields 不追加伸展项，
        // 这里补一个尾部伸展，让按钮保持自然宽度并靠起始侧，而不是被拉宽到整行。
        QWidget* reverseActionRow = ks::ui::ParameterForm::combineFields({ m_reverseButton }, -1, reverseForm);
        if (auto* reverseActionLayout = qobject_cast<QHBoxLayout*>(reverseActionRow->layout()))
        {
            reverseActionLayout->addStretch(1);
        }
        reverseForm->addWideField(reverseActionRow);
        // 反查由系统在卷内部完成，总量未知，显示忙碌进度与用时，默认隐藏。
        m_reverseProgressStrip = new ks::ui::InlineProgressStrip(reverseGroup);
        reverseLayout->addWidget(m_reverseProgressStrip);
        m_reverseTable = createValueTable<ReverseClusterEntry>(reverseGroup, {
            QStringLiteral("簇号"),
            QStringLiteral("簇数量"),
            QStringLiteral("文件流路径")
            }, reverseCell, m_reverseModel);
        // 单个簇号的反查结果较少，隐藏无关快照工具条。
        ks::ui::SetTableActionBarMode(m_reverseTable, ks::ui::TableActionBarMode::None);
        reverseLayout->addWidget(m_reverseTable, 1);
        rootLayout->addWidget(reverseGroup, 1);

        // 前四个取证子区各自保留栅格，只规范已确认的动作和单行参数；簇号反查已改用共享字段行。
        for (QGridLayout* toolbar : { probeToolbar, rawToolbar, deletedToolbar, extentToolbar })
        {
            toolbar->setHorizontalSpacing(8);
            toolbar->setVerticalSpacing(8);
        }
        const QList<QWidget*> controls { m_probeButton, m_rawPathEdit, m_rawUpButton, m_rawListButton,
            m_rawPreviewButton, m_rawExportButton, m_rawMoreButton, m_deletedScanButton, m_deletedEraseButton,
            m_filePathEdit, m_fileBrowseButton, m_extentButton, m_volumePathEdit, m_clusterEdit, m_reverseButton };
        for (QWidget* control : controls)
        {
            ks::ui::NormalizeToolbarControl(control);
        }
        // 明确的路径/簇号字段补实底；普通取证动作与危险擦除保留不同语义色。
        // standaloneFields：需要独立输入底面的单行输入框（簇号框是 NumericValueEdit，同属 QLineEdit）。
        const QList<QLineEdit*> standaloneFields { m_rawPathEdit, m_filePathEdit, m_volumePathEdit, m_clusterEdit };
        for (QLineEdit* field : standaloneFields)
        {
            ks::ui::StyleStandaloneInput(field);
        }
        const QList<QAbstractButton*> actions {m_probeButton, m_rawUpButton,
            m_rawListButton, m_rawPreviewButton, m_rawExportButton, m_rawMoreButton,
            m_deletedScanButton, m_fileBrowseButton, m_extentButton, m_reverseButton};
        for (QAbstractButton* action : actions)
        {
            ks::ui::ApplyFlatButtonTheme(action, ks::ui::FlatButtonTone::Neutral,
                ks::ui::FlatButtonAppearance::Solid);
        }
        ks::ui::ApplyFlatButtonTheme(m_deletedEraseButton, ks::ui::FlatButtonTone::Danger,
            ks::ui::FlatButtonAppearance::Solid);
    }

    void DiskFileSystemForensicsPanel::initializeConnections()
    {
        connect(m_probeButton, &QPushButton::clicked, this, [this]()
        {
            probeCurrentPartition();
        });
        connect(m_rawListButton, &QPushButton::clicked, this, [this]()
        {
            browseRawDirectory();
        });
        connect(m_rawUpButton, &QPushButton::clicked, this, [this]()
        {
            QString path = m_rawPathEdit->text().trimmed();
            path.replace(QChar('/'), QChar('\\'));
            while (path.contains(QStringLiteral("\\\\")))
            {
                path.replace(QStringLiteral("\\\\"), QStringLiteral("\\"));
            }
            if (!path.startsWith(QChar('\\')))
            {
                path.prepend(QChar('\\'));
            }
            if (path.size() > 1 && path.endsWith(QChar('\\')))
            {
                path.chop(1);
            }
            if (path != QStringLiteral("\\"))
            {
                const qsizetype separator = path.lastIndexOf(QChar('\\'));
                path = separator <= 0
                    ? QStringLiteral("\\")
                    : path.left(separator);
                m_rawPathEdit->setText(path);
                browseRawDirectory();
            }
        });
        connect(m_rawPreviewButton, &QPushButton::clicked, this, [this]()
        {
            previewSelectedRawFile();
        });
        connect(m_rawExportButton, &QPushButton::clicked, this, [this]()
        {
            exportSelectedRawFile();
        });
        connect(m_rawPeAction, &QAction::triggered, this, [this]()
        {
            analyzeSelectedRawPe();
        });
        connect(m_rawTable->selectionModel(), &QItemSelectionModel::selectionChanged, this,
            [this]()
            {
                const RawFileEntry* entry = selectedRawEntry();
                const bool fileSelected = entry != nullptr && entry->type != RawFileObjectType::Directory;
                m_rawPreviewButton->setEnabled(!m_busy && fileSelected);
                m_rawExportButton->setEnabled(!m_busy && fileSelected);
                m_rawPeAction->setEnabled(!m_busy && fileSelected);
            });
        ks::ui::InstallKeyboardItemActivation(m_rawTable);
        connect(m_rawTable, &QTableView::doubleClicked, this,
            [this](const QModelIndex& index)
            {
                const RawFileEntry* entry = valueAt(m_rawModel, index);
                if (entry == nullptr) return;
                if (index.column() == 6)
                {
                    if (index.data(Qt::UserRole + 1).toBool() && m_jumpCallback)
                        m_jumpCallback(index.data(Qt::UserRole).toULongLong());
                    return;
                }
                if (entry->type == RawFileObjectType::Directory)
                {
                    m_rawPathEdit->setText(entry->fullPath);
                    browseRawDirectory();
                    return;
                }
                previewSelectedRawFile();
            });
        connect(m_fileBrowseButton, &QPushButton::clicked, this, [this]()
        {
            const QString selected = QFileDialog::getOpenFileName(
                this,
                QStringLiteral("选择要解析物理区间的文件"),
                m_filePathEdit->text());
            if (!selected.isEmpty())
            {
                m_filePathEdit->setText(selected);
            }
        });
        connect(m_extentButton, &QPushButton::clicked, this, [this]()
        {
            resolveCurrentFile();
        });
        connect(m_reverseButton, &QPushButton::clicked, this, [this]()
        {
            reverseLookupCurrentCluster();
        });
        connect(m_deletedScanButton, &QPushButton::clicked, this, [this]()
        {
            scanDeletedEntries();
        });
        connect(m_deletedEraseButton, &QPushButton::clicked, this, [this]()
        {
            eraseSelectedDeletedEntry();
        });
        ks::ui::InstallKeyboardItemActivation(m_probeTable);
        connect(m_probeTable, &QTableWidget::cellDoubleClicked, this,
            [this](const int row, const int column)
        {
            Q_UNUSED(column);
            const QTableWidgetItem* item = m_probeTable->item(row, 2);
            if (item != nullptr && m_jumpCallback)
            {
                m_jumpCallback(item->data(Qt::UserRole).toULongLong());
            }
        });
        ks::ui::InstallKeyboardItemActivation(m_extentTable);
        connect(m_extentTable, &QTableView::doubleClicked, this,
            [this](const QModelIndex& index)
            {
                const PhysicalFileExtent* extent = valueAt(m_extentModel, index);
                if (extent != nullptr && extent->physicalMappingExact && m_jumpCallback)
                    m_jumpCallback(extent->physicalOffset);
            });
        connect(m_deletedTable->selectionModel(), &QItemSelectionModel::selectionChanged, this,
            [this]()
            {
                const DeletedDirectoryEntry* entry = selectedDeletedEntry();
                const bool eligible = entry != nullptr && entry->exactExtents && entry->clustersCurrentlyFree;
                m_deletedEraseButton->setEnabled(!m_busy && eligible);
            });
        ks::ui::InstallKeyboardItemActivation(m_deletedTable);
        connect(m_deletedTable, &QTableView::doubleClicked, this,
            [this](const QModelIndex& index)
            {
                const DeletedDirectoryEntry* entry = valueAt(m_deletedModel, index);
                if (entry == nullptr || !m_jumpCallback) return;
                m_jumpCallback(!entry->extents.empty()
                    ? entry->extents.front().physicalOffset : entry->directoryEntryOffset);
            });
    }

    const RawFileEntry* DiskFileSystemForensicsPanel::selectedRawEntry() const
    {
        return valueAt(m_rawModel, m_rawTable->currentIndex());
    }

    const DeletedDirectoryEntry* DiskFileSystemForensicsPanel::selectedDeletedEntry() const
    {
        return valueAt(m_deletedModel, m_deletedTable->currentIndex());
    }

    void DiskFileSystemForensicsPanel::probeCurrentPartition()
    {
        if (m_busy)
        {
            return;
        }
        const std::optional<DiskForensicsSelection> selection =
            m_selectionProvider ? m_selectionProvider() : std::nullopt;
        if (!selection.has_value())
        {
            QMessageBox::information(
                this,
                QStringLiteral("文件系统取证"),
                QStringLiteral("请先在磁盘图或分区表中选择一个有效分区。"));
            return;
        }

        m_busy = true;
        m_probeButton->setEnabled(false);
        m_probeSummaryLabel->setText(
            QStringLiteral("正在探测 %1 ...").arg(selection->displayText));
        // 探测接口不报告总量也不支持中途停止：忙碌进度与用时，不提供停止。
        m_probeProgressStrip->start(QStringLiteral("正在探测分区文件系统"), 0);
        QPointer<DiskFileSystemForensicsPanel> safeThis(this);
        std::thread([safeThis, selectionValue = *selection]()
        {
            FileSystemProbeResult result =
                DiskFileSystemForensics::probePartition(
                    selectionValue.diskIndex,
                    selectionValue.backend,
                    selectionValue.partitionOffset,
                    selectionValue.partitionLength,
                    selectionValue.logicalSectorSize);
            if (safeThis.isNull())
            {
                return;
            }
            QMetaObject::invokeMethod(
                safeThis.data(),
                [safeThis,
                    selectionValue,
                    result = std::move(result)]() mutable
                {
                    if (!safeThis.isNull())
                    {
                        safeThis->applyProbeResult(
                            selectionValue,
                            std::move(result));
                    }
                },
                Qt::QueuedConnection);
        }).detach();
    }

    void DiskFileSystemForensicsPanel::browseRawDirectory()
    {
        if (m_busy
            || !m_rawSelection.has_value()
            || !supportsRawBrowser(m_rawFileSystem))
        {
            return;
        }
        const QString path = m_rawPathEdit->text().trimmed();
        const DiskForensicsSelection selection = *m_rawSelection;
        const ForensicFileSystemKind fileSystem = m_rawFileSystem;
        m_busy = true;
        m_rawUpButton->setEnabled(false);
        m_rawListButton->setEnabled(false);
        m_rawPreviewButton->setEnabled(false);
        m_rawExportButton->setEnabled(false);
        m_rawPeAction->setEnabled(false);
        m_rawSummaryLabel->setText(
            QStringLiteral("正在解析 %1 的原始目录 %2 ...")
                .arg(selection.displayText)
                .arg(path));
        // 大目录可能需要数秒：复用原始浏览区进度行显示忙碌进度；列目录接口不支持中途停止。
        (void)ks::ui::BeginInlineProgressRun(m_rawProgressStrip, rawListProgressOwner(),
            QStringLiteral("正在读取原始目录"), 0);
        QPointer<DiskFileSystemForensicsPanel> safeThis(this);
        std::thread(
            [safeThis, selection, fileSystem, path]()
            {
                RawDirectoryResult result =
                    DiskRawFileSystemBrowser::listDirectory(
                        selection.diskIndex,
                        selection.backend,
                        selection.partitionOffset,
                        selection.partitionLength,
                        selection.logicalSectorSize,
                        fileSystem,
                        path,
                        4096U);
                if (safeThis.isNull())
                {
                    return;
                }
                QMetaObject::invokeMethod(
                    safeThis.data(),
                    [safeThis,
                        selection,
                        result = std::move(result)]() mutable
                    {
                        if (!safeThis.isNull())
                        {
                            safeThis->applyRawDirectoryResult(
                                selection,
                                std::move(result));
                        }
                    },
                    Qt::QueuedConnection);
            }).detach();
    }

    void DiskFileSystemForensicsPanel::previewSelectedRawFile()
    {
        if (m_busy || !m_rawSelection.has_value())
        {
            return;
        }
        const RawFileEntry* selectedEntry = selectedRawEntry();
        if (selectedEntry == nullptr)
        {
            return;
        }
        const RawFileEntry entry = *selectedEntry;
        if (entry.type == RawFileObjectType::Directory)
        {
            return;
        }
        if (entry.fileSizeBytes == 0U)
        {
            QMessageBox::information(
                this,
                QStringLiteral("原始文件预览"),
                QStringLiteral("该文件长度为 0 字节。"));
            return;
        }
        const DiskForensicsSelection selection = *m_rawSelection;
        const ForensicFileSystemKind fileSystem = m_rawFileSystem;
        const std::uint32_t previewLength =
            static_cast<std::uint32_t>(
                std::min<std::uint64_t>(
                    entry.fileSizeBytes,
                    4096U));
        m_busy = true;
        m_rawListButton->setEnabled(false);
        m_rawPreviewButton->setEnabled(false);
        m_rawExportButton->setEnabled(false);
        m_rawPeAction->setEnabled(false);
        m_rawSummaryLabel->setText(
            QStringLiteral("正在读取 %1 的前 %2 字节 ...")
                .arg(entry.fullPath)
                .arg(previewLength));
        // 读取前需要先在元数据中定位文件，深层路径可能较慢：复用原始浏览区进度行，不提供停止。
        (void)ks::ui::BeginInlineProgressRun(m_rawProgressStrip, rawPreviewProgressOwner(),
            QStringLiteral("正在读取文件开头"), 0);
        QPointer<DiskFileSystemForensicsPanel> safeThis(this);
        std::thread(
            [safeThis,
                selection,
                fileSystem,
                filePath = entry.fullPath,
                previewLength]()
            {
                RawFileReadResult result =
                    DiskRawFileSystemBrowser::readFile(
                        selection.diskIndex,
                        selection.backend,
                        selection.partitionOffset,
                        selection.partitionLength,
                        selection.logicalSectorSize,
                        fileSystem,
                        filePath,
                        0U,
                        previewLength);
                if (safeThis.isNull())
                {
                    return;
                }
                QMetaObject::invokeMethod(
                    safeThis.data(),
                    [safeThis, result = std::move(result)]() mutable
                    {
                        if (!safeThis.isNull())
                        {
                            safeThis->applyRawReadResult(
                                std::move(result));
                        }
                    },
                    Qt::QueuedConnection);
            }).detach();
    }

    void DiskFileSystemForensicsPanel::exportSelectedRawFile()
    {
        if (m_busy || !m_rawSelection.has_value())
        {
            return;
        }
        const RawFileEntry* selectedEntry = selectedRawEntry();
        if (selectedEntry == nullptr)
        {
            return;
        }
        const RawFileEntry entry = *selectedEntry;
        if (entry.type == RawFileObjectType::Directory)
        {
            return;
        }
        const QString destination = QFileDialog::getSaveFileName(
            this,
            QStringLiteral("导出原始文件"),
            entry.name);
        if (destination.isEmpty())
        {
            return;
        }
        const DiskForensicsSelection selection = *m_rawSelection;
        const ForensicFileSystemKind fileSystem = m_rawFileSystem;
        m_busy = true;
        m_rawListButton->setEnabled(false);
        m_rawPreviewButton->setEnabled(false);
        m_rawExportButton->setEnabled(false);
        m_rawPeAction->setEnabled(false);
        m_rawSummaryLabel->setText(
            QStringLiteral("正在导出 %1 ...").arg(entry.fullPath));
        // 字节进度以目录记录的文件大小为初始总量；停止时放弃临时文件，目标路径不变。
        const DiskJobControl control = beginRawTransfer(
            QStringLiteral("正在导出：%1 / %2"),
            entry.fileSizeBytes);
        QPointer<DiskFileSystemForensicsPanel> safeThis(this);
        std::thread(
            [safeThis,
                selection,
                fileSystem,
                source = entry.fullPath,
                destination,
                expectedSize = entry.fileSizeBytes,
                control]()
            {
                RawFileExportOutcome outcome =
                    DiskRawFileTransfer::exportFile(
                        selection.diskIndex,
                        selection.backend,
                        selection.partitionOffset,
                        selection.partitionLength,
                        selection.logicalSectorSize,
                        fileSystem,
                        source,
                        destination,
                        expectedSize,
                        control);
                if (safeThis.isNull())
                {
                    return;
                }
                QMetaObject::invokeMethod(
                    safeThis.data(),
                    [safeThis, outcome = std::move(outcome)]() mutable
                    {
                        if (!safeThis.isNull())
                        {
                            safeThis->applyRawExportResult(
                                std::move(outcome.result),
                                outcome.canceled);
                        }
                    },
                    Qt::QueuedConnection);
            }).detach();
    }

    void DiskFileSystemForensicsPanel::analyzeSelectedRawPe()
    {
        if (m_busy || !m_rawSelection.has_value())
        {
            return;
        }
        const RawFileEntry* selectedEntry = selectedRawEntry();
        if (selectedEntry == nullptr)
        {
            return;
        }
        const RawFileEntry entry = *selectedEntry;
        if (entry.type == RawFileObjectType::Directory)
        {
            return;
        }
        constexpr std::uint64_t kMaximumPeBytes =
            512ULL * 1024ULL * 1024ULL;
        constexpr std::uint32_t kReadChunkBytes =
            4U * 1024U * 1024U;
        if (entry.fileSizeBytes == 0U
            || entry.fileSizeBytes > kMaximumPeBytes
            || entry.fileSizeBytes
                > static_cast<std::uint64_t>(
                    std::numeric_limits<int>::max()))
        {
            QMessageBox::warning(
                this,
                QStringLiteral("原始 PE 分析"),
                QStringLiteral(
                    "PE 字节长度必须在 1 字节到 512 MiB 之间。"));
            return;
        }

        const DiskForensicsSelection selection = *m_rawSelection;
        const ForensicFileSystemKind fileSystem = m_rawFileSystem;
        m_busy = true;
        m_rawListButton->setEnabled(false);
        m_rawPreviewButton->setEnabled(false);
        m_rawExportButton->setEnabled(false);
        m_rawPeAction->setEnabled(false);
        m_rawSummaryLabel->setText(
            QStringLiteral("正在读取并分析原始 PE：%1 ...")
                .arg(entry.fullPath));
        // 分块读取完整文件（每块 4 MiB）并显示字节进度；停止后不做解析。
        const DiskJobControl control = beginRawTransfer(
            QStringLiteral("正在读取原始 PE：%1 / %2"),
            entry.fileSizeBytes);
        QPointer<DiskFileSystemForensicsPanel> safeThis(this);
        std::thread(
            [safeThis,
                selection,
                fileSystem,
                entry,
                control]()
            {
                RawFileReadOutcome readOutcome =
                    DiskRawFileTransfer::readWholeFile(
                        selection.diskIndex,
                        selection.backend,
                        selection.partitionOffset,
                        selection.partitionLength,
                        selection.logicalSectorSize,
                        fileSystem,
                        entry.fullPath,
                        entry.fileSizeBytes,
                        kReadChunkBytes,
                        control);

                // 读取完整且未停止时才解析 PE。
                ks::file::PeAnalysisResult analysis;
                if (readOutcome.errorText.isEmpty() && !readOutcome.canceled)
                {
                    analysis =
                        ks::file::AnalyzePeBytes(readOutcome.bytes);
                }
                if (safeThis.isNull())
                {
                    return;
                }
                QMetaObject::invokeMethod(
                    safeThis.data(),
                    [safeThis,
                        sourcePath = entry.fullPath,
                        readError = readOutcome.errorText,
                        canceled = readOutcome.canceled,
                        fileBytes = std::move(readOutcome.bytes),
                        analysis = std::move(analysis)]() mutable
                    {
                        if (safeThis.isNull())
                        {
                            return;
                        }

                        // 结束进度显示并恢复原始浏览区按钮。
                        safeThis->finishRawTransfer();
                        safeThis->m_busy = false;
                        safeThis->m_rawListButton->setEnabled(
                            safeThis->m_rawSelection.has_value());
                        const RawFileEntry* selectedEntry = safeThis->selectedRawEntry();
                        const bool fileSelected = selectedEntry != nullptr
                            && selectedEntry->type != RawFileObjectType::Directory;
                        safeThis->m_rawPreviewButton->setEnabled(
                            fileSelected);
                        safeThis->m_rawExportButton->setEnabled(
                            fileSelected);
                        safeThis->m_rawPeAction->setEnabled(
                            fileSelected);

                        // 用户停止：只更新摘要，不弹窗。
                        if (canceled)
                        {
                            safeThis->m_rawSummaryLabel->setText(
                                QStringLiteral("已停止读取原始 PE：%1")
                                    .arg(sourcePath));
                            return;
                        }
                        if (!readError.isEmpty())
                        {
                            safeThis->m_rawSummaryLabel->setText(
                                QStringLiteral(
                                    "原始 PE 读取失败：%1")
                                    .arg(readError));
                            QMessageBox::warning(
                                safeThis.data(),
                                QStringLiteral("原始 PE 分析"),
                                readError);
                            return;
                        }

                        // 读取完成：更新摘要并显示分析窗口（窗口实现见 DiskRawPeAnalysisDialog）。
                        safeThis->m_rawSummaryLabel->setText(
                            analysis.success
                                ? QStringLiteral(
                                    "原始 PE 分析完成：%1")
                                    .arg(sourcePath)
                                : QStringLiteral(
                                    "原始 PE 解析失败：%1")
                                    .arg(sourcePath));
                        showRawPeAnalysisDialog(
                            safeThis.data(),
                            sourcePath,
                            fileBytes,
                            analysis);
                    },
                    Qt::QueuedConnection);
            }).detach();
    }

    void DiskFileSystemForensicsPanel::resolveCurrentFile()
    {
        if (m_busy)
        {
            return;
        }
        const QString filePath = m_filePathEdit->text().trimmed();
        if (filePath.isEmpty())
        {
            QMessageBox::information(
                this,
                QStringLiteral("文件物理区间"),
                QStringLiteral("请先选择一个文件。"));
            return;
        }

        m_busy = true;
        m_extentButton->setEnabled(false);
        // 区间查询由系统一次完成，总量未知且不可中途停止：忙碌进度与用时，不提供停止。
        m_extentProgressStrip->start(QStringLiteral("正在解析文件物理区间"), 0);
        QPointer<DiskFileSystemForensicsPanel> safeThis(this);
        std::thread([safeThis, filePath]()
        {
            FileExtentResult result =
                DiskFileSystemForensics::resolveFileExtents(filePath);
            if (safeThis.isNull())
            {
                return;
            }
            QMetaObject::invokeMethod(
                safeThis.data(),
                [safeThis, result = std::move(result)]() mutable
                {
                    if (!safeThis.isNull())
                    {
                        safeThis->applyExtentResult(std::move(result));
                    }
                },
                Qt::QueuedConnection);
        }).detach();
    }

    void DiskFileSystemForensicsPanel::reverseLookupCurrentCluster()
    {
        if (m_busy)
        {
            return;
        }
        // clusterValid：簇号框文本是否合法（十进制，0x 前缀按十六进制）；cluster：要反查的逻辑簇号。
        bool clusterValid = false;
        const std::uint64_t cluster = m_clusterEdit->value(&clusterValid);
        if (!clusterValid)
        {
            QMessageBox::warning(
                this,
                QStringLiteral("簇号反查"),
                QStringLiteral("簇号格式无效。"));
            return;
        }

        const QString volumePath = m_volumePathEdit->text().trimmed();
        m_busy = true;
        m_reverseButton->setEnabled(false);
        // 系统在卷内部查找，进度无法细分：显示忙碌进度与用时，不提供停止。
        m_reverseProgressStrip->start(QStringLiteral("正在反查簇号对应的文件"), 0);
        QPointer<DiskFileSystemForensicsPanel> safeThis(this);
        std::thread([safeThis, volumePath, cluster]()
        {
            ReverseClusterResult result =
                DiskFileSystemForensics::reverseLookupCluster(
                    volumePath,
                    cluster);
            if (safeThis.isNull())
            {
                return;
            }
            QMetaObject::invokeMethod(
                safeThis.data(),
                [safeThis, result = std::move(result)]() mutable
                {
                    if (!safeThis.isNull())
                    {
                        safeThis->applyReverseResult(std::move(result));
                    }
                },
                Qt::QueuedConnection);
        }).detach();
    }

    void DiskFileSystemForensicsPanel::scanDeletedEntries()
    {
        if (m_busy)
        {
            return;
        }
        const std::optional<DiskForensicsSelection> selection =
            m_selectionProvider ? m_selectionProvider() : std::nullopt;
        if (!selection.has_value())
        {
            QMessageBox::information(
                this,
                QStringLiteral("删除目录项取证"),
                QStringLiteral("请先在磁盘图或分区表中选择一个有效分区。"));
            return;
        }

        m_busy = true;
        m_deletedScanButton->setEnabled(false);
        m_deletedEraseButton->setEnabled(false);
        m_deletedSummaryLabel->setText(
            QStringLiteral("正在扫描 %1 的原始目录项 ...")
                .arg(selection->displayText));
        // 目录数量事先未知且扫描接口不支持中途停止：显示忙碌进度与用时。
        m_deletedProgressStrip->start(QStringLiteral("正在扫描删除目录项"), 0);
        QPointer<DiskFileSystemForensicsPanel> safeThis(this);
        std::thread([safeThis, selectionValue = *selection]()
        {
            DeletedEntryScanResult result =
                DiskDeletedEntryForensics::scan(
                    selectionValue.diskIndex,
                    selectionValue.backend,
                    selectionValue.partitionOffset,
                    selectionValue.partitionLength,
                    selectionValue.logicalSectorSize);
            if (safeThis.isNull())
            {
                return;
            }
            QMetaObject::invokeMethod(
                safeThis.data(),
                [safeThis,
                    selectionValue,
                    result = std::move(result)]() mutable
                {
                    if (!safeThis.isNull())
                    {
                        safeThis->applyDeletedResult(
                            selectionValue,
                            std::move(result));
                    }
                },
                Qt::QueuedConnection);
        }).detach();
    }

    void DiskFileSystemForensicsPanel::eraseSelectedDeletedEntry()
    {
        if (m_busy || !m_deletedSelection.has_value())
        {
            return;
        }
        const DeletedDirectoryEntry* selectedEntry = selectedDeletedEntry();
        if (selectedEntry == nullptr)
        {
            return;
        }
        const DeletedDirectoryEntry entry = *selectedEntry;
        const DiskForensicsSelection selection = *m_deletedSelection;
        if (!entry.exactExtents || !entry.clustersCurrentlyFree)
        {
            QMessageBox::warning(
                this,
                QStringLiteral("精确区间擦除"),
                QStringLiteral(
                    "该条目没有同时通过簇链/连续标志、分区边界和当前空闲状态校验，不能擦除。"));
            return;
        }
        if ((selection.capabilityFlags
                & KSWORD_ARK_RAW_DISK_CAP_SYSTEM_DISK) != 0U)
        {
            QMessageBox::critical(
                this,
                QStringLiteral("精确区间擦除"),
                QStringLiteral("系统磁盘上的删除区间擦除被永久阻止。"));
            return;
        }
        if ((selection.capabilityFlags
                & KSWORD_ARK_RAW_DISK_CAP_OFFLINE) == 0U)
        {
            QMessageBox::critical(
                this,
                QStringLiteral("精确区间擦除"),
                QStringLiteral(
                    "目标磁盘必须先在 Windows 磁盘管理中切换为“脱机”。"
                    "这样可以避免文件系统缓存或重新分配与原始写入竞争。"));
            return;
        }

        std::uint64_t totalBytes = 0;
        for (const DeletedFileExtent& extent : entry.extents)
        {
            totalBytes += extent.lengthBytes;
        }
        const QMessageBox::StandardButton warningResult =
            QMessageBox::warning(
                this,
                QStringLiteral("不可逆精确区间擦除"),
                QStringLiteral(
                    "即将对离线磁盘中的 %1 个精确物理区间写零并逐块回读校验，"
                    "共 %2 字节。该操作不可撤销，且删除文件数据将无法恢复。\n\n"
                    "条目：%3/%4\n证据：%5")
                    .arg(entry.extents.size())
                    .arg(static_cast<qulonglong>(totalBytes))
                    .arg(entry.directoryPath)
                    .arg(entry.name)
                    .arg(entry.evidenceText),
                QMessageBox::Yes | QMessageBox::No,
                QMessageBox::No);
        if (warningResult != QMessageBox::Yes)
        {
            return;
        }

        // 最终确认改为直接点击：不再要求输入确认短语，默认聚焦“否”避免误触。
        const auto confirmation = QMessageBox::warning(
            this,
            QStringLiteral("精确区间擦除"),
            QStringLiteral("确认对该文件的物理区间写零？数据将被永久抹除且无法恢复。"),
            QMessageBox::Yes | QMessageBox::No,
            QMessageBox::No);
        if (confirmation != QMessageBox::Yes)
        {
            return;
        }

        m_busy = true;
        m_deletedScanButton->setEnabled(false);
        m_deletedEraseButton->setEnabled(false);
        m_deletedSummaryLabel->setText(
            QStringLiteral("正在写零并回读校验 %1/%2 ...")
                .arg(entry.directoryPath)
                .arg(entry.name));
        // 擦除是写盘且接口不支持中途停止：只显示忙碌进度与用时，不提供停止按钮。
        m_deletedProgressStrip->start(QStringLiteral("正在写零并校验"), 0);
        QPointer<DiskFileSystemForensicsPanel> safeThis(this);
        std::thread([safeThis, selection, entry]()
        {
            ExtentEraseResult result =
                DiskDeletedEntryForensics::eraseExactFreeExtents(
                    selection.diskIndex,
                    selection.backend,
                    selection.logicalSectorSize,
                    KSWORD_ARK_RAW_DISK_FLAG_UI_CONFIRMED_WRITE |
                        KSWORD_ARK_RAW_DISK_FLAG_FUA,
                    entry);
            if (safeThis.isNull())
            {
                return;
            }
            QMetaObject::invokeMethod(
                safeThis.data(),
                [safeThis, result = std::move(result)]() mutable
                {
                    if (!safeThis.isNull())
                    {
                        safeThis->applyEraseResult(std::move(result));
                    }
                },
                Qt::QueuedConnection);
        }).detach();
    }

    void DiskFileSystemForensicsPanel::applyProbeResult(
        DiskForensicsSelection selection,
        FileSystemProbeResult result)
    {
        if (ks::ui::IsTableUiCommitBlockedByContextMenu({m_rawTable, m_probeTable}))
        {
            const QPointer<DiskFileSystemForensicsPanel> safeThis(this);
            ks::ui::DeferTableUiCommitIfContextMenuOpen(this,
                QStringLiteral("disk-forensics-probe-apply"), {m_rawTable, m_probeTable},
                [safeThis, selection = std::move(selection), result = std::move(result)]() mutable
                {
                    if (!safeThis.isNull())
                        safeThis->applyProbeResult(std::move(selection), std::move(result));
                });
            return;
        }

        // 结果真正提交时才结束忙碌进度（右键菜单延后期间保持显示）。
        m_probeProgressStrip->finish();
        m_busy = false;
        m_probeButton->setEnabled(true);
        m_probeTable->setRowCount(0);
        m_rawModel->clearRows();
        m_rawSelection.reset();
        m_rawFileSystem = ForensicFileSystemKind::Unknown;
        m_rawUpButton->setEnabled(false);
        m_rawListButton->setEnabled(false);
        m_rawPreviewButton->setEnabled(false);
        m_rawExportButton->setEnabled(false);
        m_rawPeAction->setEnabled(false);
        if (!result.success)
        {
            m_probeSummaryLabel->setText(
                QStringLiteral("探测失败：%1").arg(result.errorText));
            m_rawSummaryLabel->setText(
                QStringLiteral("原始目录浏览不可用：分区探测未成功。"));
            return;
        }

        m_probeSummaryLabel->setText(
            QStringLiteral(
                "%1 | 扇区=%2 B | 块/簇=%3 B | 容量=%4 B | 能力：%5")
                .arg(result.name)
                .arg(result.logicalSectorSize)
                .arg(result.blockSize)
                .arg(static_cast<qulonglong>(result.totalBytes))
                .arg(result.capabilityText));
        m_probeTable->setRowCount(
            static_cast<int>(result.fields.size()));
        for (int row = 0; row < static_cast<int>(result.fields.size()); ++row)
        {
            const FileSystemProbeField& field =
                result.fields[static_cast<std::size_t>(row)];
            m_probeTable->setItem(row, 0, readOnlyItem(field.name));
            m_probeTable->setItem(row, 1, readOnlyItem(field.value));
            auto* offsetItem = readOnlyItem(hexOffset(field.absoluteOffset));
            offsetItem->setData(
                Qt::UserRole,
                static_cast<qulonglong>(field.absoluteOffset));
            m_probeTable->setItem(row, 2, offsetItem);
            m_probeTable->setItem(
                row,
                3,
                readOnlyItem(QString::number(field.sizeBytes)));
            m_probeTable->setItem(row, 4, readOnlyItem(field.detail));
        }
        m_probeTable->resizeColumnsToContents();

        if (supportsRawBrowser(result.kind))
        {
            m_rawSelection = std::move(selection);
            m_rawFileSystem = result.kind;
            m_rawPathEdit->setText(QStringLiteral("\\"));
            m_rawListButton->setEnabled(true);
            m_rawSummaryLabel->setText(
                QStringLiteral(
                    "%1 已就绪：可直接读取未挂载分区的目录树、文件数据和物理区段。")
                    .arg(result.name));
        }
        else
        {
            m_rawSummaryLabel->setText(
                QStringLiteral(
                    "%1 使用现有专用取证入口；此浏览器面向 ReFS、Ext、"
                    "BtrFS、APFS 与 HFS/HFS+。")
                    .arg(result.name));
        }
    }

    void DiskFileSystemForensicsPanel::applyRawDirectoryResult(
        DiskForensicsSelection selection,
        RawDirectoryResult result)
    {
        if (ks::ui::IsTableUiCommitBlockedByContextMenu({m_rawTable}))
        {
            const QPointer<DiskFileSystemForensicsPanel> safeThis(this);
            ks::ui::DeferTableUiCommitIfContextMenuOpen(this,
                QStringLiteral("disk-forensics-rawdirectory-apply"), {m_rawTable},
                [safeThis, selection = std::move(selection), result = std::move(result)]() mutable
                {
                    if (!safeThis.isNull())
                        safeThis->applyRawDirectoryResult(std::move(selection), std::move(result));
                });
            return;
        }

        // 结果真正提交时才结束本轮列目录进度（右键菜单延后期间保持显示）。
        (void)ks::ui::FinishInlineProgressOwner(m_rawProgressStrip, rawListProgressOwner());
        m_busy = false;
        m_rawModel->clearRows();
        m_rawPreviewButton->setEnabled(false);
        m_rawExportButton->setEnabled(false);
        m_rawPeAction->setEnabled(false);
        if (!result.success)
        {
            m_rawUpButton->setEnabled(
                m_rawPathEdit->text().trimmed() != QStringLiteral("\\"));
            m_rawListButton->setEnabled(
                m_rawSelection.has_value()
                && supportsRawBrowser(m_rawFileSystem));
            m_rawSummaryLabel->setText(
                QStringLiteral("原始目录解析失败：%1")
                    .arg(result.errorText));
            return;
        }

        m_rawSelection = std::move(selection);
        m_rawFileSystem = result.fileSystem;
        m_rawPathEdit->setText(result.canonicalPath);
        m_rawModel->setRows(std::move(result.entries));
        m_rawUpButton->setEnabled(
            result.canonicalPath != QStringLiteral("\\"));
        m_rawListButton->setEnabled(true);
        m_rawSummaryLabel->setText(
            QStringLiteral(
                "%1 | 目录对象=%2 | 扫描记录=%3 | 返回=%4%5")
                .arg(result.fileSystemName)
                .arg(static_cast<qulonglong>(
                    result.directoryObjectId))
                .arg(static_cast<qulonglong>(
                    result.scannedRecords))
                .arg(m_rawModel->rowCount())
                .arg(result.truncated
                    ? QStringLiteral("（已达到显示上限）")
                    : QString()));

    }

    void DiskFileSystemForensicsPanel::applyRawReadResult(
        RawFileReadResult result)
    {
        // 预览读取结束：先收起进度行，再显示结果或失败提示。
        (void)ks::ui::FinishInlineProgressOwner(m_rawProgressStrip, rawPreviewProgressOwner());
        m_busy = false;
        m_rawListButton->setEnabled(m_rawSelection.has_value());
        m_rawUpButton->setEnabled(
            m_rawPathEdit->text().trimmed() != QStringLiteral("\\"));
        const RawFileEntry* selectedEntry = selectedRawEntry();
        const bool fileSelected = selectedEntry != nullptr
            && selectedEntry->type != RawFileObjectType::Directory;
        m_rawPreviewButton->setEnabled(fileSelected);
        m_rawExportButton->setEnabled(fileSelected);
        m_rawPeAction->setEnabled(fileSelected);
        if (!result.success)
        {
            m_rawSummaryLabel->setText(
                QStringLiteral("原始文件读取失败：%1")
                    .arg(result.errorText));
            QMessageBox::warning(
                this,
                QStringLiteral("原始文件预览"),
                result.errorText);
            return;
        }

        m_rawSummaryLabel->setText(
            QStringLiteral(
                "已读取 %1：%2 字节，文件总长 %3 字节。")
                .arg(result.filePath)
                .arg(result.bytes.size())
                .arg(static_cast<qulonglong>(
                    result.fileSizeBytes)));
        QMessageBox preview(this);
        preview.setIcon(QMessageBox::Information);
        preview.setWindowTitle(QStringLiteral("原始文件预览"));
        preview.setText(
            QStringLiteral("%1\n读取 %2 字节；十六进制内容见详细信息。")
                .arg(result.filePath)
                .arg(result.bytes.size()));
        preview.setDetailedText(bytePreview(result.bytes));
        preview.exec();
    }

    void DiskFileSystemForensicsPanel::applyRawExportResult(
        RawFileExportResult result,
        const bool canceled)
    {
        // 结束字节进度显示，再恢复原始浏览区按钮。
        finishRawTransfer();
        m_busy = false;
        m_rawListButton->setEnabled(m_rawSelection.has_value());
        m_rawUpButton->setEnabled(
            m_rawPathEdit->text().trimmed() != QStringLiteral("\\"));
        const RawFileEntry* selectedEntry = selectedRawEntry();
        const bool fileSelected = selectedEntry != nullptr
            && selectedEntry->type != RawFileObjectType::Directory;
        m_rawPreviewButton->setEnabled(fileSelected);
        m_rawExportButton->setEnabled(fileSelected);
        m_rawPeAction->setEnabled(fileSelected);

        // 用户停止：临时文件已放弃，目标路径保持原状，只更新摘要。
        if (canceled)
        {
            m_rawSummaryLabel->setText(
                QStringLiteral("已停止导出 %1，未生成文件。")
                    .arg(result.filePath));
            return;
        }
        if (!result.success)
        {
            m_rawSummaryLabel->setText(
                QStringLiteral("原始文件导出失败：%1")
                    .arg(result.errorText));
            QMessageBox::warning(
                this,
                QStringLiteral("导出原始文件"),
                result.errorText);
            return;
        }
        m_rawSummaryLabel->setText(
            QStringLiteral(
                "导出完成：%1 → %2（%3 字节）")
                .arg(result.filePath)
                .arg(result.destinationPath)
                .arg(static_cast<qulonglong>(
                    result.bytesWritten)));
        QMessageBox::information(
            this,
            QStringLiteral("导出原始文件"),
            m_rawSummaryLabel->text());
    }

    void DiskFileSystemForensicsPanel::applyExtentResult(
        FileExtentResult result)
    {
        if (ks::ui::IsTableUiCommitBlockedByContextMenu({m_extentTable}))
        {
            const QPointer<DiskFileSystemForensicsPanel> safeThis(this);
            ks::ui::DeferTableUiCommitIfContextMenuOpen(this,
                QStringLiteral("disk-forensics-extent-apply"), {m_extentTable},
                [safeThis, result = std::move(result)]() mutable
                {
                    if (!safeThis.isNull())
                        safeThis->applyExtentResult(std::move(result));
                });
            return;
        }

        // 结果真正提交时才结束忙碌进度（右键菜单延后期间保持显示），失败提示弹出前已收起。
        m_extentProgressStrip->finish();
        m_busy = false;
        m_extentButton->setEnabled(true);
        m_extentModel->clearRows();
        if (!result.success)
        {
            QMessageBox::warning(
                this,
                QStringLiteral("文件物理区间"),
                result.errorText);
            return;
        }

        m_extentModel->setRows(std::move(result.extents));
    }

    void DiskFileSystemForensicsPanel::applyReverseResult(
        ReverseClusterResult result)
    {
        if (ks::ui::IsTableUiCommitBlockedByContextMenu({m_reverseTable}))
        {
            const QPointer<DiskFileSystemForensicsPanel> safeThis(this);
            ks::ui::DeferTableUiCommitIfContextMenuOpen(this,
                QStringLiteral("disk-forensics-reverse-apply"), {m_reverseTable},
                [safeThis, result = std::move(result)]() mutable
                {
                    if (!safeThis.isNull())
                        safeThis->applyReverseResult(std::move(result));
                });
            return;
        }

        // 结果真正提交时才结束忙碌进度（右键菜单延后期间保持显示）。
        m_reverseProgressStrip->finish();
        m_busy = false;
        m_reverseButton->setEnabled(true);
        m_reverseModel->clearRows();
        if (!result.success)
        {
            QMessageBox::warning(
                this,
                QStringLiteral("簇号反查"),
                result.errorText);
            return;
        }

        m_reverseModel->setRows(std::move(result.entries));
    }

    void DiskFileSystemForensicsPanel::applyDeletedResult(
        DiskForensicsSelection selection,
        DeletedEntryScanResult result)
    {
        if (ks::ui::IsTableUiCommitBlockedByContextMenu({m_deletedTable}))
        {
            const QPointer<DiskFileSystemForensicsPanel> safeThis(this);
            ks::ui::DeferTableUiCommitIfContextMenuOpen(this,
                QStringLiteral("disk-forensics-deleted-apply"), {m_deletedTable},
                [safeThis, selection = std::move(selection), result = std::move(result)]() mutable
                {
                    if (!safeThis.isNull())
                        safeThis->applyDeletedResult(std::move(selection), std::move(result));
                });
            return;
        }

        // 结果真正提交时才结束忙碌进度（右键菜单延后期间保持显示）。
        m_deletedProgressStrip->finish();
        m_busy = false;
        m_deletedScanButton->setEnabled(true);
        m_deletedEraseButton->setEnabled(false);
        m_deletedModel->clearRows();
        m_deletedSelection.reset();
        if (!result.success)
        {
            m_deletedSummaryLabel->setText(
                QStringLiteral("删除项扫描失败：%1").arg(result.errorText));
            return;
        }

        m_deletedSummaryLabel->setText(result.summaryText);
        m_deletedSelection = std::move(selection);
        m_deletedModel->setRows(std::move(result.entries));
    }

    void DiskFileSystemForensicsPanel::applyEraseResult(
        ExtentEraseResult result)
    {
        // 擦除结束（成功或失败）都先收起忙碌进度。
        m_deletedProgressStrip->finish();
        m_busy = false;
        m_deletedScanButton->setEnabled(true);
        m_deletedEraseButton->setEnabled(false);
        if (!result.success)
        {
            m_deletedSummaryLabel->setText(
                QStringLiteral("精确区间擦除失败：%1")
                    .arg(result.errorText));
            QMessageBox::critical(
                this,
                QStringLiteral("精确区间擦除"),
                result.errorText);
            return;
        }

        m_deletedSummaryLabel->setText(
            QStringLiteral(
                "精确区间擦除完成：%1 个区间，%2 字节均已写零并回读验证。请重新扫描刷新分配状态。")
                .arg(result.extentsErased)
                .arg(static_cast<qulonglong>(result.bytesErased)));
        QMessageBox::information(
            this,
            QStringLiteral("精确区间擦除"),
            m_deletedSummaryLabel->text());
    }
    // beginRawTransfer / applyRawProgress / finishRawTransfer 见 DiskFileSystemForensicsPanel.Progress.cpp。
}
