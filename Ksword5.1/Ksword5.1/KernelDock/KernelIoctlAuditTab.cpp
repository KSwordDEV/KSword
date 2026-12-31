#include "KernelNavigationCatalog.h"
#include "KernelIoctlAuditTab.h"
#include "../UI/TableContextMenu.h"
#include "../UI/PageControlStyle.h"
#include "../UI/ToolbarMetrics.h"

#include "KernelDeviceDriverObjectsWorker.h"
#include "KernelDock.h"
#include "KernelScanProgress.h"
#include "../ArkDriverClient/ArkDriverClient.h"
#include "../UI/DriverUnavailableNotice.h" // 驱动设备打不开时的统一用户说明。
#include "../UI/InlineProgressStrip.h"
#include "../UI/KernelAddressMenuActions.h"
#include "../UI/TableInteractionSupport.h"
#include "../UI/TableHeaderSortingSupport.h"
#include "../UI/TableRowFilterSupport.h"
#include "../UI/VisibleTableWidget.h"
#include "../theme.h"

#include <QAbstractItemView>
#include <QAbstractTableModel>
#include <QSortFilterProxyModel>
#include <QShowEvent>
#include <QEvent>
#include <QTimer>
#include <QHash>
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
#include <QPersistentModelIndex>
#include <QPushButton>
#include <QSet>
#include <QTableView>
#include <QTableWidgetItem>
#include <QTabWidget>
#include <QVBoxLayout>

#include <algorithm>
#include <atomic>
#include <memory>
#include <sstream>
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

    // kIoctlAuditStageCount：刷新分三个阶段——枚举对象命名空间、逐个读取驱动派遣表、读取 IOCTL 注册表。
    constexpr int kIoctlAuditStageCount = 3;

    // 跳转核对用到的列号，必须与 AuditModel::rowTexts 中派遣表、注册表的填列顺序一致。
    constexpr int kDispatchTableKind = 2;      // kDispatchTableKind：m_models / m_filters 中派遣表的下标。
    constexpr int kRegistryTableKind = 3;      // kRegistryTableKind：m_models / m_filters 中注册表的下标。
    constexpr int kDispatchDriverColumn = 0;   // kDispatchDriverColumn：派遣表“DriverObject”列。
    constexpr int kDispatchAddressColumn = 4;  // kDispatchAddressColumn：派遣表“派遣地址”列。
    constexpr int kRegistryHandlerColumn = 4;  // kRegistryHandlerColumn：注册表“Handler”列。
    constexpr int kRegistryNameColumn = 5;     // kRegistryNameColumn：注册表“名称”列。
}

class KernelIoctlAuditTab::AuditModel final : public QAbstractTableModel
{
public:
    explicit AuditModel(int kind, QObject* parent) : QAbstractTableModel(parent), m_kind(kind) {}
    void setHeaders(QStringList headers) { beginResetModel(); m_headers = std::move(headers); endResetModel(); }
    void setSnapshot(std::shared_ptr<const Snapshot> snapshot)
    {
        beginResetModel();
        m_snapshot = std::move(snapshot);
        m_texts.clear();
        endResetModel();
    }
    int rowCount(const QModelIndex& parent = {}) const override
    {
        if (parent.isValid() || !m_snapshot) return 0;
        switch (m_kind)
        {
        case 0: return static_cast<int>(m_snapshot->driverRows.size());
        case 1: return static_cast<int>(m_snapshot->deviceRows.size());
        case 2: return static_cast<int>(m_snapshot->dispatchRows.size());
        case 3: return static_cast<int>(m_snapshot->registryRows.size());
        default: return 0;
        }
    }
    int columnCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : m_headers.size(); }
    QVariant headerData(int section, Qt::Orientation orientation, int role = Qt::DisplayRole) const override
    {
        if (orientation != Qt::Horizontal || section < 0 || section >= m_headers.size()) return {};
        return role == Qt::DisplayRole ? QVariant(m_headers.value(section)) : m_headerRoles.value(section).value(role);
    }
    bool setHeaderData(int section, Qt::Orientation orientation, const QVariant& value, int role) override
    {
        if (orientation != Qt::Horizontal || section < 0 || section >= m_headers.size()) return false;
        if (role == Qt::DisplayRole || role == Qt::EditRole) m_headers[section] = value.toString();
        else m_headerRoles[section][role] = value;
        emit headerDataChanged(orientation, section, section);
        return true;
    }
    void clearFormattedRows()
    {
        m_texts.clear();
        if (rowCount() > 0 && columnCount() > 0)
            emit dataChanged(index(0, 0), index(rowCount() - 1, columnCount() - 1), {Qt::DisplayRole, Qt::ToolTipRole});
    }
    QVariant data(const QModelIndex& index, int role = Qt::DisplayRole) const override
    {
        if (!index.isValid() || index.row() < 0 || index.row() >= rowCount() || index.column() < 0 || index.column() >= columnCount()) return {};
        if (role == Qt::UserRole) return index.row();
        if (role != Qt::DisplayRole && role != Qt::ToolTipRole) return {};
        return rowTexts(index.row()).value(index.column());
    }
    bool matches(int row, const QString& needle) const
    {
        if (needle.isEmpty()) return true;
        for (const auto& value : rowTexts(row)) if (value.contains(needle, Qt::CaseInsensitive)) return true;
        return false;
    }
private:
    const QStringList& rowTexts(int sourceRow) const
    {
        auto found = m_texts.constFind(sourceRow);
        if (found != m_texts.cend()) return found.value();
        QStringList values;
        switch (m_kind)
        {
        case 0:
        {
            const auto& row = m_snapshot->driverRows.at(static_cast<std::size_t>(sourceRow));
QString statusText;

        if (!row.status.isEmpty())

        {

            statusText = kernelText(

                "kernel.ioctl_audit.query.failed",

                QStringLiteral("查询失败：%1")).arg(row.status);

        }

        else if (row.queryStatus == KSWORD_ARK_DRIVER_OBJECT_QUERY_STATUS_PARTIAL)

        {

            statusText = kernelText("kernel.ioctl_audit.query.partial", QStringLiteral("部分结果"));

        }

        else if (row.queryStatus == KSWORD_ARK_DRIVER_OBJECT_QUERY_STATUS_OK)

        {

            statusText = kernelText("kernel.ioctl_audit.query.ok", QStringLiteral("正常"));

        }

        else

        {

            statusText = QStringLiteral("QueryStatus=%1").arg(row.queryStatus);

        }
            values = { row.driverName,
                hex64(row.driverObjectAddress),
                hex64(row.driverStart),
                hex32(row.driverSize),
                hex32(row.driverFlags),


            QStringLiteral("%1/%2").arg(row.returnedDeviceCount).arg(row.totalDeviceCount),
                QString::number(row.majorFunctionCount),
                statusText,
                hex32(static_cast<std::uint32_t>(row.lastStatus)) };
            break;
        }
        case 1:
        {
            const auto& row = m_snapshot->deviceRows.at(static_cast<std::size_t>(sourceRow));
const QString relation = row.relationDepth == 0

            ? kernelText("kernel.ioctl_audit.device.root", QStringLiteral("根设备"))

            : kernelText("kernel.ioctl_audit.device.attached", QStringLiteral("附加 +%1")).arg(row.relationDepth);
            values = { row.driverName,
                relation,
                hex64(row.deviceObjectAddress),
                row.deviceName.isEmpty()

            ? kernelText("kernel.ioctl_audit.device.unnamed", QStringLiteral("（未命名）"))

            : row.deviceName,
                hex32(row.deviceType),
                hex32(row.flags),
                hex32(row.characteristics),
                QString::number(row.stackSize),
                hex64(row.rootDeviceObjectAddress),
                hex64(row.nextDeviceObjectAddress),
                hex64(row.attachedDeviceObjectAddress),
                hex64(row.ownerDriverObjectAddress),
                hex32(static_cast<std::uint32_t>(row.nameStatus)) };
            break;
        }
        case 2:
        {
            const auto& row = m_snapshot->dispatchRows.at(static_cast<std::size_t>(sourceRow));
QString dispatchStatus = (row.flags & KSWORD_ARK_DRIVER_DISPATCH_FLAG_OWN_IMAGE) != 0U

            ? kernelText("kernel.ioctl_audit.dispatch.own_image", QStringLiteral("本驱动镜像"))

            : ((row.flags & KSWORD_ARK_DRIVER_DISPATCH_FLAG_MODULE_RESOLVED) != 0U

                ? kernelText("kernel.ioctl_audit.dispatch.external_module", QStringLiteral("外部模块"))

                : kernelText("kernel.ioctl_audit.dispatch.unresolved", QStringLiteral("模块未解析")));

        if (row.isStartIo && row.startIoState == KSWORD_ARK_DRIVER_START_IO_STATE_NULL)

        {

            dispatchStatus = kernelText("kernel.ioctl_audit.dispatch.start_io_null", QStringLiteral("空值（未使用 StartIo）"));

        }

        else if (row.isStartIo && row.startIoState == KSWORD_ARK_DRIVER_START_IO_STATE_READ_FAILED)

        {

            dispatchStatus = kernelText("kernel.ioctl_audit.dispatch.start_io_read_failed", QStringLiteral("读取失败"));

        }

        const bool hasStartIoAddress = row.isStartIo && row.startIoState == KSWORD_ARK_DRIVER_START_IO_STATE_PRESENT;
            values = { row.driverName,
                hex64(row.driverObjectAddress),
                row.isStartIo

            ? QStringLiteral("DriverStartIo")

            : majorFunctionName(row.majorFunction),
                row.isStartIo

            ? QStringLiteral("-")

            : QString::number(row.majorFunction),
                row.isStartIo && !hasStartIoAddress

            ? QStringLiteral("-")

            : hex64(row.dispatchAddress),
                row.isStartIo && !hasStartIoAddress

            ? QStringLiteral("-")

            : hex64(row.moduleBase),
                row.moduleName.isEmpty() ? QStringLiteral("-") : row.moduleName,
                hex32(row.flags),
                dispatchStatus };
            break;
        }
        case 3:
        {
            const auto& row = m_snapshot->registryRows.at(static_cast<std::size_t>(sourceRow));

            values = { hex32(row.ioControlCode),
                QString::number(row.functionNumber),
                QStringLiteral("%1 / %2").arg(row.method).arg(row.access),
                hex64(row.requiredCapability),
                hex64(row.handlerAddress),
                QString::fromStdString(row.name),
                hex32(row.flags) };
            break;
        }
        }
        return m_texts.insert(sourceRow, std::move(values)).value();
    }
    int m_kind = 0;
    QStringList m_headers;
    QHash<int, QHash<int, QVariant>> m_headerRoles;
    std::shared_ptr<const Snapshot> m_snapshot;
    mutable QHash<int, QStringList> m_texts;
};

class KernelIoctlAuditTab::AuditFilter final : public QSortFilterProxyModel
{
public:
    explicit AuditFilter(AuditModel* source, QObject* parent) : QSortFilterProxyModel(parent), m_source(source)
    {
        // QTableWidgetItem text ordering is a case-sensitive locale comparison.
        // Preserve its one-shot policy instead of re-sorting on each source edit.
        setDynamicSortFilter(false);
        setSortRole(Qt::DisplayRole);
        setSortCaseSensitivity(Qt::CaseSensitive);
        setSortLocaleAware(true);
        setSourceModel(source);
    }
    void setNeedle(const QString& needle)
    {
        if (m_needle == needle) return;
        m_needle = needle;
        invalidateFilter();
    }
protected:
    bool filterAcceptsRow(int sourceRow, const QModelIndex&) const override { return m_source->matches(sourceRow, m_needle); }
private:
    AuditModel* m_source = nullptr;
    QString m_needle;
};

KernelIoctlAuditTab::KernelIoctlAuditTab(QWidget* parent)
    : QWidget(parent)
{
    initializeUi();
}

void KernelIoctlAuditTab::requestInitialRefresh()
{
    if (m_initialRefreshRequested)
    {
        return;
    }

    m_initialRefreshRequested = true;
    refreshAsync();
}

void KernelIoctlAuditTab::initializeUi()
{
    auto* rootLayout = new QVBoxLayout(this);
    rootLayout->setContentsMargins(6, 6, 6, 6);
    rootLayout->setSpacing(5);

    // 查询头与结果页签组成一个连续区域，外围留白仍只由根布局提供。
    auto* resultGroup = new QWidget(this);
    auto* resultLayout = new QVBoxLayout(resultGroup);
    resultLayout->setContentsMargins(0, 0, 0, 0);
    resultLayout->setSpacing(0);
    rootLayout->addWidget(resultGroup, 1);
    auto* queryHeader = new QWidget(resultGroup);
    // headerLayout：查询头纵向两行——工具行在上，刷新进度行在下；进度行隐藏时不占位，外边距与原工具行一致。
    auto* headerLayout = new QVBoxLayout(queryHeader);
    headerLayout->setContentsMargins(8, 4, 8, 4);
    headerLayout->setSpacing(4);
    auto* toolbar = new QHBoxLayout();
    toolbar->setContentsMargins(0, 0, 0, 0);
    headerLayout->addLayout(toolbar);
    m_refreshButton = new QPushButton(kernelText("kernel.ioctl_audit.refresh", QStringLiteral("刷新派遣表")), this);
    // 逐页引导目标：IOCTL 派遣表刷新按钮。
    m_refreshButton->setProperty("ks_tour_target", QStringLiteral("ks_kernel_ioctl_audit_refresh"));
    m_refreshButton->setStyleSheet(buttonStyle());
    m_filterEdit = new QLineEdit(this);
    ks::ui::StyleSearchField(m_filterEdit);
    m_filterEdit->setClearButtonEnabled(true);
    m_filterEdit->setPlaceholderText(kernelText(
        "kernel.ioctl_audit.filter.placeholder",
        QStringLiteral("筛选驱动、设备、MajorFunction 或地址...")));
    m_filterEdit->setMinimumWidth(280);
    m_clearFilterButton = new QPushButton(
        kernelText("kernel.ioctl_audit.filter.clear", QStringLiteral("清除筛选")),
        this);
    m_clearFilterButton->setStyleSheet(buttonStyle());
    m_statusLabel = new QLabel(kernelText("kernel.ioctl_audit.loading", QStringLiteral("正在加载全局 DriverObject 与 KswordARK IOCTL registry...")), this);
    m_statusLabel->setStyleSheet(QStringLiteral("color:%1;font-weight:600;").arg(KswordTheme::TextSecondaryHex()));
    toolbar->addWidget(m_refreshButton);
    toolbar->addWidget(m_filterEdit);
    toolbar->addWidget(m_clearFilterButton);
    toolbar->addWidget(m_statusLabel, 1);
    ks::ui::NormalizeToolbarRow(toolbar);

    // 刷新进度行：留在查询头内部，与工具行同底色，结果页签仍与查询头连成一组。
    // 取消只丢弃本次未完成的查询，表格保留上次结果。
    m_progressStrip = new ks::ui::InlineProgressStrip(queryHeader);
    m_progressStrip->setCancelToolTip(ks::i18n::sourceText(QStringLiteral("停止刷新，表格保留上次结果")));
    headerLayout->addWidget(m_progressStrip);
    resultLayout->addWidget(queryHeader);

    m_innerTabs = new QTabWidget(this);
    // 逐页引导目标：四种视图页签。
    m_innerTabs->setProperty("ks_tour_target", QStringLiteral("ks_kernel_ioctl_audit_tabs"));
    ks::ui::StyleJoinedResultTabs(m_innerTabs, queryHeader);
    m_driverPage = new QWidget(m_innerTabs);
    m_devicePage = new QWidget(m_innerTabs);
    m_dispatchPage = new QWidget(m_innerTabs);
    m_registryPage = new QWidget(m_innerTabs);
    m_driverTable = new ks::ui::TableActionTableView(m_driverPage);
    // 全局驱动对象清单需要留存新增和消失对象。
    ks::ui::SetTableActionBarMode(m_driverTable, ks::ui::TableActionBarMode::Full);
    m_deviceTable = new ks::ui::TableActionTableView(m_devicePage);
    // 全局设备链是现场枚举，保留完整快照比较。
    ks::ui::SetTableActionBarMode(m_deviceTable, ks::ui::TableActionBarMode::Full);
    m_dispatchTable = new ks::ui::TableActionTableView(m_dispatchPage);
    // MajorFunction 地址变化是核心排查目标。
    ks::ui::SetTableActionBarMode(m_dispatchTable, ks::ui::TableActionBarMode::Full);
    m_registryTable = new ks::ui::TableActionTableView(m_registryPage);
    // 自身 IOCTL 注册清单是静态协议映射，不需要快照对比。
    ks::ui::SetTableActionBarMode(m_registryTable, ks::ui::TableActionBarMode::None);
    const std::array<QTableView*, 4> tables{m_driverTable, m_deviceTable, m_dispatchTable, m_registryTable};
    for (std::size_t index = 0; index < tables.size(); ++index)
    {
        m_models[index] = new AuditModel(static_cast<int>(index), tables[index]);
        m_filters[index] = new AuditFilter(m_models[index], tables[index]);
        tables[index]->setModel(m_filters[index]);
        ks::ui::InstallTableHeaderClickSorting(tables[index]);
        ks::ui::SetTableRowFilterBusinessOwnership(tables[index], ks::ui::TableRowFilterBusinessOwnership::ExclusiveSharedIdentity);
        tables[index]->horizontalHeader()->setResizeContentsPrecision(100);
    }
    for (QTableView* table : {m_driverTable, m_deviceTable, m_dispatchTable, m_registryTable})
    {
        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        table->setSelectionMode(QAbstractItemView::ExtendedSelection);
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table->setAlternatingRowColors(true);
        table->setContextMenuPolicy(Qt::CustomContextMenu);
        table->setStyleSheet(QStringLiteral("QTableView{background:transparent;color:%1;}" ).arg(KswordTheme::TextPrimaryHex()));
        table->horizontalHeader()->setStyleSheet(headerStyle());
        table->horizontalHeader()->setStretchLastSection(true);
        table->verticalHeader()->setVisible(false);
    }
    m_models[0]->setHeaders({
        kernelText("kernel.ioctl_audit.header.driver", QStringLiteral("DriverObject")),
        kernelText("kernel.ioctl_audit.header.object_address", QStringLiteral("对象地址")),
        QStringLiteral("DriverStart"),
        kernelText("kernel.ioctl_audit.header.image_size", QStringLiteral("镜像大小")),
        kernelText("kernel.ioctl_audit.header.flags", QStringLiteral("Flags")),
        kernelText("kernel.ioctl_audit.header.devices", QStringLiteral("设备数")),
        kernelText("kernel.ioctl_audit.header.major_count", QStringLiteral("MajorFunction 数")),
        kernelText("kernel.ioctl_audit.header.query_status", QStringLiteral("查询状态")),
        QStringLiteral("NTSTATUS")});
    m_models[1]->setHeaders({
        kernelText("kernel.ioctl_audit.header.driver", QStringLiteral("DriverObject")),
        kernelText("kernel.ioctl_audit.header.relation", QStringLiteral("关系")),
        QStringLiteral("DeviceObject"),
        kernelText("kernel.ioctl_audit.header.device_name", QStringLiteral("设备名称")),
        kernelText("kernel.ioctl_audit.header.device_type", QStringLiteral("设备类型")),
        kernelText("kernel.ioctl_audit.header.flags", QStringLiteral("Flags")),
        QStringLiteral("Characteristics"),
        QStringLiteral("StackSize"),
        QStringLiteral("RootDevice"),
        QStringLiteral("NextDevice"),
        QStringLiteral("AttachedDevice"),
        kernelText("kernel.ioctl_audit.header.owner_driver", QStringLiteral("归属 DriverObject")),
        QStringLiteral("NameStatus")});
    m_models[2]->setHeaders({
        kernelText("kernel.ioctl_audit.header.driver", QStringLiteral("DriverObject")),
        kernelText("kernel.ioctl_audit.header.object_address", QStringLiteral("对象地址")),
        kernelText("kernel.ioctl_audit.header.major", QStringLiteral("MajorFunction")),
        kernelText("kernel.ioctl_audit.header.index", QStringLiteral("编号")),
        kernelText("kernel.ioctl_audit.header.dispatch", QStringLiteral("派遣地址")),
        kernelText("kernel.ioctl_audit.header.module_base", QStringLiteral("模块基址")),
        kernelText("kernel.ioctl_audit.header.module", QStringLiteral("归属模块")),
        kernelText("kernel.ioctl_audit.header.flags", QStringLiteral("Flags")),
        kernelText("kernel.ioctl_audit.header.status", QStringLiteral("状态"))});
    m_models[3]->setHeaders({
        kernelText("kernel.ioctl_audit.header.code", QStringLiteral("控制码")),
        kernelText("kernel.ioctl_audit.header.function", QStringLiteral("Function")),
        kernelText("kernel.ioctl_audit.header.method_access", QStringLiteral("Method/Access")),
        kernelText("kernel.ioctl_audit.header.capability", QStringLiteral("能力门槛")),
        kernelText("kernel.ioctl_audit.header.handler", QStringLiteral("Handler")),
        kernelText("kernel.ioctl_audit.header.name", QStringLiteral("名称")),
        kernelText("kernel.ioctl_audit.header.flags", QStringLiteral("Flags"))});

    auto* driverLayout = new QVBoxLayout(m_driverPage);
    driverLayout->setContentsMargins(2, 2, 2, 2);
    driverLayout->addWidget(m_driverTable);
    auto* deviceLayout = new QVBoxLayout(m_devicePage);
    deviceLayout->setContentsMargins(2, 2, 2, 2);
    deviceLayout->addWidget(m_deviceTable);
    auto* dispatchLayout = new QVBoxLayout(m_dispatchPage);
    dispatchLayout->setContentsMargins(2, 2, 2, 2);
    dispatchLayout->addWidget(m_dispatchTable);
    auto* registryLayout = new QVBoxLayout(m_registryPage);
    registryLayout->setContentsMargins(2, 2, 2, 2);
    registryLayout->addWidget(m_registryTable);
    ksword::kernel_navigation::addTab(m_innerTabs, m_driverPage,
        "object.ioctl.drivers");
    ksword::kernel_navigation::addTab(m_innerTabs, m_devicePage,
        "object.ioctl.devices");
    ksword::kernel_navigation::addTab(m_innerTabs, m_dispatchPage,
        "object.ioctl.dispatch");
    ksword::kernel_navigation::addTab(m_innerTabs, m_registryPage,
        "object.ioctl.registry");
    resultLayout->addWidget(m_innerTabs, 1);

    connect(m_refreshButton, &QPushButton::clicked, this, [this]() { refreshAsync(); });
    m_filterTimer = new QTimer(this);
    m_filterTimer->setSingleShot(true);
    m_filterTimer->setInterval(120);
    connect(m_filterTimer, &QTimer::timeout, this, [this]() { applyFilter(); });
    connect(m_filterEdit, &QLineEdit::textChanged, this, [this]() { m_filterTimer->start(); });
    connect(m_innerTabs, &QTabWidget::currentChanged, this, [this]() { applyFilter(); });
    connect(m_clearFilterButton, &QPushButton::clicked, m_filterEdit, &QLineEdit::clear);
    connect(m_driverTable, &QTableView::customContextMenuRequested, this, [this](const QPoint& position) {
        showCopyMenu(m_driverTable, position);
    });
    connect(m_deviceTable, &QTableView::customContextMenuRequested, this, [this](const QPoint& position) {
        showCopyMenu(m_deviceTable, position);
    });
    connect(m_dispatchTable, &QTableView::customContextMenuRequested, this, [this](const QPoint& position) {
        showCopyMenu(m_dispatchTable, position);
    });
    connect(m_registryTable, &QTableView::customContextMenuRequested, this, [this](const QPoint& position) {
        showCopyMenu(m_registryTable, position);
    });
    // 派遣表与注册表原本双击没有动作；双击一行只读打开该行地址的反汇编。
    connect(m_dispatchTable, &QTableView::doubleClicked, this, [this](const QModelIndex& index) {
        openDisassemblyForIndex(m_dispatchTable, index);
    });
    connect(m_registryTable, &QTableView::doubleClicked, this, [this](const QModelIndex& index) {
        openDisassemblyForIndex(m_registryTable, index);
    });
}

void KernelIoctlAuditTab::refreshAsync()
{
    if (m_refreshRunning)
    {
        return;
    }
    m_refreshRunning = true;
    m_refreshButton->setEnabled(false);
    m_statusLabel->setText(kernelText("kernel.ioctl_audit.refreshing", QStringLiteral("正在枚举 DriverObject 派遣入口并读取 IOCTL registry...")));

    // 刷新进度：命名空间枚举（总量未知）→ 逐个 DriverObject 串行查询（已完成/总数）→ IOCTL 注册表。
    const std::uint64_t progressGeneration = ksword::kernel_progress::beginStripRun(
        m_progressStrip,
        QStringLiteral("正在枚举对象命名空间"),
        0);
    ksword::kernel_progress::ThrottledProgressRelay progressRelay(
        m_progressStrip,
        progressGeneration,
        kIoctlAuditStageCount);

    // cancelFlag：本轮取消标志；工作线程在每个 DriverObject 查询前检查，取消后丢弃本轮结果。
    const auto cancelFlag = std::make_shared<std::atomic_bool>(false);
    if (m_progressStrip != nullptr)
    {
        ks::ui::InlineProgressStrip* const progressStrip = m_progressStrip;
        m_progressStrip->setCancelHandler([cancelFlag, progressStrip]()
        {
            // 正在进行的单个查询无法中断：提示会在当前查询结束后停止。
            cancelFlag->store(true);
            progressStrip->setStage(QStringLiteral("正在取消，等待当前查询结束"));
        });
    }

    QPointer<KernelIoctlAuditTab> safeThis(this);
    std::thread([safeThis, progressRelay, progressGeneration, cancelFlag]() mutable {
        Snapshot snapshot;
        std::vector<KernelDeviceDriverObjectEntry> objectRows;
        QString workerError;
        // cancelled：本轮是否在完成前被用户取消。
        bool cancelled = false;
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
            for (unsigned attempt = 0; attempt < 2 && !cancelled; ++attempt)
            {
                // 第二轮只在模块列表于批量查询期间变化时发生，阶段文字说明计数为何从头开始。
                const QString stageSource = attempt == 0
                    ? QStringLiteral("正在读取驱动派遣表")
                    : QStringLiteral("模块列表已变化，正在重新读取");
                for (qsizetype driverIndex = 0; driverIndex < driverPaths.size(); ++driverIndex)
                {
                    // 每个 DriverObject 查询前检查取消，并报告已完成数量。
                    if (cancelFlag->load())
                    {
                        cancelled = true;
                        break;
                    }
                    progressRelay.report(static_cast<qint64>(driverIndex), driverTotal, stageSource, 1);
                    const QString& driverPath = driverPaths.at(driverIndex);

                    DriverRow driverRow;
                    driverRow.driverName = driverPath;
                    const std::wstring driverName = driverPath.toStdWString();
                    const ksword::ark::DriverObjectQueryResult query = client.queryDriverObject(driverName, KSWORD_ARK_DRIVER_OBJECT_QUERY_FLAG_INCLUDE_ALL,
                        KSWORD_ARK_DRIVER_DEVICE_LIMIT_DEFAULT, KSWORD_ARK_DRIVER_ATTACHED_LIMIT_DEFAULT, &moduleSnapshot);
                    if (!query.io.ok)
                    {
                        ++snapshot.queryFailureCount;
                        driverRow.lastStatus = static_cast<std::int32_t>(query.lastStatus);
                        // driverIssueText：打不开驱动设备时的统一用户说明；空串时沿用原有诊断串。
                        const QString driverIssueText = ks::ui::DriverAccessIssueText(query.io);
                        driverRow.status = !driverIssueText.isEmpty()
                            ? driverIssueText
                            : query.io.message.empty()
                            ? QStringLiteral("DriverObject 查询失败")
                            : QString::fromStdString(query.io.message);
                        snapshot.driverRows.push_back(std::move(driverRow));
                        continue;
                    }

                    driverRow.driverObjectAddress = query.driverObjectAddress;
                    driverRow.driverStart = query.driverStart;
                    driverRow.driverSize = query.driverSize;
                    driverRow.driverFlags = query.driverFlags;
                    driverRow.majorFunctionCount = query.majorFunctionCount;
                    driverRow.returnedDeviceCount = query.returnedDeviceCount;
                    driverRow.totalDeviceCount = query.totalDeviceCount;
                    driverRow.queryStatus = query.queryStatus;
                    driverRow.lastStatus = static_cast<std::int32_t>(query.lastStatus);
                    if (query.queryStatus == KSWORD_ARK_DRIVER_OBJECT_QUERY_STATUS_PARTIAL)
                    {
                        ++snapshot.partialDriverCount;
                    }
                    snapshot.driverRows.push_back(std::move(driverRow));

                    for (const ksword::ark::DriverDeviceEntry& device : query.devices)
                    {
                        DeviceRow row;
                        row.driverName = driverPath;
                        row.deviceName = QString::fromStdWString(device.deviceName);
                        row.relationDepth = device.relationDepth;
                        row.deviceType = device.deviceType;
                        row.flags = device.flags;
                        row.characteristics = device.characteristics;
                        row.stackSize = device.stackSize;
                        row.nameStatus = static_cast<std::int32_t>(device.nameStatus);
                        row.rootDeviceObjectAddress = device.rootDeviceObjectAddress;
                        row.deviceObjectAddress = device.deviceObjectAddress;
                        row.nextDeviceObjectAddress = device.nextDeviceObjectAddress;
                        row.attachedDeviceObjectAddress = device.attachedDeviceObjectAddress;
                        row.ownerDriverObjectAddress = device.driverObjectAddress;
                        snapshot.deviceRows.push_back(std::move(row));
                    }
                    for (const ksword::ark::DriverMajorFunctionEntry& major : query.majorFunctions)
                    {
                        DispatchRow row;
                        row.driverName = driverPath;
                        row.driverObjectAddress = query.driverObjectAddress;
                        row.majorFunction = major.majorFunction;
                        row.dispatchAddress = major.dispatchAddress;
                        row.moduleBase = major.moduleBase;
                        row.moduleName = QString::fromStdWString(major.moduleName);
                        row.flags = major.flags;
                        snapshot.dispatchRows.push_back(std::move(row));
                    }
                    if (query.startIo.state != KSWORD_ARK_DRIVER_START_IO_STATE_NOT_QUERIED)
                    {
                        DispatchRow row;
                        row.driverName = driverPath;
                        row.driverObjectAddress = query.driverObjectAddress;
                        row.dispatchAddress = query.startIo.address;
                        row.moduleBase = query.startIo.moduleBase;
                        row.moduleName = QString::fromStdWString(query.startIo.moduleName);
                        row.flags = query.startIo.flags;
                        row.isStartIo = true;
                        row.startIoState = query.startIo.state;
                        snapshot.dispatchRows.push_back(std::move(row));
                    }
                }
                // 取消后不再做批后校验与重试，本轮结果整体丢弃。
                if (cancelled)
                {
                    break;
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

        // DriverObject 阶段结束后再检查一次取消，避免取消后仍去读注册表。
        cancelled = cancelled || cancelFlag->load();
        if (!cancelled)
        {
            // 第 3 阶段：读取 KswordARK 自身的 IOCTL 注册表，单次查询没有计数。
            progressRelay.report(0, 0, QStringLiteral("正在读取 IOCTL 注册表"), 2);
            const ksword::ark::IoctlRegistryQueryResult registry = client.queryIoctlRegistry();
            snapshot.registryOk = registry.io.ok;
            snapshot.registryTotal = registry.totalCount;
            snapshot.registryDuplicate = registry.duplicateCount;
            snapshot.registryRows = registry.entries;
            if (!registry.io.ok && snapshot.errorText.isEmpty())
            {
                // registryIssueText：打不开驱动设备时的统一用户说明；空串时沿用原有诊断串。
                const QString registryIssueText = ks::ui::DriverAccessIssueText(registry.io);
                snapshot.errorText = !registryIssueText.isEmpty()
                    ? registryIssueText
                    : registry.io.message.empty()
                    ? QStringLiteral("KswordARK IOCTL registry 查询失败")
                    : QString::fromStdString(registry.io.message);
            }
        }

        if (safeThis == nullptr)
        {
            return;
        }
        QMetaObject::invokeMethod(safeThis, [safeThis, progressGeneration, cancelled, snapshot = std::move(snapshot)]() mutable {
            if (safeThis == nullptr)
            {
                return;
            }
            // 结果（完成、失败或取消）已回到 UI 线程：先结束本轮进度行。
            ksword::kernel_progress::finishStripRun(safeThis->m_progressStrip, progressGeneration);
            if (cancelled)
            {
                // 取消：丢弃本轮未完成的数据，表格与统计保留上次结果，只解除刷新锁并说明状态。
                safeThis->m_refreshRunning = false;
                safeThis->m_refreshButton->setEnabled(true);
                safeThis->m_statusLabel->setText(safeThis->m_snapshot != nullptr
                    ? ks::i18n::sourceText(QStringLiteral("已取消刷新，保留上次结果"))
                    : ks::i18n::sourceText(QStringLiteral("已取消刷新")));
                return;
            }
            if (safeThis != nullptr)
            {
                safeThis->applySnapshot(std::move(snapshot));
            }
        }, Qt::QueuedConnection);
    }).detach();
}

void KernelIoctlAuditTab::applySnapshot(Snapshot snapshot)
{
    const QPointer<KernelIoctlAuditTab> safeThis(this);
    if (ks::ui::DeferTableUiCommitIfContextMenuOpen(
        this,
        QStringLiteral("kernel-ioctl-audit-snapshot"),
        { m_driverTable, m_deviceTable, m_dispatchTable, m_registryTable },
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
    m_queryFailureCount = snapshot.queryFailureCount;
    m_partialDriverCount = snapshot.partialDriverCount;
    m_registryTotal = snapshot.registryTotal;
    m_registryDuplicate = snapshot.registryDuplicate;
    m_registryOk = snapshot.registryOk;
    m_errorText = snapshot.errorText;
    m_snapshot = std::make_shared<const Snapshot>(std::move(snapshot));
    populateTables();
}

QString KernelIoctlAuditTab::hex64(const std::uint64_t value)
{
    return QStringLiteral("0x%1").arg(value, 16, 16, QLatin1Char('0'));
}

QString KernelIoctlAuditTab::hex32(const std::uint32_t value)
{
    return QStringLiteral("0x%1").arg(value, 8, 16, QLatin1Char('0'));
}

QString KernelIoctlAuditTab::majorFunctionName(const std::uint32_t value)
{
    switch (value)
    {
    case 0x00: return QStringLiteral("IRP_MJ_CREATE");
    case 0x01: return QStringLiteral("IRP_MJ_CREATE_NAMED_PIPE");
    case 0x02: return QStringLiteral("IRP_MJ_CLOSE");
    case 0x03: return QStringLiteral("IRP_MJ_READ");
    case 0x04: return QStringLiteral("IRP_MJ_WRITE");
    case 0x05: return QStringLiteral("IRP_MJ_QUERY_INFORMATION");
    case 0x06: return QStringLiteral("IRP_MJ_SET_INFORMATION");
    case 0x07: return QStringLiteral("IRP_MJ_QUERY_EA");
    case 0x08: return QStringLiteral("IRP_MJ_SET_EA");
    case 0x09: return QStringLiteral("IRP_MJ_FLUSH_BUFFERS");
    case 0x0A: return QStringLiteral("IRP_MJ_QUERY_VOLUME_INFORMATION");
    case 0x0B: return QStringLiteral("IRP_MJ_SET_VOLUME_INFORMATION");
    case 0x0C: return QStringLiteral("IRP_MJ_DIRECTORY_CONTROL");
    case 0x0D: return QStringLiteral("IRP_MJ_FILE_SYSTEM_CONTROL");
    case 0x0E: return QStringLiteral("IRP_MJ_DEVICE_CONTROL");
    case 0x0F: return QStringLiteral("IRP_MJ_INTERNAL_DEVICE_CONTROL");
    case 0x10: return QStringLiteral("IRP_MJ_SHUTDOWN");
    case 0x11: return QStringLiteral("IRP_MJ_LOCK_CONTROL");
    case 0x12: return QStringLiteral("IRP_MJ_CLEANUP");
    case 0x13: return QStringLiteral("IRP_MJ_CREATE_MAILSLOT");
    case 0x14: return QStringLiteral("IRP_MJ_QUERY_SECURITY");
    case 0x15: return QStringLiteral("IRP_MJ_SET_SECURITY");
    case 0x16: return QStringLiteral("IRP_MJ_POWER");
    case 0x17: return QStringLiteral("IRP_MJ_SYSTEM_CONTROL");
    case 0x18: return QStringLiteral("IRP_MJ_DEVICE_CHANGE");
    case 0x19: return QStringLiteral("IRP_MJ_QUERY_QUOTA");
    case 0x1A: return QStringLiteral("IRP_MJ_SET_QUOTA");
    case 0x1B: return QStringLiteral("IRP_MJ_PNP");
    default: return QStringLiteral("IRP_MJ_%1").arg(value);
    }
}

void KernelIoctlAuditTab::populateTables()
{
    for (auto* model : m_models) model->setSnapshot(m_snapshot);
    applyFilter();
    const QString summary = kernelText(
        "kernel.ioctl_audit.summary.detailed",
        QStringLiteral("驱动 %1 个（失败 %2，部分 %3），设备 %4 行，MajorFunction %5 行，KswordARK registry %6/%7 行，重复控制码 %8。"))
        .arg(static_cast<qulonglong>(m_snapshot->driverRows.size()))
        .arg(m_queryFailureCount)
        .arg(m_partialDriverCount)
        .arg(static_cast<qulonglong>(m_snapshot->deviceRows.size()))
        // %5 标注的是 "MajorFunction 行"，m_snapshot->dispatchRows 里还混着每个驱动一条的
        // DriverStartIo 行，直接用 size() 会把计数抬高，对不上 28×驱动数。
        .arg(static_cast<qulonglong>(std::count_if(
            m_snapshot->dispatchRows.begin(),
            m_snapshot->dispatchRows.end(),
            [](const DispatchRow& row) { return !row.isStartIo; })))
        .arg(static_cast<qulonglong>(m_snapshot->registryRows.size()))
        .arg(m_registryTotal)
        .arg(m_registryDuplicate);
    m_statusLabel->setText(m_errorText.isEmpty() ? summary : summary + QStringLiteral(" ") + m_errorText);
}

void KernelIoctlAuditTab::changeEvent(QEvent* event)
{
    QWidget::changeEvent(event);
    if (event->type() == QEvent::LanguageChange)
    {
        for (auto* model : m_models) if (model != nullptr) model->clearFormattedRows();
    }
}

void KernelIoctlAuditTab::showEvent(QShowEvent* event)
{
    QWidget::showEvent(event);
    applyFilter();
}

void KernelIoctlAuditTab::applyFilter()
{
    const QPointer<KernelIoctlAuditTab> guard(this);
    if (ks::ui::DeferTableUiCommitIfContextMenuOpen(this, QStringLiteral("kernel-ioctl-audit-filter"),
        {m_driverTable, m_deviceTable, m_dispatchTable, m_registryTable},
        [guard]() { if (guard) guard->applyFilter(); })) return;
    const QString filterText = m_filterEdit == nullptr ? QString() : m_filterEdit->text().trimmed();
    if (m_clearFilterButton != nullptr) m_clearFilterButton->setEnabled(!filterText.isEmpty());
    if (!isVisible() || m_innerTabs == nullptr) return;
    const int current = m_innerTabs->currentIndex();
    if (current < 0 || current >= static_cast<int>(m_filters.size())) return;
    m_filters[current]->setNeedle(filterText);
    const std::array<QTableView*, 4> tables{m_driverTable, m_deviceTable, m_dispatchTable, m_registryTable};
    if (!m_columnsSized[current] && m_models[current]->rowCount() > 0)
    {
        m_columnsSized[current] = true;
        tables[current]->resizeColumnsToContents();
    }
}

QString KernelIoctlAuditTab::tableRowText(QTableView* table, const int row, const bool includeHeader, const bool sourceRows)
{
    if (table == nullptr) return {};
    auto* proxy = static_cast<AuditFilter*>(table->model());
    QAbstractItemModel* model = sourceRows ? proxy->sourceModel() : table->model();
    if (row < 0 || row >= model->rowCount())
    {
        return {};
    }
    QStringList values;
    if (includeHeader)
    {
        for (int column = 0; column < model->columnCount(); ++column)
        {
            values << model->headerData(column, Qt::Horizontal).toString();
        }
    }
    QStringList rowValues;
    for (int column = 0; column < model->columnCount(); ++column)
    {
        rowValues << model->data(model->index(row, column)).toString();
    }
    values << rowValues.join(QLatin1Char('\t'));
    return values.join(QLatin1Char('\n'));
}

void KernelIoctlAuditTab::showCopyMenu(QTableView* table, const QPoint& position)
{
    if (table == nullptr)
    {
        return;
    }
    const QModelIndex index = table->indexAt(position);
    const QPersistentModelIndex clickedIndex(index);
    const QPointer<QTableView> tableGuard(table);
    const QPointer<KernelIoctlAuditTab> ownerGuard(this);
    QMenu menu(this);
    // 右键菜单显式使用共享不透明主题，深浅主题下都有实底。
    menu.setStyleSheet(KswordTheme::ContextMenuStyle());
    QAction* copyRow = menu.addAction(kernelText("kernel.ioctl_audit.copy_row", QStringLiteral("复制当前行")));
    // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
    ks::ui::SetTableContextActionRole(copyRow, ks::ui::TableContextActionRole::CopyRows);
    QAction* copyAll = menu.addAction(kernelText("kernel.ioctl_audit.copy_all", QStringLiteral("复制全部行")));
    copyRow->setEnabled(clickedIndex.isValid());
    auto* source = static_cast<AuditFilter*>(table->model())->sourceModel();
    copyAll->setEnabled(source->rowCount() > 0);
    // 派遣表与注册表的行带有内核地址：弹菜单前从被右键的行冻结跳转目标，
    // 追加“反汇编此处”“在驱动页定位模块”；点击处理由共享入口完成，不再读取表格。
    if (table == m_dispatchTable || table == m_registryTable)
    {
        // jumpTarget：被右键行的地址、来源说明与模块名；点在空白处或对不上快照时地址为 0。
        const ks::ui::KernelAddressJumpTarget jumpTarget = buildJumpTarget(table, index);
        ks::ui::AppendKernelAddressActions(menu, this, jumpTarget);
    }
    const QPointer<QAbstractItemModel> sourceGuard(source);
    QAction* selected = menu.exec(table->viewport()->mapToGlobal(position));
    if (ownerGuard.isNull() || tableGuard.isNull() || sourceGuard.isNull()
        || static_cast<AuditFilter*>(table->model())->sourceModel() != sourceGuard) return;
    if (selected == copyRow && clickedIndex.isValid() && clickedIndex.model() == table->model())
    {
        QApplication::clipboard()->setText(tableRowText(table, clickedIndex.row(), true));
    }
    else if (selected == copyAll)
    {
        QStringList lines;
        for (int rowIndex = 0; rowIndex < source->rowCount(); ++rowIndex)
        {
            lines << tableRowText(table, rowIndex, rowIndex == 0, true);
        }
        QApplication::clipboard()->setText(lines.join(QLatin1Char('\n')));
    }
}

// buildJumpTarget：见头文件说明。
// 筛选模型下标先映射回源模型行号，源模型行号就是快照数组下标；
// 再用“名称”列和“地址”列的显示文字核对，确认表格展示的仍是同一条记录。
ks::ui::KernelAddressJumpTarget KernelIoctlAuditTab::buildJumpTarget(
    QTableView* const table,
    const QModelIndex& proxyIndex) const
{
    // target：返回的跳转目标；任何一步核对失败都保持默认值（地址 0、模块为空）。
    ks::ui::KernelAddressJumpTarget target;
    // tableKind：派遣表或注册表在 m_models / m_filters 中的下标，其它表为 -1。
    const int tableKind = table == m_dispatchTable
        ? kDispatchTableKind
        : (table == m_registryTable ? kRegistryTableKind : -1);
    if (tableKind < 0 || !proxyIndex.isValid() || m_snapshot == nullptr)
    {
        return target;
    }

    // filter / model：该表使用的筛选模型与源模型；表格模型不是它们时不做跳转。
    AuditFilter* const filter = m_filters[static_cast<std::size_t>(tableKind)];
    AuditModel* const model = m_models[static_cast<std::size_t>(tableKind)];
    if (filter == nullptr || model == nullptr
        || table->model() != filter || proxyIndex.model() != filter)
    {
        return target;
    }
    // sourceRow：命中行在源模型中的行号，也是快照数组下标。
    const int sourceRow = filter->mapToSource(proxyIndex).row();
    if (sourceRow < 0)
    {
        return target;
    }
    // cellText：读取源模型某一列的显示文字，用于和快照字段核对。
    const auto cellText = [model, sourceRow](const int column)
    {
        return model->data(model->index(sourceRow, column)).toString();
    };

    if (tableKind == kDispatchTableKind)
    {
        // ---- 派遣表：地址取“派遣地址”列，模块取“归属模块”列 ----
        if (static_cast<std::size_t>(sourceRow) >= m_snapshot->dispatchRows.size())
        {
            return target;
        }
        // row：命中行对应的派遣记录。
        const DispatchRow& row = m_snapshot->dispatchRows[static_cast<std::size_t>(sourceRow)];
        // 驱动名与地址文字都对上才认定是同一条；没有 StartIo 地址的行显示 "-"，核对不通过，地址保持 0。
        if (cellText(kDispatchDriverColumn) != row.driverName
            || cellText(kDispatchAddressColumn) != hex64(row.dispatchAddress))
        {
            return target;
        }
        target.address = row.dispatchAddress;
        target.moduleText = row.moduleName;
        // descriptionParts：类别 / 驱动 / MajorFunction / 列名，空段不拼。
        QStringList descriptionParts;
        descriptionParts << kernelText("kernel.main.inner_tab.ioctl_audit", QStringLiteral("IOCTL 派遣表"));
        if (!row.driverName.isEmpty())
        {
            descriptionParts << row.driverName;
        }
        descriptionParts << (row.isStartIo ? QStringLiteral("DriverStartIo") : majorFunctionName(row.majorFunction));
        descriptionParts << kernelText("kernel.ioctl_audit.header.dispatch", QStringLiteral("派遣地址"));
        target.description = descriptionParts.join(QStringLiteral(" / "));
        return target;
    }

    // ---- 注册表：地址取“Handler”列；这张表没有模块字段，模块留空 ----
    if (static_cast<std::size_t>(sourceRow) >= m_snapshot->registryRows.size())
    {
        return target;
    }
    // row：命中行对应的 KswordARK 注册项；handlerName：注册项的固定名称。
    const ksword::ark::IoctlRegistryEntry& row = m_snapshot->registryRows[static_cast<std::size_t>(sourceRow)];
    const QString handlerName = QString::fromStdString(row.name);
    if (cellText(kRegistryNameColumn) != handlerName
        || cellText(kRegistryHandlerColumn) != hex64(row.handlerAddress))
    {
        return target;
    }
    target.address = row.handlerAddress;
    // descriptionParts：类别 / 注册项名称 / 列名，空段不拼。
    QStringList descriptionParts;
    descriptionParts << kernelText("kernel.ioctl_audit.tab.registry", QStringLiteral("KswordARK IOCTL 注册表"));
    if (!handlerName.isEmpty())
    {
        descriptionParts << handlerName;
    }
    descriptionParts << kernelText("kernel.ioctl_audit.header.handler", QStringLiteral("Handler"));
    target.description = descriptionParts.join(QStringLiteral(" / "));
    return target;
}

// openDisassemblyForIndex：见头文件说明。
void KernelIoctlAuditTab::openDisassemblyForIndex(QTableView* const table, const QModelIndex& proxyIndex)
{
    // target：被双击行的跳转目标；地址为 0 或不在内核半区时共享入口直接返回，不弹任何窗口。
    const ks::ui::KernelAddressJumpTarget target = buildJumpTarget(table, proxyIndex);
    ks::ui::OpenKernelAddressDisassembly(this, target);
}
