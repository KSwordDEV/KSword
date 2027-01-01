#include "KernelIoTimerTab.h"
#include "../UI/AsyncOperation.h"
#include "../UI/KernelAddressMenuActions.h"
#include "../UI/TableContextMenu.h"
#include "../UI/PageControlStyle.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/VisibleTableWidget.h"

#include "KernelDeviceDriverObjectsWorker.h"
#include "KernelScanProgress.h"
#include "../ArkDriverClient/ArkDriverClient.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/DriverUnavailableNotice.h" // 驱动没有运行时的状态说明与“加载驱动”入口。
#include "../UI/InlineProgressStrip.h"
#include "../UI/StructuredFieldView.h"
#include "../UI/DetailLayoutRegistry.h"
#include "../UI/TableInteractionSupport.h"
#include "../UI/TableRowFilterSupport.h"
#include "../theme.h"

#include <QAbstractItemView>
#include <QAction>
#include <QApplication>
#include <QClipboard>
#include <QCoreApplication>
#include <QEvent>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QIcon>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QMetaObject>
#include <QPointer>
#include <QPushButton>
#include <QSplitter>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QTimer>
#include <QScrollBar>
#include <QThreadPool>
#include <QVBoxLayout>

#include <algorithm>
#include <memory>
#include <set>
#include <utility>

namespace
{
    // ioTimerText：所有可见文本使用稳定语境键，中文为源码回退。
    QString ioTimerText(const char* const key, const QString& fallbackText)
    {
        return ks::i18n::contextText(QString::fromLatin1(key), fallbackText);
    }

    // kIoTimerStageCount：刷新分两个阶段——枚举对象命名空间、逐个查询 DriverObject 的设备定时器。
    constexpr int kIoTimerStageCount = 2;

    // makeReadOnlyItem：统一创建不可编辑表格项，并保留完整 tooltip。
    QTableWidgetItem* makeReadOnlyItem(const QString& text)
    {
        auto* item = new QTableWidgetItem(text);
        item->setFlags(item->flags() & ~Qt::ItemIsEditable);
        item->setToolTip(text);
        return item;
    }

    // driverObjectQueryStatusText：把共享协议状态转成诊断文本。
    QString driverObjectQueryStatusText(const std::uint32_t status)
    {
        switch (status)
        {
        case KSWORD_ARK_DRIVER_OBJECT_QUERY_STATUS_OK:
            return ioTimerText("kernel.iotimer.query.ok", QStringLiteral("完整"));
        case KSWORD_ARK_DRIVER_OBJECT_QUERY_STATUS_PARTIAL:
            return ioTimerText("kernel.iotimer.query.partial", QStringLiteral("部分结果"));
        case KSWORD_ARK_DRIVER_OBJECT_QUERY_STATUS_NOT_FOUND:
            return ioTimerText("kernel.iotimer.query.not_found", QStringLiteral("对象已消失"));
        case KSWORD_ARK_DRIVER_OBJECT_QUERY_STATUS_REFERENCE_FAILED:
            return ioTimerText("kernel.iotimer.query.reference_failed", QStringLiteral("引用失败"));
        default:
            return ioTimerText("kernel.iotimer.query.failed", QStringLiteral("查询失败(%1)"))
                .arg(status);
        }
    }

    // ioTimerControlStatusText：把 R0 语义状态转成可操作诊断。
    QString ioTimerControlStatusText(const std::uint32_t status)
    {
        switch (status)
        {
        case KSWORD_ARK_IO_TIMER_CONTROL_STATUS_OK:
            return ioTimerText("kernel.iotimer.control.status.ok", QStringLiteral("已调用公开 WDM API"));
        case KSWORD_ARK_IO_TIMER_CONTROL_STATUS_INVALID_REQUEST:
            return ioTimerText("kernel.iotimer.control.status.invalid_request", QStringLiteral("请求或确认令牌无效"));
        case KSWORD_ARK_IO_TIMER_CONTROL_STATUS_DRIVER_NOT_FOUND:
            return ioTimerText("kernel.iotimer.control.status.driver_not_found", QStringLiteral("DriverObject 已消失"));
        case KSWORD_ARK_IO_TIMER_CONTROL_STATUS_DRIVER_IDENTITY_CHANGED:
            return ioTimerText("kernel.iotimer.control.status.driver_changed", QStringLiteral("DriverObject 身份已变化"));
        case KSWORD_ARK_IO_TIMER_CONTROL_STATUS_DEVICE_NOT_FOUND:
            return ioTimerText("kernel.iotimer.control.status.device_not_found", QStringLiteral("DeviceObject 已消失"));
        case KSWORD_ARK_IO_TIMER_CONTROL_STATUS_DEVICE_IDENTITY_CHANGED:
            return ioTimerText("kernel.iotimer.control.status.device_changed", QStringLiteral("DeviceObject 归属已变化"));
        case KSWORD_ARK_IO_TIMER_CONTROL_STATUS_TIMER_NOT_PRESENT:
            return ioTimerText("kernel.iotimer.control.status.timer_missing", QStringLiteral("DEVICE_OBJECT.Timer 已为空"));
        case KSWORD_ARK_IO_TIMER_CONTROL_STATUS_TIMER_IDENTITY_CHANGED:
            return ioTimerText("kernel.iotimer.control.status.timer_changed", QStringLiteral("PIO_TIMER 身份已变化"));
        case KSWORD_ARK_IO_TIMER_CONTROL_STATUS_ENUMERATION_FAILED:
            return ioTimerText("kernel.iotimer.control.status.enumeration_failed", QStringLiteral("带引用设备快照枚举失败"));
        default:
            return ioTimerText("kernel.iotimer.control.status.unknown", QStringLiteral("未知状态(%1)"))
                .arg(status);
        }
    }

    // isDriverObjectEntry：仅选择真实 Driver 类型对象，跳过范围说明与错误占位行。
    bool isDriverObjectEntry(const KernelDeviceDriverObjectEntry& entry)
    {
        return entry.querySucceeded
            && !entry.isScopeEntry
            && entry.objectTypeText.compare(QStringLiteral("Driver"), Qt::CaseInsensitive) == 0
            && !entry.fullPathText.trimmed().isEmpty();
    }
}

KernelIoTimerTab::KernelIoTimerTab(QWidget* parent)
    : QWidget(parent)
{
    initializeUi();
    m_controlOperation = new ks::ui::AsyncOperation(this);
    applyTranslatedText();
}

KernelIoTimerTab::~KernelIoTimerTab()
{
    if (m_controlOperation != nullptr) m_controlOperation->close();
}

void KernelIoTimerTab::requestInitialRefresh()
{
    if (m_initialRefreshRequested)
    {
        return;
    }
    m_initialRefreshRequested = true;
    refreshAsync();
}

void KernelIoTimerTab::changeEvent(QEvent* event)
{
    QWidget::changeEvent(event);
    if (event != nullptr && event->type() == QEvent::LanguageChange)
    {
        applyTranslatedText();
        rebuildTable();
        updateDetail();
    }
}

void KernelIoTimerTab::initializeUi()
{
    auto* rootLayout = new QVBoxLayout(this);
    rootLayout->setContentsMargins(6, 6, 6, 6);
    rootLayout->setSpacing(6);

    auto* toolbarLayout = new QHBoxLayout();
    toolbarLayout->setContentsMargins(0, 0, 0, 0);
    toolbarLayout->setSpacing(6);

    m_refreshButton = new QPushButton(QIcon(QStringLiteral(":/Icon/process_refresh.svg")), QString(), this);
    // 逐页引导目标：IoTimer 刷新按钮。
    m_refreshButton->setProperty("ks_tour_target", QStringLiteral("ks_kernel_io_timer_refresh"));
    KswordTheme::ApplyCompactIconButtonMetrics(m_refreshButton);
    m_startButton = new QPushButton(QIcon(QStringLiteral(":/Icon/process_resume.svg")), QString(), this);
    // 逐页引导目标：IoTimer 启动按钮。
    m_startButton->setProperty("ks_tour_target", QStringLiteral("ks_kernel_io_timer_start"));
    m_startButton->setMinimumHeight(30);
    m_stopButton = new QPushButton(QIcon(QStringLiteral(":/Icon/process_suspend.svg")), QString(), this);
    m_stopButton->setMinimumHeight(30);
    m_filterEdit = new QLineEdit(this);
    ks::ui::StyleSearchField(m_filterEdit);
    m_filterEdit->setClearButtonEnabled(true);
    m_statusLabel = new QLabel(this);
    m_statusLabel->setStyleSheet(
        QStringLiteral("QLabel{color:%1;font-weight:600;}").arg(KswordTheme::TextSecondaryHex()));

    toolbarLayout->addWidget(m_refreshButton);
    toolbarLayout->addWidget(m_startButton);
    toolbarLayout->addWidget(m_stopButton);
    toolbarLayout->addWidget(m_filterEdit, 1);
    toolbarLayout->addWidget(m_statusLabel);
    // driverStartButton：驱动没有运行时出现在状态后面的“加载驱动”入口；驱动启动后自动重新查询本页。
    // 按钮是本页子控件，回调里的 this 与按钮同生命周期；结果回到界面线程时用 findIn 取回。
    auto* driverStartButton = new ks::ui::DriverStartButton(this, [this]() { refreshAsync(); });
    toolbarLayout->addWidget(driverStartButton);
    ks::ui::NormalizeToolbarRow(toolbarLayout);
    rootLayout->addLayout(toolbarLayout);

    // 查询进度行：紧贴工具栏下方，默认隐藏不占位；逐个 DriverObject 查询时显示 已完成/总数。
    m_progressStrip = new ks::ui::InlineProgressStrip(this);
    rootLayout->addWidget(m_progressStrip);

    auto* splitter = new QSplitter(Qt::Vertical, this);
    m_table = new QTableWidget(splitter);
    ks::ui::SetTableRowFilterBusinessOwnership(m_table, ks::ui::TableRowFilterBusinessOwnership::ExclusiveSharedIdentity);
    // 定时器回调地址与启停状态是核心证据，保留跨次比较。
    ks::ui::SetTableActionBarMode(m_table, ks::ui::TableActionBarMode::Full);
    m_table->setColumnCount(static_cast<int>(Column::Count));
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setSelectionMode(QAbstractItemView::SingleSelection);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_table->setAlternatingRowColors(true);
    m_table->setSortingEnabled(true);
    m_table->setContextMenuPolicy(Qt::CustomContextMenu);
    m_table->verticalHeader()->setVisible(false);
    m_table->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    m_table->horizontalHeader()->setSectionResizeMode(
        static_cast<int>(Column::NamespacePath),
        QHeaderView::Stretch);

    m_detailEditor = new ks::ui::StructuredFieldView(splitter);

    splitter->setStretchFactor(0, 4);
    splitter->setStretchFactor(1, 2);
    rootLayout->addWidget(splitter, 1);

    ks::ui::DetailLayoutRegistry::registerStructuredHost(m_table, m_detailEditor, this);
    // 自适应详情：条件满足时 IoTimer 详情显示在主窗口右侧面板（标题“详情 · IoTimer”），否则仍在下方折叠。
    ks::ui::DetailLayoutRegistry::enableAdaptiveSidePanel(
        m_detailEditor,
        QStringLiteral("kernel.object.iotimer"),
        QStringLiteral("IoTimer"));

    connect(m_refreshButton, &QPushButton::clicked, this, [this]() {
        m_initialRefreshRequested = true;
        refreshAsync();
    });
    connect(m_startButton, &QPushButton::clicked, this, [this]() {
        runControlAction(KSWORD_ARK_IO_TIMER_CONTROL_ACTION_START);
    });
    connect(m_stopButton, &QPushButton::clicked, this, [this]() {
        runControlAction(KSWORD_ARK_IO_TIMER_CONTROL_ACTION_STOP);
    });
    m_filterTimer = new QTimer(this);
    m_filterTimer->setSingleShot(true);
    m_filterTimer->setInterval(120);
    connect(m_filterTimer, &QTimer::timeout, this, [this]() { applyFilter(); });
    connect(m_table->horizontalHeader(), &QHeaderView::sortIndicatorChanged, this, [this]() {
        QTimer::singleShot(0, this, [this]() { applyFilter(); });
    });
    connect(m_filterEdit, &QLineEdit::textChanged, this, [this]() { m_filterTimer->start(); });
    connect(m_table, &QTableWidget::itemSelectionChanged, this, [this]() {
        updateDetail();
        updateControlActions();
    });
    connect(m_table, &QTableWidget::customContextMenuRequested, this,
        [this](const QPoint& localPosition) {
            showContextMenu(localPosition);
        });
    updateControlActions();
}

void KernelIoTimerTab::applyTranslatedText()
{
    m_refreshButton->setToolTip(
        ioTimerText("kernel.iotimer.refresh.tooltip", QStringLiteral("重新枚举全部 DriverObject 的 IoTimer")));
    m_startButton->setText(
        ioTimerText("kernel.iotimer.control.start", QStringLiteral("启动 IoTimer")));
    m_startButton->setToolTip(
        ioTimerText(
            "kernel.iotimer.control.start.tooltip",
            QStringLiteral("身份重验后调用 IoStartTimer；已注册回调通常每秒执行一次")));
    m_stopButton->setText(
        ioTimerText("kernel.iotimer.control.stop", QStringLiteral("停止 IoTimer")));
    m_stopButton->setToolTip(
        ioTimerText(
            "kernel.iotimer.control.stop.tooltip",
            QStringLiteral("身份重验后调用 IoStopTimer；可能破坏目标驱动的超时和状态机")));
    m_filterEdit->setPlaceholderText(
        ioTimerText("kernel.iotimer.filter.placeholder", QStringLiteral("按地址、驱动、设备或对象路径筛选")));
    m_filterEdit->setToolTip(
        ioTimerText("kernel.iotimer.filter.tooltip", QStringLiteral("只过滤当前快照，不重新访问驱动")));
    m_table->setHorizontalHeaderLabels(QStringList{
        ioTimerText("kernel.iotimer.header.timer", QStringLiteral("IoTimer 地址")),
        ioTimerText("kernel.iotimer.header.device_object", QStringLiteral("DeviceObject")),
        ioTimerText("kernel.iotimer.header.driver_object", QStringLiteral("DriverObject")),
        ioTimerText("kernel.iotimer.header.driver", QStringLiteral("驱动名")),
        ioTimerText("kernel.iotimer.header.device", QStringLiteral("设备名")),
        ioTimerText("kernel.iotimer.header.namespace", QStringLiteral("对象路径")),
        ioTimerText("kernel.iotimer.header.status", QStringLiteral("查询状态"))
    });

    if (!m_initialRefreshRequested && !m_refreshRunning.load(std::memory_order_relaxed))
    {
        m_statusLabel->setText(
            ioTimerText("kernel.iotimer.status.waiting", QStringLiteral("状态：切换到本页后开始查询")));
        m_detailEditor->setDocument(ks::ui::FieldDocument{}.note(ioTimerText(
                "kernel.iotimer.detail.initial",
                QStringLiteral("本页展示 DEVICE_OBJECT.Timer，并提供经三重身份重验的启动/停止。请选择一行查看完整证据。"))));
    }
    updateControlActions();
}

void KernelIoTimerTab::refreshAsync()
{
    if (m_controlInFlight) return;
    bool expected = false;
    if (!m_refreshRunning.compare_exchange_strong(expected, true, std::memory_order_acq_rel))
    {
        return;
    }

    const std::uint64_t refreshTicket = ++m_refreshTicket;
    m_refreshButton->setEnabled(false);
    updateControlActions();
    m_statusLabel->setText(
        ioTimerText("kernel.iotimer.status.refreshing", QStringLiteral("状态：正在枚举 DriverObject / DeviceObject...")));

    // 查询进度：第 1 阶段枚举命名空间（总量未知），第 2 阶段逐个 DriverObject 串行查询（已完成/总数）。
    const std::uint64_t progressGeneration = ksword::kernel_progress::beginStripRun(
        m_progressStrip,
        QStringLiteral("正在枚举对象命名空间"),
        0);
    // progressRelay：随任务移入线程池；lambda 被线程池以 const 方式调用，因此放在共享指针里修改。
    auto progressRelay = std::make_shared<ksword::kernel_progress::ThrottledProgressRelay>(
        m_progressStrip,
        progressGeneration,
        kIoTimerStageCount);

    QPointer<KernelIoTimerTab> guardThis(this);
    QThreadPool::globalInstance()->start([guardThis, refreshTicket, progressRelay, progressGeneration]() {
        auto snapshot = std::make_shared<Snapshot>(collectSnapshot(progressRelay.get()));
        QMetaObject::invokeMethod(
            QCoreApplication::instance(),
            [guardThis, refreshTicket, progressGeneration, snapshot]() {
                if (guardThis == nullptr)
                {
                    return;
                }
                // 无论本轮结果是否仍被采用，都结束属于本轮的进度行（已被新一轮取代时自动忽略）。
                ksword::kernel_progress::finishStripRun(guardThis->m_progressStrip, progressGeneration);
                if (refreshTicket != guardThis->m_refreshTicket)
                {
                    return;
                }
                guardThis->applySnapshot(*snapshot);
            },
            Qt::QueuedConnection);
    });
}

KernelIoTimerTab::Snapshot KernelIoTimerTab::collectSnapshot(
    ksword::kernel_progress::ThrottledProgressRelay* const progressRelay)
{
    Snapshot snapshot;
    std::vector<KernelDeviceDriverObjectEntry> namespaceRows;
    QString namespaceError;

    // 第 1 阶段：枚举对象命名空间，期间没有可报告的计数。
    if (progressRelay != nullptr)
    {
        progressRelay->report(0, 0, QStringLiteral("正在枚举对象命名空间"), 0);
    }
    if (!runKernelDeviceDriverObjectsSnapshotTask(namespaceRows, namespaceError))
    {
        snapshot.namespaceError = namespaceError;
        return snapshot;
    }
    snapshot.namespaceError = namespaceError;

    std::set<QString, std::less<>> driverObjectPaths;
    for (const KernelDeviceDriverObjectEntry& namespaceRow : namespaceRows)
    {
        if (isDriverObjectEntry(namespaceRow))
        {
            driverObjectPaths.insert(namespaceRow.fullPathText.trimmed());
        }
    }
    snapshot.driverObjectsDiscovered = static_cast<std::uint32_t>(driverObjectPaths.size());

    // 第 2 阶段：逐个 DriverObject 串行查询；driverTotal 即进度总量。
    const qint64 driverTotal = static_cast<qint64>(driverObjectPaths.size());
    ksword::ark::DriverClient driverClient;
    std::set<std::uint64_t> seenTimerAddresses;
    for (const QString& driverObjectPath : driverObjectPaths)
    {
        // 每个 DriverObject 查询前报告已完成数量；节流器负责合并高频更新。
        if (progressRelay != nullptr)
        {
            progressRelay->report(
                static_cast<qint64>(snapshot.driverObjectsQueried),
                driverTotal,
                QStringLiteral("正在读取设备定时器"),
                1);
        }
        const ksword::ark::DriverObjectQueryResult queryResult = driverClient.queryDriverObject(
            driverObjectPath.toStdWString(),
            KSWORD_ARK_DRIVER_OBJECT_QUERY_FLAG_INCLUDE_DEVICES |
                KSWORD_ARK_DRIVER_OBJECT_QUERY_FLAG_INCLUDE_NAMES |
                KSWORD_ARK_DRIVER_OBJECT_QUERY_FLAG_SKIP_START_IO,
            KSWORD_ARK_DRIVER_DEVICE_LIMIT_DEFAULT,
            0UL);
        ++snapshot.driverObjectsQueried;

        if (!queryResult.io.ok)
        {
            ++snapshot.queryFailures;
            // 连驱动设备都打不开：后续每个对象都会同样失败，记下错误码后停止逐个查询。
            if (queryResult.io.deviceOpenFailed)
            {
                snapshot.driverOpenFailed = true;
                snapshot.driverWin32Error = queryResult.io.win32Error;
                break;
            }
            continue;
        }
        if (queryResult.queryStatus == KSWORD_ARK_DRIVER_OBJECT_QUERY_STATUS_PARTIAL)
        {
            ++snapshot.partialQueries;
        }
        else if (queryResult.queryStatus != KSWORD_ARK_DRIVER_OBJECT_QUERY_STATUS_OK)
        {
            ++snapshot.queryFailures;
        }

        const QString driverDisplayName = queryResult.driverName.empty()
            ? driverObjectPath
            : QString::fromStdWString(queryResult.driverName);
        const QString imagePath = QString::fromStdWString(queryResult.imagePath);
        const QString queryStatus = driverObjectQueryStatusText(queryResult.queryStatus);
        for (const ksword::ark::DriverDeviceEntry& deviceEntry : queryResult.devices)
        {
            if (deviceEntry.ioTimerAddress == 0U)
            {
                continue;
            }
            if (!seenTimerAddresses.insert(deviceEntry.ioTimerAddress).second)
            {
                ++snapshot.duplicateTimersSkipped;
                continue;
            }

            IoTimerRow row;
            row.timerAddress = deviceEntry.ioTimerAddress;
            row.deviceObjectAddress = deviceEntry.deviceObjectAddress;
            row.driverObjectAddress = deviceEntry.driverObjectAddress;
            row.driverName = driverDisplayName;
            row.deviceName = QString::fromStdWString(deviceEntry.deviceName);
            row.namespacePath = driverObjectPath;
            row.imagePath = imagePath;
            row.queryStatus = queryStatus;
            row.queryProtocolVersion = queryResult.version;
            row.queryFieldFlags = queryResult.fieldFlags;
            snapshot.rows.push_back(std::move(row));
        }
    }

    // 全部 DriverObject 已查询完毕：立即投递满格计数。
    if (progressRelay != nullptr)
    {
        progressRelay->report(driverTotal, driverTotal, QStringLiteral("正在读取设备定时器"), 1);
    }

    std::sort(snapshot.rows.begin(), snapshot.rows.end(), [](const IoTimerRow& left, const IoTimerRow& right) {
        if (left.driverName.compare(right.driverName, Qt::CaseInsensitive) != 0)
        {
            return left.driverName.compare(right.driverName, Qt::CaseInsensitive) < 0;
        }
        if (left.deviceObjectAddress != right.deviceObjectAddress)
        {
            return left.deviceObjectAddress < right.deviceObjectAddress;
        }
        return left.timerAddress < right.timerAddress;
    });
    return snapshot;
}

void KernelIoTimerTab::applySnapshot(const Snapshot& snapshot)
{
    const QPointer<KernelIoTimerTab> guard(this);
    if (ks::ui::DeferTableUiCommitIfContextMenuOpen(this, QStringLiteral("kernel-iotimer-snapshot"),
        {m_table}, [guard, snapshot]() { if (guard) guard->applySnapshot(snapshot); })) return;
    m_filterTimer->stop();
    m_rows = snapshot.rows;
    m_lastSnapshot = snapshot;
    m_refreshRunning.store(false, std::memory_order_release);
    m_refreshButton->setEnabled(true);
    rebuildTable();
    updateControlActions();

    // 驱动没有运行时显示“加载驱动”入口，其它结果（含成功）隐藏。
    if (ks::ui::DriverStartButton* const driverStartButton = ks::ui::DriverStartButton::findIn(this))
    {
        driverStartButton->showForState(snapshot.driverOpenFailed, snapshot.driverWin32Error);
    }

    if (!snapshot.namespaceError.isEmpty() && snapshot.driverObjectsQueried == 0U)
    {
        m_statusLabel->setText(
            ioTimerText("kernel.iotimer.status.failed", QStringLiteral("状态：查询失败；%1"))
                .arg(snapshot.namespaceError));
        return;
    }

    // driverIssueText：逐个查询时打不开驱动设备的统一说明；空串表示驱动可用，沿用原有统计文字。
    const QString driverIssueText =
        ks::ui::DriverAccessIssueStatusText(snapshot.driverOpenFailed, snapshot.driverWin32Error);
    if (!driverIssueText.isEmpty())
    {
        m_statusLabel->setText(driverIssueText);
        return;
    }

    m_statusLabel->setText(
        ioTimerText(
            "kernel.iotimer.status.completed",
            QStringLiteral("状态：%1 条；DriverObject=%2/%3；失败=%4；部分=%5；去重=%6"))
            .arg(static_cast<qulonglong>(snapshot.rows.size()))
            .arg(snapshot.driverObjectsQueried)
            .arg(snapshot.driverObjectsDiscovered)
            .arg(snapshot.queryFailures)
            .arg(snapshot.partialQueries)
            .arg(snapshot.duplicateTimersSkipped));
}

void KernelIoTimerTab::rebuildTable()
{
    ks::ui::DetailLayoutRegistry::prepareDataRebuild(m_detailEditor);
    m_filterActive = false;
    m_unfilteredSourceIndex = std::numeric_limits<std::size_t>::max();
    m_table->setSortingEnabled(false);
    m_table->setRowCount(0);

    for (std::size_t sourceIndex = 0; sourceIndex < m_rows.size(); ++sourceIndex)
    {
        const IoTimerRow& row = m_rows[sourceIndex];
        const QStringList searchableFields{
            pointerText(row.timerAddress),
            pointerText(row.deviceObjectAddress),
            pointerText(row.driverObjectAddress),
            row.driverName,
            row.deviceName,
            row.namespacePath,
            row.imagePath,
            row.queryStatus
        };

        const int tableRow = m_table->rowCount();
        m_table->insertRow(tableRow);
        const QStringList cells{
            pointerText(row.timerAddress),
            pointerText(row.deviceObjectAddress),
            pointerText(row.driverObjectAddress),
            row.driverName,
            row.deviceName.isEmpty()
                ? ioTimerText("kernel.iotimer.value.unnamed", QStringLiteral("<未命名设备>"))
                : row.deviceName,
            row.namespacePath,
            row.queryStatus
        };
        for (int column = 0; column < cells.size(); ++column)
        {
            QTableWidgetItem* item = makeReadOnlyItem(cells[column]);
            item->setData(Qt::UserRole, static_cast<qulonglong>(sourceIndex));
            if (column == 0) item->setData(Qt::UserRole + 1, searchableFields.join(QLatin1Char('\n')));
            if (column <= static_cast<int>(Column::DriverObject))
            {
                item->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
            }
            m_table->setItem(tableRow, column, item);
        }
    }

    m_table->setSortingEnabled(true);
    applyFilter(false);
}

void KernelIoTimerTab::applyFilter(const bool allowDeferred)
{
    const QPointer<KernelIoTimerTab> guard(this);
    if (allowDeferred && ks::ui::DeferTableUiCommitIfContextMenuOpen(this, QStringLiteral("kernel-iotimer-filter"),
        {m_table}, [guard]() { if (guard) guard->applyFilter(); })) return;
    const QString filter = m_filterEdit->text().trimmed();
    const bool active = !filter.isEmpty();
    if (active && !m_filterActive)
    {
        const auto* selected = m_table->item(m_table->currentRow(), 0);
        m_unfilteredSourceIndex = selected != nullptr
            ? static_cast<std::size_t>(selected->data(Qt::UserRole).toULongLong())
            : std::numeric_limits<std::size_t>::max();
        m_unfilteredHorizontalScroll = m_table->horizontalScrollBar()->value();
        m_unfilteredVerticalScroll = m_table->verticalScrollBar()->value();
    }
    QSet<QPersistentModelIndex> excluded;
    int firstVisible = -1;
    int restoredRow = -1;
    for (int row = 0; row < m_table->rowCount(); ++row)
    {
        const auto* item = m_table->item(row, 0);
        const bool visible = item != nullptr && (!active || item->data(Qt::UserRole + 1).toString().contains(filter, Qt::CaseInsensitive));
        if (!visible) excluded.insert(m_table->model()->index(row, 0));
        if (visible && firstVisible < 0) firstVisible = row;
        if (!active && m_filterActive && item != nullptr
            && static_cast<std::size_t>(item->data(Qt::UserRole).toULongLong()) == m_unfilteredSourceIndex) restoredRow = row;
    }
    ks::ui::ApplyTableRowFilter(m_table, excluded);
    if (restoredRow >= 0) m_table->selectRow(restoredRow);
    else if (m_table->currentRow() < 0 || ks::ui::IsTableRowExcludedByFilter(m_table, m_table->currentRow()))
    {
        if (firstVisible >= 0) m_table->selectRow(firstVisible);
        else
        {
            m_table->setCurrentItem(nullptr);
            m_table->clearSelection();
            m_detailEditor->setDocument(ks::ui::FieldDocument{}.note(ioTimerText("kernel.iotimer.detail.empty", QStringLiteral("当前筛选条件下没有 IoTimer 记录。"))));
        }
    }
    if (!active && m_filterActive)
    {
        m_table->horizontalScrollBar()->setValue(m_unfilteredHorizontalScroll);
        m_table->verticalScrollBar()->setValue(m_unfilteredVerticalScroll);
        m_unfilteredSourceIndex = std::numeric_limits<std::size_t>::max();
    }
    m_filterActive = active;
    updateControlActions();
}

void KernelIoTimerTab::updateDetail()
{
    const int currentRow = m_table->currentRow();
    QTableWidgetItem* sourceItem = currentRow >= 0 ? m_table->item(currentRow, 0) : nullptr;
    if (sourceItem == nullptr)
    {
        return;
    }
    const std::size_t sourceIndex = static_cast<std::size_t>(sourceItem->data(Qt::UserRole).toULongLong());
    if (sourceIndex >= m_rows.size())
    {
        return;
    }

    const IoTimerRow& row = m_rows[sourceIndex];
    ks::ui::FieldDocument detailText;
    detailText.field(QStringLiteral("IoTimer 地址"), QStringLiteral("%1").arg(pointerText(row.timerAddress)));
    detailText.field(QStringLiteral("DeviceObject"), QStringLiteral("%1").arg(pointerText(row.deviceObjectAddress)));
    detailText.field(QStringLiteral("DriverObject"), QStringLiteral("%1").arg(pointerText(row.driverObjectAddress)));
    detailText.field(QStringLiteral("驱动名"), QStringLiteral("%1").arg(row.driverName));
    detailText.field(QStringLiteral("设备名"), QStringLiteral("%1").arg(row.deviceName.isEmpty()
            ? ioTimerText("kernel.iotimer.value.unnamed", QStringLiteral("<未命名设备>"))
            : row.deviceName));
    detailText.field(QStringLiteral("对象路径"), QStringLiteral("%1").arg(row.namespacePath));
    detailText.field(QStringLiteral("映像路径"), QStringLiteral("%1").arg(row.imagePath.isEmpty() ? QStringLiteral("<empty>") : row.imagePath));
    detailText.field(QStringLiteral("协议版本"), QStringLiteral("%1").arg(row.queryProtocolVersion));
    detailText.field(QStringLiteral("字段标志"), QStringLiteral("0x%1").arg(QStringLiteral("%1").arg(row.queryFieldFlags, 8, 16, QChar('0'))));
    detailText.field(QStringLiteral("查询状态"), QStringLiteral("%1").arg(row.queryStatus));
    detailText.field(QStringLiteral("安全边界"), QStringLiteral("地址来自 WDK 公开 DEVICE_OBJECT.Timer 字段。启动/停止时，R0 会按对象名重新引用 DriverObject，通过带引用设备快照核对 DeviceObject，并比较 PIO_TIMER；只调用 IoStartTimer/IoStopTimer，不解引用或写入私有 IO_TIMER。"), true);
    detailText.field(QStringLiteral("限制"), QStringLiteral("WDM API 返回 VOID，Windows 没有公开查询 IoTimer 当前启停状态的接口；成功仅表示公开控制 API 已被调用。"), true);
    m_detailEditor->setDocument(detailText);
}

const KernelIoTimerTab::IoTimerRow* KernelIoTimerTab::selectedRow() const
{
    if (m_table == nullptr || m_table->currentRow() < 0)
    {
        return nullptr;
    }
    const QTableWidgetItem* sourceItem = m_table->item(m_table->currentRow(), 0);
    if (sourceItem == nullptr)
    {
        return nullptr;
    }
    const std::size_t sourceIndex =
        static_cast<std::size_t>(sourceItem->data(Qt::UserRole).toULongLong());
    return sourceIndex < m_rows.size() ? &m_rows[sourceIndex] : nullptr;
}

void KernelIoTimerTab::updateControlActions()
{
    const bool enabled = !m_controlInFlight &&
        !m_refreshRunning.load(std::memory_order_relaxed) && selectedRow() != nullptr;
    if (m_startButton != nullptr)
    {
        m_startButton->setEnabled(enabled);
    }
    if (m_stopButton != nullptr)
    {
        m_stopButton->setEnabled(enabled);
    }
}

void KernelIoTimerTab::runControlAction(const std::uint32_t action)
{
    if (m_controlInFlight || m_controlOperation->isBusy()) return;
    const IoTimerRow* selected = selectedRow();
    if (selected == nullptr)
    {
        return;
    }
    const IoTimerRow row = *selected;
    const bool isStart = action == KSWORD_ARK_IO_TIMER_CONTROL_ACTION_START;
    if (!isStart && action != KSWORD_ARK_IO_TIMER_CONTROL_ACTION_STOP)
    {
        return;
    }

    const QString actionTitle = isStart
        ? ioTimerText("kernel.iotimer.control.start", QStringLiteral("启动 IoTimer"))
        : ioTimerText("kernel.iotimer.control.stop", QStringLiteral("停止 IoTimer"));
    const QString riskText = isStart
        ? ioTimerText(
            "kernel.iotimer.control.start.risk",
            QStringLiteral(
                "IoStartTimer 会启用目标驱动已注册的 IoTimerRoutine，其通常每秒执行一次。"
                "对未预期重复启动的驱动操作，可能导致重入、设备异常或系统崩溃。"))
        : ioTimerText(
            "kernel.iotimer.control.stop.risk",
            QStringLiteral(
                "IoStopTimer 会停止目标驱动的设备计时回调。该回调可能负责超时、轮询、"
                "故障恢复或硬件保活；停止后可能导致设备卡死、数据丢失或系统崩溃。"));
    const QString targetText = ioTimerText(
        "kernel.iotimer.control.target",
        QStringLiteral("驱动：%1\n设备：%2\nIoTimer：%3"))
        .arg(row.namespacePath)
        .arg(pointerText(row.deviceObjectAddress))
        .arg(pointerText(row.timerAddress));

    QMessageBox warningBox(this);
    warningBox.setIcon(QMessageBox::Critical);
    warningBox.setWindowTitle(
        ioTimerText("kernel.iotimer.control.warning_title", QStringLiteral("关键风险：控制外部驱动 IoTimer")));
    warningBox.setText(
        ioTimerText(
            "kernel.iotimer.control.warning_text",
            QStringLiteral("即将执行“%1”。KSword 只告知风险，不按高级模式或风险等级限制修改；继续后仍会核验目标身份。"))
            .arg(actionTitle));
    warningBox.setInformativeText(targetText + QStringLiteral("\n\n") + riskText);
    warningBox.setStandardButtons(QMessageBox::Yes | QMessageBox::No);
    warningBox.setDefaultButton(QMessageBox::No);
    warningBox.setEscapeButton(QMessageBox::No);
    if (warningBox.exec() != QMessageBox::Yes)
    {
        return;
    }

    // 二次确认改为直接点击：动作名与按钮文案保持一致，不使用英文口令。
    const QString confirmationPhrase = QStringLiteral("%1 %2")
        .arg(isStart
            ? ioTimerText("kernel.iotimer.control.start", QStringLiteral("启动定时器"))
            : ioTimerText("kernel.iotimer.control.stop", QStringLiteral("停止定时器")))
        .arg(pointerText(row.timerAddress));
    const auto typedConfirmation = QMessageBox::warning(
        this,
        ioTimerText("kernel.iotimer.control.confirm_title", QStringLiteral("二次确认 IoTimer 控制")),
        ioTimerText(
            "kernel.iotimer.control.confirm_final",
            QStringLiteral("确认执行 %1？"))
            .arg(confirmationPhrase),
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);
    if (typedConfirmation != QMessageBox::Yes)
    {
        return;
    }

    m_controlInFlight = true;
    m_refreshButton->setEnabled(false);
    updateControlActions();
    const auto ticket = m_controlOperation->submitTransaction<ControlRequest, ksword::ark::IoTimerControlResult>(
        ControlRequest{action, row},
        [](const ControlRequest& value) {
            const ksword::ark::DriverClient client;
            return client.controlIoTimer(value.action, value.row.namespacePath.toStdWString(),
                value.row.driverObjectAddress, value.row.deviceObjectAddress, value.row.timerAddress, true);
        },
        [this, actionTitle, isStart](const ksword::ark::IoTimerControlResult& result, std::uint64_t) {
            m_controlInFlight = false;
            m_refreshButton->setEnabled(!m_refreshRunning.load());
            updateControlActions();
    if (!result.io.ok)
    {
        // driverIssueText：打不开驱动设备时的统一说明（控制请求没有发出）；空串表示失败在后续请求里。
        const QString driverIssueText = ks::ui::DriverAccessIssueText(result.io);
        const QString transportText = !driverIssueText.isEmpty()
            ? driverIssueText
            : result.unsupported
            ? ioTimerText(
                "kernel.iotimer.control.unsupported",
                QStringLiteral("当前 KswordARK 驱动过旧，尚未注册 IoTimer 控制 IOCTL。请更新并重载驱动。"))
            : ioTimerText(
                "kernel.iotimer.control.transport_failed",
                QStringLiteral("IoTimer 控制 IOCTL 失败。\n%1"))
                .arg(QString::fromStdString(result.io.message));
        QMessageBox::critical(this, actionTitle, transportText);
        return true;
    }

    if (result.status != KSWORD_ARK_IO_TIMER_CONTROL_STATUS_OK)
    {
        QMessageBox::critical(
            this,
            actionTitle,
            ioTimerText(
                "kernel.iotimer.control.failed",
                QStringLiteral(
                    "R0 已拒绝操作：%1\n语义状态：%2\nNTSTATUS：0x%3\n"
                    "重新观察：Driver=%4，Device=%5，Timer=%6\n\n"
                    "对象身份变化或目标无效时请刷新后重新确认。"))
                .arg(ioTimerControlStatusText(result.status))
                .arg(result.status)
                .arg(static_cast<std::uint32_t>(result.lastStatus), 8, 16, QChar('0'))
                .arg(pointerText(result.observedDriverObjectAddress))
                .arg(pointerText(result.observedDeviceObjectAddress))
                .arg(pointerText(result.observedTimerAddress)));
        refreshAsync();
        return true;
    }

    QMessageBox::information(
        this,
        actionTitle,
        ioTimerText(
            "kernel.iotimer.control.completed",
            QStringLiteral(
                "%1 已在三重身份校验后调用。\n\n"
                "Windows 的 IoStartTimer/IoStopTimer 返回 VOID，且没有公开运行状态查询接口；"
                "因此此结果表示 API 已接受调用，不伪造“已验证运行态”。"))
            .arg(isStart ? QStringLiteral("IoStartTimer") : QStringLiteral("IoStopTimer")));
    refreshAsync();
            return true;
        },
        [this](std::exception_ptr) {
            m_controlInFlight = false;
            m_refreshButton->setEnabled(!m_refreshRunning.load());
            updateControlActions();
            m_statusLabel->setText(ioTimerText("kernel.driver_editor.status.background_failed", QStringLiteral("状态：后台查询失败，请刷新后重试。")));
        });
    if (ticket == 0)
    {
        m_controlInFlight = false;
        m_refreshButton->setEnabled(!m_refreshRunning.load());
        updateControlActions();
        m_statusLabel->setText(ioTimerText("kernel.driver_editor.status.background_failed", QStringLiteral("状态：后台查询失败，请刷新后重试。")));
    }
}

void KernelIoTimerTab::showContextMenu(const QPoint& localPosition)
{
    const QModelIndex clickedIndex = m_table->indexAt(localPosition);
    if (clickedIndex.isValid())
    {
        m_table->setCurrentCell(clickedIndex.row(), clickedIndex.column());
    }

    // ---- 菜单弹出前冻结被右键那一行的跳转目标，点击时不再读取当前选中行 ----
    // jumpTarget：“反汇编此处”“在驱动页定位模块”的目标；点在空白处或核对不通过时保持为空。
    ks::ui::KernelAddressJumpTarget jumpTarget;
    // jumpRowVerified：被右键的行是否已和 m_rows 中的记录核对一致。
    bool jumpRowVerified = false;
    // indexItem：第 0 列（IoTimer 地址），UserRole 保存 m_rows 下标；driverItem：驱动名列，用于核对。
    const QTableWidgetItem* indexItem = clickedIndex.isValid()
        ? m_table->item(clickedIndex.row(), static_cast<int>(Column::TimerAddress))
        : nullptr;
    const QTableWidgetItem* driverItem = clickedIndex.isValid()
        ? m_table->item(clickedIndex.row(), static_cast<int>(Column::DriverName))
        : nullptr;
    if (indexItem != nullptr && driverItem != nullptr)
    {
        // sourceIndex：该行在 m_rows 中的下标；排序会打乱行号，所以再用两列显示文字确认仍是同一条。
        const std::size_t sourceIndex = static_cast<std::size_t>(indexItem->data(Qt::UserRole).toULongLong());
        if (sourceIndex < m_rows.size())
        {
            const IoTimerRow& jumpRow = m_rows[sourceIndex];
            if (indexItem->text() == pointerText(jumpRow.timerAddress) &&
                driverItem->text() == jumpRow.driverName)
            {
                jumpRowVerified = true;
                // 本页只有 IO_TIMER 对象、设备对象和驱动对象的地址，都是数据结构而非代码；
                // 定时器例程地址存放在私有 IO_TIMER 布局里，本页按设计不解引用，所以不提供反汇编地址，
                // 反汇编窗口不会打开，来源说明也就不用填。
                jumpTarget.address = 0U;
                // 定位模块用拥有该设备的驱动镜像路径，驱动页按文件名过滤。
                jumpTarget.moduleText = jumpRow.imagePath.trimmed();
            }
        }
    }

    QMenu menu(m_table);
    // 改用共享不透明菜单样式：原自写样式缺禁用态文字色，而本菜单现在常驻禁用的“反汇编此处”。
    menu.setStyleSheet(KswordTheme::ContextMenuStyle());
    QAction* startAction = menu.addAction(
        QIcon(QStringLiteral(":/Icon/process_resume.svg")),
        ioTimerText("kernel.iotimer.control.start", QStringLiteral("启动 IoTimer")));
    QAction* stopAction = menu.addAction(
        QIcon(QStringLiteral(":/Icon/process_suspend.svg")),
        ioTimerText("kernel.iotimer.control.stop", QStringLiteral("停止 IoTimer")));
    menu.addSeparator();
    QAction* copyCellAction = menu.addAction(
        QIcon(QStringLiteral(":/Icon/process_copy_cell.svg")),
        ioTimerText("kernel.iotimer.menu.copy_cell", QStringLiteral("复制单元格")));
    // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
    ks::ui::SetTableContextActionRole(copyCellAction, ks::ui::TableContextActionRole::CopyCell);
    QAction* copyRowAction = menu.addAction(
        QIcon(QStringLiteral(":/Icon/process_copy_row.svg")),
        ioTimerText("kernel.iotimer.menu.copy_row", QStringLiteral("复制当前行")));
    // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
    ks::ui::SetTableContextActionRole(copyRowAction, ks::ui::TableContextActionRole::CopyRows);
    const bool canControl = !m_controlInFlight &&
        !m_refreshRunning.load(std::memory_order_relaxed) && selectedRow() != nullptr;
    startAction->setEnabled(canControl);
    stopAction->setEnabled(canControl);
    copyCellAction->setEnabled(clickedIndex.isValid());
    copyRowAction->setEnabled(m_table->currentRow() >= 0);

    // 复制动作之后追加“反汇编此处”“在驱动页定位模块”，点击处理由共享入口完成。
    // jumpActions：共享入口返回的两项动作，用于改写本页“反汇编此处”的禁用原因。
    const ks::ui::KernelAddressMenuActions jumpActions =
        ks::ui::AppendKernelAddressActions(menu, this, jumpTarget);
    if (jumpRowVerified && jumpActions.disassembleAction != nullptr)
    {
        // 命中了有效行时说明具体原因：这一行没有定时器例程地址可看。
        jumpActions.disassembleAction->setToolTip(ioTimerText(
            "kernel.iotimer.menu.no_routine_address",
            QStringLiteral("此行只记录了定时器对象地址，没有定时器例程地址")));
    }

    const QAction* selectedAction = menu.exec(m_table->viewport()->mapToGlobal(localPosition));
    if (selectedAction == nullptr)
    {
        return;
    }
    if (selectedAction == startAction)
    {
        runControlAction(KSWORD_ARK_IO_TIMER_CONTROL_ACTION_START);
        return;
    }
    if (selectedAction == stopAction)
    {
        runControlAction(KSWORD_ARK_IO_TIMER_CONTROL_ACTION_STOP);
        return;
    }

    QString clipboardText;
    if (selectedAction == copyCellAction && clickedIndex.isValid())
    {
        const QTableWidgetItem* item = m_table->item(clickedIndex.row(), clickedIndex.column());
        clipboardText = item != nullptr ? item->text() : QString();
    }
    else if (selectedAction == copyRowAction && m_table->currentRow() >= 0)
    {
        QStringList fields;
        for (int column = 0; column < m_table->columnCount(); ++column)
        {
            const QTableWidgetItem* item = m_table->item(m_table->currentRow(), column);
            fields.push_back(normalizedCellText(item != nullptr ? item->text() : QString()));
        }
        clipboardText = fields.join(QLatin1Char('\t'));
    }

    if (!clipboardText.isEmpty() && QApplication::clipboard() != nullptr)
    {
        QApplication::clipboard()->setText(clipboardText);
    }
}

QString KernelIoTimerTab::pointerText(const std::uint64_t address)
{
    return QStringLiteral("0x%1").arg(static_cast<qulonglong>(address), 16, 16, QChar('0')).toUpper();
}

QString KernelIoTimerTab::normalizedCellText(const QString& text)
{
    QString normalized = text;
    normalized.replace(QLatin1Char('\t'), QLatin1Char(' '));
    normalized.replace(QLatin1Char('\r'), QLatin1Char(' '));
    normalized.replace(QLatin1Char('\n'), QLatin1Char(' '));
    return normalized;
}
