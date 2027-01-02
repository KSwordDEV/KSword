#include "../UI/StructuredFieldView.h"
#include "../UI/TableContextMenu.h"
#include "../UI/PageControlStyle.h"
#include "../UI/ToolbarMetrics.h"
#include "KernelDockCidTab.h"
#include "KernelDock.h"
#include "../UI/VisibleTableWidget.h"
#include "../UI/InlineProgressStrip.h" // 页内进度行：刷新时在工具栏下方按三个查询阶段显示。
#include "KernelScanProgress.h"        // 页内进度代次与工作线程侧阶段投递。

// ============================================================
// KernelDockCidTab.cpp
// 作用说明：
// 1) 聚合进程 / 线程 cross-view 证据，形成只读 CID 视图；
// 2) 通过 ArkDriverClient 查询 R0 结果，不在 UI 线程做耗时采集；
// 3) 不暴露任何 patch、unlink、restore 或其他写路径。
// ============================================================

#include "../ArkDriverClient/ArkDriverClient.h"
#include "../UI/DriverUnavailableNotice.h" // 驱动没有运行时的状态说明与“加载驱动”入口。
#include "../UI/CodeEditorWidget.h"
#include "../UI/DetailLayoutRegistry.h"
#include "../UI/HeaderColumnMenu.h" // 表头右键逐列显隐：默认隐藏的标志列可以勾回。
#include "../UI/TableInteractionSupport.h"
#include "../UI/TableRowFilterSupport.h"
#include "../theme.h"

#include <QAbstractItemView>
#include <QAction>
#include <QApplication>
#include <QBrush>
#include <QClipboard>
#include <QColor>
#include <QCoreApplication>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QIcon>
#include <QLabel>
#include <QModelIndex>
#include <QLineEdit>
#include <QMenu>
#include <QMetaObject>
#include <QPoint>
#include <QPointer>
#include <QPushButton>
#include <QPixmap>
#include <QStringList>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QThreadPool>
#include <QTimer>
#include <QScrollBar>
#include <QVBoxLayout>

#include <algorithm>
#include <cstddef>
#include <thread>
#include <utility>

using ksword::kernel_dock_internal::kernelText;

namespace
{
    enum class CidColumn : int
    {
        Kind = 0,
        CidValue,
        ProcessId,
        ThreadId,
        Image,
        ObjectAddress,
        StartAddress,
        SourceMask,
        AnomalyFlags,
        CidEntryFlags,
        Confidence,
        DetailStatus,
        Denoise,
        Status,
        Count
    };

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

    QString menuStyle()
    {
        // CID 页右键菜单：
        // - 输入：无；
        // - 处理：统一复用全局不透明 QMenu 样式，避免 palette role 在浅色/深色 Dock 中出现透明背景；
        // - 返回：可直接 setStyleSheet 的菜单样式文本。
        return KswordTheme::ContextMenuStyle();
    }

    QString statusLabelStyle(const QString& colorHex)
    {
        return QStringLiteral("color:%1;font-weight:600;").arg(colorHex);
    }

    QString safeText(const QString& valueText, const QString& fallbackText)
    {
        return valueText.trimmed().isEmpty() ? fallbackText : valueText;
    }

    QString safeText(const QString& valueText)
    {
        return safeText(valueText, kernelText("kernel.cid.placeholder.empty", QStringLiteral("<空>")));
    }

    QString emptyText()
    {
        return kernelText("kernel.cid.placeholder.empty", QStringLiteral("<空>"));
    }

    QString friendlyIoMessage(const QString& messageText)
    {
        // friendlyIoMessage：
        // - 输入：ArkDriverClient::IoResult::message 或派生诊断文本；
        // - 处理：把常见 DeviceIoControl/unsupported/capability 文本转换为中文可读说明；
        // - 返回：适合状态栏、详情区展示的短文本，不隐藏 status/count 等结构化字段。
        const QString trimmedText = messageText.trimmed();
        if (trimmedText.isEmpty())
        {
            return kernelText("kernel.cid.message.no_driver_message", QStringLiteral("无额外驱动消息"));
        }
        if (trimmedText.contains(QStringLiteral("DeviceIoControl"), Qt::CaseInsensitive))
        {
            return kernelText("kernel.cid.message.device_io_failure", QStringLiteral("驱动接口调用失败或当前驱动版本不匹配"));
        }
        if (trimmedText.contains(QStringLiteral("unsupported"), Qt::CaseInsensitive) ||
            trimmedText.contains(QStringLiteral("not supported"), Qt::CaseInsensitive))
        {
            return kernelText("kernel.cid.message.unsupported", QStringLiteral("当前驱动不支持该 CID/cross-view 查询入口"));
        }
        if (trimmedText.contains(QStringLiteral("capability"), Qt::CaseInsensitive) ||
            trimmedText.contains(QStringLiteral("DynData"), Qt::CaseInsensitive))
        {
            return kernelText("kernel.cid.message.capability", QStringLiteral("动态偏移能力未满足，请先查看 DynData/Capability 状态"));
        }
        return trimmedText;
    }

    // friendlyIoResult 作用：把一次查询的统一结果转成状态栏、详情区可读的短文本。
    // - 调用方式：工作线程拼错误说明、CID 表摘要时调用；只读取结果字段，不访问界面；
    // - 入参 io：ArkDriverClient 返回的统一结果；
    // - 返回：打不开驱动设备时为中文说明（含错误码）；其它情形交给 friendlyIoMessage 按原规则处理消息文本。
    QString friendlyIoResult(const ksword::ark::IoResult& io)
    {
        // driverIssueText：驱动没有运行 / 没有权限等打开失败的说明；空串表示设备已打开，失败在后续请求里。
        const QString driverIssueText = ks::ui::DriverAccessIssueText(io);
        if (!driverIssueText.isEmpty())
        {
            return driverIssueText;
        }
        return friendlyIoMessage(QString::fromStdString(io.message));
    }

    // refreshFailedStatusText 作用：生成整轮刷新失败时工具栏状态标签的文字。
    // - 调用方式：applyRefreshResult 与 applyFilter 在上一轮刷新失败时调用（界面线程）；
    // - 入参 driverOpenFailed / driverWin32Error：本轮是否连驱动设备都打不开及对应错误码；
    //   errorText：三项查询拼出的原有失败说明；
    // - 返回：打不开驱动设备时为带“状态：”前缀的统一说明，否则为原有“刷新失败”文字。
    QString refreshFailedStatusText(const bool driverOpenFailed, const unsigned long driverWin32Error, const QString& errorText)
    {
        // driverIssueText：统一的驱动不可用说明；空串表示失败与打开设备无关。
        const QString driverIssueText = ks::ui::DriverAccessIssueStatusText(driverOpenFailed, driverWin32Error);
        if (!driverIssueText.isEmpty())
        {
            return driverIssueText;
        }
        return kernelText("kernel.cid.status.failed", QStringLiteral("状态：刷新失败 - %1")).arg(errorText);
    }

    QString formatAddressText(const std::uint64_t value)
    {
        return QStringLiteral("0x%1").arg(static_cast<qulonglong>(value), 16, 16, QChar('0')).toUpper();
    }

}

KernelDockCidTab::KernelDockCidTab(QWidget* parent)
    : QWidget(parent)
{
    initializeUi();
    initializeConnections();

    QMetaObject::invokeMethod(this, [this]() {
        refreshAsync();
    }, Qt::QueuedConnection);
}

void KernelDockCidTab::initializeUi()
{
    auto* rootLayout = new QVBoxLayout(this);
    rootLayout->setContentsMargins(8, 8, 8, 8);
    rootLayout->setSpacing(6);

    m_toolbarLayout = new QHBoxLayout();
    m_toolbarLayout->setContentsMargins(0, 0, 0, 0);
    m_toolbarLayout->setSpacing(6);

    m_refreshButton = new QPushButton(QIcon(":/Icon/process_refresh.svg"), QString(), this);
    // 逐页引导目标：CID 表刷新按钮。
    m_refreshButton->setProperty("ks_tour_target", QStringLiteral("ks_kernel_cid_refresh"));
    KswordTheme::ApplyCompactIconButtonMetrics(m_refreshButton);
    m_refreshButton->setToolTip(kernelText("kernel.cid.toolbar.refresh.tooltip", QStringLiteral("刷新 CID / cross-view 证据")));
    m_refreshButton->setStyleSheet(blueButtonStyle());

    m_filterEdit = new QLineEdit(this);
    m_filterEdit->setPlaceholderText(kernelText("kernel.cid.toolbar.filter.placeholder", QStringLiteral("按类型/PID/TID/地址/状态/异常/详情筛选")));
    m_filterEdit->setClearButtonEnabled(true);
    ks::ui::StyleSearchField(m_filterEdit);

    m_statusLabel = new QLabel(kernelText("kernel.cid.status.waiting", QStringLiteral("状态：等待刷新")), this);
    m_statusLabel->setStyleSheet(statusLabelStyle(KswordTheme::TextSecondaryHex()));

    m_toolbarLayout->addWidget(m_refreshButton, 0);
    m_toolbarLayout->addWidget(m_filterEdit, 1);
    m_toolbarLayout->addWidget(m_statusLabel, 0);
    // driverStartButton：驱动没有运行时出现在状态后面的“加载驱动”入口；驱动启动后自动重新读取本页。
    // 按钮是本页子控件，回调里的 this 与按钮同生命周期；结果回到界面线程时用 findIn 取回。
    auto* driverStartButton = new ks::ui::DriverStartButton(this, [this]() { refreshAsync(); });
    m_toolbarLayout->addWidget(driverStartButton, 0);
    ks::ui::NormalizeToolbarRow(m_toolbarLayout);
    rootLayout->addLayout(m_toolbarLayout);

    // 刷新进度行：紧贴工具栏下方，默认隐藏不占位；按“进程交叉视图 → 线程交叉视图 → CID 表”三个阶段显示。
    // 每个阶段都是一次 R0 查询，中途无法停止，因此不提供取消。
    m_progressStrip = new ks::ui::InlineProgressStrip(this);
    rootLayout->addWidget(m_progressStrip);

    m_table = new ks::ui::VisibleTableWidget(this);
    ks::ui::SetTableRowFilterBusinessOwnership(m_table, ks::ui::TableRowFilterBusinessOwnership::ExclusiveSharedIdentity);
    // CID 多源对象异常与消失需要保存现场以供比较。
    ks::ui::SetTableActionBarMode(m_table, ks::ui::TableActionBarMode::Full);
    m_table->setColumnCount(static_cast<int>(CidColumn::Count));
    m_table->setHorizontalHeaderLabels(QStringList{
        kernelText("kernel.cid.header.kind", QStringLiteral("类型")),
        QStringLiteral("CID"),
        QStringLiteral("PID"),
        QStringLiteral("TID"),
        kernelText("kernel.cid.header.image", QStringLiteral("图像")),
        kernelText("kernel.cid.header.object_address", QStringLiteral("对象地址")),
        kernelText("kernel.cid.header.start_address", QStringLiteral("起始地址")),
        QStringLiteral("SourceMask"),
        QStringLiteral("AnomalyFlags"),
        QStringLiteral("CID Flags"),
        QStringLiteral("Confidence"),
        QStringLiteral("DetailStatus"),
        QStringLiteral("Denoise"),
        kernelText("kernel.cid.header.status", QStringLiteral("状态"))
        });
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setSelectionMode(QAbstractItemView::SingleSelection);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_table->setAlternatingRowColors(true);
    m_table->setContextMenuPolicy(Qt::CustomContextMenu);
    m_table->setStyleSheet(itemSelectionStyle());
    m_table->verticalHeader()->setVisible(false);
    m_table->horizontalHeader()->setStyleSheet(headerStyle());
    m_table->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    m_table->horizontalHeader()->setSectionResizeMode(static_cast<int>(CidColumn::Image), QHeaderView::Stretch);
    m_table->horizontalHeader()->setSectionResizeMode(static_cast<int>(CidColumn::Status), QHeaderView::Stretch);
    // 原始标志列默认隐藏：SourceMask / AnomalyFlags / CID Flags / Denoise 显示“0x… [标志]”，
    // 大多数行是全零或相同组合，DetailStatus 几乎都是 OK。五列的完整值都在右侧详情里，
    // 需要逐行比较时可从表头右键菜单勾回；有异常标志的行另在“类型”列标色（见 rebuildTable）。
    // hiddenByDefaultColumns：首次创建表格时默认隐藏的列（本页不保存列布局，每次打开都按此默认）。
    const CidColumn hiddenByDefaultColumns[] = {
        CidColumn::SourceMask,
        CidColumn::AnomalyFlags,
        CidColumn::CidEntryFlags,
        CidColumn::DetailStatus,
        CidColumn::Denoise
    };
    for (const CidColumn hiddenColumn : hiddenByDefaultColumns)
    {
        m_table->setColumnHidden(static_cast<int>(hiddenColumn), true);
    }
    ks::ui::InstallHeaderColumnMenu(m_table);
    rootLayout->addWidget(m_table, 1);

    m_detailEditor = new ks::ui::StructuredFieldView(this);
    // 逐页引导目标：CID 对象详情区。
    m_detailEditor->setProperty("ks_tour_target", QStringLiteral("ks_kernel_cid_detail"));

    m_detailEditor->setDocument(ks::ui::FieldDocument{}.note(kernelText("kernel.cid.detail.initial", QStringLiteral("请选择一条 cross-view 记录查看详情。"))));
    rootLayout->addWidget(m_detailEditor, 1);

    ks::ui::DetailLayoutRegistry::registerStructuredHost(m_table, m_detailEditor, this);
    // 自适应详情：条件满足时 CID 详情显示在主窗口右侧面板（标题“详情 · CID表”），否则仍在下方折叠。
    // 本页没有自建分隔器，宿主首次布局时创建；面板与快捷键在分隔器就绪后才生效。
    ks::ui::DetailLayoutRegistry::enableAdaptiveSidePanel(
        m_detailEditor,
        QStringLiteral("kernel.cid"),
        QStringLiteral("CID表"));
}

void KernelDockCidTab::initializeConnections()
{
    connect(m_refreshButton, &QPushButton::clicked, this, [this]() {
        refreshAsync();
    });
    m_filterTimer = new QTimer(this);
    m_filterTimer->setSingleShot(true);
    m_filterTimer->setInterval(120);
    connect(m_filterTimer, &QTimer::timeout, this, [this]() { applyFilter(); });
    connect(m_filterEdit, &QLineEdit::textChanged, this, [this]() { m_filterTimer->start(); });
    // 详情去抖：
    // - 连按方向键或逐字输入过滤词时，选中行会以按键频次变化；
    // - 本地字段立即渲染，R0 对象摘要延后到最后一次变化之后再发一次 IOCTL。
    m_detailRequestTimer = new QTimer(this);
    m_detailRequestTimer->setSingleShot(true);
    m_detailRequestTimer->setInterval(150);
    connect(m_detailRequestTimer, &QTimer::timeout, this, [this]() {
        requestKernelObjectSummaryAsync();
    });
    connect(m_table, &QTableWidget::currentCellChanged, this, [this](int, int, int, int) {
        scheduleDetailRefresh();
    });
    connect(m_table, &QTableWidget::customContextMenuRequested, this, [this](const QPoint& localPosition) {
        showContextMenu(localPosition);
    });
}

void KernelDockCidTab::refreshAsync()
{
    if (m_refreshing.exchange(true))
    {
        return;
    }

    m_refreshButton->setEnabled(false);
    m_statusLabel->setText(kernelText("kernel.cid.status.refreshing", QStringLiteral("状态：刷新中...")));
    m_statusLabel->setStyleSheet(statusLabelStyle(KswordTheme::PrimaryBlueHex));

    // 页内进度：三个阶段各是一次 R0 查询，没有逐项计数，按阶段比例显示。
    // progressGeneration：本轮代次，结果回到 UI 线程时只结束属于本轮的进度行。
    const std::uint64_t progressGeneration = ksword::kernel_progress::beginStripRun(
        m_progressStrip,
        QStringLiteral("正在读取进程交叉视图"),
        0);
    // progressRelay：工作线程侧节流投递器，分 3 个阶段，按值移入工作线程。
    ksword::kernel_progress::ThrottledProgressRelay progressRelay(
        m_progressStrip,
        progressGeneration,
        3);

    QPointer<KernelDockCidTab> guardThis(this);
    std::thread([guardThis, progressRelay, progressGeneration]() mutable {
        std::vector<CidEvidenceRow> rows;
        QString errorText;

        const ksword::ark::DriverClient client;
        // 第 1 阶段：进程多源交叉视图。
        progressRelay.report(0, 0, QStringLiteral("正在读取进程交叉视图"), 0);
        const ksword::ark::ProcessCrossViewResult processResult = client.queryProcessCrossView();
        // 第 2 阶段：线程多源交叉视图。
        progressRelay.report(0, 0, QStringLiteral("正在读取线程交叉视图"), 1);
        const ksword::ark::ThreadCrossViewResult threadResult = client.queryThreadCrossView();
        // 第 3 阶段：R0 CID 表原始枚举。
        progressRelay.report(0, 0, QStringLiteral("正在枚举 CID 表"), 2);
        const ksword::ark::CidTableAuditResult cidTableResult = client.enumCidTable();
        const bool processOk = processResult.io.ok;
        const bool threadOk = threadResult.io.ok;
        const bool cidOk = cidTableResult.io.ok;
        CidTableSummary cidSummary{};
        cidSummary.queried = true;
        cidSummary.ok = cidTableResult.io.ok;
        cidSummary.unsupported = cidTableResult.unsupported;
        cidSummary.status = cidTableResult.status;
        cidSummary.totalCount = cidTableResult.totalCount;
        cidSummary.returnedCount = cidTableResult.returnedCount;
        cidSummary.visitedCount = cidTableResult.visitedCount;
        cidSummary.maxVisitCount = cidTableResult.maxVisitCount;
        cidSummary.flags = cidTableResult.flags;
        cidSummary.lastStatus = cidTableResult.lastStatus;
        cidSummary.pspCidTableAddress = cidTableResult.pspCidTableAddress;
        cidSummary.dynDataCapabilityMask = cidTableResult.dynDataCapabilityMask;
        cidSummary.htTableCodeOffset = cidTableResult.htTableCodeOffset;
        cidSummary.hteLowValueOffset = cidTableResult.hteLowValueOffset;
        cidSummary.messageText = friendlyIoResult(cidTableResult.io);

        // driverOpenIo：三项查询里第一个“连驱动设备都打不开”的结果；三项查询共用同一个设备，取一个即可。
        const ksword::ark::IoResult* const driverOpenIo = processResult.io.deviceOpenFailed
            ? &processResult.io
            : threadResult.io.deviceOpenFailed
            ? &threadResult.io
            : cidTableResult.io.deviceOpenFailed
            ? &cidTableResult.io
            : nullptr;
        // driverOpenFailed / driverWin32Error：带回界面线程，决定状态文字与“加载驱动”入口。
        const bool driverOpenFailed = driverOpenIo != nullptr;
        const unsigned long driverWin32Error = driverOpenIo != nullptr ? driverOpenIo->win32Error : 0UL;

        if (processOk)
        {
            for (const ksword::ark::ProcessCrossViewEntry& entry : processResult.entries)
            {
                CidEvidenceRow row{};
                row.isThread = false;
                row.processId = entry.processId;
                row.parentProcessId = entry.parentProcessId;
                row.objectAddress = entry.objectAddress;
                row.startAddress = entry.startAddress;
                row.sourceMask = entry.sourceMask;
                row.anomalyFlags = entry.anomalyFlags;
                row.dynDataCapabilityMask = entry.dynDataCapabilityMask;
                row.lastStatus = entry.lastStatus;
                row.confidence = entry.confidence;
                row.detailStatus = entry.detailStatus;
                row.denoiseFlags = entry.denoiseFlags;
                row.publicProcessId = entry.publicProcessId;
                row.activeListProcessId = entry.activeListProcessId;
                row.cidTableProcessId = entry.cidTableProcessId;
                row.publicWalkStatus = entry.publicWalkStatus;
                row.activeListStatus = entry.activeListStatus;
                row.cidTableStatus = entry.cidTableStatus;
                row.imageNameText = QString::fromStdString(entry.imageName);
                row.detailText = friendlyIoMessage(QString::fromStdString(entry.detail));
                rows.push_back(std::move(row));
            }
        }
        else
        {
            errorText += kernelText("kernel.cid.error.process", QStringLiteral("进程 cross-view 失败: %1\n"))
                .arg(friendlyIoResult(processResult.io));
        }

        if (threadOk)
        {
            for (const ksword::ark::ThreadCrossViewEntry& entry : threadResult.entries)
            {
                CidEvidenceRow row{};
                row.isThread = true;
                row.processId = entry.processId;
                row.threadId = entry.threadId;
                row.processObjectAddress = entry.processObjectAddress;
                row.objectAddress = entry.objectAddress;
                row.startAddress = entry.startAddress;
                row.sourceMask = entry.sourceMask;
                row.anomalyFlags = entry.anomalyFlags;
                row.dynDataCapabilityMask = entry.dynDataCapabilityMask;
                row.lastStatus = entry.lastStatus;
                row.confidence = entry.confidence;
                row.detailStatus = entry.detailStatus;
                row.denoiseFlags = entry.denoiseFlags;
                row.publicThreadId = entry.publicThreadId;
                row.threadListThreadId = entry.threadListThreadId;
                row.cidTableThreadId = entry.cidTableThreadId;
                row.publicProcessId = entry.publicProcessId;
                row.threadListProcessId = entry.threadListProcessId;
                row.cidTableProcessId = entry.cidTableProcessId;
                row.publicWalkStatus = entry.publicWalkStatus;
                row.threadListStatus = entry.threadListStatus;
                row.cidTableStatus = entry.cidTableStatus;
                row.startAddressStatus = entry.startAddressStatus;
                row.imageNameText = QString::fromStdString(entry.imageName);
                row.detailText = friendlyIoMessage(QString::fromStdString(entry.detail));
                rows.push_back(std::move(row));
            }
        }
        else
        {
            errorText += kernelText("kernel.cid.error.thread", QStringLiteral("线程 cross-view 失败: %1\n"))
                .arg(friendlyIoResult(threadResult.io));
        }

        if (cidOk)
        {
            for (const KSWORD_ARK_CID_TABLE_ENTRY& entry : cidTableResult.entries)
            {
                CidEvidenceRow row{};
                row.isRawCid = true;
                row.isThread = entry.expectedObjectKind == KSWORD_ARK_CID_OBJECT_KIND_THREAD;
                row.cidValue = entry.cidValue;
                row.cidHandleIndex = entry.handleIndex;
                row.cidExpectedKind = entry.expectedObjectKind;
                row.cidEntryFlags = entry.flags;
                row.cidReferenceStatus = entry.referenceStatus;
                row.objectAddress = entry.objectAddress;
                row.sourceMask = KSWORD_ARK_CROSSVIEW_SOURCE_CID_TABLE;
                row.detailStatus = entry.lookupStatus;
                row.lastStatus = entry.referenceStatus;
                if (entry.expectedObjectKind == KSWORD_ARK_CID_OBJECT_KIND_PROCESS)
                {
                    row.processId = entry.cidValue;
                    row.cidTableProcessId = entry.cidValue;
                }
                else if (entry.expectedObjectKind == KSWORD_ARK_CID_OBJECT_KIND_THREAD)
                {
                    row.threadId = entry.cidValue;
                    row.cidTableThreadId = entry.cidValue;
                }
                if ((entry.flags & KSWORD_ARK_CID_ENTRY_FLAG_DANGLING) != 0U)
                {
                    row.anomalyFlags |= KSWORD_ARK_CROSSVIEW_ANOMALY_DANGLING_OBJECT;
                }
                if ((entry.flags & KSWORD_ARK_CID_ENTRY_FLAG_TYPE_MISMATCH) != 0U)
                {
                    row.anomalyFlags |= KSWORD_ARK_CROSSVIEW_ANOMALY_PID_FIELD_MISMATCH;
                }
                row.imageNameText = cidKindText(entry.expectedObjectKind);
                row.detailText = kernelText("kernel.cid.detail.raw_row", QStringLiteral("R0 CID table row：handleIndex=%1，lookupStatus=%2，referenceStatus=%3，flags=%4"))
                    .arg(entry.handleIndex)
                    .arg(statusLabelText(entry.lookupStatus))
                    .arg(statusLabelText(entry.referenceStatus))
                    .arg(cidEntryFlagsText(entry.flags));
                rows.push_back(std::move(row));
            }
        }
        else
        {
            errorText += kernelText("kernel.cid.error.cid_table", QStringLiteral("R0 CID 表枚举失败: %1\n"))
                .arg(friendlyIoResult(cidTableResult.io));
        }

        std::sort(rows.begin(), rows.end(), [](const CidEvidenceRow& left, const CidEvidenceRow& right) {
            if (left.isRawCid != right.isRawCid)
            {
                return left.isRawCid < right.isRawCid;
            }
            if (left.isThread != right.isThread)
            {
                return left.isThread < right.isThread;
            }
            if (left.processId != right.processId)
            {
                return left.processId < right.processId;
            }
            return left.threadId < right.threadId;
        });

        KernelDockCidTab* const contextObject = guardThis.data();
        if (contextObject == nullptr)
        {
            return;
        }

        QMetaObject::invokeMethod(contextObject, [guardThis, progressGeneration, rows = std::move(rows), errorText, processOk, threadOk, cidOk, cidSummary, driverOpenFailed, driverWin32Error]() mutable {
            if (guardThis == nullptr)
            {
                return;
            }

            // 结果（成功或失败）已回到 UI 线程：结束本轮进度行，后续只剩表格提交。
            ksword::kernel_progress::finishStripRun(guardThis->m_progressStrip, progressGeneration);

            auto applySnapshot = [
                guardThis,
                rows = std::move(rows),
                errorText = errorText.trimmed(),
                success = processOk || threadOk || cidOk,
                cidSummary,
                driverOpenFailed,
                driverWin32Error]() mutable
            {
                if (guardThis == nullptr)
                {
                    return;
                }
                guardThis->m_cidSummary = cidSummary;
                guardThis->applyRefreshResult(std::move(rows), errorText, success, driverOpenFailed, driverWin32Error);
            };

            if (ks::ui::DeferTableUiCommitIfContextMenuOpen(
                    guardThis.data(),
                    QStringLiteral("kernel-cid-snapshot"),
                    {guardThis->m_table},
                    applySnapshot))
            {
                return;
            }
            applySnapshot();
        }, Qt::QueuedConnection);
    }).detach();
}

void KernelDockCidTab::applyRefreshResult(
    std::vector<CidEvidenceRow> rows,
    const QString& errorText,
    const bool success,
    const bool driverOpenFailed,
    const unsigned long driverWin32Error)
{
    m_refreshing.store(false);
    m_refreshButton->setEnabled(true);
    m_lastSnapshotSuccess = success;
    m_lastSnapshotError = errorText;
    // 打不开驱动设备的状态先记下：重建表格与筛选变化时 applyFilter 也会按它重写失败状态。
    m_lastDriverOpenFailed = !success && driverOpenFailed;
    m_lastDriverWin32Error = m_lastDriverOpenFailed ? driverWin32Error : 0UL;
    m_rows = std::move(rows);
    rebuildTable();

    // 驱动没有运行时显示“加载驱动”入口；部分成功或全部成功时隐藏。
    if (ks::ui::DriverStartButton* const driverStartButton = ks::ui::DriverStartButton::findIn(this))
    {
        driverStartButton->showForState(m_lastDriverOpenFailed, m_lastDriverWin32Error);
    }

    if (!success)
    {
        m_statusLabel->setText(refreshFailedStatusText(m_lastDriverOpenFailed, m_lastDriverWin32Error, errorText));
        m_statusLabel->setStyleSheet(statusLabelStyle(KswordTheme::ErrorHex()));
    }
}

void KernelDockCidTab::rebuildTable()
{
    if (m_table == nullptr)
    {
        return;
    }

    ks::ui::DetailLayoutRegistry::prepareDataRebuild(m_detailEditor);

    m_table->setSortingEnabled(false);
    m_filterTimer->stop();
    m_filterActive = false;
    m_unfilteredSelection = QPersistentModelIndex();
    m_diagnosticItems.fill(nullptr);
    m_diagnosticDocument = ks::ui::FieldDocument();
    ks::ui::ApplyTableRowFilter(m_table, {});
    m_table->setRowCount(0);

    for (std::size_t index = 0; index < m_rows.size(); ++index)
    {
        const CidEvidenceRow& row = m_rows[index];

        const int rowIndex = m_table->rowCount();
        m_table->insertRow(rowIndex);

        auto* kindItem = readOnlyItem(row.isRawCid
            ? QStringLiteral("CID/%1").arg(cidKindText(row.cidExpectedKind))
            : roleText(row.isThread));
        auto* cidValueItem = readOnlyItem(row.cidValue == 0U ? emptyText() : QString::number(row.cidValue));
        auto* pidItem = readOnlyItem(row.processId == 0U ? emptyText() : QString::number(row.processId));
        auto* tidItem = readOnlyItem(row.isThread ? QString::number(row.threadId) : emptyText());
        auto* imageItem = readOnlyItem(safeText(row.imageNameText));
        auto* objectItem = readOnlyItem(formatHex64(row.objectAddress));
        auto* startItem = readOnlyItem(formatHex64(row.startAddress));
        auto* sourceItem = readOnlyItem(sourceMaskText(row.sourceMask));
        auto* anomalyItem = readOnlyItem(anomalyFlagsText(row.anomalyFlags));
        auto* cidFlagsItem = readOnlyItem(cidEntryFlagsText(row.cidEntryFlags));
        auto* confidenceItem = readOnlyItem(QString::number(row.confidence));
        auto* detailStatusItem = readOnlyItem(detailStatusText(row.detailStatus));
        auto* denoiseItem = readOnlyItem(denoiseFlagsText(row.denoiseFlags));
        auto* statusItem = readOnlyItem(statusLabelText(row.lastStatus));

        kindItem->setData(Qt::UserRole, static_cast<qulonglong>(index));
        kindItem->setData(Qt::UserRole + 1, searchableFields(row));
        if ((row.anomalyFlags & KSWORD_ARK_CROSSVIEW_ANOMALY_DANGLING_OBJECT) != 0U ||
            (row.anomalyFlags & KSWORD_ARK_CROSSVIEW_ANOMALY_THREAD_ORPHAN) != 0U)
        {
            anomalyItem->setForeground(QBrush(KswordTheme::WarningColor()));
        }
        if ((row.anomalyFlags & KSWORD_ARK_CROSSVIEW_ANOMALY_PID_FIELD_MISMATCH) != 0U ||
            (row.anomalyFlags & KSWORD_ARK_CROSSVIEW_ANOMALY_START_ADDRESS_OUTSIDE_MODULE) != 0U)
        {
            anomalyItem->setForeground(QBrush(KswordTheme::ErrorColor()));
        }
        // AnomalyFlags 列默认隐藏：有异常标志的行把同一前景色带到“类型”列，悬停提示写出标志，
        // 默认列布局下异常行仍然醒目。
        if (row.anomalyFlags != 0U)
        {
            // anomalyForeground：上面按严重程度给异常标志列设置的前景色；未设置时“类型”列保持默认文字色。
            const QVariant anomalyForeground = anomalyItem->data(Qt::ForegroundRole);
            if (anomalyForeground.isValid())
            {
                kindItem->setData(Qt::ForegroundRole, anomalyForeground);
            }
            kindItem->setToolTip(QStringLiteral("%1: %2").arg(
                QStringLiteral("AnomalyFlags"),
                anomalyFlagsText(row.anomalyFlags)));
        }

        m_table->setItem(rowIndex, static_cast<int>(CidColumn::Kind), kindItem);
        m_table->setItem(rowIndex, static_cast<int>(CidColumn::CidValue), cidValueItem);
        m_table->setItem(rowIndex, static_cast<int>(CidColumn::ProcessId), pidItem);
        m_table->setItem(rowIndex, static_cast<int>(CidColumn::ThreadId), tidItem);
        m_table->setItem(rowIndex, static_cast<int>(CidColumn::Image), imageItem);
        m_table->setItem(rowIndex, static_cast<int>(CidColumn::ObjectAddress), objectItem);
        m_table->setItem(rowIndex, static_cast<int>(CidColumn::StartAddress), startItem);
        m_table->setItem(rowIndex, static_cast<int>(CidColumn::SourceMask), sourceItem);
        m_table->setItem(rowIndex, static_cast<int>(CidColumn::AnomalyFlags), anomalyItem);
        m_table->setItem(rowIndex, static_cast<int>(CidColumn::CidEntryFlags), cidFlagsItem);
        m_table->setItem(rowIndex, static_cast<int>(CidColumn::Confidence), confidenceItem);
        m_table->setItem(rowIndex, static_cast<int>(CidColumn::DetailStatus), detailStatusItem);
        m_table->setItem(rowIndex, static_cast<int>(CidColumn::Denoise), denoiseItem);
        m_table->setItem(rowIndex, static_cast<int>(CidColumn::Status), statusItem);
    }

    insertDiagnosticRow(QString(), QString(), ks::ui::FieldDocument());
    m_table->setSortingEnabled(true);
    applyFilter(false);
}

void KernelDockCidTab::applyFilter(const bool allowDeferred)
{
    const QPointer<KernelDockCidTab> guard(this);
    if (allowDeferred && ks::ui::DeferTableUiCommitIfContextMenuOpen(this, QStringLiteral("kernel-cid-filter"),
        {m_table}, [guard]() { if (guard) guard->applyFilter(); })) return;
    const QString keyword = m_filterEdit->text().trimmed();
    const bool active = !keyword.isEmpty();
    if (active && !m_filterActive)
    {
        m_unfilteredSelection = m_table->currentIndex();
        m_unfilteredHorizontalScroll = m_table->horizontalScrollBar()->value();
        m_unfilteredVerticalScroll = m_table->verticalScrollBar()->value();
    }
    std::size_t visibleCount = 0;
    for (int row = 0; row < m_table->rowCount(); ++row)
    {
        const auto* item = m_table->item(row, 0);
        if (item == nullptr || !item->data(Qt::UserRole + 2).toString().isEmpty()) continue;
        const auto values = item->data(Qt::UserRole + 1).toStringList();
        if (keyword.isEmpty() || std::any_of(values.cbegin(), values.cend(), [&keyword](const QString& value) { return value.contains(keyword, Qt::CaseInsensitive); })) ++visibleCount;
    }
    const QString cidSummaryText = m_cidSummary.queried
        ? kernelText("kernel.cid.status.summary_detail", QStringLiteral("；PspCidTable=%1；CID returned/total=%2/%3；status=%4；truncated=%5；visited=%6/%7"))
            .arg(formatHex64(m_cidSummary.pspCidTableAddress))
            .arg(m_cidSummary.returnedCount)
            .arg(m_cidSummary.totalCount)
            .arg(cidEnumStatusText(m_cidSummary.status))
            .arg(cidSummaryTruncated(m_cidSummary)
                ? kernelText("kernel.cid.value.yes", QStringLiteral("是"))
                : kernelText("kernel.cid.value.no", QStringLiteral("否")))
            .arg(m_cidSummary.visitedCount)
            .arg(m_cidSummary.maxVisitCount)
        : QString();
    m_statusLabel->setText(kernelText("kernel.cid.status.loaded", QStringLiteral("状态：已加载 %1 项，显示 %2 项%3"))
        .arg(static_cast<qulonglong>(m_rows.size()))
        .arg(static_cast<qulonglong>(visibleCount))
        .arg(cidSummaryText));
    m_statusLabel->setStyleSheet(statusLabelStyle(KswordTheme::SuccessHex()));

    if (visibleCount == 0U)
    {
        // 空表诊断：
        // - 输入：刷新结果总量与筛选关键字；
        // - 处理：插入一行可复制、可选中的诊断行，避免 CID 页看起来像渲染失败；
        // - 返回：无返回值，详情面板会从 UserRole + 2 读取展开文本。
        const QString reasonText = m_rows.empty()
            ? kernelText("kernel.cid.empty.no_records", QStringLiteral("本轮未返回任何 CID / cross-view 记录。"))
            : kernelText("kernel.cid.empty.no_matches", QStringLiteral("当前筛选条件没有命中 CID / cross-view 记录。"));
        const ks::ui::FieldDocument detailText = buildDiagnosticDetailText(reasonText);
        insertDiagnosticRow(
            m_rows.empty()
                ? kernelText("kernel.cid.placeholder.no_records", QStringLiteral("<无 CID 记录>"))
                : kernelText("kernel.cid.placeholder.no_matches", QStringLiteral("<筛选无结果>")),
            reasonText,
            detailText);
    }
    else m_diagnosticDocument = ks::ui::FieldDocument();
    if (!m_lastSnapshotSuccess)
    {
        m_statusLabel->setText(refreshFailedStatusText(m_lastDriverOpenFailed, m_lastDriverWin32Error, m_lastSnapshotError));
        m_statusLabel->setStyleSheet(statusLabelStyle(KswordTheme::ErrorHex()));
    }
    QSet<QPersistentModelIndex> excluded;
    int firstVisible = -1;
    for (int row = 0; row < m_table->rowCount(); ++row)
    {
        const auto* item = m_table->item(row, 0);
        const bool diagnostic = item != nullptr && !item->data(Qt::UserRole + 2).toString().isEmpty();
        const auto values = item != nullptr ? item->data(Qt::UserRole + 1).toStringList() : QStringList();
        const bool visible = diagnostic ? visibleCount == 0U : item != nullptr && (keyword.isEmpty() || std::any_of(values.cbegin(), values.cend(), [&keyword](const QString& value) { return value.contains(keyword, Qt::CaseInsensitive); }));
        if (!visible) excluded.insert(m_table->model()->index(row, 0));
        else if (firstVisible < 0) firstVisible = row;
    }
    ks::ui::ApplyTableRowFilter(m_table, excluded);
    if (!active && m_filterActive && m_unfilteredSelection.isValid())
        m_table->setCurrentCell(m_unfilteredSelection.row(), m_unfilteredSelection.column());
    else if (m_table->currentRow() < 0 || ks::ui::IsTableRowExcludedByFilter(m_table, m_table->currentRow()))
    {
        if (firstVisible >= 0) m_table->setCurrentCell(firstVisible, static_cast<int>(CidColumn::Kind));
        else { m_table->setCurrentItem(nullptr); m_table->clearSelection(); }
    }
    if (!active && m_filterActive)
    {
        m_table->horizontalScrollBar()->setValue(m_unfilteredHorizontalScroll);
        m_table->verticalScrollBar()->setValue(m_unfilteredVerticalScroll);
        m_unfilteredSelection = QPersistentModelIndex();
    }
    m_filterActive = active;
    scheduleDetailRefresh();
}

void KernelDockCidTab::showContextMenu(const QPoint& localPosition)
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
    menu.setStyleSheet(menuStyle());
    QAction* copyRowAction = menu.addAction(kernelText("kernel.cid.menu.copy_row", QStringLiteral("复制当前行")));
    // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
    ks::ui::SetTableContextActionRole(copyRowAction, ks::ui::TableContextActionRole::CopyRows);
    copyRowAction->setEnabled(m_table->currentRow() >= 0);
    const CidEvidenceRow* evidenceRow = selectedRow();
    QAction* openProcessAction = menu.addAction(
        QIcon(QStringLiteral(":/Icon/process_details.svg")),
        QStringLiteral("转到进程详细信息"));
    openProcessAction->setEnabled(evidenceRow != nullptr && evidenceRow->processId != 0U);
    const QAction* selectedAction = menu.exec(m_table->viewport()->mapToGlobal(localPosition));
    if (selectedAction == copyRowAction)
    {
        copyCurrentRow();
    }
    else if (selectedAction == openProcessAction && evidenceRow != nullptr)
    {
        ks::ui::OpenProcessDetailByPid(evidenceRow->processId);
    }
}

void KernelDockCidTab::copyCurrentRow() const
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

const KernelDockCidTab::CidEvidenceRow* KernelDockCidTab::selectedRow() const
{
    if (m_table == nullptr || m_table->currentRow() < 0)
    {
        return nullptr;
    }

    if (ks::ui::IsTableRowExcludedByFilter(m_table, m_table->currentRow())) return nullptr;
    const QTableWidgetItem* kindItem = m_table->item(m_table->currentRow(), static_cast<int>(CidColumn::Kind));
    if (kindItem == nullptr)
    {
        return nullptr;
    }
    const QString diagnosticText = kindItem->data(Qt::UserRole + 2).toString();
    if (!diagnosticText.isEmpty())
    {
        return nullptr;
    }

    const std::size_t sourceIndex = static_cast<std::size_t>(kindItem->data(Qt::UserRole).toULongLong());
    return sourceIndex < m_rows.size() ? &m_rows[sourceIndex] : nullptr;
}

ks::ui::FieldDocument KernelDockCidTab::buildDetailText(const CidEvidenceRow* row) const
{
    if (row == nullptr)
    {
        if (m_table != nullptr && m_table->currentRow() >= 0)
        {
            // 诊断行详情：
            // - 输入：当前表格行 Kind 列 UserRole + 2；
            // - 处理：空表/筛选空命中时优先展示完整诊断文本；
            // - 返回：若不是诊断行，则继续给出常规选择提示。
            const QTableWidgetItem* kindItem = m_table->item(m_table->currentRow(), static_cast<int>(CidColumn::Kind));
            const auto& diagnosticText = m_diagnosticDocument;
            if (!diagnosticText.isEmpty())
            {
                return diagnosticText;
            }
        }
        return ks::ui::FieldDocument{}.note(kernelText("kernel.cid.detail.unavailable", QStringLiteral("请选择一条 cross-view 记录查看详情。")));
    }

    ks::ui::FieldDocument lines;
    lines.section(QStringLiteral("CrossView"));
    if (m_cidSummary.queried)
    {
        lines.section(QStringLiteral("R0 CID Table Summary"));
        lines.field(QStringLiteral("PspCidTable address"), QStringLiteral("%1").arg(formatHex64(m_cidSummary.pspCidTableAddress)));
        lines.field(QStringLiteral("returnedCount / totalCount"), QStringLiteral("%1 / %2").arg(QStringLiteral("%1").arg(m_cidSummary.returnedCount)).arg(QStringLiteral("%1").arg(m_cidSummary.totalCount)));
        lines.field(QStringLiteral("status"), QStringLiteral("%1 (%2)").arg(QStringLiteral("%1").arg(formatHex32(m_cidSummary.status))).arg(QStringLiteral("%1").arg(cidEnumStatusText(m_cidSummary.status))));
        lines.field(QStringLiteral("truncated"), QStringLiteral("%1").arg(cidSummaryTruncated(m_cidSummary)
            ? kernelText("kernel.cid.value.yes", QStringLiteral("是"))
            : kernelText("kernel.cid.value.no", QStringLiteral("否"))));
        lines.field(QStringLiteral("visitedCount / maxVisitCount"), QStringLiteral("%1 / %2").arg(QStringLiteral("%1").arg(m_cidSummary.visitedCount)).arg(QStringLiteral("%1").arg(m_cidSummary.maxVisitCount)));
        lines.field(QStringLiteral("responseFlags"), QStringLiteral("%1").arg(formatHex32(m_cidSummary.flags)));
        lines.field(QStringLiteral("lastStatus"), QStringLiteral("%1").arg(statusLabelText(m_cidSummary.lastStatus)));
        lines.field(QStringLiteral("DynDataCapabilityMask"), QStringLiteral("%1").arg(formatHex64(m_cidSummary.dynDataCapabilityMask)));
        lines.field(QStringLiteral("HtTableCodeOffset"), QStringLiteral("%1").arg(formatHex32(m_cidSummary.htTableCodeOffset)));
        lines.field(QStringLiteral("HteLowValueOffset"), QStringLiteral("%1").arg(formatHex32(m_cidSummary.hteLowValueOffset)));
        lines.field(QStringLiteral("R3/R0 说明"), QStringLiteral("%1").arg(safeText(m_cidSummary.messageText)));

    }
    lines.field(QStringLiteral("类型"), QStringLiteral("%1").arg(roleText(row->isThread)));
    lines.field(QStringLiteral("来源"), QStringLiteral("%1").arg(row->isRawCid ? QStringLiteral("R0 enumCidTable") : QStringLiteral("Process/Thread cross-view")));
    lines.field(QStringLiteral("CID"), QStringLiteral("%1").arg(row->cidValue == 0U ? emptyText() : QString::number(row->cidValue)));
    lines.field(QStringLiteral("CID HandleIndex"), QStringLiteral("%1").arg(row->cidHandleIndex));
    lines.field(QStringLiteral("CID EntryKind"), QStringLiteral("%1 (%2)").arg(QStringLiteral("%1").arg(formatHex32(row->cidExpectedKind))).arg(QStringLiteral("%1").arg(cidKindText(row->cidExpectedKind))));
    lines.field(QStringLiteral("CID EntryFlags"), QStringLiteral("%1 (%2)").arg(QStringLiteral("%1").arg(formatHex32(row->cidEntryFlags))).arg(QStringLiteral("%1").arg(cidEntryFlagsText(row->cidEntryFlags))));
    lines.field(QStringLiteral("CID ReferenceStatus"), QStringLiteral("%1").arg(statusLabelText(row->cidReferenceStatus)));
    lines.field(QStringLiteral("PID"), QStringLiteral("%1").arg(row->processId));
    lines.field(QStringLiteral("TID"), QStringLiteral("%1").arg(row->threadId == 0U ? emptyText() : QString::number(row->threadId)));
    lines.field(QStringLiteral("父 PID"), QStringLiteral("%1").arg(row->parentProcessId == 0U ? emptyText() : QString::number(row->parentProcessId)));
    lines.field(QStringLiteral("对象地址"), QStringLiteral("%1").arg(formatHex64(row->objectAddress)));
    lines.field(QStringLiteral("进程对象地址"), QStringLiteral("%1").arg(formatHex64(row->processObjectAddress)));
    lines.field(QStringLiteral("起始地址"), QStringLiteral("%1").arg(formatHex64(row->startAddress)));
    lines.field(QStringLiteral("图像名"), QStringLiteral("%1").arg(safeText(row->imageNameText)));
    lines.field(QStringLiteral("SourceMask"), QStringLiteral("%1 (%2)").arg(QStringLiteral("%1").arg(formatHex32(row->sourceMask))).arg(QStringLiteral("%1").arg(sourceMaskText(row->sourceMask))));
    lines.field(QStringLiteral("AnomalyFlags"), QStringLiteral("%1 (%2)").arg(QStringLiteral("%1").arg(formatHex32(row->anomalyFlags))).arg(QStringLiteral("%1").arg(anomalyFlagsText(row->anomalyFlags))));
    lines.field(QStringLiteral("Confidence"), QStringLiteral("%1").arg(row->confidence));
    lines.field(QStringLiteral("DetailStatus"), QStringLiteral("%1 (%2)").arg(QStringLiteral("%1").arg(formatHex32(row->detailStatus))).arg(QStringLiteral("%1").arg(detailStatusText(row->detailStatus))));
    lines.field(QStringLiteral("DenoiseFlags"), QStringLiteral("%1 (%2)").arg(QStringLiteral("%1").arg(formatHex32(row->denoiseFlags))).arg(QStringLiteral("%1").arg(denoiseFlagsText(row->denoiseFlags))));
    lines.field(QStringLiteral("LastStatus"), QStringLiteral("%1").arg(statusLabelText(row->lastStatus)));
    lines.field(QStringLiteral("DynDataCapabilityMask"), QStringLiteral("%1").arg(formatHex64(row->dynDataCapabilityMask)));
    lines.field(QStringLiteral("PublicProcessId"), QStringLiteral("%1").arg(row->publicProcessId == 0U ? emptyText() : QString::number(row->publicProcessId)));
    lines.field(QStringLiteral("ActiveListProcessId"), QStringLiteral("%1").arg(row->activeListProcessId == 0U ? emptyText() : QString::number(row->activeListProcessId)));
    lines.field(QStringLiteral("CidTableProcessId"), QStringLiteral("%1").arg(row->cidTableProcessId == 0U ? emptyText() : QString::number(row->cidTableProcessId)));
    lines.field(QStringLiteral("PublicThreadId"), QStringLiteral("%1").arg(row->publicThreadId == 0U ? emptyText() : QString::number(row->publicThreadId)));
    lines.field(QStringLiteral("ThreadListThreadId"), QStringLiteral("%1").arg(row->threadListThreadId == 0U ? emptyText() : QString::number(row->threadListThreadId)));
    lines.field(QStringLiteral("CidTableThreadId"), QStringLiteral("%1").arg(row->cidTableThreadId == 0U ? emptyText() : QString::number(row->cidTableThreadId)));
    lines.field(QStringLiteral("ThreadListProcessId"), QStringLiteral("%1").arg(row->threadListProcessId == 0U ? emptyText() : QString::number(row->threadListProcessId)));
    lines.field(QStringLiteral("PublicWalkStatus"), QStringLiteral("%1").arg(statusLabelText(row->publicWalkStatus)));
    lines.field(QStringLiteral("ActiveListStatus"), QStringLiteral("%1").arg(statusLabelText(row->activeListStatus)));
    lines.field(QStringLiteral("ThreadListStatus"), QStringLiteral("%1").arg(statusLabelText(row->threadListStatus)));
    lines.field(QStringLiteral("CidTableStatus"), QStringLiteral("%1").arg(statusLabelText(row->cidTableStatus)));
    lines.field(QStringLiteral("StartAddressStatus"), QStringLiteral("%1").arg(statusLabelText(row->startAddressStatus)));

    lines.section(QStringLiteral("详情"));
    lines.note(safeText(row->detailText, kernelText("kernel.cid.placeholder.no_detail", QStringLiteral("<无详情>"))));

    // [KernelObjectSummary] 段需要一次驱动 IOCTL，已经拆到 requestKernelObjectSummaryAsync
    // 的后台任务里补齐；本函数只做纯格式化，随选中行变化可以立即返回。
    return lines;
}

void KernelDockCidTab::scheduleDetailRefresh()
{
    // scheduleDetailRefresh：
    // - 作用：选中行或表格内容变化后立即渲染本地详情，并把 R0 对象摘要请求推入去抖窗口；
    // - 入参：无，直接读取当前选中行；
    // - 返回：无返回值，同时作废所有在途的对象摘要回投。
    ++m_detailGeneration;

    const CidEvidenceRow* row = selectedRow();
    m_detailBaseText = buildDetailText(row);
    if (m_detailEditor != nullptr)
    {
        m_detailEditor->setDocument(m_detailBaseText);
    }

    if (m_detailRequestTimer == nullptr || row == nullptr)
    {
        return;
    }
    const unsigned long cidValue = row->cidValue != 0U
        ? row->cidValue
        : (row->isThread ? row->threadId : row->processId);
    if (cidValue == 0U)
    {
        return;
    }
    m_detailRequestTimer->start();
}

void KernelDockCidTab::requestKernelObjectSummaryAsync()
{
    // requestKernelObjectSummaryAsync：
    // - 作用：把 queryKernelObjectSummary 的 CreateFileW + 同步 IOCTL 搬到线程池，避免按键频次阻塞 UI；
    // - 入参：无，按当前选中行生成请求参数；
    // - 返回：无返回值，结果通过 QMetaObject::invokeMethod 回投并按 generation 淘汰。
    const CidEvidenceRow* row = selectedRow();
    if (row == nullptr)
    {
        return;
    }

    const unsigned long targetKind = row->cidExpectedKind != KSWORD_ARK_CID_OBJECT_KIND_UNKNOWN
        ? row->cidExpectedKind
        : (row->isThread ? KSWORD_ARK_CID_OBJECT_KIND_THREAD : KSWORD_ARK_CID_OBJECT_KIND_PROCESS);
    const unsigned long cidValue = row->cidValue != 0U
        ? row->cidValue
        : (row->isThread ? row->threadId : row->processId);
    if (cidValue == 0U)
    {
        return;
    }
    const std::uint64_t objectAddress = row->objectAddress;

    const QPointer<KernelDockCidTab> guardedSelf(this);
    const std::uint64_t requestGeneration = m_detailGeneration;
    QThreadPool::globalInstance()->start(
        [guardedSelf, requestGeneration, targetKind, cidValue, objectAddress]()
        {
            const ksword::ark::DriverClient client;
            const ksword::ark::KernelObjectSummaryAuditResult summary =
                client.queryKernelObjectSummary(targetKind, cidValue, objectAddress);
            const ks::ui::FieldDocument summaryText = formatKernelObjectSummaryText(summary);

            QCoreApplication* const appInstance = QCoreApplication::instance();
            if (appInstance == nullptr)
            {
                return;
            }
            QMetaObject::invokeMethod(appInstance,
                [guardedSelf, requestGeneration, summaryText]()
                {
                    if (guardedSelf == nullptr)
                    {
                        return;
                    }
                    if (guardedSelf->m_detailGeneration != requestGeneration)
                    {
                        return;
                    }
                    guardedSelf->appendKernelObjectSummaryText(summaryText);
                });
        });
}

void KernelDockCidTab::appendKernelObjectSummaryText(const ks::ui::FieldDocument& summaryText)
{
    // appendKernelObjectSummaryText：
    // - 入参 summaryText：后台线程格式化好的 [KernelObjectSummary] 段；
    // - 处理：拼接在本地详情文本之后，保证只在 UI 线程触碰 CodeEditorWidget；
    // - 返回：无返回值。
    if (m_detailEditor == nullptr)
    {
        return;
    }
    auto document = m_detailBaseText;
    document.nodes += summaryText.nodes;
    m_detailEditor->setDocument(document);
}

ks::ui::FieldDocument KernelDockCidTab::formatKernelObjectSummaryText(const ksword::ark::KernelObjectSummaryAuditResult& summary)
{
    // formatKernelObjectSummaryText：
    // - 入参 summary：queryKernelObjectSummary 返回的纯值类型审计结果；
    // - 处理：只做字符串格式化，可以安全地在后台线程执行；
    // - 返回：以空行开头的详情追加段，可直接拼在本地详情文本之后。
    const auto& response = summary.response;
    ks::ui::FieldDocument lines;


    lines.section(QStringLiteral("KernelObjectSummary"));
    lines.field(QStringLiteral("IO"), QStringLiteral("%1，unsupported=%2，说明=%3").arg(QStringLiteral("%1").arg(summary.io.ok ? QStringLiteral("OK") : QStringLiteral("FAIL"))).arg(QStringLiteral("%1").arg(summary.unsupported ? QStringLiteral("true") : QStringLiteral("false"))).arg(QStringLiteral("%1").arg(friendlyIoMessage(QString::fromStdString(summary.io.message)))));
    lines.field(QStringLiteral("Status"), QStringLiteral("%1 (%2)").arg(QStringLiteral("%1").arg(formatHex32(response.status))).arg(QStringLiteral("%1").arg(objectSummaryStatusText(response.status))));
    lines.field(QStringLiteral("FieldFlags"), QStringLiteral("%1").arg(formatHex32(response.fieldFlags)));
    lines.field(QStringLiteral("TargetKind"), QStringLiteral("%1 (%2)").arg(QStringLiteral("%1").arg(formatHex32(response.targetKind))).arg(QStringLiteral("%1").arg(cidKindText(response.targetKind))));
    lines.field(QStringLiteral("CidValue"), QStringLiteral("%1").arg(response.cidValue));
    lines.field(QStringLiteral("LookupStatus"), QStringLiteral("%1").arg(statusLabelText(response.lookupStatus)));
    lines.field(QStringLiteral("TypeStatus"), QStringLiteral("%1").arg(statusLabelText(response.typeStatus)));
    lines.field(QStringLiteral("CounterStatus"), QStringLiteral("%1").arg(statusLabelText(response.counterStatus)));
    lines.field(QStringLiteral("ObjectHeaderStatus"), QStringLiteral("%1 (%2)").arg(QStringLiteral("%1").arg(formatHex32(response.objectHeaderStatus))).arg(QStringLiteral("%1").arg(objectHeaderStatusText(response.objectHeaderStatus))));
    lines.field(QStringLiteral("ObjectAddress"), QStringLiteral("%1").arg(formatHex64(response.objectAddress)));
    lines.field(QStringLiteral("ExpectedObjectAddress"), QStringLiteral("%1").arg(formatHex64(response.expectedObjectAddress)));
    lines.field(QStringLiteral("ObjectTypeAddress"), QStringLiteral("%1").arg(formatHex64(response.objectTypeAddress)));
    lines.field(QStringLiteral("TypeIndex"), QStringLiteral("%1").arg(response.typeIndex));
    lines.field(QStringLiteral("PointerCount"), QStringLiteral("%1").arg(response.pointerCount));
    lines.field(QStringLiteral("HandleCount"), QStringLiteral("%1").arg(response.handleCount));
    lines.field(QStringLiteral("TypeName"), QStringLiteral("%1").arg(safeText(fixedWideText(response.typeName, KSWORD_ARK_KERNEL_OBJECT_TYPE_NAME_CHARS))));
    lines.field(QStringLiteral("Detail"), QStringLiteral("%1").arg(safeText(fixedWideText(response.detail, KSWORD_ARK_KERNEL_OBJECT_DETAIL_CHARS))));
    lines.field(QStringLiteral("DynDataCapabilityMask"), QStringLiteral("%1").arg(formatHex64(response.dynDataCapabilityMask)));
    lines.field(QStringLiteral("OtNameOffset"), QStringLiteral("%1").arg(formatHex32(response.otNameOffset)));
    lines.field(QStringLiteral("OtIndexOffset"), QStringLiteral("%1").arg(formatHex32(response.otIndexOffset)));
    return lines;
}

ks::ui::FieldDocument KernelDockCidTab::buildDiagnosticDetailText(const QString& reasonText) const
{
    // buildDiagnosticDetailText：
    // - 输入：空表或过滤空命中的原因；
    // - 处理：补充 CID summary、筛选关键字和可执行排查方向；
    // - 返回：给详情面板和诊断行复用的多行文本。
    ks::ui::FieldDocument lines;
    lines.section(QStringLiteral("CID / CrossView Diagnostic"));
    lines.field(QStringLiteral("原因"), QStringLiteral("%1").arg(safeText(reasonText)));
    lines.field(QStringLiteral("当前筛选"), QStringLiteral("%1").arg(m_filterEdit != nullptr
        ? safeText(m_filterEdit->text().trimmed(), kernelText("kernel.cid.placeholder.no_filter", QStringLiteral("<无筛选>")))
        : kernelText("kernel.cid.placeholder.no_filter_widget", QStringLiteral("<无筛选控件>"))));
    lines.field(QStringLiteral("源记录总数"), QStringLiteral("%1").arg(static_cast<qulonglong>(m_rows.size())));
    if (m_cidSummary.queried)
    {

        lines.section(QStringLiteral("R0 CID Table Summary"));
        lines.field(QStringLiteral("IO"), QStringLiteral("%1").arg(m_cidSummary.ok ? QStringLiteral("OK") : QStringLiteral("Unavailable")));
        lines.field(QStringLiteral("Unsupported"), QStringLiteral("%1").arg(m_cidSummary.unsupported
            ? kernelText("kernel.cid.value.yes", QStringLiteral("是"))
            : kernelText("kernel.cid.value.no", QStringLiteral("否"))));
        lines.field(QStringLiteral("PspCidTable"), QStringLiteral("%1").arg(formatHex64(m_cidSummary.pspCidTableAddress)));
        lines.field(QStringLiteral("returnedCount / totalCount"), QStringLiteral("%1 / %2").arg(QStringLiteral("%1").arg(m_cidSummary.returnedCount)).arg(QStringLiteral("%1").arg(m_cidSummary.totalCount)));
        lines.field(QStringLiteral("visitedCount / maxVisitCount"), QStringLiteral("%1 / %2").arg(QStringLiteral("%1").arg(m_cidSummary.visitedCount)).arg(QStringLiteral("%1").arg(m_cidSummary.maxVisitCount)));
        lines.field(QStringLiteral("status"), QStringLiteral("%1 (%2)").arg(QStringLiteral("%1").arg(formatHex32(m_cidSummary.status))).arg(QStringLiteral("%1").arg(cidEnumStatusText(m_cidSummary.status))));
        lines.field(QStringLiteral("truncated"), QStringLiteral("%1").arg(cidSummaryTruncated(m_cidSummary)
            ? kernelText("kernel.cid.value.yes", QStringLiteral("是"))
            : kernelText("kernel.cid.value.no", QStringLiteral("否"))));
        lines.field(QStringLiteral("lastStatus"), QStringLiteral("%1").arg(statusLabelText(m_cidSummary.lastStatus)));
        lines.field(QStringLiteral("DynDataCapabilityMask"), QStringLiteral("%1").arg(formatHex64(m_cidSummary.dynDataCapabilityMask)));
        lines.field(QStringLiteral("R3/R0 说明"), QStringLiteral("%1").arg(safeText(m_cidSummary.messageText)));
    }

    lines.section(QStringLiteral("排查建议"));
    lines.note(QStringLiteral("1. 若显示 capability/DynData 不足，请先查看 Kernel -> DynData 页确认 Process/Thread/CID 相关能力位。"));
    lines.note(QStringLiteral("2. 若当前筛选不为空，清空筛选框后再确认是否有源记录。"));
    lines.note(QStringLiteral("3. 若 returnedCount 为 0 或 PspCidTable 为空，说明当前驱动/动态偏移还没有提供可用 CID 表证据。"));
    return lines;
}

void KernelDockCidTab::insertDiagnosticRow(const QString& titleText, const QString& statusText, const ks::ui::FieldDocument& detailText)
{
    const bool sorting = m_table->isSortingEnabled();
    m_table->setSortingEnabled(false);
    if (m_diagnosticItems[0] == nullptr)
    {
        const int row = m_table->rowCount();
        m_table->insertRow(row);
        for (int column = 0; column < 14; ++column)
        {
            auto* item = readOnlyItem(QString());
            item->setData(Qt::UserRole, static_cast<qulonglong>(m_rows.size()));
            item->setData(Qt::UserRole + 2, QStringLiteral("diagnostic"));
            m_table->setItem(row, column, item);
            m_diagnosticItems[column] = item;
        }
    }
    m_diagnosticDocument = detailText;
    const QStringList values{ titleText,
        kernelText("kernel.cid.placeholder.diagnostic", QStringLiteral("<诊断>")), emptyText(), emptyText(), QStringLiteral("CID / CrossView"),
        formatHex64(0), formatHex64(0), kernelText("kernel.cid.placeholder.no_source", QStringLiteral("<无源>")),
        kernelText("kernel.cid.placeholder.none", QStringLiteral("<无>")), kernelText("kernel.cid.placeholder.none", QStringLiteral("<无>")),
        QStringLiteral("0"), QStringLiteral("Diagnostic"), kernelText("kernel.cid.placeholder.none", QStringLiteral("<无>")), statusText };
    for (int column = 0; column < values.size(); ++column) m_diagnosticItems[column]->setText(values[column]);
    m_table->setSortingEnabled(sorting);
}

QStringList KernelDockCidTab::searchableFields(const CidEvidenceRow& row) const
{
    return { roleText(row.isThread),
        QString::number(row.processId),
        QString::number(row.threadId),
        QString::number(row.cidValue),
        cidKindText(row.cidExpectedKind),
        cidEntryFlagsText(row.cidEntryFlags),
        safeText(row.imageNameText),
        formatHex64(row.objectAddress),
        formatHex64(row.startAddress),
        sourceMaskText(row.sourceMask),
        anomalyFlagsText(row.anomalyFlags),
        denoiseFlagsText(row.denoiseFlags),
        detailStatusText(row.detailStatus),
        statusLabelText(row.lastStatus),
        row.detailText };
}

QTableWidgetItem* KernelDockCidTab::readOnlyItem(const QString& text)
{
    auto* item = new QTableWidgetItem(text);
    item->setFlags(item->flags() & ~Qt::ItemIsEditable);
    return item;
}

QString KernelDockCidTab::formatHex32(const std::uint32_t value)
{
    return QStringLiteral("0x%1").arg(value, 8, 16, QChar('0')).toUpper();
}

QString KernelDockCidTab::formatHex64(const std::uint64_t value)
{
    return QStringLiteral("0x%1").arg(static_cast<qulonglong>(value), 16, 16, QChar('0')).toUpper();
}

QString KernelDockCidTab::statusLabelText(const long statusValue)
{
    return formatHex32(static_cast<std::uint32_t>(statusValue));
}

QString KernelDockCidTab::sourceMaskText(const std::uint32_t mask)
{
    QStringList parts;
    if ((mask & KSWORD_ARK_CROSSVIEW_SOURCE_PUBLIC_WALK) != 0U) { parts << QStringLiteral("PublicWalk"); }
    if ((mask & KSWORD_ARK_CROSSVIEW_SOURCE_ACTIVE_LIST) != 0U) { parts << QStringLiteral("ActiveList"); }
    if ((mask & KSWORD_ARK_CROSSVIEW_SOURCE_CID_TABLE) != 0U) { parts << QStringLiteral("CidTable"); }
    if ((mask & KSWORD_ARK_CROSSVIEW_SOURCE_THREAD_LIST) != 0U) { parts << QStringLiteral("ThreadList"); }
    if (parts.isEmpty()) { parts << emptyText(); }
    return QStringLiteral("%1 [%2]").arg(formatHex32(mask), parts.join(QStringLiteral(", ")));
}

QString KernelDockCidTab::anomalyFlagsText(const std::uint32_t flags)
{
    QStringList parts;
    if ((flags & KSWORD_ARK_CROSSVIEW_ANOMALY_CID_ONLY) != 0U) { parts << QStringLiteral("CID_ONLY"); }
    if ((flags & KSWORD_ARK_CROSSVIEW_ANOMALY_ACTIVE_ONLY) != 0U) { parts << QStringLiteral("ACTIVE_ONLY"); }
    if ((flags & KSWORD_ARK_CROSSVIEW_ANOMALY_MISSING_FROM_ACTIVE_LIST) != 0U) { parts << QStringLiteral("MISSING_FROM_ACTIVE_LIST"); }
    if ((flags & KSWORD_ARK_CROSSVIEW_ANOMALY_MISSING_FROM_CID_TABLE) != 0U) { parts << QStringLiteral("MISSING_FROM_CID_TABLE"); }
    if ((flags & KSWORD_ARK_CROSSVIEW_ANOMALY_THREAD_ORPHAN) != 0U) { parts << QStringLiteral("THREAD_ORPHAN"); }
    if ((flags & KSWORD_ARK_CROSSVIEW_ANOMALY_THREAD_NOT_IN_PROCESS_LIST) != 0U) { parts << QStringLiteral("THREAD_NOT_IN_PROCESS_LIST"); }
    if ((flags & KSWORD_ARK_CROSSVIEW_ANOMALY_START_ADDRESS_OUTSIDE_MODULE) != 0U) { parts << QStringLiteral("START_ADDRESS_OUTSIDE_MODULE"); }
    if ((flags & KSWORD_ARK_CROSSVIEW_ANOMALY_DANGLING_OBJECT) != 0U) { parts << QStringLiteral("DANGLING_OBJECT"); }
    if ((flags & KSWORD_ARK_CROSSVIEW_ANOMALY_PID_FIELD_MISMATCH) != 0U) { parts << QStringLiteral("PID_FIELD_MISMATCH"); }
    if (parts.isEmpty()) { parts << emptyText(); }
    return QStringLiteral("%1 [%2]").arg(formatHex32(flags), parts.join(QStringLiteral(", ")));
}

QString KernelDockCidTab::denoiseFlagsText(const std::uint32_t flags)
{
    QStringList parts;
    if ((flags & KSWORD_ARK_CROSSVIEW_DENOISE_PARTIAL_EVIDENCE) != 0U) { parts << QStringLiteral("PARTIAL_EVIDENCE"); }
    if ((flags & KSWORD_ARK_CROSSVIEW_DENOISE_READ_FAILURE) != 0U) { parts << QStringLiteral("READ_FAILURE"); }
    if ((flags & KSWORD_ARK_CROSSVIEW_DENOISE_REFERENCE_FAILURE) != 0U) { parts << QStringLiteral("REFERENCE_FAILURE"); }
    if ((flags & KSWORD_ARK_CROSSVIEW_DENOISE_POSSIBLE_TERMINATING) != 0U) { parts << QStringLiteral("POSSIBLE_TERMINATING"); }
    if ((flags & KSWORD_ARK_CROSSVIEW_DENOISE_UNSUPPORTED_PDB_FIELD) != 0U) { parts << QStringLiteral("UNSUPPORTED_PDB_FIELD"); }
    if (parts.isEmpty()) { parts << emptyText(); }
    return QStringLiteral("%1 [%2]").arg(formatHex32(flags), parts.join(QStringLiteral(", ")));
}

QString KernelDockCidTab::detailStatusText(const std::uint32_t status)
{
    switch (status)
    {
    case KSWORD_ARK_CROSSVIEW_DETAIL_STATUS_OK: return QStringLiteral("OK");
    case KSWORD_ARK_CROSSVIEW_DETAIL_STATUS_PARTIAL: return QStringLiteral("PARTIAL");
    case KSWORD_ARK_CROSSVIEW_DETAIL_STATUS_UNSUPPORTED: return QStringLiteral("UNSUPPORTED");
    case KSWORD_ARK_CROSSVIEW_DETAIL_STATUS_READ_FAILED: return QStringLiteral("READ_FAILED");
    case KSWORD_ARK_CROSSVIEW_DETAIL_STATUS_DATA_MISMATCH: return QStringLiteral("DATA_MISMATCH");
    default: return QStringLiteral("UNKNOWN(%1)").arg(status);
    }
}

QString KernelDockCidTab::roleText(bool isThread)
{
    return isThread ? QStringLiteral("Thread") : QStringLiteral("Process");
}

QString KernelDockCidTab::cidKindText(const std::uint32_t kind)
{
    switch (kind)
    {
    case KSWORD_ARK_CID_OBJECT_KIND_PROCESS: return QStringLiteral("Process");
    case KSWORD_ARK_CID_OBJECT_KIND_THREAD: return QStringLiteral("Thread");
    case KSWORD_ARK_CID_OBJECT_KIND_UNKNOWN:
    default:
        return QStringLiteral("Unknown");
    }
}

QString KernelDockCidTab::cidEntryFlagsText(const std::uint32_t flags)
{
    QStringList parts;
    if ((flags & KSWORD_ARK_CID_ENTRY_FLAG_DANGLING) != 0U) { parts << QStringLiteral("DANGLING"); }
    if ((flags & KSWORD_ARK_CID_ENTRY_FLAG_TYPE_MISMATCH) != 0U) { parts << QStringLiteral("TYPE_MISMATCH"); }
    if ((flags & KSWORD_ARK_CID_ENTRY_FLAG_REFERENCED) != 0U) { parts << QStringLiteral("REFERENCED"); }
    if (parts.isEmpty()) { parts << emptyText(); }
    return QStringLiteral("%1 [%2]").arg(formatHex32(flags), parts.join(QStringLiteral(", ")));
}

QString KernelDockCidTab::cidEnumStatusText(const std::uint32_t status)
{
    switch (status)
    {
    case KSWORD_ARK_CID_ENUM_STATUS_OK: return QStringLiteral("OK");
    case KSWORD_ARK_CID_ENUM_STATUS_PARTIAL: return QStringLiteral("PARTIAL");
    case KSWORD_ARK_CID_ENUM_STATUS_DYNDATA_MISSING: return QStringLiteral("DYNDATA_MISSING");
    case KSWORD_ARK_CID_ENUM_STATUS_PSPCID_UNAVAILABLE: return QStringLiteral("PSPCID_UNAVAILABLE");
    case KSWORD_ARK_CID_ENUM_STATUS_TYPE_UNAVAILABLE: return QStringLiteral("TYPE_UNAVAILABLE");
    case KSWORD_ARK_CID_ENUM_STATUS_BUFFER_TRUNCATED: return QStringLiteral("BUFFER_TRUNCATED");
    case KSWORD_ARK_CID_ENUM_STATUS_BUDGET_EXHAUSTED: return QStringLiteral("BUDGET_EXHAUSTED");
    case KSWORD_ARK_CID_ENUM_STATUS_UNAVAILABLE:
    default:
        return QStringLiteral("UNAVAILABLE");
    }
}

QString KernelDockCidTab::objectSummaryStatusText(const std::uint32_t status)
{
    switch (status)
    {
    case KSWORD_ARK_OBJECT_SUMMARY_STATUS_OK: return QStringLiteral("OK");
    case KSWORD_ARK_OBJECT_SUMMARY_STATUS_PARTIAL: return QStringLiteral("PARTIAL");
    case KSWORD_ARK_OBJECT_SUMMARY_STATUS_UNSUPPORTED_TARGET: return QStringLiteral("UNSUPPORTED_TARGET");
    case KSWORD_ARK_OBJECT_SUMMARY_STATUS_LOOKUP_FAILED: return QStringLiteral("LOOKUP_FAILED");
    case KSWORD_ARK_OBJECT_SUMMARY_STATUS_TYPE_QUERY_FAILED: return QStringLiteral("TYPE_QUERY_FAILED");
    case KSWORD_ARK_OBJECT_SUMMARY_STATUS_COUNTERS_UNAVAILABLE: return QStringLiteral("COUNTERS_UNAVAILABLE");
    case KSWORD_ARK_OBJECT_SUMMARY_STATUS_UNAVAILABLE:
    default:
        return QStringLiteral("UNAVAILABLE");
    }
}

QString KernelDockCidTab::objectHeaderStatusText(const std::uint32_t status)
{
    switch (status)
    {
    case KSWORD_ARK_OBJECT_HEADER_STATUS_PROFILE_MISSING: return QStringLiteral("PROFILE_MISSING");
    case KSWORD_ARK_OBJECT_HEADER_STATUS_PARTIAL_PROFILE: return QStringLiteral("PARTIAL_PROFILE");
    case KSWORD_ARK_OBJECT_HEADER_STATUS_AVAILABLE: return QStringLiteral("AVAILABLE");
    case KSWORD_ARK_OBJECT_HEADER_STATUS_UNAVAILABLE:
    default:
        return QStringLiteral("UNAVAILABLE");
    }
}

QString KernelDockCidTab::fixedWideText(const wchar_t* text, const std::size_t maxChars)
{
    if (text == nullptr || maxChars == 0U)
    {
        return {};
    }
    std::size_t length = 0U;
    while (length < maxChars && text[length] != L'\0')
    {
        ++length;
    }
    return QString::fromWCharArray(text, static_cast<int>(length));
}

bool KernelDockCidTab::cidSummaryTruncated(const CidTableSummary& summary)
{
    return summary.returnedCount < summary.totalCount ||
        summary.status == KSWORD_ARK_CID_ENUM_STATUS_BUFFER_TRUNCATED ||
        summary.status == KSWORD_ARK_CID_ENUM_STATUS_BUDGET_EXHAUSTED;
}
