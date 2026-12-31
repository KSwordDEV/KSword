#include "WindowTimerTab.h"
#include "WindowSnapshotSupport.h"
#include "../UI/TableCompleteExport.h"
#include "WindowImmutableTableSupport.h"
#include "WindowFailureLog.h"
#include "../UI/AsyncOperation.h"
#include "../UI/InlineProgressStrip.h"
#include "../UI/InlineProgressStripHost.h"
#include "../UI/TableContextMenu.h"
#include "../UI/FlatButtonTheme.h"

#include "../ArkDriverClient/ArkDriverClient.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/TableInteractionSupport.h"
#include "../UI/VisibleTableWidget.h"
#include "../UI/PageControlStyle.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/MainWindowNavigation.h"
#include "../UI/KernelAddressMenuActions.h"
#include "../ksword/process/process.h"
#include "../theme.h"

#include <QAbstractItemView>
#include <QAction>
#include <QApplication>
#include <QClipboard>
#include <QFileInfo>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMetaObject>
#include <QPointer>
#include <QPushButton>
#include <QShowEvent>
#include <QVBoxLayout>

#include <cstdint>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <TlHelp32.h>

namespace
{
    // timerProgressKey 作用：返回窗口定时器页进度行的登记名（小写下划线，不进入翻译审计）。
    // 调用方式：创建与查找进度行时调用；传出：固定登记名。
    QString timerProgressKey()
    {
        return QStringLiteral("window_timer_progress");
    }

    // finishTimerProgress 作用：结束窗口定时器页的进度行；可以重复调用。
    // 调用方式：刷新结果落表、失败或投递被丢弃时于 UI 线程调用；传入：page 为定时器页；传出：无。
    void finishTimerProgress(QWidget* page)
    {
        if (ks::ui::InlineProgressStrip* const strip = ks::ui::FindInlineProgressStrip(page, timerProgressKey()))
        {
            strip->finish();
        }
    }

    enum TimerColumn : int
    {
        ColumnObject = 0,
        ColumnInterval,
        ColumnFlags,
        ColumnCallback,
        ColumnModule,
        ColumnPid,
        ColumnTid,
        ColumnPath,
        ColumnTimerId,
        ColumnWindow,
        ColumnThreadInfo,
        ColumnSession,
        ColumnCountdown,
        ColumnTolerance,
        ColumnStatus,
        ColumnCount
    };

    struct ModuleRange
    {
        std::uint64_t baseAddress = 0;
        std::uint64_t size = 0;
        QString moduleName;
        QString modulePath;
    };

    struct ProcessMetadata
    {
        QString imagePath;
        std::vector<ModuleRange> modules;
    };

    struct TimerSnapshot
    {
        QVector<QStringList> rows;
        QString statusText;
        ks::ui::ImmutableTableSource tableValues;
    };

    QString timerText(const char* contextKey, const QString& sourceText)
    {
        return ks::i18n::contextText(QString::fromLatin1(contextKey), sourceText);
    }

    QString hex64(const std::uint64_t value)
    {
        return QStringLiteral("0x%1").arg(value, 16, 16, QLatin1Char('0')).toUpper();
    }

    QString hex32(const std::uint32_t value)
    {
        return QStringLiteral("0x%1").arg(value, 8, 16, QLatin1Char('0')).toUpper();
    }

    QString layoutSourceText(const std::uint32_t source, const ks::window::SnapshotTexts& texts)
    {
        switch (source)
        {
        case KSWORD_ARK_WIN32K_TIMER_LAYOUT_SOURCE_VALIDATED_DISASSEMBLY:
            return texts.value(QStringLiteral("window.timer.layout.exact"), QStringLiteral("精确 PE 身份"));
        case KSWORD_ARK_WIN32K_TIMER_LAYOUT_SOURCE_NEAREST_PREVIOUS:
            return texts.value(QStringLiteral("window.timer.layout.previous"), QStringLiteral("最近旧版回退"));
        default:
            return texts.value(QStringLiteral("window.timer.layout.unknown"), QStringLiteral("未知"));
        }
    }

    QString intervalText(const std::uint32_t value)
    {
        if (value == 0x7FFFFFFFU)
        {
            return QStringLiteral("0x7FFFFFFF");
        }
        return QString::number(value);
    }

    ProcessMetadata queryProcessMetadata(const DWORD processId)
    {
        ProcessMetadata metadata;
        if (processId == 0U)
        {
            return metadata;
        }

        const HANDLE processHandle = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, processId);
        if (processHandle != nullptr)
        {
            std::wstring pathBuffer(32768U, L'\0');
            DWORD pathChars = static_cast<DWORD>(pathBuffer.size());
            if (::QueryFullProcessImageNameW(processHandle, 0U, pathBuffer.data(), &pathChars) != FALSE)
            {
                pathBuffer.resize(pathChars);
                metadata.imagePath = QString::fromStdWString(pathBuffer);
            }
            ::CloseHandle(processHandle);
        }

        const HANDLE snapshotHandle = ::CreateToolhelp32Snapshot(
            TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32,
            processId);
        if (snapshotHandle == INVALID_HANDLE_VALUE)
        {
            return metadata;
        }

        MODULEENTRY32W moduleEntry{};
        moduleEntry.dwSize = sizeof(moduleEntry);
        if (::Module32FirstW(snapshotHandle, &moduleEntry) != FALSE)
        {
            do
            {
                ModuleRange range;
                range.baseAddress = static_cast<std::uint64_t>(
                    reinterpret_cast<std::uintptr_t>(moduleEntry.modBaseAddr));
                range.size = moduleEntry.modBaseSize;
                range.moduleName = QString::fromWCharArray(moduleEntry.szModule);
                range.modulePath = QString::fromWCharArray(moduleEntry.szExePath);
                metadata.modules.push_back(std::move(range));
                moduleEntry.dwSize = sizeof(moduleEntry);
            } while (::Module32NextW(snapshotHandle, &moduleEntry) != FALSE);
        }
        ::CloseHandle(snapshotHandle);
        return metadata;
    }

    const ModuleRange* findModuleForAddress(
        const ProcessMetadata& metadata,
        const std::uint64_t address)
    {
        if (address == 0U)
        {
            return nullptr;
        }
        for (const ModuleRange& range : metadata.modules)
        {
            if (range.baseAddress <= address &&
                address - range.baseAddress < range.size)
            {
                return &range;
            }
        }
        return nullptr;
    }

    QString statusName(const std::uint32_t status, const ks::window::SnapshotTexts& texts)
    {
        switch (status)
        {
        case KSWORD_ARK_WIN32K_STATUS_OK:
            return texts.value(QStringLiteral("window.timer.row.ok"), QStringLiteral("完整"));
        case KSWORD_ARK_WIN32K_STATUS_PARTIAL:
            return texts.value(QStringLiteral("window.timer.row.partial"), QStringLiteral("部分"));
        case KSWORD_ARK_WIN32K_STATUS_BUFFER_TRUNCATED:
            return texts.value(QStringLiteral("window.timer.row.truncated"), QStringLiteral("截断"));
        default:
            return texts.value(QStringLiteral("window.timer.row.status_code"), QStringLiteral("状态 %1")).arg(status);
        }
    }

    // 工作线程传入冻结文本与本轮日志 trace，返回 Timer 快照并记录查询失败。
    TimerSnapshot collectTimers(const ks::window::SnapshotTexts& texts, kLogEvent& trace)
    {
        TimerSnapshot snapshot;
        const ksword::ark::Win32kTimersResult result =
            ksword::ark::DriverClient().queryWin32kTimers();
        if (!result.io.ok)
        {
            snapshot.statusText = texts.value(QStringLiteral("window.timer.status.io_failed"), QStringLiteral("状态：窗口定时器查询失败，Win32=%1，%2"))
                .arg(result.io.win32Error)
                .arg(QString::fromStdString(result.io.message));
            ks::window::LogWindowFailure(trace, "WINDOW_TIMER", "IOCTL", QStringList{
                QString::number(result.io.win32Error), QString::fromStdString(result.io.message)}.join(QLatin1Char('|')));
            return snapshot;
        }

        const QString detailText = QString::fromStdWString(result.detail);
        if (result.status == KSWORD_ARK_WIN32K_STATUS_UNSUPPORTED || result.unsupported)
        {
            snapshot.statusText = texts.value(QStringLiteral("window.timer.status.unsupported"), QStringLiteral("状态：当前 win32k 版本没有精确或可用的最近旧版 tagTIMER 布局；base=%1/%2，full=%3/%4。%5"))
                .arg(hex32(result.win32kbaseTimeDateStamp))
                .arg(hex32(result.win32kbaseImageSize))
                .arg(hex32(result.win32kfullTimeDateStamp))
                .arg(hex32(result.win32kfullImageSize))
                .arg(detailText);
            ks::window::LogWindowFailure(trace, "WINDOW_TIMER", "LAYOUT_UNSUPPORTED", detailText);
            return snapshot;
        }
        if (result.status == KSWORD_ARK_WIN32K_STATUS_WIN32K_NOT_FOUND)
        {
            snapshot.statusText = texts.value(QStringLiteral("window.timer.status.win32k_missing"), QStringLiteral("状态：未定位 win32kbase/win32kfull，无法读取窗口定时器。%1"))
                .arg(detailText);
            ks::window::LogWindowFailure(trace, "WINDOW_TIMER", "WIN32K_NOT_FOUND", detailText);
            return snapshot;
        }

        std::unordered_map<DWORD, ProcessMetadata> processCache;
        snapshot.rows.reserve(static_cast<qsizetype>(result.entries.size()));
        for (const KSWORD_ARK_WIN32K_TIMER_ENTRY& entry : result.entries)
        {
            auto processIterator = processCache.find(entry.processId);
            if (processIterator == processCache.end())
            {
                processIterator = processCache.emplace(
                    entry.processId,
                    queryProcessMetadata(entry.processId)).first;
            }
            const ProcessMetadata& metadata = processIterator->second;
            const ModuleRange* module = findModuleForAddress(metadata, entry.callbackAddress);
            QString processPath = metadata.imagePath;
            if (processPath.isEmpty() && module != nullptr)
            {
                processPath = module->modulePath;
            }

            const QString entryDetail = QString::fromWCharArray(entry.detail);
            snapshot.rows.push_back(QStringList{
                hex64(entry.timerObject),
                intervalText(entry.intervalMs),
                hex32(entry.flags),
                hex64(entry.callbackAddress),
                module == nullptr ? QString() : module->moduleName,
                entry.processId == 0U ? QString() : QString::number(entry.processId),
                entry.threadId == 0U ? QString() : QString::number(entry.threadId),
                processPath,
                hex64(entry.timerId),
                hex64(entry.windowObject),
                hex64(entry.primaryThreadInfo),
                entry.sessionId == 0U ? QStringLiteral("0") : QString::number(entry.sessionId),
                intervalText(entry.countdownMs),
                intervalText(entry.toleranceMs),
                QStringLiteral("%1 | %2").arg(statusName(entry.status, texts), entryDetail) });
        }

        snapshot.statusText = texts.value(QStringLiteral("window.timer.status.completed"), QStringLiteral("状态：Timer %1/%2，访问节点 %3，读取失败 %4，损坏桶 %5，重复 %6；gTimerHashTable=%7，tagTIMER=0x%8，布局来源=%9。%10"))
            .arg(result.returnedCount)
            .arg(result.totalCount)
            .arg(result.visitedNodeCount)
            .arg(result.readFailureCount)
            .arg(result.corruptBucketCount)
            .arg(result.duplicateCount)
            .arg(hex64(result.timerHashTable))
            .arg(result.layout.objectSize, 0, 16)
            .arg(layoutSourceText(result.layout.source, texts))
            .arg(detailText);
        if (result.status != KSWORD_ARK_WIN32K_STATUS_OK || result.readFailureCount != 0U ||
            result.corruptBucketCount != 0U || result.duplicateCount != 0U)
        {
            ks::window::LogWindowFailure(trace, "WINDOW_TIMER", "PARTIAL", QStringList{
                QString::number(result.status), QString::number(result.returnedCount),
                QString::number(result.totalCount), QString::number(result.visitedNodeCount),
                QString::number(result.readFailureCount), QString::number(result.corruptBucketCount),
                QString::number(result.duplicateCount), detailText}.join(QLatin1Char('|')));
        }
        return snapshot;
    }

    ks::window::SnapshotTexts freezeSnapshotTexts()
    {
        return {
            {QStringLiteral("window.timer.layout.exact"), timerText("window.timer.layout.exact", QStringLiteral("精确 PE 身份"))},
            {QStringLiteral("window.timer.layout.previous"), timerText("window.timer.layout.previous", QStringLiteral("最近旧版回退"))},
            {QStringLiteral("window.timer.layout.unknown"), timerText("window.timer.layout.unknown", QStringLiteral("未知"))},
            {QStringLiteral("window.timer.row.ok"), timerText("window.timer.row.ok", QStringLiteral("完整"))},
            {QStringLiteral("window.timer.row.partial"), timerText("window.timer.row.partial", QStringLiteral("部分"))},
            {QStringLiteral("window.timer.row.truncated"), timerText("window.timer.row.truncated", QStringLiteral("截断"))},
            {QStringLiteral("window.timer.row.status_code"), timerText("window.timer.row.status_code", QStringLiteral("状态 %1"))},
            {QStringLiteral("window.timer.status.io_failed"), timerText("window.timer.status.io_failed", QStringLiteral("状态：窗口定时器查询失败，Win32=%1，%2"))},
            {QStringLiteral("window.timer.status.unsupported"), timerText("window.timer.status.unsupported", QStringLiteral("状态：当前 win32k 版本没有精确或可用的最近旧版 tagTIMER 布局；base=%1/%2，full=%3/%4。%5"))},
            {QStringLiteral("window.timer.status.win32k_missing"), timerText("window.timer.status.win32k_missing", QStringLiteral("状态：未定位 win32kbase/win32kfull，无法读取窗口定时器。%1"))},
            {QStringLiteral("window.timer.status.completed"), timerText("window.timer.status.completed", QStringLiteral("状态：Timer %1/%2，访问节点 %3，读取失败 %4，损坏桶 %5，重复 %6；gTimerHashTable=%7，tagTIMER=0x%8，布局来源=%9。%10"))} };
    }

    // CallbackJumpTarget：
    // - 作用：右键菜单弹出前从当前行冻结的“函数地址”跳转目标；
    // - 处理逻辑：captureCallbackJumpTarget 填充，菜单点击时只读这里保存的值；
    // - 返回行为：纯结构体，无函数返回。
    struct CallbackJumpTarget
    {
        bool hasRow = false;            // hasRow：右键是否落在一条记录上。
        quint64 address = 0U;           // address：函数地址列解析出的地址；0 表示没有地址或解析失败。
        quint32 processId = 0U;         // processId：这一行记录的 PID；0 表示没有所属进程。
        quint64 creationTime100ns = 0U; // creationTime100ns：弹菜单时按 PID 查到的进程创建时间；0 表示没查到。
        QString objectText;             // objectText：定时器对象文本，拼进内核反汇编窗口的来源说明。
        QString moduleText;             // moduleText：模块名列文本，交给“在驱动页定位模块”。
    };

    // parseHexAddressText 作用：
    // - 输入 text：表格里的十六进制地址文本，例如 0X00007FF612340000；
    // - 处理：去掉 0x/0X 前缀后按十六进制解析；
    // - 返回：解析出的地址；空文本或解析失败时返回 0。
    // 调用方式：captureCallbackJumpTarget 读取“函数地址”列时使用。
    quint64 parseHexAddressText(const QString& text)
    {
        // digitsText：去掉空白和 0x 前缀后的纯十六进制数字。
        QString digitsText = text.trimmed();
        if (digitsText.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive))
        {
            digitsText = digitsText.mid(2);
        }
        if (digitsText.isEmpty())
        {
            return 0U;
        }

        // parseOk：十六进制解析是否成功；失败时按“没有地址”处理。
        bool parseOk = false;
        const quint64 address = digitsText.toULongLong(&parseOk, 16);
        return parseOk ? address : 0U;
    }

    // captureCallbackJumpTarget 作用：
    // - 输入 table：窗口定时器结果表；row：右键对应的可视行号，-1 表示没有记录；
    // - 处理：读取函数地址、PID、定时器对象和模块名；地址属于用户态时，
    //   再按 PID 查一次当前进程的创建时间，供内存工作台校验进程身份；
    // - 返回：冻结的跳转目标，点击菜单时不再读取表格。
    // 调用方式：showCopyMenu 在 menu.exec 之前调用一次。
    CallbackJumpTarget captureCallbackJumpTarget(const ks::ui::ImmutableValueTable* table, const int row)
    {
        // target：返回的冻结目标，默认没有记录。
        CallbackJumpTarget target;
        if (table == nullptr || row < 0 || row >= table->rowCount())
        {
            return target;
        }

        // ---- 从同一行读取地址、PID、对象和模块，保证几项属于同一条记录 ----
        target.hasRow = true;
        target.address = parseHexAddressText(table->cell(row, ColumnCallback).toString());
        bool processIdOk = false;
        const quint32 processId = table->cell(row, ColumnPid).toString().trimmed().toUInt(&processIdOk, 10);
        target.processId = processIdOk ? processId : 0U;
        target.objectText = table->cell(row, ColumnObject).toString().trimmed();
        target.moduleText = table->cell(row, ColumnModule).toString().trimmed();

        // 内核地址走反汇编，地址为 0 或没有 PID 时用不到创建时间，不做额外查询。
        if (target.address == 0U || ks::ui::IsKernelAddress(target.address) || target.processId == 0U)
        {
            return target;
        }

        // 快照只记录了 PID：这里按 PID 取当前进程的创建时间，失败时保持 0，菜单项会禁用并说明原因。
        std::uint64_t creationTime100ns = 0U;
        if (ks::process::QueryProcessCreationTimeByPid(target.processId, &creationTime100ns, nullptr))
        {
            target.creationTime100ns = creationTime100ns;
        }
        return target;
    }

}

WindowTimerTab::WindowTimerTab(QWidget* parent)
    : QWidget(parent)
{
    m_refreshOperation = new ks::ui::AsyncOperation(this);
    initializeUi();
    m_refreshOperation->setStateChangedCallback([this] { reconcileRefreshState(); });
}

WindowTimerTab::~WindowTimerTab()
{
    m_refreshOperation->close();
    ks::window::retireSnapshotValues(std::move(m_rows));
}

void WindowTimerTab::showEvent(QShowEvent* event)
{
    const QPointer<WindowTimerTab> alive(this);
    QWidget::showEvent(event);
    if (!alive) return;
    reconcileRefreshState();
    if (!alive) return;
    if (!m_firstRefreshStarted)
    {
        m_firstRefreshStarted = true;
        QMetaObject::invokeMethod(this, [this]() { refreshAsync(); }, Qt::QueuedConnection);
    }
}

void WindowTimerTab::initializeUi()
{
    auto* rootLayout = new QVBoxLayout(this);
    rootLayout->setContentsMargins(6, 6, 6, 6);
    rootLayout->setSpacing(5);

    auto* toolbar = new QHBoxLayout();
    m_refreshButton = new QPushButton(
        timerText("window.timer.refresh", QStringLiteral("刷新窗口定时器")),
        this);
    // 逐页引导目标：窗口定时器刷新按钮。
    m_refreshButton->setProperty("ks_tour_target", QStringLiteral("ks_window_timer_refresh"));
    m_filterEdit = new QLineEdit(this);
    ks::ui::StyleSearchField(m_filterEdit);
    m_filterEdit->setClearButtonEnabled(true);
    m_filterEdit->setPlaceholderText(timerText(
        "window.timer.filter.placeholder",
        QStringLiteral("按对象、间隔、Flags、回调、模块、PID/TID 或路径筛选")));
    toolbar->addWidget(m_refreshButton);
    toolbar->addWidget(m_filterEdit, 1);
    toolbar->setSpacing(8);
    ks::ui::NormalizeToolbarRow(toolbar);
    rootLayout->addLayout(toolbar);

    m_statusLabel = new QLabel(
        timerText("window.timer.status.waiting", QStringLiteral("状态：等待刷新")),
        this);
    m_statusLabel->setWordWrap(true);
    m_statusLabel->setStyleSheet(QStringLiteral("color:%1;font-weight:600;").arg(KswordTheme::TextSecondaryHex()));
    rootLayout->addWidget(m_statusLabel);
    // 进度行：紧跟状态文字（与 USER 句柄页一致），读取超过约 400ms 才显示忙碌滑块与用时；
    // 单次 R0 遍历无法中途停止，不提供取消按钮。
    ks::ui::InstallInlineProgressStrip(this, timerProgressKey(), rootLayout);

    m_table = new ks::ui::ImmutableValueTable(this, {
        {QStringLiteral("window.timer.header.object"), QStringLiteral("定时器对象")},
        {QStringLiteral("window.timer.header.interval"), QStringLiteral("间隔时间")},
        {QStringLiteral("window.timer.header.flags"), QStringLiteral("Flag")},
        {QStringLiteral("window.timer.header.callback"), QStringLiteral("函数地址")},
        {QStringLiteral("window.timer.header.module"), QStringLiteral("模块名")},
        {QStringLiteral("window.timer.header.pid"), QStringLiteral("PID")},
        {QStringLiteral("window.timer.header.tid"), QStringLiteral("TID")},
        {QStringLiteral("window.timer.header.path"), QStringLiteral("路径")},
        {QStringLiteral("window.timer.header.timer_id"), QStringLiteral("Timer ID")},
        {QStringLiteral("window.timer.header.window"), QStringLiteral("窗口对象")},
        {QStringLiteral("window.timer.header.thread_info"), QStringLiteral("ThreadInfo")},
        {QStringLiteral("window.timer.header.session"), QStringLiteral("Session")},
        {QStringLiteral("window.timer.header.countdown"), QStringLiteral("剩余时间")},
        {QStringLiteral("window.timer.header.tolerance"), QStringLiteral("容差")},
        {QStringLiteral("window.timer.header.status"), QStringLiteral("状态")} });
    // 逐页引导目标：窗口定时器列表。
    m_table->setProperty("ks_tour_target", QStringLiteral("ks_window_timer_table"));
    ks::ui::SetTableActionBarMode(m_table, ks::ui::TableActionBarMode::Full);
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setSelectionMode(QAbstractItemView::ExtendedSelection);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_table->setAlternatingRowColors(true);
    m_table->setSortingEnabled(true);
    m_table->setContextMenuPolicy(Qt::CustomContextMenu);
    m_table->verticalHeader()->setVisible(false);
    m_table->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    m_table->horizontalHeader()->setStretchLastSection(true);
    // Measure a bounded visible-source sample only when canonical data changes, never per key.
    m_table->horizontalHeader()->setResizeContentsPrecision(100);
    m_table->sourceReady = [this] { m_table->resizeColumnsToContents(); };
    rootLayout->addWidget(m_table, 1);

    connect(m_refreshButton, &QPushButton::clicked, this, [this]() { refreshAsync(); });
    connect(m_filterEdit, &QLineEdit::textChanged, this, [this](const QString&) { rebuildTable(); });
    connect(m_table, &QTableView::customContextMenuRequested, this, [this](const QPoint& position) { showCopyMenu(position); });
}

void WindowTimerTab::reconcileRefreshState()
{
    if (!m_refreshing || m_refreshOperation->isBusy() || m_refreshOperation->isInFlight()) return;
    const QPointer<WindowTimerTab> alive(this);
    m_refreshing = false;
    // 控制器已空闲但结果未落表（投递被丢弃）：结束进度行。
    finishTimerProgress(this);
    m_refreshButton->setEnabled(true);
    if (alive && !m_refreshOperation->isBusy() && !m_refreshOperation->isInFlight())
    {
        kLogEvent trace; // 丢弃的 worker 投递已无活动 trace 可复用。
        ks::window::LogWindowFailure(trace, "WINDOW_TIMER", "ASYNC_STATE", QString::number(m_refreshOperation->generation()));
        m_statusLabel->setText(ks::i18n::sourceText(QStringLiteral("后台任务发生异常。")));
    }
}

void WindowTimerTab::refreshAsync()
{
    const QPointer<WindowTimerTab> refreshOwner(this);
    reconcileRefreshState();
    if (!refreshOwner) return;
    if (m_refreshing)
    {
        return;
    }
    const QPointer<WindowTimerTab> alive(this);
    m_refreshing = true;
    m_firstRefreshStarted = true;
    m_refreshButton->setEnabled(false);
    if (!alive) return;
    m_statusLabel->setText(timerText(
        "window.timer.status.refreshing",
        QStringLiteral("状态：正在通过 R0 读取 gTimerHashTable...")));
    if (!alive) return;
    const auto trace = std::make_shared<kLogEvent>(); // 本轮采集与异常回调共享事件 GUID。
    const std::uint64_t refreshTicket = m_refreshOperation->submit<ks::window::SnapshotTexts, std::shared_ptr<const TimerSnapshot>>(
        freezeSnapshotTexts(),
        [trace](const ks::window::SnapshotTexts& texts, const ks::ui::AsyncOperationToken&) {
            auto snapshot = collectTimers(texts, *trace);
            snapshot.tableValues = ks::window::makeWindowTableSource(std::move(snapshot.rows), {ColumnObject, ColumnPid, ColumnTid, ColumnTimerId, ColumnWindow});
            return ks::window::makeSnapshotValue<TimerSnapshot>(std::move(snapshot));
        },
        [this](const std::shared_ptr<const TimerSnapshot>& snapshot, std::uint64_t ticket) {
            return applySnapshot(snapshot->tableValues, snapshot->statusText, ticket);
        },
        [this, trace](std::exception_ptr failure) {
            const QPointer<WindowTimerTab> alive(this);
            const auto failedGeneration = m_refreshOperation->generation();
            m_refreshing = false;
            finishTimerProgress(this);
            m_refreshButton->setEnabled(true);
            if (alive && m_refreshOperation->isCurrent(failedGeneration))
            {
                ks::window::LogWindowException(*trace, "WINDOW_TIMER", failure);
                m_statusLabel->setText(ks::i18n::sourceText(QStringLiteral("后台任务发生异常。")));
            }
        });
    // 控制器接受后开始进度行：R0 遍历定时器哈希表，总量未知，显示忙碌滑块与用时。
    if (refreshTicket != 0)
    {
        if (ks::ui::InlineProgressStrip* const strip = ks::ui::FindInlineProgressStrip(this, timerProgressKey()))
        {
            strip->start(QStringLiteral("正在读取窗口定时器"), 0);
        }
    }
}

bool WindowTimerTab::applySnapshot(ks::ui::ImmutableTableSource rows, const QString& statusText, std::uint64_t ticket)
{
    if (!m_refreshOperation->isCurrent(ticket)) return true;
    // 本轮快照已返回：结束进度行（右键菜单打开时结果延后落表，读取本身已完成）。
    finishTimerProgress(this);
    // 后台快照到达时先保护缓存和表格；QVector/QString 为隐式共享，
    // latest-wins 延迟不会为未打开菜单的常规路径制造深拷贝。
    const QPointer<WindowTimerTab> safeThis(this);
    if (ks::ui::DeferTableUiCommitIfContextMenuOpen(
        this,
        QStringLiteral("window-timer-snapshot-apply"),
        { m_table },
        [safeThis, rows, statusText, ticket]() mutable
        {
            if (!safeThis || !safeThis->m_refreshOperation->isCurrent(ticket)) return;
            if (safeThis->applySnapshot(std::move(rows), statusText, ticket) && safeThis)
                safeThis->m_refreshOperation->completeDeferred(ticket);
        }))
    {
        return false;
    }
    if (!safeThis || !safeThis->m_refreshOperation->isCurrent(ticket)) return true;

    m_refreshing = false;
    m_refreshButton->setEnabled(true);
    if (!safeThis || !safeThis->m_refreshOperation->isCurrent(ticket)) return true;
    ks::window::retireSnapshotValues(std::move(m_rows));
    m_rows = std::move(rows);
    m_statusLabel->setText(statusText);
    if (!safeThis || !safeThis->m_refreshOperation->isCurrent(ticket)) return true;
    const auto source = m_rows;
    m_table->setSourceFactory([source](const auto& translator) { return ks::window::formatWindowTableSource(source, translator); });
    if (!safeThis) return true;
    rebuildTable();
    return true;
}

void WindowTimerTab::rebuildTable()
{
    m_table->setQuery(m_filterEdit->text().trimmed());
}

QString WindowTimerTab::rowClipboardText(ks::ui::ImmutableValueTable* table, const int row, const bool includeHeader)
{
    if (table == nullptr || row < 0 || row >= table->rowCount())
    {
        return {};
    }
    QStringList lines;
    if (includeHeader)
    {
        QStringList headers;
        for (int column = 0; column < table->columnCount(); ++column)
        {
            headers << table->model()->headerData(column, Qt::Horizontal, Qt::DisplayRole).toString();
        }
        lines << headers.join(QLatin1Char('\t'));
    }
    QStringList values;
    for (int column = 0; column < table->columnCount(); ++column)
    {
        values << table->cell(row, column).toString();
    }
    lines << values.join(QLatin1Char('\t'));
    return lines.join(QLatin1Char('\n'));
}

void WindowTimerTab::showCopyMenu(const QPoint& position)
{
    const QModelIndex index = m_table->indexAt(position);
    const int row = index.isValid() ? index.row() : m_table->currentRow();
    QMenu menu(this);
    // 显式填充菜单背景，避免浅色模式下继承透明样式出现黑底黑字。
    menu.setStyleSheet(KswordTheme::ContextMenuStyle());
    // 禁用原因写在悬停说明里，菜单需要打开 tooltip 显示。
    menu.setToolTipsVisible(true);
    QAction* copyCell = menu.addAction(timerText("window.timer.copy.cell", QStringLiteral("复制单元格")));
    // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
    ks::ui::SetTableContextActionRole(copyCell, ks::ui::TableContextActionRole::CopyCell);
    QAction* copyRow = menu.addAction(timerText("window.timer.copy.row", QStringLiteral("复制当前行")));
    // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
    ks::ui::SetTableContextActionRole(copyRow, ks::ui::TableContextActionRole::CopyRows);
    QAction* copyAll = menu.addAction(timerText("window.timer.copy.all", QStringLiteral("复制全部行")));
    bool processIdOk = false;
    const quint32 processId = row >= 0 ? m_table->cell(row, ColumnPid).toString().trimmed().toUInt(&processIdOk, 10) : 0U;
    QAction* openProcessAction = menu.addAction(
        QIcon(QStringLiteral(":/Icon/process_details.svg")),
        QStringLiteral("转到进程详细信息"));
    copyCell->setEnabled(index.isValid());
    copyRow->setEnabled(row >= 0);
    copyAll->setEnabled(m_table->rowCount() > 0);
    openProcessAction->setEnabled(processIdOk && processId != 0U);

    // ---- 函数地址跳转：弹菜单前冻结 PID、创建时间和地址，点击时不再读表格 ----
    // callbackTarget：与“转到进程详细信息”同一行的冻结目标。
    const CallbackJumpTarget callbackTarget = captureCallbackJumpTarget(m_table, row);
    // openCallbackAction：“在内存工作台打开函数地址”；内核地址改用共享反汇编动作，此项为空。
    QAction* openCallbackAction = nullptr;
    if (callbackTarget.address != 0U && ks::ui::IsKernelAddress(callbackTarget.address))
    {
        // 内核地址：交给共享动作追加“反汇编此处”“在驱动页定位模块”，点击后由共享实现完成跳转。
        ks::ui::KernelAddressJumpTarget kernelTarget;
        kernelTarget.address = callbackTarget.address;
        kernelTarget.moduleText = callbackTarget.moduleText;
        // descriptionParts：反汇编窗口来源说明，按“类别 / 定时器对象 / 列名”拼接，空段不拼。
        QStringList descriptionParts;
        descriptionParts << ks::i18n::sourceText(QStringLiteral("窗口定时器"));
        if (!callbackTarget.objectText.isEmpty())
        {
            descriptionParts << callbackTarget.objectText;
        }
        // callbackHeaderText：表头“函数地址”的当前语言文字，沿用表头已有翻译。
        const QString callbackHeaderText = m_table->model()->headerData(
            ColumnCallback, Qt::Horizontal, Qt::DisplayRole).toString().trimmed();
        if (!callbackHeaderText.isEmpty())
        {
            descriptionParts << callbackHeaderText;
        }
        kernelTarget.description = descriptionParts.join(QStringLiteral(" / "));
        ks::ui::AppendKernelAddressActions(menu, this, kernelTarget);
    }
    else
    {
        // 用户态地址：PID、创建时间和地址三者都可用时才启用，禁用时写明原因。
        menu.addSeparator();
        openCallbackAction = menu.addAction(
            QIcon(QStringLiteral(":/Icon/memwb_tab_hex.svg")),
            ks::i18n::sourceText(QStringLiteral("在内存工作台打开函数地址")));
        // canOpenCallback：是否具备跳到内存工作台的全部条件。
        const bool canOpenCallback = callbackTarget.hasRow
            && callbackTarget.address != 0U
            && callbackTarget.processId != 0U
            && callbackTarget.creationTime100ns != 0U;
        openCallbackAction->setEnabled(canOpenCallback);
        if (!callbackTarget.hasRow)
        {
            openCallbackAction->setToolTip(ks::i18n::sourceText(QStringLiteral("请在一条记录上右键")));
        }
        else if (callbackTarget.address == 0U)
        {
            openCallbackAction->setToolTip(ks::i18n::sourceText(QStringLiteral("此行没有可用的函数地址")));
        }
        else if (callbackTarget.processId == 0U)
        {
            openCallbackAction->setToolTip(ks::i18n::sourceText(QStringLiteral("此行没有可用的 PID")));
        }
        else if (callbackTarget.creationTime100ns == 0U)
        {
            openCallbackAction->setToolTip(
                ks::i18n::sourceText(QStringLiteral("无法读取 PID %1 的进程信息，进程可能已退出或权限不足；请刷新后重试"))
                    .arg(callbackTarget.processId));
        }
        else
        {
            // 快照只有 PID，创建时间是弹菜单时查到的；悬停说明写明按 PID 打开当前进程。
            openCallbackAction->setToolTip(
                ks::i18n::sourceText(QStringLiteral("按 PID %1 打开当前进程，在内存工作台定位到 %2"))
                    .arg(callbackTarget.processId)
                    .arg(QStringLiteral("0x") + QString::number(callbackTarget.address, 16).toUpper()));
        }
    }

    QAction* selected = menu.exec(m_table->viewport()->mapToGlobal(position));
    if (selected != nullptr && selected == openCallbackAction)
    {
        // 使用弹菜单前冻结的 PID、创建时间和地址；进程已退出或 PID 已被复用时由内存页拒绝跳转。
        ks::ui::RequestOpenProcessAddressInWorkbench(
            callbackTarget.processId,
            callbackTarget.creationTime100ns,
            callbackTarget.address);
        return;
    }
    if (selected == copyCell && index.isValid())
    {
        QApplication::clipboard()->setText(m_table->cell(index.row(), index.column()).toString());
    }
    else if (selected == copyRow)
    {
        QApplication::clipboard()->setText(rowClipboardText(m_table, row, true));
    }
    else if (selected == copyAll)
    {
        ks::ui::CopyCompleteTableRows(m_table, ks::ui::CompleteTableScope::All, ks::ui::CompleteTableColumns::All);
    }
    else if (selected == openProcessAction)
    {
        ks::ui::OpenProcessDetailByPid(processId);
    }
}
