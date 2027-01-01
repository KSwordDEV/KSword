#include "DiskMonitorPage.h"
#include "../Framework/BackgroundTaskRegistry.h" // 登记磁盘采样定时器与文件级 ETW 会话。
#include "../UI/AsyncUiDispatcher.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/TableContextMenu.h"
#include "../UI/PageControlStyle.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/FlowLayout.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/FlatButtonTheme.h"
#include "../Framework/PrivilegeElevationPrompt.h"
#include "../UI/TableInteractionSupport.h"
#include "../UI/VisibleTableWidget.h"
#include "../UI/ResultTableHost.h"
#include "../UI/TablePresentation.h"
#include "../UI/TableRowFilterSupport.h"
#include <QItemSelectionModel>
#include <functional>
#include <iterator>

// ============================================================
// DiskMonitorPage.cpp
// 作用：
// 1) 实现硬件 Dock 下的“硬盘监控”独立页；
// 2) 通过 Toolhelp + GetProcessIoCounters 计算每进程读写速率；
// 3) 通过 Microsoft-Windows-Kernel-File ETW 提供真正文件级“磁盘活动”。
// ============================================================

#include "../theme.h"

#include <QAbstractItemView>
#include <QAction>
#include <QClipboard>
#include <QCheckBox>
#include <QDateTime>
#include <QEvent>
#include <QCryptographicHash>
#include <QAbstractTableModel>
#include <QSortFilterProxyModel>
#include <QTabWidget>
#include <QScrollBar>
#include <QUuid>
#include <QFileIconProvider>
#include <QFileInfo>
#include <QGuiApplication>
#include <QGridLayout>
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
#include <QSignalBlocker>
#include <QShowEvent>
#include <QSizePolicy>
#include <QSplitter>
#include <QStringList>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QTimer>
#include <QToolButton>
#include <QVBoxLayout>

#include <algorithm>
#include <array>
#include <deque>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstring>
#include <string>
#include <utility>

#include <TlHelp32.h>
// evntrace/evntcons/tdh 提供 ETW 实时会话和事件属性解码能力。
#include <evntrace.h>
#include <evntcons.h>
#include <tdh.h>

#ifndef TRACE_LEVEL_VERBOSE
#define TRACE_LEVEL_VERBOSE 5
#endif

#pragma comment(lib, "Advapi32.lib")
#pragma comment(lib, "Tdh.lib")

struct DiskMonitorPage::SamplingState
{
    std::atomic_bool m_processSamplingStopRequested{ false };
    std::atomic_bool m_processSamplingInProgress{ false };
    std::unordered_map<std::uint32_t, ProcessDiskBaseline> m_baselineByPid;
    QHash<QString, FileActivityStateEntry> m_fileActivityStateByKey;
    std::unordered_map<std::uint32_t, QString> m_recentProcessNameByPid;
    std::unordered_map<std::uint32_t, QString> m_recentProcessPathByPid;
    std::atomic_bool m_fileActivityEtwStopRequested{ false };
    std::atomic_bool m_fileActivityEtwRunning{ false };
    std::atomic<std::uint64_t> m_fileActivityEtwSessionHandle{ 0 };
    std::atomic<std::uint64_t> m_fileActivityEtwTraceHandle{ 0 };
    std::atomic<std::uint32_t> m_fileActivityEtwLastStatus{ 0 };
    // One private name per page. Never stop another process/page's session.
    std::wstring m_etwSessionName;
    GUID m_etwSessionGuid{};
    std::atomic_bool m_recordIoLog{false};
    std::atomic<std::uint64_t> m_etwEventsLost{0};
    std::atomic<std::uint64_t> m_etwBuffersLost{0};
    std::mutex m_fileActivityMutex;
    std::deque<FileIoLogRecord> m_ioLogPending;
    std::uint64_t m_ioLogOverwritten = 0;
    std::unordered_map<std::uint64_t, QString> m_filePathByObject;
    std::unordered_map<std::uint64_t, PendingFileIoOperation> m_pendingFileIoByIrp;
    QHash<QString, FileActivityAccumulator> m_fileActivityByKey;
    std::uint64_t m_lastFileActivityDrainMs = 0;
};


namespace
{
    QString diskMonitorSourceKey(const QString& source)
    {
        return QStringLiteral("source.") + QString::fromLatin1(
            QCryptographicHash::hash(source.toUtf8(), QCryptographicHash::Sha1).toHex().left(16));
    }
    void bindDiskMonitorText(QObject* target, const QString& source)
    {
        ks::i18n::LanguageManager::instance().bindText(target, diskMonitorSourceKey(source), source);
    }
    void bindDiskMonitorTab(QTabWidget* tabs, QWidget* page, const QString& source)
    {
        ks::i18n::LanguageManager::instance().bindTab(tabs, page, diskMonitorSourceKey(source), source);
    }
    // Structured event log: append/remove notifications preserve selection and the
    // shared table export/freeze workflow. No per-cell item allocation or reset.
    class FileIoLogModel final : public QAbstractTableModel
    {
    public:
        using Row = std::array<QString, 9>;
        explicit FileIoLogModel(QObject* parent) : QAbstractTableModel(parent) {}
        int rowCount(const QModelIndex& parent = {}) const override
        { return parent.isValid() ? 0 : static_cast<int>(m_rows.size()); }
        int columnCount(const QModelIndex& parent = {}) const override
        { return parent.isValid() ? 0 : 9; }
        QVariant data(const QModelIndex& index, int role) const override
        {
            if (!index.isValid() || index.row() < 0 || index.row() >= rowCount()
                || index.column() < 0 || index.column() >= 9) return {};
            if (role == Qt::DisplayRole || role == Qt::ToolTipRole)
                return m_rows[static_cast<std::size_t>(index.row())][static_cast<std::size_t>(index.column())];
            return {};
        }
        QVariant headerData(int section, Qt::Orientation orientation, int role) const override
        {
            if (orientation != Qt::Horizontal || role != Qt::DisplayRole || section < 0 || section >= 9) return {};
            const QStringList labels{QStringLiteral("事件时间"), QStringLiteral("I/O 阶段"),
                QStringLiteral("记录 PID"), QStringLiteral("文件"), QStringLiteral("请求字节"),
                QStringLiteral("文件偏移"), QStringLiteral("IRP"), QStringLiteral("耗时(ms)"), QStringLiteral("NTSTATUS")};
            return ks::i18n::sourceText(labels[section]);
        }
        std::uint64_t append(std::vector<Row> rows)
        {
            constexpr std::size_t capacity = 10000;
            const std::size_t evicted = m_rows.size() + rows.size() > capacity
                ? m_rows.size() + rows.size() - capacity : 0;
            if (evicted != 0)
            {
                beginRemoveRows({}, 0, static_cast<int>(evicted) - 1);
                m_rows.erase(m_rows.begin(), m_rows.begin() + static_cast<std::ptrdiff_t>(evicted));
                endRemoveRows();
            }
            if (!rows.empty())
            {
                const int first = rowCount();
                beginInsertRows({}, first, first + static_cast<int>(rows.size()) - 1);
                for (auto& row : rows) m_rows.push_back(std::move(row));
                endInsertRows();
            }
            return evicted;
        }
        void retranslateHeaders() { emit headerDataChanged(Qt::Horizontal, 0, 8); }
        void clear()
        {
            if (m_rows.empty()) return;
            beginRemoveRows({}, 0, rowCount() - 1);
            m_rows.clear();
            endRemoveRows();
        }
    private:
        std::deque<Row> m_rows;
    };

    constexpr double kActiveBytesPerSecondThreshold = 1.0; // kActiveBytesPerSecondThreshold：判定“活跃 IO”的最小 B/s。
    constexpr int kRefreshIntervalMs = 1000;               // kRefreshIntervalMs：页面刷新周期。
    constexpr std::uint64_t kFileActivityRetentionMs = 5000; // kFileActivityRetentionMs：活动停止后保留唯一逻辑行的时间。

    constexpr GUID kKernelFileProviderGuid =
        { 0xedd08927, 0x9cc4, 0x4e65, { 0xb9, 0x70, 0xc2, 0x56, 0x0f, 0xb5, 0xc2, 0x89 } };
    constexpr ULONGLONG kKernelFileKeywordFileName = 0x10ULL; // kKernelFileKeywordFileName：NameCreate/NameDelete 路径事件。
    constexpr ULONGLONG kKernelFileKeywordFileIo = 0x20ULL;   // kKernelFileKeywordFileIo：通用文件 I/O 事件。
    constexpr ULONGLONG kKernelFileKeywordOpEnd = 0x40ULL;    // kKernelFileKeywordOpEnd：OperationEnd 完成事件。
    constexpr ULONGLONG kKernelFileKeywordCreate = 0x80ULL;   // kKernelFileKeywordCreate：Create 事件，携带 FileObject 和路径。
    constexpr ULONGLONG kKernelFileKeywordRead = 0x100ULL;    // kKernelFileKeywordRead：Read 事件。
    constexpr ULONGLONG kKernelFileKeywordWrite = 0x200ULL;   // kKernelFileKeywordWrite：Write 事件。
    constexpr ULONGLONG kKernelFileKeywordMask =
        kKernelFileKeywordFileName
        | kKernelFileKeywordFileIo
        | kKernelFileKeywordOpEnd
        | kKernelFileKeywordCreate
        | kKernelFileKeywordRead
        | kKernelFileKeywordWrite;
    constexpr USHORT kKernelFileTaskNameCreate = 10;          // kKernelFileTaskNameCreate：FileKey 到路径映射。
    constexpr USHORT kKernelFileTaskCreate = 12;              // kKernelFileTaskCreate：FileObject 到路径映射。
    constexpr USHORT kKernelFileTaskClose = 14;               // kKernelFileTaskClose：关闭文件对象时清理映射。
    constexpr USHORT kKernelFileTaskRead = 15;                // kKernelFileTaskRead：读请求开始。
    constexpr USHORT kKernelFileTaskWrite = 16;               // kKernelFileTaskWrite：写请求开始。
    constexpr USHORT kKernelFileTaskOperationEnd = 24;        // kKernelFileTaskOperationEnd：请求完成，用于响应时间。
    constexpr int kProcessIoPriorityInformationClass = 33;    // kProcessIoPriorityInformationClass：NtQueryInformationProcess(ProcessIoPriority)。

    void installDiskMonitorTableCopyMenu(QTableWidget* tableWidget, const int processIdColumn)
    {
        // installDiskMonitorTableCopyMenu：
        // - 输入：硬盘监控页的进程速率表或文件活动表；
        // - 处理：右键选中点击行，并复制该行所有可见列为 TSV；
        // - 返回：无。只复制监控证据，不影响 ETW 会话或采样状态。
        if (tableWidget == nullptr)
        {
            return;
        }

        tableWidget->setContextMenuPolicy(Qt::CustomContextMenu);
        QObject::connect(tableWidget, &QTableWidget::customContextMenuRequested, tableWidget, [tableWidget, processIdColumn](const QPoint& localPosition)
        {
            const QModelIndex clickedIndex = tableWidget->indexAt(localPosition);
            if (clickedIndex.isValid())
            {
                tableWidget->setCurrentCell(clickedIndex.row(), clickedIndex.column());
            }

            QMenu contextMenu(tableWidget);
            contextMenu.setStyleSheet(KswordTheme::ContextMenuStyle());
            QAction* copyRowAction = contextMenu.addAction(
                QIcon(QStringLiteral(":/Icon/process_copy_row.svg")),
                QStringLiteral("复制当前行"));
            // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
            ks::ui::SetTableContextActionRole(copyRowAction, ks::ui::TableContextActionRole::CopyRows);
            copyRowAction->setEnabled(tableWidget->currentRow() >= 0);
            quint32 processId = 0;
            if (processIdColumn >= 0 && processIdColumn < tableWidget->columnCount() &&
                tableWidget->currentRow() >= 0 && tableWidget->currentRow() < tableWidget->rowCount())
            {
                const QTableWidgetItem* processIdItem = tableWidget->item(
                    tableWidget->currentRow(),
                    processIdColumn);
                bool parseOk = false;
                const uint parsedProcessId = processIdItem != nullptr
                    ? processIdItem->text().toUInt(&parseOk, 10)
                    : 0U;
                if (parseOk && parsedProcessId != 0U)
                {
                    processId = static_cast<quint32>(parsedProcessId);
                }
            }
            QAction* openProcessDetailAction = nullptr;
            if (processIdColumn >= 0)
            {
                openProcessDetailAction = contextMenu.addAction(
                    QIcon(QStringLiteral(":/Icon/process_details.svg")),
                    QStringLiteral("转到进程详细信息"));
                openProcessDetailAction->setEnabled(processId != 0U);
            }

            const QAction* selectedAction = contextMenu.exec(tableWidget->viewport()->mapToGlobal(localPosition));
            if (selectedAction == openProcessDetailAction)
            {
                ks::ui::OpenProcessDetailByPid(processId);
                return;
            }
            if (selectedAction != copyRowAction)
            {
                return;
            }

            QClipboard* clipboardObject = QGuiApplication::clipboard();
            const int rowIndex = tableWidget->currentRow();
            if (clipboardObject == nullptr || rowIndex < 0 || rowIndex >= tableWidget->rowCount())
            {
                return;
            }

            QStringList rowFields;
            rowFields.reserve(tableWidget->columnCount());
            for (int columnIndex = 0; columnIndex < tableWidget->columnCount(); ++columnIndex)
            {
                const QTableWidgetItem* item = tableWidget->item(rowIndex, columnIndex);
                rowFields.push_back(item != nullptr ? item->text() : QString());
            }
            clipboardObject->setText(rowFields.join(QLatin1Char('\t')));
        });
    }


    constexpr int kDiskIdentityRole = Qt::UserRole + 81;
    constexpr int kDiskSearchRole = Qt::UserRole + 82;
    constexpr int kDiskActiveRole = Qt::UserRole + 83;
    constexpr int kDiskIconPathRole = Qt::UserRole + 84;
    constexpr int kDiskRankRole = Qt::UserRole + 85;
    constexpr int kDiskPidRole = Qt::UserRole + 86;
    constexpr int kDiskEmptyRole = Qt::UserRole + 87;

    struct DiskMonitorCell
    {
        QString text;
        QVariant number;
    };
    struct DiskMonitorRow
    {
        QString identity;
        QString search;
        QVector<DiskMonitorCell> cells;
        QString imagePath;
        quint32 pid = 0;
        int iconColumn = -1;
        bool active = false;
        bool emptyState = false;
        bool checked = false;
        bool checkable = false;
    };
    class DiskMonitorItem final : public QTableWidgetItem
    {
    public:
        explicit DiskMonitorItem(const QString& text) : QTableWidgetItem(text) {}
        bool operator<(const QTableWidgetItem& other) const override
        {
            if (tableWidget() != nullptr && tableWidget()->property("ksword_disk_canonical_sort").toBool())
                return data(kDiskRankRole).toInt() < other.data(kDiskRankRole).toInt();
            if (data(Qt::UserRole).isValid() && other.data(Qt::UserRole).isValid())
                return data(Qt::UserRole).toDouble() < other.data(Qt::UserRole).toDouble();
            return QTableWidgetItem::operator<(other);
        }
    };
    // Rows keep their model slots. Qt removal/layout notifications retire or move
    // persistent identities; cells are never taken out and reinstalled.
    void syncDiskMonitorRows(QTableWidget* table, const QVector<DiskMonitorRow>& rows,
        const std::function<QIcon(const QString&)>& iconForPath)
    {
        const QSignalBlocker blocker(table);
        const QSignalBlocker selectionBlocker(table->selectionModel());
        const QPersistentModelIndex previousCurrent(table->selectionModel()->currentIndex());
        const bool hadCurrent = previousCurrent.isValid();
        const bool sorting = table->isSortingEnabled();
        const int sortColumn = table->horizontalHeader()->sortIndicatorSection();
        const Qt::SortOrder sortOrder = table->horizontalHeader()->sortIndicatorOrder();
        QSet<QString> wanted;
        for (const auto& row : rows) wanted.insert(row.identity);
        QHash<QString,int> byKey;
        bool structureChanged = table->rowCount() != rows.size();
        for (int i = 0; i < table->rowCount(); ++i)
        {
            auto* first = table->item(i,0);
            const QString key = first != nullptr ? first->data(kDiskIdentityRole).toString() : QString();
            byKey.insert(key,i);
            structureChanged = structureChanged || !wanted.contains(key);
        }
        bool sortChanged = structureChanged;
        for (const auto& row : rows)
        {
            const int i = byKey.value(row.identity,-1);
            if (i < 0) { sortChanged = true; continue; }
            if (sortColumn < 0 || sortColumn >= row.cells.size()) continue;
            auto* cell = table->item(i,sortColumn);
            const auto& value = row.cells.at(sortColumn);
            if (cell == nullptr || cell->text() != value.text || cell->data(Qt::UserRole) != value.number
                || (sortColumn == 0 && row.checkable && cell->checkState() != (row.checked ? Qt::Checked : Qt::Unchecked)))
                sortChanged = true;
        }
        if (sorting && sortChanged) table->setSortingEnabled(false);
        for (int i = table->rowCount()-1; i >= 0; --i)
            if (!wanted.contains(table->item(i,0)->data(kDiskIdentityRole).toString())) table->removeRow(i);
        byKey.clear();
        for (int i = 0; i < table->rowCount(); ++i)
            byKey.insert(table->item(i,0)->data(kDiskIdentityRole).toString(),i);
        for (int rank = 0; rank < rows.size(); ++rank)
        {
            const auto& row = rows.at(rank);
            int i = byKey.value(row.identity,-1);
            if (i < 0) { i = table->rowCount(); table->insertRow(i); byKey.insert(row.identity,i); }
            for (int column = 0; column < table->columnCount(); ++column)
            {
                const auto& value = row.cells.at(column);
                auto* cell = table->item(i,column);
                if (cell == nullptr)
                {
                    cell = new DiskMonitorItem(value.text);
                    cell->setFlags(cell->flags() & ~Qt::ItemIsEditable);
                    table->setItem(i,column,cell);
                }
                else if (cell->text() != value.text) cell->setText(value.text);
                if (cell->toolTip() != value.text) cell->setToolTip(value.text);
                if (cell->data(Qt::UserRole) != value.number) cell->setData(Qt::UserRole,value.number);
                const Qt::Alignment alignment = value.number.isValid()
                    ? Qt::AlignRight | Qt::AlignVCenter : Qt::AlignLeft | Qt::AlignVCenter;
                if (cell->textAlignment() != alignment) cell->setTextAlignment(alignment);
                if (column == row.iconColumn && (!cell->data(kDiskIconPathRole).isValid()
                    || cell->data(kDiskIconPathRole).toString() != row.imagePath))
                {
                    cell->setIcon(iconForPath(row.imagePath));
                    cell->setData(kDiskIconPathRole,row.imagePath);
                }
                if (column != 0) continue;
                const auto setRole = [cell](int role,const QVariant& v) { if (cell->data(role) != v) cell->setData(role,v); };
                setRole(kDiskIdentityRole,row.identity); setRole(kDiskSearchRole,row.search);
                setRole(kDiskRankRole,rank); setRole(kDiskPidRole,row.pid);
                setRole(kDiskActiveRole,row.active); setRole(kDiskEmptyRole,row.emptyState);
                if (row.checkable)
                {
                    const auto flags = cell->flags() | Qt::ItemIsUserCheckable;
                    if (cell->flags() != flags) cell->setFlags(flags);
                    const auto checked = row.checked ? Qt::Checked : Qt::Unchecked;
                    if (cell->checkState() != checked) cell->setCheckState(checked);
                }
            }
        }
        if (sorting && sortChanged) table->setSortingEnabled(true);
        else if (!sorting)
        {
            bool inSourceOrder = true;
            for (int i = 0; i < table->rowCount(); ++i)
                inSourceOrder = inSourceOrder && table->item(i,0)->data(kDiskRankRole).toInt() == i;
            if (!inSourceOrder)
            {
                table->setProperty("ksword_disk_canonical_sort",true);
                table->sortItems(0,Qt::AscendingOrder);
                table->setProperty("ksword_disk_canonical_sort",false);
                const QSignalBlocker headerBlocker(table->horizontalHeader());
                table->horizontalHeader()->setSortIndicator(sortColumn,sortOrder);
            }
        }
        if (hadCurrent && !previousCurrent.isValid()) table->selectionModel()->clearCurrentIndex();
    }

    // ProcessColumn：
    // - 作用：定义进程级磁盘速率表列序；
    // - 调用：填充表格、设置列宽与勾选同步时复用。
    enum ProcessColumn
    {
        ProcessColumnChecked = 0,
        ProcessColumnPid,
        ProcessColumnName,
        ProcessColumnReadRate,
        ProcessColumnWriteRate,
        ProcessColumnTotalRate,
        ProcessColumnResponse,
        ProcessColumnReadOps,
        ProcessColumnWriteOps,
        ProcessColumnPath,
        ProcessColumnCount
    };

    // ActivityColumn：
    // - 作用：定义下方“磁盘活动”表列序；
    // - 调用：按用户勾选 PID 输出聚合活动。
    enum ActivityColumn
    {
        ActivityColumnPid = 0,
        ActivityColumnProcess,
        ActivityColumnFile,
        ActivityColumnReadRate,
        ActivityColumnWriteRate,
        ActivityColumnTotalRate,
        ActivityColumnIoPriority,
        ActivityColumnResponse,
        ActivityColumnCount
    };

    // UniqueHandle：
    // - 作用：对 Win32 HANDLE 做 RAII 封装；
    // - 处理：析构时自动 CloseHandle；
    // - 返回：valid() 表示句柄是否可用。
    class UniqueHandle final
    {
    public:
        explicit UniqueHandle(HANDLE handleValue = nullptr)
            : m_handle(handleValue)
        {
        }

        ~UniqueHandle()
        {
            reset(nullptr);
        }

        UniqueHandle(const UniqueHandle&) = delete;
        UniqueHandle& operator=(const UniqueHandle&) = delete;

        UniqueHandle(UniqueHandle&& other) noexcept
            : m_handle(other.m_handle)
        {
            other.m_handle = nullptr;
        }

        UniqueHandle& operator=(UniqueHandle&& other) noexcept
        {
            if (this == &other)
            {
                return *this;
            }
            reset(nullptr);
            m_handle = other.m_handle;
            other.m_handle = nullptr;
            return *this;
        }

        HANDLE get() const
        {
            return m_handle;
        }

        bool valid() const
        {
            return m_handle != nullptr && m_handle != INVALID_HANDLE_VALUE;
        }

    void reset(HANDLE newHandle)
        {
            if (m_handle != nullptr && m_handle != INVALID_HANDLE_VALUE)
            {
                ::CloseHandle(m_handle);
            }
            m_handle = newHandle;
        }

    private:
        HANDLE m_handle = nullptr; // m_handle：当前持有的 Win32 句柄。
    };

    // steadyTickMs：
    // - 作用：返回单调时钟毫秒值；
    // - 处理：只用于相邻采样差值，不映射真实时间；
    // - 返回：steady_clock 毫秒计数。
    std::uint64_t steadyTickMs()
    {
        const auto nowValue = std::chrono::steady_clock::now().time_since_epoch();
        return static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(nowValue).count());
    }

    // fileTimeToUInt64：
    // - 作用：把 FILETIME 转成 100ns 计数；
    // - 处理：高低位拼接；
    // - 返回：64 位 FILETIME 数值。
    std::uint64_t fileTimeToUInt64(const FILETIME& fileTimeValue)
    {
        return (static_cast<std::uint64_t>(fileTimeValue.dwHighDateTime) << 32U)
            | static_cast<std::uint64_t>(fileTimeValue.dwLowDateTime);
    }

    // queryProcessPath：
    // - 作用：通过已打开进程句柄读取镜像路径；
    // - 处理：优先 QueryFullProcessImageNameW；
    // - 返回：成功时返回完整路径，失败时返回空字符串。
    QString queryProcessPath(const HANDLE processHandle)
    {
        if (processHandle == nullptr || processHandle == INVALID_HANDLE_VALUE)
        {
            return QString();
        }

        std::vector<wchar_t> pathBuffer(32768, L'\0');
        DWORD pathLength = static_cast<DWORD>(pathBuffer.size());
        if (::QueryFullProcessImageNameW(processHandle, 0, pathBuffer.data(), &pathLength) == FALSE)
        {
            return QString();
        }
        if (pathLength == 0)
        {
            return QString();
        }
        return QString::fromWCharArray(pathBuffer.data(), static_cast<int>(pathLength));
    }

    // NtQueryInformationProcessFunction：
    // - 输入：进程句柄、信息类、输出缓冲、缓冲大小和可选返回长度；
    // - 处理：运行时绑定 ntdll!NtQueryInformationProcess，避免和 SDK winternl 声明冲突；
    // - 返回：NTSTATUS，非负值表示查询成功。
    using NtQueryInformationProcessFunction = LONG(WINAPI*)(
        HANDLE ProcessHandle,
        ULONG ProcessInformationClass,
        PVOID ProcessInformation,
        ULONG ProcessInformationLength,
        PULONG ReturnLength);

    // ioPriorityHintToText：
    // - 作用：把 Windows I/O 优先级枚举转为资源监视器风格中文文本；
    // - 处理：0/1/2/3/4 分别映射 VeryLow/Low/Normal/High/Critical；
    // - 返回：未知枚举返回“未知(n)”。
    QString ioPriorityHintToText(const std::uint32_t priorityValue)
    {
        switch (priorityValue)
        {
        case 0:
            return QStringLiteral("后台");
        case 1:
            return QStringLiteral("低");
        case 2:
            return QStringLiteral("普通");
        case 3:
            return QStringLiteral("高");
        case 4:
            return QStringLiteral("关键");
        default:
            return QStringLiteral("未知(%1)").arg(priorityValue);
        }
    }

    // queryProcessIoPriorityText：
    // - 作用：查询进程级 I/O 优先级，作为文件事件缺少优先级字段时的展示值；
    // - 处理：动态解析 NtQueryInformationProcess，避免引入额外导入库；
    // - 返回：成功时返回中文优先级文本，失败时返回空字符串。
    QString queryProcessIoPriorityText(const HANDLE processHandle)
    {
        if (processHandle == nullptr || processHandle == INVALID_HANDLE_VALUE)
        {
            return QString();
        }

        HMODULE ntdllModule = ::GetModuleHandleW(L"ntdll.dll");
        if (ntdllModule == nullptr)
        {
            return QString();
        }

        auto* queryFunction = reinterpret_cast<NtQueryInformationProcessFunction>(
            ::GetProcAddress(ntdllModule, "NtQueryInformationProcess"));
        if (queryFunction == nullptr)
        {
            return QString();
        }

        ULONG ioPriorityValue = 0;
        const LONG status = queryFunction(
            processHandle,
            kProcessIoPriorityInformationClass,
            &ioPriorityValue,
            sizeof(ioPriorityValue),
            nullptr);
        if (status < 0)
        {
            return QString();
        }
        return ioPriorityHintToText(static_cast<std::uint32_t>(ioPriorityValue));
    }

    // queryProcessCreateTime：
    // - 作用：读取进程创建时间，用于识别 PID 复用；
    // - 处理：调用 GetProcessTimes，只关心 creationTime；
    // - 返回：成功时返回 FILETIME 100ns，失败时返回 0。
    std::uint64_t queryProcessCreateTime(const HANDLE processHandle)
    {
        if (processHandle == nullptr || processHandle == INVALID_HANDLE_VALUE)
        {
            return 0;
        }

        FILETIME createTime{};
        FILETIME exitTime{};
        FILETIME kernelTime{};
        FILETIME userTime{};
        if (::GetProcessTimes(processHandle, &createTime, &exitTime, &kernelTime, &userTime) == FALSE)
        {
            return 0;
        }
        return fileTimeToUInt64(createTime);
    }

    // isSameProcessIdentity：
    // - 作用：判断当前 PID 的历史基线是否仍属于同一进程实例；
    // - 处理：两侧创建时间都可用时必须相同，否则允许降级复用 PID 基线；
    // - 返回：true 表示可用于计算差值。
    bool isSameProcessIdentity(
        const std::uint64_t currentCreateTime100ns,
        const std::uint64_t previousCreateTime100ns)
    {
        if (currentCreateTime100ns != 0 && previousCreateTime100ns != 0)
        {
            return currentCreateTime100ns == previousCreateTime100ns;
        }
        return true;
    }

    // deltaOrZero：
    // - 作用：计算单调累计计数器的正向差值；
    // - 处理：遇到计数器回绕/重置时返回 0；
    // - 返回：currentValue - previousValue 或 0。
    std::uint64_t deltaOrZero(
        const std::uint64_t currentValue,
        const std::uint64_t previousValue)
    {
        return currentValue >= previousValue ? currentValue - previousValue : 0;
    }



    // trimWideString：
    // - 作用：把 ETW 属性中的 UTF-16 缓冲转成 QString；
    // - 处理：裁掉第一个 NUL 之后的填充；
    // - 返回：清理后的文本。
    QString trimWideString(const wchar_t* textPointer, const int charCount)
    {
        if (textPointer == nullptr || charCount <= 0)
        {
            return QString();
        }

        QString textValue = QString::fromWCharArray(textPointer, charCount);
        const int nullIndex = textValue.indexOf(QChar(u'\0'));
        if (nullIndex >= 0)
        {
            textValue.truncate(nullIndex);
        }
        return textValue.trimmed();
    }

    // readScalar：
    // - 作用：从 ETW 属性缓冲读取固定宽度整数；
    // - 处理：长度不足时返回 false；
    // - 返回：true 表示 valueOut 已填充。
    template <typename TValue>
    bool readScalar(const std::vector<unsigned char>& dataBuffer, TValue* valueOut)
    {
        if (valueOut == nullptr || dataBuffer.size() < sizeof(TValue))
        {
            return false;
        }

        TValue localValue{};
        std::memcpy(&localValue, dataBuffer.data(), sizeof(TValue));
        *valueOut = localValue;
        return true;
    }

    // normalizeEtwPropertyName：
    // - 作用：把 ETW 属性名标准化成小写字母数字；
    // - 处理：忽略空格、下划线等差异；
    // - 返回：可用于启发式匹配的属性名。
    QString normalizeEtwPropertyName(const QString& propertyNameText)
    {
        QString normalizedText;
        normalizedText.reserve(propertyNameText.size());
        for (const QChar ch : propertyNameText.toLower())
        {
            if (ch.isLetterOrNumber())
            {
                normalizedText.push_back(ch);
            }
        }
        return normalizedText;
    }

    // isFileObjectProperty：
    // - 作用：识别 FileObject / FileKey 之类可作为路径映射键的属性；
    // - 处理：Kernel FileIo 事件不同版本字段名略有差异；
    // - 返回：true 表示该属性可用于 m_samplingState->m_filePathByObject。
    bool isFileObjectProperty(const QString& normalizedName)
    {
        return normalizedName == QStringLiteral("fileobject")
            || normalizedName == QStringLiteral("filekey")
            || normalizedName == QStringLiteral("fileid")
            || normalizedName == QStringLiteral("fileobj")
            || normalizedName == QStringLiteral("fileobjectkey");
    }

    // isIrpProperty：
    // - 作用：识别 Kernel-File 事件中的 IRP 指针；
    // - 处理：Read/Write 与 OperationEnd 通过同一 IRP 关联开始和完成；
    // - 返回：true 表示该字段可作为 m_samplingState->m_pendingFileIoByIrp 的键。
    bool isIrpProperty(const QString& normalizedName)
    {
        return normalizedName == QStringLiteral("irp")
            || normalizedName == QStringLiteral("irpptr")
            || normalizedName == QStringLiteral("irpaddress")
            || normalizedName == QStringLiteral("irpobject");
    }

    // isTransferSizeProperty：
    // - 作用：识别读写事件中的字节数属性；
    // - 处理：兼容 IoSize/TransferSize/Size/Length 等字段名；
    // - 返回：true 表示可作为传输字节数。
    bool isTransferSizeProperty(const QString& normalizedName)
    {
        return normalizedName == QStringLiteral("iosize")
            || normalizedName == QStringLiteral("transfersize")
            || normalizedName == QStringLiteral("size")
            || normalizedName == QStringLiteral("length")
            || normalizedName == QStringLiteral("bytecount")
            || normalizedName == QStringLiteral("bytes");
    }

    // isIoPriorityProperty：
    // - 作用：识别 ETW manifest 中可能直接提供的 I/O 优先级字段；
    // - 处理：当前 Kernel-File 常见模板没有该字段，但保留兼容其它系统版本；
    // - 返回：true 表示 numericValue 可转为优先级文本。
    bool isIoPriorityProperty(const QString& normalizedName)
    {
        return normalizedName == QStringLiteral("iopriority")
            || normalizedName == QStringLiteral("priority")
            || normalizedName == QStringLiteral("priorityhint")
            || normalizedName == QStringLiteral("iopriorityhint")
            || normalizedName == QStringLiteral("ioprio");
    }

    // isFileNameProperty：
    // - 作用：识别 ETW 文件名属性；
    // - 处理：Name/FileName/OpenPath 等都可能出现；
    // - 返回：true 表示 valueText 可作为路径候选。
    bool isFileNameProperty(const QString& normalizedName)
    {
        return normalizedName == QStringLiteral("filename")
            || normalizedName == QStringLiteral("name")
            || normalizedName == QStringLiteral("pathname")
            || normalizedName == QStringLiteral("filepath")
            || normalizedName == QStringLiteral("openpath")
            || normalizedName == QStringLiteral("filepathname");
    }

    // trimNtPathPrefix：
    // - 作用：清理 ETW 路径里的 NT namespace 前缀；
    // - 处理：把 \??\C:\x 转成 C:\x，把 \\?\C:\x 转成 C:\x；
    // - 返回：更接近资源监视器展示习惯的路径。
    QString trimNtPathPrefix(const QString& pathText)
    {
        QString normalizedPath = pathText.trimmed();
        if (normalizedPath.startsWith(QStringLiteral("\\??\\")))
        {
            normalizedPath = normalizedPath.mid(4);
        }
        if (normalizedPath.startsWith(QStringLiteral("\\\\?\\")))
        {
            normalizedPath = normalizedPath.mid(4);
        }
        return normalizedPath;
    }

    // queryDosDevicePrefixMap：
    // - 作用：枚举 DOS 盘符到 \Device\HarddiskVolumeX 的映射；
    // - 处理：每次转换时轻量查询当前盘符，避免缓存盘符热插拔状态；
    // - 返回：按 NT 设备名前缀长度降序排列的映射列表。
    std::vector<std::pair<QString, QString>> queryDosDevicePrefixMap()
    {
        static std::mutex cacheMutex;
        static std::vector<std::pair<QString, QString>> cachedMappingList;
        static std::uint64_t lastRefreshMs = 0;

        std::lock_guard<std::mutex> cacheLock(cacheMutex);
        const std::uint64_t nowMs = steadyTickMs();
        if (lastRefreshMs != 0 && nowMs >= lastRefreshMs && (nowMs - lastRefreshMs) < 30000)
        {
            // 路径事件频率可能很高，盘符映射 30 秒刷新一次即可覆盖常见热插拔场景。
            return cachedMappingList;
        }

        std::vector<std::pair<QString, QString>> mappingList;
        DWORD driveMask = ::GetLogicalDrives();
        for (wchar_t driveLetter = L'A'; driveLetter <= L'Z'; ++driveLetter)
        {
            if ((driveMask & (1UL << (driveLetter - L'A'))) == 0)
            {
                continue;
            }

            wchar_t driveName[] = { driveLetter, L':', L'\0' };
            std::vector<wchar_t> targetBuffer(4096, L'\0');
            const DWORD targetLength = ::QueryDosDeviceW(
                driveName,
                targetBuffer.data(),
                static_cast<DWORD>(targetBuffer.size()));
            if (targetLength == 0)
            {
                continue;
            }

            const QString devicePrefix = QString::fromWCharArray(targetBuffer.data()).trimmed();
            if (devicePrefix.isEmpty())
            {
                continue;
            }
            mappingList.emplace_back(devicePrefix, QString::fromWCharArray(driveName));
        }

        std::sort(
            mappingList.begin(),
            mappingList.end(),
            [](const std::pair<QString, QString>& left, const std::pair<QString, QString>& right)
            {
                return left.first.size() > right.first.size();
            });

        cachedMappingList = mappingList;
        lastRefreshMs = nowMs;
        return cachedMappingList;
    }

    // normalizeEtwFilePath：
    // - 作用：把 Kernel-File 事件中的路径规范化为资源监视器接近的展示形态；
    // - 处理：优先把 \Device\HarddiskVolumeX 转换为盘符路径，无法转换则保留原 NT 路径；
    // - 返回：清理后的文件路径，输入为空时返回空字符串。
    QString normalizeEtwFilePath(const QString& pathText)
    {
        QString normalizedPath = trimNtPathPrefix(pathText);
        if (normalizedPath.isEmpty())
        {
            return QString();
        }
        if (normalizedPath.contains(QStringLiteral(":\\")))
        {
            return normalizedPath;
        }

        const std::vector<std::pair<QString, QString>> mappingList = queryDosDevicePrefixMap();
        for (const auto& mapping : mappingList)
        {
            const QString& devicePrefix = mapping.first;
            if (!normalizedPath.startsWith(devicePrefix, Qt::CaseInsensitive))
            {
                continue;
            }

            QString suffix = normalizedPath.mid(devicePrefix.size());
            if (!suffix.startsWith(QStringLiteral("\\")) && !suffix.isEmpty())
            {
                suffix.prepend(QStringLiteral("\\"));
            }
            return mapping.second + suffix;
        }
        return normalizedPath;
    }

    // fileActivityIdentityKey：
    // - 作用：为资源监视器式文件活动生成稳定身份；
    // - 处理：PID 保持进程实例边界，路径统一分隔符、大小写与首尾空白；
    // - 返回：同一 PID + 文件路径始终相同，不同 PID 永不合并。
    QString fileActivityIdentityKey(
        const std::uint32_t pid,
        const QString& filePath)
    {
        QString normalizedPath = filePath.trimmed();
        normalizedPath.replace(QLatin1Char('/'), QLatin1Char('\\'));
        return QStringLiteral("%1|%2")
            .arg(pid)
            .arg(normalizedPath.toCaseFolded());
    }

    // queryEventNameFromTdh：
    // - 作用：从 TRACE_EVENT_INFO 中提取任务名/opcode 名；
    // - 处理：优先 EventNameOffset，其次 TaskName + OpcodeName；
    // - 返回：成功时返回事件名；manifest 不含名称时返回 OpcodeN；TDH 失败时返回空字符串。
    QString queryEventNameFromTdh(
        const EVENT_RECORD* eventRecord,
        std::vector<unsigned char>* eventInfoBufferOut = nullptr)
    {
        if (eventRecord == nullptr)
        {
            return QString();
        }

        DWORD infoBufferSize = 0;
        ULONG status = ::TdhGetEventInformation(
            const_cast<EVENT_RECORD*>(eventRecord),
            0,
            nullptr,
            nullptr,
            &infoBufferSize);
        if (status != ERROR_INSUFFICIENT_BUFFER || infoBufferSize == 0)
        {
            return QString();
        }

        std::vector<unsigned char> infoBuffer(infoBufferSize, 0);
        auto* eventInfo = reinterpret_cast<PTRACE_EVENT_INFO>(infoBuffer.data());
        status = ::TdhGetEventInformation(
            const_cast<EVENT_RECORD*>(eventRecord),
            0,
            nullptr,
            eventInfo,
            &infoBufferSize);
        if (status != ERROR_SUCCESS || eventInfo == nullptr)
        {
            return QString();
        }

        QString eventNameText;
        if (eventInfo->EventNameOffset != 0)
        {
            eventNameText = QString::fromWCharArray(reinterpret_cast<const wchar_t*>(
                infoBuffer.data() + eventInfo->EventNameOffset)).trimmed();
        }
        if (eventNameText.isEmpty() && eventInfo->TaskNameOffset != 0)
        {
            eventNameText = QString::fromWCharArray(reinterpret_cast<const wchar_t*>(
                infoBuffer.data() + eventInfo->TaskNameOffset)).trimmed();
        }
        if (eventInfo->OpcodeNameOffset != 0)
        {
            const QString opcodeText = QString::fromWCharArray(reinterpret_cast<const wchar_t*>(
                infoBuffer.data() + eventInfo->OpcodeNameOffset)).trimmed();
            if (!opcodeText.isEmpty())
            {
                eventNameText = eventNameText.isEmpty()
                    ? opcodeText
                    : QStringLiteral("%1/%2").arg(eventNameText, opcodeText);
            }
        }

        if (eventInfoBufferOut != nullptr)
        {
            *eventInfoBufferOut = std::move(infoBuffer);
        }
        // manifest 不含友好名称时保留 opcode 数字，便于调试未知 provider 事件。
        if (eventNameText.isEmpty())
        {
            eventNameText = QStringLiteral("Opcode%1")
                .arg(static_cast<unsigned int>(eventRecord->EventHeader.EventDescriptor.Opcode));
        }
        return eventNameText;
    }

    QWidget* createDiskMonitorSection(
        QWidget* parentWidget,
        QLabel** titleLabelOut,
        const QString& titleText,
        QWidget* contentWidget)
    {
        auto* sectionWidget = new QWidget(parentWidget);
        sectionWidget->setProperty("ksword_disk_monitor_expanded", true);
        auto* sectionLayout = new QVBoxLayout(sectionWidget);
        sectionLayout->setContentsMargins(0, 0, 0, 0);
        sectionLayout->setSpacing(6);

        auto* headerWidget = new QWidget(sectionWidget);
        ks::ui::StylePrimaryToolbar(headerWidget);
        auto* headerLayout = new QHBoxLayout(headerWidget);
        headerLayout->setContentsMargins(6, 0, 6, 0);
        headerLayout->setSpacing(6);
        auto* title = new QLabel(titleText, headerWidget);
        title->setWordWrap(true);
        ks::ui::StylePrimarySectionTitle(title);
        headerLayout->addWidget(title, 1);

        // Expansion is layout state, not a selected action spanning the title.
        auto* arrow = new QToolButton(headerWidget);
        arrow->setArrowType(Qt::DownArrow);
        arrow->setAutoRaise(true);
        arrow->setToolTip(QStringLiteral("展开或折叠该磁盘监控区域"));
        arrow->setAccessibleName(titleText);
        KswordTheme::ApplyCompactIconButtonMetrics(arrow);
        ks::ui::ApplyFlatButtonTheme(arrow, ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Flat);
        headerLayout->addWidget(arrow);
        sectionLayout->addWidget(headerWidget);
        sectionLayout->addWidget(contentWidget, 1);
        sectionWidget->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Expanding);

        QObject::connect(arrow, &QToolButton::clicked, sectionWidget,
            [arrow, contentWidget, headerWidget, sectionWidget]()
            {
                const bool expanded = !sectionWidget->property("ksword_disk_monitor_expanded").toBool();
                auto* splitter = qobject_cast<QSplitter*>(sectionWidget->parentWidget());
                const int index = splitter != nullptr ? splitter->indexOf(sectionWidget) : -1;
                QList<int> sizes = splitter != nullptr ? splitter->sizes() : QList<int>{};
                if (expanded)
                {
                    sectionWidget->setMinimumHeight(0);
                    sectionWidget->setMaximumHeight(QWIDGETSIZE_MAX);
                    contentWidget->setVisible(true);
                    const int previousHeight = sectionWidget->property("kswordDiskMonitorExpandedHeight").toInt();
                    if (index >= 0 && index < sizes.size() && previousHeight > 0)
                    {
                        sizes[index] = previousHeight;
                        splitter->setSizes(sizes);
                    }
                }
                else
                {
                    if (index >= 0 && index < sizes.size())
                        sectionWidget->setProperty("kswordDiskMonitorExpandedHeight", sizes[index]);
                    contentWidget->setVisible(false);
                    const int collapsedHeight = std::max(1, headerWidget->sizeHint().height());
                    sectionWidget->setMinimumHeight(collapsedHeight);
                    sectionWidget->setMaximumHeight(collapsedHeight);
                    if (index >= 0 && index < sizes.size())
                    {
                        sizes[index] = collapsedHeight;
                        splitter->setSizes(sizes);
                    }
                }
                sectionWidget->setProperty("ksword_disk_monitor_expanded", expanded);
                arrow->setArrowType(expanded ? Qt::DownArrow : Qt::RightArrow);
                sectionWidget->updateGeometry();
            });
        if (titleLabelOut != nullptr) *titleLabelOut = title;
        return sectionWidget;
    }
}

DiskMonitorPage::DiskMonitorPage(QWidget* parent)
    : QWidget(parent),
      m_samplingState(std::make_shared<SamplingState>()),
      m_dispatcher(std::make_shared<ks::ui::AsyncUiDispatcher>(this))
{
    const QUuid sessionUuid = QUuid::createUuid();
    m_samplingState->m_etwSessionName = QStringLiteral("KswordDiskMonitorFileIo-%1-%2")
        .arg(GetCurrentProcessId()).arg(sessionUuid.toString(QUuid::WithoutBraces)).toStdWString();
    m_samplingState->m_etwSessionGuid.Data1 = sessionUuid.data1;
    m_samplingState->m_etwSessionGuid.Data2 = sessionUuid.data2;
    m_samplingState->m_etwSessionGuid.Data3 = sessionUuid.data3;
    std::copy(std::begin(sessionUuid.data4), std::end(sessionUuid.data4),
        std::begin(m_samplingState->m_etwSessionGuid.Data4));
    // 构造顺序：先搭建 UI 和连接事件；ETW/进程枚举延迟到首帧后启动。
    initializeUi();
    initializeConnections();

    m_refreshTimer = new QTimer(this);
    m_refreshTimer->setInterval(kRefreshIntervalMs);
    connect(m_refreshTimer, &QTimer::timeout, this, [this]()
    {
        refreshNow();
    });

    // 后台任务登记：首轮采样后采样定时器一直运行（页面隐藏也不停），属于常驻采样；
    // 文件级 ETW 会话同样随页面常驻。两项都登记到任务中心，不改变原有启动时机和间隔。
    // samplingPolicy：可暂停、可调间隔；恢复时只在首轮采样已开始后重新启动定时器。
    ks::ui::BackgroundTaskRegistry::Policy samplingPolicy;
    samplingPolicy.canPause = true;
    samplingPolicy.canChangeInterval = true;
    samplingPolicy.allowMultipleInstances = false;
    samplingPolicy.minimumIntervalMs = 250;
    samplingPolicy.eligible = [this]() { return m_initialSamplingStarted; };
    samplingPolicy.inFlight = [this]() { return m_samplingState->m_processSamplingInProgress.load(); };
    auto& taskRegistry = ks::ui::BackgroundTaskRegistry::instance(); // taskRegistry：全局后台任务登记表。
    taskRegistry.addTimer(QStringLiteral("hardware.disk_activity"), QStringLiteral("磁盘活动采样"),
        QStringLiteral("硬件"), m_refreshTimer, std::move(samplingPolicy));
    // etwSession：只读取 ETW 会话运行标记；会话由本页启动与结束，不提供暂停委托。
    ks::ui::BackgroundTaskRegistry::External etwSession;
    etwSession.running = [this]() { return m_samplingState->m_fileActivityEtwRunning.load(); };
    taskRegistry.addExternal(QStringLiteral("hardware.disk_file_etw"), QStringLiteral("文件级磁盘活动 ETW"),
        QStringLiteral("硬件"), this, std::move(etwSession),
        QStringLiteral("此会话由所属页面管理，不能在这里暂停。"));

    // 首轮采样放到事件循环后执行，让父级 Tab 切换先完成绘制，避免构造函数阻塞用户点击。
    QTimer::singleShot(120, this, [this]()
    {
        startInitialSampling();
    });
}

DiskMonitorPage::~DiskMonitorPage()
{
    m_dispatcher->close();
    if (m_refreshTimer != nullptr)
    {
        m_refreshTimer->stop();
    }
    m_samplingState->m_processSamplingStopRequested.store(
        true,
        std::memory_order_release);
    if (m_processSamplingThread != nullptr && m_processSamplingThread->joinable())
    {
        // 先协作取消采样线程当前的同步卷 I/O，再 join；保持对象存活，
        // 不使用可能令 raw-this 回调产生 UAF 的 detach。
        CancelSynchronousIo(m_processSamplingThread->native_handle());
        m_processSamplingThread->join();
    }
    m_processSamplingThread.reset();
    m_samplingState->m_processSamplingInProgress.store(false);
    if (m_storagePanel != nullptr)
    {
        // collectSamples 已完全退出后只移交 lease；GUI 线程不执行 OFF。
        m_storagePanel->retirePerformanceCountersAsync(
            QStringLiteral("disk-monitor-page-destructor"));
    }
    stopFileActivityEtw();
}

void DiskMonitorPage::showEvent(QShowEvent* event)
{
    QWidget::showEvent(event);
    // 初次显示无缓存时直接跳过；之后恢复最新模型，避免先绘一帧过期数据。
    refreshProcessPresentation();
    refreshIoLog();
}

void DiskMonitorPage::changeEvent(QEvent* event)
{
    QWidget::changeEvent(event);
    if (event->type() == QEvent::LanguageChange && m_ioLogModel != nullptr)
    {
        static_cast<FileIoLogModel*>(m_ioLogModel)->retranslateHeaders();
        refreshIoLog();
    }
}

void DiskMonitorPage::initializeUi()
{
    m_rootLayout = new QVBoxLayout(this);
    ks::ui::StyleWorkspacePage(this, 6);
    m_rootLayout->setSpacing(0);

    auto* header = new QWidget(this);
    ks::ui::StylePrimaryToolbar(header);
    auto* headerLayout = new QHBoxLayout(header);
    headerLayout->setContentsMargins(6, 6, 6, 6);
    headerLayout->setSpacing(6);
    m_titleLabel = new QLabel(QStringLiteral("硬盘监控"), header);
    ks::ui::StylePrimarySectionTitle(m_titleLabel);
    headerLayout->addWidget(m_titleLabel);
    m_statusLabel = new QLabel(QStringLiteral("正在建立采样基线..."), header);
    m_statusLabel->setWordWrap(true);
    headerLayout->addWidget(m_statusLabel, 1);
    m_refreshButton = new QPushButton(QStringLiteral("刷新"), header);
    m_refreshButton->setToolTip(QStringLiteral("立即刷新进程磁盘 IO 计数器"));
    headerLayout->addWidget(m_refreshButton);
    ks::ui::NormalizeToolbarRow(headerLayout);
    m_rootLayout->addWidget(header);

    auto* resultTabs = new QTabWidget(this);
    resultTabs->setObjectName(QStringLiteral("disk_monitor_result_tabs"));
    m_rootLayout->addWidget(resultTabs, 1);
    auto* activityPage = new QWidget(resultTabs);
    activityPage->setObjectName(QStringLiteral("disk_monitor_activity_page"));
    auto* activityLayout = new QVBoxLayout(activityPage);
    activityLayout->setContentsMargins(0, 6, 0, 0);
    activityLayout->setSpacing(6);
    auto* filters = new QWidget(activityPage);
    ks::ui::StylePrimaryToolbar(filters);
    auto* filterLayout = new QGridLayout(filters);
    filterLayout->setContentsMargins(6, 6, 6, 6);
    filterLayout->setHorizontalSpacing(6);
    filterLayout->setVerticalSpacing(6);
    filterLayout->setColumnStretch(1, 1);
    m_filterEdit = new QLineEdit(filters);
    ks::ui::StyleSearchField(m_filterEdit);
    m_filterEdit->setPlaceholderText(QStringLiteral("过滤进程名、PID 或路径"));
    m_filterEdit->setClearButtonEnabled(true);
    filterLayout->addWidget(m_filterEdit, 0, 0, 1, 2);
    m_onlyActiveCheckBox = new QCheckBox(QStringLiteral("仅显示有磁盘 IO"), filters);
    // 逐页引导目标：只显示有磁盘读写的进程复选框。
    m_onlyActiveCheckBox->setProperty("ks_tour_target", QStringLiteral("ks_disk_monitor_only_active"));
    m_onlyActiveCheckBox->setToolTip(QStringLiteral("只显示当前采样周期读/写速率大于 0 的进程"));
    filterLayout->addWidget(m_onlyActiveCheckBox, 0, 2);
    auto* selectionActions = new QWidget(filters);
    auto* selectionLayout = new ks::ui::FlowLayout(selectionActions, 0, 6, 6);
    m_selectActiveButton = new QPushButton(QStringLiteral("勾选活跃进程"), selectionActions);
    m_selectActiveButton->setToolTip(QStringLiteral("勾选当前采样周期存在读写活动的进程"));
    selectionLayout->addWidget(m_selectActiveButton);
    m_clearSelectionButton = new QPushButton(QStringLiteral("清空勾选"), selectionActions);
    m_clearSelectionButton->setToolTip(QStringLiteral("清空下方磁盘活动表的 PID 过滤条件"));
    selectionLayout->addWidget(m_clearSelectionButton);
    ks::ui::NormalizeToolbarLayout(selectionLayout);
    filterLayout->addWidget(selectionActions, 1, 0);
    m_summaryLabel = new QLabel(QStringLiteral("读: 0 B/s    写: 0 B/s    勾选进程: 0"), filters);
    m_summaryLabel->setWordWrap(true);
    filterLayout->addWidget(m_summaryLabel, 1, 1, 1, 2);
    activityLayout->addWidget(filters);

    m_splitter = new QSplitter(Qt::Vertical, activityPage);
    m_splitter->setChildrenCollapsible(false);
    activityLayout->addWidget(m_splitter, 1);
    m_processTable = new ks::ui::VisibleTableWidget(this);
    // 逐页引导目标：按进程的磁盘读写表。
    m_processTable->setProperty("ks_tour_target", QStringLiteral("ks_disk_monitor_process_table"));
    // 磁盘采样的进程选择器不占用快照条；对比保留在下方活动证据表。
    ks::ui::SetTableActionBarMode(m_processTable, ks::ui::TableActionBarMode::None);
    configureTableWidget(m_processTable);
    m_processTable->setColumnCount(ProcessColumnCount);
    m_processTable->setHorizontalHeaderLabels({
        QStringLiteral("选择"),
        QStringLiteral("PID"),
        QStringLiteral("进程"),
        QStringLiteral("读字节/s"),
        QStringLiteral("写字节/s"),
        QStringLiteral("总字节/s"),
        QStringLiteral("响应时间"),
        QStringLiteral("读次数/s"),
        QStringLiteral("写次数/s"),
        QStringLiteral("路径")
        });
    m_processTable->horizontalHeader()->setSectionResizeMode(ProcessColumnChecked, QHeaderView::Fixed);
    m_processTable->horizontalHeader()->setSectionResizeMode(ProcessColumnPid, QHeaderView::Fixed);
    m_processTable->horizontalHeader()->setSectionResizeMode(ProcessColumnName, QHeaderView::Interactive);
    m_processTable->horizontalHeader()->setSectionResizeMode(ProcessColumnPath, QHeaderView::Stretch);
    m_processTable->setColumnWidth(ProcessColumnChecked, 54);
    m_processTable->setColumnWidth(ProcessColumnPid, 80);
    m_processTable->setColumnWidth(ProcessColumnName, 180);
    m_processTable->horizontalHeader()->moveSection(
        m_processTable->horizontalHeader()->visualIndex(ProcessColumnName),
        1);
    installProcessColumnMenu();
    ks::ui::ResultTableCapabilities processCapabilities;
    processCapabilities.actionBar = ks::ui::TableActionBarMode::None;
    ks::ui::ResultTableHost::ensure(m_processTable)->bindModel(m_processTable->model(),
        {{ProcessColumnChecked, QStringLiteral("selected")}, {ProcessColumnPid, QStringLiteral("pid")},
         {ProcessColumnName, QStringLiteral("process")}, {ProcessColumnReadRate, QStringLiteral("read_rate")},
         {ProcessColumnWriteRate, QStringLiteral("write_rate")}, {ProcessColumnTotalRate, QStringLiteral("total_rate")},
         {ProcessColumnResponse, QStringLiteral("response")}, {ProcessColumnReadOps, QStringLiteral("read_iops")},
         {ProcessColumnWriteOps, QStringLiteral("write_iops")}, {ProcessColumnPath, QStringLiteral("image_path")}}, processCapabilities);
    m_splitter->addWidget(createDiskMonitorSection(m_splitter, &m_processSectionTitle,
        QStringLiteral("磁盘活动的进程"), m_processTable));

    m_activityTable = new ks::ui::VisibleTableWidget(this);
    // 逐页引导目标：文件磁盘活动表。
    m_activityTable->setProperty("ks_tour_target", QStringLiteral("ks_disk_monitor_activity_table"));
    // 文件 I/O 现场变化值得留存对比，保留完整证据操作栏。
    ks::ui::SetTableActionBarMode(m_activityTable, ks::ui::TableActionBarMode::Full);
    configureTableWidget(m_activityTable, ActivityColumnPid);
    m_activityTable->setColumnCount(ActivityColumnCount);
    m_activityTable->setHorizontalHeaderLabels({
        QStringLiteral("PID"),
        QStringLiteral("进程"),
        QStringLiteral("文件"),
        QStringLiteral("读(字节/秒)"),
        QStringLiteral("写(字节/秒)"),
        QStringLiteral("总数(字节/秒)"),
        QStringLiteral("I/O 优先级"),
        QStringLiteral("响应时间(ms)")
        });
    m_activityTable->horizontalHeader()->setSectionResizeMode(ActivityColumnPid, QHeaderView::Fixed);
    m_activityTable->horizontalHeader()->setSectionResizeMode(ActivityColumnProcess, QHeaderView::Interactive);
    m_activityTable->horizontalHeader()->setSectionResizeMode(ActivityColumnFile, QHeaderView::Stretch);
    m_activityTable->horizontalHeader()->setSectionResizeMode(ActivityColumnIoPriority, QHeaderView::Interactive);
    m_activityTable->horizontalHeader()->setSectionResizeMode(ActivityColumnResponse, QHeaderView::Fixed);
    m_activityTable->setColumnWidth(ActivityColumnPid, 80);
    m_activityTable->setColumnWidth(ActivityColumnProcess, 180);
    m_activityTable->setColumnWidth(ActivityColumnIoPriority, 100);
    m_activityTable->setColumnWidth(ActivityColumnResponse, 110);
    m_activityTable->horizontalHeader()->moveSection(
        m_activityTable->horizontalHeader()->visualIndex(
            ActivityColumnProcess),
        0);
    ks::ui::ResultTableCapabilities activityCapabilities;
    activityCapabilities.actionBar = ks::ui::TableActionBarMode::Full;
    ks::ui::ResultTableHost::ensure(m_activityTable)->bindModel(m_activityTable->model(),
        {{ActivityColumnPid, QStringLiteral("pid")}, {ActivityColumnProcess, QStringLiteral("process")},
         {ActivityColumnFile, QStringLiteral("path")}, {ActivityColumnReadRate, QStringLiteral("read_rate")},
         {ActivityColumnWriteRate, QStringLiteral("write_rate")}, {ActivityColumnTotalRate, QStringLiteral("total_rate")},
         {ActivityColumnIoPriority, QStringLiteral("io_priority")}, {ActivityColumnResponse, QStringLiteral("response")}}, activityCapabilities);
    m_splitter->addWidget(createDiskMonitorSection(m_splitter, &m_activitySectionTitle,
        QStringLiteral("磁盘活动"), m_activityTable));
    m_splitter->setStretchFactor(0, 1);
    m_splitter->setStretchFactor(1, 2);
    resultTabs->addTab(activityPage, ks::i18n::sourceText(QStringLiteral("磁盘活动")));
    bindDiskMonitorTab(resultTabs, activityPage, QStringLiteral("磁盘活动"));

    initializeIoLogUi(resultTabs);
    auto* storagePage = new QWidget(resultTabs);
    storagePage->setObjectName(QStringLiteral("disk_monitor_queue_page"));
    auto* storageLayout = new QVBoxLayout(storagePage);
    storageLayout->setContentsMargins(0, 6, 0, 0);
    storageLayout->setSpacing(6);
    // The existing panel owns the single Compact copy/export bar. Sampling still
    // uses its shared backend on the same worker, independently of the visible tab.
    m_storagePanel = new DiskMonitorStoragePanel(storagePage);
    storageLayout->addWidget(m_storagePanel, 1);
    m_storageSummaryLabel = new QLabel(m_storagePanel->summaryText(), storagePage);
    m_storageSummaryLabel->setWordWrap(true);
    storageLayout->addWidget(m_storageSummaryLabel);
    resultTabs->addTab(storagePage, ks::i18n::sourceText(QStringLiteral("卷队列与性能")));
    bindDiskMonitorTab(resultTabs, storagePage, QStringLiteral("卷队列与性能"));
    ks::ui::StyleJoinedResultTabs(resultTabs, header);
    connect(resultTabs, &QTabWidget::currentChanged, this, [this](int) { refreshProcessPresentation(); refreshIoLog(); });
}

void DiskMonitorPage::initializeIoLogUi(QTabWidget* tabs)
{
    auto* page = new QWidget(tabs);
    page->setObjectName(QStringLiteral("disk_monitor_io_log_page"));
    auto* layout = new QVBoxLayout(page);
    layout->setContentsMargins(0, 6, 0, 0);
    layout->setSpacing(6);
    auto* toolbar = new QWidget(page);
    ks::ui::StylePrimaryToolbar(toolbar);
    auto* toolbarLayout = new QVBoxLayout(toolbar);
    toolbarLayout->setContentsMargins(6, 6, 6, 6);
    toolbarLayout->setSpacing(6);
    auto* controls = new QHBoxLayout;
    controls->setContentsMargins(0, 0, 0, 0);
    controls->setSpacing(6);
    m_recordIoLog = new QCheckBox(ks::i18n::sourceText(QStringLiteral("记录文件 I/O")), page);
    bindDiskMonitorText(m_recordIoLog, QStringLiteral("记录文件 I/O"));
    controls->addWidget(m_recordIoLog);
    auto* clear = new QPushButton(ks::i18n::sourceText(QStringLiteral("清空日志")), page);
    bindDiskMonitorText(clear, QStringLiteral("清空日志"));
    auto* filter = new QLineEdit(page);
    ks::ui::StyleSearchField(filter);
    filter->setPlaceholderText(ks::i18n::sourceText(QStringLiteral("过滤文件、记录 PID、阶段或 IRP")));
    ks::i18n::LanguageManager::instance().bindPlaceholder(filter, diskMonitorSourceKey(QStringLiteral("过滤文件、记录 PID、阶段或 IRP")), QStringLiteral("过滤文件、记录 PID、阶段或 IRP"));
    controls->addWidget(filter, 1);
    controls->addWidget(clear);
    ks::ui::NormalizeToolbarRow(controls);
    toolbarLayout->addLayout(controls);
    layout->addWidget(toolbar);
    m_ioLogTable = new ks::ui::TableActionTableView(page);
    auto* model = new FileIoLogModel(m_ioLogTable);
    m_ioLogModel = model;
    m_ioLogFilter = new QSortFilterProxyModel(m_ioLogTable);
    m_ioLogFilter->setSourceModel(model);
    m_ioLogFilter->setFilterKeyColumn(-1);
    m_ioLogFilter->setFilterCaseSensitivity(Qt::CaseInsensitive);
    m_ioLogTable->setModel(m_ioLogFilter);
    m_ioLogTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_ioLogTable->setSelectionMode(QAbstractItemView::ExtendedSelection);
    m_ioLogTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_ioLogTable->setAlternatingRowColors(true);
    m_ioLogTable->verticalHeader()->hide();
    m_ioLogTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    m_ioLogTable->setColumnWidth(0, 190);
    m_ioLogTable->setColumnWidth(3, 350);
    ks::ui::ApplyTablePresentation(m_ioLogTable);
    ks::ui::ResultTableCapabilities capabilities;
    capabilities.actionBar = ks::ui::TableActionBarMode::Full;
    capabilities.headerClickSorting = false; // Arrival order is evidence, even with reused IRPs.
    ks::ui::ResultTableHost::ensure(m_ioLogTable)->bindModel(m_ioLogFilter,
        {{0, QStringLiteral("time")}, {1, QStringLiteral("phase")}, {2, QStringLiteral("header_pid")},
         {3, QStringLiteral("path")}, {4, QStringLiteral("requested_bytes")}, {5, QStringLiteral("offset")},
         {6, QStringLiteral("irp")}, {7, QStringLiteral("duration")}, {8, QStringLiteral("ntstatus")}}, capabilities);
    auto* columnControls = new QHBoxLayout;
    columnControls->setContentsMargins(0, 0, 0, 0);
    disk_monitor_ui::InstallColumnPresets(columnControls, m_ioLogTable,
        {0, 1, 2, 3, 4}, {0, 1, 2, 5, 6, 7, 8},
        QStringLiteral("A：文件请求"), QStringLiteral("B：完成与关联"));
    columnControls->addStretch();
    ks::ui::NormalizeToolbarRow(columnControls);
    toolbarLayout->addLayout(columnControls);
    layout->addWidget(m_ioLogTable, 1);
    auto* scope = new QLabel(ks::i18n::sourceText(QStringLiteral("Kernel-File 请求日志；请求字节不代表落盘量，最多保留 10000 条。")), page);
    bindDiskMonitorText(scope, QStringLiteral("Kernel-File 请求日志；请求字节不代表落盘量，最多保留 10000 条。"));
    scope->setWordWrap(true);
    const QString scopeDetails = QStringLiteral("Kernel-File 文件请求日志；请求字节不代表实际落盘量。记录 PID 为事件头上下文，完成事件可能由系统线程记录。最多保留 10000 条，取消勾选暂停记录，卷队列采样继续。");
    ks::i18n::LanguageManager::instance().bindToolTip(scope, diskMonitorSourceKey(scopeDetails), scopeDetails);
    ks::i18n::LanguageManager::instance().bindToolTip(m_recordIoLog, diskMonitorSourceKey(scopeDetails), scopeDetails);
    layout->addWidget(scope);
    m_ioLogStatus = new QLabel(page);
    m_ioLogStatus->setWordWrap(true);
    layout->addWidget(m_ioLogStatus);
    tabs->addTab(page, ks::i18n::sourceText(QStringLiteral("文件 I/O 日志")));
    bindDiskMonitorTab(tabs, page, QStringLiteral("文件 I/O 日志"));
    connect(filter, &QLineEdit::textChanged, m_ioLogFilter, &QSortFilterProxyModel::setFilterFixedString);
    connect(m_recordIoLog, &QCheckBox::toggled, this, [this](bool capture) {
        m_samplingState->m_recordIoLog.store(capture);
        refreshIoLog();
    });
    connect(clear, &QPushButton::clicked, this, [this, model]() {
        if (ks::ui::IsTableUiCommitBlockedByContextMenu({m_ioLogTable})) return;
        {
            std::lock_guard<std::mutex> lock(m_samplingState->m_fileActivityMutex);
            m_samplingState->m_ioLogPending.clear();
            m_samplingState->m_ioLogOverwritten = 0;
        }
        model->clear();
        m_displayLogEvicted = 0;
        refreshIoLog();
    });
}

void DiskMonitorPage::refreshIoLog()
{
    if (m_ioLogTable == nullptr || !m_ioLogTable->isVisible()
        || ks::ui::IsTableUiCommitBlockedByContextMenu({m_ioLogTable})) return;
    std::deque<FileIoLogRecord> pending;
    std::uint64_t overwritten = 0;
    {
        std::lock_guard<std::mutex> lock(m_samplingState->m_fileActivityMutex);
        pending.swap(m_samplingState->m_ioLogPending);
        overwritten = m_samplingState->m_ioLogOverwritten;
    }
    std::vector<FileIoLogModel::Row> rows;
    rows.reserve(pending.size());
    constexpr std::uint64_t unixEpoch100ns = 116444736000000000ULL;
    for (const auto& event : pending)
    {
        const QString time = event.time100ns >= unixEpoch100ns
            ? QDateTime::fromMSecsSinceEpoch(static_cast<qint64>((event.time100ns - unixEpoch100ns) / 10000)).toString(QStringLiteral("yyyy-MM-dd HH:mm:ss.zzz"))
            : QStringLiteral("N/A");
        const QString phase = !event.operationKnown ? QStringLiteral("Operation/End") : event.write ? (event.completed ? QStringLiteral("Write/End") : QStringLiteral("Write/Start"))
            : (event.completed ? QStringLiteral("Read/End") : QStringLiteral("Read/Start"));
        rows.push_back({time, phase, QString::number(event.headerPid), event.path.isEmpty() ? QStringLiteral("N/A") : event.path,
            event.requestedBytesAvailable ? QString::number(event.requestedBytes) : QStringLiteral("N/A"), event.offsetAvailable ? QString::number(event.offset) : QStringLiteral("N/A"),
            event.irp != 0 ? QStringLiteral("0x%1").arg(event.irp, 0, 16) : QStringLiteral("N/A"),
            event.durationAvailable ? QString::number(event.durationMs, 'f', 3) : QStringLiteral("N/A"),
            event.statusAvailable ? QStringLiteral("0x%1").arg(event.status, 8, 16, QLatin1Char('0')) : QStringLiteral("N/A")});
    }
    const bool followTail = m_ioLogTable->verticalScrollBar()->value() == m_ioLogTable->verticalScrollBar()->maximum();
    auto* model = static_cast<FileIoLogModel*>(m_ioLogModel);
    m_displayLogEvicted += model->append(std::move(rows));
    if (followTail) m_ioLogTable->scrollToBottom();
    const QString capture = m_samplingState->m_recordIoLog.load()
        ? ks::i18n::sourceText(QStringLiteral("记录中")) : ks::i18n::sourceText(QStringLiteral("已暂停记录"));
    const QString etw = m_samplingState->m_fileActivityEtwRunning.load()
        ? ks::i18n::sourceText(QStringLiteral("ETW 运行中"))
        : ks::i18n::sourceText(QStringLiteral("ETW 不可用（错误 %1），请以管理员权限重新启动 KSword")).arg(m_samplingState->m_fileActivityEtwLastStatus.load());
    m_ioLogStatus->setText(ks::i18n::sourceText(QStringLiteral("%1；%2；保留 %3 条；显示淘汰 %4 条；缓冲覆盖 %5 条；ETW 丢失事件 %6 / 缓冲 %7"))
        .arg(capture, etw).arg(model->rowCount()).arg(m_displayLogEvicted).arg(overwritten)
        .arg(m_samplingState->m_etwEventsLost.load()).arg(m_samplingState->m_etwBuffersLost.load()));
}

void DiskMonitorPage::startInitialSampling()
{
    if (m_initialSamplingStarted)
    {
        return;
    }

    m_initialSamplingStarted = true;
    if (!ks::ui::isCurrentProcessElevated())
    {
        (void)ks::ui::requestAdministratorRestartForFeature(
            this,
            QStringLiteral("文件级磁盘活动监控"));
    }
    startFileActivityEtw();
    refreshNow();

    if (m_refreshTimer != nullptr)
    {
        m_refreshTimer->start();
    }
}

void DiskMonitorPage::initializeConnections()
{
    if (m_refreshButton != nullptr)
    {
        connect(m_refreshButton, &QPushButton::clicked, this, [this]()
        {
            refreshNow();
        });
    }

    m_filterTimer = new QTimer(this);
    m_filterTimer->setSingleShot(true);
    m_filterTimer->setInterval(80);
    connect(m_filterTimer, &QTimer::timeout, this, &DiskMonitorPage::applyPresentationFilters);
    if (m_filterEdit != nullptr)
        connect(m_filterEdit, &QLineEdit::textChanged, this, [this]() { m_filterTimer->start(); });
    if (m_onlyActiveCheckBox != nullptr)
        connect(m_onlyActiveCheckBox, &QCheckBox::toggled, this, &DiskMonitorPage::applyPresentationFilters);

    if (m_clearSelectionButton != nullptr)
    {
        connect(m_clearSelectionButton, &QPushButton::clicked, this, [this]()
        {
            m_selectedPidSet.clear();
            refreshCheckStates();
            applyPresentationFilters();
            updateSummaryLabels(m_lastSampleList);
        });
    }

    if (m_selectActiveButton != nullptr)
    {
        connect(m_selectActiveButton, &QPushButton::clicked, this, [this]()
        {
            for (const ProcessDiskSample& sample : m_lastSampleList)
            {
                if (sample.totalBytesPerSec > kActiveBytesPerSecondThreshold)
                {
                    m_selectedPidSet.insert(sample.pid);
                }
            }
            refreshCheckStates();
            applyPresentationFilters();
            updateSummaryLabels(m_lastSampleList);
        });
    }

    if (m_processTable != nullptr)
    {
        connect(m_processTable, &QTableWidget::itemChanged, this, [this](QTableWidgetItem* itemPointer)
        {
            if (itemPointer == nullptr || m_updatingProcessTable)
            {
                return;
            }
            if (itemPointer->column() != ProcessColumnChecked)
            {
                return;
            }
            syncSelectionFromTable();
            applyPresentationFilters();
            updateSummaryLabels(m_lastSampleList);
        });
    }

}

void DiskMonitorPage::configureTableWidget(QTableWidget* tableWidget, const int processIdColumn) const
{
    if (tableWidget == nullptr)
    {
        return;
    }

    // 表格统一按监控面板风格配置，避免用户误编辑采样结果。
    ks::ui::SetTableRowFilterBusinessOwnership(tableWidget,
        ks::ui::TableRowFilterBusinessOwnership::ExclusiveSharedIdentity);
    tableWidget->setAlternatingRowColors(true);
    tableWidget->setSelectionBehavior(QAbstractItemView::SelectRows);
    tableWidget->setSelectionMode(QAbstractItemView::SingleSelection);
    tableWidget->setEditTriggers(QAbstractItemView::NoEditTriggers);
    tableWidget->setSortingEnabled(true);
    // 表格本体与 viewport 都保持透明，避免硬盘监控页两张表盖住 Dock 背景图。
    tableWidget->setAutoFillBackground(false);
    tableWidget->setAttribute(Qt::WA_StyledBackground, true);
    if (tableWidget->viewport() != nullptr)
    {
        tableWidget->viewport()->setAutoFillBackground(false);
        tableWidget->viewport()->setAttribute(Qt::WA_StyledBackground, true);
    }
    tableWidget->verticalHeader()->setVisible(false);
    tableWidget->verticalHeader()->setDefaultSectionSize(24);
    tableWidget->horizontalHeader()->setStretchLastSection(false);
    ks::ui::ApplyTablePresentation(tableWidget);
    installDiskMonitorTableCopyMenu(tableWidget, processIdColumn);
}

void DiskMonitorPage::installProcessColumnMenu()
{
    if (m_processTable == nullptr ||
        m_processTable->horizontalHeader() == nullptr)
    {
        return;
    }

    // 默认展示全部字段；表头右键仍允许用户临时隐藏不需要的单列。
    QHeaderView* headerView = m_processTable->horizontalHeader();
    headerView->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(
        headerView,
        &QHeaderView::customContextMenuRequested,
        m_processTable,
        [this, headerView](const QPoint& localPosition)
        {
            QMenu menu(m_processTable);
            menu.setStyleSheet(KswordTheme::ContextMenuStyle());
            for (int columnIndex = 0;
                 columnIndex < m_processTable->columnCount();
                 ++columnIndex)
            {
                const QTableWidgetItem* headerItem =
                    m_processTable->horizontalHeaderItem(columnIndex);
                QAction* columnAction = menu.addAction(
                    headerItem != nullptr
                        ? headerItem->text()
                        : QStringLiteral("Column %1").arg(columnIndex));
                columnAction->setCheckable(true);
                columnAction->setChecked(
                    !m_processTable->isColumnHidden(columnIndex));
                columnAction->setData(columnIndex);
            }

            QAction* selectedAction = menu.exec(
                headerView->viewport()->mapToGlobal(localPosition));
            if (selectedAction == nullptr)
            {
                return;
            }

            int visibleColumnCount = 0;
            for (int columnIndex = 0;
                 columnIndex < m_processTable->columnCount();
                 ++columnIndex)
            {
                if (!m_processTable->isColumnHidden(columnIndex))
                {
                    ++visibleColumnCount;
                }
            }
            const int selectedColumn = selectedAction->data().toInt();
            const bool shouldShow = selectedAction->isChecked();
            if (!shouldShow && visibleColumnCount <= 1)
            {
                return;
            }

            m_processTable->setColumnHidden(selectedColumn, !shouldShow);
        });
}

void DiskMonitorPage::refreshNow()
{
    refreshIoLog();
    if (m_samplingState->m_processSamplingStopRequested.load(std::memory_order_acquire)) return;
    if (m_samplingState->m_processSamplingInProgress.exchange(true)) return;
    if (m_processSamplingThread != nullptr && m_processSamplingThread->joinable()) m_processSamplingThread->join();
    m_processSamplingThread.reset();
    if (m_refreshButton != nullptr) m_refreshButton->setEnabled(false);
    const auto storageBackend = m_storagePanel != nullptr ? m_storagePanel->samplingBackend() : nullptr;
    const auto state = m_samplingState;
    const auto dispatcher = m_dispatcher;
    const QPointer<DiskMonitorPage> guard(this);
    m_processSamplingThread = std::make_unique<std::thread>([state, storageBackend, dispatcher, guard]()
    {
        // Physical sampling and ETW retention advance independently of GUI/menu work.
        struct Finished
        {
            std::shared_ptr<SamplingState> state;
            ~Finished() { state->m_processSamplingInProgress.store(false); }
        } finished {state};
        try
        {
        std::vector<ProcessDiskSample> samples = collectProcessDiskSamples(*state);
        if (state->m_processSamplingStopRequested.load(std::memory_order_acquire)) return;
        std::sort(samples.begin(), samples.end(), [](const ProcessDiskSample& left, const ProcessDiskSample& right) {
            if (!qFuzzyCompare(left.totalBytesPerSec + 1.0, right.totalBytesPerSec + 1.0))
                return left.totalBytesPerSec > right.totalBytesPerSec;
            return left.pid < right.pid;
        });
        auto files = consumeFileActivitySamples(*state, samples);
        DiskMonitorStorageBatch storage = storageBackend != nullptr
            ? storageBackend->collectSamples(&state->m_processSamplingStopRequested) : DiskMonitorStorageBatch{};
        if (state->m_processSamplingStopRequested.load(std::memory_order_acquire)) return;
        dispatcher->post([guard, samples = std::move(samples), files = std::move(files), storage = std::move(storage)]() mutable {
            if (guard == nullptr) return;
            if (guard->m_refreshButton != nullptr) guard->m_refreshButton->setEnabled(true);
            guard->applyProcessDiskSamples(std::move(samples), std::move(files), std::move(storage));
        });
        }
        catch (...)
        {
            dispatcher->post([guard]() {
                if (guard == nullptr) return;
                if (guard->m_refreshButton != nullptr) guard->m_refreshButton->setEnabled(true);
                if (guard->m_statusLabel != nullptr) guard->m_statusLabel->setText(ks::i18n::contextText(
                    QStringLiteral("hardware.disk_monitor.sampling_failed"),
                    QStringLiteral("状态：磁盘采样失败，请刷新重试。")));
            });
        }
    });
}

void DiskMonitorPage::applyProcessDiskSamples(
    std::vector<ProcessDiskSample> sampleList,
    std::vector<FileActivitySample> fileSamples,
    DiskMonitorStorageBatch storageSampleBatch)
{
    const QList<QTableView*> diskActivityTables = {
        m_processTable,
        m_activityTable
    };
    if (ks::ui::IsTableUiCommitBlockedByContextMenu(diskActivityTables))
    {
        // 仅延期完整纯值采样包；ETW 聚合与保留期继续在采样 worker 推进。
        const QPointer<DiskMonitorPage> safeThis(this);
        ks::ui::DeferTableUiCommitIfContextMenuOpen(
            this,
            QStringLiteral("disk-monitor-process-snapshot-apply"),
            diskActivityTables,
            [safeThis,
                sampleList = std::move(sampleList),
                fileSamples = std::move(fileSamples),
                storageSampleBatch = std::move(storageSampleBatch)]() mutable
            {
                if (!safeThis.isNull())
                {
                    safeThis->applyProcessDiskSamples(
                        std::move(sampleList),
                        std::move(fileSamples),
                        std::move(storageSampleBatch));
                }
            });
        return;
    }

    pruneStaleSelection(sampleList);
    m_lastSampleList = std::move(sampleList);
    m_lastFileActivityList = std::move(fileSamples);
    pruneProcessIcons();

    // 保持 ETW 消费和速率基线连续，只把不可见表格的 item/排序工作延后。
    m_processPresentationDirty = true;
    refreshProcessPresentation();
    if (m_storagePanel != nullptr)
    {
        m_storagePanel->applySamples(std::move(storageSampleBatch));
    }
    updateSummaryLabels(m_lastSampleList);

    if (m_statusLabel != nullptr)
    {
        const std::uint32_t etwStatus = m_samplingState->m_fileActivityEtwLastStatus.load();
        const QString etwStateText = m_samplingState->m_fileActivityEtwRunning.load()
            ? QStringLiteral("ETW文件级")
            : QStringLiteral("文件级ETW未运行");
        const QString statusSuffix = (!m_samplingState->m_fileActivityEtwRunning.load() && etwStatus != ERROR_SUCCESS)
            ? QStringLiteral("(错误:%1)").arg(etwStatus)
            : QString();
        m_statusLabel->setText(
            QStringLiteral("最近刷新：%1，进程数：%2，活动来源：%3%4")
            .arg(QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss")))
            .arg(static_cast<int>(m_lastSampleList.size()))
            .arg(etwStateText)
            .arg(statusSuffix));
    }
}

void DiskMonitorPage::refreshProcessPresentation()
{
    if (!m_processPresentationDirty || !isVisible() || (m_splitter != nullptr && !m_splitter->isVisible()))
    {
        return;
    }

    // 隐藏再显示同样尊重右键菜单/Ctrl 选择屏障，延后任务只读取届时的最新缓存。
    const QPointer<DiskMonitorPage> safeThis(this);
    const QList<QTableView*> tables { m_processTable, m_activityTable };
    if (ks::ui::DeferTableUiCommitIfContextMenuOpen(
        this, QStringLiteral("disk-monitor-process-presentation"), tables,
        [safeThis]()
        {
            if (safeThis)
            {
                safeThis->refreshProcessPresentation();
            }
        }))
    {
        return;
    }

    updateProcessTable(m_lastSampleList);
    updateActivityTable();
    m_processPresentationDirty = false;
}

std::vector<DiskMonitorPage::ProcessDiskSample> DiskMonitorPage::collectProcessDiskSamples(SamplingState& state)
{
    std::vector<ProcessDiskSample> sampleList;
    const std::uint64_t currentTickMs = steadyTickMs();

    UniqueHandle snapshotHandle(::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snapshotHandle.valid())
    {
        return sampleList;
    }

    PROCESSENTRY32W processEntry{};
    processEntry.dwSize = sizeof(processEntry);
    if (::Process32FirstW(snapshotHandle.get(), &processEntry) == FALSE)
    {
        return sampleList;
    }

    std::unordered_set<std::uint32_t> observedPidSet;
    do
    {
        ProcessDiskSample sample;
        sample.pid = static_cast<std::uint32_t>(processEntry.th32ProcessID);
        sample.threadCount = static_cast<std::uint32_t>(processEntry.cntThreads);
        sample.processName = QString::fromWCharArray(processEntry.szExeFile).trimmed();
        if (sample.processName.isEmpty())
        {
            sample.processName = QStringLiteral("<PID %1>").arg(sample.pid);
        }

        observedPidSet.insert(sample.pid);

        // System Idle Process / System 可能无法常规打开；失败时仍保留行，便于用户确认 PID 存在。
        UniqueHandle processHandle(::OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION,
            FALSE,
            static_cast<DWORD>(sample.pid)));
        if (processHandle.valid())
        {
            sample.processImagePath = queryProcessPath(processHandle.get());
            sample.ioPriorityText = queryProcessIoPriorityText(processHandle.get());
            const std::uint64_t createTime100ns = queryProcessCreateTime(processHandle.get());
            sample.identityCreateTime100ns = createTime100ns;

            IO_COUNTERS ioCounters{};
            if (::GetProcessIoCounters(processHandle.get(), &ioCounters) != FALSE)
            {
                sample.rawReadBytes = static_cast<std::uint64_t>(ioCounters.ReadTransferCount);
                sample.rawWriteBytes = static_cast<std::uint64_t>(ioCounters.WriteTransferCount);
                sample.rawOtherBytes = static_cast<std::uint64_t>(ioCounters.OtherTransferCount);
                sample.rawReadOps = static_cast<std::uint64_t>(ioCounters.ReadOperationCount);
                sample.rawWriteOps = static_cast<std::uint64_t>(ioCounters.WriteOperationCount);
                sample.rawOtherOps = static_cast<std::uint64_t>(ioCounters.OtherOperationCount);
                sample.countersReady = true;

                const auto baselineIt = state.m_baselineByPid.find(sample.pid);
                if (baselineIt != state.m_baselineByPid.end()
                    && isSameProcessIdentity(createTime100ns, baselineIt->second.identityCreateTime100ns)
                    && currentTickMs > baselineIt->second.sampleTickMs)
                {
                    const double deltaSeconds =
                        static_cast<double>(currentTickMs - baselineIt->second.sampleTickMs) / 1000.0;
                    if (deltaSeconds > 0.0)
                    {
                        const std::uint64_t deltaReadBytes =
                            deltaOrZero(sample.rawReadBytes, baselineIt->second.rawReadBytes);
                        const std::uint64_t deltaWriteBytes =
                            deltaOrZero(sample.rawWriteBytes, baselineIt->second.rawWriteBytes);
                        const std::uint64_t deltaOtherBytes =
                            deltaOrZero(sample.rawOtherBytes, baselineIt->second.rawOtherBytes);
                        const std::uint64_t deltaReadOps =
                            deltaOrZero(sample.rawReadOps, baselineIt->second.rawReadOps);
                        const std::uint64_t deltaWriteOps =
                            deltaOrZero(sample.rawWriteOps, baselineIt->second.rawWriteOps);
                        const std::uint64_t deltaOtherOps =
                            deltaOrZero(sample.rawOtherOps, baselineIt->second.rawOtherOps);

                        sample.readBytesPerSec = static_cast<double>(deltaReadBytes) / deltaSeconds;
                        sample.writeBytesPerSec = static_cast<double>(deltaWriteBytes) / deltaSeconds;
                        sample.otherBytesPerSec = static_cast<double>(deltaOtherBytes) / deltaSeconds;
                        sample.totalBytesPerSec = sample.readBytesPerSec + sample.writeBytesPerSec;
                        sample.readOpsPerSec = static_cast<double>(deltaReadOps) / deltaSeconds;
                        sample.writeOpsPerSec = static_cast<double>(deltaWriteOps) / deltaSeconds;

                        const std::uint64_t transferOps = deltaReadOps + deltaWriteOps;
                        const std::uint64_t transferBytes = deltaReadBytes + deltaWriteBytes;
                        if (transferOps > 0)
                        {
                            // 说明：用户态 IO_COUNTERS 没有真实完成耗时字段。
                            // 这里用 1 秒窗口内活跃请求的平均间隔作为轻量估算，只用于排序和趋势提示。
                            sample.responseTimeMs = (deltaSeconds * 1000.0) / static_cast<double>(transferOps);
                            if (transferBytes == 0 && deltaOtherOps > 0)
                            {
                                sample.responseTimeMs =
                                    (deltaSeconds * 1000.0) / static_cast<double>(deltaOtherOps);
                            }
                        }
                        else if (deltaOtherOps > 0)
                        {
                            sample.responseTimeMs =
                                (deltaSeconds * 1000.0) / static_cast<double>(deltaOtherOps);
                        }
                        sample.rateReady = true;
                    }
                }

                ProcessDiskBaseline baseline;
                baseline.identityCreateTime100ns = createTime100ns;
                baseline.sampleTickMs = currentTickMs;
                baseline.rawReadBytes = sample.rawReadBytes;
                baseline.rawWriteBytes = sample.rawWriteBytes;
                baseline.rawOtherBytes = sample.rawOtherBytes;
                baseline.rawReadOps = sample.rawReadOps;
                baseline.rawWriteOps = sample.rawWriteOps;
                baseline.rawOtherOps = sample.rawOtherOps;
                state.m_baselineByPid[sample.pid] = baseline;
            }
        }

        sampleList.push_back(std::move(sample));
    } while (::Process32NextW(snapshotHandle.get(), &processEntry) != FALSE);

    // 移除已经退出进程的历史基线，避免 PID 复用时旧样本长期残留。
    for (auto baselineIt = state.m_baselineByPid.begin(); baselineIt != state.m_baselineByPid.end();)
    {
        if (observedPidSet.find(baselineIt->first) == observedPidSet.end())
        {
            baselineIt = state.m_baselineByPid.erase(baselineIt);
        }
        else
        {
            ++baselineIt;
        }
    }

    return sampleList;
}

std::vector<DiskMonitorPage::FileActivitySample> DiskMonitorPage::consumeFileActivitySamples(
    SamplingState& state, const std::vector<ProcessDiskSample>& sampleList)
{
    const std::uint64_t nowMs = steadyTickMs();
    double deltaSeconds = 1.0;
    if (state.m_lastFileActivityDrainMs != 0 && nowMs > state.m_lastFileActivityDrainMs)
    {
        deltaSeconds = std::max(0.001, static_cast<double>(nowMs - state.m_lastFileActivityDrainMs) / 1000.0);
    }
    state.m_lastFileActivityDrainMs = nowMs;

    std::unordered_map<std::uint32_t, QString> processNameByPid;
    std::unordered_map<std::uint32_t, QString> processPathByPid;
    std::unordered_map<std::uint32_t, QString> processIoPriorityByPid;
    processNameByPid.reserve(sampleList.size());
    processPathByPid.reserve(sampleList.size());
    processIoPriorityByPid.reserve(sampleList.size());
    if (state.m_recentProcessNameByPid.size() > 4096U)
    {
        state.m_recentProcessNameByPid.clear();
        state.m_recentProcessPathByPid.clear();
    }
    for (const ProcessDiskSample& sample : sampleList)
    {
        processNameByPid[sample.pid] = sample.processName;
        processPathByPid[sample.pid] = sample.processImagePath;
        state.m_recentProcessNameByPid[sample.pid] = sample.processName;
        if (!sample.processImagePath.isEmpty())
        {
            state.m_recentProcessPathByPid[sample.pid] =
                sample.processImagePath;
        }
        if (!sample.ioPriorityText.isEmpty())
        {
            processIoPriorityByPid[sample.pid] = sample.ioPriorityText;
        }
    }

    const bool fileActivityEtwRunning = state.m_fileActivityEtwRunning.load();
    QHash<QString, FileActivityAccumulator> activitySnapshot;
    {
        std::lock_guard<std::mutex> lock(state.m_fileActivityMutex);
        activitySnapshot.swap(state.m_fileActivityByKey);
        if (!fileActivityEtwRunning)
        {
            // ETW 会话退出后清理跨窗口状态，避免下次启动时把旧 IRP/路径误关联到新事件。
            state.m_pendingFileIoByIrp.clear();
            state.m_filePathByObject.clear();
            activitySnapshot.clear();
        }
        else if (state.m_pendingFileIoByIrp.size() > 32768)
        {
            // 长时间未完成的 IRP 多半已经丢失完成事件，定期裁剪保护 UI 进程内存占用。
            state.m_pendingFileIoByIrp.clear();
        }
    }

    std::vector<FileActivitySample> resultList;
    resultList.reserve(static_cast<std::size_t>(activitySnapshot.size()));
    for (auto activityIt = activitySnapshot.constBegin(); activityIt != activitySnapshot.constEnd(); ++activityIt)
    {
        const FileActivityAccumulator& accumulator = activityIt.value();
        if (accumulator.filePath.trimmed().isEmpty())
        {
            continue;
        }

        FileActivitySample sample;
        sample.pid = accumulator.pid;
        const auto processNameIt = processNameByPid.find(sample.pid);
        if (processNameIt != processNameByPid.end())
        {
            sample.processName = processNameIt->second;
        }
        else
        {
            const auto recentNameIt =
                state.m_recentProcessNameByPid.find(sample.pid);
            sample.processName =
                recentNameIt != state.m_recentProcessNameByPid.end()
                ? recentNameIt->second
                : QStringLiteral("<PID %1>").arg(sample.pid);
        }
        const auto processPathIt = processPathByPid.find(sample.pid);
        if (processPathIt != processPathByPid.end())
        {
            sample.processImagePath = processPathIt->second;
        }
        else
        {
            const auto recentPathIt =
                state.m_recentProcessPathByPid.find(sample.pid);
            if (recentPathIt != state.m_recentProcessPathByPid.end())
            {
                sample.processImagePath = recentPathIt->second;
            }
        }
        sample.filePath = accumulator.filePath;
        sample.readBytesPerSec = static_cast<double>(accumulator.readBytes) / deltaSeconds;
        sample.writeBytesPerSec = static_cast<double>(accumulator.writeBytes) / deltaSeconds;
        sample.ioPriorityText = !accumulator.ioPriorityText.isEmpty()
            ? accumulator.ioPriorityText
            : QStringLiteral("未知");
        if (sample.ioPriorityText == QStringLiteral("未知"))
        {
            const auto priorityIt = processIoPriorityByPid.find(sample.pid);
            if (priorityIt != processIoPriorityByPid.end() && !priorityIt->second.isEmpty())
            {
                sample.ioPriorityText = priorityIt->second;
            }
        }
        sample.eventCount = accumulator.eventCount;
        if (accumulator.responseCount > 0)
        {
            sample.responseTimeMs =
                accumulator.responseMsTotal / static_cast<double>(accumulator.responseCount);
            sample.responseAvailable = true;
        }
        resultList.push_back(std::move(sample));
    }

    if (!fileActivityEtwRunning)
    {
        state.m_fileActivityStateByKey.clear();
        return {};
    }

    // 每轮先把仍在保留期内但本秒无新事件的行速率归零；随后仅覆盖本轮活跃键。
    // 这样长时间读写持续更新同一行，活动暂停时也不会把上一秒速率伪装成当前速率。
    for (auto stateIt = state.m_fileActivityStateByKey.begin();
        stateIt != state.m_fileActivityStateByKey.end();
        ++stateIt)
    {
        FileActivitySample& sample = stateIt.value().sample;
        sample.readBytesPerSec = 0.0;
        sample.writeBytesPerSec = 0.0;
        sample.responseTimeMs = 0.0;
        sample.responseAvailable = false;
        sample.eventCount = 0;
    }

    for (const FileActivitySample& sample : resultList)
    {
        if (sample.eventCount == 0U && !sample.responseAvailable)
        {
            continue;
        }

        const QString keyText = fileActivityIdentityKey(sample.pid, sample.filePath);
        FileActivityStateEntry& stateEntry = state.m_fileActivityStateByKey[keyText];
        stateEntry.lastActivityMs = nowMs;
        stateEntry.sample = sample;
    }

    std::unordered_set<std::uint32_t> alivePidSet;
    alivePidSet.reserve(sampleList.size());
    for (const ProcessDiskSample& processSample : sampleList)
    {
        alivePidSet.insert(processSample.pid);
    }
    for (auto stateIt = state.m_fileActivityStateByKey.begin();
        stateIt != state.m_fileActivityStateByKey.end();)
    {
        const FileActivityStateEntry& stateEntry = stateIt.value();
        const bool expired = nowMs >= stateEntry.lastActivityMs
            && (nowMs - stateEntry.lastActivityMs) > kFileActivityRetentionMs;
        const bool processExited = !alivePidSet.empty()
            && alivePidSet.find(stateEntry.sample.pid) == alivePidSet.end();
        if (expired || processExited)
        {
            stateIt = state.m_fileActivityStateByKey.erase(stateIt);
        }
        else
        {
            ++stateIt;
        }
    }

    if (state.m_fileActivityStateByKey.size() > 2048)
    {
        std::vector<std::pair<QString, std::uint64_t>> stateAgeList;
        stateAgeList.reserve(static_cast<std::size_t>(state.m_fileActivityStateByKey.size()));
        for (auto stateIt = state.m_fileActivityStateByKey.constBegin();
            stateIt != state.m_fileActivityStateByKey.constEnd();
            ++stateIt)
        {
            stateAgeList.emplace_back(stateIt.key(), stateIt.value().lastActivityMs);
        }
        std::sort(
            stateAgeList.begin(),
            stateAgeList.end(),
            [](const auto& left, const auto& right)
            {
                return left.second < right.second;
            });
        const std::size_t removeCount = stateAgeList.size() - 2048U;
        for (std::size_t index = 0; index < removeCount; ++index)
        {
            state.m_fileActivityStateByKey.remove(stateAgeList[index].first);
        }
    }

    resultList.clear();
    resultList.reserve(static_cast<std::size_t>(state.m_fileActivityStateByKey.size()));
    for (auto stateIt = state.m_fileActivityStateByKey.constBegin();
        stateIt != state.m_fileActivityStateByKey.constEnd();
        ++stateIt)
    {
        resultList.push_back(stateIt.value().sample);
    }
    std::sort(
        resultList.begin(),
        resultList.end(),
        [](const FileActivitySample& left, const FileActivitySample& right)
        {
            const double leftTotal = left.readBytesPerSec + left.writeBytesPerSec;
            const double rightTotal = right.readBytesPerSec + right.writeBytesPerSec;
            if (!qFuzzyCompare(leftTotal + 1.0, rightTotal + 1.0))
            {
                return leftTotal > rightTotal;
            }
            if (left.pid != right.pid)
            {
                return left.pid < right.pid;
            }
            return left.filePath < right.filePath;
        });
    return resultList;
}

void DiskMonitorPage::pruneStaleSelection(const std::vector<ProcessDiskSample>& sampleList)
{
    std::unordered_set<std::uint32_t> alivePidSet;
    QHash<quint32,quint64> previous;
    for (const auto& sample : m_lastSampleList) previous.insert(sample.pid,sample.identityCreateTime100ns);
    for (const auto& sample : sampleList)
    {
        const auto old = previous.value(sample.pid,0);
        if (old != 0 && sample.identityCreateTime100ns != 0 && old != sample.identityCreateTime100ns)
            m_selectedPidSet.erase(sample.pid);
        alivePidSet.insert(sample.pid);
    }

    for (auto selectedIt = m_selectedPidSet.begin(); selectedIt != m_selectedPidSet.end();)
    {
        if (alivePidSet.find(*selectedIt) == alivePidSet.end())
        {
            selectedIt = m_selectedPidSet.erase(selectedIt);
        }
        else
        {
            ++selectedIt;
        }
    }
}

void DiskMonitorPage::updateProcessTable(const std::vector<ProcessDiskSample>& sampleList)
{
    if (m_processTable == nullptr) return;
    const auto same = [](const ProcessDiskSample& a,const ProcessDiskSample& b) {
        return a.pid==b.pid && a.identityCreateTime100ns==b.identityCreateTime100ns
            && a.processName==b.processName && a.processImagePath==b.processImagePath
            && a.readBytesPerSec==b.readBytesPerSec && a.writeBytesPerSec==b.writeBytesPerSec
            && a.totalBytesPerSec==b.totalBytesPerSec && a.responseTimeMs==b.responseTimeMs
            && a.readOpsPerSec==b.readOpsPerSec && a.writeOpsPerSec==b.writeOpsPerSec;
    };
    if (m_processRowsPresented && sampleList.size()==m_presentedProcessSamples.size()
        && std::equal(sampleList.begin(),sampleList.end(),m_presentedProcessSamples.begin(),same)) return;
    QVector<DiskMonitorRow> rows;
    rows.reserve(static_cast<qsizetype>(sampleList.size()));
    for (const auto& sample : sampleList)
    {
        DiskMonitorRow row;
        row.identity = QString::number(sample.pid) + QLatin1Char(':') + QString::number(sample.identityCreateTime100ns);
        if (sample.identityCreateTime100ns == 0)
            row.identity += QLatin1Char(':') + sample.processName + QLatin1Char(':') + sample.processImagePath.toLower();
        row.pid = sample.pid; row.search = processSearchText(sample);
        row.active = sample.totalBytesPerSec > kActiveBytesPerSecondThreshold;
        row.iconColumn = ProcessColumnName; row.imagePath = sample.processImagePath;
        row.checkable = true; row.checked = m_selectedPidSet.count(sample.pid) != 0;
        row.cells = {{QString(),static_cast<qulonglong>(sample.pid)}, {QString::number(sample.pid),double(sample.pid)},
            {sample.processName,{}}, {formatBytesPerSecond(sample.readBytesPerSec),sample.readBytesPerSec},
            {formatBytesPerSecond(sample.writeBytesPerSec),sample.writeBytesPerSec},
            {formatBytesPerSecond(sample.totalBytesPerSec),sample.totalBytesPerSec},
            {formatMilliseconds(sample.responseTimeMs),sample.responseTimeMs},
            {formatOpsPerSecond(sample.readOpsPerSec),sample.readOpsPerSec},
            {formatOpsPerSecond(sample.writeOpsPerSec),sample.writeOpsPerSec},
            {sample.processImagePath.isEmpty() ? QStringLiteral("<权限不足或系统进程>") : sample.processImagePath,{}}};
        rows.push_back(std::move(row));
    }
    m_updatingProcessTable = true;
    syncDiskMonitorRows(m_processTable,rows,[this](const QString& path) { return processIconForPath(path); });
    m_updatingProcessTable = false;
    m_presentedProcessSamples = sampleList; m_processRowsPresented = true;
}

void DiskMonitorPage::updateActivityTable()
{
    if (m_activityTable == nullptr) return;
    const auto same = [](const FileActivitySample& a,const FileActivitySample& b) {
        return a.pid==b.pid && a.processName==b.processName && a.processImagePath==b.processImagePath
            && a.filePath==b.filePath && a.readBytesPerSec==b.readBytesPerSec
            && a.writeBytesPerSec==b.writeBytesPerSec && a.ioPriorityText==b.ioPriorityText
            && a.responseTimeMs==b.responseTimeMs && a.responseAvailable==b.responseAvailable;
    };
    if (m_activityRowsPresented && m_lastFileActivityList.size()==m_presentedActivitySamples.size()
        && std::equal(m_lastFileActivityList.begin(),m_lastFileActivityList.end(),m_presentedActivitySamples.begin(),same))
    { applyPresentationFilters(); pruneProcessIcons(); return; }
    QVector<DiskMonitorRow> rows;
    rows.reserve(static_cast<qsizetype>(m_lastFileActivityList.size())+1);
    for (const auto& sample : m_lastFileActivityList)
    {
        DiskMonitorRow row;
        // Same PID/path identity as the producer's retained activity state.
        row.identity = fileActivityIdentityKey(sample.pid,sample.filePath);
        row.pid = sample.pid;
        row.search = QStringLiteral("%1 %2 %3 %4").arg(sample.pid).arg(sample.processName)
            .arg(sample.processImagePath).arg(sample.filePath).toLower();
        row.iconColumn = ActivityColumnProcess; row.imagePath = sample.processImagePath;
        const double total = sample.readBytesPerSec + sample.writeBytesPerSec;
        row.cells = {{QString::number(sample.pid),double(sample.pid)}, {sample.processName,{}}, {sample.filePath,{}},
            {formatBytesPerSecond(sample.readBytesPerSec),sample.readBytesPerSec},
            {formatBytesPerSecond(sample.writeBytesPerSec),sample.writeBytesPerSec},
            {formatBytesPerSecond(total),total},
            {sample.ioPriorityText.isEmpty() ? QStringLiteral("未知") : sample.ioPriorityText,{}},
            {sample.responseAvailable ? formatMilliseconds(sample.responseTimeMs) : QStringLiteral("N/A"),
                sample.responseAvailable ? sample.responseTimeMs : 0.0}};
        rows.push_back(std::move(row));
    }
    DiskMonitorRow empty;
    empty.identity = QStringLiteral("disk-monitor-empty"); empty.emptyState = true;
    const bool filterBySelectedPid = !m_selectedPidSet.empty();
    const QString stateText = m_samplingState->m_fileActivityEtwRunning.load()
        ? (filterBySelectedPid ? QStringLiteral("<最近 5 秒未捕获到所选 PID 的文件级 Read/Write 事件>")
            : QStringLiteral("<最近 5 秒未捕获到文件级 Read/Write 事件>"))
        : (filterBySelectedPid ? QStringLiteral("<文件级 ETW 未运行；请用管理员权限启动以捕获 PID 对应文件活动>")
            : QStringLiteral("<文件级 ETW 未运行；请用管理员权限启动以捕获文件活动>"));
    empty.cells = {{QStringLiteral("-"),{}},{QStringLiteral("-"),{}},{stateText,{}},
        {QStringLiteral("0 B/s"),0.0},{QStringLiteral("0 B/s"),0.0},{QStringLiteral("0 B/s"),0.0},
        {QStringLiteral("未知"),{}},{QStringLiteral("N/A"),0.0}};
    rows.push_back(std::move(empty));
    syncDiskMonitorRows(m_activityTable,rows,[this](const QString& path) { return processIconForPath(path); });
    m_presentedActivitySamples = m_lastFileActivityList; m_activityRowsPresented = true;
    applyPresentationFilters();
    pruneProcessIcons();
}

void DiskMonitorPage::refreshCheckStates()
{
    if (m_processTable == nullptr) return;
    const QSignalBlocker blocker(m_processTable);
    for (int i=0; i<m_processTable->rowCount(); ++i)
    {
        auto* cell = m_processTable->item(i,0);
        const auto state = m_selectedPidSet.count(cell->data(kDiskPidRole).toUInt()) ? Qt::Checked : Qt::Unchecked;
        if (cell->checkState() != state) cell->setCheckState(state);
    }
}

void DiskMonitorPage::applyPresentationFilters()
{
    if (m_filterTimer != nullptr) m_filterTimer->stop();
    const QPointer<DiskMonitorPage> guard(this);
    if (ks::ui::DeferTableUiCommitIfContextMenuOpen(this,
        QStringLiteral("disk-monitor-filter"),{m_processTable,m_activityTable},
        [guard]() { if (guard) guard->applyPresentationFilters(); })) return;
    const QString filter = m_filterEdit != nullptr ? m_filterEdit->text().trimmed().toLower() : QString();
    if (m_processTable != nullptr)
    {
        QSet<QPersistentModelIndex> excluded;
        for (int i=0; i<m_processTable->rowCount(); ++i)
        {
            const auto* first = m_processTable->item(i,0);
            if ((!filter.isEmpty() && !first->data(kDiskSearchRole).toString().contains(filter))
                || (m_onlyActiveCheckBox != nullptr && m_onlyActiveCheckBox->isChecked() && !first->data(kDiskActiveRole).toBool()))
                excluded.insert(QPersistentModelIndex(m_processTable->model()->index(i,0)));
        }
        ks::ui::ApplyTableRowFilter(m_processTable,excluded);
    }
    m_visibleActivityCount = 0;
    if (m_activityTable != nullptr)
    {
        const bool filterBySelectedPid = !m_selectedPidSet.empty();
        QSet<QPersistentModelIndex> excluded;
        int emptyIndex = -1;
        for (int i=0; i<m_activityTable->rowCount(); ++i)
        {
            const auto* first = m_activityTable->item(i,0);
            if (first->data(kDiskEmptyRole).toBool()) { emptyIndex=i; continue; }
            const bool accepted = (!filterBySelectedPid || m_selectedPidSet.count(first->data(kDiskPidRole).toUInt()) != 0)
                && (filter.isEmpty() || first->data(kDiskSearchRole).toString().contains(filter));
            if (!accepted) excluded.insert(QPersistentModelIndex(m_activityTable->model()->index(i,0)));
            else ++m_visibleActivityCount;
        }
        if (emptyIndex >= 0)
        {
            if (m_visibleActivityCount != 0)
                excluded.insert(QPersistentModelIndex(m_activityTable->model()->index(emptyIndex,0)));
            const QString stateText = m_samplingState->m_fileActivityEtwRunning.load()
                ? (filterBySelectedPid ? QStringLiteral("<最近 5 秒未捕获到所选 PID 的文件级 Read/Write 事件>")
                    : QStringLiteral("<最近 5 秒未捕获到文件级 Read/Write 事件>"))
                : (filterBySelectedPid ? QStringLiteral("<文件级 ETW 未运行；请用管理员权限启动以捕获 PID 对应文件活动>")
                    : QStringLiteral("<文件级 ETW 未运行；请用管理员权限启动以捕获文件活动>"));
            auto* cell = m_activityTable->item(emptyIndex,ActivityColumnFile);
            if (cell->text() != stateText) { cell->setText(stateText); cell->setToolTip(stateText); }
        }
        ks::ui::ApplyTableRowFilter(m_activityTable,excluded);
    }
    updateSummaryLabels(m_lastSampleList);
}

void DiskMonitorPage::pruneProcessIcons()
{
    QSet<QString> live;
    const auto add = [&live](const QString& path) {
        live.insert(path.trimmed().isEmpty() ? QStringLiteral("<default-process-icon>") : path.trimmed().toLower());
    };
    for (const auto& sample : m_lastSampleList) add(sample.processImagePath);
    for (const auto& sample : m_lastFileActivityList) add(sample.processImagePath);
    for (auto i=m_processIconByPath.begin(); i!=m_processIconByPath.end();)
        if (!live.contains(i.key())) i=m_processIconByPath.erase(i); else ++i;
}

void DiskMonitorPage::updateSummaryLabels(const std::vector<ProcessDiskSample>& sampleList)
{
    double totalReadBytesPerSec = 0.0;
    double totalWriteBytesPerSec = 0.0;
    int activeProcessCount = 0;
    for (const ProcessDiskSample& sample : sampleList)
    {
        totalReadBytesPerSec += sample.readBytesPerSec;
        totalWriteBytesPerSec += sample.writeBytesPerSec;
        if (sample.totalBytesPerSec > kActiveBytesPerSecondThreshold)
        {
            ++activeProcessCount;
        }
    }

    if (m_summaryLabel != nullptr)
    {
        const QString modeText = m_samplingState->m_fileActivityEtwRunning.load()
            ? QStringLiteral("ETW文件级")
            : QStringLiteral("文件级ETW未运行");
        m_summaryLabel->setText(
            QStringLiteral("进程读: %1    进程写: %2    活跃进程: %3    勾选进程: %4    磁盘活动: %5")
            .arg(formatBytesPerSecond(totalReadBytesPerSec))
            .arg(formatBytesPerSecond(totalWriteBytesPerSec))
            .arg(activeProcessCount)
            .arg(static_cast<int>(m_selectedPidSet.size()))
            .arg(modeText));
    }

    // 中性分区标题在折叠后仍保留关键指标；队列摘要属于独立结果页。
    if (m_processSectionTitle != nullptr)
    {
        m_processSectionTitle->setText(
            QStringLiteral("磁盘活动的进程    读: %1    写: %2")
            .arg(formatBytesPerSecond(totalReadBytesPerSec))
            .arg(formatBytesPerSecond(totalWriteBytesPerSec)));
    }
    if (m_activitySectionTitle != nullptr)
    {
        const int activityRowCount = m_activityTable != nullptr
            ? std::max(0, m_visibleActivityCount)
            : 0;
        m_activitySectionTitle->setText(
            QStringLiteral("磁盘活动    当前行: %1    勾选进程: %2")
            .arg(activityRowCount)
            .arg(static_cast<int>(m_selectedPidSet.size())));
    }
    if (m_storageSummaryLabel != nullptr &&
        m_storagePanel != nullptr)
    {
        m_storageSummaryLabel->setText(m_storagePanel->summaryText());
    }
}

void DiskMonitorPage::syncSelectionFromTable()
{
    if (m_processTable == nullptr)
    {
        return;
    }

    for (int rowIndex = 0; rowIndex < m_processTable->rowCount(); ++rowIndex)
    {
        QTableWidgetItem* checkItem = m_processTable->item(rowIndex, ProcessColumnChecked);
        if (checkItem == nullptr)
        {
            continue;
        }

        const std::uint32_t pid =
            static_cast<std::uint32_t>(checkItem->data(Qt::UserRole).toULongLong());
        if (pid == 0 && checkItem->data(Qt::UserRole).toULongLong() == 0ULL)
        {
            // PID 0 是合法系统进程，不能直接跳过；这里仅保留显式注释说明。
        }

        if (checkItem->checkState() == Qt::Checked)
        {
            m_selectedPidSet.insert(pid);
        }
        else
        {
            m_selectedPidSet.erase(pid);
        }
    }
}

void DiskMonitorPage::startFileActivityEtw()
{
    if (m_fileActivityEtwThread != nullptr && m_fileActivityEtwThread->joinable())
    {
        return;
    }

    m_samplingState->m_fileActivityEtwStopRequested.store(false);
    m_samplingState->m_fileActivityEtwLastStatus.store(ERROR_SUCCESS);

    m_fileActivityEtwThread = std::make_unique<std::thread>([state = m_samplingState]()
    {
        const std::wstring sessionNameWide(state->m_etwSessionName);
        const ULONG traceNameBytes =
            static_cast<ULONG>((sessionNameWide.size() + 1) * sizeof(wchar_t));
        const ULONG propertyBufferSize =
            static_cast<ULONG>(sizeof(EVENT_TRACE_PROPERTIES) + traceNameBytes);
        std::vector<unsigned char> propertyBuffer(propertyBufferSize, 0);
        auto* properties = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(propertyBuffer.data());
        properties->Wnode.BufferSize = propertyBufferSize;
        properties->Wnode.ClientContext = 2;
        properties->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        // 私有实时会话只作为承载容器，Kernel-File provider 通过 EnableTraceEx2 显式启用。
        properties->Wnode.Guid = state->m_etwSessionGuid;
        properties->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        properties->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        properties->FlushTimer = 1;
        properties->BufferSize = 256;
        properties->MinimumBuffers = 16;
        properties->MaximumBuffers = 64;

        wchar_t* loggerNamePointer = reinterpret_cast<wchar_t*>(
            propertyBuffer.data() + properties->LoggerNameOffset);
        ::wcscpy_s(loggerNamePointer, sessionNameWide.size() + 1, sessionNameWide.c_str());

        TRACEHANDLE sessionHandle = 0;
        ULONG startStatus = ::StartTraceW(&sessionHandle, loggerNamePointer, properties);
        if (startStatus != ERROR_SUCCESS)
        {
            state->m_fileActivityEtwLastStatus.store(startStatus);
            state->m_fileActivityEtwRunning.store(false);
            return;
        }

        state->m_fileActivityEtwSessionHandle.store(static_cast<std::uint64_t>(sessionHandle));
        if (state->m_fileActivityEtwStopRequested.load())
        {
            const std::uint64_t ownedSessionHandle = state->m_fileActivityEtwSessionHandle.exchange(0);
            if (ownedSessionHandle != 0)
            {
                ::ControlTraceW(
                    static_cast<TRACEHANDLE>(ownedSessionHandle),
                    loggerNamePointer,
                    properties,
                    EVENT_TRACE_CONTROL_STOP);
            }
            state->m_fileActivityEtwRunning.store(false);
            return;
        }
        state->m_fileActivityEtwRunning.store(true);

        const ULONG enableStatus = ::EnableTraceEx2(
            sessionHandle,
            &kKernelFileProviderGuid,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER,
            TRACE_LEVEL_VERBOSE,
            kKernelFileKeywordMask,
            0,
            0,
            nullptr);
        if (enableStatus != ERROR_SUCCESS)
        {
            state->m_fileActivityEtwLastStatus.store(enableStatus);
            state->m_fileActivityEtwRunning.store(false);
            const std::uint64_t ownedSessionHandle = state->m_fileActivityEtwSessionHandle.exchange(0);
            if (ownedSessionHandle != 0)
            {
                ::ControlTraceW(
                    static_cast<TRACEHANDLE>(ownedSessionHandle),
                    loggerNamePointer,
                    properties,
                    EVENT_TRACE_CONTROL_STOP);
            }
            return;
        }

        if (state->m_fileActivityEtwStopRequested.load())
        {
            const std::uint64_t ownedSessionHandle = state->m_fileActivityEtwSessionHandle.exchange(0);
            if (ownedSessionHandle != 0)
            {
                ::ControlTraceW(
                    static_cast<TRACEHANDLE>(ownedSessionHandle),
                    loggerNamePointer,
                    properties,
                    EVENT_TRACE_CONTROL_STOP);
            }
            state->m_fileActivityEtwRunning.store(false);
            return;
        }

        EVENT_TRACE_LOGFILEW traceLogFile{};
        traceLogFile.LoggerName = loggerNamePointer;
        traceLogFile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        traceLogFile.EventRecordCallback = &DiskMonitorPage::fileActivityEtwCallback;
        traceLogFile.BufferCallback = &DiskMonitorPage::fileActivityEtwBufferCallback;
        traceLogFile.Context = state.get();

        TRACEHANDLE traceHandle = ::OpenTraceW(&traceLogFile);
        if (traceHandle == INVALID_PROCESSTRACE_HANDLE)
        {
            const ULONG lastError = ::GetLastError();
            state->m_fileActivityEtwLastStatus.store(lastError);
            state->m_fileActivityEtwRunning.store(false);
            const std::uint64_t ownedSessionHandle = state->m_fileActivityEtwSessionHandle.exchange(0);
            if (ownedSessionHandle != 0)
            {
                ::ControlTraceW(
                    static_cast<TRACEHANDLE>(ownedSessionHandle),
                    loggerNamePointer,
                    properties,
                    EVENT_TRACE_CONTROL_STOP);
            }
            return;
        }

        state->m_fileActivityEtwTraceHandle.store(static_cast<std::uint64_t>(traceHandle));
        if (state->m_fileActivityEtwStopRequested.load())
        {
            const std::uint64_t ownedTraceHandle = state->m_fileActivityEtwTraceHandle.exchange(0);
            if (ownedTraceHandle != 0)
            {
                ::CloseTrace(static_cast<TRACEHANDLE>(ownedTraceHandle));
            }
            const std::uint64_t ownedSessionHandle = state->m_fileActivityEtwSessionHandle.exchange(0);
            if (ownedSessionHandle != 0)
            {
                ::ControlTraceW(
                    static_cast<TRACEHANDLE>(ownedSessionHandle),
                    loggerNamePointer,
                    properties,
                    EVENT_TRACE_CONTROL_STOP);
            }
            state->m_fileActivityEtwRunning.store(false);
            return;
        }
        const ULONG processStatus = ::ProcessTrace(&traceHandle, 1, nullptr, nullptr);
        state->m_fileActivityEtwLastStatus.store(
            state->m_fileActivityEtwStopRequested.load() ? ERROR_SUCCESS : processStatus);

        const std::uint64_t ownedTraceHandle = state->m_fileActivityEtwTraceHandle.exchange(0);
        if (ownedTraceHandle != 0)
        {
            ::CloseTrace(static_cast<TRACEHANDLE>(ownedTraceHandle));
        }

        const std::uint64_t ownedSessionHandle = state->m_fileActivityEtwSessionHandle.exchange(0);
        if (ownedSessionHandle != 0)
        {
            ::ControlTraceW(
                static_cast<TRACEHANDLE>(ownedSessionHandle),
                loggerNamePointer,
                properties,
                EVENT_TRACE_CONTROL_STOP);
        }

        state->m_fileActivityEtwRunning.store(false);
    });
}

void DiskMonitorPage::stopFileActivityEtw()
{
    m_samplingState->m_fileActivityEtwStopRequested.store(true);

    // The worker exclusively closes the trace consumer handle: it can still be
    // publishing that handle when this stop request arrives. Stopping the session
    // wakes ProcessTrace without invalidating the worker's local trace handle.
    const std::uint64_t ownedSessionHandle = m_samplingState->m_fileActivityEtwSessionHandle.exchange(0);
    if (ownedSessionHandle != 0)
    {
        const std::wstring sessionNameWide(m_samplingState->m_etwSessionName);
        std::vector<unsigned char> propertyBuffer(
            sizeof(EVENT_TRACE_PROPERTIES) + (sessionNameWide.size() + 1) * sizeof(wchar_t),
            0);
        auto* properties = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(propertyBuffer.data());
        properties->Wnode.BufferSize = static_cast<ULONG>(propertyBuffer.size());
        properties->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        wchar_t* loggerNamePointer = reinterpret_cast<wchar_t*>(
            propertyBuffer.data() + properties->LoggerNameOffset);
        ::wcscpy_s(loggerNamePointer, sessionNameWide.size() + 1, sessionNameWide.c_str());
        ::ControlTraceW(
            static_cast<TRACEHANDLE>(ownedSessionHandle),
            loggerNamePointer,
            properties,
            EVENT_TRACE_CONTROL_STOP);
    }

    if (m_fileActivityEtwThread == nullptr || !m_fileActivityEtwThread->joinable())
    {
        m_fileActivityEtwThread.reset();
        m_samplingState->m_fileActivityEtwRunning.store(false);
        return;
    }

    m_fileActivityEtwThread->join();
    m_fileActivityEtwThread.reset();
    m_samplingState->m_fileActivityEtwRunning.store(false);
}

ULONG WINAPI DiskMonitorPage::fileActivityEtwBufferCallback(EVENT_TRACE_LOGFILEW* logFile)
{
    if (logFile != nullptr && logFile->Context != nullptr)
    {
        auto* state = static_cast<SamplingState*>(logFile->Context);
        const auto oldEvents = state->m_etwEventsLost.exchange(logFile->EventsLost);
        const auto oldBuffers = state->m_etwBuffersLost.exchange(logFile->LogfileHeader.BuffersLost);
        if (logFile->EventsLost > oldEvents || logFile->LogfileHeader.BuffersLost > oldBuffers)
        {
            std::lock_guard<std::mutex> lock(state->m_fileActivityMutex);
            // Missing close/end events invalidate object and IRP associations.
            state->m_pendingFileIoByIrp.clear();
            state->m_filePathByObject.clear();
        }
    }
    return TRUE;
}

void WINAPI DiskMonitorPage::fileActivityEtwCallback(struct _EVENT_RECORD* eventRecordPointer)
{
    if (eventRecordPointer == nullptr || eventRecordPointer->UserContext == nullptr) return;
    auto* state = static_cast<SamplingState*>(eventRecordPointer->UserContext);
    handleFileActivityEtwEvent(*state, eventRecordPointer);
}

void DiskMonitorPage::handleFileActivityEtwEvent(
    SamplingState& state, const struct _EVENT_RECORD* eventRecordPointer)
{
    const EVENT_RECORD* eventRecord = reinterpret_cast<const EVENT_RECORD*>(eventRecordPointer);
    if (eventRecord == nullptr || state.m_fileActivityEtwStopRequested.load())
    {
        return;
    }

    std::vector<unsigned char> eventInfoBuffer;
    queryEventNameFromTdh(eventRecord, &eventInfoBuffer);
    if (eventInfoBuffer.empty())
    {
        return;
    }

    const USHORT taskValue = eventRecord->EventHeader.EventDescriptor.Task;
    const USHORT eventIdValue = eventRecord->EventHeader.EventDescriptor.Id;
    const bool isNameEvent = taskValue == kKernelFileTaskNameCreate || eventIdValue == kKernelFileTaskNameCreate;
    const bool isCreateEvent = taskValue == kKernelFileTaskCreate || eventIdValue == kKernelFileTaskCreate;
    const bool isCloseEvent = taskValue == kKernelFileTaskClose || eventIdValue == kKernelFileTaskClose;
    const bool isReadEvent = taskValue == kKernelFileTaskRead || eventIdValue == kKernelFileTaskRead;
    const bool isWriteEvent = taskValue == kKernelFileTaskWrite || eventIdValue == kKernelFileTaskWrite;
    const bool isOperationEndEvent =
        taskValue == kKernelFileTaskOperationEnd || eventIdValue == kKernelFileTaskOperationEnd;
    if (!isNameEvent && !isCreateEvent && !isCloseEvent && !isReadEvent && !isWriteEvent && !isOperationEndEvent)
    {
        return;
    }

    auto* eventInfo = reinterpret_cast<PTRACE_EVENT_INFO>(eventInfoBuffer.data());
    std::uint64_t fileObjectValue = 0;
    std::uint64_t fileKeyValue = 0;
    std::uint64_t irpValue = 0;
    std::uint64_t transferSize = 0;
    bool transferAvailable = false;
    std::uint64_t offsetValue = 0;
    std::uint32_t statusValue = 0;
    bool offsetAvailable = false;
    bool statusAvailable = false;
    std::uint64_t ioPriorityValue = 0;
    QString filePathText;
    QString ioPriorityText;

    for (ULONG indexValue = 0; indexValue < eventInfo->TopLevelPropertyCount; ++indexValue)
    {
        const EVENT_PROPERTY_INFO& propertyInfo = eventInfo->EventPropertyInfoArray[indexValue];
        if ((propertyInfo.Flags & PropertyStruct) != 0 || propertyInfo.NameOffset == 0)
        {
            continue;
        }

        const wchar_t* propertyNamePointer = reinterpret_cast<const wchar_t*>(
            eventInfoBuffer.data() + propertyInfo.NameOffset);
        const QString propertyNameText = propertyNamePointer != nullptr
            ? QString::fromWCharArray(propertyNamePointer)
            : QString();
        const QString normalizedName = normalizeEtwPropertyName(propertyNameText);

        PROPERTY_DATA_DESCRIPTOR descriptor{};
        descriptor.PropertyName = reinterpret_cast<ULONGLONG>(propertyNamePointer);
        descriptor.ArrayIndex = ULONG_MAX;

        ULONG propertySize = 0;
        ULONG status = ::TdhGetPropertySize(
            const_cast<EVENT_RECORD*>(eventRecord),
            0,
            nullptr,
            1,
            &descriptor,
            &propertySize);
        if (status != ERROR_SUCCESS || propertySize == 0 || propertySize > 65536)
        {
            continue;
        }

        std::vector<unsigned char> propertyBuffer(propertySize, 0);
        status = ::TdhGetProperty(
            const_cast<EVENT_RECORD*>(eventRecord),
            0,
            nullptr,
            1,
            &descriptor,
            propertySize,
            propertyBuffer.data());
        if (status != ERROR_SUCCESS)
        {
            continue;
        }

        const USHORT inTypeValue = propertyInfo.nonStructType.InType;
        if (inTypeValue == TDH_INTYPE_UNICODESTRING)
        {
            const QString stringValue = trimWideString(
                reinterpret_cast<const wchar_t*>(propertyBuffer.data()),
                static_cast<int>(propertyBuffer.size() / sizeof(wchar_t)));
            if (isFileNameProperty(normalizedName)
                || stringValue.startsWith(QStringLiteral("\\"))
                || stringValue.contains(QStringLiteral(":\\"))
                || stringValue.startsWith(QStringLiteral("\\\\?\\"))
                || stringValue.startsWith(QStringLiteral("\\??\\")))
            {
                filePathText = normalizeEtwFilePath(stringValue);
            }
            continue;
        }

        std::uint64_t numericValue = 0;
        bool numericAvailable = false;
        if ((propertyInfo.Flags & PropertyParamCount) != 0 || propertyInfo.count > 1) continue;
        if (inTypeValue == TDH_INTYPE_POINTER
            || inTypeValue == TDH_INTYPE_HEXINT64
            || inTypeValue == TDH_INTYPE_UINT64)
        {
            if (propertyBuffer.size() == sizeof(std::uint32_t))
            {
                std::uint32_t value32 = 0;
                numericAvailable = readScalar(propertyBuffer, &value32);
                numericValue = value32;
            }
            else numericAvailable = readScalar(propertyBuffer, &numericValue);
        }
        else if (inTypeValue == TDH_INTYPE_UINT32 || inTypeValue == TDH_INTYPE_HEXINT32)
        {
            std::uint32_t value32 = 0;
            if (readScalar(propertyBuffer, &value32))
            {
                numericValue = value32;
                numericAvailable = true;
            }
        }
        else if (inTypeValue == TDH_INTYPE_UINT16)
        {
            std::uint16_t value16 = 0;
            if (readScalar(propertyBuffer, &value16))
            {
                numericValue = value16;
                numericAvailable = true;
            }
        }
        if (!numericAvailable) continue;

        if (isFileObjectProperty(normalizedName))
        {
            if (normalizedName == QStringLiteral("filekey") || normalizedName == QStringLiteral("fileid"))
            {
                fileKeyValue = numericValue;
            }
            else
            {
                fileObjectValue = numericValue;
            }
        }
        else if (isIrpProperty(normalizedName))
        {
            irpValue = numericValue;
        }
        else if (isTransferSizeProperty(normalizedName))
        {
            transferSize = numericValue;
            transferAvailable = true;
        }
        else if (normalizedName == QStringLiteral("offset") || normalizedName == QStringLiteral("byteoffset"))
        {
            offsetValue = numericValue;
            offsetAvailable = true;
        }
        else if (normalizedName == QStringLiteral("ntstatus") || normalizedName == QStringLiteral("status"))
        {
            statusValue = static_cast<std::uint32_t>(numericValue);
            statusAvailable = true;
        }
        else if (isIoPriorityProperty(normalizedName))
        {
            ioPriorityValue = numericValue;
            ioPriorityText = ioPriorityHintToText(static_cast<std::uint32_t>(numericValue));
        }
    }

    std::lock_guard<std::mutex> lock(state.m_fileActivityMutex);
    const auto appendLog = [&state](FileIoLogRecord record) {
        if (!state.m_recordIoLog.load(std::memory_order_relaxed)) return;
        constexpr std::size_t pendingCapacity = 2048;
        if (state.m_ioLogPending.size() == pendingCapacity)
        {
            state.m_ioLogPending.pop_front();
            ++state.m_ioLogOverwritten;
        }
        state.m_ioLogPending.push_back(std::move(record));
    };
    if (isOperationEndEvent)
    {
        const auto pendingIt = state.m_pendingFileIoByIrp.find(irpValue);
        if (pendingIt == state.m_pendingFileIoByIrp.end())
        {
            // End may belong to another file operation or a lost/evicted start.
            // Preserve the raw completion; never invent its operation or path.
            FileIoLogRecord log;
            log.time100ns = eventRecord->EventHeader.TimeStamp.QuadPart > 0
                ? static_cast<std::uint64_t>(eventRecord->EventHeader.TimeStamp.QuadPart) : 0;
            log.irp = irpValue;
            log.headerPid = eventRecord->EventHeader.ProcessId;
            log.completed = true;
            log.operationKnown = false;
            log.status = statusValue;
            log.statusAvailable = statusAvailable;
            appendLog(std::move(log));
            return;
        }

        const PendingFileIoOperation pendingOperation = pendingIt->second;
        state.m_pendingFileIoByIrp.erase(pendingIt);
        double responseTimeMs = 0.0;
        bool responseAvailable = false;
        // ProcessTrace normalizes both event timestamps to FILETIME because
        // PROCESS_TRACE_MODE_RAW_TIMESTAMP is not set. Do not guess payload units.
        if (pendingOperation.startTime100ns != 0
            && eventRecord->EventHeader.TimeStamp.QuadPart >= static_cast<LONGLONG>(pendingOperation.startTime100ns))
        {
            const std::uint64_t delta100ns = static_cast<std::uint64_t>(eventRecord->EventHeader.TimeStamp.QuadPart)
                - pendingOperation.startTime100ns;
            responseTimeMs = static_cast<double>(delta100ns) / 10000.0;
            responseAvailable = true;
        }
        FileIoLogRecord log;
        log.time100ns = eventRecord->EventHeader.TimeStamp.QuadPart > 0
            ? static_cast<std::uint64_t>(eventRecord->EventHeader.TimeStamp.QuadPart) : 0;
        log.irp = irpValue;
        log.path = pendingOperation.filePath;
        log.headerPid = eventRecord->EventHeader.ProcessId;
        log.write = pendingOperation.write;
        log.requestedBytes = pendingOperation.requestedBytes;
        log.requestedBytesAvailable = pendingOperation.requestedBytesAvailable;
        log.offset = pendingOperation.offset;
        log.offsetAvailable = pendingOperation.offsetAvailable;
        log.completed = true;
        log.durationMs = responseTimeMs;
        log.durationAvailable = responseAvailable;
        log.status = statusValue;
        log.statusAvailable = statusAvailable;
        appendLog(std::move(log));
        if (responseAvailable && !pendingOperation.filePath.isEmpty())
        {
            const QString keyText = fileActivityIdentityKey(
                pendingOperation.pid,
                pendingOperation.filePath);
            FileActivityAccumulator& accumulator = state.m_fileActivityByKey[keyText];
            accumulator.pid = pendingOperation.pid;
            accumulator.filePath = pendingOperation.filePath;
            if (!pendingOperation.ioPriorityText.isEmpty())
            {
                accumulator.ioPriorityText = pendingOperation.ioPriorityText;
            }
            accumulator.responseMsTotal += responseTimeMs;
            ++accumulator.responseCount;
        }
        return;
    }

    if (!filePathText.isEmpty())
    {
        if (fileObjectValue != 0)
        {
            state.m_filePathByObject[fileObjectValue] = filePathText;
        }
        if (fileKeyValue != 0)
        {
            state.m_filePathByObject[fileKeyValue] = filePathText;
        }
        if (state.m_filePathByObject.size() > 65536)
        {
            // 文件对象映射只是辅助把后续 Read/Write 关联到路径，过大时清理可接受。
            state.m_filePathByObject.clear();
            if (fileObjectValue != 0)
            {
                state.m_filePathByObject[fileObjectValue] = filePathText;
            }
            if (fileKeyValue != 0)
            {
                state.m_filePathByObject[fileKeyValue] = filePathText;
            }
        }
    }
    if (isCloseEvent && fileObjectValue != 0)
    {
        state.m_filePathByObject.erase(fileObjectValue);
        return;
    }
    if (filePathText.isEmpty())
    {
        if (fileObjectValue != 0)
        {
            const auto objectPathIt = state.m_filePathByObject.find(fileObjectValue);
            if (objectPathIt != state.m_filePathByObject.end())
            {
                filePathText = objectPathIt->second;
            }
        }
        if (filePathText.isEmpty() && fileKeyValue != 0)
        {
            const auto keyPathIt = state.m_filePathByObject.find(fileKeyValue);
            if (keyPathIt != state.m_filePathByObject.end())
            {
                filePathText = keyPathIt->second;
            }
        }
    }
    if (!isReadEvent && !isWriteEvent)
    {
        return;
    }

    const std::uint32_t pid = static_cast<std::uint32_t>(eventRecord->EventHeader.ProcessId);
    FileIoLogRecord log;
    log.time100ns = eventRecord->EventHeader.TimeStamp.QuadPart > 0
            ? static_cast<std::uint64_t>(eventRecord->EventHeader.TimeStamp.QuadPart) : 0;
    log.irp = irpValue;
    log.path = filePathText;
    log.headerPid = pid;
    log.write = isWriteEvent;
    log.requestedBytes = transferSize;
    log.requestedBytesAvailable = transferAvailable;
    log.offset = offsetValue;
    log.offsetAvailable = offsetAvailable;
    appendLog(std::move(log));
    if (irpValue != 0)
    {
        PendingFileIoOperation& pendingOperation = state.m_pendingFileIoByIrp[irpValue];
        pendingOperation.pid = pid;
        pendingOperation.write = isWriteEvent;
        pendingOperation.requestedBytes = transferSize;
        pendingOperation.requestedBytesAvailable = transferAvailable;
        pendingOperation.offset = offsetValue;
        pendingOperation.offsetAvailable = offsetAvailable;
        pendingOperation.filePath = filePathText;
        pendingOperation.ioPriorityText = ioPriorityText;
        pendingOperation.startTime100ns =
            eventRecord->EventHeader.TimeStamp.QuadPart > 0
            ? static_cast<std::uint64_t>(eventRecord->EventHeader.TimeStamp.QuadPart)
            : 0;
        if (state.m_pendingFileIoByIrp.size() > 65536)
        {
            // OperationEnd 丢失或系统负载很高时避免未完成 IRP 缓存无限增长。
            state.m_pendingFileIoByIrp.clear();
        }
    }
    if (filePathText.isEmpty()) return;
    // Read/Write 本身就是独立 I/O 请求的开始证据，立即计入当前窗口。
    // OperationEnd 仅补充响应时间，避免长请求或丢失完成事件导致吞吐长期不可见。
    const QString keyText = fileActivityIdentityKey(pid, filePathText);
    FileActivityAccumulator& accumulator = state.m_fileActivityByKey[keyText];
    accumulator.pid = pid;
    accumulator.filePath = filePathText;
    if (isReadEvent)
    {
        accumulator.readBytes += transferSize;
    }
    if (isWriteEvent)
    {
        accumulator.writeBytes += transferSize;
    }
    if (!ioPriorityText.isEmpty())
    {
        accumulator.ioPriorityText = ioPriorityText;
    }
    if (ioPriorityValue != 0 && accumulator.ioPriorityText.isEmpty())
    {
        accumulator.ioPriorityText = ioPriorityHintToText(static_cast<std::uint32_t>(ioPriorityValue));
    }
    ++accumulator.eventCount;


}

QTableWidgetItem* DiskMonitorPage::createReadOnlyItem(const QString& text) const
{
    QTableWidgetItem* itemPointer = new QTableWidgetItem(text);
    itemPointer->setFlags(itemPointer->flags() & ~Qt::ItemIsEditable);
    itemPointer->setToolTip(text);
    return itemPointer;
}

QTableWidgetItem* DiskMonitorPage::createNumericItem(
    const QString& text,
    const double numericValue) const
{
    QTableWidgetItem* itemPointer = createReadOnlyItem(text);
    itemPointer->setData(Qt::UserRole, numericValue);
    itemPointer->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
    return itemPointer;
}

void DiskMonitorPage::setTableItemText(
    QTableWidget* tableWidget,
    const int rowIndex,
    const int columnIndex,
    QTableWidgetItem* itemPointer) const
{
    if (tableWidget == nullptr || itemPointer == nullptr)
    {
        delete itemPointer;
        return;
    }

    tableWidget->setItem(rowIndex, columnIndex, itemPointer);
}

void DiskMonitorPage::applyProcessRowCheckState(
    QTableWidgetItem* checkItem,
    const std::uint32_t pid) const
{
    if (checkItem == nullptr)
    {
        return;
    }

    checkItem->setCheckState(
        m_selectedPidSet.find(pid) != m_selectedPidSet.end()
        ? Qt::Checked
        : Qt::Unchecked);
}

QString DiskMonitorPage::processSearchText(const ProcessDiskSample& sample) const
{
    return QStringLiteral("%1 %2 %3")
        .arg(sample.pid)
        .arg(sample.processName)
        .arg(sample.processImagePath)
        .toLower();
}

bool DiskMonitorPage::sampleMatchesFilter(const ProcessDiskSample& sample) const
{
    if (m_onlyActiveCheckBox != nullptr
        && m_onlyActiveCheckBox->isChecked()
        && sample.totalBytesPerSec <= kActiveBytesPerSecondThreshold)
    {
        return false;
    }

    const QString filterText = m_filterEdit != nullptr
        ? m_filterEdit->text().trimmed().toLower()
        : QString();
    if (filterText.isEmpty())
    {
        return true;
    }

    return processSearchText(sample).contains(filterText);
}

bool DiskMonitorPage::activityMatchesFilter(
    const FileActivitySample& sample) const
{
    const QString filterText = m_filterEdit != nullptr
        ? m_filterEdit->text().trimmed().toLower()
        : QString();
    if (filterText.isEmpty())
    {
        return true;
    }

    return QStringLiteral("%1 %2 %3 %4")
        .arg(sample.pid)
        .arg(sample.processName)
        .arg(sample.processImagePath)
        .arg(sample.filePath)
        .toLower()
        .contains(filterText);
}

QIcon DiskMonitorPage::processIconForPath(const QString& imagePath)
{
    const QString cacheKey = imagePath.trimmed().isEmpty()
        ? QStringLiteral("<default-process-icon>")
        : imagePath.trimmed().toLower();
    const auto cachedIterator =
        m_processIconByPath.constFind(cacheKey);
    if (cachedIterator != m_processIconByPath.constEnd())
    {
        return cachedIterator.value();
    }

    QIcon processIcon;
    if (!imagePath.trimmed().isEmpty())
    {
        static QFileIconProvider iconProvider;
        processIcon = iconProvider.icon(QFileInfo(imagePath));
    }
    if (processIcon.isNull())
    {
        processIcon =
            QIcon(QStringLiteral(":/Icon/process_main.svg"));
    }
    m_processIconByPath.insert(cacheKey, processIcon);
    return processIcon;
}

QString DiskMonitorPage::formatBytesPerSecond(const double bytesPerSecond) const
{
    return QStringLiteral("%1/s").arg(formatBytes(bytesPerSecond));
}

QString DiskMonitorPage::formatBytes(const double bytesValue) const
{
    const double safeValue = std::max(0.0, bytesValue);
    if (safeValue < 1024.0)
    {
        return QStringLiteral("%1 B").arg(safeValue, 0, 'f', 0);
    }
    if (safeValue < 1024.0 * 1024.0)
    {
        return QStringLiteral("%1 KB").arg(safeValue / 1024.0, 0, 'f', 1);
    }
    if (safeValue < 1024.0 * 1024.0 * 1024.0)
    {
        return QStringLiteral("%1 MB").arg(safeValue / (1024.0 * 1024.0), 0, 'f', 2);
    }
    return QStringLiteral("%1 GB").arg(safeValue / (1024.0 * 1024.0 * 1024.0), 0, 'f', 2);
}

QString DiskMonitorPage::formatOpsPerSecond(const double opsPerSecond) const
{
    const double safeValue = std::max(0.0, opsPerSecond);
    if (safeValue < 10.0)
    {
        return QStringLiteral("%1").arg(safeValue, 0, 'f', 2);
    }
    if (safeValue < 1000.0)
    {
        return QStringLiteral("%1").arg(safeValue, 0, 'f', 1);
    }
    return QStringLiteral("%1").arg(safeValue, 0, 'f', 0);
}

QString DiskMonitorPage::formatMilliseconds(const double milliseconds) const
{
    if (milliseconds <= 0.0 || !std::isfinite(milliseconds))
    {
        return QStringLiteral("N/A");
    }
    if (milliseconds < 1.0)
    {
        return QStringLiteral("%1 ms").arg(milliseconds, 0, 'f', 3);
    }
    if (milliseconds < 100.0)
    {
        return QStringLiteral("%1 ms").arg(milliseconds, 0, 'f', 2);
    }
    return QStringLiteral("%1 ms").arg(milliseconds, 0, 'f', 1);
}
