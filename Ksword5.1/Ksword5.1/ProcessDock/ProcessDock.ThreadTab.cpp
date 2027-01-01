#include "ProcessDock.h"
#include "ProcessProgressStrips.h"     // 线程枚举的页内进度轮次句柄与后台阶段投递。
#include "../UI/InlineProgressRun.h"   // 按槽位创建/查找页内进度行。
#include "../UI/TableContextMenu.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/ThemeBinding.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/PageControlStyle.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/TablePresentation.h"
#include "../UI/ThemeAccentIcon.h"     // 整机动作入口图标：按共享 Danger 语义色绘制。
#include "ThreadAffinityMenu.h"
#include "ThreadStackWindow.h"
#include "KernelDumpStackWindow.h"
#include "ThreadDetailWindow.h"

#include "../Internationalization/LanguageManager.h"

#include "../ArkDriverClient/ArkDriverClient.h"
#include "../Framework/DestructiveActionConfirmation.h"
#include "../UI/TableInteractionSupport.h"
#include "../theme.h"

#include <QAbstractItemView>
#include <QAbstractTableModel>
#include <QElapsedTimer>
#include <QScrollBar>
#include <QApplication>
#include <QBrush>
#include <QChar>
#include <QClipboard>
#include <QColor>
#include <QComboBox>
#include <QEvent>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMetaObject>
#include <QMessageBox>
#include <QPushButton>
#include "../UI/SegmentedControl.h"
#include <QRunnable>
#include <QSignalBlocker>
#include <QSizePolicy>
#include <QThreadPool>
#include <QTimer>
#include <QTreeView>
#include <QVariant>
#include <QVBoxLayout>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <functional>
#include <limits>
#include <memory>
#include <sstream>
#include <unordered_map>
#include <utility>

namespace
{
    // kThreadRefreshStripSlot：线程页工具行下方“线程枚举”进度行的槽位标识。
    constexpr const char* kThreadRefreshStripSlot = "process_thread_refresh";
    constexpr const char* ThreadProjectionExposureProperty = "ksword_thread_projection_exposed";
    bool threadProjectionExposed(const QTreeView* table)
    {
        // A spontaneous Hide can leave QWidget::isVisible() true while minimized.
        return table != nullptr && table->isVisible() &&
            table->property(ThreadProjectionExposureProperty).toBool() && !table->window()->isMinimized();
    }

    // Actual Show/Hide exposure is independent of the logical QWidget visibility bit.
    class ThreadPageShowFilter final : public QObject
    {
    public:
        ThreadPageShowFilter(std::function<void()> onShow, std::function<void()> onHide, QObject* parent)
            : QObject(parent), m_onShow(std::move(onShow)), m_onHide(std::move(onHide))
        {
        }

    protected:
        bool eventFilter(QObject* watched, QEvent* event) override
        {
            if (event->type() == QEvent::Show)
            {
                watched->setProperty(ThreadProjectionExposureProperty, true);
                // Restore can deliver Show before the top-level minimized state settles.
                QTimer::singleShot(0, this, m_onShow);
            }
            else if (event->type() == QEvent::Hide)
            {
                watched->setProperty(ThreadProjectionExposureProperty, false);
                m_onHide();
            }
            return false;
        }

    private:
        std::function<void()> m_onShow;
        std::function<void()> m_onHide;
    };

    using ThreadSnapshot = std::shared_ptr<const std::vector<ks::process::SystemThreadRecord>>;

    // Flat, immutable projection: all rows/columns remain addressable without 32 item cells per row.
    class ThreadSnapshotModel final : public QAbstractTableModel
    {
    public:
        struct Projection
        {
            ThreadSnapshot records;
            std::vector<std::size_t> rows;
            std::unordered_map<std::string, int> rowByIdentity;
            std::function<QVariant(const ks::process::SystemThreadRecord&, int, int)> value;
        };

        ThreadSnapshotModel(QStringList headers, std::function<void()> requestSort, QObject* parent)
            : QAbstractTableModel(parent), m_headers(std::move(headers)), m_requestSort(std::move(requestSort))
        {
        }

        ~ThreadSnapshotModel() override
        {
            if (m_cancelled != nullptr) m_cancelled->store(true, std::memory_order_relaxed);
            retire(std::move(m_projection));
        }

        void setCancellation(std::shared_ptr<std::atomic<bool>> cancelled)
        {
            m_cancelled = std::move(cancelled);
        }

        int rowCount(const QModelIndex& parent = {}) const override
        {
            return parent.isValid() || m_projection == nullptr
                ? 0 : static_cast<int>(m_projection->rows.size());
        }

        int columnCount(const QModelIndex& parent = {}) const override
        {
            return parent.isValid() ? 0 : static_cast<int>(m_headers.size());
        }

        QVariant headerData(int section, Qt::Orientation orientation, int role) const override
        {
            if (role == Qt::DisplayRole && orientation == Qt::Horizontal &&
                section >= 0 && section < m_headers.size())
            {
                return ks::i18n::displayText(m_headers.at(section));
            }
            return QAbstractTableModel::headerData(section, orientation, role);
        }

        const ks::process::SystemThreadRecord* record(const QModelIndex& index) const
        {
            if (!index.isValid() || index.model() != this || m_projection == nullptr ||
                index.row() < 0 || index.row() >= rowCount())
            {
                return nullptr;
            }
            return &m_projection->records->at(m_projection->rows.at(index.row()));
        }

        const ks::process::SystemThreadRecord* recordByIdentity(
            std::uint32_t pid, std::uint32_t tid, std::uint64_t createTime) const
        {
            if (m_projection == nullptr)
            {
                return nullptr;
            }
            const auto found = m_projection->rowByIdentity.find(
                ks::process::BuildThreadIdentityKey(pid, tid, createTime));
            return found == m_projection->rowByIdentity.end() ? nullptr : record(index(found->second, 0));
        }

        QModelIndex indexByIdentity(const std::string& identity, int column) const
        {
            if (m_projection == nullptr)
            {
                return {};
            }
            const auto found = m_projection->rowByIdentity.find(identity);
            return found == m_projection->rowByIdentity.end() ? QModelIndex{} : index(found->second, column);
        }

        QVariant data(const QModelIndex& index, int role) const override
        {
            const auto* source = record(index);
            return source == nullptr ? QVariant{} : m_projection->value(*source, index.column(), role);
        }

        void sort(int, Qt::SortOrder) override
        {
            // QTreeView has already recorded the requested sort indicator. Build a new complete
            // projection, keeping the currently displayed snapshot usable until it is ready.
            if (!m_replacing) m_requestSort();
        }

        void replace(std::shared_ptr<Projection> projection)
        {
            m_replacing = true;
            beginResetModel();
            auto retired = std::move(m_projection);
            m_projection = std::move(projection);
            endResetModel();
            m_replacing = false;
            retire(std::move(retired));
        }

    private:
        static void retire(std::shared_ptr<Projection> projection)
        {
            if (projection != nullptr && !QCoreApplication::closingDown())
            {
                // Last references to old large record vectors are released away from the GUI.
                QThreadPool::globalInstance()->start(QRunnable::create(
                    [projection = std::move(projection)]() {}));
            }
        }

        QStringList m_headers;
        std::function<void()> m_requestSort;
        std::shared_ptr<Projection> m_projection;
        std::shared_ptr<std::atomic<bool>> m_cancelled;
        bool m_replacing = false;
    };

    struct ThreadProjectionRow
    {
        std::size_t source = 0;
        QString sortText;
    };

    struct ThreadProjectionWork
    {
        std::shared_ptr<ThreadSnapshotModel::Projection> projection;
        std::vector<ThreadProjectionRow> rows;
        std::size_t cursor = 0;
        std::shared_ptr<std::atomic<bool>> cancelled;
    };

    struct ThreadProjectionCancelled {};


    // 线程页表头：强调线程基础身份、调度状态与时间统计。
    const QStringList ThreadTableHeaders{
        "TID",
        "PID",
        "进程",
        "类别",
        "启动地址",
        "Win32Start",
        "TEB",
        "UserStackBase",
        "UserStackLimit",
        "KernelStack",
        "KStackBase",
        "KStackLimit",
        "InitialStack",
        "ReadOps",
        "WriteOps",
        "OtherOps",
        "ReadBytes",
        "WriteBytes",
        "OtherBytes",
        "R0状态",
        "动态优先级",
        "基础优先级",
        "线程状态",
        "等待原因",
        "Kernel(ms)",
        "User(ms)",
        "CPU累计(ms)",
        "WaitTick",
        "上下文切换",
        "创建时间",
        "进程路径",
        "CPU占用"
    };

    // 线程页图标常量：统一从 qrc alias 读取，避免硬编码磁盘路径。
    constexpr const char* IconThreadTab = ":/Icon/process_threads.svg";
    constexpr const char* IconThreadRefresh = ":/Icon/process_refresh.svg";

    // ThreadIdentityKey：按 PID/TID 合并 R3 基础线程与 R0 KTHREAD 扩展。
    struct ThreadIdentityKey
    {
        std::uint32_t processId = 0;
        std::uint32_t threadId = 0;

        bool operator==(const ThreadIdentityKey& other) const noexcept
        {
            return processId == other.processId && threadId == other.threadId;
        }
    };

    // ThreadIdentityKeyHash：为 unordered_map 提供轻量哈希。
    struct ThreadIdentityKeyHash
    {
        std::size_t operator()(const ThreadIdentityKey& key) const noexcept
        {
            const std::uint64_t combined =
                (static_cast<std::uint64_t>(key.processId) << 32U) |
                static_cast<std::uint64_t>(key.threadId);
            return std::hash<std::uint64_t>{}(combined);
        }
    };

    // hexPointerText 作用：统一格式化地址；不可用地址按调用方要求显示 Unavailable。
    QString hexPointerText(const std::uint64_t addressValue, const bool zeroAsUnavailable)
    {
        if (zeroAsUnavailable && addressValue == 0U)
        {
            return QStringLiteral("Unavailable");
        }
        // 补零到 16 位：表格按显示文本排序，不补零时 "0x7FF..." 会排在
        // "0xFFFF..." 之后、长短不一的地址也会乱序，与已补零的对象类型/
        // SSDT/内核 Hook 等页面表现相反。
        // toUpper 只作用于十六进制位，避免把前缀一起写成 "0X"。
        return QStringLiteral("0x%1")
            .arg(QString::number(static_cast<qulonglong>(addressValue), 16)
                     .rightJustified(16, QChar('0'))
                     .toUpper());
    }

    // threadR0StatusText 作用：把共享协议状态转换为线程表短文本。
    QString threadR0StatusText(const std::uint32_t statusValue)
    {
        switch (statusValue)
        {
        case KSWORD_ARK_THREAD_R0_STATUS_OK:
            return QStringLiteral("OK");
        case KSWORD_ARK_THREAD_R0_STATUS_PARTIAL:
            return QStringLiteral("Partial");
        case KSWORD_ARK_THREAD_R0_STATUS_DYNDATA_MISSING:
            return QStringLiteral("DynData missing");
        case KSWORD_ARK_THREAD_R0_STATUS_READ_FAILED:
            return QStringLiteral("Read failed");
        default:
            return QStringLiteral("Unavailable");
        }
    }

    // threadR0CrossViewStatusText 作用：
    // - 输入 threadRecord：R3 基础线程与 R0 线程扩展合并后的记录；
    // - 处理：优先呈现内核对照发现的可疑状态，再回退普通 R0 字段读取状态；
    // - 返回：线程表“R0状态”列文本；只在内核枚举中出现的线程标为“仅内核可见”，
    //   所属进程被隐藏时追加说明。列搜索与 tooltip 诊断也复用这里的文本。
    // 调用方式：threadR0CrossViewStatusText(threadRecord)，与 threadClassText 在同一线程上下文调用。
    QString threadR0CrossViewStatusText(const ks::process::SystemThreadRecord& threadRecord)
    {
        // hiddenFromActiveThreadList：驱动对照发现该线程不在进程的活动线程链表里。
        const bool hiddenFromActiveThreadList =
            (threadRecord.r0ThreadFlags & KSWORD_ARK_THREAD_FLAG_HIDDEN_FROM_ACTIVE_THREAD_LIST) != 0U;
        // ownerProcessHidden：驱动对照发现该线程的所属进程从进程链表里被摘除。
        const bool ownerProcessHidden =
            (threadRecord.r0ThreadFlags & KSWORD_ARK_THREAD_FLAG_OWNER_PROCESS_HIDDEN) != 0U;

        // 普通枚举看不到、只有内核枚举能看到的线程：用短词说明可见范围，必要时带上所属进程状态。
        if (threadRecord.isR0OnlyThread || hiddenFromActiveThreadList)
        {
            return ownerProcessHidden
                ? ks::i18n::contextText(
                    QStringLiteral("process.thread.r0_status.kernel_only_owner_hidden"),
                    QStringLiteral("仅内核可见，所属进程被隐藏"))
                : ks::i18n::contextText(
                    QStringLiteral("process.thread.r0_status.kernel_only"),
                    QStringLiteral("仅内核可见"));
        }
        // 线程本身可见、但所属进程被隐藏。
        if (ownerProcessHidden)
        {
            return ks::i18n::contextText(
                QStringLiteral("process.thread.r0_status.owner_hidden"),
                QStringLiteral("所属进程被隐藏"));
        }
        return threadR0StatusText(threadRecord.r0ThreadStatus);
    }

    // isSystemThreadRecord：System 进程（固定 PID 4）承载 PsCreateSystemThread 创建的内核线程。
    bool isSystemThreadRecord(const ks::process::SystemThreadRecord& threadRecord)
    {
        return threadRecord.ownerPid == 4U;
    }

    // threadClassText：ActiveExWorker 的 present 位用于区分 false 与 DynData 不可用。
    QString threadClassText(const ks::process::SystemThreadRecord& threadRecord)
    {
        const bool workerKnown =
            (threadRecord.r0ThreadFieldFlags & KSWORD_ARK_THREAD_FIELD_ACTIVE_EX_WORKER_PRESENT) != 0U;
        const bool activeWorker =
            (threadRecord.r0ThreadFlags & KSWORD_ARK_THREAD_FLAG_ACTIVE_EX_WORKER) != 0U;
        if (workerKnown && activeWorker)
        {
            return ks::i18n::contextText(
                QStringLiteral("process.thread.class.worker"),
                QStringLiteral("工作线程"));
        }
        if (isSystemThreadRecord(threadRecord))
        {
            return workerKnown
                ? ks::i18n::contextText(
                    QStringLiteral("process.thread.class.system"),
                    QStringLiteral("系统线程"))
                : ks::i18n::contextText(
                    QStringLiteral("process.thread.class.system_unknown"),
                    QStringLiteral("系统线程（Worker未知）"));
        }
        return workerKnown
            ? ks::i18n::contextText(
                QStringLiteral("process.thread.class.regular"),
                QStringLiteral("普通线程"))
            : ks::i18n::contextText(
                QStringLiteral("process.thread.class.regular_unknown"),
                QStringLiteral("普通线程（Worker未知）"));
    }

    // threadDynFieldSourceText 作用：
    // - 输入 sourceValue：KSW_DYN_FIELD_SOURCE_* 字段来源枚举；
    // - 处理：把 R0 返回的来源值转换为 tooltip 可读文本；
    // - 返回：稳定 UI 文本，未知值保留原始数字以便诊断协议漂移。
    QString threadDynFieldSourceText(const std::uint32_t sourceValue)
    {
        switch (sourceValue)
        {
        case KSW_DYN_FIELD_SOURCE_SYSTEM_INFORMER:
            return QStringLiteral("System Informer DynData");
        case KSW_DYN_FIELD_SOURCE_RUNTIME_PATTERN:
            return QStringLiteral("Runtime pattern");
        case KSW_DYN_FIELD_SOURCE_KSWORD_EXTRA_TABLE:
            return QStringLiteral("Ksword extra table");
        case KSW_DYN_FIELD_SOURCE_PDB_PROFILE:
            return QStringLiteral("PDB profile");
        case KSW_DYN_FIELD_SOURCE_UNAVAILABLE:
            return QStringLiteral("Unavailable");
        default:
            return QStringLiteral("Unknown(%1)").arg(sourceValue);
        }
    }

    // threadIoMessageText 作用：
    // - 输入：ArkDriverClient 返回的线程枚举 io.message；
    // - 处理：把 DeviceIoControl/unsupported/capability/buffer 等底层文本转为人读说明；
    // - 返回：适合线程页状态栏、诊断文本和日志展示的短文本。
    QString threadIoMessageText(const QString& rawMessageText)
    {
        const QString trimmedText = rawMessageText.trimmed();
        if (trimmedText.isEmpty())
        {
            return QStringLiteral("驱动未返回额外说明。");
        }

        const QString lowerText = trimmedText.toLower();
        if (lowerText.contains(QStringLiteral("deviceiocontrol")))
        {
            return QStringLiteral("驱动线程枚举接口调用失败或当前驱动版本不匹配。");
        }
        if (lowerText.contains(QStringLiteral("unsupported")) ||
            lowerText.contains(QStringLiteral("not supported")) ||
            lowerText.contains(QStringLiteral("status=0xc00000bb")))
        {
            // 驱动版本不支持请求的线程功能：线程枚举与 R0 挂起/恢复/结束的结果都会走到这里，
            // 文案只写“这项功能”不点名具体接口，并给出更新驱动的出路。
            return QStringLiteral("当前驱动不支持这项内核线程功能，请更新驱动后重试。");
        }
        if (lowerText.contains(QStringLiteral("dyndata")) ||
            lowerText.contains(QStringLiteral("capability")))
        {
            return QStringLiteral("DynData 动态偏移能力未满足，线程 R0 扩展字段暂不可用。");
        }
        if (lowerText.contains(QStringLiteral("buffer")) &&
            (lowerText.contains(QStringLiteral("small")) || lowerText.contains(QStringLiteral("trunc"))))
        {
            return QStringLiteral("驱动返回缓冲区不足，线程枚举结果可能被截断。");
        }
        return trimmedText;
    }

    // threadIoMessageStdString 作用：
    // - 输入：ArkDriverClient 的 std::string 原始消息；
    // - 处理：复用 threadIoMessageText 归一化，再转回 UTF-8；
    // - 返回：兼容旧 diagnosticTextOut 拼接管线的 std::string。
    std::string threadIoMessageStdString(const std::string& rawMessageText)
    {
        return threadIoMessageText(QString::fromStdString(rawMessageText)).toStdString();
    }

    // threadR0DiagnosticText 作用：
    // - 选中线程或悬停 R0 状态列时展示字段来源与原始偏移；
    // - Phase 3 暂不新增详情页，先用状态栏/tooltip 暴露诊断信息。
    QString threadR0DiagnosticText(const ks::process::SystemThreadRecord& threadRecord)
    {
        auto offsetText = [](const std::uint32_t offsetValue) -> QString {
            if (offsetValue == KSWORD_ARK_PROCESS_OFFSET_UNAVAILABLE)
            {
                return QStringLiteral("Unavailable");
            }
            return QStringLiteral("0x%1").arg(offsetValue, 0, 16).toUpper();
        };

        QStringList offsetParts;
        offsetParts
            << QStringLiteral("Initial=%1").arg(offsetText(threadRecord.r0KtInitialStackOffset))
            << QStringLiteral("StackLimit=%1").arg(offsetText(threadRecord.r0KtStackLimitOffset))
            << QStringLiteral("StackBase=%1").arg(offsetText(threadRecord.r0KtStackBaseOffset))
            << QStringLiteral("KernelStack=%1").arg(offsetText(threadRecord.r0KtKernelStackOffset))
            << QStringLiteral("ReadOps=%1").arg(offsetText(threadRecord.r0KtReadOperationCountOffset))
            << QStringLiteral("WriteOps=%1").arg(offsetText(threadRecord.r0KtWriteOperationCountOffset))
            << QStringLiteral("OtherOps=%1").arg(offsetText(threadRecord.r0KtOtherOperationCountOffset))
            << QStringLiteral("ReadBytes=%1").arg(offsetText(threadRecord.r0KtReadTransferCountOffset))
            << QStringLiteral("WriteBytes=%1").arg(offsetText(threadRecord.r0KtWriteTransferCountOffset))
            << QStringLiteral("OtherBytes=%1").arg(offsetText(threadRecord.r0KtOtherTransferCountOffset));

        return QStringLiteral("R0=%1 | Flags=0x%2 | StackSource=%3 | IoSource=%4 | Cap=0x%5 | Offsets: %6")
            .arg(threadR0CrossViewStatusText(threadRecord))
            .arg(static_cast<qulonglong>(threadRecord.r0ThreadFlags), 0, 16)
            .arg(threadDynFieldSourceText(threadRecord.r0StackFieldSource))
            .arg(threadDynFieldSourceText(threadRecord.r0IoFieldSource))
            .arg(static_cast<qulonglong>(threadRecord.r0ThreadDynDataCapabilityMask), 0, 16)
            .arg(offsetParts.join(QStringLiteral(", ")));
    }

    // mergeThreadR0Entry 作用：把 ArkDriverClient 解析后的 R0 行覆盖到 R3 线程记录中。
    void mergeThreadR0Entry(
        ks::process::SystemThreadRecord& threadRecord,
        const ksword::ark::ThreadEntry& r0Entry)
    {
        threadRecord.r0ThreadFlags = r0Entry.flags;
        threadRecord.r0ThreadFieldFlags = r0Entry.fieldFlags;
        threadRecord.r0ThreadStatus = r0Entry.r0Status;
        threadRecord.r0StackFieldSource = r0Entry.stackFieldSource;
        threadRecord.r0IoFieldSource = r0Entry.ioFieldSource;
        threadRecord.r0InitialStack = r0Entry.initialStack;
        threadRecord.r0StackLimit = r0Entry.stackLimit;
        threadRecord.r0StackBase = r0Entry.stackBase;
        threadRecord.r0KernelStack = r0Entry.kernelStack;
        threadRecord.r0ReadOperationCount = r0Entry.readOperationCount;
        threadRecord.r0WriteOperationCount = r0Entry.writeOperationCount;
        threadRecord.r0OtherOperationCount = r0Entry.otherOperationCount;
        threadRecord.r0ReadTransferCount = r0Entry.readTransferCount;
        threadRecord.r0WriteTransferCount = r0Entry.writeTransferCount;
        threadRecord.r0OtherTransferCount = r0Entry.otherTransferCount;
        threadRecord.r0KtInitialStackOffset = r0Entry.ktInitialStackOffset;
        threadRecord.r0KtStackLimitOffset = r0Entry.ktStackLimitOffset;
        threadRecord.r0KtStackBaseOffset = r0Entry.ktStackBaseOffset;
        threadRecord.r0KtKernelStackOffset = r0Entry.ktKernelStackOffset;
        threadRecord.r0KtReadOperationCountOffset = r0Entry.ktReadOperationCountOffset;
        threadRecord.r0KtWriteOperationCountOffset = r0Entry.ktWriteOperationCountOffset;
        threadRecord.r0KtOtherOperationCountOffset = r0Entry.ktOtherOperationCountOffset;
        threadRecord.r0KtReadTransferCountOffset = r0Entry.ktReadTransferCountOffset;
        threadRecord.r0KtWriteTransferCountOffset = r0Entry.ktWriteTransferCountOffset;
        threadRecord.r0KtOtherTransferCountOffset = r0Entry.ktOtherTransferCountOffset;
        threadRecord.r0ThreadDynDataCapabilityMask = r0Entry.dynDataCapabilityMask;
    }

    // mergeThreadR0Snapshot 作用：
    // - R3 基础线程列表一定先保留；
    // - 驱动缺失或 IOCTL 失败时仅追加诊断，不清空 R3 结果；
    // - 成功时按 PID/TID 合并 KTHREAD 栈字段和 I/O counter。
    bool mergeThreadR0Snapshot(
        std::vector<ks::process::SystemThreadRecord>& threadList,
        std::string* diagnosticTextOut)
    {
        const ksword::ark::DriverClient driverClient;
        const ksword::ark::ThreadEnumResult r0Result =
            driverClient.enumerateThreads(
                KSWORD_ARK_ENUM_THREAD_FLAG_INCLUDE_ALL | KSWORD_ARK_ENUM_THREAD_FLAG_SCAN_CID_TABLE);
        if (!r0Result.io.ok)
        {
            if (diagnosticTextOut != nullptr)
            {
                if (!diagnosticTextOut->empty())
                {
                    *diagnosticTextOut += " | ";
                }
                *diagnosticTextOut += "R0 thread extension unavailable: " + threadIoMessageStdString(r0Result.io.message);
            }
            return false;
        }

        std::unordered_map<ThreadIdentityKey, const ksword::ark::ThreadEntry*, ThreadIdentityKeyHash> r0ByThread;
        r0ByThread.reserve(r0Result.entries.size());
        std::unordered_map<std::uint32_t, const ksword::ark::ThreadEntry*> r0OnlyByTid;
        for (const ksword::ark::ThreadEntry& r0Entry : r0Result.entries)
        {
            if (r0Entry.threadId == 0U)
            {
                continue;
            }
            r0ByThread.insert_or_assign(
                ThreadIdentityKey{ r0Entry.processId, r0Entry.threadId },
                &r0Entry);
            if ((r0Entry.flags & KSWORD_ARK_THREAD_FLAG_HIDDEN_FROM_ACTIVE_THREAD_LIST) != 0U)
            {
                r0OnlyByTid.insert_or_assign(r0Entry.threadId, &r0Entry);
            }
        }

        const std::size_t r3BaseThreadCount = threadList.size();
        std::size_t mergedCount = 0;
        for (ks::process::SystemThreadRecord& threadRecord : threadList)
        {
            const auto r0It = r0ByThread.find(ThreadIdentityKey{ threadRecord.ownerPid, threadRecord.threadId });
            if (r0It == r0ByThread.end() || r0It->second == nullptr)
            {
                continue;
            }
            mergeThreadR0Entry(threadRecord, *(r0It->second));
            ++mergedCount;
        }

        std::size_t appendedR0OnlyCount = 0;
        for (const auto& r0OnlyPair : r0OnlyByTid)
        {
            const ksword::ark::ThreadEntry* r0OnlyEntry = r0OnlyPair.second;
            if (r0OnlyEntry == nullptr)
            {
                continue;
            }

            const bool alreadyPresent = std::any_of(
                threadList.begin(),
                threadList.end(),
                [r0OnlyEntry](const ks::process::SystemThreadRecord& threadRecord)
                {
                    return threadRecord.threadId == r0OnlyEntry->threadId &&
                        threadRecord.ownerPid == r0OnlyEntry->processId;
                });
            if (alreadyPresent)
            {
                continue;
            }

            ks::process::SystemThreadRecord threadRecord{};
            threadRecord.threadId = r0OnlyEntry->threadId;
            threadRecord.ownerPid = r0OnlyEntry->processId;
            threadRecord.ownerProcessName = "Unknown";
            threadRecord.priority = std::numeric_limits<int>::min();
            threadRecord.basePriority = std::numeric_limits<int>::min();
            threadRecord.threadState = std::numeric_limits<std::uint32_t>::max();
            threadRecord.waitReason = std::numeric_limits<std::uint32_t>::max();
            threadRecord.r0ThreadFlags = r0OnlyEntry->flags;
            threadRecord.isR0OnlyThread = true;
            mergeThreadR0Entry(threadRecord, *r0OnlyEntry);
            threadList.push_back(std::move(threadRecord));
            ++appendedR0OnlyCount;
        }

        if (diagnosticTextOut != nullptr)
        {
            if (!diagnosticTextOut->empty())
            {
                *diagnosticTextOut += " | ";
            }
            std::ostringstream stream;
            stream << "R0 thread extension merged: " << mergedCount
                << "/" << r3BaseThreadCount
                << ", r0OnlyAppended=" << appendedR0OnlyCount
                << ", " << threadIoMessageStdString(r0Result.io.message);
            *diagnosticTextOut += stream.str();
        }
        return true;
    }

    // buildThreadStackTargetFromRecord 作用：
    // - 用线程列表的一行快照构造调用栈目标；“查看调用栈”“线程详细信息”“内核转储调用栈”共用这一份规则，
    //   保证几个入口拿到的 PID/TID/创建时间/栈边界完全一致；
    // - 所属进程的映像路径和创建时间从进程缓存里按 PID 查找。
    // 调用方式：ProcessDock 成员函数传入线程记录和 m_cacheByIdentity，例如
    //   buildThreadStackTargetFromRecord(*threadRecord, m_cacheByIdentity)。
    // 模板参数 ProcessCacheMap：进程缓存容器类型，由调用点推导；元素的 second 需带 record.pid / record.imagePath /
    //   record.creationTime100ns 三个字段。
    // 参数 threadRecord：线程列表中的一条线程快照。
    // 参数 processCache：进程缓存，用来补齐所属进程的路径和创建时间。
    // 返回：填好身份、地址与栈边界字段的 ThreadStackTarget；缓存里找不到所属进程时路径为空、进程创建时间为 0。
    template <typename ProcessCacheMap>
    ThreadStackTarget buildThreadStackTargetFromRecord(
        const ks::process::SystemThreadRecord& threadRecord,
        const ProcessCacheMap& processCache)
    {
        // 线程自身的身份、起始地址与用户栈边界直接取自线程快照。
        ThreadStackTarget target{}; // target：交给调用栈窗口的目标描述。
        target.processId = threadRecord.ownerPid;
        target.threadId = threadRecord.threadId;
        target.threadCreationTime100ns = threadRecord.createTime100ns;
        target.processName = QString::fromStdString(threadRecord.ownerProcessName);
        target.startAddress = threadRecord.startAddress;
        target.win32StartAddress = threadRecord.win32StartAddress;
        target.tebBaseAddress = threadRecord.tebBaseAddress;
        target.userStackBase = threadRecord.stackBase;
        target.userStackLimit = threadRecord.stackLimit;

        // R0 KTHREAD 栈字段只作为内核栈边界诊断展示。
        target.r0KernelStack = threadRecord.r0KernelStack;
        target.r0StackBase = threadRecord.r0StackBase;
        target.r0StackLimit = threadRecord.r0StackLimit;
        target.r0InitialStack = threadRecord.r0InitialStack;
        target.r0ThreadStatus = threadRecord.r0ThreadStatus;
        target.r0CapabilityMask = threadRecord.r0ThreadDynDataCapabilityMask;

        // 所属进程的路径与创建时间：取第一条同 PID 且带映像路径的缓存项。
        for (const auto& cachePair : processCache)
        {
            if (cachePair.second.record.pid == threadRecord.ownerPid &&
                !cachePair.second.record.imagePath.empty())
            {
                target.processPath = QString::fromStdString(cachePair.second.record.imagePath);
                target.processCreationTime100ns = cachePair.second.record.creationTime100ns;
                break;
            }
        }
        return target;
    }
}

int ProcessDock::toThreadColumnIndex(const ThreadTableColumn column)
{
    return static_cast<int>(column);
}

void ProcessDock::initializeThreadPage()
{
    // 线程页结构：
    // 1) 顶部操作栏（刷新按钮 + 搜索框 + 状态）；
    // 2) 下方线程表格（支持排序、右键动作）。
    m_threadPage = new QWidget(this);
    m_threadPageLayout = new QVBoxLayout(m_threadPage);
    // 页签与工具带连续，内部结果间距由页面布局保持。
    // 与进程页共用Tab框架的四边6px留白，工具条和表格保持原有区内间距。
    m_threadPageLayout->setContentsMargins(0, 0, 0, 0);
    m_threadPageLayout->setSpacing(6);

    // 顶部操作栏控件：全部采用图标按钮 + Tooltip。
    // 筛选与列视图共用紧凑工具底面，和下面的线程结果清楚分区。
    QWidget* const threadToolbar = new QWidget(m_threadPage);
    ks::ui::StylePrimaryToolbar(threadToolbar);
    m_threadTopLayout = new QHBoxLayout(threadToolbar);
    m_threadTopLayout->setContentsMargins(8, 4, 8, 4);
    m_threadTopLayout->setSpacing(8);

    m_threadRefreshButton = new QPushButton(QIcon(IconThreadRefresh), "", m_threadPage);
    // 逐页引导目标：线程列表刷新按钮。
    m_threadRefreshButton->setProperty("ks_tour_target", QStringLiteral("ks_process_thread_refresh"));
    KswordTheme::ApplyCompactIconButtonMetrics(m_threadRefreshButton);
    m_threadRefreshButton->setToolTip("刷新系统线程列表（优先 NtQuerySystemInformation）");
    ks::ui::ApplyFlatButtonTheme(m_threadRefreshButton,
        ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);

    // A/B 按钮必须相邻：A 默认高亮，B 提供地址与 R0 诊断列。
    m_threadColumnPresetWidget = new QWidget(m_threadPage);
    m_threadColumnPresetLayout = new QHBoxLayout(m_threadColumnPresetWidget);
    m_threadColumnPresetLayout->setContentsMargins(0, 0, 0, 0);
    m_threadColumnPresetLayout->setSpacing(0);
    m_threadColumnPresetAButton = new QPushButton(QStringLiteral("A"), m_threadColumnPresetWidget);
    m_threadColumnPresetBButton = new QPushButton(QStringLiteral("B"), m_threadColumnPresetWidget);
    m_threadColumnPresetAButton->setCheckable(true);
    m_threadColumnPresetBButton->setCheckable(true);
    m_threadColumnPresetLayout->addWidget(m_threadColumnPresetAButton);
    m_threadColumnPresetLayout->addWidget(m_threadColumnPresetBButton);
    ks::ui::InstallSegmentedButtons(m_threadColumnPresetLayout, {m_threadColumnPresetAButton, m_threadColumnPresetBButton});
    ks::ui::NormalizeToolbarRow(m_threadColumnPresetLayout, 0);
    ks::i18n::LanguageManager::instance().bindToolTip(
        m_threadColumnPresetAButton,
        QStringLiteral("process.thread.columns.preset_a.tooltip"),
        QStringLiteral("线程列预设 A：调度概览"));
    ks::i18n::LanguageManager::instance().bindToolTip(
        m_threadColumnPresetBButton,
        QStringLiteral("process.thread.columns.preset_b.tooltip"),
        QStringLiteral("线程列预设 B：地址与 R0 诊断"));

    m_threadScopeCombo = new QComboBox(m_threadPage);
    // 逐页引导目标：线程类别筛选下拉框。
    m_threadScopeCombo->setProperty("ks_tour_target", QStringLiteral("ks_process_thread_scope"));
    m_threadScopeCombo->addItem(QStringLiteral("全部线程"), static_cast<int>(ThreadScopeFilter::All));
    m_threadScopeCombo->addItem(QStringLiteral("系统线程"), static_cast<int>(ThreadScopeFilter::System));
    m_threadScopeCombo->addItem(QStringLiteral("工作线程"), static_cast<int>(ThreadScopeFilter::Worker));
    ks::i18n::LanguageManager::instance().bindComboBoxItem(
        m_threadScopeCombo, 0, QStringLiteral("process.thread.scope.all"), QStringLiteral("全部线程"));
    ks::i18n::LanguageManager::instance().bindComboBoxItem(
        m_threadScopeCombo, 1, QStringLiteral("process.thread.scope.system"), QStringLiteral("系统线程"));
    ks::i18n::LanguageManager::instance().bindComboBoxItem(
        m_threadScopeCombo, 2, QStringLiteral("process.thread.scope.worker"), QStringLiteral("工作线程"));
    ks::i18n::LanguageManager::instance().bindToolTip(
        m_threadScopeCombo,
        QStringLiteral("process.thread.scope.tooltip"),
        QStringLiteral("按线程类别筛选；工作线程由 R0 DynData v4 的 _ETHREAD.ActiveExWorker 位识别"));
    m_threadScopeCombo->setMinimumWidth(112);
    // 范围选择明确登记完整底面，保留原筛选项与索引。
    ks::ui::StylePrimaryCombo(m_threadScopeCombo);
    ks::ui::StyleStandaloneInput(m_threadScopeCombo);

    m_threadSearchLineEdit = new QLineEdit(m_threadPage);
    // 线程结果树不经过通用表格搜索注册，保留原提示并明确接入搜索底面。
    m_threadSearchLineEdit->setClearButtonEnabled(true);
    m_threadSearchLineEdit->setPlaceholderText("搜索 TID / PID / 进程名 / 状态 / 启动地址");
    m_threadSearchLineEdit->setToolTip("过滤当前线程列表，不触发新的系统查询");
    ks::ui::StyleSearchField(m_threadSearchLineEdit);
    m_threadSearchLineEdit->setMaximumWidth(360);

    m_threadTopLayout->addWidget(m_threadRefreshButton);
    m_threadTopLayout->addWidget(m_threadColumnPresetWidget);
    m_threadTopLayout->addWidget(m_threadScopeCombo);
    m_threadTopLayout->addWidget(m_threadSearchLineEdit);
    m_threadTopLayout->addStretch(1);
    // A/B 预设仍贴合为一个选择控件，外层工具行统一高度与 8px 间距。
    ks::ui::NormalizeToolbarControl(m_threadColumnPresetAButton);
    ks::ui::NormalizeToolbarControl(m_threadColumnPresetBButton);
    ks::ui::NormalizeToolbarRow(m_threadTopLayout);
    m_threadPageLayout->addWidget(threadToolbar);
    // 线程枚举进度行：紧贴工具行下方，只在首次进入与手动刷新时出现，监控轮询不显示。
    ks::ui::EnsureInlineProgressSlot(m_threadPage, m_threadPageLayout, threadToolbar, kThreadRefreshStripSlot);

    // 线程表格保留树视图导航/列设置，单份快照按需提供单元数据。
    m_threadTable = new QTreeView(m_threadPage);
    m_threadTable->setModel(new ThreadSnapshotModel(ThreadTableHeaders,
        [this]() {
            if (m_threadSnapshotReady)
            {
                rebuildThreadTable();
            }
        }, m_threadTable));
    m_threadTable->setRootIsDecorated(false);
    m_threadTable->setItemsExpandable(false);
    m_threadTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_threadTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_threadTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_threadTable->setUniformRowHeights(true);
    m_threadTable->setAlternatingRowColors(true);
    m_threadTable->header()->setSortIndicator(
        toThreadColumnIndex(ThreadTableColumn::OwnerPid), Qt::AscendingOrder);
    m_threadTable->setSortingEnabled(true);
    m_threadTable->setContextMenuPolicy(Qt::CustomContextMenu);

    QHeaderView* threadHeaderView = m_threadTable->header();
    threadHeaderView->setSectionsMovable(true);
    threadHeaderView->setStretchLastSection(false);
    threadHeaderView->setContextMenuPolicy(Qt::CustomContextMenu);
    // 表头底色和圆角由共享外壳负责，保留原列尺寸、菜单和排序行为。
    ks::ui::ApplyTablePresentation(m_threadTable);

    m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::ThreadId), 90);
    m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::OwnerPid), 90);
    m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::ProcessName), 240);
    m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::ThreadClass), 150);
    m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::StartAddress), 140);
    m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::Win32StartAddress), 140);
    m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::TebBaseAddress), 140);
    m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::UserStackBase), 140);
    m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::UserStackLimit), 140);
    m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::KernelStack), 140);
    m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::KStackBase), 140);
    m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::KStackLimit), 140);
    m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::InitialStack), 140);
    m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::ReadOps), 100);
    m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::WriteOps), 100);
    m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::OtherOps), 100);
    m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::ReadBytes), 120);
    m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::WriteBytes), 120);
    m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::OtherBytes), 120);
    m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::ThreadR0Status), 130);
    m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::Priority), 96);
    m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::BasePriority), 96);
    m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::ThreadState), 140);
    m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::WaitReason), 170);
    m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::KernelTimeMs), 110);
    m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::UserTimeMs), 110);
    m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::CpuTimeMs), 120);
    m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::WaitTimeTick), 110);
    m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::ContextSwitches), 120);
    m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::CreateTime), 170);
    m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::ProcessPath), 360);
    m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::CpuPercent), 105);

    // Issue #33 指定默认使用 A；此处在所有初始列宽设置完成后应用隐藏集合。
    applyThreadColumnLayout(ThreadColumnLayout::PresetA);

    m_threadPageLayout->addWidget(m_threadTable, 1);
    registerNavigationTab(NavigationPage::Threads, m_sideTabWidget, m_threadPage, blueTintedIcon(IconThreadTab));
    refreshSideTabIconContrast();
}

void ProcessDock::applyThreadColumnLayout(const ThreadColumnLayout layout)
{
    if (m_threadTable == nullptr || layout == ThreadColumnLayout::Custom)
    {
        m_threadColumnLayout = layout;
        updateThreadColumnPresetButtons();
        return;
    }

    static constexpr std::array<ThreadTableColumn, 10> PresetAColumns{
        ThreadTableColumn::ThreadId,
        ThreadTableColumn::OwnerPid,
        ThreadTableColumn::ProcessName,
        ThreadTableColumn::ThreadClass,
        ThreadTableColumn::Priority,
        ThreadTableColumn::ThreadState,
        ThreadTableColumn::WaitReason,
        ThreadTableColumn::CpuTimeMs,
        ThreadTableColumn::CpuPercent,
        ThreadTableColumn::ContextSwitches
    };
    static constexpr std::array<ThreadTableColumn, 9> PresetBColumns{
        ThreadTableColumn::ThreadId,
        ThreadTableColumn::OwnerPid,
        ThreadTableColumn::ProcessName,
        ThreadTableColumn::ThreadClass,
        ThreadTableColumn::StartAddress,
        ThreadTableColumn::Win32StartAddress,
        ThreadTableColumn::TebBaseAddress,
        ThreadTableColumn::KernelStack,
        ThreadTableColumn::ThreadR0Status
    };
    const auto columnIsVisible = [layout](const ThreadTableColumn column) {
        if (layout == ThreadColumnLayout::PresetA)
        {
            return std::find(PresetAColumns.cbegin(), PresetAColumns.cend(), column) !=
                PresetAColumns.cend();
        }
        return std::find(PresetBColumns.cbegin(), PresetBColumns.cend(), column) !=
            PresetBColumns.cend();
    };

    m_threadApplyingColumnLayout = true;
    for (int columnIndex = 0; columnIndex < static_cast<int>(ThreadTableColumn::Count); ++columnIndex)
    {
        const ThreadTableColumn column = static_cast<ThreadTableColumn>(columnIndex);
        const bool visible = columnIsVisible(column);
        m_threadTable->setColumnHidden(columnIndex, !visible);
    }

    // 两套预设各自控制在约一屏宽度内，避免横向滚动才能看完核心信息。
    m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::ThreadId), 78);
    m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::OwnerPid), 78);
    m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::ProcessName), 180);
    m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::ThreadClass), 140);
    if (layout == ThreadColumnLayout::PresetA)
    {
        m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::Priority), 88);
        m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::ThreadState), 125);
        m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::WaitReason), 145);
        m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::CpuTimeMs), 105);
        m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::CpuPercent), 100);
        m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::ContextSwitches), 115);
    }
    else
    {
        m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::StartAddress), 132);
        m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::Win32StartAddress), 132);
        m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::TebBaseAddress), 132);
        m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::KernelStack), 132);
        m_threadTable->setColumnWidth(toThreadColumnIndex(ThreadTableColumn::ThreadR0Status), 130);
    }
    m_threadApplyingColumnLayout = false;
    m_threadColumnLayout = layout;
    updateThreadColumnPresetButtons();
}

void ProcessDock::clearThreadColumnPresetSelection()
{
    if (m_threadApplyingColumnLayout)
    {
        return;
    }
    m_threadColumnLayout = ThreadColumnLayout::Custom;
    updateThreadColumnPresetButtons();
}

void ProcessDock::updateThreadColumnPresetButtons()
{
    if (m_threadColumnPresetAButton == nullptr || m_threadColumnPresetBButton == nullptr)
    {
        return;
    }

    const QSignalBlocker presetABlocker(m_threadColumnPresetAButton);
    const QSignalBlocker presetBBlocker(m_threadColumnPresetBButton);
    // 分段宿主拥有圆角底面、选中滑块与前景；这里只同步原按钮状态，不能覆写其样式。
    m_threadColumnPresetAButton->setChecked(m_threadColumnLayout == ThreadColumnLayout::PresetA);
    m_threadColumnPresetBButton->setChecked(m_threadColumnLayout == ThreadColumnLayout::PresetB);
}

void ProcessDock::showThreadHeaderContextMenu(const QPoint& localPosition)
{
    if (m_threadTable == nullptr || m_threadTable->header() == nullptr)
    {
        return;
    }

    // 表头菜单显式使用不透明主题样式；每列均可独立显示/隐藏。
    QMenu columnMenu(m_threadTable);
    columnMenu.setStyleSheet(buildThreadContextMenuStyle());
    for (int columnIndex = 0; columnIndex < static_cast<int>(ThreadTableColumn::Count); ++columnIndex)
    {
        QAction* columnAction = columnMenu.addAction(
            ks::i18n::displayText(ThreadTableHeaders.value(columnIndex)));
        columnAction->setCheckable(true);
        columnAction->setChecked(!m_threadTable->isColumnHidden(columnIndex));
        connect(columnAction, &QAction::toggled, &columnMenu, [this, columnIndex](const bool visible)
            {
                m_threadTable->setColumnHidden(columnIndex, !visible);
                clearThreadColumnPresetSelection();
            });
    }
    columnMenu.exec(m_threadTable->header()->mapToGlobal(localPosition));
}

void ProcessDock::initializeThreadPageConnections()
{
    // 刷新按钮：用户主动刷新线程列表，忽略监控开关。
    if (m_threadRefreshButton != nullptr)
    {
        connect(m_threadRefreshButton, &QPushButton::clicked, this, [this]() {
            requestAsyncThreadRefresh(true);
        });
    }

    m_threadProjectionTimer = new QTimer(this);
    m_threadProjectionTimer->setSingleShot(true);
    connect(m_threadProjectionTimer, &QTimer::timeout, this, [this]() {
        if (m_threadProjectionDirty)
        {
            rebuildThreadTable();
        }
    });
    if (m_threadTable != nullptr)
    {
        m_threadPageVisibilityFilter = new ThreadPageShowFilter(
            [this]() { activateThreadPage(); },
            [this]() {
                if (m_threadProjectionInProgress)
                {
                    cancelThreadProjection();
                    m_threadProjectionDirty = true;
                }
            }, this);
        m_threadTable->setProperty(ThreadProjectionExposureProperty,
            m_threadTable->isVisible() && !m_threadTable->window()->isMinimized());
        m_threadTable->installEventFilter(m_threadPageVisibilityFilter);
    }

    // 合并连续输入；仅投影最近一次缓存，不触发系统调用。
    if (m_threadSearchLineEdit != nullptr)
    {
        connect(m_threadSearchLineEdit, &QLineEdit::textChanged, this, [this](const QString&) {
            cancelThreadProjection();
            m_threadProjectionDirty = true;
            m_threadProjectionTimer->start(120);
        });
    }

    // 类别筛选：仅过滤当前线程快照，避免因切换筛选器重复请求 R0。
    if (m_threadScopeCombo != nullptr)
    {
        connect(m_threadScopeCombo, QOverload<int>::of(&QComboBox::currentIndexChanged), this, [this](int) {
            cancelThreadProjection();
            m_threadProjectionDirty = true;
            m_threadProjectionTimer->start(0);
        });
    }

    if (m_threadColumnPresetAButton != nullptr)
    {
        connect(m_threadColumnPresetAButton, &QPushButton::clicked, this, [this]() {
            applyThreadColumnLayout(ThreadColumnLayout::PresetA);
        });
    }
    if (m_threadColumnPresetBButton != nullptr)
    {
        connect(m_threadColumnPresetBButton, &QPushButton::clicked, this, [this]() {
            applyThreadColumnLayout(ThreadColumnLayout::PresetB);
        });
    }

    // 线程表右键菜单：挂起/恢复/结束线程 + 转到进程详情。
    if (m_threadTable != nullptr)
    {
        connect(m_threadTable, &QTreeView::customContextMenuRequested, this, [this](const QPoint& localPosition) {
            showThreadTableContextMenu(localPosition);
        });

        QHeaderView* threadHeader = m_threadTable->header();
        connect(threadHeader, &QHeaderView::customContextMenuRequested, this, [this](const QPoint& localPosition) {
            showThreadHeaderContextMenu(localPosition);
        });
        connect(threadHeader, &QHeaderView::sectionMoved, this, [this](int, int, int) {
            clearThreadColumnPresetSelection();
        });
        connect(threadHeader, &QHeaderView::sectionResized, this, [this](int, int, int) {
            clearThreadColumnPresetSelection();
        });
    }
}

void ProcessDock::activateThreadPage()
{
    if (!threadProjectionExposed(m_threadTable))
    {
        return;
    }
    if (m_threadProjectionDirty)
    {
        rebuildThreadTable();
    }
    // 首次进入才枚举；热切使用完整缓存，手动刷新和监控请求仍保持原语义。
    if (!m_threadSnapshotReady)
    {
        requestAsyncThreadRefresh(true);
    }
}

void ProcessDock::shutdownThreadPage()
{
    cancelThreadProjection();
    if (m_threadProjectionTimer != nullptr)
    {
        m_threadProjectionTimer->stop();
    }
    if (m_threadPageVisibilityFilter != nullptr)
    {
        if (m_threadTable != nullptr)
        {
            m_threadTable->removeEventFilter(m_threadPageVisibilityFilter);
        }
        delete m_threadPageVisibilityFilter;
        m_threadPageVisibilityFilter = nullptr;
    }
}

void ProcessDock::resetThreadCounterBaseline()
{
    ++m_threadCounterGeneration;
    m_threadCounterSampleByIdentity.reset();
}

void ProcessDock::requestAsyncThreadRefresh(const bool forceRefresh)
{
    if (m_threadTable == nullptr)
    {
        return;
    }

    // 非强制刷新时，遵守监控开关和菜单冻结规则。
    if (!forceRefresh)
    {
        if (!m_monitoringEnabled || m_threadContextMenuVisible)
        {
            return;
        }
    }

    // 并发保护：线程刷新同一时刻只允许一个后台任务。
    if (m_threadRefreshInProgress)
    {
        return;
    }

    m_threadRefreshInProgress = true;
    const std::uint64_t localTicket = ++m_threadRefreshTicket;
    const std::uint64_t counterGeneration = m_threadCounterGeneration;
    auto previousThreadCounters = m_threadCounterSampleByIdentity;
    auto cpuCoreUsageSnapshot = m_latestCpuCoreUsageSnapshot;
    const std::uint32_t logicalCpuCount = m_logicalCpuCount;

    if (m_threadRefreshButton != nullptr)
    {
        m_threadRefreshButton->setEnabled(false);
    }

    {
        kLogEvent logEvent;
        info << logEvent
            << "[ProcessDock] 线程列表刷新开始, ticket=" << localTicket
            << ", force=" << (forceRefresh ? "true" : "false")
            << eol;
    }

    // 页内进度：首次进入（尚无快照）与手动刷新时显示；监控轮询（非强制）不显示。
    process_progress_strips::StripRun threadStripRun;
    if (forceRefresh || !m_threadSnapshotReady)
    {
        threadStripRun = process_progress_strips::BeginStripRun(
            ks::ui::FindInlineProgressSlot(m_threadPage, kThreadRefreshStripSlot),
            QStringLiteral("正在枚举系统线程"),
            0);
    }

    QPointer<ProcessDock> guardThis(this);
    QRunnable* backgroundTask = QRunnable::create([
        guardThis,
        threadStripRun,
        localTicket,
        counterGeneration,
        logicalCpuCount,
        previousThreadCounters = std::move(previousThreadCounters),
        cpuCoreUsageSnapshot = std::move(cpuCoreUsageSnapshot)]() mutable {
        // threadProgress：把“枚举 / 合并内核信息 / 计算计数”三个阶段投递给进度行（轮询时句柄为空，不投递）。
        process_progress_strips::StripProgressRelay threadProgress(threadStripRun, 3);
        threadProgress.stage(0, QStringLiteral("正在枚举系统线程"));
        bool usedNtQuery = false;
        std::string diagnosticText;
        std::vector<ks::process::SystemThreadRecord> threadList =
            ks::process::EnumerateSystemThreads(&usedNtQuery, &diagnosticText);
        threadProgress.stage(1, QStringLiteral("正在合并内核线程信息"));
        const bool r0ThreadExtensionMerged = mergeThreadR0Snapshot(threadList, &diagnosticText);
        threadProgress.stage(2, QStringLiteral("正在计算线程计数"));

        const std::uint64_t currentTick100ns = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::steady_clock::now().time_since_epoch()).count() / 100);
        using ThreadCounters = std::unordered_map<std::string, ks::process::ThreadCounterSample>;
        auto nextThreadCounters = std::shared_ptr<ThreadCounters>(new ThreadCounters,
            [](ThreadCounters* retired) {
                if (QCoreApplication::closingDown()) delete retired;
                else QThreadPool::globalInstance()->start(QRunnable::create([retired]() { delete retired; }));
            });
        nextThreadCounters->reserve(threadList.size());
        for (ks::process::SystemThreadRecord& threadRecord : threadList)
        {
            const std::string identityKey = ks::process::BuildThreadIdentityKey(
                threadRecord.ownerPid,
                threadRecord.threadId,
                threadRecord.createTime100ns);
            const ks::process::ThreadCounterSample* previousSample = nullptr;
            if (previousThreadCounters != nullptr)
            {
                const auto previousIt = previousThreadCounters->find(identityKey);
                if (previousIt != previousThreadCounters->end())
                {
                    previousSample = &previousIt->second;
                }
            }
            ks::process::ThreadCounterSample nextSample{};
            ks::process::UpdateThreadCpuUsage(
                threadRecord,
                previousSample,
                nextSample,
                logicalCpuCount,
                currentTick100ns);
            nextThreadCounters->emplace(identityKey, nextSample);

            // CSwitch 区间可用时优先采用真实调度归因；无运行事件的存活线程按 0% 显示。
            if (cpuCoreUsageSnapshot != nullptr &&
                cpuCoreUsageSnapshot->monitorRunning &&
                cpuCoreUsageSnapshot->sampleReady &&
                !cpuCoreUsageSnapshot->dataLossDetected)
            {
                const auto coreUsageIt = cpuCoreUsageSnapshot->threadUsageByIdentity.find(
                    ks::process::BuildCpuThreadIdentity(threadRecord.ownerPid, threadRecord.threadId));
                threadRecord.cpuPercent = coreUsageIt != cpuCoreUsageSnapshot->threadUsageByIdentity.end()
                    ? coreUsageIt->second.coreEquivalentPercent
                    : 0.0;
                threadRecord.cpuUsageReady = true;
            }
        }

        auto deferredThreadList =
            std::make_shared<std::vector<ks::process::SystemThreadRecord>>(std::move(threadList));
        QMetaObject::invokeMethod(guardThis, [guardThis, threadStripRun, localTicket, counterGeneration, usedNtQuery, r0ThreadExtensionMerged, diagnosticText, deferredThreadList, nextThreadCounters]() {
            if (guardThis == nullptr)
            {
                return;
            }

            // 后台枚举已结束：收起本轮进度行（菜单屏障延后的只是表格提交，不再需要进度提示）。
            process_progress_strips::FinishStripRun(threadStripRun);

            if (guardThis->m_threadRefreshTicket != localTicket)
            {
                guardThis->m_threadRefreshInProgress = false;
                if (guardThis->m_threadRefreshButton != nullptr)
                {
                    guardThis->m_threadRefreshButton->setEnabled(true);
                }
                return;
            }

            auto commit = [
                guardThis,
                localTicket,
                counterGeneration,
                usedNtQuery,
                r0ThreadExtensionMerged,
                diagnosticText,
                deferredThreadList,
                nextThreadCounters]() mutable
            {
                if (guardThis == nullptr || guardThis->m_threadRefreshTicket != localTicket)
                {
                    return;
                }

                auto retiredRecords = std::move(guardThis->m_threadRecordList);
                guardThis->m_threadRecordList = deferredThreadList;
                if (retiredRecords != nullptr)
                {
                    QThreadPool::globalInstance()->start(QRunnable::create(
                        [retiredRecords = std::move(retiredRecords)]() {}));
                }
                // Pause/reset may have happened while the immutable worker was running.
                // Its completed row snapshot is still valid, but its old CPU baseline must
                // never undo that explicit reset.
                if (guardThis->m_threadCounterGeneration == counterGeneration)
                {
                    guardThis->m_threadCounterSampleByIdentity = nextThreadCounters;
                }
                guardThis->m_threadDiagnosticText = diagnosticText;
                guardThis->m_threadSnapshotReady = true;
                guardThis->rebuildThreadTable();

                {
                    kLogEvent logEvent;
                    info << logEvent
                        << "[ProcessDock] 线程列表刷新完成, ticket=" << localTicket
                        << ", count=" << guardThis->m_threadRecordList->size()
                        << ", usedNtQuery=" << (usedNtQuery ? "true" : "false")
                        << ", r0ThreadExtensionMerged=" << (r0ThreadExtensionMerged ? "true" : "false")
                        << ", diagnostic=" << guardThis->m_threadDiagnosticText
                        << eol;
                }

                guardThis->m_threadRefreshInProgress = false;
                if (guardThis->m_threadRefreshButton != nullptr)
                {
                    guardThis->m_threadRefreshButton->setEnabled(true);
                }
            };
            if (ks::ui::DeferItemViewUiCommitIfContextMenuOpen(
                    guardThis.data(),
                    QStringLiteral("process-thread-snapshot-apply"),
                    {guardThis->m_threadTable},
                    commit))
            {
                return;
            }
            commit();
        }, Qt::QueuedConnection);
    });
    backgroundTask->setAutoDelete(true);
    QThreadPool::globalInstance()->start(backgroundTask);
}

bool ProcessDock::threadRecordMatchesSearch(const ks::process::SystemThreadRecord& threadRecord) const
{
    if (m_threadSearchLineEdit == nullptr)
    {
        return true;
    }

    const QString searchText = m_threadSearchLineEdit->text().trimmed();
    if (searchText.isEmpty())
    {
        return true;
    }

    const QStringList searchableFields{
        QString::number(threadRecord.threadId),
        QString::number(threadRecord.ownerPid),
        QString::fromStdString(threadRecord.ownerProcessName),
        threadClassText(threadRecord),
        hexPointerText(threadRecord.startAddress, false),
        QString("0x%1").arg(static_cast<qulonglong>(threadRecord.win32StartAddress), 0, 16).toUpper(),
        QString("0x%1").arg(static_cast<qulonglong>(threadRecord.tebBaseAddress), 0, 16).toUpper(),
        QString("0x%1").arg(static_cast<qulonglong>(threadRecord.r0KernelStack), 0, 16).toUpper(),
        threadStateText(threadRecord.threadState),
        threadWaitReasonText(threadRecord.waitReason),
        threadR0CrossViewStatusText(threadRecord)
    };
    for (const QString& fieldText : searchableFields)
    {
        if (fieldText.contains(searchText, Qt::CaseInsensitive))
        {
            return true;
        }
    }

    return false;
}

bool ProcessDock::threadRecordMatchesScope(const ks::process::SystemThreadRecord& threadRecord) const
{
    if (m_threadScopeCombo == nullptr)
    {
        return true;
    }

    const ThreadScopeFilter scope = static_cast<ThreadScopeFilter>(
        m_threadScopeCombo->currentData().toInt());
    if (scope == ThreadScopeFilter::System)
    {
        return isSystemThreadRecord(threadRecord);
    }
    if (scope == ThreadScopeFilter::Worker)
    {
        return
            (threadRecord.r0ThreadFieldFlags & KSWORD_ARK_THREAD_FIELD_ACTIVE_EX_WORKER_PRESENT) != 0U &&
            (threadRecord.r0ThreadFlags & KSWORD_ARK_THREAD_FLAG_ACTIVE_EX_WORKER) != 0U;
    }
    return true;
}

void ProcessDock::cancelThreadProjection()
{
    ++m_threadProjectionTicket;
    if (m_threadProjectionCancel != nullptr)
    {
        m_threadProjectionCancel->store(true, std::memory_order_relaxed);
    }
    m_threadProjectionInProgress = false;
}

void ProcessDock::rebuildThreadTable()
{
    // Invalidate old work before a menu/hidden early return, so its late completion
    // cannot replace the newer deferred rebuild registered under the same barrier key.
    cancelThreadProjection();
    m_threadProjectionDirty = true;
    if (!threadProjectionExposed(m_threadTable) || m_threadRecordList == nullptr)
    {
        return;
    }
    QPointer<ProcessDock> guardThis(this);
    if (ks::ui::DeferItemViewUiCommitIfContextMenuOpen(
            this, QStringLiteral("process-thread-projection-apply"), {m_threadTable},
            [guardThis]() {
                if (guardThis != nullptr && guardThis->m_threadProjectionDirty)
                {
                    guardThis->rebuildThreadTable();
                }
            }))
    {
        return;
    }
    m_threadProjectionDirty = false;
    m_threadProjectionInProgress = true;
    const std::uint64_t projectionTicket = m_threadProjectionTicket;
    if (m_threadProjectionTimer != nullptr)
    {
        m_threadProjectionTimer->stop();
    }
    auto work = std::shared_ptr<ThreadProjectionWork>(new ThreadProjectionWork,
        [](ThreadProjectionWork* retired) {
            if (QCoreApplication::closingDown())
            {
                delete retired;
            }
            else
            {
                QThreadPool::globalInstance()->start(QRunnable::create([retired]() { delete retired; }));
            }
        });
    work->cancelled = std::make_shared<std::atomic<bool>>(false);
    m_threadProjectionCancel = work->cancelled;
    static_cast<ThreadSnapshotModel*>(m_threadTable->model())->setCancellation(work->cancelled);
    work->projection = std::make_shared<ThreadSnapshotModel::Projection>();
    work->projection->records = m_threadRecordList;
    work->rows.reserve(m_threadRecordList->size());

    // Copy only one small owner identity/path per PID, rather than copying a process record
    // for every thread or scanning all process rows for each hidden ProcessPath cell.
    auto owners = std::make_shared<std::unordered_map<std::uint32_t, ks::process::ProcessRecord>>();
    owners->reserve(m_cacheByIdentity.size());
    for (const auto& pair : m_cacheByIdentity)
    {
        const auto& source = pair.second.record;
        auto found = owners->find(source.pid);
        if (found == owners->end() || (found->second.imagePath.empty() && !source.imagePath.empty()))
        {
            ks::process::ProcessRecord owner{};
            owner.pid = source.pid;
            owner.processName = source.processName;
            owner.imagePath = source.imagePath;
            (*owners)[source.pid] = std::move(owner);
        }
    }
    const auto display = [guardThis, owners](const ks::process::SystemThreadRecord& record, int column) -> QString {
        const auto found = owners->find(record.ownerPid);
        if (column == toThreadColumnIndex(ThreadTableColumn::ProcessPath))
        {
            return found != owners->end() && !found->second.imagePath.empty()
                ? QString::fromStdString(found->second.imagePath) : QStringLiteral("-");
        }
        if (column == toThreadColumnIndex(ThreadTableColumn::ProcessName) &&
            (record.ownerProcessName.empty() || record.ownerProcessName == "Unknown") && found != owners->end())
        {
            return QString::fromStdString(found->second.processName.empty() ? "Unknown" : found->second.processName);
        }
        return guardThis != nullptr
            ? guardThis->formatThreadColumnText(record, static_cast<ThreadTableColumn>(column)) : QString{};
    };
    work->projection->value = [guardThis, owners, display](
        const ks::process::SystemThreadRecord& record, int column, int role) -> QVariant {
        if (role == Qt::DisplayRole || role == Qt::EditRole)
        {
            return display(record, column);
        }
        if (column == toThreadColumnIndex(ThreadTableColumn::ThreadId))
        {
            if (role == Qt::UserRole) return QVariant::fromValue(static_cast<qulonglong>(record.threadId));
            if (role == Qt::UserRole + 1) return QVariant::fromValue(static_cast<qulonglong>(record.ownerPid));
            if (role == Qt::UserRole + 2) return QVariant::fromValue(static_cast<qulonglong>(record.createTime100ns));
        }
        if (role == Qt::DecorationRole && column == toThreadColumnIndex(ThreadTableColumn::ProcessName) && guardThis != nullptr)
        {
            const auto found = owners->find(record.ownerPid);
            if (found != owners->end()) return guardThis->resolveProcessIcon(found->second);
            ks::process::ProcessRecord owner{};
            owner.pid = record.ownerPid;
            owner.processName = record.ownerProcessName;
            return guardThis->resolveProcessIcon(owner);
        }
        if (role == Qt::ToolTipRole && column == toThreadColumnIndex(ThreadTableColumn::ThreadR0Status))
        {
            return threadR0DiagnosticText(record);
        }
        const bool suspect = record.isR0OnlyThread ||
            (record.r0ThreadFlags & KSWORD_ARK_THREAD_FLAG_HIDDEN_FROM_ACTIVE_THREAD_LIST) != 0U;
        if (role == Qt::ForegroundRole)
        {
            if (suspect) return QBrush(KswordTheme::ErrorColor());
            if (record.threadState == 4) return QBrush(KswordTheme::ExitedRowForegroundColor());
        }
        if (role == Qt::BackgroundRole && suspect)
        {
            return QBrush(KswordTheme::WithAlpha(KswordTheme::ErrorBackgroundColor(),
                KswordTheme::IsDarkModeEnabled() ? 140 : 255));
        }
        return {};
    };
    const int sortColumn = m_threadTable->header()->sortIndicatorSection();
    const Qt::SortOrder sortOrder = m_threadTable->header()->sortIndicatorOrder();
    auto chunk = std::make_shared<std::function<void()>>();
    std::weak_ptr<std::function<void()>> weakChunk(chunk);
    *chunk = [guardThis, projectionTicket, work, display, sortColumn, sortOrder, weakChunk]() {
        if (guardThis == nullptr || guardThis->m_threadProjectionTicket != projectionTicket ||
            work->cancelled->load(std::memory_order_relaxed))
        {
            return;
        }
        if (!threadProjectionExposed(guardThis->m_threadTable))
        {
            guardThis->cancelThreadProjection();
            guardThis->m_threadProjectionDirty = true;
            return;
        }
        QElapsedTimer budget;
        budget.start();
        const auto& records = *work->projection->records;
        do
        {
            if (work->cursor >= records.size()) break;
            const std::size_t source = work->cursor++;
            const auto& record = records[source];
            if (guardThis->threadRecordMatchesScope(record) && guardThis->threadRecordMatchesSearch(record))
            {
                work->rows.push_back({source, display(record, sortColumn)});
            }
        } while (budget.elapsed() < 4);
        if (work->cursor < records.size())
        {
            if (auto next = weakChunk.lock())
            {
                QTimer::singleShot(0, guardThis, [next]() { (*next)(); });
            }
            return;
        }
        // Pure immutable text/index work: neither Qt widgets nor the ProcessDock caches are
        // touched by this worker. Cancelled queries stop rather than queueing obsolete sorts.
        QThreadPool::globalInstance()->start(QRunnable::create(
            [guardThis, projectionTicket, work, sortOrder]() {
                try
                {
                    std::stable_sort(work->rows.begin(), work->rows.end(), [work, sortOrder](const auto& left, const auto& right) {
                        if (work->cancelled->load(std::memory_order_relaxed)) throw ThreadProjectionCancelled{};
                        const int comparison = QString::localeAwareCompare(left.sortText, right.sortText);
                        return sortOrder == Qt::AscendingOrder ? comparison < 0 : comparison > 0;
                    });
                    work->projection->rows.reserve(work->rows.size());
                    work->projection->rowByIdentity.reserve(work->rows.size());
                    for (const auto& row : work->rows)
                    {
                        if (work->cancelled->load(std::memory_order_relaxed)) return;
                        const auto& record = work->projection->records->at(row.source);
                        const int projectedRow = static_cast<int>(work->projection->rows.size());
                        work->projection->rows.push_back(row.source);
                        work->projection->rowByIdentity.emplace(ks::process::BuildThreadIdentityKey(
                            record.ownerPid, record.threadId, record.createTime100ns), projectedRow);
                    }
                    // Drop the potentially large temporary strings on this worker.
                    std::vector<ThreadProjectionRow>().swap(work->rows);
                }
                catch (const ThreadProjectionCancelled&)
                {
                    return;
                }
                if (guardThis == nullptr || work->cancelled->load(std::memory_order_relaxed)) return;
                QMetaObject::invokeMethod(guardThis, [guardThis, projectionTicket, work]() {
                    if (guardThis == nullptr || guardThis->m_threadProjectionTicket != projectionTicket ||
                        work->cancelled->load(std::memory_order_relaxed)) return;
                    const auto commit = [guardThis, projectionTicket, work]() {
                        if (guardThis == nullptr || guardThis->m_threadProjectionTicket != projectionTicket ||
                            work->cancelled->load(std::memory_order_relaxed)) return;
                        if (!threadProjectionExposed(guardThis->m_threadTable))
                        {
                            guardThis->cancelThreadProjection();
                            guardThis->m_threadProjectionDirty = true;
                            return;
                        }
                        auto* model = static_cast<ThreadSnapshotModel*>(guardThis->m_threadTable->model());
                        const QModelIndex previous = guardThis->m_threadTable->currentIndex();
                        const auto* selected = model->record(previous);
                        const std::string selectedIdentity = selected != nullptr
                            ? ks::process::BuildThreadIdentityKey(selected->ownerPid, selected->threadId, selected->createTime100ns)
                            : std::string{};
                        const int oldScroll = guardThis->m_threadTable->verticalScrollBar()->value();
                        model->replace(work->projection);
                        if (!selectedIdentity.empty())
                        {
                            guardThis->m_threadTable->setCurrentIndex(model->indexByIdentity(
                                selectedIdentity, previous.isValid() ? previous.column() : 0));
                        }
                        guardThis->m_threadTable->verticalScrollBar()->setValue(oldScroll);
                        guardThis->m_threadProjectionInProgress = false;
                    };
                    if (!ks::ui::DeferItemViewUiCommitIfContextMenuOpen(
                            guardThis.data(), QStringLiteral("process-thread-projection-apply"),
                            {guardThis->m_threadTable}, commit))
                    {
                        commit();
                    }
                }, Qt::QueuedConnection);
            }));
    };
    QTimer::singleShot(0, this, [chunk]() { (*chunk)(); });
}

QString ProcessDock::formatThreadColumnText(
    const ks::process::SystemThreadRecord& threadRecord,
    const ThreadTableColumn column) const
{
    switch (column)
    {
    case ThreadTableColumn::ThreadId:
        return QString::number(threadRecord.threadId);
    case ThreadTableColumn::OwnerPid:
        return QString::number(threadRecord.ownerPid);
    case ThreadTableColumn::ProcessName:
        return QString::fromStdString(threadRecord.ownerProcessName.empty() ? "Unknown" : threadRecord.ownerProcessName);
    case ThreadTableColumn::ThreadClass:
        return threadClassText(threadRecord);
    case ThreadTableColumn::StartAddress:
        return hexPointerText(threadRecord.startAddress, false);
    case ThreadTableColumn::Win32StartAddress:
        return hexPointerText(threadRecord.win32StartAddress, true);
    case ThreadTableColumn::TebBaseAddress:
        return hexPointerText(threadRecord.tebBaseAddress, true);
    case ThreadTableColumn::UserStackBase:
        return hexPointerText(threadRecord.stackBase, true);
    case ThreadTableColumn::UserStackLimit:
        return hexPointerText(threadRecord.stackLimit, true);
    case ThreadTableColumn::KernelStack:
        if ((threadRecord.r0ThreadFieldFlags & KSWORD_ARK_THREAD_FIELD_KERNEL_STACK_PRESENT) == 0U)
        {
            return QStringLiteral("Unavailable");
        }
        return hexPointerText(threadRecord.r0KernelStack, true);
    case ThreadTableColumn::KStackBase:
        if ((threadRecord.r0ThreadFieldFlags & KSWORD_ARK_THREAD_FIELD_STACK_BASE_PRESENT) == 0U)
        {
            return QStringLiteral("Unavailable");
        }
        return hexPointerText(threadRecord.r0StackBase, true);
    case ThreadTableColumn::KStackLimit:
        if ((threadRecord.r0ThreadFieldFlags & KSWORD_ARK_THREAD_FIELD_STACK_LIMIT_PRESENT) == 0U)
        {
            return QStringLiteral("Unavailable");
        }
        return hexPointerText(threadRecord.r0StackLimit, true);
    case ThreadTableColumn::InitialStack:
        if ((threadRecord.r0ThreadFieldFlags & KSWORD_ARK_THREAD_FIELD_INITIAL_STACK_PRESENT) == 0U)
        {
            return QStringLiteral("Unavailable");
        }
        return hexPointerText(threadRecord.r0InitialStack, true);
    case ThreadTableColumn::ReadOps:
        if ((threadRecord.r0ThreadFieldFlags & KSWORD_ARK_THREAD_FIELD_READ_OPERATION_COUNT_PRESENT) == 0U)
        {
            return QStringLiteral("Unavailable");
        }
        return QString::number(static_cast<qulonglong>(threadRecord.r0ReadOperationCount));
    case ThreadTableColumn::WriteOps:
        if ((threadRecord.r0ThreadFieldFlags & KSWORD_ARK_THREAD_FIELD_WRITE_OPERATION_COUNT_PRESENT) == 0U)
        {
            return QStringLiteral("Unavailable");
        }
        return QString::number(static_cast<qulonglong>(threadRecord.r0WriteOperationCount));
    case ThreadTableColumn::OtherOps:
        if ((threadRecord.r0ThreadFieldFlags & KSWORD_ARK_THREAD_FIELD_OTHER_OPERATION_COUNT_PRESENT) == 0U)
        {
            return QStringLiteral("Unavailable");
        }
        return QString::number(static_cast<qulonglong>(threadRecord.r0OtherOperationCount));
    case ThreadTableColumn::ReadBytes:
        if ((threadRecord.r0ThreadFieldFlags & KSWORD_ARK_THREAD_FIELD_READ_TRANSFER_COUNT_PRESENT) == 0U)
        {
            return QStringLiteral("Unavailable");
        }
        return QString::number(static_cast<qulonglong>(threadRecord.r0ReadTransferCount));
    case ThreadTableColumn::WriteBytes:
        if ((threadRecord.r0ThreadFieldFlags & KSWORD_ARK_THREAD_FIELD_WRITE_TRANSFER_COUNT_PRESENT) == 0U)
        {
            return QStringLiteral("Unavailable");
        }
        return QString::number(static_cast<qulonglong>(threadRecord.r0WriteTransferCount));
    case ThreadTableColumn::OtherBytes:
        if ((threadRecord.r0ThreadFieldFlags & KSWORD_ARK_THREAD_FIELD_OTHER_TRANSFER_COUNT_PRESENT) == 0U)
        {
            return QStringLiteral("Unavailable");
        }
        return QString::number(static_cast<qulonglong>(threadRecord.r0OtherTransferCount));
    case ThreadTableColumn::ThreadR0Status:
        return threadR0CrossViewStatusText(threadRecord);
    case ThreadTableColumn::Priority:
        if (threadRecord.priority == std::numeric_limits<int>::min())
        {
            return QStringLiteral("N/A");
        }
        return QString::number(threadRecord.priority);
    case ThreadTableColumn::BasePriority:
        if (threadRecord.basePriority == std::numeric_limits<int>::min())
        {
            return QStringLiteral("N/A");
        }
        return QString::number(threadRecord.basePriority);
    case ThreadTableColumn::ThreadState:
        return threadStateText(threadRecord.threadState);
    case ThreadTableColumn::WaitReason:
        return threadWaitReasonText(threadRecord.waitReason);
    case ThreadTableColumn::KernelTimeMs:
        return QString::number(static_cast<double>(threadRecord.kernelTime100ns) / 10000.0, 'f', 2);
    case ThreadTableColumn::UserTimeMs:
        return QString::number(static_cast<double>(threadRecord.userTime100ns) / 10000.0, 'f', 2);
    case ThreadTableColumn::CpuTimeMs:
        return QString::number(
            static_cast<double>(threadRecord.kernelTime100ns + threadRecord.userTime100ns) / 10000.0,
            'f',
            2);
    case ThreadTableColumn::WaitTimeTick:
        return QString::number(threadRecord.waitTimeTick);
    case ThreadTableColumn::ContextSwitches:
        return QString::number(threadRecord.contextSwitchCount);
    case ThreadTableColumn::CreateTime:
        if (threadRecord.createTime100ns == 0)
        {
            return QStringLiteral("-");
        }
        return QString::fromStdString(ks::str::FileTime100nsToLocalText(threadRecord.createTime100ns));
    case ThreadTableColumn::ProcessPath:
    {
        for (const auto& cachePair : m_cacheByIdentity)
        {
            if (cachePair.second.record.pid == threadRecord.ownerPid &&
                !cachePair.second.record.imagePath.empty())
            {
                return QString::fromStdString(cachePair.second.record.imagePath);
            }
        }
        return QStringLiteral("-");
    }
    case ThreadTableColumn::CpuPercent:
        return threadRecord.cpuUsageReady
            ? QString::number(threadRecord.cpuPercent, 'f', 2) + QStringLiteral("%")
            : QStringLiteral("-");
    default:
        return QString();
    }
}

QString ProcessDock::threadStateText(const std::uint32_t stateValue) const
{
    if (stateValue == std::numeric_limits<std::uint32_t>::max())
    {
        return QStringLiteral("N/A");
    }

    switch (stateValue)
    {
    case 0: return QStringLiteral("Initialized(0)");
    case 1: return QStringLiteral("Ready(1)");
    case 2: return QStringLiteral("Running(2)");
    case 3: return QStringLiteral("Standby(3)");
    case 4: return QStringLiteral("Terminated(4)");
    case 5: return QStringLiteral("Waiting(5)");
    case 6: return QStringLiteral("Transition(6)");
    case 7: return QStringLiteral("DeferredReady(7)");
    case 8: return QStringLiteral("GateWait(8)");
    case 9: return QStringLiteral("WaitingForProcessInSwap(9)");
    default:
        return QString("Unknown(%1)").arg(stateValue);
    }
}

QString ProcessDock::threadWaitReasonText(const std::uint32_t waitReasonValue) const
{
    if (waitReasonValue == std::numeric_limits<std::uint32_t>::max())
    {
        return QStringLiteral("N/A");
    }

    switch (waitReasonValue)
    {
    case 0: return QStringLiteral("Executive(0)");
    case 1: return QStringLiteral("FreePage(1)");
    case 2: return QStringLiteral("PageIn(2)");
    case 3: return QStringLiteral("PoolAllocation(3)");
    case 4: return QStringLiteral("DelayExecution(4)");
    case 5: return QStringLiteral("Suspended(5)");
    case 6: return QStringLiteral("UserRequest(6)");
    case 7: return QStringLiteral("WrExecutive(7)");
    case 8: return QStringLiteral("WrFreePage(8)");
    case 9: return QStringLiteral("WrPageIn(9)");
    case 10: return QStringLiteral("WrPoolAllocation(10)");
    case 11: return QStringLiteral("WrDelayExecution(11)");
    case 12: return QStringLiteral("WrSuspended(12)");
    case 13: return QStringLiteral("WrUserRequest(13)");
    case 14: return QStringLiteral("WrEventPair(14)");
    case 15: return QStringLiteral("WrQueue(15)");
    case 16: return QStringLiteral("WrLpcReceive(16)");
    case 17: return QStringLiteral("WrLpcReply(17)");
    case 18: return QStringLiteral("WrVirtualMemory(18)");
    case 19: return QStringLiteral("WrPageOut(19)");
    case 20: return QStringLiteral("WrRendezvous(20)");
    case 21: return QStringLiteral("Spare2(21)");
    case 22: return QStringLiteral("Spare3(22)");
    case 23: return QStringLiteral("Spare4(23)");
    case 24: return QStringLiteral("Spare5(24)");
    case 25: return QStringLiteral("WrCalloutStack(25)");
    case 26: return QStringLiteral("WrKernel(26)");
    case 27: return QStringLiteral("WrResource(27)");
    case 28: return QStringLiteral("WrPushLock(28)");
    case 29: return QStringLiteral("WrMutex(29)");
    case 30: return QStringLiteral("WrQuantumEnd(30)");
    case 31: return QStringLiteral("WrDispatchInt(31)");
    case 32: return QStringLiteral("WrPreempted(32)");
    case 33: return QStringLiteral("WrYieldExecution(33)");
    case 34: return QStringLiteral("WrFastMutex(34)");
    case 35: return QStringLiteral("WrGuardedMutex(35)");
    case 36: return QStringLiteral("WrRundown(36)");
    case 37: return QStringLiteral("WrAlertByThreadId(37)");
    case 38: return QStringLiteral("WrDeferredPreempt(38)");
    case 39: return QStringLiteral("WrPhysicalFault(39)");
    case 40: return QStringLiteral("WrIoRing(40)");
    case 41: return QStringLiteral("WrMdlCache(41)");
    case 42: return QStringLiteral("WrRcu(42)");
    default:
        return QString("Unknown(%1)").arg(waitReasonValue);
    }
}

QString ProcessDock::buildThreadContextMenuStyle() const
{
    // 右键菜单高风险点处理：
    // - 明确写死深浅色下背景与文字颜色；
    // - 禁止依赖默认样式，避免浅色模式出现黑底黑字问题。
    const QString menuBackgroundColor = KswordTheme::SurfaceHex();
    const QString menuTextColor = KswordTheme::TextPrimaryHex();
    const QString menuBorderColor = KswordTheme::BorderHex();
    const QString menuDisabledColor = KswordTheme::TextDisabledColorHex();

    return QStringLiteral(
        "QMenu{"
        "  background:%1;"
        "  color:%2;"
        "  border:1px solid %3;"
        "}"
        "QMenu::item{"
        "  padding:4px 16px 4px 12px;"
        "  background:transparent;"
        "}"
        "QMenu::item:selected{"
        "  background:%4;"
        "  color:%6;"
        "}"
        "QMenu::item:disabled{"
        "  color:%5;"
        "  background:transparent;"
        "}"
        "QMenu::separator{"
        "  height:1px;"
        "  background:%3;"
        "  margin:2px 6px;"
        "}")
        .arg(menuBackgroundColor)
        .arg(menuTextColor)
        .arg(menuBorderColor)
        .arg(KswordTheme::AccentHex(KswordTheme::AccentRole::Blue))
        .arg(menuDisabledColor)
        .arg(KswordTheme::OnAccentDynamicHex());
}

void ProcessDock::bindThreadContextActionToIndex(const QModelIndex& clickedIndex)
{
    clearThreadContextActionBinding();
    if (!clickedIndex.isValid()) return;
    const QModelIndex identity = clickedIndex.siblingAtColumn(toThreadColumnIndex(ThreadTableColumn::ThreadId));
    m_threadContextActionTid = identity.data(Qt::UserRole).toULongLong();
    m_threadContextActionPid = identity.data(Qt::UserRole + 1).toULongLong();
    m_threadContextActionCreateTime = identity.data(Qt::UserRole + 2).toULongLong();
}

void ProcessDock::clearThreadContextActionBinding()
{
    m_threadContextActionTid = 0;
    m_threadContextActionPid = 0;
    m_threadContextActionCreateTime = 0;
    m_threadContextMenuVisible = false;
}

const ks::process::SystemThreadRecord* ProcessDock::selectedThreadRecord() const
{
    if (m_threadTable == nullptr) return nullptr;
    const auto* model = static_cast<const ThreadSnapshotModel*>(m_threadTable->model());
    if (m_threadContextActionTid != 0 && m_threadContextActionPid != 0)
    {
        return model->recordByIdentity(m_threadContextActionPid, m_threadContextActionTid, m_threadContextActionCreateTime);
    }
    return model->record(m_threadTable->currentIndex());
}

void ProcessDock::showThreadTableContextMenu(const QPoint& localPosition)
{
    if (m_threadTable == nullptr)
    {
        return;
    }

    const QModelIndex clickedIndex = m_threadTable->indexAt(localPosition);
    if (!clickedIndex.isValid())
    {
        clearThreadContextActionBinding();
        return;
    }

    m_threadTable->setCurrentIndex(clickedIndex);
    bindThreadContextActionToIndex(clickedIndex);

    QMenu contextMenu(this);
    contextMenu.setStyleSheet(buildThreadContextMenuStyle());
    // 打开菜单项悬停释义：“内核转储调用栈”和禁用项的原因都写在 tooltip 里。
    contextMenu.setToolTipsVisible(true);

    QAction* copyCellAction = contextMenu.addAction(
        blueTintedIcon(":/Icon/process_copy_cell.svg"),
        "复制单元格");
    // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
    ks::ui::SetTableContextActionRole(copyCellAction, ks::ui::TableContextActionRole::CopyCell);
    QAction* copyRowAction = contextMenu.addAction(
        blueTintedIcon(":/Icon/process_copy_row.svg"),
        "复制行");
    // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
    ks::ui::SetTableContextActionRole(copyRowAction, ks::ui::TableContextActionRole::CopyRows);
    contextMenu.addSeparator();
    QAction* detailAction = contextMenu.addAction(
        blueTintedIcon(":/Icon/process_details.svg"),
        "转到进程详细信息");
    QAction* threadDetailAction = contextMenu.addAction(
        blueTintedIcon(":/Icon/process_threads.svg"),
        QStringLiteral("线程详细信息"));
    QAction* stackAction = contextMenu.addAction(
        blueTintedIcon(":/Icon/process_threads.svg"),
        "查看调用栈");
    // “内核转储调用栈”紧挨“查看调用栈”：只打开转储窗口并预填 PID/TID，用户选好转储文件后再点执行。
    QAction* kernelDumpStackAction = contextMenu.addAction(
        blueTintedIcon(":/Icon/process_threads.svg"),
        ks::i18n::sourceText(QStringLiteral("内核转储调用栈")));
    const ks::process::SystemThreadRecord* clickedThreadRecord = selectedThreadRecord();

    // ======== 内核转储调用栈目标 ========
    // 菜单弹出前按“查看调用栈”同样的规则冻结线程目标，菜单期间列表刷新不会改变本次动作目标。
    // 转储窗口只读取用户选择的转储文件，不对实时线程做操作，所以 R0-only 行也保持可用。
    const bool kernelDumpStackTargetReady = clickedThreadRecord != nullptr; // kernelDumpStackTargetReady：是否拿到了这一行的线程快照。
    const ThreadStackTarget kernelDumpStackTarget = kernelDumpStackTargetReady
        ? buildThreadStackTargetFromRecord(*clickedThreadRecord, m_cacheByIdentity)
        : ThreadStackTarget{}; // kernelDumpStackTarget：点击后交给转储窗口的线程目标。
    kernelDumpStackAction->setEnabled(kernelDumpStackTargetReady);
    kernelDumpStackAction->setToolTip(kernelDumpStackTargetReady
        ? ks::i18n::sourceText(QStringLiteral("选择已有的内核转储文件，展开这个线程在转储时刻的内核调用栈。"))
        : ks::i18n::sourceText(QStringLiteral("找不到这一行的线程信息，请刷新线程列表后重试。")));

    const bool clickedThreadIsR0Only =
        clickedThreadRecord != nullptr &&
        (clickedThreadRecord->isR0OnlyThread ||
            ((clickedThreadRecord->r0ThreadFlags & KSWORD_ARK_THREAD_FLAG_HIDDEN_FROM_ACTIVE_THREAD_LIST) != 0U));
    QMenu* const affinityMenu = ks::process::addThreadAffinitySubMenu(
        &contextMenu,
        blueTintedIcon(":/Icon/process_priority.svg"),
        clickedThreadRecord != nullptr ? clickedThreadRecord->ownerPid : 0U,
        clickedThreadRecord != nullptr ? clickedThreadRecord->threadId : 0U,
        clickedThreadRecord != nullptr ? clickedThreadRecord->createTime100ns : 0U,
        buildThreadContextMenuStyle(),
        [this](const bool actionOk, const QString& resultText)
        {
            kLogEvent actionEvent;
            (actionOk ? info : err) << actionEvent
                << "[ProcessDock] thread affinity update: actionOk="
                << (actionOk ? "true" : "false")
                << ", detail="
                << resultText.toStdString()
                << eol;
            showActionResultMessage(
                ks::i18n::contextText(
                    QStringLiteral("process.thread.menu.affinity"),
                    QStringLiteral("线程亲和性")),
                actionOk,
                resultText.toStdString(),
                actionEvent);
            requestAsyncThreadRefresh(true);
        });
    QAction* suspendAction = contextMenu.addAction(
        blueTintedIcon(":/Icon/process_suspend.svg"),
        "挂起线程");
    QAction* resumeAction = contextMenu.addAction(
        blueTintedIcon(":/Icon/process_resume.svg"),
        "恢复线程");
    QAction* r0SuspendThreadAction = contextMenu.addAction(
        blueTintedIcon(":/Icon/process_suspend.svg"),
        ks::i18n::contextText(
            QStringLiteral("process.thread.menu.r0_suspend"),
            QStringLiteral("R0挂起线程")));
    QAction* r0ResumeThreadAction = contextMenu.addAction(
        blueTintedIcon(":/Icon/process_resume.svg"),
        ks::i18n::contextText(
            QStringLiteral("process.thread.menu.r0_resume"),
            QStringLiteral("R0恢复线程")));
    QAction* suspendDriverThreadAction = contextMenu.addAction(
        blueTintedIcon(":/Icon/process_suspend.svg"),
        ks::i18n::contextText(
            QStringLiteral("process.thread.menu.driver_suspend"),
            QStringLiteral("ZwSuspendThread / NtSuspendThread（实验性）")));
    QAction* resumeDriverThreadAction = contextMenu.addAction(
        blueTintedIcon(":/Icon/process_resume.svg"),
        ks::i18n::contextText(
            QStringLiteral("process.thread.menu.driver_resume"),
            QStringLiteral("ZwResumeThread / NtResumeThread（实验性）")));
    QMenu* terminateDriverThreadMenu = contextMenu.addMenu(
        blueTintedIcon(":/Icon/process_terminate.svg"),
        ks::i18n::contextText(
            QStringLiteral("process.thread.menu.driver_terminate_experimental"),
            QStringLiteral("结束驱动线程（实验性原始 API）")));
    QAction* terminateDriverThreadPspAction = terminateDriverThreadMenu->addAction(
        ks::i18n::contextText(
            QStringLiteral("process.thread.menu.driver_terminate.psp"),
            QStringLiteral("PspTerminateThreadByPointer（实验性/未文档化）")));
    QAction* terminateDriverThreadZwAction = terminateDriverThreadMenu->addAction(
        ks::i18n::contextText(
            QStringLiteral("process.thread.menu.driver_terminate.zw"),
            QStringLiteral("ZwTerminateThread / NtTerminateThread（实验性）")));
    QAction* terminateDriverThreadNormalApcAction = terminateDriverThreadMenu->addAction(
        ks::i18n::contextText(
            QStringLiteral("process.thread.menu.driver_terminate.normal_apc"),
            QStringLiteral("KeInsertQueueApc → Normal Kernel APC → PsTerminateSystemThread（实验性）")));
    QAction* terminateDriverThreadSpecialApcAction = terminateDriverThreadMenu->addAction(
        ks::i18n::contextText(
            QStringLiteral("process.thread.menu.driver_terminate.special_apc"),
            QStringLiteral("KeInsertQueueApc → Special Kernel APC → Normal Kernel APC → PsTerminateSystemThread（实验性）")));
    // 整机重启不属于“结束线程”，从这个子菜单移出，改放到菜单最下方单独一组（见“整机动作”段）。
    QAction* terminateAction = contextMenu.addAction(
        blueTintedIcon(":/Icon/process_terminate.svg"),
        "结束线程");
    QAction* r0TerminateThreadAction = contextMenu.addAction(
        blueTintedIcon(":/Icon/process_terminate.svg"),
        ks::i18n::contextText(
            QStringLiteral("process.thread.menu.r0_terminate"),
            QStringLiteral("R0结束线程")));

    const bool hasR0ThreadControlTarget =
        clickedThreadRecord != nullptr &&
        clickedThreadRecord->ownerPid > 4U &&
        clickedThreadRecord->threadId != 0U;
    const bool hasDriverThreadTarget =
        clickedThreadRecord != nullptr &&
        clickedThreadRecord->ownerPid == 4U &&
        clickedThreadRecord->threadId != 0U &&
        clickedThreadRecord->createTime100ns != 0ULL &&
        (clickedThreadRecord->startAddress != 0ULL ||
         clickedThreadRecord->win32StartAddress != 0ULL);
    r0SuspendThreadAction->setEnabled(hasR0ThreadControlTarget);
    r0ResumeThreadAction->setEnabled(hasR0ThreadControlTarget);
    r0TerminateThreadAction->setEnabled(hasR0ThreadControlTarget);
    suspendDriverThreadAction->setVisible(hasDriverThreadTarget);
    resumeDriverThreadAction->setVisible(hasDriverThreadTarget);
    terminateDriverThreadMenu->menuAction()->setVisible(hasDriverThreadTarget);

    // ======== R0 线程控制灰显原因 ========
    // R0 挂起/恢复/结束只接受 PID 大于 4 且有 TID 的线程；PID 不大于 4 的实际只有
    // Idle（PID 0）和 System（PID 4），这里把这一灰显原因写进悬停说明。
    // r0ControlDisabledToolTip：所属进程是 Idle/System 时，三项 R0 线程控制共用的灰显说明。
    const QString r0ControlDisabledToolTip = ks::i18n::sourceText(
        QStringLiteral("系统进程（PID 0 或 4）的线程不能用 R0 挂起、恢复或结束。"));
    if (clickedThreadRecord != nullptr && clickedThreadRecord->ownerPid <= 4U)
    {
        r0SuspendThreadAction->setToolTip(r0ControlDisabledToolTip);
        r0ResumeThreadAction->setToolTip(r0ControlDisabledToolTip);
        r0TerminateThreadAction->setToolTip(r0ControlDisabledToolTip);
    }

    if (clickedThreadIsR0Only)
    {
        // 只在内核枚举中出现的线程：普通方式（R3 打开线程）的调用栈、挂起、恢复、结束和亲和性都不可用；
        // “线程详细信息”“内核转储调用栈”“反汇编起始地址”保持可用；
        // PID 大于 4 时还可以按已冻结的 PID/TID 走 R0 挂起、恢复和结束。
        stackAction->setEnabled(false);
        suspendAction->setEnabled(false);
        resumeAction->setEnabled(false);
        terminateAction->setEnabled(false);

        // “查看调用栈”灰显时指向同样能看栈、且对这类线程可用的“内核转储调用栈”。
        stackAction->setToolTip(
            ks::i18n::sourceText(QStringLiteral("这个线程只在内核枚举中出现，不能用普通方式查看调用栈。可改用“%1”。"))
                .arg(kernelDumpStackAction->text()));

        // 普通挂起/恢复/结束：R0 对应项可用时点名改用哪一项，不可用时只说明原因。
        if (hasR0ThreadControlTarget)
        {
            suspendAction->setToolTip(
                ks::i18n::sourceText(QStringLiteral("这个线程只在内核枚举中出现，不能用普通方式挂起。可改用“%1”。"))
                    .arg(r0SuspendThreadAction->text()));
            resumeAction->setToolTip(
                ks::i18n::sourceText(QStringLiteral("这个线程只在内核枚举中出现，不能用普通方式恢复。可改用“%1”。"))
                    .arg(r0ResumeThreadAction->text()));
            terminateAction->setToolTip(
                ks::i18n::sourceText(QStringLiteral("这个线程只在内核枚举中出现，不能用普通方式结束。可改用“%1”。"))
                    .arg(r0TerminateThreadAction->text()));
        }
        else
        {
            // normalControlBlockedToolTip：R0 对应项也灰显时，普通挂起/恢复/结束共用的说明。
            const QString normalControlBlockedToolTip = ks::i18n::sourceText(
                QStringLiteral("这个线程只在内核枚举中出现，不能用普通方式挂起、恢复或结束。"));
            suspendAction->setToolTip(normalControlBlockedToolTip);
            resumeAction->setToolTip(normalControlBlockedToolTip);
            terminateAction->setToolTip(normalControlBlockedToolTip);
        }

        // 亲和性子菜单整体灰显：说明同时写到子菜单自身和它在父菜单里的条目上，悬停父菜单条目即可看到。
        if (affinityMenu != nullptr)
        {
            // affinityBlockedToolTip：亲和性子菜单灰显原因。
            const QString affinityBlockedToolTip = ks::i18n::contextText(
                QStringLiteral("process.thread.menu.affinity.suspect.tooltip"),
                QStringLiteral("这个线程只在内核枚举中出现，不能用普通方式设置亲和性。"));
            affinityMenu->setEnabled(false);
            affinityMenu->setToolTip(affinityBlockedToolTip);
            affinityMenu->menuAction()->setToolTip(affinityBlockedToolTip);
        }

        // R0 挂起/恢复/结束可用时说明将通过驱动按 TID 执行；灰显时保留上面写好的灰显原因。
        if (hasR0ThreadControlTarget)
        {
            // r0ControlToolTip：R0 挂起/恢复共用的执行方式说明。
            const QString r0ControlToolTip = ks::i18n::contextText(
                QStringLiteral("process.thread.r0_control.suspect.tooltip"),
                QStringLiteral("这个线程只在内核枚举中出现，将通过驱动按 TID 挂起或恢复。"));
            r0SuspendThreadAction->setToolTip(r0ControlToolTip);
            r0ResumeThreadAction->setToolTip(r0ControlToolTip);
            r0TerminateThreadAction->setToolTip(
                ks::i18n::contextText(
                    QStringLiteral("process.thread.r0_terminate.suspect.tooltip"),
                    QStringLiteral("这个线程只在内核枚举中出现，将通过驱动按 TID 强制结束。")));
        }
    }

    // ======== 反汇编起始地址 ========
    // 菜单弹出前冻结起始地址与所属进程身份，菜单期间列表刷新不会改变本次动作目标。
    // 优先使用 Win32StartAddress（用户线程真正的入口函数），为 0 时退回 StartAddress。
    const std::uint64_t disassembleStartAddress = clickedThreadRecord == nullptr
        ? 0ULL
        : (clickedThreadRecord->win32StartAddress != 0ULL
            ? clickedThreadRecord->win32StartAddress
            : clickedThreadRecord->startAddress); // disassembleStartAddress：要反汇编的线程起始地址。
    const std::uint32_t disassembleOwnerPid =
        clickedThreadRecord != nullptr ? clickedThreadRecord->ownerPid : 0U; // disassembleOwnerPid：线程所属进程 PID。
    const std::uint32_t disassembleThreadId =
        clickedThreadRecord != nullptr ? clickedThreadRecord->threadId : 0U; // disassembleThreadId：线程 TID，只用于来源说明。
    const std::uint64_t disassembleThreadCreateTime =
        clickedThreadRecord != nullptr ? clickedThreadRecord->createTime100ns : 0ULL; // disassembleThreadCreateTime：线程创建时间，用于排除同 PID 的旧进程。
    std::uint64_t disassembleOwnerCreationTime = 0ULL; // disassembleOwnerCreationTime：所属进程创建时间，查不到时为 0，此时用户态地址不跳转。
    // 从进程缓存里找同 PID、仍存活、且早于线程创建的进程实例，拿它的创建时间防止 PID 复用。
    for (const auto& cachePair : m_cacheByIdentity)
    {
        const CacheEntry& cacheEntry = cachePair.second; // cacheEntry：当前遍历到的进程缓存项。
        if (disassembleOwnerPid == 0U ||
            cacheEntry.record.pid != disassembleOwnerPid ||
            cacheEntry.isExitedInLatestRound ||
            cacheEntry.record.creationTime100ns == 0ULL)
        {
            continue;
        }
        if (disassembleThreadCreateTime != 0ULL &&
            cacheEntry.record.creationTime100ns > disassembleThreadCreateTime)
        {
            continue;
        }
        disassembleOwnerCreationTime = cacheEntry.record.creationTime100ns;
        break;
    }
    contextMenu.addSeparator();
    QAction* disassembleStartAction = contextMenu.addAction(
        blueTintedIcon(":/Icon/memwb_tab_disasm.svg"),
        ks::i18n::sourceText(QStringLiteral("反汇编起始地址")));
    // 没有起始地址的行置灰，避免点了没反应。
    disassembleStartAction->setEnabled(disassembleStartAddress != 0ULL);

    // ======== 整机动作（单独一组，排在最下方）========
    // 原先挂在“结束驱动线程”子菜单末尾，点下去却是整台电脑重启；这里移出来单独分组：
    // - 标题直接写后果“整机：立即重启”，入口图标使用共享 Danger 语义色（ErrorColor）；
    // - 显示条件与原子菜单一致：只有 System 进程里可识别的驱动线程才出现；
    // - 点击后仍走 executeExperimentalFirmwareRebootAction，两次确认框保持不变。
    QAction* const firmwareRebootSeparator = contextMenu.addSeparator(); // firmwareRebootSeparator：整机动作组前的分隔线，随动作一起显隐。
    QAction* firmwareRebootAction = contextMenu.addAction(
        ks::ui::MakeThemeAccentIcon(
            QIcon(QStringLiteral(":/Icon/rxpf_keep_modified.svg")),
            KswordTheme::ErrorColor()),
        ks::i18n::sourceText(QStringLiteral("整机：立即重启（实验性）"))); // firmwareRebootAction：整机重启入口。
    firmwareRebootAction->setToolTip(ks::i18n::sourceText(
        QStringLiteral("整台电脑立即重启，未保存的数据全部丢失。执行前会再确认两次。")));
    firmwareRebootSeparator->setVisible(hasDriverThreadTarget);
    firmwareRebootAction->setVisible(hasDriverThreadTarget);

    m_threadContextMenuVisible = true;
    QAction* selectedAction = contextMenu.exec(m_threadTable->viewport()->mapToGlobal(localPosition));
    m_threadContextMenuVisible = false;
    if (selectedAction == nullptr)
    {
        clearThreadContextActionBinding();
        return;
    }

    {
        kLogEvent logEvent;
        info << logEvent
            << "[ProcessDock] 线程右键菜单执行动作: " << selectedAction->text().toStdString()
            << eol;
    }

    if (selectedAction == copyCellAction) { copyCurrentThreadCell(); }
    else if (selectedAction == copyRowAction) { copyCurrentThreadRow(); }
    else if (selectedAction == detailAction) { openThreadOwnerProcessDetails(); }
    else if (selectedAction == threadDetailAction) { openThreadStackWindow(true); }
    else if (selectedAction == stackAction) { openThreadStackWindow(); }
    else if (selectedAction == kernelDumpStackAction)
    {
        // 使用弹菜单前冻结的线程目标打开转储窗口；窗口不会自动展开，要等用户选好转储文件后点执行。
        ShowKernelDumpStackWindow(this, kernelDumpStackTarget);
    }
    else if (selectedAction == suspendAction) { executeSuspendThreadAction(); }
    else if (selectedAction == resumeAction) { executeResumeThreadAction(); }
    else if (selectedAction == r0SuspendThreadAction) { executeR0SuspendThreadAction(); }
    else if (selectedAction == r0ResumeThreadAction) { executeR0ResumeThreadAction(); }
    else if (selectedAction == suspendDriverThreadAction) { executeSuspendDriverThreadAction(); }
    else if (selectedAction == resumeDriverThreadAction) { executeResumeDriverThreadAction(); }
    else if (selectedAction == terminateDriverThreadPspAction) { executeTerminateDriverThreadAction(KSWORD_ARK_DRIVER_THREAD_TERMINATE_METHOD_PSP_BY_POINTER); }
    else if (selectedAction == terminateDriverThreadZwAction) { executeTerminateDriverThreadAction(KSWORD_ARK_DRIVER_THREAD_TERMINATE_METHOD_ZW_OR_NT); }
    else if (selectedAction == terminateDriverThreadNormalApcAction) { executeTerminateDriverThreadAction(KSWORD_ARK_DRIVER_THREAD_TERMINATE_METHOD_NORMAL_APC); }
    else if (selectedAction == terminateDriverThreadSpecialApcAction) { executeTerminateDriverThreadAction(KSWORD_ARK_DRIVER_THREAD_TERMINATE_METHOD_SPECIAL_TO_NORMAL_APC); }
    else if (selectedAction == firmwareRebootAction) { executeExperimentalFirmwareRebootAction(); }
    else if (selectedAction == terminateAction) { executeTerminateThreadAction(); }
    else if (selectedAction == r0TerminateThreadAction) { executeR0TerminateThreadAction(); }
    else if (selectedAction == disassembleStartAction)
    {
        // 先解除行绑定：内核反汇编窗口是模态的，期间列表刷新不应再按旧绑定找行。
        clearThreadContextActionBinding();
        const QString sourceDescription = ks::i18n::sourceText(QStringLiteral("线程 %1 起始地址"))
            .arg(disassembleThreadId); // sourceDescription：内核反汇编窗口的来源说明。
        (void)OpenThreadCodeAddress(
            this,
            disassembleOwnerPid,
            disassembleOwnerCreationTime,
            disassembleStartAddress,
            sourceDescription);
    }

    clearThreadContextActionBinding();
}

void ProcessDock::copyCurrentThreadCell()
{
    if (m_threadTable == nullptr)
    {
        return;
    }

    const QModelIndex currentIndex = m_threadTable->currentIndex();
    if (!currentIndex.isValid())
    {
        return;
    }

    const int currentColumn = currentIndex.column();
    if (currentColumn < 0)
    {
        return;
    }

    QApplication::clipboard()->setText(currentIndex.data(Qt::DisplayRole).toString());
}

void ProcessDock::copyCurrentThreadRow()
{
    if (m_threadTable == nullptr)
    {
        return;
    }

    const QModelIndex currentIndex = m_threadTable->currentIndex();
    if (!currentIndex.isValid())
    {
        return;
    }

    QStringList rowFields;
    rowFields.reserve(static_cast<int>(ThreadTableColumn::Count));
    for (int columnIndex = 0; columnIndex < static_cast<int>(ThreadTableColumn::Count); ++columnIndex)
    {
        rowFields.push_back(currentIndex.siblingAtColumn(columnIndex).data(Qt::DisplayRole).toString());
    }
    QApplication::clipboard()->setText(rowFields.join("\t"));
}

void ProcessDock::openThreadOwnerProcessDetails()
{
    const ks::process::SystemThreadRecord* threadRecord = selectedThreadRecord();
    if (threadRecord == nullptr)
    {
        return;
    }

    kLogEvent actionEvent;
    if (threadRecord->ownerPid == 0)
    {
        const std::string detailText = "当前线程没有可用的所属进程 PID。";
        warn << actionEvent << "[ProcessDock] openThreadOwnerProcessDetails: ownerPid=0" << eol;
        showActionResultMessage("转到进程详细信息", false, detailText, actionEvent);
        return;
    }

    info << actionEvent
        << "[ProcessDock] openThreadOwnerProcessDetails: pid=" << threadRecord->ownerPid
        << ", tid=" << threadRecord->threadId
        << eol;
    openProcessDetailWindowByPid(threadRecord->ownerPid);
}

void ProcessDock::openThreadStackWindow(const bool openDetails)
{
    // Phase-8 调用栈入口：
    // - 从当前线程行构造 ThreadStackTarget；
    // - 用户态调用栈由 ThreadStackWindow 捕获；
    // - R0 KTHREAD 字段只作为内核栈边界诊断展示。
    const ks::process::SystemThreadRecord* threadRecord = selectedThreadRecord();
    if (threadRecord == nullptr)
    {
        return;
    }

    // 与右键菜单“内核转储调用栈”共用同一份目标构造规则。
    const ThreadStackTarget target = buildThreadStackTargetFromRecord(*threadRecord, m_cacheByIdentity); // target：本次打开窗口的线程目标。

    if (openDetails)
    {
        ShowThreadDetailWindow(this, target);
        return;
    }
    auto* stackWindow = new ThreadStackWindow(target, this);
    stackWindow->setAttribute(Qt::WA_DeleteOnClose, true);
    stackWindow->show();
    stackWindow->raise();
    stackWindow->activateWindow();

    kLogEvent actionEvent;
    info << actionEvent
        << "[ProcessDock] openThreadStackWindow: pid=" << target.processId
        << ", tid=" << target.threadId
        << eol;
}

void ProcessDock::executeSuspendThreadAction()
{
    const ks::process::SystemThreadRecord* threadRecord = selectedThreadRecord();
    if (threadRecord == nullptr)
    {
        return;
    }

    kLogEvent actionEvent;
    std::string detailText;
    const bool actionOk = ks::process::SuspendThreadIfIdentityMatches(
        threadRecord->threadId,
        threadRecord->ownerPid,
        threadRecord->createTime100ns,
        &detailText);
    (actionOk ? info : err) << actionEvent
        << "[ProcessDock] executeSuspendThreadAction: tid=" << threadRecord->threadId
        << ", actionOk=" << (actionOk ? "true" : "false")
        << eol;
    showActionResultMessage("挂起线程", actionOk, detailText, actionEvent);
    requestAsyncThreadRefresh(true);
}

void ProcessDock::executeResumeThreadAction()
{
    const ks::process::SystemThreadRecord* threadRecord = selectedThreadRecord();
    if (threadRecord == nullptr)
    {
        return;
    }

    kLogEvent actionEvent;
    std::string detailText;
    const bool actionOk = ks::process::ResumeThreadIfIdentityMatches(
        threadRecord->threadId,
        threadRecord->ownerPid,
        threadRecord->createTime100ns,
        &detailText);
    (actionOk ? info : err) << actionEvent
        << "[ProcessDock] executeResumeThreadAction: tid=" << threadRecord->threadId
        << ", actionOk=" << (actionOk ? "true" : "false")
        << eol;
    showActionResultMessage("恢复线程", actionOk, detailText, actionEvent);
    requestAsyncThreadRefresh(true);
}

void ProcessDock::executeR0SuspendThreadAction()
{
    const ks::process::SystemThreadRecord* selectedThread = selectedThreadRecord();
    if (selectedThread == nullptr || selectedThread->ownerPid <= 4U ||
        selectedThread->threadId == 0U)
    {
        return;
    }
    const ks::process::SystemThreadRecord threadRecord = *selectedThread;

    const QMessageBox::StandardButton confirmation = QMessageBox::warning(
        this,
        ks::i18n::contextText(
            QStringLiteral("process.thread.r0_suspend.confirm.title"),
            QStringLiteral("R0挂起线程")),
        ks::i18n::contextText(
            QStringLiteral("process.thread.r0_suspend.confirm.body"),
            QStringLiteral("将通过 R0 挂起 PID %2 的线程 %1。目标程序可能失去响应，是否继续？"))
            .arg(threadRecord.threadId)
            .arg(threadRecord.ownerPid),
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);
    if (confirmation != QMessageBox::Yes)
    {
        return;
    }

    kLogEvent actionEvent;
    const ksword::ark::DriverClient driverClient;
    const ksword::ark::IoResult result = driverClient.setThreadSuspended(
        threadRecord.threadId,
        threadRecord.ownerPid,
        true);
    const std::string detailText = threadIoMessageStdString(result.message);
    (result.ok ? info : err) << actionEvent
        << "[ProcessDock] executeR0SuspendThreadAction: pid="
        << threadRecord.ownerPid
        << ", tid="
        << threadRecord.threadId
        << ", actionOk="
        << (result.ok ? "true" : "false")
        << ", detail="
        << detailText
        << eol;
    showActionResultMessage(
        ks::i18n::contextText(
            QStringLiteral("process.thread.r0_suspend.result.title"),
            QStringLiteral("R0挂起线程")),
        result.ok,
        detailText,
        actionEvent);
    requestAsyncThreadRefresh(true);
}

void ProcessDock::executeR0ResumeThreadAction()
{
    const ks::process::SystemThreadRecord* threadRecord = selectedThreadRecord();
    if (threadRecord == nullptr || threadRecord->ownerPid <= 4U || threadRecord->threadId == 0U)
    {
        return;
    }

    kLogEvent actionEvent;
    const ksword::ark::DriverClient driverClient;
    const ksword::ark::IoResult result = driverClient.setThreadSuspended(
        threadRecord->threadId,
        threadRecord->ownerPid,
        false);
    const std::string detailText = threadIoMessageStdString(result.message);
    (result.ok ? info : err) << actionEvent
        << "[ProcessDock] executeR0ResumeThreadAction: pid="
        << threadRecord->ownerPid
        << ", tid="
        << threadRecord->threadId
        << ", actionOk="
        << (result.ok ? "true" : "false")
        << ", detail="
        << detailText
        << eol;
    showActionResultMessage(
        ks::i18n::contextText(
            QStringLiteral("process.thread.r0_resume.result.title"),
            QStringLiteral("R0恢复线程")),
        result.ok,
        detailText,
        actionEvent);
    requestAsyncThreadRefresh(true);
}

void ProcessDock::executeSuspendDriverThreadAction()
{
    const ks::process::SystemThreadRecord* selectedThread = selectedThreadRecord();
    if (selectedThread == nullptr || selectedThread->ownerPid != 4U ||
        selectedThread->threadId == 0U || selectedThread->createTime100ns == 0ULL)
    {
        return;
    }
    // QMessageBox::critical enters a nested event loop. Preserve the complete
    // identity before opening it so an async table refresh cannot invalidate
    // the selected m_threadRecordList element or replace the requested target.
    const ks::process::SystemThreadRecord threadRecord = *selectedThread;
    const std::uint64_t startAddress = threadRecord.startAddress != 0ULL
        ? threadRecord.startAddress
        : threadRecord.win32StartAddress;
    if (startAddress == 0ULL)
    {
        return;
    }

    const QMessageBox::StandardButton confirmation = QMessageBox::critical(
        this,
        ks::i18n::contextText(
            QStringLiteral("process.thread.driver_suspend.confirm.title"),
            QStringLiteral("挂起驱动线程")),
        ks::i18n::contextText(
            QStringLiteral("process.thread.driver_suspend.confirm.body"),
            QStringLiteral("即将挂起 System(PID 4) 的驱动线程 %1。此操作可能冻结磁盘、网络或安全组件，并可能导致系统死锁或蓝屏。仅在已保存工作且可强制重启时继续。"))
            .arg(threadRecord.threadId),
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);
    if (confirmation != QMessageBox::Yes)
    {
        return;
    }

    kLogEvent actionEvent;
    const ksword::ark::DriverClient driverClient;
    const ksword::ark::IoResult result = driverClient.controlDriverThread(
        threadRecord.threadId,
        startAddress,
        threadRecord.createTime100ns,
        KSWORD_ARK_DRIVER_THREAD_ACTION_SUSPEND,
        KSWORD_ARK_DRIVER_THREAD_TERMINATE_METHOD_NONE,
        true);
    const std::string detailText = threadIoMessageStdString(result.message);
    (result.ok ? info : err) << actionEvent
        << "[ProcessDock] executeSuspendDriverThreadAction: tid=" << threadRecord.threadId
        << ", start=0x" << std::hex << startAddress << std::dec
        << ", actionOk=" << (result.ok ? "true" : "false")
        << ", detail=" << detailText
        << eol;
    showActionResultMessage(
        ks::i18n::contextText(
            QStringLiteral("process.thread.driver_suspend.result.title"),
            QStringLiteral("挂起驱动线程")),
        result.ok,
        detailText,
        actionEvent);
    requestAsyncThreadRefresh(true);
}

void ProcessDock::executeResumeDriverThreadAction()
{
    const ks::process::SystemThreadRecord* selectedThread = selectedThreadRecord();
    if (selectedThread == nullptr || selectedThread->ownerPid != 4U ||
        selectedThread->threadId == 0U || selectedThread->createTime100ns == 0ULL)
    {
        return;
    }
    const ks::process::SystemThreadRecord threadRecord = *selectedThread;
    const std::uint64_t startAddress = threadRecord.startAddress != 0ULL
        ? threadRecord.startAddress
        : threadRecord.win32StartAddress;
    if (startAddress == 0ULL)
    {
        return;
    }

    kLogEvent actionEvent;
    const ksword::ark::DriverClient driverClient;
    const ksword::ark::IoResult result = driverClient.controlDriverThread(
        threadRecord.threadId,
        startAddress,
        threadRecord.createTime100ns,
        KSWORD_ARK_DRIVER_THREAD_ACTION_RESUME,
        KSWORD_ARK_DRIVER_THREAD_TERMINATE_METHOD_NONE,
        false);
    const std::string detailText = threadIoMessageStdString(result.message);
    (result.ok ? info : err) << actionEvent
        << "[ProcessDock] executeResumeDriverThreadAction: tid=" << threadRecord.threadId
        << ", start=0x" << std::hex << startAddress << std::dec
        << ", actionOk=" << (result.ok ? "true" : "false")
        << ", detail=" << detailText
        << eol;
    showActionResultMessage(
        ks::i18n::contextText(
            QStringLiteral("process.thread.driver_resume.result.title"),
            QStringLiteral("恢复驱动线程")),
        result.ok,
        detailText,
        actionEvent);
    requestAsyncThreadRefresh(true);
}

void ProcessDock::executeTerminateDriverThreadAction(const unsigned long terminateMethod)
{
    const ks::process::SystemThreadRecord* selectedThread = selectedThreadRecord();
    if (selectedThread == nullptr || selectedThread->ownerPid != 4U ||
        selectedThread->threadId == 0U || selectedThread->createTime100ns == 0ULL)
    {
        return;
    }
    // Keep the identity tuple immutable while invoking the driver action.
    const ks::process::SystemThreadRecord threadRecord = *selectedThread;
    const std::uint64_t startAddress = threadRecord.startAddress != 0ULL
        ? threadRecord.startAddress
        : threadRecord.win32StartAddress;
    if (startAddress == 0ULL)
    {
        return;
    }

    switch (terminateMethod)
    {
    case KSWORD_ARK_DRIVER_THREAD_TERMINATE_METHOD_PSP_BY_POINTER:
    case KSWORD_ARK_DRIVER_THREAD_TERMINATE_METHOD_ZW_OR_NT:
    case KSWORD_ARK_DRIVER_THREAD_TERMINATE_METHOD_NORMAL_APC:
    case KSWORD_ARK_DRIVER_THREAD_TERMINATE_METHOD_SPECIAL_TO_NORMAL_APC:
        break;
    default:
        return;
    }

    // 取消时直接返回：线程右键菜单在动作返回后统一 clearThreadContextActionBinding()。
    if (!ks::ui::confirmDestructiveAction(
            this,
            QStringLiteral("thread-termination-driver"),
            ks::i18n::contextText(
                QStringLiteral("process.thread.driver_terminate.result.title"),
                QStringLiteral("强制结束驱动线程")),
            ks::i18n::sourceText(QStringLiteral("System (PID 4) 的驱动线程 TID %1；起始地址 0x%2"))
                .arg(threadRecord.threadId)
                .arg(startAddress, 0, 16),
            ks::i18n::sourceText(QStringLiteral(
                "强制结束内核驱动线程不可逆且极其危险：可能使磁盘、网络或安全组件失效，导致系统死锁或立即蓝屏，所有未保存的数据都会丢失。仅在已保存工作且可强制重启时继续。"))))
    {
        return;
    }

    kLogEvent actionEvent;
    const ksword::ark::DriverClient driverClient;
    const ksword::ark::IoResult result = driverClient.controlDriverThread(
        threadRecord.threadId,
        startAddress,
        threadRecord.createTime100ns,
        KSWORD_ARK_DRIVER_THREAD_ACTION_TERMINATE,
        terminateMethod,
        true);
    const std::string detailText = threadIoMessageStdString(result.message);
    (result.ok ? info : err) << actionEvent
        << "[ProcessDock] executeTerminateDriverThreadAction: tid=" << threadRecord.threadId
        << ", start=0x" << std::hex << startAddress << std::dec
        << ", terminateMethod=" << terminateMethod
        << ", actionOk=" << (result.ok ? "true" : "false")
        << ", detail=" << detailText
        << eol;
    showActionResultMessage(
        ks::i18n::contextText(
            QStringLiteral("process.thread.driver_terminate.result.title"),
            QStringLiteral("强制结束驱动线程")),
        result.ok,
        detailText,
        actionEvent);
    requestAsyncThreadRefresh(true);
}

void ProcessDock::executeExperimentalFirmwareRebootAction()
{
    const QMessageBox::StandardButton firstConfirmation = QMessageBox::critical(
        this,
        ks::i18n::contextText(
            QStringLiteral("process.thread.hal_return.confirm.title"),
            QStringLiteral("HalReturnToFirmware 实验性整机动作")),
        ks::i18n::contextText(
            QStringLiteral("process.thread.hal_return.confirm.body"),
            QStringLiteral("HalReturnToFirmware(HalRebootRoutine) 不是线程终止 API，而是不受支持的整机固件返回动作。它会绕过所选线程和进程保护，可能立即重启、丢失所有未保存数据，或在当前平台失败/崩溃。是否进入最终确认？")),
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);
    if (firstConfirmation != QMessageBox::Yes)
    {
        return;
    }
    const QMessageBox::StandardButton finalConfirmation = QMessageBox::critical(
        this,
        ks::i18n::contextText(
            QStringLiteral("process.thread.hal_return.final.title"),
            QStringLiteral("最终确认：立即调用原始 API")),
        ks::i18n::contextText(
            QStringLiteral("process.thread.hal_return.final.body"),
            QStringLiteral("最后确认：立即调用 HalReturnToFirmware(HalRebootRoutine)。成功时系统不会返回本程序。")),
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);
    if (finalConfirmation != QMessageBox::Yes)
    {
        return;
    }

    kLogEvent actionEvent;
    const ksword::ark::DriverClient driverClient;
    const ksword::ark::IoResult result = driverClient.experimentalReturnToFirmware();
    const std::string detailText = threadIoMessageStdString(result.message);
    (result.ok ? warn : err) << actionEvent
        << "[ProcessDock] executeExperimentalFirmwareRebootAction: actionOk="
        << (result.ok ? "true" : "false")
        << ", detail=" << detailText
        << eol;
    showActionResultMessage(
        ks::i18n::contextText(
            QStringLiteral("process.thread.hal_return.result.title"),
            QStringLiteral("HalReturnToFirmware 实验性整机动作")),
        result.ok,
        detailText,
        actionEvent);
}

void ProcessDock::executeTerminateThreadAction()
{
    const ks::process::SystemThreadRecord* selectedThread = selectedThreadRecord();
    if (selectedThread == nullptr)
    {
        return;
    }
    // 确认框是模态的，期间线程列表可能刷新并重建缓存；先复制记录，避免确认后访问失效指针。
    const ks::process::SystemThreadRecord threadRecordCopy = *selectedThread;
    const ks::process::SystemThreadRecord* const threadRecord = &threadRecordCopy;

    // 取消时直接返回：线程右键菜单在动作返回后统一 clearThreadContextActionBinding()。
    const QString ownerProcessName = QString::fromStdString(threadRecord->ownerProcessName).trimmed();
    if (!ks::ui::confirmDestructiveAction(
            this,
            QStringLiteral("thread-termination-r3"),
            ks::i18n::sourceText(QStringLiteral("结束线程")),
            ks::i18n::sourceText(QStringLiteral("线程 TID %1；所属进程 %2（PID %3）"))
                .arg(QString::number(threadRecord->threadId),
                     ownerProcessName.isEmpty() ? QStringLiteral("-") : ownerProcessName,
                     QString::number(threadRecord->ownerPid)),
            ks::i18n::sourceText(QStringLiteral(
                "强制结束线程不可逆：线程持有的锁和资源不会被释放，所属进程可能卡死、崩溃或丢失未保存的数据。"))))
    {
        return;
    }

    kLogEvent actionEvent;
    std::string detailText;
    const bool actionOk = ks::process::TerminateThreadIfIdentityMatches(
        threadRecord->threadId,
        threadRecord->ownerPid,
        threadRecord->createTime100ns,
        &detailText);
    (actionOk ? info : err) << actionEvent
        << "[ProcessDock] executeTerminateThreadAction: tid=" << threadRecord->threadId
        << ", actionOk=" << (actionOk ? "true" : "false")
        << eol;
    showActionResultMessage("结束线程", actionOk, detailText, actionEvent);
    requestAsyncThreadRefresh(true);
}

void ProcessDock::executeR0TerminateThreadAction()
{
    const ks::process::SystemThreadRecord* selectedThread = selectedThreadRecord();
    if (selectedThread == nullptr || selectedThread->ownerPid <= 4U ||
        selectedThread->threadId == 0U)
    {
        return;
    }
    const ks::process::SystemThreadRecord threadRecord = *selectedThread;

    // 取消时直接返回：线程右键菜单在动作返回后统一 clearThreadContextActionBinding()。
    const QString ownerProcessName = QString::fromStdString(threadRecord.ownerProcessName).trimmed();
    if (!ks::ui::confirmDestructiveAction(
            this,
            QStringLiteral("thread-termination-r0"),
            ks::i18n::contextText(
                QStringLiteral("process.thread.r0_terminate.result.title"),
                QStringLiteral("R0结束线程")),
            ks::i18n::sourceText(QStringLiteral("线程 TID %1；所属进程 %2（PID %3）"))
                .arg(QString::number(threadRecord.threadId),
                     ownerProcessName.isEmpty() ? QStringLiteral("-") : ownerProcessName,
                     QString::number(threadRecord.ownerPid)),
            ks::i18n::sourceText(QStringLiteral(
                "通过 R0 驱动强制结束线程，操作不可逆且可绕过进程保护：线程持有的锁和资源不会被释放，所属进程可能卡死、崩溃或丢失未保存的数据；选错目标还可能导致系统不稳定或蓝屏。"))))
    {
        return;
    }

    kLogEvent actionEvent;
    const ksword::ark::DriverClient driverClient;
    const ksword::ark::IoResult result = driverClient.terminateThread(
        threadRecord.threadId,
        threadRecord.ownerPid,
        static_cast<long>(0xC0000005u));
    const std::string detailText = threadIoMessageStdString(result.message);
    (result.ok ? info : err) << actionEvent
        << "[ProcessDock] executeR0TerminateThreadAction: pid="
        << threadRecord.ownerPid
        << ", tid="
        << threadRecord.threadId
        << ", actionOk="
        << (result.ok ? "true" : "false")
        << ", detail="
        << detailText
        << eol;
    showActionResultMessage(
        ks::i18n::contextText(
            QStringLiteral("process.thread.r0_terminate.result.title"),
            QStringLiteral("R0结束线程")),
        result.ok,
        detailText,
        actionEvent);
    requestAsyncThreadRefresh(true);
}
