#include "../Framework/BackgroundTaskRegistry.h"
#include "../UI/KeyboardItemActivation.h"
#include "ProcessDock.h"
#include <QRegularExpression>
#include "../UI/ShortcutRegistry.h"
#include <map>
#include <stdexcept>
#include "ProcessActivitySeriesCache.h"
#include "../UI/TableContextMenu.h"
#include "../UI/WindowTargetPicker.h"
#include "../UI/RetainedCleanupJob.h"
#include "../UI/FlatButtonTheme.h"
#include "ProcessAffinityUtils.h"
#include "ProcessAffinityPersistence.h"
#include "ProcessCpuCapacityCell.h"
#include "ProcessDetectionPane.h"
#include "ProcessDetectionSelector.h"
#include "../ksword/string/string.h"
#include "ProcessResearchCatalog.h"
#include "./ProcessGpuTableView.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/PageControlStyle.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/TablePresentation.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/SecondaryPageLayout.h"
#include "../UI/FlowLayout.h"
#include <QEvent>
#include <QDynamicPropertyChangeEvent>
#include "../UI/TableInteractionSupport.h"
#include "../UI/VisibleTableWidget.h"
#include "../UI/ThemeBinding.h"
#include "../UI/ThemeStatusRole.h"
#include "../UI/ThemeAccentIcon.h"
#include "../UI/X64DbgNavigation.h"

#include "../theme.h"
#include "ProcessDetailWindow.h"
#include "../../../shared/ProcessTerminateMethods.h"
#include "ProcessMessageHookWindow.h"
#include "../ArkDriverClient/ArkDriverClient.h"
#include "../ksword/process/injection_trace_collector.h"
#include "../OnlineScan/SandboxUploadActions.h"
#include "../UI/FlatTableModel.h"
#include "../UI/TableColumnAutoFit.h"
#include "../Internationalization/LanguageManager.h"
#include "../Framework/PrivilegeElevationPrompt.h"
#include "../Framework/DestructiveActionConfirmation.h"
#include "../SettingsDock/AppearanceSettings.h"
// R-1 处置的前提编排走这一层，不自己拼 controlHvm：每条命令的许可位白名单
// 各不相同，自己拼等于把驱动的规则在第二个地方重抄一遍。
#include "../UI/HvmControl.h"
// EnumProcessModules / GetModuleInformation：取目标主模块的入口点，作为处置
// 对话框里那个可改默认值。
#include <psapi.h>
#include "../ksword/network/network_process_etw_monitor.h"
#include "../ksword/process/ProcessImageDeleteGuard.h"

#include <QAbstractItemModel>
#include <QAbstractItemView>
#include <QAbstractScrollArea>
#include <QApplication>
#include <QBrush>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QCursor>
#include <QDateTime>
#include <iterator>
#include <QDoubleSpinBox>
#include <QDir>
#include <QEvent>
#include <QFileDialog>
#include <QFileInfo>
#include <QFont>
#include <QFormLayout>
#include <QFutureWatcher>
#include <QFrame>
#include <QGridLayout>
#include <QGroupBox>
#include <QHeaderView>
#include <QHelpEvent>
#include <QHideEvent>
#include <QHBoxLayout>
#include <QItemSelection>
#include <QItemSelectionModel>
#include <QInputDialog>
#include <QDialog>
#include <algorithm>
#include <QDialogButtonBox>
#include <QLabel>
#include <QLineEdit>
#include <QList>
#include <QListView>
#include <QLocale>
#include <QMenu>
#include <QMessageBox>
#include <QMetaObject>
#include <QMouseEvent>
#include <QPaintEvent>
#include <QPainter>
#include <QPainterPath>
#include <QPalette>
#include <QPlainTextEdit>
#include "../UI/CodeTextEdit.h"
#include <QPointF>
#include <QPersistentModelIndex>
#include <QPointer>
#include <QPushButton>
#include <QPromise>
#include <QPixmap>
#include <QRectF>
#include <QRunnable>
#include <QResizeEvent>
#include <QScrollArea>
#include <QShortcut>
#include <QSettings>
#include <QSignalBlocker>
#include <QSizePolicy>
#include <QSortFilterProxyModel>
#include <QStyle>
#include <QStyleOptionSlider>
#include <QStyledItemDelegate>
#include <QSlider>
#include <QSpinBox>
#include <QScrollBar>
#include <QSvgRenderer>
#include <QTabBar>
#include <QTableView>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QTabWidget>
#include <QTextEdit>
#include <QThreadPool>
#include <QTimer>
#include <QToolTip>
#include <QStringList>
#include <QTreeWidget>
#include <QTreeView>
#include <QVBoxLayout>
#include <QToolButton>
#include <QWidgetAction>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <functional>
#include <limits>
#include <memory>
#include <sstream>
#include <set>
#include <string>
#include <thread>
#include <type_traits>
#include <unordered_set>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include "../../../shared/usermode/backend/network/NetworkRate.h"
#include <TlHelp32.h>

#pragma comment(lib, "Advapi32.lib")

#ifndef SECURITY_MANDATORY_MEDIUM_PLUS_RID
#define SECURITY_MANDATORY_MEDIUM_PLUS_RID (SECURITY_MANDATORY_MEDIUM_RID + 0x100UL)
#endif

#ifndef SECURITY_MANDATORY_PROTECTED_PROCESS_RID
#define SECURITY_MANDATORY_PROTECTED_PROCESS_RID 0x5000UL
#endif

#ifndef SE_GROUP_INTEGRITY
#define SE_GROUP_INTEGRITY 0x00000020L
#endif

namespace
{
    template<typename Service>
    bool stopProcessEtwCaptureService(Service& service)
    {
        if (!service.StopChecked() || service.SnapshotHealth().cleanupPending) return false;
        if constexpr (std::is_same_v<Service, ks::network::ProcessNetworkEtwMonitor>) service.PruneCounters({});
        else (void)service.SnapshotAndReset();
        return true;
    }

    template<typename Service>
    void releaseUnadmittedProcessEtwValue(std::shared_ptr<Service> service)
    {
        QThreadPool::globalInstance()->start(QRunnable::create([service = std::move(service)]() mutable {
            service.reset();
        }));
    }

    template<typename Service>
    std::shared_ptr<ks::ui::RetainedCleanupJob> makeProcessEtwCleanupOwner(
        const std::shared_ptr<ks::process::ProcessEtwCaptureLifecycle>& lifecycle,
        const std::shared_ptr<Service>& service)
    {
        return ks::ui::RetainedCleanupJob::create([lifecycle, service]() {
            lifecycle->Close(); // state only; rejects a queued/new Start before taking the backend gate
            const auto operationGuard = lifecycle->LockBackgroundOperation();
            bool stopped = false;
            try { stopped = stopProcessEtwCaptureService(*service); } catch (...) {}
            lifecycle->CompleteStop(stopped);
            return stopped; // false retains the value owner and shutdown lease for explicit Retry
        }, 0, [lifecycle]() { lifecycle->Close(); }); // synchronous value-only stop signal
    }

    template<typename Service, typename StartedCallback>
    void requestProcessEtwCapture(
        const std::shared_ptr<ks::process::ProcessEtwCaptureLifecycle>& lifecycle,
        const std::shared_ptr<Service>& service,
        const bool desired,
        StartedCallback startedCallback, const bool restartActive = false)
    {
        if (service == nullptr || !(restartActive ? lifecycle->RestartIfActive() : lifecycle->Request(desired))) return;
        QRunnable* task = QRunnable::create([lifecycle, service, startedCallback]()
        {
            using Operation = ks::process::ProcessEtwCaptureLifecycle::Operation;
            for (;;)
            {
                // Choose the operation inside the backend gate. A retained close
                // cannot finish and then be overtaken by a previously chosen Start.
                const auto operationGuard = lifecycle->LockBackgroundOperation();
                const auto operation = lifecycle->NextOperation();
                switch (operation)
                {
                case Operation::Start:
                {
                    bool started = false;
                    bool ownedResources = false;
                    try
                    {
                        started = service->Start();
                        ownedResources = service->SnapshotHealth().cleanupPending;
                    }
                    catch (...) { ownedResources = true; }
                    lifecycle->CompleteStart(started, ownedResources);
                    startedCallback(started, *service);
                    break;
                }
                case Operation::Stop:
                {
                    bool stopped = false;
                    try { stopped = stopProcessEtwCaptureService(*service); } catch (...) {}
                    lifecycle->CompleteStop(stopped);
                    break;
                }
                case Operation::None:
                    return;
                }
            }
        });
        task->setAutoDelete(true);
        QThreadPool::globalInstance()->start(task);
    }

    /*
     * R-1 进程处置对话框里预填的地址：目标主模块的入口点。
     *
     * 只是个**默认值**，不是正确答案。入口点对刚启动的进程有效，对已经跑进消息
     * 循环的进程可能再也不会被执行到，而没被执行到的拒绝等于什么都没做。所以
     * 界面把它填进一个可改的输入框，而不是替用户定下来。
     *
     * 取不到就返回 0，输入框留一个显眼的 0x0，逼调用方自己填。
     */
    std::uint64_t hvmProcessEntryPointAddress(const std::uint32_t processId)
    {
        const HANDLE processHandle = ::OpenProcess(
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
            FALSE,
            processId);
        if (processHandle == nullptr)
        {
            return 0ULL;
        }
        std::uint64_t entryPoint = 0ULL;
        HMODULE mainModule = nullptr;
        DWORD neededBytes = 0UL;
        // 第一个模块就是主映像；这里只要它，不枚举整张表。
        if (::EnumProcessModules(
                processHandle,
                &mainModule,
                sizeof(mainModule),
                &neededBytes) != FALSE)
        {
            MODULEINFO moduleInfo{};
            if (::GetModuleInformation(
                    processHandle,
                    mainModule,
                    &moduleInfo,
                    sizeof(moduleInfo)) != FALSE)
            {
                entryPoint =
                    reinterpret_cast<std::uint64_t>(moduleInfo.EntryPoint);
            }
        }
        ::CloseHandle(processHandle);
        return entryPoint;
    }

    /*
     * 取目标进程某个线程**此刻正在执行**的地址。
     *
     * 一键操作要的就是这个：入口点只在启动时执行一次，对一个已经跑进消息循环
     * 的进程钉在入口页上等于什么都没做——而"什么都没做"和成功在外面长得一模
     * 一样，这是这类机制最贵的失效方式。线程当前的 RIP 则**按定义**是会被执行
     * 到的那一页。
     *
     * 挂起是必须的：不挂起 GetThreadContext 拿到的 RIP 没有意义（线程正在跑，
     * 读到的值可能是任意中间态）。挂起窗口只有一次取上下文那么长。
     *
     * 取不到就返回 0，调用方回落到入口点并让人自己改。
     */
    std::uint64_t hvmProcessRunningThreadRip(const std::uint32_t processId)
    {
        const HANDLE snapshot = ::CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0UL);
        if (snapshot == INVALID_HANDLE_VALUE)
        {
            return 0ULL;
        }
        std::uint64_t rip = 0ULL;
        THREADENTRY32 threadEntry{};
        threadEntry.dwSize = sizeof(threadEntry);
        if (::Thread32First(snapshot, &threadEntry) != FALSE)
        {
            do
            {
                if (threadEntry.th32OwnerProcessID != processId)
                {
                    continue;
                }
                const HANDLE threadHandle = ::OpenThread(
                    THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME,
                    FALSE,
                    threadEntry.th32ThreadID);
                if (threadHandle == nullptr)
                {
                    continue;
                }
                if (::SuspendThread(threadHandle) != static_cast<DWORD>(-1))
                {
                    CONTEXT threadContext{};
                    threadContext.ContextFlags = CONTEXT_CONTROL;
                    if (::GetThreadContext(threadHandle, &threadContext) != FALSE)
                    {
                        rip = static_cast<std::uint64_t>(threadContext.Rip);
                    }
                    ::ResumeThread(threadHandle);
                }
                ::CloseHandle(threadHandle);
                // 只要拿到一个就够：任何一个正在执行的线程都落在会被执行的页上。
                if (rip != 0ULL)
                {
                    break;
                }
            } while (::Thread32Next(snapshot, &threadEntry) != FALSE);
        }
        ::CloseHandle(snapshot);
        return rip;
    }

    // HvmInjectWakeContext 说明：
    // - 输入：由 EnumWindows 回调读写；
    // - 处理逻辑：匹配目标 PID 的顶层窗口，逐个投递一条空消息；
    // - 返回行为：postedCount 为 0 表示目标没有可唤醒的顶层窗口。
    struct HvmInjectWakeContext
    {
        unsigned long processId = 0UL; // processId：要唤醒的目标进程。
        std::size_t postedCount = 0U;  // postedCount：成功投递的窗口数。
    };

    // enumHvmInjectWakeProc 作用：
    // - 输入：Win32 顶层窗口枚举回调参数；
    // - 处理：属于目标进程的窗口投一条 WM_NULL，其余跳过；
    // - 返回：恒为 TRUE——要唤醒的是整个进程，不是某一个窗口。
    BOOL CALLBACK enumHvmInjectWakeProc(HWND windowHandle, LPARAM parameter)
    {
        auto* const context = reinterpret_cast<HvmInjectWakeContext*>(parameter);
        if (context == nullptr || windowHandle == nullptr)
        {
            return TRUE;
        }
        DWORD owningProcessId = 0UL;
        (void)::GetWindowThreadProcessId(windowHandle, &owningProcessId);
        if (owningProcessId != context->processId)
        {
            return TRUE;
        }
        if (::PostMessageW(windowHandle, WM_NULL, 0U, 0L) != FALSE)
        {
            context->postedCount += 1U;
        }
        return TRUE;
    }

    /*
     * hvmProcessWakeMessageLoops 作用：
     * - 入参 processId：目标进程 PID；
     * - 处理：给它的每个顶层窗口投一条 WM_NULL；
     * - 返回：投递成功的窗口数，0 表示目标没有顶层窗口。
     *
     * 这不是注入的一部分，是给注入一个发生的机会。R-1 注入是**陷阱**不是推送：
     * 只有目标自己执行到被劫持的那一页才会触发。静止的进程线程全停在等待里，
     * 那一页可以永远不被执行到——而那和失败在外面看不出区别。
     *
     * WM_NULL 是代价最小的一种唤醒：不写目标内存、不建线程、不改它任何状态，
     * 只是让停在 GetMessage 里的线程返回用户态，继续执行原来那一页。但它终究
     * 是一次用户态交互，消息钩子看得见——所以只在执行数仍为零时才用，并且要在
     * 结果里明说做过这一步，不能悄悄做。
     */
    std::size_t hvmProcessWakeMessageLoops(const unsigned long processId)
    {
        HvmInjectWakeContext context;
        context.processId = processId;
        (void)::EnumWindows(
            &enumHvmInjectWakeProc,
            reinterpret_cast<LPARAM>(&context));
        return context.postedCount;
    }

    /*
     * hvmInjectExecutionCount 作用：
     * - 入参 processId：下达注入时用的 PID；
     * - 处理：读回 R-1 注入表里那一条已经被执行的次数；
     * - 返回：执行次数；表里没有这一条或读不到时返回 0。
     *
     * 光看返回码分不出"装上了"和"跑过了"：安装成功与载荷永远不被执行长得
     * 一模一样。执行数是唯一能把这两件事分开的读数。
     */
    unsigned long long hvmInjectExecutionCount(const unsigned long processId)
    {
        ksword::ark::DriverClient client;
        const ksword::ark::HvmInjectResult result = client.controlHvmInject(
            KSWORD_ARK_HVM_INJECT_OP_QUERY,
            processId,
            0UL,
            0ULL,
            0ULL,
            nullptr,
            0UL,
            true);
        if (!result.io.ok ||
            result.response.status != KSWORD_ARK_HVM_INJECT_STATUS_OK)
        {
            return 0ULL;
        }
        const unsigned long rowCount = std::min<unsigned long>(
            result.response.returnedRows,
            KSWORD_ARK_HVM_MAX_INJECTIONS);
        for (unsigned long index = 0UL; index < rowCount; ++index)
        {
            if (result.response.rows[index].processId == processId)
            {
                return result.response.rows[index].executionCount;
            }
        }
        return 0ULL;
    }

    // 装上之后等执行数的上限。触发要等目标下一次执行到那一页，超过这个时长仍是
    // 零就不再等——等不到不代表没装上，载荷会一直挂着。
    constexpr unsigned long long HvmInjectSettleMilliseconds = 2000ULL;

    /*
     * hvmInjectWaitForExecution 作用：
     * - 入参 processId：目标 PID；timeoutMilliseconds：最长等待时长；
     * - 处理：轮询执行数，非零立刻返回；
     * - 返回：观察到的执行次数。
     *
     * 这里刻意不抽事件循环：前一步刚停过又起过常驻，界面本来就阻塞了更久，
     * 而在等注入结果的两秒里放用户点别的动作只会带来重入。
     */
    unsigned long long hvmInjectWaitForExecution(
        const unsigned long processId,
        const unsigned long long timeoutMilliseconds)
    {
        const unsigned long long deadline =
            ::GetTickCount64() + timeoutMilliseconds;
        for (;;)
        {
            const unsigned long long executed =
                hvmInjectExecutionCount(processId);
            if (executed != 0ULL || ::GetTickCount64() >= deadline)
            {
                return executed;
            }
            ::Sleep(50UL);
        }
    }

    // 亲和性恢复失败后从 1 秒开始退避，避免短暂拒绝导致每轮刷新都重复打开句柄。
    constexpr std::uint32_t AffinityRestoreRetryBaseMilliseconds = 1000U;

    // 退避上限固定为 60 秒；达到上限后仍会继续重试，不会永久放弃该进程实例。
    constexpr std::uint32_t AffinityRestoreRetryMaximumMilliseconds = 60000U;

    // affinityRestoreRetryDelay 作用：
    // - 根据连续失败次数计算 1、2、4、8……秒的指数退避；
    // - 入参 consecutiveFailureCount：至少为 1 的连续失败次数；
    // - 返回：不超过 60 秒的下一次等待时长。
    std::chrono::milliseconds affinityRestoreRetryDelay(
        const std::uint32_t consecutiveFailureCount)
    {
        // exponent：限制左移位数，避免极端长生命周期进程触发整数溢出。
        const std::uint32_t exponent = std::min<std::uint32_t>(
            consecutiveFailureCount > 0U ? consecutiveFailureCount - 1U : 0U,
            6U);

        // scaledDelayMilliseconds：保存本轮指数增长后的毫秒值。
        const std::uint32_t scaledDelayMilliseconds =
            AffinityRestoreRetryBaseMilliseconds << exponent;

        // boundedDelayMilliseconds：将实际等待时间限制在明确的最大值内。
        const std::uint32_t boundedDelayMilliseconds = std::min(
            scaledDelayMilliseconds,
            AffinityRestoreRetryMaximumMilliseconds);
        return std::chrono::milliseconds(boundedDelayMilliseconds);
    }

    // 列标题文本常量，索引与 ProcessDock::TableColumn 一一对应。
    const QStringList ProcessTableHeaders{
        "进程名",
        "PID",
        "CPU",
        "内存",
        "磁盘",
        "GPU",
        "网络",
        "数字签名",
        "路径",
        "父进程",
        "命令行",
        "用户",
        "启动时间",
        "管理员",
        "PPL保护级别",
        "保护状态",
        "PPL",
        "句柄数",
        "HandleTable",
        "SectionObject",
        "R0状态",
        // ======== 任务管理器“详细信息”页对齐列 ========
        "程序包名称",
        "状态",
        "会话 ID",
        "作业对象 ID",
        "CPU 时间",
        "周期",
        "内存使用",
        "峰值工作集(内存)",
        "工作集增量(内存)",
        "内存(活动的专用工作集)",
        "内存(专用工作集)",
        "内存(共享工作集)",
        "内存申请",
        "分页缓冲池",
        "非分页缓冲池",
        "页面错误",
        "页面错误增量",
        "基本优先级",
        "线程",
        "用户对象",
        "GDI 对象",
        "I/O 读取",
        "I/O 写入",
        "I/O 其他",
        "I/O 读取字节",
        "I/O 写入字节",
        "I/O 其他字节",
        "操作系统上下文",
        "平台",
        "UAC 虚拟化",
        "描述",
        "数据执行保护",
        "控制流保护",
        "硬件强制实施的堆栈保护",
        "企业上下文",
        "DPI 感知",
        "电源节流",
        "GPU 引擎",
        "专用 GPU 内存",
        "共享 GPU 内存",
        "类型",
        "CPU核心",
        "注入面", QStringLiteral("检测结果"), QStringLiteral("发现方式")
    };

    const char* const ProcessTableHeaderKeys[] = {
        "process.table.header.process_name",
        "process.table.header.pid",
        "process.table.header.cpu",
        "process.table.header.ram",
        "process.table.header.disk",
        "process.table.header.gpu",
        "process.table.header.net",
        "process.table.header.signature",
        "process.table.header.path",
        "process.table.header.parent",
        "process.table.header.command_line",
        "process.table.header.user",
        "process.table.header.start_time",
        "process.table.header.admin",
        "process.table.header.ppl_protection",
        "process.table.header.protection",
        "process.table.header.ppl",
        "process.table.header.handle_count",
        "process.table.header.handle_table",
        "process.table.header.section_object",
        "process.table.header.r0_status",
        // ======== 任务管理器“详细信息”页对齐列 ========
        "process.table.header.package_name",
        "process.table.header.status",
        "process.table.header.session_id",
        "process.table.header.job_object",
        "process.table.header.cpu_time",
        "process.table.header.cycle_time",
        "process.table.header.working_set",
        "process.table.header.peak_working_set",
        "process.table.header.working_set_delta",
        "process.table.header.active_private_working_set",
        "process.table.header.private_working_set",
        "process.table.header.shared_working_set",
        "process.table.header.commit_size",
        "process.table.header.paged_pool",
        "process.table.header.non_paged_pool",
        "process.table.header.page_faults",
        "process.table.header.page_fault_delta",
        "process.table.header.base_priority",
        "process.table.header.thread_count",
        "process.table.header.user_objects",
        "process.table.header.gdi_objects",
        "process.table.header.io_reads",
        "process.table.header.io_writes",
        "process.table.header.io_other",
        "process.table.header.io_read_bytes",
        "process.table.header.io_write_bytes",
        "process.table.header.io_other_bytes",
        "process.table.header.os_context",
        "process.table.header.platform",
        "process.table.header.uac_virtualization",
        "process.table.header.description",
        "process.table.header.dep",
        "process.table.header.cfg",
        "process.table.header.hardware_stack_protection",
        "process.table.header.enterprise_context",
        "process.table.header.dpi_awareness",
        "process.table.header.power_throttling",
        "process.table.header.gpu_engine",
        "process.table.header.gpu_dedicated_memory",
        "process.table.header.gpu_shared_memory",
        "process.table.header.process_type",
        "process.table.header.cpu_core",
        "process.table.header.injection_surface", "process.table.header.detection_result", "process.table.header.detection_methods"
    };

    // ProcessTableHeaderKeyCount：
    // - 供 initializeProcessTable 在运行时校验“表头数量 == TableColumn::Count”；
    // - TableColumn 是 ProcessDock 的私有嵌套枚举，无法在匿名命名空间内做编译期断言。
    constexpr std::size_t ProcessTableHeaderKeyCount =
        sizeof(ProcessTableHeaderKeys) / sizeof(ProcessTableHeaderKeys[0]);

    thread_local const ks::i18n::SourceTextSnapshot* processExportTranslator = nullptr;
    thread_local const QLocale* processExportLocale = nullptr;
    struct ScopedProcessExportText final
    {
        const ks::i18n::SourceTextSnapshot* previousTranslator;
        const QLocale* previousLocale;
        ScopedProcessExportText(const ks::i18n::SourceTextSnapshot& translator, const QLocale& locale)
            : previousTranslator(processExportTranslator), previousLocale(processExportLocale)
        { processExportTranslator = &translator; processExportLocale = &locale; }
        ~ScopedProcessExportText()
        { processExportTranslator = previousTranslator; processExportLocale = previousLocale; }
    };

    QString processContextText(const char* const key, const QString& sourceText)
    {
        return processExportTranslator ? processExportTranslator->contextText(QString::fromLatin1(key), sourceText)
            : ks::i18n::contextText(QString::fromLatin1(key), sourceText);
    }

    QString processContextText(const QString& key, const QString& sourceText)
    {
        return processExportTranslator ? processExportTranslator->contextText(key, sourceText)
            : ks::i18n::contextText(key, sourceText);
    }

    // 注入面列的文本。硬规则：非 Screened 一律显示状态词，
    // 绝不显示 0 —— “打不开进程”和“真的一块没有”在这一列里必须分开。
    QString processInjectionSurfaceText(const ks::process::ProcessRecord& processRecord)
    {
        using Ksword::Evidence::SurfaceScreenState;
        const auto state = static_cast<SurfaceScreenState>(processRecord.injectionSurfaceState);
        switch (state)
        {
        case SurfaceScreenState::NotScreened:
            return processContextText("process.table.cell.injection.not_screened",
                                      QStringLiteral("未筛选"));
        case SurfaceScreenState::AccessDenied:
            return processContextText("process.table.cell.injection.access_denied",
                                      QStringLiteral("访问受限"));
        case SurfaceScreenState::IdentityMismatch:
            return processContextText("process.table.cell.injection.identity_mismatch",
                                      QStringLiteral("身份不符"));
        case SurfaceScreenState::Failed:
            return processContextText("process.table.cell.injection.failed",
                                      QStringLiteral("筛选失败"));
        case SurfaceScreenState::Screened:
            break;
        }
        return processContextText("process.table.cell.injection.counts",
                                  QStringLiteral("%1 块 / %2 可写可执行"))
            .arg(processRecord.injectionDynamicRegions)
            .arg(processRecord.injectionWritableExecRegions);
    }

    QString translatedProcessHeader(const int section, const QString& sourceText)
    {
        if (section < 0 || section >= ProcessTableHeaders.size())
        {
            return sourceText;
        }
        const QString translatedBase = processContextText(ProcessTableHeaderKeys[section], ProcessTableHeaders.at(section));
        const QString sourceBase = ProcessTableHeaders.at(section);
        if (sourceText == sourceBase)
        {
            return translatedBase;
        }
        if (sourceText.startsWith(sourceBase + QChar(' ')))
        {
            return translatedBase + sourceText.mid(sourceBase.size());
        }
        return sourceText;
    }

    // ======== 任务管理器对齐列的取值格式化辅助 ========
    // 统一约定：
    // - 内存类列沿用任务管理器的“千字节 + 千位分隔符”写法（例如 12,345 K）；
    // - 计数类列使用带千位分隔符的整数；
    // - 字段未采集或系统不提供时显示 "-"，绝不用 0 冒充真实值。

    // ProcessColumnUnavailableText：未采集 / 不可用字段的统一占位符。
    const QString ProcessColumnUnavailableText = QStringLiteral("-");

    // processGroupedNumberText 作用：按当前区域设置给整数加千位分隔符。
    QString processGroupedNumberText(const std::uint64_t value)
    {
        return (processExportLocale ? *processExportLocale : QLocale::system()).toString(static_cast<qulonglong>(value));
    }

    // processGroupedSignedNumberText 作用：
    // - 输入：可能为负的增量值；
    // - 处理：正数补 "+"、负数补 "-"、零显示为 "0"，方便快速判断变化方向；
    // - 返回：带千位分隔符的带符号文本。
    QString processGroupedSignedNumberText(const std::int64_t value)
    {
        if (value == 0)
        {
            return QStringLiteral("0");
        }

        // 先取绝对值再补符号：直接对 INT64_MIN 取负会溢出，这里用无符号中转。
        const std::uint64_t magnitude = (value > 0)
            ? static_cast<std::uint64_t>(value)
            : (~static_cast<std::uint64_t>(value) + 1ULL);
        return (value > 0 ? QStringLiteral("+") : QStringLiteral("-")) + processGroupedNumberText(magnitude);
    }

    // processKilobyteText 作用：
    // - 把字节数换算为任务管理器风格的 "N K"；
    // - 向上取整到 1 KB，避免几百字节的真实占用被显示成 0 K。
    QString processKilobyteText(const std::uint64_t bytes)
    {
        const std::uint64_t kilobytes = (bytes == 0ULL) ? 0ULL : ((bytes + 1023ULL) / 1024ULL);
        return processGroupedNumberText(kilobytes) + QStringLiteral(" K");
    }

    // processSignedKilobyteText 作用：把带符号的字节增量换算成 "+N K" / "-N K"。
    QString processSignedKilobyteText(const std::int64_t deltaBytes)
    {
        if (deltaBytes == 0)
        {
            return QStringLiteral("0 K");
        }

        const std::uint64_t magnitude = (deltaBytes > 0)
            ? static_cast<std::uint64_t>(deltaBytes)
            : (~static_cast<std::uint64_t>(deltaBytes) + 1ULL);
        const std::uint64_t kilobytes = (magnitude + 1023ULL) / 1024ULL;
        return (deltaBytes > 0 ? QStringLiteral("+") : QStringLiteral("-"))
            + processGroupedNumberText(kilobytes)
            + QStringLiteral(" K");
    }

    // processMegabyteText 作用：GPU 显存列按任务管理器习惯显示为 MB。
    QString processMegabyteText(const std::uint64_t bytes)
    {
        return QString::number(static_cast<double>(bytes) / (1024.0 * 1024.0), 'f', 1)
            + QStringLiteral(" MB");
    }

    // processCpuTimeText 作用：把 100ns 单位的累计 CPU 时间格式化为 H:MM:SS。
    QString processCpuTimeText(const std::uint64_t cpuTime100ns)
    {
        const std::uint64_t totalSeconds = cpuTime100ns / 10000000ULL;
        const std::uint64_t hours = totalSeconds / 3600ULL;
        const std::uint64_t minutes = (totalSeconds / 60ULL) % 60ULL;
        const std::uint64_t seconds = totalSeconds % 60ULL;
        return QStringLiteral("%1:%2:%3")
            .arg(static_cast<qulonglong>(hours))
            .arg(static_cast<qulonglong>(minutes), 2, 10, QChar('0'))
            .arg(static_cast<qulonglong>(seconds), 2, 10, QChar('0'));
    }

    // processFeatureStateText 作用：
    // - 把 UAC 虚拟化 / 数据执行保护 / 控制流保护的三四态枚举转成展示文本；
    // - Unknown 表示尚未采集或查询被拒绝，统一显示占位符而不是“已禁用”。
    QString processFeatureStateText(const ks::process::ProcessFeatureState featureState)
    {
        switch (featureState)
        {
        case ks::process::ProcessFeatureState::NotAllowed:
            return processContextText("process.table.cell.feature_not_allowed", QStringLiteral("不允许"));
        case ks::process::ProcessFeatureState::Disabled:
            return processContextText("process.table.cell.feature_disabled", QStringLiteral("已禁用"));
        case ks::process::ProcessFeatureState::Enabled:
            return processContextText("process.table.cell.feature_enabled", QStringLiteral("已启用"));
        case ks::process::ProcessFeatureState::EnabledPermanent:
            return processContextText("process.table.cell.feature_enabled_permanent", QStringLiteral("已启用(永久)"));
        default:
            return ProcessColumnUnavailableText;
        }
    }

    // processDpiAwarenessText 作用：
    // - 把 DPI 感知级别转成任务管理器同款展示文本；
    // - Unknown 表示尚未采集或查询被拒绝，统一显示占位符。
    QString processDpiAwarenessText(const ks::process::ProcessDpiAwarenessLevel awarenessLevel)
    {
        switch (awarenessLevel)
        {
        case ks::process::ProcessDpiAwarenessLevel::Unaware:
            return processContextText("process.table.cell.dpi_unaware", QStringLiteral("无法识别"));
        case ks::process::ProcessDpiAwarenessLevel::UnawareGdiScaled:
            return processContextText("process.table.cell.dpi_unaware_gdi", QStringLiteral("无法识别(GDI 缩放)"));
        case ks::process::ProcessDpiAwarenessLevel::SystemAware:
            return processContextText("process.table.cell.dpi_system", QStringLiteral("系统"));
        case ks::process::ProcessDpiAwarenessLevel::PerMonitorAware:
            return processContextText("process.table.cell.dpi_per_monitor", QStringLiteral("每监视器"));
        case ks::process::ProcessDpiAwarenessLevel::PerMonitorAwareV2:
            return processContextText("process.table.cell.dpi_per_monitor_v2", QStringLiteral("每监视器(V2)"));
        default:
            return ProcessColumnUnavailableText;
        }
    }

    // processFeatureStateSortValue 作用：
    // - 为上述枚举提供稳定的数值排序键；
    // - Unknown 排在最前（-1），便于用户一眼找出未采集到的行。
    double processFeatureStateSortValue(const ks::process::ProcessFeatureState featureState)
    {
        return (featureState == ks::process::ProcessFeatureState::Unknown)
            ? -1.0
            : static_cast<double>(static_cast<int>(featureState));
    }

    // 常用图标路径常量（全部来自 qrc 的 /Icon 前缀资源）。
    constexpr const char* IconProcessMain = ":/Icon/process_main.svg";
    constexpr const char* IconRefresh = ":/Icon/process_refresh.svg";
    constexpr const char* IconStart = ":/Icon/process_start.svg";
    constexpr const char* IconPause = ":/Icon/process_pause.svg";
    constexpr const char* IconThreadTab = ":/Icon/process_threads.svg";
    constexpr const char* IconWindowPickerTarget = ":/Icon/window_picker_target.svg";

    struct ProcessIntegrityLevelPreset
    {
        DWORD rid;              // rid：S-1-16-* Mandatory Label 的最后一级 RID。
        const char* nameText;   // nameText：菜单与结果提示中的稳定英文名称。
        const char* detailText; // detailText：面向用户的中文说明。
    };

    const ProcessIntegrityLevelPreset ProcessIntegrityLevelPresets[] =
    {
        { SECURITY_MANDATORY_UNTRUSTED_RID, "Untrusted", "不受信任完整性" },
        { SECURITY_MANDATORY_LOW_RID, "Low", "低完整性" },
        { SECURITY_MANDATORY_MEDIUM_RID, "Medium", "中完整性" },
        { SECURITY_MANDATORY_MEDIUM_PLUS_RID, "MediumPlus", "中高完整性" },
        { SECURITY_MANDATORY_HIGH_RID, "High", "高完整性" },
        { SECURITY_MANDATORY_SYSTEM_RID, "System", "系统完整性" },
        { SECURITY_MANDATORY_PROTECTED_PROCESS_RID, "ProtectedProcess", "受保护进程完整性" }
    };

    constexpr QSize SideTabIconSize(22, 22);
    constexpr int ProcessNumericSortRole = Qt::UserRole + 200;
    constexpr int ProcessEfficiencyModeRole = Qt::UserRole + 201;
    constexpr int ProcessEfficiencyModeKnownRole = Qt::UserRole + 202;
    constexpr int ProcessTreeDepthRole = Qt::UserRole + 203;
    constexpr int ProcessRowKindRole = Qt::UserRole + 204;
    constexpr int ProcessExpandableRole = Qt::UserRole + 205;
    constexpr int ProcessExpandedRole = Qt::UserRole + 206;
    constexpr int ActivityMinimumIntervalMilliseconds = 50;
    constexpr int ActivityMaximumIntervalMilliseconds = 60000;
    // CSwitch 会话可以常驻，但 PID/TID×核心矩阵最多每秒结算一次，抑制高频刷新下的后台分配。
    constexpr int CpuCoreSnapshotMinimumIntervalMilliseconds = 1000;
    constexpr int ProcessTableMinimumIntervalMilliseconds = 500;
    constexpr int ProcessTableMaximumIntervalMilliseconds = 60000;
    constexpr qsizetype ActivityIconCacheMaximumCount = 8192;

    // formatProcessWin32Error 作用：
    // - 输入：stepText 表示失败步骤，errorCode 为 Win32 错误码；
    // - 处理：拼接稳定英文步骤名与十进制错误码，避免跨语言系统 FormatMessage 文本差异；
    // - 返回：可直接写入批量动作 detailText 的 UTF-8 字符串。
    std::string formatProcessWin32Error(const char* stepText, const DWORD errorCode)
    {
        std::ostringstream stream;
        stream << (stepText == nullptr ? "Win32 call" : stepText)
            << " failed, error=" << errorCode;
        return stream.str();
    }

    // ScopedProcessActionHandle：确保批量动作中的身份保持句柄在所有返回路径关闭。
    class ScopedProcessActionHandle final
    {
    public:
        explicit ScopedProcessActionHandle(HANDLE handleValue) : m_handle(handleValue) {}
        ~ScopedProcessActionHandle()
        {
            if (m_handle != nullptr)
            {
                ::CloseHandle(m_handle);
            }
        }
        ScopedProcessActionHandle(const ScopedProcessActionHandle&) = delete;
        ScopedProcessActionHandle& operator=(const ScopedProcessActionHandle&) = delete;
        ScopedProcessActionHandle(ScopedProcessActionHandle&& other) noexcept
            : m_handle(std::exchange(other.m_handle, nullptr)) {}
        ScopedProcessActionHandle& operator=(ScopedProcessActionHandle&& other) noexcept
        {
            if (this != &other)
            {
                if (m_handle != nullptr) ::CloseHandle(m_handle);
                m_handle = std::exchange(other.m_handle, nullptr);
            }
            return *this;
        }
        HANDLE get() const noexcept { return m_handle; }
        bool valid() const { return m_handle != nullptr; }
    private:
        HANDLE m_handle = nullptr;
    };

    // acquireProcessActionIdentityHold：在一个进程句柄上读取创建时间，并将该句柄
    // 交给调用方保持至动作结束。根据 Windows 的 PID 生命周期，该持有期内 PID
    // 不会被复用为不同进程；身份不完整或不匹配时安全跳过动作。
    bool acquireProcessActionIdentityHold(
        const std::uint32_t pid,
        const std::uint64_t expectedCreationTime100ns,
        HANDLE* const processHandleOut,
        std::string* const detailText)
    {
        if (processHandleOut == nullptr)
        {
            if (detailText != nullptr)
            {
                *detailText = "process action identity output is null";
            }
            return false;
        }
        *processHandleOut = nullptr;
        if (pid == 0U || expectedCreationTime100ns == 0U)
        {
            if (detailText != nullptr)
            {
                *detailText = "process identity is unavailable; action skipped";
            }
            return false;
        }

        HANDLE processHandle = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (processHandle == nullptr)
        {
            if (detailText != nullptr)
            {
                *detailText = formatProcessWin32Error(
                    "OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)",
                    ::GetLastError());
            }
            return false;
        }

        FILETIME creationTime{};
        FILETIME exitTime{};
        FILETIME kernelTime{};
        FILETIME userTime{};
        const BOOL queryOk = ::GetProcessTimes(
            processHandle,
            &creationTime,
            &exitTime,
            &kernelTime,
            &userTime);
        const DWORD queryError = queryOk != FALSE ? ERROR_SUCCESS : ::GetLastError();
        const std::uint64_t actualCreationTime100ns = queryOk != FALSE
            ? (static_cast<std::uint64_t>(creationTime.dwHighDateTime) << 32U) |
                static_cast<std::uint64_t>(creationTime.dwLowDateTime)
            : 0U;
        if (queryOk == FALSE ||
            actualCreationTime100ns == 0U ||
            actualCreationTime100ns != expectedCreationTime100ns)
        {
            ::CloseHandle(processHandle);
            if (detailText != nullptr)
            {
                *detailText = queryOk == FALSE
                    ? formatProcessWin32Error("GetProcessTimes", queryError)
                    : "process identity changed (PID was reused); action skipped";
            }
            return false;
        }

        *processHandleOut = processHandle;
        return true;
    }
    // The accepted Token source remains pinned through queueing and backend completion.
    // Use the held object for liveness; do not reinterpret a numeric PID after a delay.
    bool tokenSourceIdentityIsActive(const HANDLE processHandle,
        const std::uint64_t expectedCreationTime100ns, std::string* detailText)
    {
        FILETIME creation{}, exited{}, kernel{}, user{};
        const BOOL queried = processHandle != nullptr
            ? ::GetProcessTimes(processHandle, &creation, &exited, &kernel, &user) : FALSE;
        const DWORD error = queried != FALSE ? ERROR_SUCCESS : ::GetLastError();
        const std::uint64_t actualCreationTime100ns =
            (static_cast<std::uint64_t>(creation.dwHighDateTime) << 32U) | creation.dwLowDateTime;
        if (queried == FALSE || actualCreationTime100ns != expectedCreationTime100ns ||
            expectedCreationTime100ns == 0U || exited.dwHighDateTime != 0U || exited.dwLowDateTime != 0U)
        {
            if (detailText != nullptr)
            {
                *detailText = queried == FALSE
                    ? formatProcessWin32Error("GetProcessTimes", error)
                    : "process identity is unavailable; action skipped";
            }
            return false;
        }
        return true;
    }
    // enableProcessContextPrivilege 作用：
    // - 输入：privilegeName 为当前进程需要临时启用的特权名；
    // - 处理：打开当前进程 Token 并调用 AdjustTokenPrivileges；
    // - 返回：true 表示特权已成功启用；false 表示当前令牌不具备或启用失败。
    bool enableProcessContextPrivilege(const wchar_t* privilegeName)
    {
        if (privilegeName == nullptr)
        {
            return false;
        }

        HANDLE tokenHandle = nullptr;
        if (::OpenProcessToken(::GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tokenHandle) == FALSE)
        {
            return false;
        }

        LUID privilegeLuid{};
        if (::LookupPrivilegeValueW(nullptr, privilegeName, &privilegeLuid) == FALSE)
        {
            ::CloseHandle(tokenHandle);
            return false;
        }

        TOKEN_PRIVILEGES tokenPrivileges{};
        tokenPrivileges.PrivilegeCount = 1;
        tokenPrivileges.Privileges[0].Luid = privilegeLuid;
        tokenPrivileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        const BOOL adjustOk = ::AdjustTokenPrivileges(
            tokenHandle,
            FALSE,
            &tokenPrivileges,
            sizeof(tokenPrivileges),
            nullptr,
            nullptr);
        const DWORD adjustError = ::GetLastError();
        ::CloseHandle(tokenHandle);
        return adjustOk != FALSE && adjustError == ERROR_SUCCESS;
    }

    // allocateMandatoryIntegritySid 作用：
    // - 输入：integrityRid 为 Mandatory Label RID，例如 Low/Medium/High；
    // - 处理：构造 S-1-16-integrityRid SID，调用方负责 FreeSid；
    // - 返回：成功时 true 并写入 sidOut；失败时 false 并输出 detailText。
    bool allocateMandatoryIntegritySid(
        const DWORD integrityRid,
        PSID* sidOut,
        std::string* detailText)
    {
        if (sidOut == nullptr)
        {
            if (detailText != nullptr)
            {
                *detailText = "sidOut is null";
            }
            return false;
        }
        *sidOut = nullptr;

        SID_IDENTIFIER_AUTHORITY mandatoryLabelAuthority = SECURITY_MANDATORY_LABEL_AUTHORITY;
        if (::AllocateAndInitializeSid(
            &mandatoryLabelAuthority,
            1,
            integrityRid,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            sidOut) == FALSE)
        {
            if (detailText != nullptr)
            {
                *detailText = formatProcessWin32Error("AllocateAndInitializeSid", ::GetLastError());
            }
            return false;
        }
        return true;
    }

    // processIntegrityNameFromRid 作用：
    // - 输入：Mandatory Label RID；
    // - 处理：优先匹配右键菜单预设，否则退化为 RID 十六进制文本；
    // - 返回：用于提示、日志、菜单 tooltip 的显示文本。
    QString processIntegrityNameFromRid(const DWORD integrityRid)
    {
        for (const ProcessIntegrityLevelPreset& preset : ProcessIntegrityLevelPresets)
        {
            if (preset.rid == integrityRid)
            {
                return QString::fromLatin1(preset.nameText);
            }
        }
        return QStringLiteral("RID=0x%1").arg(integrityRid, 0, 16).toUpper();
    }

    // queryProcessIntegrityRid 作用：
    // - 输入：pid 为目标进程 ID；
    // - 处理：打开进程 Token 并读取 TokenIntegrityLevel，解析 S-1-16-* 的最后一级 RID；
    // - 返回：成功时 true 并写入 ridOut；失败时 false 并输出 Win32 诊断文本。
    bool queryProcessIntegrityRid(
        const DWORD pid,
        DWORD* ridOut,
        std::string* detailText)
    {
        if (ridOut == nullptr)
        {
            if (detailText != nullptr)
            {
                *detailText = "ridOut is null";
            }
            return false;
        }
        *ridOut = 0;

        (void)enableProcessContextPrivilege(SE_DEBUG_NAME);

        HANDLE processHandle = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (processHandle == nullptr)
        {
            if (detailText != nullptr)
            {
                *detailText = formatProcessWin32Error("OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)", ::GetLastError());
            }
            return false;
        }

        HANDLE tokenHandle = nullptr;
        if (::OpenProcessToken(processHandle, TOKEN_QUERY, &tokenHandle) == FALSE)
        {
            const DWORD openTokenError = ::GetLastError();
            ::CloseHandle(processHandle);
            if (detailText != nullptr)
            {
                *detailText = formatProcessWin32Error("OpenProcessToken(TOKEN_QUERY)", openTokenError);
            }
            return false;
        }

        DWORD requiredLength = 0;
        (void)::GetTokenInformation(tokenHandle, TokenIntegrityLevel, nullptr, 0, &requiredLength);
        if (requiredLength == 0)
        {
            const DWORD lengthError = ::GetLastError();
            ::CloseHandle(tokenHandle);
            ::CloseHandle(processHandle);
            if (detailText != nullptr)
            {
                *detailText = formatProcessWin32Error("GetTokenInformation(TokenIntegrityLevel length)", lengthError);
            }
            return false;
        }

        std::vector<BYTE> tokenBuffer(requiredLength);
        const BOOL queryOk = ::GetTokenInformation(
            tokenHandle,
            TokenIntegrityLevel,
            tokenBuffer.data(),
            requiredLength,
            &requiredLength);
        const DWORD queryError = ::GetLastError();
        ::CloseHandle(tokenHandle);
        ::CloseHandle(processHandle);
        if (queryOk == FALSE)
        {
            if (detailText != nullptr)
            {
                *detailText = formatProcessWin32Error("GetTokenInformation(TokenIntegrityLevel)", queryError);
            }
            return false;
        }

        const TOKEN_MANDATORY_LABEL* mandatoryLabel =
            reinterpret_cast<const TOKEN_MANDATORY_LABEL*>(tokenBuffer.data());
        if (mandatoryLabel->Label.Sid == nullptr ||
            ::IsValidSid(mandatoryLabel->Label.Sid) == FALSE ||
            *::GetSidSubAuthorityCount(mandatoryLabel->Label.Sid) == 0)
        {
            if (detailText != nullptr)
            {
                *detailText = "TokenIntegrityLevel returned an invalid SID";
            }
            return false;
        }

        *ridOut = *::GetSidSubAuthority(
            mandatoryLabel->Label.Sid,
            static_cast<DWORD>(*::GetSidSubAuthorityCount(mandatoryLabel->Label.Sid) - 1));
        return true;
    }

    // setProcessIntegrityLevelByPid 作用：
    // - 输入：pid 为目标进程，integrityRid 为目标 Mandatory Label RID；
    // - 处理：打开目标 Token，构造 TOKEN_MANDATORY_LABEL，并调用 SetTokenInformation；
    // - 返回：true 表示 API 接受写入；失败时 false 并输出具体步骤错误。
    bool setProcessIntegrityLevelByPid(
        const DWORD pid,
        const DWORD integrityRid,
        std::string* detailText)
    {
        (void)enableProcessContextPrivilege(SE_DEBUG_NAME);

        HANDLE processHandle = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (processHandle == nullptr)
        {
            if (detailText != nullptr)
            {
                *detailText = formatProcessWin32Error("OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)", ::GetLastError());
            }
            return false;
        }

        HANDLE tokenHandle = nullptr;
        if (::OpenProcessToken(processHandle, TOKEN_ADJUST_DEFAULT | TOKEN_QUERY, &tokenHandle) == FALSE)
        {
            const DWORD openTokenError = ::GetLastError();
            ::CloseHandle(processHandle);
            if (detailText != nullptr)
            {
                *detailText = formatProcessWin32Error("OpenProcessToken(TOKEN_ADJUST_DEFAULT)", openTokenError);
            }
            return false;
        }

        PSID integritySid = nullptr;
        if (!allocateMandatoryIntegritySid(integrityRid, &integritySid, detailText))
        {
            ::CloseHandle(tokenHandle);
            ::CloseHandle(processHandle);
            return false;
        }

        TOKEN_MANDATORY_LABEL mandatoryLabel{};
        mandatoryLabel.Label.Attributes = SE_GROUP_INTEGRITY;
        mandatoryLabel.Label.Sid = integritySid;
        const DWORD informationLength =
            static_cast<DWORD>(sizeof(mandatoryLabel) + ::GetLengthSid(integritySid));
        const BOOL setOk = ::SetTokenInformation(
            tokenHandle,
            TokenIntegrityLevel,
            &mandatoryLabel,
            informationLength);
        const DWORD setError = ::GetLastError();
        ::FreeSid(integritySid);
        ::CloseHandle(tokenHandle);
        ::CloseHandle(processHandle);

        if (setOk == FALSE)
        {
            if (detailText != nullptr)
            {
                *detailText = formatProcessWin32Error("SetTokenInformation(TokenIntegrityLevel)", setError);
            }
            return false;
        }

        if (detailText != nullptr)
        {
            std::ostringstream stream;
            stream << "pid=" << pid
                << ", integrity=" << processIntegrityNameFromRid(integrityRid).toStdString()
                << ", rid=0x" << std::hex << integrityRid;
            *detailText = stream.str();
        }
        return true;
    }

    // clampPercentValue 作用：
    // - 把所有图表输入值统一夹到 0~100；
    // - 折线图只绘制百分比，避免不同单位直接叠加造成误读。
    double clampPercentValue(const double percentValue)
    {
        if (!std::isfinite(percentValue))
        {
            return 0.0;
        }
        return std::clamp(percentValue, 0.0, 100.0);
    }

    // totalPhysicalMemoryMB 作用：
    // - 读取系统物理内存总量；
    // - 用于把进程工作集 MB 转换成百分比。
    double totalPhysicalMemoryMB()
    {
        MEMORYSTATUSEX memoryStatus{};
        memoryStatus.dwLength = sizeof(memoryStatus);
        if (::GlobalMemoryStatusEx(&memoryStatus) == FALSE || memoryStatus.ullTotalPhys == 0ULL)
        {
            return 0.0;
        }
        return static_cast<double>(memoryStatus.ullTotalPhys) / (1024.0 * 1024.0);
    }

    // processActivityMetricText 作用：
    // - 将活动图内部指标枚举映射为 UI 显示名称；
    // - 返回值用于按钮、图例和悬停快照。
    QString processActivityMetricText(const ProcessDock::ProcessActivityMetric metric)
    {
        switch (metric)
        {
        case ProcessDock::ProcessActivityMetric::Cpu:
            return QStringLiteral("CPU");
        case ProcessDock::ProcessActivityMetric::Memory:
            return processContextText("process.activity.metric.memory", QStringLiteral("内存"));
        case ProcessDock::ProcessActivityMetric::Disk:
            return processContextText("process.activity.metric.disk", QStringLiteral("磁盘"));
        case ProcessDock::ProcessActivityMetric::Network:
            return processContextText("process.activity.metric.network", QStringLiteral("网络"));
        case ProcessDock::ProcessActivityMetric::Gpu:
            return QStringLiteral("GPU");
        default:
            return processContextText("process.activity.metric.unknown", QStringLiteral("未知"));
        }
    }

    // processActivityMetricColor 作用：
    // - 固定每个指标的主题色，避免用户切换按钮后颜色漂移；
    // - alpha 由调用方根据柱形/图例场景再做调整。
    QColor processActivityMetricColor(const ProcessDock::ProcessActivityMetric metric)
    {
        switch (metric)
        {
        case ProcessDock::ProcessActivityMetric::Cpu:
            return KswordTheme::PerformanceColor(KswordTheme::PerformanceRole::Cpu);
        case ProcessDock::ProcessActivityMetric::Memory:
            return KswordTheme::PerformanceColor(KswordTheme::PerformanceRole::Memory);
        case ProcessDock::ProcessActivityMetric::Disk:
            return KswordTheme::PerformanceColor(KswordTheme::PerformanceRole::Disk);
        case ProcessDock::ProcessActivityMetric::Network:
            return KswordTheme::PerformanceColor(KswordTheme::PerformanceRole::Network);
        case ProcessDock::ProcessActivityMetric::Gpu:
            return KswordTheme::PerformanceColor(KswordTheme::PerformanceRole::Gpu);
        default:
            return KswordTheme::TextSecondaryColor();
        }
    }

    // processActivityMetricUnit 作用：
    // - 返回指标单位文本；
    // - 悬停快照和图表标题复用同一套单位。
    QString processActivityMetricUnit(const ProcessDock::ProcessActivityMetric metric)
    {
        switch (metric)
        {
        case ProcessDock::ProcessActivityMetric::Cpu:
        case ProcessDock::ProcessActivityMetric::Memory:
        case ProcessDock::ProcessActivityMetric::Disk:
        case ProcessDock::ProcessActivityMetric::Network:
        case ProcessDock::ProcessActivityMetric::Gpu:
            return QStringLiteral("%");
        default:
            return QString();
        }
    }

    // formatActivityElapsedText 作用：
    // - 将记录相对毫秒转换为紧凑时间轴标签；
    // - 小于 1 秒时保留 0.1s 精度，便于用户手动设置亚秒级打点时定位。
    QString formatActivityElapsedText(const std::uint64_t elapsedMs)
    {
        if (elapsedMs < 1000U)
        {
            return QStringLiteral("%1s").arg(static_cast<double>(elapsedMs) / 1000.0, 0, 'f', 1);
        }

        const std::uint64_t totalSeconds = elapsedMs / 1000U;
        const std::uint64_t hours = totalSeconds / 3600U;
        const std::uint64_t minutes = (totalSeconds / 60U) % 60U;
        const std::uint64_t seconds = totalSeconds % 60U;
        if (hours > 0U)
        {
            return QStringLiteral("%1:%2:%3")
                .arg(hours)
                .arg(minutes, 2, 10, QChar('0'))
                .arg(seconds, 2, 10, QChar('0'));
        }
        return QStringLiteral("%1:%2")
            .arg(minutes, 2, 10, QChar('0'))
            .arg(seconds, 2, 10, QChar('0'));
    }

    // activityMousePosition 作用：
    // - 兼容 Qt5/Qt6 的鼠标坐标 API；
    // - 返回值是控件本地坐标。
    QPoint activityMousePosition(const QMouseEvent* eventPointer)
    {
#if QT_VERSION >= QT_VERSION_CHECK(6, 0, 0)
        return eventPointer != nullptr ? eventPointer->position().toPoint() : QPoint();
#else
        return eventPointer != nullptr ? eventPointer->pos() : QPoint();
#endif
    }

    // themeColorFromText 作用：
    // - KswordTheme 的部分颜色可能来自 palette(...) 表达式；
    // - 绘图只能使用 QColor，所以无法解析时返回调用方给出的兜底色。
    QColor themeColorFromText(const QString& colorText, const QColor& fallbackColor)
    {
        const QColor parsedColor(colorText);
        return parsedColor.isValid() ? parsedColor : fallbackColor;
    }

    class ProcessTableSortProxy final : public QSortFilterProxyModel
    {
    public:
        // 构造函数作用：
        // - 初始化进程列表专用排序代理；
        // - 默认动态排序关闭，避免每次 setRows 时逐行插入触发排序抖动。
        // 参数 parent：Qt 父对象。
        // 返回：无返回值。
        explicit ProcessTableSortProxy(QObject* parent = nullptr)
            : QSortFilterProxyModel(parent)
        {
            setDynamicSortFilter(false);
        }

        // setPreserveSourceOrder 作用：
        // - 树状显示时让代理按源模型行号排序，保留 buildDisplayOrder 生成的父子顺序；
        // - 列表/历史快照模式关闭该开关，继续使用数值排序键。
        // 参数 preserveSourceOrder：true=保留源顺序；false=按列排序。
        // 返回：无返回值。
        void setPreserveSourceOrder(const bool preserveSourceOrder)
        {
            m_preserveSourceOrder = preserveSourceOrder;
        }

        // setHeaderTexts 作用：
        // - 接收 ProcessDock 按当前可见行计算出的动态表头；
        // - 仅刷新横向表头，避免为“CPU 总和”等文本变化重置整张表；
        // - 返回：无返回值。
        void setHeaderTexts(QStringList headerTexts)
        {
            m_headerTexts = std::move(headerTexts);
            if (!m_headerTexts.isEmpty())
            {
                emit headerDataChanged(Qt::Horizontal, 0, m_headerTexts.size() - 1);
            }
        }

        // headerData 作用：
        // - 横向 DisplayRole 返回动态表头文本；
        // - 其它 role/orientation 保持 QSortFilterProxyModel 默认行为。
        QVariant headerData(const int section, const Qt::Orientation orientation, const int role) const override
        {
            if (orientation == Qt::Horizontal &&
                role == Qt::DisplayRole &&
                section >= 0 &&
                section < m_headerTexts.size())
            {
                return translatedProcessHeader(section, m_headerTexts.at(section));
            }
            return QSortFilterProxyModel::headerData(section, orientation, role);
        }

    protected:
        bool filterAcceptsRow(int sourceRow, const QModelIndex& parent) const override
        {
            const auto filter = filterRegularExpression();
            if (filter.pattern().isEmpty()) return true;
            // Name and PID are the first two columns of both process tables.
            for (int column : {0, 1})
                if (sourceModel()->index(sourceRow, column, parent).data().toString().contains(filter)) return true;
            return false;
        }

        // lessThan 作用：
        // - 优先读取 ProcessNumericSortRole 的原始数值排序键；
        // - 数值相等或列没有数值键时，回退到展示文本的本地化比较；
        // - 返回 true 表示 left 应排在 right 前。
        bool lessThan(const QModelIndex& leftIndex, const QModelIndex& rightIndex) const override
        {
            if (!leftIndex.isValid() || !rightIndex.isValid())
            {
                return QSortFilterProxyModel::lessThan(leftIndex, rightIndex);
            }

            if (m_preserveSourceOrder)
            {
                return leftIndex.row() < rightIndex.row();
            }

            bool leftOk = false;
            bool rightOk = false;
            const double leftValue = sourceModel()->data(leftIndex, ProcessNumericSortRole).toDouble(&leftOk);
            const double rightValue = sourceModel()->data(rightIndex, ProcessNumericSortRole).toDouble(&rightOk);
            if (leftOk && rightOk && leftValue != rightValue)
            {
                return leftValue < rightValue;
            }
            if (leftOk && rightOk)
            {
                return sourceModel()
                    ->data(leftIndex, Qt::DisplayRole)
                    .toString()
                    .localeAwareCompare(sourceModel()->data(rightIndex, Qt::DisplayRole).toString()) < 0;
            }
            return QSortFilterProxyModel::lessThan(leftIndex, rightIndex);
        }

    private:
        QStringList m_headerTexts; // m_headerTexts：进程表当前横向表头文本快照。
        bool m_preserveSourceOrder = false; // m_preserveSourceOrder：树状模式下按源模型顺序返回。
    };


}

namespace
{
    // 图表与采样共用下方定义的 steady clock；提前声明供前置的图表类型调用。
    std::uint64_t steadyNow100ns();
}

class ProcessActivityChartWidget final : public QWidget
{
public:
    struct SnapshotMetrics
    {
        bool ready = false;
        std::array<double, 5> values{};
        std::array<double, 5> denominators{100.0, 1.0, 1.0, 1.0, 100.0};
    };

    SnapshotMetrics snapshotMetrics(const int sampleIndex, const std::vector<std::string>& selectionKeys)
    {
        const std::unordered_set<std::string> keys(selectionKeys.begin(), selectionKeys.end());
        SnapshotMetrics result{};
        if (!prepareAggregateCache(selectionKeys, keys)) return result;
        if (m_ownerDock != nullptr && !m_ownerDock->m_activitySamples.empty() && !m_rawSamples.empty())
        {
            const auto& samples = m_ownerDock->m_activitySamples;
            const auto sequence = samples[static_cast<std::size_t>(std::clamp(sampleIndex, 0,
                static_cast<int>(samples.size()) - 1))].sequence;
            result.values = m_rawSamples.at(sequence).values;
            result.denominators = metricDenominators();
            result.ready = true;
        }
        return result;
    }

    // 构造函数：
    // - ownerDock：提供样本、选择和指标开关；
    // - parent：Qt 父控件；
    // - 无返回值，初始化鼠标跟踪以支持悬停快照。
    explicit ProcessActivityChartWidget(ProcessDock* ownerDock, QWidget* parent = nullptr)
        : QWidget(parent)
        , m_ownerDock(ownerDock)
    {
        setMinimumHeight(120);
        setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
        setMouseTracking(true);
        setFocusPolicy(Qt::NoFocus);
        // 折线图不再自行铺底色，父级 Dock 背景图需要从图表空白区透出。
        setAutoFillBackground(false);
        setAttribute(Qt::WA_StyledBackground, false);
        setAttribute(Qt::WA_OpaquePaintEvent, false);
        // 绘制时钟与采样时钟分开；按真实经过时间匀速移动，不在每次采样后缓动并停住。
        m_frameTimer = new QTimer(this);
        m_frameTimer->setTimerType(Qt::PreciseTimer);
        m_frameTimer->setInterval(16);
        connect(m_frameTimer, &QTimer::timeout, this, [this]() {
            if (m_ownerDock != nullptr && m_ownerDock->isProcessActivityRecordingAllowedNow())
            {
                updateTimelineClock();
                if (m_ownerDock->m_activityTimelinePinnedToLatest)
                {
                    update();
                }
            }
            refreshHoveredSample();
        });
    }

    ~ProcessActivityChartWidget() override
    {
        // The worker owns only STL display data; widget close never waits or joins.
        // QApplication/global thread-pool shutdown can still wait for accepted cleanup tasks.
        retireAggregateCache();
    }

    // Explicitly notify hidden charts: their paint/preview empty branches may never execute.
    void notifyHistoryReset()
    {
        retireAggregateCache();
        m_retainedEdgeActive = false;
        m_pendingPointActive = false;
        m_rawRecordingTick = 0;
        m_rawSelectionKeys.clear();
        m_seriesDirty = true;
        scheduleRetiredRelease();
    }

    // setFocusedSampleIndex：
    // - sampleIndex：时间轴当前定位的样本下标，-1 表示无焦点；
    // - 函数只更新绘制光标，不修改宿主滑块。
    void setFocusedSampleIndex(const int sampleIndex)
    {
        if (m_focusedSampleIndex == sampleIndex)
        {
            return;
        }
        m_focusedSampleIndex = sampleIndex;
        update();
    }

    void notifySampleAppended()
    {
        m_seriesDirty = true;
        updateTimelineClock();
        update();
    }

    // freezeVisibleTimelineWindow：提交历史快照前保留当前可见 X 窗口；再次选择只换焦点。
    // 不停止后台采样或实时钟，退出快照后仍可沿用原吸附最新行为。
    void freezeVisibleTimelineWindow()
    {
        if (hasFrozenTimelineWindow())
        {
            return;
        }
        m_frozenWindowEndMs = windowEndMs(); // 原窗口右端决定每个可见点的 X，不以选中点居中。
        m_frozenWindowDurationMs = windowDurationMs(); // 一并保存跨度，参数变更不挤动快照 X 位置。
    }

protected:
    // 隐藏页面不运行绘制节拍；重新显示时恢复真实时间轴，历史快照仍固定在所选时刻。
    void showEvent(QShowEvent* eventPointer) override
    {
        QWidget::showEvent(eventPointer);
        updateTimelineClock();
        m_frameTimer->start();
    }

    void hideEvent(QHideEvent* eventPointer) override
    {
        m_frameTimer->stop();
        m_hoverActive = false;
        m_hoveredSequence = 0;
        QWidget::hideEvent(eventPointer);
    }

    // event：
    // - 输入：Qt 通用事件，重点处理 ToolTip 事件；
    // - 处理：在提示即将显示时重新按当前鼠标位置计算最近样本；
    // - 返回：true 表示 tooltip 已由控件接管，false 表示交给 QWidget 默认处理。
    bool event(QEvent* eventPointer) override
    {
        if (eventPointer != nullptr && eventPointer->type() == QEvent::ToolTip)
        {
            QHelpEvent* helpEvent = static_cast<QHelpEvent*>(eventPointer);
            showSnapshotToolTipAtPosition(helpEvent->pos(), helpEvent->globalPos());
            eventPointer->accept();
            return true;
        }
        return QWidget::event(eventPointer);
    }

    // paintEvent：
    // - 以时间为横轴绘制多指标百分比折线图；
    // - 无返回值，所有数据都从宿主的有界样本缓存读取。
    void paintEvent(QPaintEvent* eventPointer) override
    {
        (void)eventPointer;

        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing, true);
        // 背景保持透明：只绘制网格、边框和曲线，不用 Surface 色块覆盖 Dock 背景图。

        const QRectF plotRect = chartRect();
        const QColor borderColor = themeColorFromText(
            KswordTheme::BorderHex(),
            KswordTheme::BorderColor());
        const QColor textColor = themeColorFromText(
            KswordTheme::TextSecondaryHex(),
            KswordTheme::TextSecondaryColor());

        painter.setPen(QPen(borderColor, 1.0));
        painter.setBrush(Qt::NoBrush);
        painter.drawRect(plotRect);

        if (m_ownerDock == nullptr || m_ownerDock->m_activitySamples.empty())
        {
            notifyHistoryReset();
            painter.setPen(textColor);
            painter.drawText(
                plotRect,
                Qt::AlignCenter,
                processContextText("process.activity.empty", QStringLiteral("未开始刷新进程列表活动")));
            return;
        }

        std::vector<ProcessDock::ProcessActivityMetric> enabledMetrics = enabledMetricList();
        if (enabledMetrics.empty())
        {
            painter.setPen(textColor);
            painter.drawText(
                plotRect,
                Qt::AlignCenter,
                processContextText(
                    "process.activity.no_metric",
                    QStringLiteral("未选择任何指标，请勾选 CPU / 内存 / 磁盘 / 网络 / GPU")));
            return;
        }

        std::vector<std::string> selectionKeys = m_ownerDock->currentProcessActivitySelectionKeys();
        const std::unordered_set<std::string> selectionKeySet(
            selectionKeys.cbegin(),
            selectionKeys.cend());
        if (!updateSeriesCache(enabledMetrics, selectionKeys, selectionKeySet))
        {
            drawGrid(painter, plotRect, borderColor, textColor);
            painter.setPen(textColor);
            painter.drawText(plotRect, Qt::AlignCenter,
                processContextText("process.activity.preparing", QStringLiteral("正在准备活动历史数据...")));
            drawFocusLine(painter, plotRect);
            return;
        }

        drawGrid(painter, plotRect, borderColor, textColor);
        drawLines(painter, plotRect);
        drawHoverPoints(painter, plotRect);
        drawLegend(painter, enabledMetrics, textColor);
        drawFocusLine(painter, plotRect);
    }

    // mouseMoveEvent：
    // - 将鼠标 X 坐标映射为最近样本；
    // - 通知宿主更新时间轴滑块与快照标签。
    void mouseMoveEvent(QMouseEvent* eventPointer) override
    {
        if (eventPointer == nullptr || m_ownerDock == nullptr || m_ownerDock->m_activitySamples.empty())
        {
            QWidget::mouseMoveEvent(eventPointer);
            return;
        }

        m_hoverPosition = activityMousePosition(eventPointer);
        m_hoverActive = chartRect().contains(m_hoverPosition);
        const int sampleIndex = m_hoverActive ? sampleIndexAtX(m_hoverPosition.x()) : -1;
        if (sampleIndex >= 0)
        {
            const bool oldPinnedToLatest = m_ownerDock->m_activityTimelinePinnedToLatest;
            m_ownerDock->previewProcessActivitySnapshotForIndex(sampleIndex);
            m_ownerDock->m_activityTimelinePinnedToLatest = oldPinnedToLatest;
#if QT_VERSION >= QT_VERSION_CHECK(6, 0, 0)
            const QPoint globalPosition = eventPointer->globalPosition().toPoint();
#else
            const QPoint globalPosition = eventPointer->globalPos();
#endif
            showSnapshotToolTipAtPosition(activityMousePosition(eventPointer), globalPosition);
        }
        else
        {
            QToolTip::hideText();
        }
        update();
        eventPointer->accept();
    }

    // mousePressEvent：
    // - 单击图表上的历史样本时，将下方进程表固定到该时刻的快照；
    // - 单击最新样本等同于回到实时：实时窗口里最新样本会晚一个采样周期才出现，
    //   所以“当前看得到的最右点”也按最新处理；冻结的快照窗口只认真正的最新样本。
    void mousePressEvent(QMouseEvent* eventPointer) override
    {
        if (eventPointer == nullptr ||
            eventPointer->button() != Qt::LeftButton ||
            m_ownerDock == nullptr ||
            m_ownerDock->m_activitySamples.empty())
        {
            QWidget::mousePressEvent(eventPointer);
            return;
        }

        const QPoint position = activityMousePosition(eventPointer);
        const int sampleIndex = chartRect().contains(position) ? sampleIndexAtX(position.x()) : -1;
        if (sampleIndex >= 0)
        {
            // newestSampleIndex：历史队列中真正最新的样本下标。
            const int newestSampleIndex = static_cast<int>(m_ownerDock->m_activitySamples.size()) - 1;
            // clickedNewest：本次点击是否落在最新样本上（含实时窗口里看得到的最右点）。
            const bool clickedNewest = sampleIndex >= newestSampleIndex
                || (!hasFrozenTimelineWindow() && sampleIndex == newestVisibleSampleIndex());
            if (clickedNewest)
            {
                // 点最新样本：退出快照并立即用实时数据重建进程表。
                m_ownerDock->returnProcessActivityToLive();
            }
            else
            {
                // 图表本身就是唯一时间轴：左键提交历史时刻，进程表同步切到对应快照。
                m_ownerDock->commitProcessActivityTimelineIndex(sampleIndex);
            }
            eventPointer->accept();
            return;
        }
        QWidget::mousePressEvent(eventPointer);
    }

    // leaveEvent：
    // - 鼠标离开图表后保留当前时间轴位置；
    // - 仅隐藏 tooltip，避免用户读下方快照时被清空。
    void leaveEvent(QEvent* eventPointer) override
    {
        m_hoverActive = false;
        m_hoveredSequence = 0;
        if (m_ownerDock != nullptr)
        {
            m_focusedSampleIndex = m_ownerDock->m_activityTableSnapshotIndex;
        }
        QToolTip::hideText();
        update();
        QWidget::leaveEvent(eventPointer);
    }

private:
    // showSnapshotToolTipAtPosition：
    // - localPosition：图表本地坐标，用于映射最近样本；
    // - globalPosition：屏幕坐标，用于放置 tooltip；
    // - 返回：无；没有样本时主动隐藏，避免显示控件静态 tooltip。
    void showSnapshotToolTipAtPosition(const QPoint& localPosition, const QPoint& globalPosition)
    {
        if (m_ownerDock == nullptr || m_ownerDock->m_activitySamples.empty()
            || !chartRect().contains(localPosition))
        {
            QToolTip::hideText();
            return;
        }

        const int sampleIndex = sampleIndexAtX(localPosition.x());
        if (sampleIndex < 0)
        {
            QToolTip::hideText();
            return;
        }

        const QRect toolTipRect(localPosition - QPoint(6, 6), QSize(12, 12));
        QToolTip::showText(
            globalPosition,
            m_ownerDock->buildProcessActivitySnapshotText(sampleIndex),
            this,
            toolTipRect);
    }

    // chartRect：
    // - 计算图表实际绘制区域；
    // - 给左侧刻度和底部时间标签预留固定空间。
    QRectF chartRect() const
    {
        return QRectF(rect()).adjusted(42.0, 8.0, -10.0, -24.0);
    }

    // enabledMetricList：
    // - 从宿主按钮状态读取当前可见指标；
    // - 返回顺序即折线绘制顺序。
    std::vector<ProcessDock::ProcessActivityMetric> enabledMetricList() const
    {
        std::vector<ProcessDock::ProcessActivityMetric> metricList;
        if (m_ownerDock == nullptr)
        {
            return metricList;
        }
        const ProcessDock::ProcessActivityMetric allMetrics[] = {
            ProcessDock::ProcessActivityMetric::Cpu,
            ProcessDock::ProcessActivityMetric::Memory,
            ProcessDock::ProcessActivityMetric::Disk,
            ProcessDock::ProcessActivityMetric::Network,
            ProcessDock::ProcessActivityMetric::Gpu
        };
        for (const ProcessDock::ProcessActivityMetric metric : allMetrics)
        {
            if (m_ownerDock->isProcessActivityMetricEnabled(metric))
            {
                metricList.push_back(metric);
            }
        }
        return metricList;
    }

    struct SeriesPoint
    {
        double timeMs = 0.0;      // 样本真实时间，屏幕位置随连续时钟变化。
        double percent = 0.0;     // 原始采样归一化数值，不修改历史数据。
        double slope = 0.0;       // 单调三次曲线的切线，单位为百分比/毫秒。
    };

    struct CachedSeries
    {
        ProcessDock::ProcessActivityMetric metric{}; // 该条曲线所属指标。
        std::vector<SeriesPoint> points;             // 只在样本或选择改变时重算。
    };

    // 仅有效历史快照读取冻结窗口；取消、清空或原历史淘汰路径立即恢复实时轴。
    bool hasFrozenTimelineWindow() const
    {
        return m_ownerDock != nullptr && !m_ownerDock->m_activityTimelinePinnedToLatest
            && m_ownerDock->isProcessActivityTableSnapshotActive() && m_frozenWindowDurationMs > 0.0;
    }

    // 全量留存按实际历史扩展跨度、压缩点距；最近模式保持固定跨度，快照优先沿用冻结窗口。
    double windowDurationMs() const
    {
        if (hasFrozenTimelineWindow())
        {
            return m_frozenWindowDurationMs;
        }
        if (m_ownerDock->m_activityHistoryMode == ProcessDock::ActivityHistoryMode::All)
        {
            // 最小跨度保证空态/单点可绘制；全量模式不读取隐藏的“最近次数”输入。
            const double minimumDurationMs = 2.0
                * static_cast<double>(m_ownerDock->refreshIntervalMillisecondsFromInput());
            const double firstSampleMs = m_ownerDock->m_activitySamples.empty() ? 0.0
                : static_cast<double>(m_ownerDock->m_activitySamples.front().elapsedMs);
            return std::max(minimumDurationMs, windowEndMs() - firstSampleMs);
        }
        const int count = m_ownerDock->m_activityHistoryLimitSpin != nullptr
            ? m_ownerDock->m_activityHistoryLimitSpin->value() : 50;
        return static_cast<double>(m_ownerDock->refreshIntervalMillisecondsFromInput())
            * static_cast<double>(std::max(2, count - 1));
    }

    // 实时延迟一个采样周期显示，使最右侧曲线连续揭示已知的相邻样本，而非突然跳变。
    void updateTimelineClock()
    {
        if (m_ownerDock == nullptr || m_ownerDock->m_activitySamples.empty())
        {
            m_liveEndMs = 0.0;
            return;
        }
        if (m_recordingStartTick != m_ownerDock->m_activityRecordingStartTick100ns)
        {
            m_recordingStartTick = m_ownerDock->m_activityRecordingStartTick100ns;
            m_cachedSeries.clear();
            m_seriesDirty = true;
        }
        if (!m_ownerDock->isProcessActivityRecordingAllowedNow())
        {
            return;
        }
        const std::uint64_t nowTick = steadyNow100ns(); // 不使用墙钟，系统时间修改不改变滚动速度。
        const double elapsedMs = nowTick >= m_recordingStartTick
            ? static_cast<double>(nowTick - m_recordingStartTick) / 10000.0 : 0.0;
        const bool singleSampleHistory = m_ownerDock->m_activityHistoryMode == ProcessDock::ActivityHistoryMode::Recent
            && m_ownerDock->m_activityHistoryLimitSpin != nullptr && m_ownerDock->m_activityHistoryLimitSpin->value() == 1;
        const double delayMs = singleSampleHistory ? 0.0
            : static_cast<double>(m_ownerDock->refreshIntervalMillisecondsFromInput());
        m_liveEndMs = std::max(0.0, elapsedMs - delayMs);
    }

    // 点击历史只冻结原窗口，不把所选点移到中央；悬停继续复用同一 X 映射。
    double windowEndMs() const
    {
        if (hasFrozenTimelineWindow())
        {
            return m_frozenWindowEndMs;
        }
        if (m_ownerDock != nullptr && m_ownerDock->m_activityHistoryMode == ProcessDock::ActivityHistoryMode::All
            && !m_ownerDock->m_activitySamples.empty())
        {
            // 全量轴包含最新已留存点；一个周期的实时绘制延迟不能把它排除在右边界外。
            return std::max(m_liveEndMs, static_cast<double>(m_ownerDock->m_activitySamples.back().elapsedMs));
        }
        return m_liveEndMs;
    }

    // 鼠标不移动时图表仍移动，只在最近样本改变后刷新提示，避免每帧重新格式化快照。
    void refreshHoveredSample()
    {
        if (!m_hoverActive || m_ownerDock == nullptr || m_ownerDock->m_activitySamples.empty())
        {
            return;
        }
        const int index = sampleIndexAtX(m_hoverPosition.x());
        if (index < 0)
        {
            m_hoveredSequence = 0;
            QToolTip::hideText();
            return;
        }
        const std::uint64_t sequence = m_ownerDock->m_activitySamples[index].sequence;
        if (sequence != m_hoveredSequence)
        {
            m_hoveredSequence = sequence;
            if (QToolTip::isVisible())
            {
                showSnapshotToolTipAtPosition(m_hoverPosition, mapToGlobal(m_hoverPosition));
            }
        }
    }

    struct RetiredAggregate
    {
        ks::ui::activity::SeriesCache cache;
        std::atomic<bool> complete{false};
    };

    void retireAggregateCache()
    {
        if (!m_rawSamples.storageEmpty())
        {
            // Never build a second display generation while a previous one is still being freed.
            Q_ASSERT(!m_retiredAggregate || m_retiredAggregate->complete.load(std::memory_order_acquire));
            auto retired = std::make_shared<RetiredAggregate>();
            retired->cache.swap(m_rawSamples);
            m_retiredAggregate = retired;
            QThreadPool::globalInstance()->start(QRunnable::create([retired]() {
                {
                    ks::ui::activity::SeriesCache obsolete;
                    obsolete.swap(retired->cache);
                } // Deque nodes, spare blocks and maps are all deallocated on this worker.
                retired->complete.store(true, std::memory_order_release);
            }));
        }
        m_cachedSeries.clear(); // At most two points per physical chart column/metric.
        m_pendingPointActive = false;
        m_seriesDirty = true;
    }

    void scheduleRetiredRelease()
    {
        if (m_retiredReleaseQueued || !m_retiredAggregate) return;
        m_retiredReleaseQueued = true;
        QTimer::singleShot(16, this, [this]() {
            m_retiredReleaseQueued = false;
            if (m_retiredAggregate && !m_retiredAggregate->complete.load(std::memory_order_acquire))
            {
                scheduleRetiredRelease();
                return;
            }
            m_retiredAggregate.reset(); // Its cache is empty after the worker's release-store.
            if (isVisible()) scheduleAggregateContinuation();
        });
    }

    void scheduleAggregatePublication()
    {
        if (m_aggregatePublicationQueued) return;
        m_aggregatePublicationQueued = true;
        QTimer::singleShot(0, this, [this]() {
            m_aggregatePublicationQueued = false;
            if (!isVisible() || m_ownerDock == nullptr)
            {
                m_aggregateWasPending = true;
                return;
            }
            const auto keys = m_ownerDock->currentProcessActivitySelectionKeys();
            const std::unordered_set<std::string> keySet(keys.begin(), keys.end());
            if (!prepareAggregateCache(keys, keySet)) return;
            m_seriesDirty = true;
            update();
            m_ownerDock->previewProcessActivitySnapshotForIndex(m_focusedSampleIndex);
            if (m_hoverActive && QToolTip::isVisible())
            {
                showSnapshotToolTipAtPosition(m_hoverPosition, mapToGlobal(m_hoverPosition));
            }
        });
    }

    void scheduleAggregateContinuation()
    {
        if (m_aggregateWorkQueued || !isVisible()) return;
        m_aggregateWorkQueued = true;
        QTimer::singleShot(0, this, [this]() {
            m_aggregateWorkQueued = false;
            if (!isVisible() || m_ownerDock == nullptr) return;
            // 始终消费当前选择，旧回调不能把用户新选区重新切回旧选区。
            const auto keys = m_ownerDock->currentProcessActivitySelectionKeys();
            const std::unordered_set<std::string> keySet(keys.begin(), keys.end());
            if (prepareAggregateCache(keys, keySet)) update();
        });
    }

    // 初次选区/隐藏后补齐按4ms软预算推进，连单个样本内的进程聚合也可让出。
    // 规范历史与采集不暂停；未完成的选区不以旧选区曲线冒充新结果。
    bool prepareAggregateCache(const std::vector<std::string>& selectionKeys,
        const std::unordered_set<std::string>& selectionKeySet)
    {
        if (m_ownerDock == nullptr || m_ownerDock->m_activitySamples.empty())
        {
            notifyHistoryReset();
            return true;
        }
        const auto& samples = m_ownerDock->m_activitySamples;
        auto canonicalKeys = selectionKeys;
        std::sort(canonicalKeys.begin(), canonicalKeys.end());
        canonicalKeys.erase(std::unique(canonicalKeys.begin(), canonicalKeys.end()), canonicalKeys.end());
        const bool replace = m_rawRecordingTick != m_ownerDock->m_activityRecordingStartTick100ns ||
            canonicalKeys != m_rawSelectionKeys || (!m_rawSamples.empty() &&
                (samples.back().sequence < m_rawSamples.back().sequence ||
                    (samples.front().sequence > m_rawSamples.back().sequence &&
                        samples.front().sequence - m_rawSamples.back().sequence > 1U)));
        if (replace)
        {
            retireAggregateCache();
            m_retainedEdgeActive = false;
        }
        m_rawRecordingTick = m_ownerDock->m_activityRecordingStartTick100ns;
        m_rawSelectionKeys = std::move(canonicalKeys);
        const auto firstSequence = samples.front().sequence;
        const auto retainFrom = firstSequence > 0U ? firstSequence - 1U : 0U;
        if (!m_rawSamples.empty() && retainFrom > m_rawSamples.front().sequence &&
            retainFrom - m_rawSamples.front().sequence > 256U)
        {
            // Large history-window changes retire the whole allocation graph, rather than paying
            // an O(history) trim or deferred MSVC deque spare-block destruction in an input handler.
            const bool keepEdge = retainFrom <= m_rawSamples.back().sequence;
            const auto edge = keepEdge ? m_rawSamples.at(retainFrom)
                : ks::ui::activity::SeriesCache::Point{};
            retireAggregateCache();
            m_retainedEdgeActive = keepEdge;
            m_retainedEdgePoint = edge;
        }
        if (m_retiredAggregate)
        {
            if (!m_retiredAggregate->complete.load(std::memory_order_acquire))
            {
                m_aggregateWasPending = true;
                scheduleRetiredRelease();
                return false;
            }
            m_retiredAggregate.reset();
        }
        if (m_retainedEdgeActive)
        {
            if (m_retainedEdgePoint.sequence == retainFrom && retainFrom < firstSequence)
            {
                const bool appended = m_rawSamples.append(m_retainedEdgePoint);
                Q_ASSERT(appended);
                (void)appended;
            }
            m_retainedEdgeActive = false;
        }
        auto first = samples.begin();
        if (!m_rawSamples.empty())
        {
            first = std::upper_bound(samples.begin(), samples.end(), m_rawSamples.back().sequence,
                [](const std::uint64_t sequence, const ProcessDock::ProcessActivitySample& sample) {
                    return sequence < sample.sequence;
                });
        }
        QElapsedTimer budget;
        budget.start();
        for (auto sample = first; sample != samples.end(); ++sample)
        {
            if (!m_pendingPointActive || m_pendingPoint.sequence != sample->sequence)
            {
                m_pendingPoint = {};
                m_pendingPoint.sequence = sample->sequence;
                m_pendingPoint.timeMs = static_cast<double>(sample->elapsedMs);
                m_pendingProcessIndex = 0;
                m_pendingPointActive = true;
            }
            if (selectionKeySet.empty())
            {
                m_pendingPoint.values = {sample->totalCpuPercent, sample->totalMemoryMB, sample->totalDiskMBps,
                    sample->totalNetKBps, sample->totalGpuPercent};
            }
            else
            {
                for (; m_pendingProcessIndex < sample->processes.size(); ++m_pendingProcessIndex)
                {
                    const auto& process = sample->processes[m_pendingProcessIndex];
                    if (selectionKeySet.find(process.identityKey) != selectionKeySet.end())
                    {
                        m_pendingPoint.values[0] += process.cpuPercent;
                        m_pendingPoint.values[1] += process.workingSetMB;
                        m_pendingPoint.values[2] += process.diskMBps;
                        m_pendingPoint.values[3] += process.netKBps;
                        m_pendingPoint.values[4] += process.gpuPercent;
                    }
                    if ((m_pendingProcessIndex & 63U) == 63U && budget.elapsed() >= 4)
                    {
                        ++m_pendingProcessIndex;
                        m_aggregateWasPending = true;
                        scheduleAggregateContinuation();
                        return false;
                    }
                }
            }
            const bool appended = m_rawSamples.append(m_pendingPoint);
            Q_ASSERT(appended);
            (void)appended;
            m_pendingPointActive = false;
            if (std::next(sample) != samples.end() && budget.elapsed() >= 4)
            {
                m_aggregateWasPending = true;
                scheduleAggregateContinuation();
                return false;
            }
        }
        // The large-drop path above detaches the generation; at most 256 rows can remain here.
        m_rawSamples.trimBefore(retainFrom);
        if (m_aggregateWasPending)
        {
            m_aggregateWasPending = false;
            scheduleAggregatePublication();
        }
        return true;
    }

    std::array<double, 5> metricDenominators() const
    {
        std::array<double, 5> result{100.0, 1.0, 1.0, 1.0, 100.0};
        if (m_ownerDock == nullptr || m_ownerDock->m_activitySamples.empty() || m_rawSamples.empty()) return result;
        const auto& samples = m_ownerDock->m_activitySamples;
        result[1] = std::max(1.0, m_ownerDock->m_activityTotalPhysicalMemoryMB);
        for (const std::size_t metric : {std::size_t{1}, std::size_t{2}, std::size_t{3}})
        {
            if (metric == 1U && result[1] > 1.0) continue;
            const auto peak = m_rawSamples.extrema(samples.front().sequence, samples.back().sequence, metric);
            if (peak.valid) result[metric] = std::max(1.0, m_rawSamples.at(peak.maximum).values[metric]);
        }
        return result;
    }

    // 数据代次、轴或物理像素列变化才重新准备投影；paint 不扫描全部历史。
    bool updateSeriesCache(const std::vector<ProcessDock::ProcessActivityMetric>& metrics,
        const std::vector<std::string>& selectionKeys,
        const std::unordered_set<std::string>& selectionKeySet)
    {
        if (!prepareAggregateCache(selectionKeys, selectionKeySet))
        {
            m_seriesDirty = true;
            return false;
        }
        if (m_rawSamples.empty())
        {
            m_cachedSeries.clear();
            return true;
        }
        const auto denominators = metricDenominators();
        const double endTime = windowEndMs();
        const double startTime = endTime - windowDurationMs();
        const std::size_t columns = static_cast<std::size_t>(std::max(2.0,
            std::ceil(chartRect().width() * devicePixelRatioF())));
        if (!m_seriesDirty && m_projectionRevision == m_rawSamples.revision() &&
            metrics == m_cachedMetrics && denominators == m_projectionDenominators &&
            m_projectionStartMs == startTime && m_projectionEndMs == endTime && m_projectionColumns == columns)
        {
            return true;
        }
        std::vector<CachedSeries> seriesList;
        seriesList.reserve(metrics.size());
        for (const auto metric : metrics)
        {
            const auto metricIndex = static_cast<std::size_t>(metric);
            CachedSeries series{};
            series.metric = metric;
            const auto sequences = m_rawSamples.project(metricIndex, startTime, endTime, columns);
            series.points.reserve(sequences.size());
            for (const auto sequence : sequences)
            {
                series.points.push_back({m_rawSamples.at(sequence).timeMs,
                    m_rawSamples.normalizedValue(sequence, metricIndex, denominators[metricIndex]),
                    m_rawSamples.slope(sequence, metricIndex, denominators[metricIndex])});
            }
            seriesList.push_back(std::move(series));
        }
        m_cachedSeries = std::move(seriesList);
        m_cachedMetrics = metrics;
        m_projectionRevision = m_rawSamples.revision();
        m_projectionDenominators = denominators;
        m_projectionStartMs = startTime;
        m_projectionEndMs = endTime;
        m_projectionColumns = columns;
        m_seriesDirty = false;
        return true;
    }

    // sampleIndexAtX：
    // - 按当前连续时间轴找到最近的可见样本；点、提示和点击共用同一映射。
    int sampleIndexAtX(const int xValue) const
    {
        if (m_ownerDock == nullptr || m_ownerDock->m_activitySamples.empty())
        {
            return -1;
        }
        const QRectF plotRect = chartRect();
        if (plotRect.width() <= 1.0)
        {
            return -1;
        }
        const double endTime = windowEndMs();
        const double startTime = endTime - windowDurationMs();
        const double time = startTime + std::clamp(
            (static_cast<double>(xValue) - plotRect.left()) / plotRect.width(), 0.0, 1.0)
            * windowDurationMs();
        const auto& samples = m_ownerDock->m_activitySamples;
        const auto lessThanTime = [](const ProcessDock::ProcessActivitySample& sample, double value)
        {
            return static_cast<double>(sample.elapsedMs) < value;
        };
        const auto first = std::lower_bound(samples.begin(), samples.end(), startTime, lessThanTime);
        const auto last = std::upper_bound(first, samples.end(), endTime,
            [](double value, const ProcessDock::ProcessActivitySample& sample)
            {
                return value < static_cast<double>(sample.elapsedMs);
            });
        if (first == last)
        {
            return -1;
        }
        auto nearest = std::lower_bound(first, last, time, lessThanTime);
        if (nearest == last)
        {
            --nearest;
        }
        else if (nearest != first)
        {
            const auto previous = std::prev(nearest);
            if (time - static_cast<double>(previous->elapsedMs)
                <= static_cast<double>(nearest->elapsedMs) - time)
            {
                nearest = previous;
            }
        }
        return static_cast<int>(std::distance(samples.begin(), nearest));
    }

    // newestVisibleSampleIndex：
    // - 返回当前可见时间窗口内时间最晚的样本下标，窗口内没有样本时返回 -1；
    // - 与 sampleIndexAtX 使用同一窗口边界，供“点最右点回到实时”判断；
    // - 无参数，只读宿主样本与当前窗口，不修改任何状态。
    int newestVisibleSampleIndex() const
    {
        if (m_ownerDock == nullptr || m_ownerDock->m_activitySamples.empty())
        {
            return -1;
        }
        // endTime/startTime：当前可见窗口的右端与左端（毫秒，相对记录开始）。
        const double endTime = windowEndMs();
        const double startTime = endTime - windowDurationMs();
        const auto& samples = m_ownerDock->m_activitySamples;
        // afterEnd：第一个晚于窗口右端的样本；它前一个就是看得到的最晚样本。
        const auto afterEnd = std::upper_bound(samples.begin(), samples.end(), endTime,
            [](double value, const ProcessDock::ProcessActivitySample& sample)
            {
                return value < static_cast<double>(sample.elapsedMs);
            });
        if (afterEnd == samples.begin())
        {
            return -1;
        }
        const auto newestVisible = std::prev(afterEnd);
        // 最晚样本早于窗口左端时，窗口内实际没有可见样本。
        if (static_cast<double>(newestVisible->elapsedMs) < startTime)
        {
            return -1;
        }
        return static_cast<int>(std::distance(samples.begin(), newestVisible));
    }

    // sampleIndexToX：
    // - 将样本下标映射为折线点 X；
    // - 绘制焦点线和时间标签复用该函数。
    double sampleIndexToX(const int sampleIndex, const QRectF& plotRect) const
    {
        if (m_ownerDock == nullptr || m_ownerDock->m_activitySamples.empty())
        {
            return plotRect.left() + plotRect.width() * 0.5;
        }
        const double timeMs = static_cast<double>(m_ownerDock->m_activitySamples[sampleIndex].elapsedMs);
        return plotRect.right() + (timeMs - windowEndMs()) / windowDurationMs() * plotRect.width();
    }

    // drawGrid：
    // - 绘制弱网格、最大值标签和首尾时间；
    // - 不创建额外轴控件，降低 UI 成本。
    void drawGrid(
        QPainter& painter,
        const QRectF& plotRect,
        const QColor& borderColor,
        const QColor& textColor) const
    {
        painter.setPen(QPen(borderColor, 0.5));
        for (int i = 1; i <= 3; ++i)
        {
            const double yValue = plotRect.bottom() - plotRect.height() * static_cast<double>(i) / 4.0;
            painter.drawLine(QPointF(plotRect.left(), yValue), QPointF(plotRect.right(), yValue));
        }

        painter.setPen(textColor);
        painter.drawText(QRectF(2.0, plotRect.top() - 2.0, 38.0, 18.0), Qt::AlignRight | Qt::AlignVCenter,
            QStringLiteral("100%"));
        painter.drawText(QRectF(2.0, plotRect.center().y() - 9.0, 38.0, 18.0), Qt::AlignRight | Qt::AlignVCenter,
            QStringLiteral("50%"));
        painter.drawText(QRectF(2.0, plotRect.bottom() - 16.0, 38.0, 18.0), Qt::AlignRight | Qt::AlignVCenter,
            QStringLiteral("0%"));

        if (m_ownerDock != nullptr && !m_ownerDock->m_activitySamples.empty())
        {
            const double endTime = windowEndMs();
            const double startTime = endTime - windowDurationMs();
            painter.drawText(QRectF(plotRect.left(), plotRect.bottom() + 3.0, 80.0, 18.0),
                Qt::AlignLeft | Qt::AlignVCenter,
                startTime >= 0.0 ? formatActivityElapsedText(static_cast<std::uint64_t>(startTime)) : QString());
            painter.drawText(QRectF(plotRect.right() - 90.0, plotRect.bottom() + 3.0, 90.0, 18.0),
                Qt::AlignRight | Qt::AlignVCenter,
                formatActivityElapsedText(static_cast<std::uint64_t>(std::max(0.0, endTime))));
        }
    }

    // drawLines：只映射可见时间窗口，缓存值不变；三次曲线保留采样值且不超过相邻峰谷。
    void drawLines(QPainter& painter, const QRectF& plotRect) const
    {
        const double duration = windowDurationMs(); // 全量按历史缩放，最近模式保持恒定像素/秒。
        const double endTime = windowEndMs();
        const double startTime = endTime - duration;
        const auto position = [&](const SeriesPoint& point)
        {
            return QPointF(plotRect.right() + (point.timeMs - endTime) / duration * plotRect.width(),
                plotRect.bottom() - point.percent / 100.0 * plotRect.height());
        };
        painter.save();
        painter.setClipRect(plotRect);
        painter.setBrush(Qt::NoBrush);
        for (const auto& series : m_cachedSeries)
        {
            const auto& points = series.points;
            if (points.empty())
            {
                continue;
            }
            // 额外取窗口左右各一个相邻采样，曲线在裁剪边缘仍连续。
            auto first = std::lower_bound(points.begin(), points.end(), startTime,
                [](const SeriesPoint& point, double time) { return point.timeMs < time; });
            if (first != points.begin())
            {
                --first;
            }
            auto last = std::upper_bound(first, points.end(), endTime,
                [](double time, const SeriesPoint& point) { return time < point.timeMs; });
            if (last != points.end())
            {
                ++last;
            }
            const std::size_t firstIndex = static_cast<std::size_t>(std::distance(points.begin(), first));
            const std::size_t endIndex = static_cast<std::size_t>(std::distance(points.begin(), last));
            if (firstIndex == endIndex) continue;
            QPainterPath path;
            path.moveTo(position(points[firstIndex]));
            std::size_t previousIndex = firstIndex;
            const auto appendCurve = [&](std::size_t index)
            {
                const SeriesPoint& previous = points[previousIndex];
                const SeriesPoint& current = points[index];
                const QPointF from = position(previous);
                const QPointF to = position(current);
                const double interval = std::max(0.0, current.timeMs - previous.timeMs);
                const double minimum = std::min(previous.percent, current.percent);
                const double maximum = std::max(previous.percent, current.percent);
                const double control1 = std::clamp(previous.percent + previous.slope * interval / 3.0, minimum, maximum);
                const double control2 = std::clamp(current.percent - current.slope * interval / 3.0, minimum, maximum);
                // 控制点限定在相邻数值范围内，CPU/GPU 峰值不会被曲线平滑伪造或越界。
                path.cubicTo(QPointF(from.x() + (to.x() - from.x()) / 3.0,
                        plotRect.bottom() - control1 / 100.0 * plotRect.height()),
                    QPointF(to.x() - (to.x() - from.x()) / 3.0,
                        plotRect.bottom() - control2 / 100.0 * plotRect.height()), to);
                previousIndex = index;
            };
            for (std::size_t index = firstIndex + 1U; index < endIndex; ++index)
            {
                appendCurve(index);
            }
            if (previousIndex + 1U < endIndex)
            {
                appendCurve(endIndex - 1U);
            }
            if (points.back().timeMs < endTime)
            {
                path.lineTo(QPointF(plotRect.right(), position(points.back()).y()));
            }
            QColor color = processActivityMetricColor(series.metric);
            color.setAlpha(230);
            painter.setPen(QPen(color, 2.0, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
            painter.drawPath(path);
        }
        painter.restore();
    }

    // 完整时间轴二分命中，只标出当前真实采样；历史密集点不逐帧重复绘制。
    void drawHoverPoints(QPainter& painter, const QRectF& plotRect) const
    {
        if (!m_hoverActive || m_ownerDock == nullptr)
        {
            return;
        }
        const int sampleIndex = sampleIndexAtX(m_hoverPosition.x());
        if (sampleIndex < 0)
        {
            return;
        }
        const auto sequence = m_ownerDock->m_activitySamples[static_cast<std::size_t>(sampleIndex)].sequence;
        if (m_rawSamples.empty() || sequence < m_rawSamples.front().sequence ||
            sequence > m_rawSamples.back().sequence) return;
        const double sampleTime = m_rawSamples.at(sequence).timeMs;
        const auto denominators = metricDenominators();
        const double endTime = windowEndMs();
        const double duration = windowDurationMs();
        painter.save();
        painter.setClipRect(plotRect);
        for (const auto& series : m_cachedSeries)
        {
            painter.setPen(QPen(KswordTheme::SurfaceColor(), 1.4));
            painter.setBrush(processActivityMetricColor(series.metric));
            const double x = plotRect.right() + (sampleTime - endTime) / duration * plotRect.width();
            const double y = plotRect.bottom() - m_rawSamples.normalizedValue(sequence, static_cast<std::size_t>(series.metric),
                denominators[static_cast<std::size_t>(series.metric)]) / 100.0 * plotRect.height();
            painter.drawEllipse(QPointF(x, y), 3.4, 3.4);
        }
        painter.restore();
    }

    // drawLegend：
    // - 在图表上沿绘制当前启用指标图例；
    // - 用户可据此确认按钮筛选后的折线颜色。
    void drawLegend(
        QPainter& painter,
        const std::vector<ProcessDock::ProcessActivityMetric>& metricList,
        const QColor& textColor) const
    {
        int xOffset = 48;
        const int yOffset = 4;
        painter.setPen(textColor);
        for (const ProcessDock::ProcessActivityMetric metric : metricList)
        {
            QColor color = processActivityMetricColor(metric);
            color.setAlpha(220);
            painter.fillRect(QRect(xOffset, yOffset + 4, 9, 9), color);
            painter.drawText(QRect(xOffset + 13, yOffset, 54, 18),
                Qt::AlignLeft | Qt::AlignVCenter,
                processActivityMetricText(metric));
            xOffset += 62;
        }
    }

    // drawFocusLine：
    // - 绘制时间轴当前定位样本的竖线；
    // - 该线由滑块或图表悬停共同驱动。
    void drawFocusLine(QPainter& painter, const QRectF& plotRect) const
    {
        if (m_ownerDock == nullptr || m_ownerDock->m_activitySamples.empty())
        {
            return;
        }
        if (!m_hoverActive && m_ownerDock->m_activityTimelinePinnedToLatest)
        {
            return;
        }
        const int focusedIndex = m_hoverActive ? sampleIndexAtX(m_hoverPosition.x()) : m_focusedSampleIndex;
        if (focusedIndex < 0)
        {
            return;
        }
        const int safeIndex = std::clamp(
            focusedIndex,
            0,
            static_cast<int>(m_ownerDock->m_activitySamples.size()) - 1);
        const double xValue = sampleIndexToX(safeIndex, plotRect);
        if (xValue < plotRect.left() || xValue > plotRect.right())
        {
            return;
        }
        QColor lineColor = KswordTheme::PrimaryBlueColor;
        lineColor.setAlpha(230);
        painter.setPen(QPen(lineColor, 1.4));
        painter.drawLine(QPointF(xValue, plotRect.top()), QPointF(xValue, plotRect.bottom()));
    }

private:
    ProcessDock* m_ownerDock = nullptr; // m_ownerDock：宿主 ProcessDock，不拥有。
    int m_focusedSampleIndex = -1;      // m_focusedSampleIndex：当前时间轴定位样本。
    QTimer* m_frameTimer = nullptr; // 独立绘制节拍，隐藏时停止。
    double m_liveEndMs = 0.0; // 连续实时窗口右端，暂停时保持。
    double m_frozenWindowEndMs = 0.0; // 提交快照时可见窗口右端，后台时钟推进不改变它。
    double m_frozenWindowDurationMs = 0.0; // 同一快照窗口的跨度，保持点选前后的 X 比例。
    std::uint64_t m_recordingStartTick = 0; // 当前记录会话的单调时钟原点。
    QPoint m_hoverPosition; // 鼠标最后停留的本地坐标，绘制时重新匹配可见采样。
    bool m_hoverActive = false; // 只在鼠标位于实际曲线画布内显示圆点。
    std::uint64_t m_hoveredSequence = 0; // 合并同一采样的 tooltip 更新。
    bool m_seriesDirty = true; // 新样本触发重建，逐帧移动只使用缓存。
    ks::ui::activity::SeriesCache m_rawSamples;
    std::shared_ptr<RetiredAggregate> m_retiredAggregate;
    bool m_retiredReleaseQueued = false;
    ks::ui::activity::SeriesCache::Point m_retainedEdgePoint{};
    bool m_retainedEdgeActive = false;
    ks::ui::activity::SeriesCache::Point m_pendingPoint{};
    std::size_t m_pendingProcessIndex = 0;
    bool m_pendingPointActive = false;
    bool m_aggregateWorkQueued = false;
    bool m_aggregatePublicationQueued = false;
    bool m_aggregateWasPending = false;
    std::uint64_t m_rawRecordingTick = 0;
    std::vector<std::string> m_rawSelectionKeys;
    std::uint64_t m_projectionRevision = 0;
    double m_projectionStartMs = 0.0;
    double m_projectionEndMs = 0.0;
    std::size_t m_projectionColumns = 0;
    std::array<double, 5> m_projectionDenominators{};
    std::vector<CachedSeries> m_cachedSeries; // 每物理像素列最多两个真实极值点。
    std::vector<ProcessDock::ProcessActivityMetric> m_cachedMetrics;

};

class ProcessActivityTimelineSlider final : public QSlider
{
public:
    // 构造函数：
    // - ownerDock：用于在悬停时读取历史快照；
    // - parent：Qt 父控件；
    // - 无返回值，启用鼠标追踪实现“移到那里展示快照”。
    explicit ProcessActivityTimelineSlider(ProcessDock* ownerDock, QWidget* parent = nullptr)
        : QSlider(Qt::Horizontal, parent)
        , m_ownerDock(ownerDock)
    {
        setMouseTracking(true);
        setFocusPolicy(Qt::StrongFocus);
    }

protected:
    // mouseMoveEvent：
    // - 鼠标悬停到时间轴任意位置时映射到对应样本；
    // - 不要求按下拖动也能展示快照。
    void mouseMoveEvent(QMouseEvent* eventPointer) override
    {
        if (eventPointer != nullptr && m_ownerDock != nullptr && !m_ownerDock->m_activitySamples.empty())
        {
            const int sampleIndex = valueAtPosition(activityMousePosition(eventPointer).x());
            // 悬停只更新快照提示，不改变滑块值，也不重绘下方进程表。
            const bool oldPinnedToLatest = m_ownerDock->m_activityTimelinePinnedToLatest;
            m_ownerDock->previewProcessActivitySnapshotForIndex(sampleIndex);
            m_ownerDock->m_activityTimelinePinnedToLatest = oldPinnedToLatest;
#if QT_VERSION >= QT_VERSION_CHECK(6, 0, 0)
            const QPoint globalPosition = eventPointer->globalPosition().toPoint();
#else
            const QPoint globalPosition = eventPointer->globalPos();
#endif
            QToolTip::showText(globalPosition, m_ownerDock->buildProcessActivitySnapshotText(sampleIndex), this);
        }
        QSlider::mouseMoveEvent(eventPointer);
    }

    // mousePressEvent：
    // - 单击时间轴即跳转到对应样本；
    // - 拖到最右侧后宿主会重新进入吸附最新模式。
    void mousePressEvent(QMouseEvent* eventPointer) override
    {
        if (eventPointer != nullptr && eventPointer->button() == Qt::LeftButton && maximum() >= minimum())
        {
            const int sampleIndex = valueAtPosition(activityMousePosition(eventPointer).x());
            setValue(sampleIndex);
            if (m_ownerDock != nullptr)
            {
                // 旧隐藏滑块保留最右端回到实时的原语义；图表点选不使用该兼容开关。
                m_ownerDock->commitProcessActivityTimelineIndex(sampleIndex, true);
            }
            eventPointer->accept();
            return;
        }
        QSlider::mousePressEvent(eventPointer);
    }

    // leaveEvent：
    // - 鼠标离开后隐藏 tooltip；
    // - 当前选中的历史样本仍保留在下方快照标签中。
    void leaveEvent(QEvent* eventPointer) override
    {
        QToolTip::hideText();
        QSlider::leaveEvent(eventPointer);
    }

private:
    // valueAtPosition：
    // - 将本地 X 坐标映射到滑块范围；
    // - 返回值自动夹在 minimum/maximum 内。
    int valueAtPosition(const int xValue) const
    {
        const int rangeValue = maximum() - minimum();
        if (rangeValue <= 0 || width() <= 1)
        {
            return minimum();
        }
        const QStyleOptionSlider option = sliderOption();
        const QRect grooveRect = style()->subControlRect(QStyle::CC_Slider, &option, QStyle::SC_SliderGroove, this);
        const QRect handleRect = style()->subControlRect(QStyle::CC_Slider, &option, QStyle::SC_SliderHandle, this);
        const int sliderMin = grooveRect.left();
        const int sliderMax = grooveRect.right() - handleRect.width() + 1;
        if (sliderMax <= sliderMin)
        {
            const double fallbackRatio = std::clamp(
                static_cast<double>(xValue) / static_cast<double>(std::max(1, width() - 1)),
                0.0,
                1.0);
            return minimum() + static_cast<int>(std::llround(fallbackRatio * static_cast<double>(rangeValue)));
        }
        const double denominator = static_cast<double>(std::max(1, sliderMax - sliderMin));
        const double ratio = std::clamp(
            (static_cast<double>(xValue) - static_cast<double>(sliderMin)) / denominator,
            0.0,
            1.0);
        return minimum() + static_cast<int>(std::llround(ratio * static_cast<double>(rangeValue)));
    }

    // sliderOption：
    // - 构造当前 QSlider 样式选项；
    // - 用于准确获取 groove/handle 几何范围。
    QStyleOptionSlider sliderOption() const
    {
        QStyleOptionSlider option;
        initStyleOption(&option);
        return option;
    }

private:
    ProcessDock* m_ownerDock = nullptr; // m_ownerDock：宿主 ProcessDock，不拥有。
};

namespace
{
    // ProcessRowHighlightDelegate 作用：
    // - 接管进程表每个单元格的默认绘制；
    // - 保留新增/退出/内核差异行的原始底色；
    // - 把鼠标悬停和选中态从“整行填充”改成“整行描边”；
    // - 在“进程名”列右侧继续绘制效率模式绿叶，不新增表格列。
    class ProcessRowHighlightDelegate final : public QStyledItemDelegate
    {
    public:
        // 构造函数：
        // - tableView：被代理绘制的进程表视图；
        // - 处理：启用 viewport 鼠标追踪，记录当前悬停行；
        // - 返回：无返回值。
        explicit ProcessRowHighlightDelegate(
            QTableView* tableView,
            const int cpuCoreColumn)
            : QStyledItemDelegate(tableView)
            , m_tableView(tableView)
            , m_cpuCoreColumn(cpuCoreColumn)
        {
            if (m_tableView != nullptr && m_tableView->viewport() != nullptr)
            {
                m_tableView->setMouseTracking(true);
                m_tableView->viewport()->setMouseTracking(true);
                m_tableView->viewport()->installEventFilter(this);
            }
        }

        // eventFilter：
        // - 输入：进程表 viewport 的鼠标移动/离开事件；
        // - 处理：把鼠标所在单元格归一到行首索引，并触发表格重绘；
        // - 返回：false 表示不截断 Qt 原有表格交互。
        bool eventFilter(QObject* watched, QEvent* event) override
        {
            if (m_tableView != nullptr &&
                watched == m_tableView->viewport() &&
                event != nullptr)
            {
                if (event->type() == QEvent::MouseMove)
                {
                    const QMouseEvent* mouseEvent = static_cast<QMouseEvent*>(event);
                    updateHoveredRowIndex(m_tableView->indexAt(activityMousePosition(mouseEvent)));
                }
                else if (event->type() == QEvent::Leave)
                {
                    updateHoveredRowIndex(QModelIndex());
                }
            }
            return QStyledItemDelegate::eventFilter(watched, event);
        }

        // paint：
        // - 输入：Qt 提供的绘图对象、单元格样式和模型索引；
        // - 处理：清除默认选中/悬停填充后绘制内容，再叠加行级边框；
        // - 返回：无返回值。
        void paint(QPainter* painter, const QStyleOptionViewItem& option, const QModelIndex& index) const override
        {
            QStyleOptionViewItem itemOption(option);
            const bool rowSelected = (option.state & QStyle::State_Selected) != 0;
            const bool rowHovered = isHoveredRow(index);

            // 默认样式会用选中/悬停色整行填充，导致“退出进程灰色行”被覆盖；
            // 这里只取消交互态填充，保留 item background、前景色和图标绘制。
            itemOption.state &= ~QStyle::State_Selected;
            itemOption.state &= ~QStyle::State_MouseOver;
            itemOption.state &= ~QStyle::State_HasFocus;

            const bool customNameColumn =
                painter != nullptr &&
                index.isValid() &&
                index.column() == 0 &&
                index.data(ProcessTreeDepthRole).isValid();
            const bool drawEfficiencyLeaf =
                index.column() == 0 &&
                index.data(ProcessEfficiencyModeRole).toBool();
            const bool customCpuCapacityCell =
                painter != nullptr &&
                index.column() == m_cpuCoreColumn &&
                ks::ui::HasProcessCpuCapacityCellData(index);
            if (customNameColumn)
            {
                drawProcessNameCell(painter, itemOption, index, drawEfficiencyLeaf);
            }
            else if (customCpuCapacityCell)
            {
                // CPU 容量槽需要模型背景、前景色和字体；先初始化样式选项，再交给专用绘制器。
                QStyleOptionViewItem cpuCellOption(itemOption);
                initStyleOption(&cpuCellOption, index);
                cpuCellOption.state = itemOption.state;
                ks::ui::PaintProcessCpuCapacityCell(
                    painter,
                    cpuCellOption,
                    index);
            }
            else
            {
                if (drawEfficiencyLeaf)
                {
                    itemOption.rect.adjust(0, 0, -22, 0);
                }
                QStyledItemDelegate::paint(painter, itemOption, index);
            }

            if (painter == nullptr)
            {
                return;
            }

            if (drawEfficiencyLeaf)
            {
                painter->save();
                painter->setRenderHint(QPainter::Antialiasing, true);
                const int iconSize = std::min(16, std::max(10, option.rect.height() - 6));
                const QRect leafRect(
                    option.rect.right() - iconSize - 5,
                    option.rect.center().y() - iconSize / 2,
                    iconSize,
                    iconSize);
                const QColor leafColor = KswordTheme::SuccessColor();
                QPainterPath leafPath;
                leafPath.moveTo(leafRect.left() + leafRect.width() * 0.18, leafRect.center().y());
                leafPath.cubicTo(
                    leafRect.left() + leafRect.width() * 0.32,
                    leafRect.top() + leafRect.height() * 0.08,
                    leafRect.right() - leafRect.width() * 0.10,
                    leafRect.top() + leafRect.height() * 0.06,
                    leafRect.right() - leafRect.width() * 0.08,
                    leafRect.center().y());
                leafPath.cubicTo(
                    leafRect.right() - leafRect.width() * 0.10,
                    leafRect.bottom() - leafRect.height() * 0.08,
                    leafRect.left() + leafRect.width() * 0.30,
                    leafRect.bottom() - leafRect.height() * 0.05,
                    leafRect.left() + leafRect.width() * 0.18,
                    leafRect.center().y());
                painter->fillPath(leafPath, leafColor);
                painter->setPen(QPen(KswordTheme::WithAlpha(KswordTheme::OnAccentColor(), 210), 1.2));
                painter->drawLine(
                    QPointF(leafRect.left() + leafRect.width() * 0.28, leafRect.bottom() - leafRect.height() * 0.25),
                    QPointF(leafRect.right() - leafRect.width() * 0.20, leafRect.top() + leafRect.height() * 0.22));
                painter->restore();
            }

            if (rowSelected || rowHovered)
            {
                drawRowInteractionBorder(painter, option, index, rowSelected);
            }
        }

        // helpEvent：
        // - 输入：Qt tooltip 事件、表格视图、当前单元格几何和模型索引；
        // - 处理：鼠标命中逐核心小方框时显示该真实逻辑 CPU 的组号、编号和区间占用；
        // - 返回：true 表示已显示精确核心提示，否则交回默认 ToolTipRole 路径。
        bool helpEvent(
            QHelpEvent* const event,
            QAbstractItemView* const view,
            const QStyleOptionViewItem& option,
            const QModelIndex& index) override
        {
            if (event != nullptr &&
                view != nullptr &&
                index.column() == m_cpuCoreColumn)
            {
                QStyleOptionViewItem cpuCellOption(option);
                initStyleOption(&cpuCellOption, index);
                const QString coreToolTip = ks::ui::ProcessCpuCapacityToolTipText(
                    cpuCellOption,
                    index,
                    event->pos());
                if (!coreToolTip.isEmpty())
                {
                    QToolTip::showText(
                        event->globalPos(),
                        coreToolTip,
                        view->viewport());
                    return true;
                }
            }
            return QStyledItemDelegate::helpEvent(event, view, option, index);
        }

    private:
        // drawProcessNameCell：
        // - 输入：Name 列模型索引、绘图状态，以及是否绘制效率模式叶子；
        // - 处理：先让 Qt 绘制背景，再按“虚线层级 -> 图标 -> 文本”手动绘制内容；
        // - 返回：无返回值，普通树状视图和友好视图共用这一表示层。
        void drawProcessNameCell(
            QPainter* painter,
            QStyleOptionViewItem itemOption,
            const QModelIndex& index,
            const bool drawEfficiencyLeaf) const
        {
            if (painter == nullptr || !index.isValid())
            {
                return;
            }

            QStyleOptionViewItem backgroundOption(itemOption);
            initStyleOption(&backgroundOption, index);
            backgroundOption.state = itemOption.state;
            backgroundOption.text.clear();
            backgroundOption.icon = QIcon();
            const QWidget* viewWidget = itemOption.widget;
            QStyle* viewStyle = viewWidget != nullptr ? viewWidget->style() : QApplication::style();
            if (viewStyle != nullptr)
            {
                viewStyle->drawControl(QStyle::CE_ItemViewItem, &backgroundOption, painter, viewWidget);
            }

            bool depthOk = false;
            const int depth = index.data(ProcessTreeDepthRole).toInt(&depthOk);
            const int safeDepth = depthOk ? std::max(0, depth) : 0;
            const int rowKind = index.data(ProcessRowKindRole).toInt();
            const bool expandable = index.data(ProcessExpandableRole).toBool();
            const bool expanded = index.data(ProcessExpandedRole).toBool();

            QRect contentRect = itemOption.rect.adjusted(6, 0, -6, 0);
            if (drawEfficiencyLeaf)
            {
                contentRect.adjust(0, 0, -22, 0);
            }

            const int levelWidth = 18;
            const int iconSize = std::min(18, std::max(12, itemOption.rect.height() - 6));
            const int iconTextGap = 6;
            const int treeAreaWidth = safeDepth * levelWidth;
            const QColor lineColor = KswordTheme::WithAlpha(KswordTheme::BorderStrongColor(), 165);

            painter->save();
            painter->setRenderHint(QPainter::Antialiasing, true);
            QPen treePen(lineColor, 1.0, Qt::DotLine, Qt::RoundCap);
            painter->setPen(treePen);

            const int centerY = contentRect.center().y();
            for (int level = 0; level < safeDepth; ++level)
            {
                const int x = contentRect.left() + level * levelWidth + levelWidth / 2;
                painter->drawLine(
                    QPoint(x, itemOption.rect.top() + 4),
                    QPoint(x, itemOption.rect.bottom() - 4));
                if (level + 1 == safeDepth)
                {
                    painter->drawLine(
                        QPoint(x, centerY),
                        QPoint(contentRect.left() + treeAreaWidth - 3, centerY));
                }
            }

            int cursorX = contentRect.left() + treeAreaWidth;
            if (expandable)
            {
                const QRect markerRect(
                    cursorX,
                    centerY - 7,
                    14,
                    14);
                painter->setPen(QPen(KswordTheme::PrimaryBlueColor, 1.2));
                painter->setBrush(Qt::NoBrush);
                const QPointF p1 = expanded
                    ? QPointF(markerRect.left() + 3.5, markerRect.top() + 5.0)
                    : QPointF(markerRect.left() + 5.0, markerRect.top() + 3.5);
                const QPointF p2 = expanded
                    ? QPointF(markerRect.center().x(), markerRect.bottom() - 4.0)
                    : QPointF(markerRect.right() - 4.0, markerRect.center().y());
                const QPointF p3 = expanded
                    ? QPointF(markerRect.right() - 3.5, markerRect.top() + 5.0)
                    : QPointF(markerRect.left() + 5.0, markerRect.bottom() - 3.5);
                QPainterPath markerPath;
                markerPath.moveTo(p1);
                markerPath.lineTo(p2);
                markerPath.lineTo(p3);
                painter->drawPath(markerPath);
                cursorX += markerRect.width() + 2;
            }

            const QIcon iconValue = qvariant_cast<QIcon>(index.data(Qt::DecorationRole));
            if (!iconValue.isNull())
            {
                const QRect iconRect(
                    cursorX,
                    centerY - iconSize / 2,
                    iconSize,
                    iconSize);
                iconValue.paint(painter, iconRect, Qt::AlignCenter, QIcon::Normal);
                cursorX += iconSize + iconTextGap;
            }
            else if (rowKind != 1)
            {
                cursorX += iconTextGap;
            }

            // Process names and cell values are data, not UI labels. Never
            // translate them through a global source-string table.
            const QString textValue = index.data(Qt::DisplayRole).toString();
            QRect textRect(
                cursorX,
                contentRect.top(),
                std::max(0, contentRect.right() - cursorX + 1),
                contentRect.height());
            QFont textFont = itemOption.font;
            if (index.data(Qt::FontRole).isValid())
            {
                textFont = qvariant_cast<QFont>(index.data(Qt::FontRole));
            }
            painter->setFont(textFont);
            const QVariant foregroundData = index.data(Qt::ForegroundRole);
            if (foregroundData.canConvert<QBrush>())
            {
                painter->setPen(qvariant_cast<QBrush>(foregroundData).color());
            }
            else
            {
                painter->setPen(itemOption.palette.color(QPalette::Text));
            }
            painter->drawText(
                textRect,
                Qt::AlignLeft | Qt::AlignVCenter,
                itemOption.fontMetrics.elidedText(textValue, Qt::ElideRight, textRect.width()));
            painter->restore();
        }

        // sameModelRow：
        // - 输入：两个持久模型索引；
        // - 处理：只比较 model/parent/row，不比较列；
        // - 返回：true 表示二者指向同一逻辑行。
        static bool sameModelRow(
            const QPersistentModelIndex& leftIndex,
            const QPersistentModelIndex& rightIndex)
        {
            if (!leftIndex.isValid() || !rightIndex.isValid())
            {
                return !leftIndex.isValid() && !rightIndex.isValid();
            }
            return leftIndex.model() == rightIndex.model() &&
                leftIndex.parent() == rightIndex.parent() &&
                leftIndex.row() == rightIndex.row();
        }

        // updateHoveredRowIndex：
        // - 输入：鼠标命中的任意列索引，空索引表示鼠标离开；
        // - 处理：归一到第 0 列后保存，确保整行所有列都能绘制边框；
        // - 返回：无返回值。
        void updateHoveredRowIndex(const QModelIndex& sourceIndex)
        {
            QPersistentModelIndex nextRowIndex;
            if (sourceIndex.isValid())
            {
                nextRowIndex = QPersistentModelIndex(sourceIndex.sibling(sourceIndex.row(), 0));
            }

            if (sameModelRow(m_hoveredRowIndex, nextRowIndex))
            {
                return;
            }
            m_hoveredRowIndex = nextRowIndex;

            // 行边框横跨多个列，简单重绘整个 viewport 可避免列宽/列顺序变化时残留边线。
            if (m_tableView != nullptr && m_tableView->viewport() != nullptr)
            {
                m_tableView->viewport()->update();
            }
        }

        // isHoveredRow：
        // - 输入：当前正在绘制的模型索引；
        // - 处理：与记录的悬停行按 model/parent/row 比较；
        // - 返回：true 表示当前单元格属于悬停行。
        bool isHoveredRow(const QModelIndex& index) const
        {
            if (!index.isValid() || !m_hoveredRowIndex.isValid())
            {
                return false;
            }
            return index.model() == m_hoveredRowIndex.model() &&
                index.parent() == m_hoveredRowIndex.parent() &&
                index.row() == m_hoveredRowIndex.row();
        }

        // drawRowInteractionBorder：
        // - 输入：当前单元格绘图上下文、样式选项、索引和是否选中；
        // - 处理：每个可见单元格绘制上下边线，首/末可见列补左右边线；
        // - 返回：无返回值。
        void drawRowInteractionBorder(
            QPainter* painter,
            const QStyleOptionViewItem& option,
            const QModelIndex& index,
            const bool rowSelected) const
        {
            if (painter == nullptr || m_tableView == nullptr || !index.isValid())
            {
                return;
            }

            QHeaderView* headerView = m_tableView->horizontalHeader();
            if (headerView == nullptr)
            {
                return;
            }

            int firstVisibleVisualIndex = std::numeric_limits<int>::max();
            int lastVisibleVisualIndex = std::numeric_limits<int>::min();
            const int columnCount = index.model() != nullptr
                ? index.model()->columnCount(index.parent())
                : 0;
            for (int columnIndex = 0; columnIndex < columnCount; ++columnIndex)
            {
                if (m_tableView->isColumnHidden(columnIndex))
                {
                    continue;
                }
                const int visualIndex = headerView->visualIndex(columnIndex);
                if (visualIndex < 0)
                {
                    continue;
                }
                firstVisibleVisualIndex = std::min(firstVisibleVisualIndex, visualIndex);
                lastVisibleVisualIndex = std::max(lastVisibleVisualIndex, visualIndex);
            }

            const int currentVisualIndex = headerView->visualIndex(index.column());
            if (currentVisualIndex < 0 ||
                firstVisibleVisualIndex == std::numeric_limits<int>::max() ||
                lastVisibleVisualIndex == std::numeric_limits<int>::min())
            {
                return;
            }

            QColor borderColor = KswordTheme::PrimaryBlueColor;
            borderColor.setAlpha(rowSelected ? 245 : 165);
            const QRect borderRect = option.rect.adjusted(0, 1, -1, -2);
            if (!borderRect.isValid())
            {
                return;
            }

            painter->save();
            painter->setRenderHint(QPainter::Antialiasing, false);
            painter->setBrush(Qt::NoBrush);
            painter->setPen(QPen(borderColor, rowSelected ? 3.0 : 1.4));
            painter->drawLine(borderRect.topLeft(), borderRect.topRight());
            painter->drawLine(borderRect.bottomLeft(), borderRect.bottomRight());
            if (currentVisualIndex == firstVisibleVisualIndex)
            {
                painter->drawLine(borderRect.topLeft(), borderRect.bottomLeft());
            }
            if (currentVisualIndex == lastVisibleVisualIndex)
            {
                painter->drawLine(borderRect.topRight(), borderRect.bottomRight());
            }
            painter->restore();
        }

        QPointer<QTableView> m_tableView;         // m_tableView：被代理的进程表，不拥有。
        int m_cpuCoreColumn = -1;                 // m_cpuCoreColumn：唯一允许解析逐核心共享快照的逻辑列。
        QPersistentModelIndex m_hoveredRowIndex; // m_hoveredRowIndex：当前鼠标悬停行的第 0 列索引。
    };

    // 当前 steady_clock 时间转 100ns（与 ks::process 差值计算规则保持一致）。
    std::uint64_t steadyNow100ns()
    {
        const auto nowDuration = std::chrono::steady_clock::now().time_since_epoch();
        const auto nowNanoseconds = std::chrono::duration_cast<std::chrono::nanoseconds>(nowDuration).count();
        return static_cast<std::uint64_t>(nowNanoseconds / 100);
    }

    // 从策略下拉索引映射到 ks::process 策略枚举。
    ks::process::ProcessEnumStrategy toStrategy(const int strategyIndex)
    {
        switch (strategyIndex)
        {
        case 0:
            return ks::process::ProcessEnumStrategy::SnapshotProcess32;
        case 1:
            return ks::process::ProcessEnumStrategy::NtQuerySystemInfo;
        default:
            return ks::process::ProcessEnumStrategy::NtQuerySystemInfo;
        }
    }

    // 策略枚举转可读文本：用于刷新状态标签与详细日志输出。
    const char* strategyToText(const ks::process::ProcessEnumStrategy strategy)
    {
        switch (strategy)
        {
        case ks::process::ProcessEnumStrategy::SnapshotProcess32:
            return "Toolhelp Snapshot + Process32First/Next";
        case ks::process::ProcessEnumStrategy::NtQuerySystemInfo:
            return "NtQuerySystemInformation";
        case ks::process::ProcessEnumStrategy::Auto:
            return "Auto (NtQuery 优先, 失败回退 Toolhelp)";
        default:
            return "Unknown";
        }
    }

    // processDockIoMessageText：
    // - 输入：ArkDriverClient 返回给 ProcessDock 的原始 message 文本；
    // - 处理：将 DeviceIoControl/unsupported/DynData/buffer 等底层诊断转成用户可读提示；
    // - 返回：用于进程页状态串的中文说明，避免把 IOCTL 调试日志直接拼进 UI。
    QString processDockIoMessageText(const QString& rawMessageText)
    {
        const QString trimmedText = rawMessageText.trimmed();
        if (trimmedText.isEmpty())
        {
            return QStringLiteral("驱动未返回额外说明。");
        }

        const QString lowerText = trimmedText.toLower();
        if (lowerText.contains(QStringLiteral("deviceiocontrol")))
        {
            return QStringLiteral("驱动 IOCTL 调用失败或当前驱动版本不匹配。");
        }
        if (lowerText.contains(QStringLiteral("unsupported")) ||
            lowerText.contains(QStringLiteral("not supported")) ||
            lowerText.contains(QStringLiteral("status=0xc00000bb")))
        {
            return QStringLiteral("当前驱动暂不支持该进程 DynData 查询入口。");
        }
        if (lowerText.contains(QStringLiteral("dyndata")) ||
            lowerText.contains(QStringLiteral("capability")))
        {
            return QStringLiteral("DynData 动态偏移能力未满足，请先刷新或应用 PDB profile。");
        }
        if (lowerText.contains(QStringLiteral("buffer")) &&
            (lowerText.contains(QStringLiteral("small")) || lowerText.contains(QStringLiteral("trunc"))))
        {
            return QStringLiteral("驱动返回缓冲区不足，结果可能被截断。");
        }
        return trimmedText;
    }

    // processDockIoMessageStdString：
    // - 输入：ArkDriverClient 返回的 std::string 原始消息；
    // - 处理：复用 ProcessDock 的友好化文本转换，并转回 UTF-8 std::string；
    // - 返回：可继续交给旧 detailTextOut 管线的可读说明。
    std::string processDockIoMessageStdString(const std::string& rawMessageText)
    {
        return processDockIoMessageText(QString::fromStdString(rawMessageText)).toStdString();
    }

    // isProcessR0ExtensionVisible 作用：
    // - 判断一行是否真正携带 R0 扩展字段；
    // - 全部 Unavailable 时 UI 会自动隐藏内核专属列，避免误导用户以为 R3 字段异常。
    bool isProcessR0ExtensionVisible(const ks::process::ProcessRecord& processRecord)
    {
        if (processRecord.r0Status != KSWORD_ARK_PROCESS_R0_STATUS_UNAVAILABLE)
        {
            return true;
        }

        return (processRecord.r0FieldFlags &
            (KSWORD_ARK_PROCESS_FIELD_PROTECTION_PRESENT |
                KSWORD_ARK_PROCESS_FIELD_OBJECT_TABLE_AVAILABLE |
                KSWORD_ARK_PROCESS_FIELD_OBJECT_TABLE_VALUE_PRESENT |
                KSWORD_ARK_PROCESS_FIELD_SECTION_OBJECT_AVAILABLE |
                KSWORD_ARK_PROCESS_FIELD_SECTION_OBJECT_VALUE_PRESENT)) != 0U;
    }

    // terminateProcessByR0Driver 作用：
    // - 通过 ArkDriverClient 发送“结束进程”IOCTL；
    // - Dock 不再直接打开 KswordARK 设备或调用 DeviceIoControl。
    bool terminateProcessByR0Driver(
        const std::uint32_t targetPid,
        const std::uint64_t expectedCreationTime100ns,
        std::string* const detailTextOut)
    {
        if (detailTextOut != nullptr)
        {
            detailTextOut->clear();
        }

        if (targetPid == 0U || targetPid <= 4U)
        {
            if (detailTextOut != nullptr)
            {
                *detailTextOut = "invalid target pid";
            }
            return false;
        }

        const ksword::ark::DriverClient driverClient;
        const ksword::ark::IoResult result = driverClient.terminateProcess(
            targetPid,
            static_cast<long>(0xC0000005u),
            expectedCreationTime100ns);
        if (detailTextOut != nullptr)
        {
            *detailTextOut = processDockIoMessageStdString(result.message);
        }
        return result.ok;
    }

    // suspendProcessByR0Driver 作用：
    // - 通过 ArkDriverClient 发送“挂起进程”IOCTL；
    // - 保持旧 detailText 输出格式，降低 UI 行为变化。
    bool suspendProcessByR0Driver(const std::uint32_t targetPid, std::string* const detailTextOut)
    {
        if (detailTextOut != nullptr)
        {
            detailTextOut->clear();
        }

        if (targetPid == 0U || targetPid <= 4U)
        {
            if (detailTextOut != nullptr)
            {
                *detailTextOut = "invalid target pid";
            }
            return false;
        }

        const ksword::ark::DriverClient driverClient;
        const ksword::ark::IoResult result = driverClient.suspendProcess(targetPid);
        if (detailTextOut != nullptr)
        {
            *detailTextOut = processDockIoMessageStdString(result.message);
        }
        return result.ok;
    }

    // resumeProcessByR0Driver 作用：
    // - 通过 ArkDriverClient 发送“恢复进程”IOCTL；
    // - 与 suspendProcessByR0Driver 逐行对称，包括 PID 下界与 detailText 格式。
    bool resumeProcessByR0Driver(const std::uint32_t targetPid, std::string* const detailTextOut)
    {
        if (detailTextOut != nullptr)
        {
            detailTextOut->clear();
        }

        if (targetPid == 0U || targetPid <= 4U)
        {
            if (detailTextOut != nullptr)
            {
                *detailTextOut = "invalid target pid";
            }
            return false;
        }

        const ksword::ark::DriverClient driverClient;
        const ksword::ark::IoResult result = driverClient.resumeProcess(targetPid);
        if (detailTextOut != nullptr)
        {
            *detailTextOut = processDockIoMessageStdString(result.message);
        }
        return result.ok;
    }

    // setPplProtectionLevelByR0Driver 作用：
    // - 通过 ArkDriverClient 发送“设置 PPL 保护层级”IOCTL；
    // - protectionLevel 与 ProcessProtectionInformation 的单字节层级编码保持一致。
    bool setPplProtectionLevelByR0Driver(
        const std::uint32_t targetPid,
        const std::uint8_t protectionLevel,
        std::string* const detailTextOut)
    {
        if (detailTextOut != nullptr)
        {
            detailTextOut->clear();
        }

        if (targetPid == 0U || targetPid <= 4U)
        {
            if (detailTextOut != nullptr)
            {
                *detailTextOut = "invalid target pid";
            }
            return false;
        }

        const ksword::ark::DriverClient driverClient;
        const ksword::ark::IoResult result = driverClient.setProcessProtection(targetPid, protectionLevel);
        if (detailTextOut != nullptr)
        {
            *detailTextOut = processDockIoMessageStdString(result.message);
        }
        return result.ok;
    }

    bool shouldFallbackProcessIntegrityToR3(
        const ksword::ark::IoResult& io,
        const bool unsupported)
    {
        // 输入：ArkDriverClient 的通信结果和 unsupported 标记。
        // 处理：只把“驱动未装载/旧驱动无此 IOCTL”归类为 R3 fallback 条件。
        // 返回：true 表示可以尝试 R3；R0 已通信但语义失败时返回 false，避免掩盖内核 API 失败原因。
        if (io.ok)
        {
            return false;
        }
        if (unsupported)
        {
            return true;
        }

        return io.win32Error == ERROR_FILE_NOT_FOUND ||
            io.win32Error == ERROR_PATH_NOT_FOUND ||
            io.win32Error == ERROR_SERVICE_DOES_NOT_EXIST ||
            io.win32Error == ERROR_INVALID_FUNCTION ||
            io.win32Error == ERROR_NOT_SUPPORTED ||
            io.win32Error == ERROR_INVALID_PARAMETER;
    }

    bool setProcessIntegrityLevelByR0ThenR3(
        const DWORD pid,
        const DWORD integrityRid,
        std::string* const detailText)
    {
        // 输入：目标 PID 和 Mandatory Label RID。
        // 处理：先调用 R0 IOCTL；只有驱动不可用/旧驱动缺入口时才回退 R3 SetTokenInformation。
        // 返回：true 表示 R0 或 fallback R3 成功；false 时 detailText 保留 R0 语义失败或 R3 失败诊断。
        const ksword::ark::DriverClient driverClient;
        const ksword::ark::ProcessIntegrityResult r0Result =
            driverClient.setProcessIntegrity(static_cast<std::uint32_t>(pid), integrityRid);
        const bool r0Applied = r0Result.io.ok &&
            r0Result.status == KSWORD_ARK_PROCESS_INTEGRITY_STATUS_APPLIED &&
            r0Result.lastStatus >= 0;
        if (r0Applied)
        {
            if (detailText != nullptr)
            {
                std::ostringstream stream;
                stream << "R0 ok: "
                    << processDockIoMessageStdString(r0Result.io.message);
                *detailText = stream.str();
            }
            return true;
        }

        if (shouldFallbackProcessIntegrityToR3(r0Result.io, r0Result.unsupported))
        {
            std::string r3DetailText;
            const bool r3Ok = setProcessIntegrityLevelByPid(pid, integrityRid, &r3DetailText);
            if (detailText != nullptr)
            {
                std::ostringstream stream;
                stream << "R0 unavailable/unsupported: "
                    << processDockIoMessageStdString(r0Result.io.message)
                    << " | R3 "
                    << (r3Ok ? "ok: " : "failed: ")
                    << (r3DetailText.empty() ? "no detail" : r3DetailText);
                *detailText = stream.str();
            }
            return r3Ok;
        }

        if (detailText != nullptr)
        {
            std::ostringstream stream;
            stream << "R0 failed: "
                << processDockIoMessageStdString(r0Result.io.message)
                << ", status=" << r0Result.status
                << ", nt=0x" << std::hex << static_cast<unsigned long>(r0Result.lastStatus)
                << ", win32=" << std::dec << r0Result.io.win32Error;
            *detailText = stream.str();
        }
        return false;
    }

    // activeProcessLinksDynDataDiagnostic 前置声明：
    // - 输入：已构造好的 DriverClient；
    // - 处理：在文件后半段定义的只读 DynData 诊断 helper；
    // - 返回：追加到隐藏动作失败详情中的诊断字符串。
    std::string activeProcessLinksDynDataDiagnostic(const ksword::ark::DriverClient& driverClient);

    bool setProcessVisibilityByR0Driver(
        const std::uint32_t targetPid,
        const unsigned long action,
        const unsigned long flags,
        std::string* const detailTextOut)
    {
        // 作用：调用 ArkDriverClient 执行 R0 进程可见性动作。
        // 处理：隐藏动作通过 flags 明确选择只改 PID、只断链或旧版双操作。
        // 返回：true 表示驱动接受并更新；false 表示 IOCTL 或 R0 状态失败。
        if (detailTextOut != nullptr)
        {
            detailTextOut->clear();
        }

        if (action == KSWORD_ARK_PROCESS_VISIBILITY_ACTION_HIDE &&
            (targetPid == 0U || targetPid <= 4U))
        {
            if (detailTextOut != nullptr)
            {
                *detailTextOut = "invalid target pid";
            }
            return false;
        }

        const ksword::ark::DriverClient driverClient;
        const ksword::ark::ProcessVisibilityResult result =
            driverClient.setProcessVisibility(targetPid, action, flags);
        const bool actionSucceeded = result.io.ok &&
            result.lastStatus >= 0 &&
            (result.status == KSWORD_ARK_PROCESS_VISIBILITY_STATUS_HIDDEN ||
                result.status == KSWORD_ARK_PROCESS_VISIBILITY_STATUS_VISIBLE ||
                result.status == KSWORD_ARK_PROCESS_VISIBILITY_STATUS_CLEARED);
        if (detailTextOut != nullptr)
        {
            *detailTextOut = processDockIoMessageStdString(result.io.message);
            if (!actionSucceeded)
            {
                if (!detailTextOut->empty())
                {
                    *detailTextOut += " | ";
                }
                *detailTextOut += activeProcessLinksDynDataDiagnostic(driverClient);
            }
        }
        return actionSucceeded;
    }

    bool setProcessSpecialFlagsByR0Driver(
        const std::uint32_t targetPid,
        const unsigned long action,
        const std::uint64_t expectedCreationTime100ns,
        std::string* const detailTextOut)
    {
        // 作用：封装 BreakOnTermination/APC 插入控制 IOCTL。
        // 返回：true 表示 R0 完成动作；false 表示 IOCTL 或 R0 状态失败。
        if (detailTextOut != nullptr)
        {
            detailTextOut->clear();
        }
        if (targetPid == 0U || targetPid <= 4U)
        {
            if (detailTextOut != nullptr)
            {
                *detailTextOut = "invalid target pid";
            }
            return false;
        }

        const ksword::ark::DriverClient driverClient;
        const ksword::ark::ProcessSpecialFlagsResult result =
            driverClient.setProcessSpecialFlags(
                targetPid,
                action,
                0UL,
                expectedCreationTime100ns);
        if (detailTextOut != nullptr)
        {
            *detailTextOut = processDockIoMessageStdString(result.io.message);
        }
        return result.io.ok &&
            result.lastStatus >= 0 &&
            result.status == KSWORD_ARK_PROCESS_SPECIAL_STATUS_APPLIED;
    }

    bool dkomProcessByR0Driver(
        const std::uint32_t targetPid,
        const unsigned long action,
        std::string* const detailTextOut)
    {
        // 作用：封装 PspCidTable DKOM 删除 IOCTL。
        // 返回：true 表示 R0 至少删除一个 CID entry。
        if (detailTextOut != nullptr)
        {
            detailTextOut->clear();
        }
        if (targetPid == 0U || targetPid <= 4U)
        {
            if (detailTextOut != nullptr)
            {
                *detailTextOut = "invalid target pid";
            }
            return false;
        }

        const ksword::ark::DriverClient driverClient;
        const ksword::ark::ProcessDkomResult result =
            driverClient.dkomProcess(targetPid, action);
        if (detailTextOut != nullptr)
        {
            *detailTextOut = processDockIoMessageStdString(result.io.message);
        }
        return result.io.ok &&
            result.lastStatus >= 0 &&
            result.status == KSWORD_ARK_PROCESS_DKOM_STATUS_REMOVED &&
            result.removedEntries > 0U;
    }

    // KernelProcessSnapshotEntry 作用：
    // - 承载 R0 枚举返回的一条进程快照；
    // - 仅保留 UI 对比所需字段（PID/父 PID/标志/短进程名）。
    using KernelProcessSnapshotEntry = ksword::ark::ProcessEntry;

    // 内核专属记录使用固定创建时间种子，避免与 R3 常规 identity 发生冲突。
    constexpr std::uint64_t KernelOnlyCreationTimeSeed = 0xFFFFFFFF00000000ULL;

    // r0ActionExpectedCreationTime：真实创建时间交给驱动校验，旧驱动的合成占位值不参与对象身份判断。
    std::uint64_t r0ActionExpectedCreationTime(const ks::process::ProcessRecord& processRecord)
    {
        return processRecord.creationTime100ns >= KernelOnlyCreationTimeSeed
            ? 0ULL
            : processRecord.creationTime100ns;
    }

    QString processFieldSourceText(const std::uint32_t sourceValue)
    {
        // sourceValue 用途：共享协议中的字段来源枚举。
        // 返回值：面向 UI 的稳定可读文本。
        switch (sourceValue)
        {
        case KSWORD_ARK_PROCESS_FIELD_SOURCE_PUBLIC_API:
            return QStringLiteral("Public API");
        case KSWORD_ARK_PROCESS_FIELD_SOURCE_SYSTEM_INFORMER_DYNDATA:
            return QStringLiteral("System Informer DynData");
        case KSWORD_ARK_PROCESS_FIELD_SOURCE_RUNTIME_PATTERN:
            return QStringLiteral("Runtime pattern");
        case KSWORD_ARK_PROCESS_FIELD_SOURCE_PDB_PROFILE:
            return QStringLiteral("PDB profile");
        default:
            return QStringLiteral("Unavailable");
        }
    }

    // dynDataFieldSourceText 作用：
    // - 输入：QUERY_DYN_FIELDS 返回的 KSW_DYN_FIELD_SOURCE_* 来源值；
    // - 处理：转换为动作失败详情中可读的来源文本；
    // - 返回：PDB profile、System Informer、runtime pattern 或 Unavailable。
    QString dynDataFieldSourceText(const std::uint32_t sourceValue)
    {
        switch (sourceValue)
        {
        case KSW_DYN_FIELD_SOURCE_SYSTEM_INFORMER:
            return QStringLiteral("System Informer");
        case KSW_DYN_FIELD_SOURCE_RUNTIME_PATTERN:
            return QStringLiteral("Runtime pattern");
        case KSW_DYN_FIELD_SOURCE_KSWORD_EXTRA_TABLE:
            return QStringLiteral("Ksword extra table");
        case KSW_DYN_FIELD_SOURCE_PDB_PROFILE:
            return QStringLiteral("PDB profile");
        default:
            return QStringLiteral("Unavailable");
        }
    }

    // dynDataOffsetPresent 作用：
    // - 输入：DynData 字段 flags 与 offset；
    // - 处理：同时检查 PRESENT bit 和不可用哨兵；
    // - 返回：true 表示该字段当前对 R0 可用。
    bool dynDataOffsetPresent(const std::uint32_t flags, const std::uint32_t offset)
    {
        return (flags & KSW_DYN_FIELD_FLAG_PRESENT) != 0U &&
            offset != 0xFFFFFFFFU &&
            offset != 0x0000FFFFU;
    }

    // dynDataOffsetText 作用：
    // - 输入：DynData 字段 offset；
    // - 处理：不可用哨兵显示 <不可用>，可用值同时展示 hex/decimal；
    // - 返回：动作详情中的偏移文本。
    QString dynDataOffsetText(const std::uint32_t offset)
    {
        if (offset == 0xFFFFFFFFU || offset == 0x0000FFFFU)
        {
            return QStringLiteral("<不可用>");
        }
        return QStringLiteral("0x%1 (%2)")
            .arg(offset, 8, 16, QChar('0'))
            .arg(offset)
            .toUpper();
    }

    // dynDataStatusFlagText 作用：
    // - 输入：QUERY_DYN_STATUS 返回的 KSW_DYN_STATUS_FLAG_* 位图；
    // - 处理：只列出对偏移应用链路有解释价值的 active/profile 标志；
    // - 返回：动作失败详情中可读的状态标志文本。
    QString dynDataStatusFlagText(const std::uint32_t statusFlags)
    {
        QStringList parts;
        if ((statusFlags & KSW_DYN_STATUS_FLAG_INITIALIZED) != 0U)
        {
            parts << QStringLiteral("Initialized");
        }
        if ((statusFlags & KSW_DYN_STATUS_FLAG_NTOS_ACTIVE) != 0U)
        {
            parts << QStringLiteral("NtosActive");
        }
        if ((statusFlags & KSW_DYN_STATUS_FLAG_PDB_PROFILE_ACTIVE) != 0U)
        {
            parts << QStringLiteral("PdbProfileActive");
        }
        if ((statusFlags & KSW_DYN_STATUS_FLAG_CALLBACK_PROFILE_ACTIVE) != 0U)
        {
            parts << QStringLiteral("CallbackProfileActive");
        }
        return parts.isEmpty() ? QStringLiteral("None") : parts.join(QStringLiteral("|"));
    }

    // activeProcessLinksDynDataDiagnostic 作用：
    // - 输入：已打开的 DriverClient；
    // - 处理：只读查询 R0 DynData status 和字段表，定位 _EPROCESS.ActiveProcessLinks 是否已应用；
    // - 返回：一行诊断文本，供 R0 可见性动作失败时追加到 detailText。
    std::string activeProcessLinksDynDataDiagnostic(const ksword::ark::DriverClient& driverClient)
    {
        QStringList diagnosticParts;

        const ksword::ark::DynDataStatusResult statusResult = driverClient.queryDynDataStatus();
        if (statusResult.io.ok)
        {
            const QString statusFlagsText = QStringLiteral("0x%1")
                .arg(statusResult.statusFlags, 8, 16, QChar('0'))
                .toUpper();
            const QString capabilityText = QStringLiteral("0x%1")
                .arg(static_cast<qulonglong>(statusResult.capabilityMask), 16, 16, QChar('0'))
                .toUpper();
            const QString lastStatusText = QStringLiteral("0x%1")
                .arg(static_cast<std::uint32_t>(statusResult.lastStatus), 8, 16, QChar('0'))
                .toUpper();
            diagnosticParts << QStringLiteral(
                "DynDataStatus: flags=%1(%2), caps=%3, fields=%4, lastStatus=%5")
                .arg(statusFlagsText)
                .arg(dynDataStatusFlagText(statusResult.statusFlags))
                .arg(capabilityText)
                .arg(statusResult.fieldCount)
                .arg(lastStatusText);
            if ((statusResult.statusFlags & KSW_DYN_STATUS_FLAG_NTOS_ACTIVE) != 0U &&
                (statusResult.statusFlags & KSW_DYN_STATUS_FLAG_PDB_PROFILE_ACTIVE) == 0U)
            {
                diagnosticParts << QStringLiteral("Hint: ntoskrnl DynData is active but PDB profile is not active; refresh Kernel/DynData to apply the v3 profile pack.");
            }
        }
        else
        {
            diagnosticParts << QStringLiteral("DynDataStatus unavailable: %1")
                .arg(processDockIoMessageText(QString::fromStdString(statusResult.io.message)));
        }

        const ksword::ark::DynDataFieldsResult fieldsResult = driverClient.queryDynDataFields();
        if (!fieldsResult.io.ok)
        {
            diagnosticParts << QStringLiteral("DynData ActiveProcessLinks unavailable: %1")
                .arg(processDockIoMessageText(QString::fromStdString(fieldsResult.io.message)));
            return diagnosticParts.join(QStringLiteral(" | ")).toStdString();
        }

        for (const ksword::ark::DynDataFieldEntry& entry : fieldsResult.entries)
        {
            if (entry.fieldId != KSW_DYN_FIELD_ID_EP_ACTIVE_PROCESS_LINKS)
            {
                continue;
            }

            const bool present = dynDataOffsetPresent(entry.flags, entry.offset);
            const QString flagsText = QStringLiteral("0x%1")
                .arg(entry.flags, 8, 16, QChar('0'))
                .toUpper();
            const QString capabilityText = QStringLiteral("0x%1")
                .arg(static_cast<qulonglong>(entry.capabilityMask), 16, 16, QChar('0'))
                .toUpper();
            const QString diagnosticText = QStringLiteral(
                "DynData ActiveProcessLinks: present=%1, offset=%2, source=%3, flags=%4, capability=%5")
                .arg(present ? QStringLiteral("true") : QStringLiteral("false"))
                .arg(dynDataOffsetText(entry.offset))
                .arg(dynDataFieldSourceText(entry.source))
                .arg(flagsText)
                .arg(capabilityText);
            diagnosticParts << diagnosticText;
            return diagnosticParts.join(QStringLiteral(" | ")).toStdString();
        }

        diagnosticParts << QStringLiteral("DynData ActiveProcessLinks unavailable: field not returned by R0.");
        return diagnosticParts.join(QStringLiteral(" | ")).toStdString();
    }

    QString processR0StatusText(const std::uint32_t statusValue)
    {
        // statusValue 用途：R0 每行扩展信息的整体完成状态。
        // 返回值：短文本，直接用于表格列与详情页。
        switch (statusValue)
        {
        case KSWORD_ARK_PROCESS_R0_STATUS_OK:
            return QStringLiteral("OK");
        case KSWORD_ARK_PROCESS_R0_STATUS_PARTIAL:
            return QStringLiteral("Partial");
        case KSWORD_ARK_PROCESS_R0_STATUS_DYNDATA_MISSING:
            return QStringLiteral("DynData missing");
        case KSWORD_ARK_PROCESS_R0_STATUS_READ_FAILED:
            return QStringLiteral("Read failed");
        default:
            return QStringLiteral("Unavailable");
        }
    }

    QString byteHexText(const std::uint8_t byteValue)
    {
        // byteValue 用途：保护/签名等级原始单字节值。
        // 返回值：0xNN 格式，便于和内核原始字段对照。
        return QStringLiteral("0x%1")
            .arg(static_cast<unsigned int>(byteValue), 2, 16, QChar('0'))
            .toUpper();
    }

    QString processProtectionText(const std::uint8_t protection)
    {
        // PS_PROTECTION 的 Type/Audit/Signer 由共享协议定义，原始字节已在保护状态列显示。
        const unsigned int type = protection & 0x07U;
        if (type == KSWORD_PS_PROTECTED_TYPE_NONE)
        {
            return QStringLiteral("-");
        }
        QString signerName = QStringLiteral("Unknown");
        if (type == KSWORD_PS_PROTECTED_TYPE_LIGHT || type == KSWORD_PS_PROTECTED_TYPE_FULL)
        {
            switch (protection >> 4U)
            {
            case KSWORD_PS_PROTECTED_SIGNER_AUTHENTICODE_VALUE: signerName = QStringLiteral("Authenticode"); break;
            case KSWORD_PS_PROTECTED_SIGNER_CODEGEN_VALUE: signerName = QStringLiteral("CodeGen"); break;
            case KSWORD_PS_PROTECTED_SIGNER_ANTIMALWARE_VALUE: signerName = QStringLiteral("Antimalware"); break;
            case KSWORD_PS_PROTECTED_SIGNER_LSA_VALUE: signerName = QStringLiteral("Lsa"); break;
            case KSWORD_PS_PROTECTED_SIGNER_WINDOWS_VALUE: signerName = QStringLiteral("Windows"); break;
            case KSWORD_PS_PROTECTED_SIGNER_WINTCB_VALUE: signerName = QStringLiteral("WinTCB"); break;
            case KSWORD_PS_PROTECTED_SIGNER_WINSYSTEM_VALUE: signerName = QStringLiteral("WinSystem"); break;
            case KSWORD_PS_PROTECTED_SIGNER_APP_VALUE: signerName = QStringLiteral("App"); break;
            default: break;
            }
        }
        return signerName;
    }

    bool resolvePplSignatureLevelsForUi(
        const std::uint8_t protectionLevel,
        std::uint8_t* const signatureLevelOut,
        std::uint8_t* const sectionSignatureLevelOut)
    {
        // protectionLevel 用途：菜单传入的 PS_PROTECTION 原始字节。
        // 返回值：true 表示 UI 能预测驱动侧同步写入的签名级别。
        if (signatureLevelOut == nullptr || sectionSignatureLevelOut == nullptr)
        {
            return false;
        }

        const std::uint8_t signerType = (protectionLevel == 0U)
            ? static_cast<std::uint8_t>(0U)
            : static_cast<std::uint8_t>((protectionLevel & 0xF0U) >> 4U);
        switch (signerType)
        {
        case 0:
            *signatureLevelOut = 0x00U;
            *sectionSignatureLevelOut = 0x00U;
            return true;
        case 1:
            *signatureLevelOut = 0x04U;
            *sectionSignatureLevelOut = 0x04U;
            return true;
        case 2:
            *signatureLevelOut = 0x0BU;
            *sectionSignatureLevelOut = 0x06U;
            return true;
        case 3:
            *signatureLevelOut = 0x07U;
            *sectionSignatureLevelOut = 0x07U;
            return true;
        case 4:
            *signatureLevelOut = 0x0CU;
            *sectionSignatureLevelOut = 0x08U;
            return true;
        case 5:
            *signatureLevelOut = 0x0CU;
            *sectionSignatureLevelOut = 0x0CU;
            return true;
        case 6:
            *signatureLevelOut = 0x0EU;
            *sectionSignatureLevelOut = 0x0CU;
            return true;
        case 7:
            // WinSystem 与 WinTcb 共用一组签名级别，理由见驱动侧
            // KswordARKDriverResolveSignatureLevelsFromSigner。
            *signatureLevelOut = 0x0EU;
            *sectionSignatureLevelOut = 0x0CU;
            return true;
        case 8:
            *signatureLevelOut = 0x06U;
            *sectionSignatureLevelOut = 0x06U;
            return true;
        default:
            return false;
        }
    }

    QString pplMutationCapabilityText(const ks::process::ProcessRecord& processRecord)
    {
        // processRecord 用途：读取当前行的 DynData capability 与字段来源。
        // 返回值：二次确认框中的 capability/source 摘要。
        const bool capabilityPresent =
            (processRecord.r0DynDataCapabilityMask & KSW_CAP_PROCESS_PROTECTION_PATCH) != 0U;
        const bool protectionOffsetPresent =
            processRecord.r0ProtectionOffset != KSWORD_ARK_PROCESS_OFFSET_UNAVAILABLE &&
            processRecord.r0SignatureLevelOffset != KSWORD_ARK_PROCESS_OFFSET_UNAVAILABLE &&
            processRecord.r0SectionSignatureLevelOffset != KSWORD_ARK_PROCESS_OFFSET_UNAVAILABLE;
        return QStringLiteral("Capability: %1 | Offsets: %2 | Sources: Protection=%3, Signature=%4, SectionSignature=%5")
            .arg(capabilityPresent ? QStringLiteral("KSW_CAP_PROCESS_PROTECTION_PATCH present") : QStringLiteral("missing/unknown"))
            .arg(protectionOffsetPresent ? QStringLiteral("present") : QStringLiteral("missing/unknown"))
            .arg(processFieldSourceText(processRecord.r0ProtectionSource))
            .arg(processFieldSourceText(processRecord.r0SignatureLevelSource))
            .arg(processFieldSourceText(processRecord.r0SectionSignatureLevelSource));
    }

    QString processPointerText(
        const bool available,
        const std::uint64_t addressValue)
    {
        // 表格只显示实际地址；缺失字段与空指针均使用紧凑占位符。
        if (!available || addressValue == 0U)
        {
            return ProcessColumnUnavailableText;
        }
        return QStringLiteral("0x%1").arg(QString::number(addressValue, 16).toUpper());
    }

    // enumerateProcessesByR0Driver 作用：
    // - 仅在 KswordARK 控制设备已就绪时，通过 ArkDriverClient 获取内核侧进程列表；
    // - 驱动未加载的 R3 刷新不发送枚举 IOCTL，也不触发 R0 权限提示。
    // - 输出可用于“R3 列表 vs R0 列表”差异比对的数据。
    bool enumerateProcessesByR0Driver(
        std::vector<KernelProcessSnapshotEntry>* const processListOut,
        std::string* const detailTextOut,
        bool* const completeOut)
    {
        if (processListOut == nullptr)
        {
            return false;
        }
        processListOut->clear();
        if (detailTextOut != nullptr)
        {
            detailTextOut->clear();
        }
        if (completeOut != nullptr)
        {
            *completeOut = false;
        }

        const ksword::ark::DriverClient driverClient;
        ksword::ark::DriverHandle driverHandle = driverClient.openSilently();
        if (!driverHandle.isValid())
        {
            if (detailTextOut != nullptr)
            {
                *detailTextOut = "R0 driver device is not ready; kernel process comparison skipped";
            }
            return false;
        }

        const ksword::ark::ProcessEnumResult enumResult = driverClient.enumerateProcesses(
            KSWORD_ARK_ENUM_PROCESS_FLAG_SCAN_CID_TABLE,
            &driverHandle);
        if (!enumResult.io.ok)
        {
            if (detailTextOut != nullptr)
            {
                *detailTextOut = processDockIoMessageStdString(enumResult.io.message);
            }
            return false;
        }

        processListOut->reserve(enumResult.entries.size());
        for (const ksword::ark::ProcessEntry& entry : enumResult.entries)
        {
            KernelProcessSnapshotEntry processEntry{};
            processEntry.processId = entry.processId;
            processEntry.parentProcessId = entry.parentProcessId;
            processEntry.flags = entry.flags;
            processEntry.sessionId = entry.sessionId;
            processEntry.fieldFlags = entry.fieldFlags;
            processEntry.r0Status = entry.r0Status;
            processEntry.sessionSource = entry.sessionSource;
            processEntry.protection = entry.protection;
            processEntry.signatureLevel = entry.signatureLevel;
            processEntry.sectionSignatureLevel = entry.sectionSignatureLevel;
            processEntry.protectionSource = entry.protectionSource;
            processEntry.signatureLevelSource = entry.signatureLevelSource;
            processEntry.sectionSignatureLevelSource = entry.sectionSignatureLevelSource;
            processEntry.objectTableSource = entry.objectTableSource;
            processEntry.sectionObjectSource = entry.sectionObjectSource;
            processEntry.imagePathSource = entry.imagePathSource;
            processEntry.protectionOffset = entry.protectionOffset;
            processEntry.signatureLevelOffset = entry.signatureLevelOffset;
            processEntry.sectionSignatureLevelOffset = entry.sectionSignatureLevelOffset;
            processEntry.objectTableOffset = entry.objectTableOffset;
            processEntry.sectionObjectOffset = entry.sectionObjectOffset;
            processEntry.objectTableAddress = entry.objectTableAddress;
            processEntry.sectionObjectAddress = entry.sectionObjectAddress;
            processEntry.dynDataCapabilityMask = entry.dynDataCapabilityMask;
            processEntry.creationTime100ns = entry.creationTime100ns;
            processEntry.processObjectAddress = entry.processObjectAddress;
            processEntry.exitTime100ns = entry.exitTime100ns;
            processEntry.exitEvidence = entry.exitEvidence;
            processEntry.observedProcessId = entry.observedProcessId;
            processEntry.activeThreadCount = entry.activeThreadCount;
            processEntry.exitWaitStatus = entry.exitWaitStatus;
            processEntry.imageName = entry.imageName;
            processEntry.imagePath = entry.imagePath;
            processListOut->push_back(std::move(processEntry));
        }

        if (detailTextOut != nullptr)
        {
            *detailTextOut = processDockIoMessageStdString(enumResult.io.message) +
                ", complete=" + (enumResult.complete ? "true" : "false") +
                ", total=" + std::to_string(enumResult.totalCount) +
                ", returned=" + std::to_string(enumResult.returnedCount);
        }
        if (completeOut != nullptr)
        {
            *completeOut = enumResult.complete;
        }
        return true;
    }

    // mergeKernelProcessExtension 作用：
    // - 把 R0 枚举得到的 Phase-2 EPROCESS 扩展字段合并到 R3 进程记录；
    // - 基础路径/命令行仍以用户态公开 API 为主，R0 路径仅作为补充诊断字段。
    void mergeKernelProcessExtension(
        ks::process::ProcessRecord& processRecord,
        const KernelProcessSnapshotEntry& kernelProcess)
    {
        processRecord.r0Flags = kernelProcess.flags;
        processRecord.r0ProcessObjectAddress = kernelProcess.processObjectAddress;
        processRecord.r0ExitEvidence = kernelProcess.exitEvidence;
        processRecord.r0ObservedProcessId = kernelProcess.observedProcessId;
        processRecord.r0FieldFlags = kernelProcess.fieldFlags;
        processRecord.r0Status = kernelProcess.r0Status;
        processRecord.r0DynDataCapabilityMask = kernelProcess.dynDataCapabilityMask;
        processRecord.r0ImagePath = kernelProcess.imagePath;

        if ((kernelProcess.fieldFlags & KSWORD_ARK_PROCESS_FIELD_SESSION_PRESENT) != 0U)
        {
            processRecord.sessionId = kernelProcess.sessionId;
        }

        processRecord.r0Protection = kernelProcess.protection;
        processRecord.r0SignatureLevel = kernelProcess.signatureLevel;
        processRecord.r0SectionSignatureLevel = kernelProcess.sectionSignatureLevel;
        processRecord.r0SessionSource = kernelProcess.sessionSource;
        processRecord.r0ImagePathSource = kernelProcess.imagePathSource;
        processRecord.r0ProtectionSource = kernelProcess.protectionSource;
        processRecord.r0SignatureLevelSource = kernelProcess.signatureLevelSource;
        processRecord.r0SectionSignatureLevelSource = kernelProcess.sectionSignatureLevelSource;
        processRecord.r0ObjectTableSource = kernelProcess.objectTableSource;
        processRecord.r0SectionObjectSource = kernelProcess.sectionObjectSource;
        processRecord.r0ProtectionOffset = kernelProcess.protectionOffset;
        processRecord.r0SignatureLevelOffset = kernelProcess.signatureLevelOffset;
        processRecord.r0SectionSignatureLevelOffset = kernelProcess.sectionSignatureLevelOffset;
        processRecord.r0ObjectTableOffset = kernelProcess.objectTableOffset;
        processRecord.r0SectionObjectOffset = kernelProcess.sectionObjectOffset;
        processRecord.r0ObjectTableAddress = kernelProcess.objectTableAddress;
        processRecord.r0SectionObjectAddress = kernelProcess.sectionObjectAddress;
    }

    bool enrichProcessRecordWithR0ExtensionByPid(
        ks::process::ProcessRecord& processRecord,
        std::string* const detailTextOut)
    {
        // processRecord 用途：调用方当前选中或即将打开详情的 R3 进程记录。
        // 返回值：true 表示已从 R0 枚举中找到同 PID 并合并 Phase-2 扩展字段。
        std::vector<KernelProcessSnapshotEntry> kernelProcessList;
        std::string queryDetailText;
        const bool queryOk = enumerateProcessesByR0Driver(&kernelProcessList, &queryDetailText, nullptr);
        if (!queryOk)
        {
            if (detailTextOut != nullptr)
            {
                *detailTextOut = queryDetailText.empty()
                    ? std::string("query kernel process list failed")
                    : queryDetailText;
            }
            return false;
        }

        for (const KernelProcessSnapshotEntry& kernelProcess : kernelProcessList)
        {
            if (kernelProcess.processId != processRecord.pid)
            {
                continue;
            }

            mergeKernelProcessExtension(processRecord, kernelProcess);
            if (processRecord.processName.empty() && !kernelProcess.imageName.empty())
            {
                processRecord.processName = kernelProcess.imageName;
            }
            if (detailTextOut != nullptr)
            {
                *detailTextOut = queryDetailText;
            }
            return true;
        }

        if (detailTextOut != nullptr)
        {
            *detailTextOut = "target pid not returned by R0 process enumeration";
        }
        return false;
    }

    using TerminateMethodEntry = ks::process::TerminateMethodEntry;

    const auto& terminateMethodTable()
    {
        return ks::process::TerminateMethodTable();
    }

    // isProcessPresentBySnapshot 作用：
    // - 通过 Toolhelp 进程快照判断目标 PID 当前是否仍存在；
    // - 用于“结束进程组合动作”每一步后的真实存活判定。
    // 调用方式：ProcessDock::executeTerminateProcessAction 内部循环调用。
    // 参数 targetPid：目标进程 PID。
    // 参数 queryOkOut：快照查询是否成功（可空）。
    // 返回值：true=进程仍存在（或查询失败时保守视为存在）；false=进程不存在。
    bool isProcessPresentBySnapshot(const std::uint32_t targetPid, bool* const queryOkOut)
    {
        if (queryOkOut != nullptr)
        {
            *queryOkOut = false;
        }

        // snapshotHandle 用途：承接系统进程快照句柄，供后续枚举 PID。
        const HANDLE snapshotHandle = ::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snapshotHandle == INVALID_HANDLE_VALUE)
        {
            return true;
        }

        // processEntry 用途：逐条读取进程快照记录并比较 PID。
        PROCESSENTRY32W processEntry{};
        processEntry.dwSize = sizeof(processEntry);
        if (::Process32FirstW(snapshotHandle, &processEntry) == FALSE)
        {
            ::CloseHandle(snapshotHandle);
            return true;
        }

        // processPresent 用途：记录目标 PID 是否在当前快照里被命中。
        bool processPresent = false;
        do
        {
            if (processEntry.th32ProcessID == targetPid)
            {
                processPresent = true;
                break;
            }
        } while (::Process32NextW(snapshotHandle, &processEntry) != FALSE);

        ::CloseHandle(snapshotHandle);
        if (queryOkOut != nullptr)
        {
            *queryOkOut = true;
        }
        return processPresent;
    }

    // waitForProcessExitAfterSuccessfulTerminate：
    // - 结束 API 接受请求后，在目标进程句柄上等待固定 200ms；
    // - 句柄已触发时才停止组合链，超时则继续下一种结束方法；
    // - 无法打开同步句柄时保守地继续链路，避免把“无法观察”误判成已退出。
    bool waitForProcessExitAfterSuccessfulTerminate(
        const std::uint32_t targetPid,
        std::string* const detailTextOut)
    {
        constexpr DWORD kSuccessfulTerminateWaitMilliseconds = 200U;
        const HANDLE processHandle = ::OpenProcess(SYNCHRONIZE, FALSE, targetPid);
        if (processHandle == nullptr)
        {
            if (detailTextOut != nullptr)
            {
                *detailTextOut = formatProcessWin32Error(
                    "OpenProcess(SYNCHRONIZE)",
                    ::GetLastError());
            }
            return false;
        }

        const DWORD waitResult = ::WaitForSingleObject(
            processHandle,
            kSuccessfulTerminateWaitMilliseconds);
        const DWORD waitError = waitResult == WAIT_FAILED ? ::GetLastError() : ERROR_SUCCESS;
        ::CloseHandle(processHandle);
        if (waitResult == WAIT_OBJECT_0)
        {
            if (detailTextOut != nullptr)
            {
                *detailTextOut = "process handle signaled within 200ms";
            }
            return true;
        }
        if (detailTextOut != nullptr)
        {
            *detailTextOut = waitResult == WAIT_TIMEOUT
                ? "process handle remained unsignaled after 200ms"
                : formatProcessWin32Error("WaitForSingleObject", waitError);
        }
        return false;
    }

    // usageRatioToHighlightColor 作用：
    // - 按占用比例（0~1）返回主题蓝色透明高亮；
    // - 占用越高，alpha 越大，视觉上更“深”。
    QColor usageRatioToHighlightColor(double usageRatio)
    {
        usageRatio = std::clamp(usageRatio, 0.0, 1.0);
        const int alphaValue = static_cast<int>(24.0 + usageRatio * 146.0);
        QColor highlightColor = KswordTheme::PrimaryBlueColor;
        highlightColor.setAlpha(alphaValue);
        return highlightColor;
    }

    // hasDetailWindowSignificantChange 作用：
    // - 判断两轮进程记录是否存在“需要立刻同步到详情窗口”的显著变化；
    // - 通过阈值过滤掉轻微抖动，减少刷新期间 UI 卡顿。
    bool hasDetailWindowSignificantChange(
        const ks::process::ProcessRecord& oldRecord,
        const ks::process::ProcessRecord& newRecord)
    {
        if (oldRecord.pid != newRecord.pid ||
            oldRecord.creationTime100ns != newRecord.creationTime100ns)
        {
            return true;
        }

        if (std::fabs(oldRecord.cpuPercent - newRecord.cpuPercent) >= 4.0)
        {
            return true;
        }
        if (std::fabs(oldRecord.ramMB - newRecord.ramMB) >= 16.0)
        {
            return true;
        }
        if (std::fabs(oldRecord.diskMBps - newRecord.diskMBps) >= 1.0)
        {
            return true;
        }
        if (std::fabs(oldRecord.netKBps - newRecord.netKBps) >= 8.0)
        {
            return true;
        }
        if (std::fabs(oldRecord.gpuPercent - newRecord.gpuPercent) >= 5.0)
        {
            return true;
        }
        if (oldRecord.protectionLevelKnown != newRecord.protectionLevelKnown ||
            oldRecord.protectionLevel != newRecord.protectionLevel ||
            oldRecord.protectionLevelText != newRecord.protectionLevelText)
        {
            return true;
        }
        if (oldRecord.injectionSurfaceState != newRecord.injectionSurfaceState ||
            oldRecord.injectionDynamicRegions != newRecord.injectionDynamicRegions ||
            oldRecord.injectionWritableExecRegions != newRecord.injectionWritableExecRegions)
        {
            return true;
        }

        if (oldRecord.threadCount != newRecord.threadCount ||
            oldRecord.handleCount != newRecord.handleCount ||
            oldRecord.parentPid != newRecord.parentPid ||
            oldRecord.isAdmin != newRecord.isAdmin ||
            oldRecord.signatureTrusted != newRecord.signatureTrusted)
        {
            return true;
        }

        if (oldRecord.imagePath != newRecord.imagePath ||
            oldRecord.commandLine != newRecord.commandLine ||
            oldRecord.userName != newRecord.userName ||
            oldRecord.signatureState != newRecord.signatureState ||
            oldRecord.signaturePublisher != newRecord.signaturePublisher ||
            oldRecord.startTimeText != newRecord.startTimeText)
        {
            return true;
        }

        return false;
    }

    // 进程页独立操作统一使用有底面的按钮；显式工具入口也与正文按钮共用圆角。
    QString buildBlueButtonStyle(const bool iconOnlyButton,
        ks::ui::FlatButtonAppearance appearance = ks::ui::FlatButtonAppearance::Solid)
    {
        return ks::ui::BuildFlatButtonStyle(ks::ui::FlatButtonTone::Neutral, appearance)
            + QStringLiteral("QPushButton{border-radius:5px;padding:%1;}")
                .arg(iconOnlyButton ? QStringLiteral("4px") : QStringLiteral("4px 10px"));
    }

    // buildBlueComboBoxPopupViewStyle 作用：
    // - 给 QComboBox::view() 直接设置弹出列表样式；
    // - QComboBox 的 popup 是独立 item view，父级选择器在某些 Qt/Windows 主题下压不住白底；
    // - 返回：仅作用于 popup view 的 QSS，主框样式由共享 StylePrimaryCombo 负责。
    QString buildBlueComboBoxPopupViewStyle()
    {
        return KswordTheme::ThemedComboBoxPopupViewStyle();
    }

    // applyBlueComboBoxRuntimeStyle 作用：
    // - 运行时同时设置 stylesheet 与 palette；
    // - 输入 comboBoxPointer 为进程页顶部的两个下拉框；
    // - 返回：无，直接修正主框与 popup view 的深色/浅色配色。
    void applyBlueComboBoxRuntimeStyle(QComboBox* comboBoxPointer)
    {
        if (comboBoxPointer == nullptr)
        {
            return;
        }

        // palette 需要真实 QColor，不能传入仅供 QSS 解析的 palette(...) 文字。
        const QColor comboBackgroundColor = KswordTheme::ControlInputSurfaceColor();
        const QColor comboTextColor = KswordTheme::EnsureTextContrast(
            KswordTheme::TextPrimaryColor(), comboBackgroundColor);
        const QColor popupBackgroundColor = KswordTheme::SurfaceAltColor();

        // 主框只由共享组合框样式拥有，避免刷新进程数据时重置圆角或覆盖主题绑定。
        ks::ui::StylePrimaryCombo(comboBoxPointer);
        ks::ui::StyleStandaloneInput(comboBoxPointer);

        QPalette comboPalette = comboBoxPointer->palette();
        comboPalette.setColor(QPalette::Base, comboBackgroundColor);
        comboPalette.setColor(QPalette::Window, comboBackgroundColor);
        comboPalette.setColor(QPalette::Button, comboBackgroundColor);
        comboPalette.setColor(QPalette::Text, comboTextColor);
        comboPalette.setColor(QPalette::ButtonText, comboTextColor);
        comboPalette.setColor(QPalette::Highlight, KswordTheme::ControlAccentColor());
        comboPalette.setColor(
            QPalette::HighlightedText,
            KswordTheme::MaximumContrastMonochromeColor(KswordTheme::ControlAccentColor()));
        comboBoxPointer->setPalette(comboPalette);

        QAbstractItemView* popupView = comboBoxPointer->view();
        if (popupView == nullptr)
        {
            return;
        }

        // 独立 Popup 使用内容表面，避免继承输入框或透明父级的错误背景角色。
        QPalette popupPalette = comboPalette;
        popupPalette.setColor(QPalette::Base, popupBackgroundColor);
        popupPalette.setColor(QPalette::Window, popupBackgroundColor);
        popupPalette.setColor(QPalette::Text, KswordTheme::EnsureTextContrast(
            KswordTheme::TextPrimaryColor(), popupBackgroundColor));
        popupView->setPalette(popupPalette);
        popupView->setAutoFillBackground(true);
        popupView->setStyleSheet(buildBlueComboBoxPopupViewStyle());
        if (popupView->viewport() != nullptr)
        {
            popupView->viewport()->setAutoFillBackground(true);
            popupView->viewport()->setPalette(popupPalette);
            popupView->viewport()->setStyleSheet(QStringLiteral(
                "background:%1 !important;"
                "background-color:%1 !important;")
                .arg(popupBackgroundColor.name()));
        }
    }

    // 单行输入只保留页面几何，共享基线负责无框底色；多行文本仍保留内容边界。
    QString buildBlueLineEditStyle()
    {
        return QStringLiteral(
            "QLineEdit{border-radius:3px;padding:3px 5px;}"
            "QPlainTextEdit,QTextEdit{"
            "  border:1px solid %2;"
            "  border-radius:3px;"
            "  background:%3;"
            "  color:%4;"
            "  padding:3px 5px;"
            "}"
            "QPlainTextEdit:focus,QTextEdit:focus{border:1px solid %1;}")
            .arg(KswordTheme::BorderStrongHex())
            .arg(KswordTheme::BorderHex())
            .arg(KswordTheme::SurfaceHex())
            .arg(KswordTheme::TextPrimaryHex());
    }

    // applyTransparentContainerStyle 作用：
    // - 仅把“创建进程”页中的容器类控件背景改成透明；
    // - 不影响输入框、按钮等已有主题样式。
    void applyTransparentContainerStyle(QWidget* widgetPointer)
    {
        if (widgetPointer == nullptr)
        {
            return;
        }

        widgetPointer->setAttribute(Qt::WA_StyledBackground, true);
        widgetPointer->setAutoFillBackground(false);
        widgetPointer->setStyleSheet(
            widgetPointer->styleSheet()
            + QStringLiteral("background:transparent;background-color:transparent;"));

        QAbstractScrollArea* scrollAreaPointer = qobject_cast<QAbstractScrollArea*>(widgetPointer);
        if (scrollAreaPointer == nullptr || scrollAreaPointer->viewport() == nullptr)
        {
            return;
        }

        scrollAreaPointer->viewport()->setAttribute(Qt::WA_StyledBackground, true);
        scrollAreaPointer->viewport()->setAutoFillBackground(false);
        scrollAreaPointer->viewport()->setStyleSheet(
            scrollAreaPointer->viewport()->styleSheet()
            + QStringLiteral("background:transparent;background-color:transparent;"));
    }

    // 完整令牌特权列表：复用进程模块维护的 Windows SDK Se*Privilege 目录。
    QStringList tokenPrivilegeNames()
    {
        QStringList privilegeNames;
        privilegeNames.reserve(static_cast<qsizetype>(ks::process::KnownTokenPrivilegeNames().size()));
        for (const std::string& privilegeName : ks::process::KnownTokenPrivilegeNames())
        {
            privilegeNames.push_back(QString::fromLatin1(privilegeName.c_str()));
        }
        return privilegeNames;
    }

    // BitmaskFlagDefinition 作用：
    // - 统一描述“复选框可勾选的位标志定义”；
    // - nameText：显示名称；
    // - value：该位标志对应的掩码值；
    // - descriptionText：鼠标悬停说明，帮助用户理解语义。
    struct BitmaskFlagDefinition
    {
        const char* nameText = "";            // 标志名（例如 CREATE_SUSPENDED）。
        std::uint32_t value = 0;              // 标志位掩码（DWORD）。
        const char* descriptionText = "";     // 标志用途说明文本。
    };

    // CreateProcess.dwCreationFlags 常用且可组合的位标志全集。
    const std::vector<BitmaskFlagDefinition> CreateProcessFlagDefinitions{
        { "DEBUG_PROCESS", 0x00000001U, "调试子进程和其后代进程。" },
        { "DEBUG_ONLY_THIS_PROCESS", 0x00000002U, "仅调试当前创建的子进程。" },
        { "CREATE_SUSPENDED", 0x00000004U, "主线程创建后先挂起。" },
        { "DETACHED_PROCESS", 0x00000008U, "控制台进程脱离父控制台。" },
        { "CREATE_NEW_CONSOLE", 0x00000010U, "为新进程分配新控制台窗口。" },
        { "NORMAL_PRIORITY_CLASS", 0x00000020U, "普通优先级类。" },
        { "IDLE_PRIORITY_CLASS", 0x00000040U, "空闲优先级类。" },
        { "HIGH_PRIORITY_CLASS", 0x00000080U, "高优先级类。" },
        { "REALTIME_PRIORITY_CLASS", 0x00000100U, "实时优先级类（高风险）。" },
        { "CREATE_NEW_PROCESS_GROUP", 0x00000200U, "创建新的进程组。" },
        { "CREATE_UNICODE_ENVIRONMENT", 0x00000400U, "环境块按 Unicode 传递。" },
        { "CREATE_SEPARATE_WOW_VDM", 0x00000800U, "16 位应用使用独立 WOW VDM。" },
        { "CREATE_SHARED_WOW_VDM", 0x00001000U, "16 位应用共享 WOW VDM。" },
        { "CREATE_FORCEDOS", 0x00002000U, "强制 DOS 兼容模式（历史选项）。" },
        { "BELOW_NORMAL_PRIORITY_CLASS", 0x00004000U, "低于普通优先级类。" },
        { "ABOVE_NORMAL_PRIORITY_CLASS", 0x00008000U, "高于普通优先级类。" },
        { "INHERIT_PARENT_AFFINITY", 0x00010000U, "继承父进程 CPU 亲和性。" },
        { "CREATE_PROTECTED_PROCESS", 0x00040000U, "创建受保护进程（受系统限制）。" },
        { "EXTENDED_STARTUPINFO_PRESENT", 0x00080000U, "启用 STARTUPINFOEX 扩展结构。" },
        { "PROCESS_MODE_BACKGROUND_BEGIN", 0x00100000U, "进入后台模式（I/O/CPU 降优先级）。" },
        { "PROCESS_MODE_BACKGROUND_END", 0x00200000U, "退出后台模式。" },
        { "CREATE_SECURE_PROCESS", 0x00400000U, "创建安全进程（受系统策略限制）。" },
        { "CREATE_BREAKAWAY_FROM_JOB", 0x01000000U, "允许脱离 Job 对象。" },
        { "CREATE_PRESERVE_CODE_AUTHZ_LEVEL", 0x02000000U, "保持代码授权级别。" },
        { "CREATE_DEFAULT_ERROR_MODE", 0x04000000U, "使用默认错误模式。" },
        { "CREATE_NO_WINDOW", 0x08000000U, "控制台进程不创建窗口。" },
        { "PROFILE_USER", 0x10000000U, "启用用户模式性能统计。" },
        { "PROFILE_KERNEL", 0x20000000U, "启用内核模式性能统计。" },
        { "PROFILE_SERVER", 0x40000000U, "启用服务器性能统计。" },
        { "CREATE_IGNORE_SYSTEM_DEFAULT", 0x80000000U, "忽略系统默认设置（较少使用）。" }
    };

    // STARTUPINFO.dwFlags 位标志全集。
    const std::vector<BitmaskFlagDefinition> StartupInfoFlagDefinitions{
        { "STARTF_USESHOWWINDOW", 0x00000001U, "启用 wShowWindow 字段。" },
        { "STARTF_USESIZE", 0x00000002U, "启用 dwXSize/dwYSize 字段。" },
        { "STARTF_USEPOSITION", 0x00000004U, "启用 dwX/dwY 字段。" },
        { "STARTF_USECOUNTCHARS", 0x00000008U, "启用控制台字符网格大小字段。" },
        { "STARTF_USEFILLATTRIBUTE", 0x00000010U, "启用 dwFillAttribute 字段。" },
        { "STARTF_RUNFULLSCREEN", 0x00000020U, "全屏模式启动（主要针对旧控制台）。" },
        { "STARTF_FORCEONFEEDBACK", 0x00000040U, "强制显示忙碌光标反馈。" },
        { "STARTF_FORCEOFFFEEDBACK", 0x00000080U, "关闭启动忙碌光标反馈。" },
        { "STARTF_USESTDHANDLES", 0x00000100U, "启用标准输入/输出/错误句柄字段。" },
        { "STARTF_USEHOTKEY", 0x00000200U, "启用热键字段（hStdInput 解释为 hotkey）。" },
        { "STARTF_TITLEISLINKNAME", 0x00000800U, "标题解释为 Shell 链接名。" },
        { "STARTF_TITLEISAPPID", 0x00001000U, "标题解释为 AppUserModelID。" },
        { "STARTF_PREVENTPINNING", 0x00002000U, "阻止任务栏固定（需 AppID）。" },
        { "STARTF_UNTRUSTEDSOURCE", 0x00008000U, "标记命令来源不可信。" },
        { "STARTF_HOLOGRAPHIC", 0x00040000U, "全息场景启动标记（特定平台）。" }
    };

    // STARTUPINFO.dwFillAttribute 控制台颜色/样式标志全集。
    const std::vector<BitmaskFlagDefinition> ConsoleFillAttributeDefinitions{
        { "FOREGROUND_BLUE", 0x0001U, "前景色：蓝。" },
        { "FOREGROUND_GREEN", 0x0002U, "前景色：绿。" },
        { "FOREGROUND_RED", 0x0004U, "前景色：红。" },
        { "FOREGROUND_INTENSITY", 0x0008U, "前景色高亮。" },
        { "BACKGROUND_BLUE", 0x0010U, "背景色：蓝。" },
        { "BACKGROUND_GREEN", 0x0020U, "背景色：绿。" },
        { "BACKGROUND_RED", 0x0040U, "背景色：红。" },
        { "BACKGROUND_INTENSITY", 0x0080U, "背景色高亮。" },
        { "COMMON_LVB_LEADING_BYTE", 0x0100U, "双字节字符前导字节标记。" },
        { "COMMON_LVB_TRAILING_BYTE", 0x0200U, "双字节字符后继字节标记。" },
        { "COMMON_LVB_GRID_HORIZONTAL", 0x0400U, "水平网格线。" },
        { "COMMON_LVB_GRID_LVERTICAL", 0x0800U, "左垂直网格线。" },
        { "COMMON_LVB_GRID_RVERTICAL", 0x1000U, "右垂直网格线。" },
        { "COMMON_LVB_REVERSE_VIDEO", 0x4000U, "反色显示。" },
        { "COMMON_LVB_UNDERSCORE", 0x8000U, "下划线显示。" }
    };

    // Token DesiredAccess 常用位标志全集（OpenProcessToken / DuplicateTokenEx 路径）。
    const std::vector<BitmaskFlagDefinition> TokenDesiredAccessDefinitions{
        { "TOKEN_ASSIGN_PRIMARY", 0x00000001U, "可把令牌分配给新进程主令牌。" },
        { "TOKEN_DUPLICATE", 0x00000002U, "可复制令牌。" },
        { "TOKEN_IMPERSONATE", 0x00000004U, "可模拟令牌。" },
        { "TOKEN_QUERY", 0x00000008U, "可查询令牌信息。" },
        { "TOKEN_QUERY_SOURCE", 0x00000010U, "可查询令牌来源。" },
        { "TOKEN_ADJUST_PRIVILEGES", 0x00000020U, "可调整令牌特权。" },
        { "TOKEN_ADJUST_GROUPS", 0x00000040U, "可调整令牌组。" },
        { "TOKEN_ADJUST_DEFAULT", 0x00000080U, "可调整默认 DACL/Owner 等。" },
        { "TOKEN_ADJUST_SESSIONID", 0x00000100U, "可调整会话 ID。" },
        { "DELETE", 0x00010000U, "标准删除权限。" },
        { "READ_CONTROL", 0x00020000U, "标准读取安全描述符权限。" },
        { "WRITE_DAC", 0x00040000U, "标准写 DACL 权限。" },
        { "WRITE_OWNER", 0x00080000U, "标准写 Owner 权限。" },
        { "ACCESS_SYSTEM_SECURITY", 0x01000000U, "访问 SACL 权限（高权限）。" },
        { "MAXIMUM_ALLOWED", 0x02000000U, "请求对象允许的最大权限。" },
        { "GENERIC_ALL", 0x10000000U, "通用全部权限映射。" },
        { "GENERIC_EXECUTE", 0x20000000U, "通用执行权限映射。" },
        { "GENERIC_WRITE", 0x40000000U, "通用写权限映射。" },
        { "GENERIC_READ", 0x80000000U, "通用读权限映射。" }
    };
}

ProcessDock::ProcessDock(QWidget* parent)
    : QWidget(parent)
{
    m_mainWindowActionReceiver = parent;

    // Processor Group 感知：ALL_PROCESSOR_GROUPS 覆盖超过 64 个逻辑处理器的系统。
    const DWORD activeProcessorCount = ::GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
    m_logicalCpuCount = activeProcessorCount != 0
        ? static_cast<std::uint32_t>(activeProcessorCount)
        : std::max<std::uint32_t>(1, std::thread::hardware_concurrency());

    // Shell 图标解析可能阻塞磁盘或图标处理程序，使用独立线程池并限制并发数。
    // 至少保留两个工作线程以并行处理应用图标，上限八个避免短时间创建过多 Shell 查询。
    const int iconExtractionWorkerCount = std::clamp(static_cast<int>(m_logicalCpuCount), 2, 8);
    m_processIconExtractionPool.setMaxThreadCount(iconExtractionWorkerCount);
    m_processIconExtractionPool.setExpiryTimeout(1000);

    // 构造阶段按“UI -> 连接 -> 定时器 -> 首次刷新”顺序执行。
    m_activityTotalPhysicalMemoryMB = totalPhysicalMemoryMB();
    initializeUi();
    initializeConnections();
    initializeTimer();
    if (QApplication::instance() != nullptr)
    {
        QApplication::instance()->installEventFilter(this);
    }
    m_monitoringEnabled = false;
}

ProcessDock::~ProcessDock()
{
    if (m_hvmOperation) m_hvmOperation->close();
    if (m_hvmPreflightOperation) m_hvmPreflightOperation->close();
    shutdownThreadPage();
    // 使已运行任务的回传结果失效，并取消尚未开始的图标查询任务。
    // 线程池析构会等待已运行任务结束，任务只使用自己的路径副本，不再访问 Dock 成员。
    ++m_processIconExtractionGeneration;
    m_processIconExtractionPool.clear();
    m_processIconPathsInFlight.clear();

    // Only publish stop intent here. The worker owns Start/Stop/join and all late service references.
    if (m_processNetworkCaptureOwner != nullptr)
    {
        m_processNetworkTrafficCaptureStarted = false;
        m_processNetworkBaselineResetRequired = true;
        m_processNetworkCaptureLifecycle->Close();
        m_processNetworkCaptureOwner->requestCleanup();
    }
    else stopProcessNetworkTrafficCapture();
    if (m_cpuCoreCaptureOwner != nullptr)
    {
        m_cpuCoreUsageCaptureStarted = false;
        m_cpuCoreUsageCaptureDesired->store(false, std::memory_order_release);
        m_cpuCoreCaptureLifecycle->Close();
        m_cpuCoreCaptureOwner->requestCleanup();
    }
    else stopCpuCoreUsageCapture();
    // Retained cleanup jobs keep failed STOP identities beyond the Dock. Even an already stopped monitor calls Stop in its destructor. Transfer the Dock's last
    // references to a worker, so service destruction cannot acquire ETW lifecycle locks on GUI.
    QRunnable* releaseCaptureOwners = QRunnable::create([
        networkService = std::move(m_processNetworkTrafficService),
        cpuService = std::move(m_cpuCoreUsageService)]() mutable
    {
        networkService.reset();
        cpuService.reset();
    });
    releaseCaptureOwners->setAutoDelete(true);
    QThreadPool::globalInstance()->start(releaseCaptureOwners);

    // 析构阶段主动解除全局事件过滤器，避免 QApplication 后续点击事件访问已销毁 Dock。
    if (QApplication::instance() != nullptr)
    {
        QApplication::instance()->removeEventFilter(this);
    }
    // Samples have no readers after the GUI-owned dock shuts down. Child chart caches retire separately.
    retireProcessActivityHistory(true);
}

QObject* ProcessDock::mainWindowActionReceiver() const
{
    if (m_mainWindowActionReceiver != nullptr)
    {
        return m_mainWindowActionReceiver.data();
    }
    return parent();
}

bool ProcessDock::invokeMainWindowPidSlot(const char* methodName, const std::uint32_t pid) const
{
    QObject* receiver = mainWindowActionReceiver();
    if (receiver == nullptr)
    {
        return false;
    }

    return QMetaObject::invokeMethod(
        receiver,
        methodName,
        Qt::QueuedConnection,
        Q_ARG(quint32, static_cast<quint32>(pid)));
}

bool ProcessDock::hasVisibleProcessDetailConsumer() const
{
    return std::any_of(m_detailWindowByIdentity.cbegin(), m_detailWindowByIdentity.cend(),
        [](const auto& pair)
        {
            return pair.second != nullptr && pair.second->isVisible() && !pair.second->isMinimized();
        });
}

ks::process::ProcessEtwCaptureDemand ProcessDock::currentEtwCaptureDemand() const
{
    return {
        m_monitoringEnabled,
        isProcessListPageVisibleForRecording(),
        m_activityBackgroundRecordCheck != nullptr && m_activityBackgroundRecordCheck->isChecked(),
        hasVisibleProcessDetailConsumer(),
        isProcessColumnVisible(TableColumn::CpuCore)
    };
}

void ProcessDock::syncProcessEtwCaptureDemand()
{
    const auto demand = currentEtwCaptureDemand();
    if (demand.RefreshAllowed())
    {
        ensureProcessNetworkTrafficCaptureStarted();
    }
    else if (m_processNetworkTrafficCaptureStarted)
    {
        stopProcessNetworkTrafficCapture();
    }
    if (demand.CpuCaptureAllowed())
    {
        ensureCpuCoreUsageCaptureStarted();
    }
    else if (m_cpuCoreUsageCaptureStarted)
    {
        stopCpuCoreUsageCapture();
    }
    if (m_refreshTimer != nullptr)
    {
        if (demand.RefreshAllowed())
        {
            if (!m_refreshTimer->isActive())
            {
                m_refreshTimer->start(refreshIntervalMillisecondsFromInput());
            }
        }
        else
        {
            m_refreshTimer->stop();
        }
    }
}

void ProcessDock::ensureProcessNetworkTrafficCaptureStarted()
{
    if (m_processNetworkTrafficService == nullptr)
        m_processNetworkTrafficService = std::make_shared<ks::network::ProcessNetworkEtwMonitor>();
    if (m_processNetworkCaptureOwner == nullptr || m_processNetworkCaptureOwner->isComplete())
    {
        m_processNetworkTrafficCaptureStarted = false;
        // Reopen changes only value state. New Start still requires fresh admission.
        if (!m_processNetworkCaptureLifecycle->Reopen()) return;
        m_processNetworkCaptureOwner = makeProcessEtwCleanupOwner(m_processNetworkCaptureLifecycle, m_processNetworkTrafficService);
        if (m_processNetworkCaptureOwner == nullptr)
        {
            m_processNetworkCaptureLifecycle->Close();
            // create(null) may already retain a cleanup closure for this epoch.
            // Its late Stop must never see a service reused by later admission.
            const auto nextGeneration = m_processNetworkCaptureLifecycle->Generation() + 1;
            releaseUnadmittedProcessEtwValue(std::move(m_processNetworkTrafficService));
            m_processNetworkCaptureLifecycle = std::make_shared<ks::process::ProcessEtwCaptureLifecycle>(nextGeneration);
            m_processNetworkBaselineResetRequired = true;
            return;
        }
        m_processNetworkBaselineResetRequired = true;
    }
    if (m_processNetworkCaptureOwner->isCleanupRequested())
    {
        m_processNetworkTrafficCaptureStarted = false;
        m_processNetworkBaselineResetRequired = true;
        return;
    }
    if (m_processNetworkCaptureLifecycle->CleanupPending()) {
        m_processNetworkBaselineResetRequired = true;
        return;
    }
    const bool restart = m_processNetworkTrafficCaptureStarted && m_processNetworkCaptureLifecycle->IsSettledActive()
        && !m_processNetworkTrafficService->IsRunning();
    if (restart) {
        const auto now = ::GetTickCount64();
        if (m_networkRecoveryAttempts >= 3 || now < m_networkRecoveryNotBeforeMs) return;
        ++m_networkRecoveryAttempts;
        m_networkRecoveryNotBeforeMs = now + 5000;
        m_processNetworkBaselineResetRequired = true;
    }
    if (!restart && m_processNetworkTrafficCaptureStarted && !m_processNetworkCaptureLifecycle->CleanupPending()) return;
    m_processNetworkTrafficCaptureStarted = true;
    requestProcessEtwCapture(
        m_processNetworkCaptureLifecycle, m_processNetworkTrafficService, true,
        [](const bool started, const ks::network::ProcessNetworkEtwMonitor& service)
        {
            kLogEvent logEvent;
            if (started)
            {
                info << logEvent << "[ProcessDock] 进程网络吞吐 ETW 采集器启动成功" << eol;
            }
            else
            {
                warn << logEvent
                    << QStringLiteral("[ProcessDock] 进程网络吞吐 ETW 采集器启动失败, detail=%1")
                        .arg(QString::fromStdString(service.LastErrorText())).toStdString()
                    << eol;
            }
        }, restart);
}

void ProcessDock::stopProcessNetworkTrafficCapture()
{
    m_networkRecoveryAttempts = 0;
    m_networkRecoveryNotBeforeMs = 0;
    m_processNetworkBaselineResetRequired = true;
    m_processNetworkTrafficCaptureStarted = false;
    requestProcessEtwCapture(
        m_processNetworkCaptureLifecycle, m_processNetworkTrafficService, false,
        [](const bool started, const ks::network::ProcessNetworkEtwMonitor& service)
        {
            kLogEvent logEvent;
            if (started)
            {
                info << logEvent << "[ProcessDock] 进程网络吞吐 ETW 采集器启动成功" << eol;
            }
            else
            {
                warn << logEvent
                    << QStringLiteral("[ProcessDock] 进程网络吞吐 ETW 采集器启动失败, detail=%1")
                        .arg(QString::fromStdString(service.LastErrorText())).toStdString()
                    << eol;
            }
        });
}

void ProcessDock::ensureCpuCoreUsageCaptureStarted()
{
    if (m_cpuCoreUsageService == nullptr)
        m_cpuCoreUsageService = std::make_shared<ks::process::ProcessCpuCoreEtwMonitor>();
    if (m_cpuCoreCaptureOwner == nullptr || m_cpuCoreCaptureOwner->isComplete())
    {
        m_cpuCoreUsageCaptureStarted = false;
        m_cpuCoreUsageCaptureDesired->store(false, std::memory_order_release);
        if (!m_cpuCoreCaptureLifecycle->Reopen()) return;
        m_cpuCoreCaptureOwner = makeProcessEtwCleanupOwner(m_cpuCoreCaptureLifecycle, m_cpuCoreUsageService);
        if (m_cpuCoreCaptureOwner == nullptr)
        {
            m_cpuCoreCaptureLifecycle->Close();
            const auto nextGeneration = m_cpuCoreCaptureLifecycle->Generation() + 1;
            releaseUnadmittedProcessEtwValue(std::move(m_cpuCoreUsageService));
            m_cpuCoreCaptureLifecycle = std::make_shared<ks::process::ProcessEtwCaptureLifecycle>(nextGeneration);
            m_latestCpuCoreUsageSnapshot.reset();
            m_lastCpuCoreUsageSnapshotTime = {};
            return;
        }
        m_latestCpuCoreUsageSnapshot.reset();
        m_lastCpuCoreUsageSnapshotTime = {};
    }
    if (m_cpuCoreCaptureOwner->isCleanupRequested())
    {
        m_cpuCoreUsageCaptureStarted = false;
        m_cpuCoreUsageCaptureDesired->store(false, std::memory_order_release);
        m_latestCpuCoreUsageSnapshot.reset();
        m_lastCpuCoreUsageSnapshotTime = {};
        return;
    }
    m_cpuCoreUsageCaptureDesired->store(true, std::memory_order_release);
    if (m_cpuCoreUsageCaptureStarted && !m_cpuCoreCaptureLifecycle->CleanupPending()) return;
    m_cpuCoreUsageCaptureStarted = true;
    requestProcessEtwCapture(
        m_cpuCoreCaptureLifecycle, m_cpuCoreUsageService, true,
        [](const bool started, const ks::process::ProcessCpuCoreEtwMonitor& service)
        {
            kLogEvent logEvent;
            if (started)
            {
                info << logEvent
                    << "[ProcessDock] 单系统会话 CSwitch 逐核心 CPU 采集器启动成功" << eol;
            }
            else
            {
                warn << logEvent
                    << QStringLiteral("[ProcessDock] 单系统会话 CSwitch 逐核心 CPU 采集器启动失败, detail=%1")
                        .arg(QString::fromStdString(service.LastErrorText())).toStdString()
                    << eol;
            }
        });
}

void ProcessDock::stopCpuCoreUsageCapture()
{
    m_latestCpuCoreUsageSnapshot.reset();
    m_lastCpuCoreUsageSnapshotTime = {};
    m_cpuCoreUsageCaptureDesired->store(false, std::memory_order_release);
    if (m_processTable != nullptr && m_processTable->viewport() != nullptr)
    {
        const int cpuColumn = toColumnIndex(TableColumn::CpuCore);
        const QRect cpuViewportRect(
            m_processTable->columnViewportPosition(cpuColumn), 0,
            m_processTable->columnWidth(cpuColumn), m_processTable->viewport()->height());
        m_processTable->viewport()->update(
            cpuViewportRect.intersected(m_processTable->viewport()->rect()));
    }
    m_cpuCoreUsageCaptureStarted = false;
    requestProcessEtwCapture(
        m_cpuCoreCaptureLifecycle, m_cpuCoreUsageService, false,
        [](const bool started, const ks::process::ProcessCpuCoreEtwMonitor& service)
        {
            kLogEvent logEvent;
            if (started)
            {
                info << logEvent
                    << "[ProcessDock] 单系统会话 CSwitch 逐核心 CPU 采集器启动成功" << eol;
            }
            else
            {
                warn << logEvent
                    << QStringLiteral("[ProcessDock] 单系统会话 CSwitch 逐核心 CPU 采集器启动失败, detail=%1")
                        .arg(QString::fromStdString(service.LastErrorText())).toStdString()
                    << eol;
            }
        });
}

void ProcessDock::syncCpuCoreUsageToDetailWindow(
    ProcessDetailWindow* const detailWindow,
    const ks::process::ProcessRecord& processRecord) const
{
    if (detailWindow == nullptr)
    {
        return;
    }

    ProcessDetailWindow::CpuCoreViewSample viewSample;
    viewSample.processSystemPercent = processRecord.cpuPercent;
    viewSample.processCoreEquivalentPercent = processRecord.cpuCorePercent;
    const std::shared_ptr<const ks::process::CpuCoreUsageSnapshot> cpuCoreSnapshot =
        m_latestCpuCoreUsageSnapshot;
    if (cpuCoreSnapshot == nullptr)
    {
        viewSample.diagnosticText = ks::i18n::sourceText(
            QStringLiteral("CSwitch monitor has not started"));
        detailWindow->setCpuCoreViewSample(std::move(viewSample));
        return;
    }

    viewSample.monitorRunning = cpuCoreSnapshot->monitorRunning;
    viewSample.sampleReady = cpuCoreSnapshot->sampleReady;
    viewSample.dataLossDetected = cpuCoreSnapshot->dataLossDetected;
    viewSample.eventsLost = cpuCoreSnapshot->eventsLost;
    viewSample.contextSwitchEvents = cpuCoreSnapshot->contextSwitchEvents;
    viewSample.diagnosticText = ks::i18n::sourceText(
        QString::fromStdString(cpuCoreSnapshot->diagnosticText));

    const auto processUsageIt =
        cpuCoreSnapshot->processUsageByPid.find(processRecord.pid);
    const ks::process::CpuCoreUsageSeries* const processUsage =
        processUsageIt != cpuCoreSnapshot->processUsageByPid.end()
        ? &processUsageIt->second
        : nullptr;
    viewSample.processCores.reserve(cpuCoreSnapshot->processors.size());
    for (std::size_t processorIndex = 0;
         processorIndex < cpuCoreSnapshot->processors.size();
         ++processorIndex)
    {
        const ks::process::EtwLogicalProcessorCoordinate& coordinate =
            cpuCoreSnapshot->processors[processorIndex];
        ProcessDetailWindow::CpuCoreValue coreValue;
        coreValue.processorIndex = coordinate.processorIndex;
        coreValue.group = coordinate.group;
        coreValue.number = coordinate.number;
        coreValue.sampleReady =
            processorIndex < cpuCoreSnapshot->sampleReadyByProcessor.size() &&
            cpuCoreSnapshot->sampleReadyByProcessor[processorIndex];
        if (processUsage != nullptr &&
            processorIndex < processUsage->percentByProcessor.size())
        {
            coreValue.percent = processUsage->percentByProcessor[processorIndex];
        }
        viewSample.processCores.push_back(coreValue);
    }

    std::unordered_set<std::uint32_t> populatedThreadIds;
    populatedThreadIds.reserve(cpuCoreSnapshot->threadUsageByIdentity.size());
    for (const auto& threadUsagePair : cpuCoreSnapshot->threadUsageByIdentity)
    {
        const ks::process::CpuCoreUsageSeries& threadUsage = threadUsagePair.second;
        if (threadUsage.processId != processRecord.pid || threadUsage.threadId == 0)
        {
            continue;
        }

        ProcessDetailWindow::ThreadCpuCoreValue threadValue;
        threadValue.threadId = threadUsage.threadId;
        threadValue.cpuPercent = threadUsage.coreEquivalentPercent;
        threadValue.cores.reserve(viewSample.processCores.size());
        for (std::size_t processorIndex = 0;
             processorIndex < viewSample.processCores.size();
             ++processorIndex)
        {
            ProcessDetailWindow::CpuCoreValue coreValue = viewSample.processCores[processorIndex];
            coreValue.percent = processorIndex < threadUsage.percentByProcessor.size()
                ? threadUsage.percentByProcessor[processorIndex]
                : 0.0;
            threadValue.cores.push_back(coreValue);
        }
        viewSample.threads.push_back(std::move(threadValue));
        populatedThreadIds.insert(threadUsage.threadId);
    }

    // 生命周期 rundown 中已知但本区间未获调度的存活线程也保留为 0%，
    // 避免线程矩阵只列出“刚好运行过”的线程而让用户误以为线程已退出。
    for (const std::uint64_t identity : cpuCoreSnapshot->liveThreadIdentities)
    {
        const std::uint32_t processId = static_cast<std::uint32_t>(identity >> 32U);
        const std::uint32_t threadId = static_cast<std::uint32_t>(identity & 0xffffffffULL);
        if (processId != processRecord.pid ||
            threadId == 0 ||
            populatedThreadIds.find(threadId) != populatedThreadIds.end())
        {
            continue;
        }

        ProcessDetailWindow::ThreadCpuCoreValue threadValue;
        threadValue.threadId = threadId;
        threadValue.cores = viewSample.processCores;
        for (ProcessDetailWindow::CpuCoreValue& coreValue : threadValue.cores)
        {
            coreValue.percent = 0.0;
        }
        viewSample.threads.push_back(std::move(threadValue));
    }
    std::sort(
        viewSample.threads.begin(),
        viewSample.threads.end(),
        [](const ProcessDetailWindow::ThreadCpuCoreValue& left,
           const ProcessDetailWindow::ThreadCpuCoreValue& right)
        {
            if (left.cpuPercent != right.cpuPercent)
            {
                return left.cpuPercent > right.cpuPercent;
            }
            return left.threadId < right.threadId;
        });
    detailWindow->setCpuCoreViewSample(std::move(viewSample));
}

void ProcessDock::pruneProcessNetworkTrafficCounters()
{
    // 只保留当前仍存活的 PID，阻止抓包累计表随进程创建/退出次数永久增长。
    std::unordered_set<std::uint32_t> livePidSet;
    livePidSet.reserve(m_cacheByIdentity.size());
    for (const auto& cachePair : m_cacheByIdentity)
    {
        if (!cachePair.second.isExitedInLatestRound)
        {
            livePidSet.insert(cachePair.second.record.pid);
        }
    }

    if (m_processNetworkTrafficService != nullptr)
    {
        m_processNetworkTrafficService->PruneCounters(livePidSet);
    }
}

std::unordered_map<std::uint32_t, ProcessDock::NetworkTrafficCounters>
ProcessDock::snapshotProcessNetworkTrafficCounters(
    const std::shared_ptr<ks::network::ProcessNetworkEtwMonitor>& service)
{
    // snapshotProcessNetworkTrafficCounters：
    // - 输入：无；
    // - 处理：向 ETW 累计器请求当前 PID 网络累计字节快照；
    // - 返回：刷新线程可安全读取的独立快照。
    std::unordered_map<std::uint32_t, NetworkTrafficCounters> snapshot;
    if (service == nullptr)
    {
        return snapshot;
    }

    const auto etwSnapshot = service->SnapshotCounters();
    snapshot.reserve(etwSnapshot.size());
    for (const auto& [processId, counters] : etwSnapshot)
    {
        snapshot.emplace(processId, NetworkTrafficCounters{ counters.rxBytes, counters.txBytes });
    }
    return snapshot;
}

bool ProcessDock::eventFilter(QObject* watched, QEvent* event)
{
    if (event == nullptr)
    {
        return QWidget::eventFilter(watched, event);
    }

    // The existing application filter already observes lifecycle events. Only explicit
    // top-level consumers trigger demand reconciliation; child paint/move events do not.
    if (event->type() == QEvent::Show || event->type() == QEvent::Hide ||
        event->type() == QEvent::WindowStateChange)
    {
        const bool detailEvent = qobject_cast<ProcessDetailWindow*>(watched) != nullptr &&
            std::any_of(m_detailWindowByIdentity.cbegin(), m_detailWindowByIdentity.cend(),
                [watched](const auto& pair) { return pair.second.data() == watched; });
        if ((watched == window() || detailEvent) && !m_etwDemandSyncScheduled)
        {
            m_etwDemandSyncScheduled = true;
            QTimer::singleShot(0, this, [this]()
            {
                m_etwDemandSyncScheduled = false;
                syncProcessEtwCaptureDemand();
                updateProcessActivityStatusLabel();
            });
        }
    }

    // 后端状态变化由表格发布；不轮询，也不在每帧重新设置状态文字。
    if (watched == m_processTable && event->type() == QEvent::DynamicPropertyChange)
    {
        const QByteArray name = static_cast<QDynamicPropertyChangeEvent*>(event)->propertyName();
        if (name == "ksword_process_render_backend" || name == "ksword_process_gpu_fallback"
            || name == "ksword_process_gpu_frame_stats")
        {
            updateProcessRenderingStatus();
        }
    }

    // 只处理左键按下：
    // - 鼠标释放/移动不改变选择；
    // - 右键仍保留上下文菜单的冻结选择语义。
    if (event->type() != QEvent::MouseButtonPress)
    {
        return QWidget::eventFilter(watched, event);
    }

    const QMouseEvent* mouseEvent = static_cast<QMouseEvent*>(event);
    if (mouseEvent == nullptr || mouseEvent->button() != Qt::LeftButton)
    {
        return QWidget::eventFilter(watched, event);
    }

    if (m_processTable == nullptr ||
        m_sideTabWidget == nullptr ||
        m_sideTabWidget->currentWidget() != m_processListPage ||
        m_contextMenuVisible ||
        !isVisible())
    {
        return QWidget::eventFilter(watched, event);
    }

    QWidget* watchedWidget = qobject_cast<QWidget*>(watched);
    if (watchedWidget == nullptr)
    {
        return QWidget::eventFilter(watched, event);
    }
    // Owned dialogs are QObject descendants but belong to separate windows.
    // Their clicks must not clear process selection or refresh the activity view.
    if (watchedWidget->window() != window())
    {
        return QWidget::eventFilter(watched, event);
    }
    // 修改列表设置不属于点击业务空白区，尤其后端切换必须保留原选区。
    if (watchedWidget == m_listMethods || watchedWidget == m_listDetectionRefreshButton ||
        watchedWidget == m_processSettingsButton || (m_processSettingsDialog != nullptr
        && (watchedWidget == m_processSettingsDialog || m_processSettingsDialog->isAncestorOf(watchedWidget))))
    {
        return QWidget::eventFilter(watched, event);
    }

    // 只响应当前 ProcessDock 内部点击，避免影响其它 Dock 或独立详情窗口。
    const bool clickedInsideThisDock = (watchedWidget == this) || isAncestorOf(watchedWidget);
    if (!clickedInsideThisDock)
    {
        return QWidget::eventFilter(watched, event);
    }

    // 表格空白区没有 item，点击这里也应视为“取消当前进程选择”。
    if (watchedWidget == m_processTable->viewport())
    {
        const QPoint viewportPosition = activityMousePosition(mouseEvent);
        if (!m_processTable->indexAt(viewportPosition).isValid())
        {
            clearProcessTableSelection();
        }
        return QWidget::eventFilter(watched, event);
    }

    // 表头、滚动条和真实单元格仍属于表格，不清空选择；其它控件/空白区域清空。
    const bool clickedInsideProcessTable =
        (watchedWidget == m_processTable) ||
        m_processTable->isAncestorOf(watchedWidget);
    if (!clickedInsideProcessTable)
    {
        clearProcessTableSelection();
    }

    return QWidget::eventFilter(watched, event);
}

void ProcessDock::showEvent(QShowEvent* event)
{
    QWidget::showEvent(event);

    // 首次显示或重新回到可见状态时，把搜索焦点交给进程搜索框：
    // - 用户切到该页面后可以直接键入搜索词；
    // - 不要求先手动点击搜索框。
    if (m_sideTabWidget != nullptr && m_sideTabWidget->currentWidget() == m_processListPage)
    {
        focusProcessSearchBox(true);
    }

    if (m_initialRefreshScheduled)
    {
        syncProcessEtwCaptureDemand();
        if (isProcessActivityRefreshAllowedNow())
        {
            requestAsyncRefresh(true);
        }
        // Show 内部的可见性尚未稳定；只消费隐藏期间积累的展示，不额外枚举。
        QTimer::singleShot(0, this, [this]() {
            if (m_processTableProjectionPending && isProcessListPageVisibleForRecording())
            {
                rebuildTable();
            }
        });
        return;
    }

    // 首次进入进程页时立即开始异步刷新：
    // - 不在主窗口启动阶段枚举，只有用户真正切到页面后才启动；
    // - 与“开始刷新”按钮采用同一套周期监视与活动记录状态；
    // - 强制首轮刷新不等待定时器间隔，避免用户看到空表。
    m_initialRefreshScheduled = true;
    m_monitoringEnabled = true;
    m_activityRecordingEnabled = true;
    if (m_activitySamples.empty())
    {
        m_activityRecordingStartTick100ns = steadyNow100ns();
        m_activityNextSequence = 0;
    }
    m_activityTimelinePinnedToLatest = true;
    m_activityTableSnapshotActive = false;
    m_activityTableSnapshotIndex = -1;
    m_activityTableSnapshotRecords.clear();
    m_activityTableSnapshotProjectionValid = false;
    updateProcessActivityStatusLabel();
    requestAsyncRefresh(true);

    // showEvent 内部阶段列表页的 isVisible() 可能尚未稳定，延迟到事件循环首轮再启动周期计时器。
    QTimer::singleShot(0, this, [this]() {
        syncProcessEtwCaptureDemand();
        if (m_refreshTimer != nullptr && isProcessActivityRefreshAllowedNow())
        {
            m_refreshTimer->start(refreshIntervalMillisecondsFromInput());
        }
        updateProcessActivityStatusLabel();
    });
}

void ProcessDock::hideEvent(QHideEvent* event)
{
    QWidget::hideEvent(event);
    syncProcessEtwCaptureDemand();
    updateProcessActivityStatusLabel();
}

bool ProcessDock::invokeMainWindowPidListSlot(const char* methodName, const QString& pidListText) const
{
    QObject* receiver = mainWindowActionReceiver();
    if (receiver == nullptr || pidListText.trimmed().isEmpty())
    {
        return false;
    }
    return QMetaObject::invokeMethod(
        receiver,
        methodName,
        Qt::QueuedConnection,
        Q_ARG(QString, pidListText));
}

void ProcessDock::connectDetailWindowNavigation(ProcessDetailWindow* detailWindow)
{
    if (detailWindow == nullptr)
    {
        return;
    }
    if (m_monitoringEnabled)
    {
        // 详情窗口出现即开始首个采样区间，避免用户进入 CPU 核心页后再多等一轮。
        ensureCpuCoreUsageCaptureStarted();
    }
    synchronizeDetailWindowPerformanceHistory(detailWindow, detailWindow->identityKey());
    const auto coreRecordIt = m_cacheByIdentity.find(detailWindow->identityKey());
    if (coreRecordIt != m_cacheByIdentity.end())
    {
        syncCpuCoreUsageToDetailWindow(detailWindow, coreRecordIt->second.record);
    }
    else
    {
        ks::process::ProcessRecord fallbackRecord{};
        fallbackRecord.pid = detailWindow->pid();
        syncCpuCoreUsageToDetailWindow(detailWindow, fallbackRecord);
    }
    connect(detailWindow, &ProcessDetailWindow::requestOpenMemoryDockByPid, this,
        [this](const std::uint32_t targetPid) {
            (void)invokeMainWindowPidSlot("focusMemoryDockByPid", targetPid);
        });
    connect(detailWindow, &ProcessDetailWindow::requestOpenNetworkDockByPid, this,
        [this](const std::uint32_t targetPid) {
            (void)invokeMainWindowPidListSlot("focusNetworkDockByPids", QString::number(targetPid));
        });
    connect(detailWindow, &ProcessDetailWindow::requestStartFullNetworkMonitor, this,
        [this](const std::uint32_t pid) { (void)invokeMainWindowPidSlot("startNetworkMonitorByPid", pid); });
    connect(detailWindow, &ProcessDetailWindow::requestOpenWindowDockByPid, this,
        [this](const std::uint32_t targetPid) {
            (void)invokeMainWindowPidListSlot("focusWindowDockByPids", QString::number(targetPid));
        });
    connect(detailWindow, &ProcessDetailWindow::requestOpenFileDetailByPath, this,
        [this](const QString& filePath) {
            QObject* const receiver = mainWindowActionReceiver();
            const bool invokeOk = receiver != nullptr &&
                QMetaObject::invokeMethod(
                    receiver,
                    "openFileDetailDockByPath",
                    Qt::QueuedConnection,
                    Q_ARG(QString, filePath));
            if (!invokeOk)
            {
                kLogEvent logEvent;
                warn << logEvent
                    << "[ProcessDock] requestOpenFileDetailByPath 转发失败, path="
                    << filePath.toStdString()
                    << eol;
            }
        });
}

namespace
{
    // 线程风险颜色只在可见项绘制时取当前主题，保留 ThreadTab 按每条记录写入的风险标记。
    class ThreadRowThemeDelegate final : public QStyledItemDelegate
    {
    public:
        explicit ThreadRowThemeDelegate(QTreeView* table)
            : QStyledItemDelegate(table)
        {
        }

    protected:
        void initStyleOption(QStyleOptionViewItem* option, const QModelIndex& index) const override
        {
            QStyledItemDelegate::initStyleOption(option, index);
            // 原 ThreadTab 仅给风险项写实色背景刷，退出项只写实色前景刷，普通项不写两者。
            // 直接读取本格已有标记，避免把 Idle 等 PID/TID 重复的多条记录合并，也不扫描快照。
            const QBrush background = qvariant_cast<QBrush>(index.data(Qt::BackgroundRole));
            const QBrush foreground = qvariant_cast<QBrush>(index.data(Qt::ForegroundRole));
            if (background.style() == Qt::SolidPattern)
            {
                option->palette.setColor(QPalette::Text, KswordTheme::ErrorColor());
                option->backgroundBrush = QBrush(KswordTheme::WithAlpha(
                    KswordTheme::ErrorBackgroundColor(), KswordTheme::IsDarkModeEnabled() ? 140 : 255));
            }
            else if (foreground.style() == Qt::SolidPattern)
            {
                option->palette.setColor(QPalette::Text, KswordTheme::ExitedRowForegroundColor());
            }
            // 普通项、选中态以及其它业务 brush/图标/字体继续由原 Qt 绘制选项维护。
        }

    };
}

void ProcessDock::refreshThemeVisuals()
{
    // 主表颜色由 processTableData 实时求值；主题只请求绘制，不重建/排序或清空线程选区。
    applyBlueComboBoxRuntimeStyle(m_viewModeCombo);
    updateThreadColumnPresetButtons();
    for (QAbstractItemView* view : {static_cast<QAbstractItemView*>(m_processTable),
        static_cast<QAbstractItemView*>(m_threadTable)})
    {
        if (view != nullptr && view->isVisible() && view->viewport() != nullptr)
        {
            view->viewport()->update(); // 隐藏页重新显示时，委托自然读取最新主题。
        }
    }
}

const ProcessDock::NavigationDefinitions& ProcessDock::navigationDefinitions()
{
    // These rows are consumed by both the real tab factories and the cold catalog.
    static const NavigationDefinitions definitions{{
        {"list", "", "process.tab.list", "进程列表",
            {QStringLiteral("PID"), QStringLiteral("CPU"), QStringLiteral("GPU")}, true},
        {"threads", "", "process.tab.threads", "线程列表",
            {QStringLiteral("PID"), QStringLiteral("TID")}, false},
        {"cross_view", "", "process.tab.cross_view", "Process Cross-View",
            {QStringLiteral("Cross-View"), QStringLiteral("R0")}, false},
        {"cross_view.process", "cross_view", "process.cross_view.process_tab", "Process Cross-View",
            {QStringLiteral("EPROCESS"), QStringLiteral("PID")}, true},
        {"cross_view.thread", "cross_view", "process.cross_view.thread_tab", "Thread Cross-View",
            {QStringLiteral("ETHREAD"), QStringLiteral("TID")}, false},
        {"create", "", "process.tab.create", "创建进程",
            {QStringLiteral("CreateProcessW"), QStringLiteral("Token"), QStringLiteral("lpApplicationName"), QStringLiteral("lpCommandLine")}, false},
        {"deep_detection", "", "process.tab.deep_detection", "深度隐藏进程检测",
            {QStringLiteral("DKOM"), QStringLiteral("EPROCESS"), QStringLiteral("Hidden Process")}, false}
    }};
    return definitions;
}

void ProcessDock::registerNavigationTab(const NavigationPage page, QTabWidget* const tabs,
    QWidget* const widget, const QIcon& icon)
{
    const auto row = static_cast<std::size_t>(page);
    const auto& definitions = navigationDefinitions();
    if (row >= definitions.size() || tabs == nullptr || widget == nullptr) return;
    const auto& definition = definitions[row];
    const QString key = QString::fromUtf8(definition.translationKey);
    const QString fallback = QString::fromUtf8(definition.fallbackTitle);
    const QString title = ks::i18n::LanguageManager::instance().text(key, fallback);
    const int existingIndex = tabs->indexOf(widget);
    if (existingIndex < 0) tabs->addTab(widget, icon, title);
    else
    {
        tabs->setTabText(existingIndex, title);
        tabs->setTabIcon(existingIndex, icon);
    }
    ks::i18n::LanguageManager::instance().bindTab(tabs, widget, key, fallback);
    m_navigationPages[row] = widget;
    m_navigationTabs[row] = tabs;
}

ks::ui::PageNavigationCatalog ProcessDock::navigationCatalog(const ProcessDock* const existing)
{
    const auto& definitions = navigationDefinitions();
    ks::ui::PageNavigationCatalog result;
    result.reserve(static_cast<qsizetype>(definitions.size()));
    for (std::size_t row = 0; row < definitions.size(); ++row)
    {
        const auto& definition = definitions[row];
        ks::ui::PageNavigationDescriptor descriptor;
        descriptor.id = QString::fromUtf8(definition.id);
        descriptor.parentId = QString::fromUtf8(definition.parentId);
        const QString fallback = QString::fromUtf8(definition.fallbackTitle);
        descriptor.title = ks::i18n::LanguageManager::instance().text(QString::fromUtf8(definition.translationKey), fallback);
        descriptor.searchTexts = definition.searchTexts;
        descriptor.searchTexts.append(fallback);
        descriptor.current = definition.defaultCurrent;
        if (existing != nullptr)
        {
            const auto widget = existing->m_navigationPages[row];
            const auto tabs = existing->m_navigationTabs[row];
            const int index = widget != nullptr && tabs != nullptr ? tabs->indexOf(widget.data()) : -1;
            descriptor.visible = index >= 0 && tabs->isTabVisible(index);
            descriptor.enabled = index >= 0 && tabs->isEnabled() && tabs->isTabEnabled(index);
            descriptor.current = index >= 0 && tabs->currentWidget() == widget.data();
            if (index >= 0) descriptor.title = tabs->tabText(index);
        }
        descriptor.searchTexts.append(descriptor.title);
        descriptor.searchTexts.removeDuplicates();
        result.append(std::move(descriptor));
    }
    return result;
}

QWidget* ProcessDock::activateNavigationDescriptor(const QString& id)
{
    const auto& definitions = navigationDefinitions();
    const auto found = std::find_if(definitions.begin(), definitions.end(), [&id](const NavigationDefinition& definition) {
        return id == QString::fromUtf8(definition.id);
    });
    if (found == definitions.end()) return nullptr;
    std::vector<std::size_t> chain;
    auto row = static_cast<std::size_t>(found - definitions.begin());
    for (;;)
    {
        chain.push_back(row);
        const QString parentId = QString::fromUtf8(definitions[row].parentId);
        if (parentId.isEmpty()) break;
        const auto parent = std::find_if(definitions.begin(), definitions.end(), [&parentId](const NavigationDefinition& definition) {
            return parentId == QString::fromUtf8(definition.id);
        });
        if (parent == definitions.end() || chain.size() >= definitions.size()) return nullptr;
        row = static_cast<std::size_t>(parent - definitions.begin());
    }
    // Validate the whole route before its first selection, then revalidate each hop.
    const auto available = [this](const std::size_t index) {
        const auto widget = m_navigationPages[index];
        const auto tabs = m_navigationTabs[index];
        const int tabIndex = widget != nullptr && tabs != nullptr ? tabs->indexOf(widget.data()) : -1;
        return tabIndex >= 0 && tabs->isTabVisible(tabIndex) && tabs->isEnabled()
            && tabs->isTabEnabled(tabIndex);
    };
    for (const auto index : chain) if (!available(index)) return nullptr;
    const QPointer<ProcessDock> owner(this);
    QPointer<QWidget> target = m_navigationPages[chain.front()];
    for (auto hop = chain.rbegin(); hop != chain.rend(); ++hop)
    {
        if (owner.isNull() || !available(*hop)) return nullptr;
        const auto tabs = m_navigationTabs[*hop];
        const auto widget = m_navigationPages[*hop];
        if (tabs->currentWidget() != widget.data())
            tabs->setCurrentWidget(widget.data()); // original currentChanged semantics stay intact
        if (owner.isNull() || tabs.isNull() || widget.isNull()
            || tabs->currentWidget() != widget.data() || !available(*hop)) return nullptr;
    }
    if (owner.isNull()) return nullptr;
    for (const auto index : chain)
    {
        if (!available(index) || m_navigationTabs[index]->currentWidget() != m_navigationPages[index].data())
            return nullptr;
    }
    return target.data();
}


void ProcessDock::initializeUi()
{
    // 根布局只容纳一个顶部 tab 控件。
    m_rootLayout = new QVBoxLayout(this);
    m_rootLayout->setContentsMargins(0, 0, 0, 0);
    m_rootLayout->setSpacing(0);

    m_sideTabWidget = new QTabWidget(this);
    m_sideTabWidget->setTabPosition(QTabWidget::North);
    m_sideTabWidget->setDocumentMode(true);
    m_sideTabWidget->setIconSize(SideTabIconSize);

    // 顶部页签使用内容自适应宽度，避免固定宽度导致不同字号/语言下被截断。
    // 页签字号不在局部 QSS 中设置，统一继承 Qt 默认应用字号。
    if (m_sideTabWidget->tabBar() != nullptr)
    {
        m_sideTabWidget->tabBar()->setExpanding(false);
        m_sideTabWidget->tabBar()->setUsesScrollButtons(true);
    }
    // 主Tab直接承接ADS方形工作区，只在这一层登记圆角内容的外围过渡。
    ks::ui::StyleSquarePageTabsFrame(m_sideTabWidget);

    // “进程列表”页是本模块核心页面。
    m_processListPage = new QWidget(this);
    m_processPageLayout = new QVBoxLayout(m_processListPage);
    // 四边6px留白由Tab框架统一提供；页内不再叠加第二层外围间距。
    m_processPageLayout->setContentsMargins(0, 0, 0, 0);
    m_processPageLayout->setSpacing(6);

    // 初始化上方控制栏和下方表格。
    initializeTopControls();
    initializeProcessActivityPanel();
    initializeProcessTable();
    initializeThreadPage();
    // 保留 ThreadTab 原数据构建与风险优先级，只让静态主题画刷在真正绘制时重新求值。
    m_threadTable->setProperty("ksword_preserve_custom_table_delegate", true);
    m_threadTable->setItemDelegate(new ThreadRowThemeDelegate(m_threadTable));
    initializeCrossViewPage();
    initializeCreateProcessPage();
    m_deepDetectionShell = new QWidget(m_sideTabWidget);
    registerNavigationTab(NavigationPage::DeepDetection, m_sideTabWidget, m_deepDetectionShell, blueTintedIcon(IconProcessMain));
    connect(m_sideTabWidget, &QTabWidget::currentChanged, this, [this] {
        if (m_sideTabWidget->currentWidget() == m_deepDetectionShell) ensureDetectionPane();
    });

    m_rootLayout->addWidget(m_sideTabWidget);
}

void ProcessDock::initializeTopControls()
{
    // 操作与指标保留单行密度，轻底面使控制区和曲线区更容易分辨。
    QWidget* const controlContainer = new QWidget(m_processListPage);
    ks::ui::StylePrimaryToolbar(controlContainer);
    QVBoxLayout* controlContainerLayout = new QVBoxLayout(controlContainer);
    controlContainerLayout->setContentsMargins(8, 4, 8, 4);
    controlContainerLayout->setSpacing(4);

    m_controlLayout = new ks::ui::FlowLayout(nullptr, 0, 8, 6);
    ks::i18n::LanguageManager& languageManager = ks::i18n::LanguageManager::instance();

    // 进程列表的低频设置集中放进一个可重复打开的非模态窗口，避免把顶部控制行撑得过长。
    m_processSettingsDialog = new QDialog(this, Qt::Dialog);
    m_processSettingsDialog->setModal(false);
    m_processSettingsDialog->setAttribute(Qt::WA_DeleteOnClose, false);
    ks::ui::StyleSecondaryWindow(m_processSettingsDialog);
    languageManager.bindWindowTitle(
        m_processSettingsDialog,
        QStringLiteral("process.dialog.settings.title"),
        QStringLiteral("进程列表设置"));
    m_processSettingsLayout = new QVBoxLayout(m_processSettingsDialog);
    ks::ui::StyleSecondaryContentLayout(m_processSettingsLayout);
    auto* settingsBody = new QWidget(m_processSettingsDialog);
    auto* bodyLayout = new QVBoxLayout(settingsBody);
    bodyLayout->setContentsMargins(0, 0, 0, 0);
    m_processSettingsLayout->addWidget(ks::ui::CreateSecondaryFormScroll(settingsBody, m_processSettingsDialog), 1);

    // 进程友好视图：
    // - 唯一复选框同时承担两种互斥视图的切换；
    // - 勾选为友好视图，取消勾选为参照 KswordARKLight 父子关系构建的树状视图。
    m_friendlyViewCheck = new QCheckBox(QStringLiteral("友好视图"), this);
    m_friendlyViewCheck->setChecked(true);
    // 悬停说明补充“进程树下点表头排序会改为列表”的入口与恢复方式，避免用户以为树状视图丢失。
    m_friendlyViewCheck->setToolTip(QStringLiteral("勾选：按应用、后台进程和系统分组（默认）；取消勾选：按父子进程关系显示进程树。进程树下点表头排序会改为列表，点表格上方的“回到进程树”可恢复。实时列表与历史快照使用同一显示方式；搜索时使用扁平结果。"));
    languageManager.bindText(
        m_friendlyViewCheck,
        QStringLiteral("process.toolbar.friendly"),
        QStringLiteral("友好视图"));
    languageManager.bindToolTip(
        m_friendlyViewCheck,
        QStringLiteral("process.tooltip.friendly"),
        QStringLiteral("勾选：按应用、后台进程和系统分组（默认）；取消勾选：按父子进程关系显示进程树。进程树下点表头排序会改为列表，点表格上方的“回到进程树”可恢复。实时列表与历史快照使用同一显示方式；搜索时使用扁平结果。"));

    // 视图模式下拉框：默认监视视图。
    // 项由 rebuildViewModeComboItems 统一生成：内置预设在前，用户自定义视图追加在后。
    m_viewModeCombo = new QComboBox(this);
    m_viewModeCombo->setObjectName(QStringLiteral("ProcessDockViewModeCombo"));
    loadCustomViewsFromSettings();
    rebuildViewModeComboItems();
    m_viewModeCombo->setToolTip("切换列视图预设；可在“选择列”里把当前列保存为自定义视图。");
    languageManager.bindToolTip(
        m_viewModeCombo,
        QStringLiteral("process.tooltip.view_mode"),
        QStringLiteral("切换列视图预设；可在“选择列”里把当前列保存为自定义视图。"));
    m_viewModeCombo->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    m_viewModeCombo->setMinimumContentsLength(8);
    m_viewModeCombo->setMaximumWidth(180);

    applyBlueComboBoxRuntimeStyle(m_viewModeCombo);

    // 开始/暂停按钮：按需求仅显示图标。
    m_startButton = new QPushButton(QIcon(IconStart), "", this);
    m_pauseButton = new QPushButton(QIcon(IconPause), "", this);
    KswordTheme::ApplyCompactIconButtonMetrics(m_startButton);
    KswordTheme::ApplyCompactIconButtonMetrics(m_pauseButton);
    m_startButton->setToolTip("开始周期性刷新进程列表，并同步记录进程活动");
    m_pauseButton->setToolTip("暂停周期性刷新进程列表，并同步停止记录");
    languageManager.bindToolTip(
        m_startButton,
        QStringLiteral("process.tooltip.start"),
        QStringLiteral("开始周期性刷新进程列表，并同步记录进程活动"));
    languageManager.bindToolTip(
        m_pauseButton,
        QStringLiteral("process.tooltip.pause"),
        QStringLiteral("暂停周期性刷新进程列表，并同步停止记录"));

    // 进程表刷新间隔：
    // - 该间隔只控制下方进程表格重绘频率，默认 2 秒；
    // - 后台监视和活动采样默认走 1 秒，避免表格渲染成本影响记录精度。
    //
    // 两个间隔都是带上下限的连续数值，因此用 QDoubleSpinBox 而不是
    // QLineEdit + QDoubleValidator：校验器只会静默吞掉不合法的按键，
    // 用户既看不到可用范围，也不知道自己为什么打不出想要的数；
    // 步进控件把范围、步长和单位一次性摆在界面上，还能用箭头/滚轮调。
    m_refreshLabel = new QLabel("列表刷新:", m_processSettingsDialog);
    languageManager.bindText(m_refreshLabel, QStringLiteral("process.label.refresh_interval"), QStringLiteral("列表刷新:"));
    m_tableRefreshIntervalSpin = new QDoubleSpinBox(m_processSettingsDialog);
    m_tableRefreshIntervalSpin->setDecimals(1);
    // 范围直接取自定时器实际使用的上下限常量，避免控件和 clamp 逻辑各说一套。
    m_tableRefreshIntervalSpin->setRange(
        static_cast<double>(ProcessTableMinimumIntervalMilliseconds) / 1000.0,
        static_cast<double>(ProcessTableMaximumIntervalMilliseconds) / 1000.0);
    m_tableRefreshIntervalSpin->setSingleStep(0.5);
    m_tableRefreshIntervalSpin->setSuffix(QStringLiteral(" s"));
    m_tableRefreshIntervalSpin->setValue(2.0);
    m_tableRefreshIntervalSpin->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
    // 关闭键盘跟踪：打字途中的半截数值不触发定时器重启，回车/失焦/步进才生效。
    m_tableRefreshIntervalSpin->setKeyboardTracking(false);
    m_tableRefreshIntervalSpin->setToolTip("只控制下方进程表格的刷新频率，可调 0.5~60 秒，默认 2 秒。");
    languageManager.bindToolTip(
        m_tableRefreshIntervalSpin,
        QStringLiteral("process.tooltip.table_interval"),
        QStringLiteral("只控制下方进程表格的刷新频率，可调 0.5~60 秒，默认 2 秒。"));

    // 活动采样间隔：
    // - 允许小数秒，默认 1s；
    // - 该间隔驱动后台监视刷新和活动记录采样。
    m_sampleIntervalLabel = new QLabel("采样间隔:", m_processSettingsDialog);
    languageManager.bindText(m_sampleIntervalLabel, QStringLiteral("process.label.sample_interval"), QStringLiteral("采样间隔:"));
    m_refreshIntervalSpin = new QDoubleSpinBox(m_processSettingsDialog);
    m_refreshIntervalSpin->setDecimals(2);
    m_refreshIntervalSpin->setRange(
        static_cast<double>(ActivityMinimumIntervalMilliseconds) / 1000.0,
        static_cast<double>(ActivityMaximumIntervalMilliseconds) / 1000.0);
    m_refreshIntervalSpin->setSingleStep(0.05);
    m_refreshIntervalSpin->setSuffix(QStringLiteral(" s"));
    m_refreshIntervalSpin->setValue(1.0);
    m_refreshIntervalSpin->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
    m_refreshIntervalSpin->setKeyboardTracking(false);
    m_refreshIntervalSpin->setToolTip("进程活动记录的采样间隔，可调 0.05~60 秒，默认 1 秒；间隔越小系统枚举开销越大。");
    languageManager.bindToolTip(
        m_refreshIntervalSpin,
        QStringLiteral("process.tooltip.sample_interval"),
        QStringLiteral("进程活动记录的采样间隔，可调 0.05~60 秒，默认 1 秒；间隔越小系统枚举开销越大。"));

    // 进程搜索框：
    // - 直接基于当前缓存做本地过滤，不额外触发系统查询；
    // - 切到“进程列表”页后会自动聚焦，支持直接键入搜索词。
    m_processSearchLineEdit = new QLineEdit(this);
    m_processSearchLineEdit->setClearButtonEnabled(true);
    m_processSearchLineEdit->setPlaceholderText("搜索 PID / 名称 / 路径 / 命令行 / 用户");
    m_processSearchLineEdit->setToolTip("切到进程列表页后可直接输入搜索词");
    languageManager.bindPlaceholder(
        m_processSearchLineEdit,
        QStringLiteral("process.placeholder.search"),
        QStringLiteral("搜索 PID / 名称 / 路径 / 命令行 / 用户"));
    languageManager.bindToolTip(
        m_processSearchLineEdit,
        QStringLiteral("process.tooltip.search"),
        QStringLiteral("切到进程列表页后可直接输入搜索词"));
    ks::ui::StyleSearchField(m_processSearchLineEdit);
    m_processSearchLineEdit->setMaximumWidth(320);

    // 内核对比开关：
    // - 勾选后每轮刷新额外请求 R0 进程列表；
    // - UI 会把“R0 有、R3 无”的进程按红色高亮显示；
    // - 默认开启：查隐藏是 ARK 的主用途，不该要求用户先找到这个开关。
    //   驱动未加载时 enumerateProcessesByR0Driver 走 openSilently 静默跳过，
    //   不会每轮触发 R0 权限提示；已退出进程的 CID 残骸也已在驱动侧过滤。
    //   开关保留，用户仍可关掉以省下每轮一次枚举 IOCTL。
    // Ksword 可恢复隐藏显示开关：
    // - 默认不显示 R0 标记隐藏的进程；
    // - 勾选后仍展示这些行，便于右键“取消隐藏”。
    m_showKswordHiddenProcessCheck = new QCheckBox(QStringLiteral("显示Ksword隐藏项"), m_processSettingsDialog);
    m_showKswordHiddenProcessCheck->setChecked(false);
    m_showKswordHiddenProcessCheck->setToolTip(QStringLiteral("显示由 R0 摘链后仍可通过内核扫描读取的 Ksword 隐藏项。"));
    languageManager.bindText(
        m_showKswordHiddenProcessCheck,
        QStringLiteral("process.toolbar.hidden"),
        QStringLiteral("显示Ksword隐藏项"));
    languageManager.bindToolTip(
        m_showKswordHiddenProcessCheck,
        QStringLiteral("process.tooltip.hidden"),
        QStringLiteral("显示由 R0 摘链后仍可通过内核扫描读取的 Ksword 隐藏项。"));

    m_activityBackgroundRecordCheck = new QCheckBox(QStringLiteral("后台保持刷新/记录"), m_processSettingsDialog);
    m_activityBackgroundRecordCheck->setToolTip(QStringLiteral("默认仅进程列表 Tab 显示时刷新和记录；勾选后切到其它 Tab 仍继续刷新并记录。"));
    languageManager.bindText(
        m_activityBackgroundRecordCheck,
        QStringLiteral("process.activity.background"),
        QStringLiteral("后台保持刷新/记录"));
    languageManager.bindToolTip(
        m_activityBackgroundRecordCheck,
        QStringLiteral("process.activity.tooltip.background"),
        QStringLiteral("默认仅进程列表 Tab 显示时刷新和记录；勾选后切到其它 Tab 仍继续刷新并记录。"));

    // 采集选项使用统一标签列，避免标签和输入框纵向交错占据整窗。
    auto* samplingSection = new QGroupBox(QStringLiteral("刷新与采样"), m_processSettingsDialog);
    ks::ui::StyleSecondarySection(samplingSection);
    auto* samplingForm = new QFormLayout(samplingSection);
    samplingForm->addRow(m_refreshLabel, m_tableRefreshIntervalSpin);
    samplingForm->addRow(m_sampleIntervalLabel, m_refreshIntervalSpin);
    samplingForm->addRow(QString(), m_activityBackgroundRecordCheck);
    m_listMethods = new ksword::detection::ProcessDetectionSelector(false, this);
    m_listMethods->onSelectionApplied([this] {
        ++m_detectionRevision;
        m_fastDetection = {};
        requestAsyncRefresh(true);
        rebuildTable();
    });
    ks::ui::StyleSecondaryForm(samplingForm, 120);
    bodyLayout->addWidget(samplingSection);

    // 渲染和可见性单独分区；控件实例与即时保存连接继续复用。
    auto* displaySection = new QGroupBox(QStringLiteral("显示与渲染"), m_processSettingsDialog);
    ks::ui::StyleSecondarySection(displaySection);
    auto* displayLayout = new QVBoxLayout(displaySection);
    displayLayout->setSpacing(12);
    displayLayout->addWidget(m_showKswordHiddenProcessCheck);
    m_processGpuEnabledCheck = new QCheckBox(m_processSettingsDialog);
    languageManager.bindText(m_processGpuEnabledCheck, QStringLiteral("process.settings.gpu_enabled"),
        QStringLiteral("启用进程列表 GPU 加速"));
    languageManager.bindToolTip(m_processGpuEnabledCheck, QStringLiteral("process.settings.gpu_tip"),
        QStringLiteral("立即切换并保存；GPU 不可用时自动使用软件绘制，保留列表和选择。"));
    QSettings renderingSettings; // 已有配置优先；旧环境开关仅作为尚未保存时的默认值。
    m_processGpuEnabledCheck->setChecked(renderingSettings.value(
        QStringLiteral("ProcessList/GpuAccelerationEnabled"),
        qEnvironmentVariable("KSWORD_PROCESS_LIST_GPU") == QStringLiteral("1")).toBool());
    m_processGpuStatusLabel = new QLabel(m_processSettingsDialog);
    m_processGpuStatusLabel->setWordWrap(true);
    m_processGpuStatusLabel->setMinimumWidth(0);
    m_processGpuStatusLabel->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    displayLayout->addWidget(m_processGpuEnabledCheck);
    displayLayout->addWidget(m_processGpuStatusLabel);
    bodyLayout->addWidget(displaySection);
    bodyLayout->addStretch(1);

    // 即时设置只有关闭入口，底部分隔线与内容区保持独立。
    auto* settingsFooter = new QWidget(m_processSettingsDialog);
    auto* settingsFooterLayout = new QHBoxLayout(settingsFooter);
    auto* settingsHint = new QLabel(QStringLiteral("修改即时生效"), settingsFooter);
    auto* settingsClose = new QPushButton(QStringLiteral("关闭"), settingsFooter);
    settingsFooterLayout->addWidget(settingsHint);
    settingsFooterLayout->addStretch(1);
    settingsFooterLayout->addWidget(settingsClose);
    ks::ui::NormalizeToolbarRow(settingsFooterLayout);
    ks::ui::StyleSecondaryFooter(settingsFooter);
    m_processSettingsLayout->addWidget(settingsFooter);
    connect(settingsClose, &QPushButton::clicked, m_processSettingsDialog, &QDialog::close);
    m_processSettingsDialog->resize(620, 480);

    // “选择列”入口：
    // - 列集合已经对齐任务管理器“详细信息”页，仅靠表头右键逐列勾选不便于批量增减；
    // - 这里提供与任务管理器一致的显式入口，表头右键菜单里也保留同名项。
    m_columnChooserButton = new QPushButton(QStringLiteral("选择列"), this);
    m_columnChooserButton->setToolTip(QStringLiteral("添加或移除进程列表中显示的列。"));
    languageManager.bindText(
        m_columnChooserButton,
        QStringLiteral("process.toolbar.column_chooser"),
        QStringLiteral("选择列"));
    languageManager.bindToolTip(
        m_columnChooserButton,
        QStringLiteral("process.tooltip.column_chooser"),
        QStringLiteral("添加或移除进程列表中显示的列。"));
    ks::ui::ApplyFlatButtonTheme(m_columnChooserButton,
        ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);

    // 进程列表设置入口：仅显示齿轮图标，具体选项在独立窗口中即时生效。
    m_processSettingsButton = new QPushButton(QIcon(QStringLiteral(":/Icon/process_settings.svg")), QString(), this);
    KswordTheme::ApplyCompactIconButtonMetrics(m_processSettingsButton);
    m_processSettingsButton->setToolTip(QStringLiteral("打开进程列表设置"));
    languageManager.bindToolTip(
        m_processSettingsButton,
        QStringLiteral("process.tooltip.settings"),
        QStringLiteral("打开进程列表设置"));

    m_listDetectionRefreshButton = new QPushButton(QIcon(IconRefresh), QString(), controlContainer);
    m_listDetectionRefreshButton->setObjectName(QStringLiteral("processListDetectionRefresh"));
    KswordTheme::ApplyCompactIconButtonMetrics(m_listDetectionRefreshButton);
    ks::ui::ShortcutRegistry::instance().setShortcutHint(QStringLiteral("app.refresh"),
        m_listDetectionRefreshButton, QStringLiteral("刷新进程列表，并运行所选隐藏进程检测方法。"));
    connect(m_listDetectionRefreshButton, &QPushButton::clicked, this, [this]() {
        requestAsyncRefresh(true);
    });

    // 显式独立图标动作共用实底和状态前景，避免悬停与主题切换后退回局部旧色。
    for (QPushButton* action : { m_startButton, m_pauseButton, m_processSettingsButton, m_listDetectionRefreshButton })
    {
        ks::ui::ApplyFlatButtonTheme(action,
            ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);
    }

    // 第一行按功能顺序排列，所有相邻控件统一使用布局的 8px 间距：
    // ① 枚举与视图：决定“列出哪些进程、怎么组织”；
    // ② 运行控制：开始/暂停/选择列/回调保护；
    // ③ 搜索；
    // ④ 活动记录：由 initializeProcessActivityPanel 插在搜索框之后；
    // ⑤ 齿轮入口与其它控件同间距，剩余空间留在整行尾端。
    m_controlLayout->addWidget(m_friendlyViewCheck);
    m_controlLayout->addWidget(m_viewModeCombo);
    m_controlLayout->addWidget(m_startButton);
    m_controlLayout->addWidget(m_pauseButton);
    m_controlLayout->addWidget(m_listDetectionRefreshButton);
    m_controlLayout->addWidget(m_columnChooserButton);
    m_controlLayout->addWidget(m_processSearchLineEdit);
    controlContainerLayout->addLayout(m_controlLayout);
    m_processPageLayout->addWidget(controlContainer);
    ks::ui::StylePrimaryCombo(m_viewModeCombo);
    ks::ui::StyleStandaloneInput(m_viewModeCombo);
}

void ProcessDock::initializeProcessActivityPanel()
{
    // 活动面板放在进程表上方：
    // - 不额外枚举进程，只消费每轮刷新后的 m_cacheByIdentity；
    // - 图表、时间轴和快照共享同一份有界样本缓存。
    m_activityPanelWidget = new QWidget(m_processListPage);
    m_activityPanelWidget->setObjectName(QStringLiteral("processActivityPanelWidget"));
    m_activityPanelWidget->setAutoFillBackground(false);
    m_activityPanelWidget->setAttribute(Qt::WA_StyledBackground, true);
    // 图表作为独立数据面，与下方表格共享层级；不修改图表内部的指标颜色。
    ks::ui::StylePrimaryContentPanel(m_activityPanelWidget);
    ks::i18n::LanguageManager& languageManager = ks::i18n::LanguageManager::instance();

    QVBoxLayout* panelLayout = new QVBoxLayout(m_activityPanelWidget);
    panelLayout->setContentsMargins(6, 6, 6, 6);
    panelLayout->setSpacing(5);

    m_activityClearButton = new QPushButton(QStringLiteral("清空"), m_activityPanelWidget);
    m_activityClearButton->setToolTip(QStringLiteral("清空当前刷新同步记录的进程活动样本。"));
    languageManager.bindText(m_activityClearButton, QStringLiteral("process.activity.clear"), QStringLiteral("清空"));
    languageManager.bindToolTip(
        m_activityClearButton,
        QStringLiteral("process.activity.tooltip.clear"),
        QStringLiteral("清空当前刷新同步记录的进程活动样本。"));
    ks::ui::ApplyFlatButtonTheme(m_activityClearButton,
        ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);

    m_activityHistoryModeCombo = new QComboBox(m_activityPanelWidget);
    m_activityHistoryModeCombo->addItem(QStringLiteral("不记录历史"), static_cast<int>(ActivityHistoryMode::None));
    m_activityHistoryModeCombo->addItem(QStringLiteral("全量留存"), static_cast<int>(ActivityHistoryMode::All));
    m_activityHistoryModeCombo->addItem(QStringLiteral("留存最近"), static_cast<int>(ActivityHistoryMode::Recent));
    languageManager.bindComboBoxItem(m_activityHistoryModeCombo, 0,
        QStringLiteral("process.activity.list_only"), QStringLiteral("不记录历史"));
    languageManager.bindComboBoxItem(m_activityHistoryModeCombo, 1,
        QStringLiteral("process.activity.history.all"), QStringLiteral("全量留存"));
    languageManager.bindComboBoxItem(m_activityHistoryModeCombo, 2,
        QStringLiteral("process.activity.history.recent"), QStringLiteral("留存最近"));
    m_activityHistoryModeCombo->setCurrentIndex(2);
    ks::ui::StylePrimaryCombo(m_activityHistoryModeCombo);
    ks::ui::StyleStandaloneInput(m_activityHistoryModeCombo);
    languageManager.bindToolTip(m_activityHistoryModeCombo,
        QStringLiteral("process.activity.history.tooltip.mode"),
        QStringLiteral("选择历史留存方式；不记录历史仅停止新增记录，全量留存不限制采样数量。"));

    m_activityHistoryLimitSpin = new QSpinBox(m_activityPanelWidget);
    m_activityHistoryLimitSpin->setRange(1, std::numeric_limits<int>::max());
    m_activityHistoryLimitSpin->setValue(50);
    m_activityHistoryLimitSpin->setKeyboardTracking(false);
    m_activityHistoryLimitSpin->setMaximumWidth(120);
    // 数字与单位使用明确的主题文字/表面角色，不能依赖父级输入框颜色继承。
    ks::ui::BindSpinBoxTheme(m_activityHistoryLimitSpin);
    ks::ui::StyleStandaloneInput(m_activityHistoryLimitSpin);
    m_activityHistoryLimitSpin->setSuffix(QStringLiteral(" 次"));
    languageManager.bindSuffix(m_activityHistoryLimitSpin,
        QStringLiteral("process.activity.history.count_suffix"), QStringLiteral(" 次"));
    m_activityHistoryLimitSpin->setToolTip(QStringLiteral("保留最近的采样次数，默认 50 次；减少次数会立即移除更早的历史样本。"));
    languageManager.bindToolTip(m_activityHistoryLimitSpin,
        QStringLiteral("process.activity.history.tooltip.limit"),
        QStringLiteral("保留最近的采样次数，默认 50 次；减少次数会立即移除更早的历史样本。"));

    // 指标按钮必须可独立开关：
    // - 默认全部点亮，用户打开页面即可看到 CPU/内存/磁盘/网络/GPU 全部曲线；
    // - 后续可以按需关闭单项指标，避免曲线过密。
    auto createMetricButton =
        [this](const QString& text, const bool checkedByDefault)
        {
            QPushButton* button = new QPushButton(text, m_activityPanelWidget);
            button->setCheckable(true);
            button->setChecked(checkedByDefault);
            // 指标是独立开关而非互斥分段；保留 checked 语义，共用工具按钮状态。
            ks::ui::ApplyFlatButtonTheme(button,
                ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);
            button->setToolTip(QStringLiteral("切换该指标是否绘制在上方百分比折线图中。"));
            return button;
        };
    m_activityCpuButton = createMetricButton(QStringLiteral("CPU"), true);
    m_activityMemoryButton = createMetricButton(QStringLiteral("内存"), true);
    m_activityDiskButton = createMetricButton(QStringLiteral("磁盘"), true);
    m_activityNetworkButton = createMetricButton(QStringLiteral("网络"), true);
    m_activityGpuButton = createMetricButton(QStringLiteral("GPU"), true);
    languageManager.bindText(m_activityCpuButton, QStringLiteral("process.activity.metric.cpu"), QStringLiteral("CPU"));
    languageManager.bindText(m_activityMemoryButton, QStringLiteral("process.activity.metric.memory"), QStringLiteral("内存"));
    languageManager.bindText(m_activityDiskButton, QStringLiteral("process.activity.metric.disk"), QStringLiteral("磁盘"));
    languageManager.bindText(m_activityNetworkButton, QStringLiteral("process.activity.metric.network"), QStringLiteral("网络"));
    languageManager.bindText(m_activityGpuButton, QStringLiteral("process.activity.metric.gpu"), QStringLiteral("GPU"));
    for (QPushButton* metricButton : {
             m_activityCpuButton,
             m_activityMemoryButton,
             m_activityDiskButton,
             m_activityNetworkButton,
             m_activityGpuButton })
    {
        languageManager.bindToolTip(
            metricButton,
            QStringLiteral("process.activity.tooltip.metric"),
            QStringLiteral("切换该指标是否绘制在上方百分比折线图中。"));
    }

    // 准星按钮放在“网络/GPU”等时间轴指标按钮右侧：
    // - 交互与窗口页拾取按钮一致，必须按住拖到目标窗口后松开；
    // - 释放后不打开窗口详情，而是按目标窗口所属 PID 过滤进程列表并打开进程详情。
    auto* processPickerButton = new ks::ui::WindowTargetPickerButton(m_activityPanelWidget);
    processPickerButton->setIcon(QIcon(IconWindowPickerTarget));
    KswordTheme::ApplyCompactIconButtonMetrics(processPickerButton);
    // 拾取属于工具栏独立动作，不能使用透明常态把图标直接压在工具面上。
    ks::ui::ApplyFlatButtonTheme(processPickerButton,
        ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);
    processPickerButton->setToolTip(QStringLiteral("拖拽准星定位进程；按住 Ctrl 松开可预览并选择该位置的窗口"));
    languageManager.bindToolTip(
        processPickerButton,
        QStringLiteral("process.activity.tooltip.picker"),
        QStringLiteral("拖拽准星定位进程；按住 Ctrl 松开可预览并选择该位置的窗口"));
    processPickerButton->setPickCallback([this](quintptr hwndValue) {
        handleProcessWindowPicked(hwndValue);
    });
    m_activityProcessPickerButton = processPickerButton;

    QLabel* activityDisplayLabel = new QLabel(QStringLiteral("显示:"), m_activityPanelWidget);
    languageManager.bindText(
        activityDisplayLabel,
        QStringLiteral("process.activity.display"),
        QStringLiteral("显示:"));

    // 活动控制项并入顶部控制行，图表面板只保留图表本身，省下一整行垂直空间。
    // 历史留存方式直接放在图表上方，数量输入仅在“留存最近”模式显示。
    for (QWidget* const activityControlWidget : {
             static_cast<QWidget*>(m_activityClearButton),
             static_cast<QWidget*>(m_activityHistoryModeCombo),
             static_cast<QWidget*>(m_activityHistoryLimitSpin),
             static_cast<QWidget*>(activityDisplayLabel),
             static_cast<QWidget*>(m_activityCpuButton),
             static_cast<QWidget*>(m_activityMemoryButton),
             static_cast<QWidget*>(m_activityDiskButton),
             static_cast<QWidget*>(m_activityNetworkButton),
             static_cast<QWidget*>(m_activityGpuButton),
             static_cast<QWidget*>(m_activityProcessPickerButton) })
    {
        m_controlLayout->addWidget(activityControlWidget);
    }
    m_controlLayout->addWidget(m_listMethods);
    m_controlLayout->addWidget(m_processSettingsButton);
    // 所有活动控件插入后按整行对齐，不依赖各类型不同的默认 sizeHint。
    ks::ui::NormalizeToolbarLayout(m_controlLayout);

    m_activityChartWidget = new ProcessActivityChartWidget(this, m_activityPanelWidget);
    m_activityChartWidget->setToolTip(QString());

    m_activityTimelineSlider = new ProcessActivityTimelineSlider(this, m_activityPanelWidget);
    m_activityTimelineSlider->setRange(0, 0);
    m_activityTimelineSlider->setValue(0);
    m_activityTimelineSlider->setVisible(false);

    // createTableStateRow：
    // - 用途：在曲线下方创建一条“状态文字 + 恢复按钮”的状态行，默认隐藏；
    // - 传入：labelOut/buttonOut 接收新建的文字与按钮，iconPath 为按钮图标，buttonTone 为按钮语义色；
    // - 返回：状态行容器；按钮文字与悬停说明由调用方用词条绑定，显示时机由 refreshProcessTableStateRows 决定。
    const auto createTableStateRow =
        [this](
            QLabel*& labelOut,
            QPushButton*& buttonOut,
            const char* const iconPath,
            const ks::ui::FlatButtonTone buttonTone) -> QWidget*
        {
            // row/rowLayout：状态行容器与水平布局，外边距交给活动面板统一提供。
            QWidget* const row = new QWidget(m_activityPanelWidget);
            QHBoxLayout* const rowLayout = new QHBoxLayout(row);
            rowLayout->setContentsMargins(0, 0, 0, 0);

            // labelOut：状态文字。语义状态色由全局样式块下发，控件不另写颜色样式；
            // 自动换行保证窄窗时换行显示，不把面板撑宽。
            labelOut = new QLabel(row);
            labelOut->setWordWrap(true);
            labelOut->setMinimumWidth(0);
            labelOut->setTextInteractionFlags(Qt::NoTextInteraction);
            labelOut->setAlignment(Qt::AlignLeft | Qt::AlignVCenter);
            labelOut->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
            ks::ui::ApplyStatusRole(labelOut, ks::ui::StatusRole::Info);

            // buttonOut：恢复按钮，图标与文字同时显示，主题沿用共享实底按钮。
            buttonOut = new QPushButton(QIcon(QString::fromLatin1(iconPath)), QString(), row);
            ks::ui::ApplyFlatButtonTheme(buttonOut, buttonTone, ks::ui::FlatButtonAppearance::Solid);

            // 文字占剩余宽度、按钮靠右；同排单行控件按工具行统一高度对齐。
            rowLayout->addWidget(labelOut, 1);
            rowLayout->addWidget(buttonOut, 0);
            ks::ui::NormalizeToolbarRow(rowLayout);
            row->setVisible(false);
            return row;
        };

    // 历史快照状态行：
    // - 点曲线上的历史时刻后，进程表停在该时刻；这里用一行文字说明正在看哪个时刻；
    // - 右侧“回到实时”是本行的主动作，使用强调色，点击后恢复跟随最新数据。
    m_activitySnapshotStatusRow = createTableStateRow(
        m_activitySnapshotLabel,
        m_activityResumeLiveButton,
        IconStart,
        ks::ui::FlatButtonTone::Accent);
    // 快照期间曲线窗口停在点选时的位置（最新样本在窗口右侧之外），悬停说明不承诺“点最右端回到实时”。
    languageManager.bindToolTip(
        m_activitySnapshotLabel,
        QStringLiteral("process.activity.snapshot.status_tip"),
        QStringLiteral("后台仍在采样，曲线停在点选时的位置。点曲线其它位置可切换时刻。"));
    languageManager.bindText(
        m_activityResumeLiveButton,
        QStringLiteral("process.activity.snapshot.resume_live"),
        QStringLiteral("回到实时"));
    languageManager.bindToolTip(
        m_activityResumeLiveButton,
        QStringLiteral("process.activity.snapshot.resume_live_tip"),
        QStringLiteral("进程表恢复显示最新数据，并继续跟随刷新。"));

    // 表头排序列表状态行：
    // - 进程树下点表头排序会改为列表显示，友好视图复选框保持不变；
    // - 这里说明当前是列表，并提供“回到进程树”一键恢复。
    m_processFlatListStateRow = createTableStateRow(
        m_processFlatListStateLabel,
        m_processRestoreTreeButton,
        ":/Icon/process_tree.svg",
        ks::ui::FlatButtonTone::Neutral);
    languageManager.bindText(
        m_processFlatListStateLabel,
        QStringLiteral("process.view.flat_by_header_sort"),
        QStringLiteral("点表头排序后，进程树已改为列表显示。"));
    languageManager.bindText(
        m_processRestoreTreeButton,
        QStringLiteral("process.view.restore_tree"),
        QStringLiteral("回到进程树"));
    languageManager.bindToolTip(
        m_processRestoreTreeButton,
        QStringLiteral("process.view.restore_tree_tip"),
        QStringLiteral("取消表头排序，恢复按父子关系显示的进程树。"));

    // 曲线在上，两条状态行紧贴曲线下方，正好位于进程表上方。
    panelLayout->addWidget(m_activityChartWidget);
    panelLayout->addWidget(m_activitySnapshotStatusRow);
    panelLayout->addWidget(m_processFlatListStateRow);
    m_processPageLayout->addWidget(m_activityPanelWidget, 0);
}

void ProcessDock::handleProcessWindowPicked(quintptr hwndValue)
{
    kLogEvent pickEvent;
    HWND rawWindowHandle = reinterpret_cast<HWND>(hwndValue);
    HWND rootWindowHandle = rawWindowHandle != nullptr ? ::GetAncestor(rawWindowHandle, GA_ROOT) : nullptr;
    HWND targetWindowHandle = rawWindowHandle != nullptr ? rawWindowHandle : rootWindowHandle;
    if (targetWindowHandle == nullptr || ::IsWindow(targetWindowHandle) == FALSE)
    {
        warn << pickEvent
            << "[ProcessDock] 进程准星拾取失败：WindowFromPoint 未命中有效窗口。"
            << eol;
        QMessageBox::information(
            this,
            QStringLiteral("进程拾取"),
            QStringLiteral("未命中可用窗口，请重试。"));
        return;
    }

    // 优先解析原始窗口 PID；异常时再用根窗口 PID 兜底，贴近窗口页拾取体验。
    DWORD targetPid = 0;
    DWORD targetTid = ::GetWindowThreadProcessId(targetWindowHandle, &targetPid);
    if ((targetPid == 0 || targetTid == 0) && rootWindowHandle != nullptr && rootWindowHandle != targetWindowHandle)
    {
        targetWindowHandle = rootWindowHandle;
        targetPid = 0;
        targetTid = ::GetWindowThreadProcessId(targetWindowHandle, &targetPid);
    }

    const quint64 targetHwndValue = static_cast<quint64>(reinterpret_cast<quintptr>(targetWindowHandle));
    if (targetPid == 0)
    {
        warn << pickEvent
            << "[ProcessDock] 进程准星拾取失败：无法解析目标窗口 PID, hwnd=0x"
            << std::hex
            << targetHwndValue
            << std::dec
            << eol;
        QMessageBox::warning(
            this,
            QStringLiteral("进程拾取"),
            QStringLiteral("无法读取目标窗口所属进程 PID。"));
        return;
    }

    // 切回实时表格：用户拖窗口定位的是当前系统进程，历史快照表格不应继续覆盖实时列表。
    // 与工具栏 ▶、状态行“回到实时”共用同一段恢复逻辑。
    resumeProcessActivityLiveTimeline();

    // 设置进程列表筛选器为 PID：
    // - 直接写入顶部搜索框，复用现有过滤逻辑和 UI 可见状态；
    // - blockSignals 后手动 rebuild，避免历史状态切换时重复重建。
    if (m_processSearchLineEdit != nullptr)
    {
        QSignalBlocker blocker(m_processSearchLineEdit);
        m_processSearchLineEdit->setText(QStringLiteral("pid:%1").arg(static_cast<qulonglong>(targetPid)));
    }
    // 优先把目标 PID 对应行设为重建后的当前行，筛选后用户能直接看到定位结果。
    m_trackedSelectedIdentityKey.clear();
    m_trackedSelectedIdentityKeys.clear();
    for (const auto& cachePair : m_cacheByIdentity)
    {
        if (cachePair.second.record.pid == targetPid)
        {
            m_trackedSelectedIdentityKey = cachePair.first;
            m_trackedSelectedIdentityKeys.push_back(cachePair.first);
            break;
        }
    }
    rebuildTable();
    updateProcessActivityStatusLabel();

    info << pickEvent
        << "[ProcessDock] 进程准星拾取成功, hwnd=0x"
        << std::hex
        << targetHwndValue
        << std::dec
        << ", pid="
        << targetPid
        << ", tid="
        << targetTid
        << "，已设置进程列表筛选器并打开进程详情。"
        << eol;
    openProcessDetailWindowByPid(static_cast<std::uint32_t>(targetPid));
}

QTableView* ProcessDock::createProcessTable(QWidget* parent, ProcessTableModel*& model, QSortFilterProxyModel*& proxy)
{
    // 进程列表迁移到 QTableView + FlatTableModel：
    // - 行数据只保存在模型的轻量 ProcessTableRow 中；
    // - 每轮刷新通过稳定行键增量发布删除/插入/重排/数据变化，避免 reset 整张表；
    // - 树状视图仍通过 Name 列缩进文本模拟，保持旧外观和交互语义。
    // 列表头文本、i18n 键与 TableColumn 枚举必须严格一一对应，否则整张表的列会错位。
    // TableColumn 是私有嵌套枚举，无法在表定义处做编译期断言，这里在启动路径上兜底自检。
    if (ProcessTableHeaders.size() != static_cast<int>(TableColumn::Count) ||
        ProcessTableHeaderKeyCount != static_cast<std::size_t>(TableColumn::Count))
    {
        kLogEvent logEvent;
        err << logEvent
            << "[ProcessDock] 列定义不一致：headerTextCount=" << ProcessTableHeaders.size()
            << ", headerKeyCount=" << ProcessTableHeaderKeyCount
            << ", columnCount=" << static_cast<int>(TableColumn::Count)
            << eol;
    }

    auto* renderingTable = new ks::process_ui::ProcessGpuTableView(parent, m_processGpuEnabledCheck->isChecked());
    // 主进程列表需要冻结列、快照及对比，保持完整操作栏。
    ks::ui::SetTableActionBarMode(renderingTable, ks::ui::TableActionBarMode::Full);
    connect(m_processGpuEnabledCheck, &QCheckBox::toggled, renderingTable, [renderingTable](bool enabled)
    {
        renderingTable->setGpuAccelerationEnabled(enabled);
    });
    // 进程列表跟随全局平滑滚动设置，GPU 与回退视口不单独禁用缓动。

    std::vector<ProcessTableModel::ColumnSpec> columnSpecs;
    columnSpecs.reserve(static_cast<std::size_t>(TableColumn::Count));
    for (int columnIndex = 0; columnIndex < static_cast<int>(TableColumn::Count); ++columnIndex)
    {
        ProcessTableModel::ColumnSpec columnSpec{};
        columnSpec.headerText = ProcessTableHeaders.at(columnIndex);
        columnSpec.alignment = (columnIndex == toColumnIndex(TableColumn::IsAdmin))
            ? (Qt::AlignCenter | Qt::AlignVCenter)
            : (Qt::AlignLeft | Qt::AlignVCenter);
        columnSpecs.push_back(std::move(columnSpec));
    }
    model = new ProcessTableModel(
        std::move(columnSpecs),
        [this](const ProcessTableRow& tableRow, const int column, const int role) -> QVariant
        {
            return processTableData(tableRow, column, role);
        },
        renderingTable,
        [](const ProcessTableRow& tableRow, const int) -> Qt::ItemFlags
        {
            // Inputs: one ProcessTableRow and the requested column.
            // Processing: group headers are display-only; application aggregates are selectable batch targets.
            // Return: item flags used by Qt selection and context menu targeting.
            return tableRow.rowKind == ProcessDock::ProcessTableRowKind::GroupHeader
                ? Qt::ItemIsEnabled
                : (Qt::ItemIsEnabled | Qt::ItemIsSelectable);
        },
        [](const ProcessTableRow& tableRow) -> std::string
        {
            if (tableRow.rowKind == ProcessDock::ProcessTableRowKind::Process)
            {
                return std::string("process:") + tableRow.identityKey;
            }
            return std::string("synthetic:")
                + std::to_string(static_cast<int>(tableRow.rowKind))
                + ":"
                + tableRow.expansionKey.toUtf8().toStdString();
        });
    proxy = new ProcessTableSortProxy(renderingTable);
    proxy->setSourceModel(model);
    static_cast<ProcessTableSortProxy*>(proxy)->setHeaderTexts(ProcessTableHeaders);
    renderingTable->setModel(proxy);
    // FlatTableModel already translates DisplayRole/headers on demand; its
    // readonly cells must not be walked by runtime compatibility translation.
    model->setProperty("ks_i18n_preserve_model_data", true);
    renderingTable->setProperty("ks_i18n_preserve_model_data", true);
    renderingTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    // 选择模式：
    // - 普通左键仍保持单行焦点；
    // - 按住 Ctrl 左键点击时由 Qt 进入复选式多选/取消选择；
    // - 右键菜单会读取所有已选行并批量执行动作。
    renderingTable->setSelectionMode(QAbstractItemView::ExtendedSelection);
    renderingTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    // “CPU 核心”列会按真实逻辑处理器数量保留完整内容宽度：
    // - 表格水平方向忽略内容 sizeHint，避免列宽经页面布局反向撑大 ProcessDock；
    // - 超出 viewport 的列统一交给表格底部横向滚动条，不压缩逐核心扇形。
    renderingTable->setSizeAdjustPolicy(QAbstractScrollArea::AdjustIgnored);
    renderingTable->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Expanding);
    renderingTable->setHorizontalScrollBarPolicy(Qt::ScrollBarAsNeeded);
    renderingTable->setHorizontalScrollMode(QAbstractItemView::ScrollPerPixel);
    // 按像素滚动可让滚轮和触控板事件在到达时立刻推进 viewport，
    // 避免固定行高表格把输入聚合为较大的逐项跳动。
    renderingTable->setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);
    renderingTable->setSortingEnabled(true);
    renderingTable->setAlternatingRowColors(true);
    renderingTable->setItemDelegate(new ProcessRowHighlightDelegate(
        renderingTable,
        toColumnIndex(TableColumn::CpuCore)));
    renderingTable->setProperty("ksword_preserve_custom_table_delegate", true);
    renderingTable->setShowGrid(false);
    renderingTable->setWordWrap(false);
    renderingTable->setCornerButtonEnabled(false);
    // 全局 TableColumnAutoFit 会在首次显示/尺寸变化时尽量把普通列压入 viewport；
    // 逐核心列或用户手动拖宽后的溢出宽度由上面的按需横向滚动承接。
    if (QScrollBar* verticalScrollBar = renderingTable->verticalScrollBar())
    {
        verticalScrollBar->setSingleStep(12);
    }

    // 表头支持拖动、右键显示/隐藏列。
    if (QHeaderView* verticalHeader = renderingTable->verticalHeader())
    {
        verticalHeader->setVisible(false);
        verticalHeader->setSectionResizeMode(QHeaderView::Fixed);
        verticalHeader->setDefaultSectionSize(24);
    }
    QHeaderView* headerView = renderingTable->horizontalHeader();
    headerView->setSectionsMovable(true);
    headerView->moveSection(headerView->visualIndex(toColumnIndex(TableColumn::DetectionResult)), 2);
    headerView->moveSection(headerView->visualIndex(toColumnIndex(TableColumn::DetectionMethods)), 3);
    // 复用工作集/提交大小列，放在旧 RAM 的位置；保留逻辑索引以兼容保存的列配置。
    headerView->moveSection(headerView->visualIndex(toColumnIndex(TableColumn::WorkingSet)),
        toColumnIndex(TableColumn::Ram));
    headerView->moveSection(headerView->visualIndex(toColumnIndex(TableColumn::CommitSize)),
        toColumnIndex(TableColumn::Ram) + 1);
    headerView->setStretchLastSection(false);
    // 表头底色和圆角由共享外壳负责，保留原列尺寸、菜单和排序行为。
    ks::ui::ApplyTablePresentation(renderingTable);

    return renderingTable;
}

void ProcessDock::initializeProcessTable()
{
    m_processTable = createProcessTable(this, m_processTableModel, m_processSortProxy);
    m_processTable->setContextMenuPolicy(Qt::CustomContextMenu);
    m_processTable->horizontalHeader()->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(m_processGpuEnabledCheck, &QCheckBox::toggled, this, [this](bool enabled) {
        QSettings().setValue(QStringLiteral("ProcessList/GpuAccelerationEnabled"), enabled);
        updateProcessRenderingStatus();
    });
    updateProcessRenderingStatus();
    ks::ui::RegisterCompleteExportTableProducer(m_processTable, [guard = QPointer<ProcessDock>(this)]()
    { return guard ? guard->makeProcessCompleteExportTable() : ks::ui::CompleteExportPublishedTable{}; });

    // 列布局配置必须在首次套用视图预设之前读入：
    // applyViewMode 会在铺完预设后叠加用户覆盖，顺序反了会让自定义列在启动时被冲掉。
    loadProcessColumnLayoutFromSettings();

    applyDefaultColumnWidths();
    applyViewMode(ViewMode::Monitor);
    m_lastProcessDetailDemandFlags = currentProcessDetailDemandFlags();
    applyAdaptiveColumnWidths();
    m_processPageLayout->addWidget(m_processTable, 1);
    // 统一列表骨架：判定筛选标签（进工具行）、下一步动作栏与页底摘要行（在表格下方）。
    initializeProcessVerdictUi();

    // 满足需求 3.1：侧边栏 Tab 中包含“进程列表”页签。
    registerNavigationTab(NavigationPage::List, m_sideTabWidget, m_processListPage, blueTintedIcon(IconProcessMain));
    m_sideTabWidget->setCurrentIndex(0);
    refreshSideTabIconContrast();
}

void ProcessDock::initializeCreateProcessPage()
{
    m_createProcessPage = new QWidget(this);
    applyTransparentContainerStyle(m_createProcessPage);
    m_createProcessPageLayout = new QVBoxLayout(m_createProcessPage);
    m_createProcessPageLayout->setContentsMargins(6, 6, 6, 6);
    m_createProcessPageLayout->setSpacing(6);

    auto* workspace = new ks::ui::ParameterWorkspace(m_createProcessPage, 600);
    workspace->useWideParameterLayout(60);
    m_createProcessPageLayout->addWidget(workspace);
    QVBoxLayout* contentLayout = workspace->parameters();
    QWidget* contentWidget = contentLayout->parentWidget();

    const QString inputStyle = buildBlueLineEditStyle();
    const QString buttonStyle = buildBlueButtonStyle(false);

    // 每次重建页面前先清空位标志复选框缓存，避免重复初始化导致悬空指针。
    m_creationFlagChecks.clear();
    m_startupFlagChecks.clear();
    m_startupFillAttributeChecks.clear();
    m_tokenDesiredAccessChecks.clear();

    // buildBitmaskCheckGroup 作用：
    // - 根据“标志定义列表”自动生成复选框分组；
    // - 每个复选框通过 Qt Property 保存 flagValue/flagName，后续可统一做组合计算。
    const auto buildBitmaskCheckGroup =
        [](
            QWidget* parentWidget,
            const QString& groupTitle,
            const std::vector<BitmaskFlagDefinition>& definitionList,
            std::vector<QCheckBox*>* outputCheckBoxList) -> QGroupBox*
    {
        QGroupBox* groupBox = new QGroupBox(groupTitle, parentWidget);
        ks::ui::StyleParameterSection(groupBox);
        QGridLayout* groupLayout = new QGridLayout(groupBox);
        groupLayout->setContentsMargins(6, 6, 6, 6);
        groupLayout->setHorizontalSpacing(10);
        groupLayout->setVerticalSpacing(4);

        const int columnCount = 2;
        for (std::size_t index = 0; index < definitionList.size(); ++index)
        {
            const BitmaskFlagDefinition& definition = definitionList[index];
            QCheckBox* flagCheck = new QCheckBox(QString::fromUtf8(definition.nameText), groupBox);
            flagCheck->setProperty("flagValue", static_cast<qulonglong>(definition.value));
            flagCheck->setProperty("flagName", QString::fromUtf8(definition.nameText));
            flagCheck->setToolTip(
                QStringLiteral("%1\n值: 0x%2\n说明: %3")
                .arg(QString::fromUtf8(definition.nameText))
                .arg(QString::number(static_cast<qulonglong>(definition.value), 16).toUpper())
                .arg(QString::fromUtf8(definition.descriptionText)));

            const int row = static_cast<int>(index / static_cast<std::size_t>(columnCount));
            const int col = static_cast<int>(index % static_cast<std::size_t>(columnCount));
            groupLayout->addWidget(flagCheck, row, col);

            if (outputCheckBoxList != nullptr)
            {
                outputCheckBoxList->push_back(flagCheck);
            }
        }
        return groupBox;
    };

    // 1) 创建方式 + 令牌来源配置。
    QGroupBox* methodGroup = new QGroupBox("创建方式 / 令牌来源", contentWidget);
    ks::ui::StyleParameterSection(methodGroup);
    QFormLayout* methodLayout = new QFormLayout(methodGroup);
    methodLayout->setHorizontalSpacing(8);
    methodLayout->setVerticalSpacing(6);
    m_createMethodCombo = new QComboBox(methodGroup);
    m_createMethodCombo->addItem("CreateProcessW");
    m_createMethodCombo->addItem("CreateProcessAsTokenW (内部使用 CreateProcessAsUserW + fallback)");
    ks::ui::StylePrimaryCombo(m_createMethodCombo);
    m_createMethodCombo->setCurrentIndex(0);
    m_createMethodCombo->setToolTip("默认直接调用 CreateProcessW；切换到 Token 模式时会按 PID 打开并调整令牌。");

    m_tokenSourcePidEdit = new QLineEdit("0", methodGroup);
    m_tokenDesiredAccessEdit = new QLineEdit("0x00000FAB", methodGroup);
    m_tokenDuplicatePrimaryCheck = new QCheckBox("DuplicateTokenEx 成 PrimaryToken", methodGroup);
    m_tokenDuplicatePrimaryCheck->setChecked(true);
    m_tokenSourcePidEdit->setStyleSheet(inputStyle);
    m_tokenDesiredAccessEdit->setStyleSheet(inputStyle);

    // 方法选择区域补充中文语义，避免只看英文 API 名不易理解。
    // 长标签在列宽不足时由表单换行，字段保留原对象及已有业务连接。
    methodLayout->addRow(new QLabel("API（创建方式）:", methodGroup), m_createMethodCombo);
    methodLayout->addRow(new QLabel("源 PID（令牌来源进程）:", methodGroup), m_tokenSourcePidEdit);
    methodLayout->addRow(new QLabel("令牌访问掩码（DesiredAccess）:", methodGroup), m_tokenDesiredAccessEdit);
    methodLayout->addRow(m_tokenDuplicatePrimaryCheck);

    // Token DesiredAccess 位标志勾选区：
    // - 覆盖最常见 TOKEN_* / 标准权限 / GENERIC_*；
    // - 用户可通过勾选组合，自动拼出访问掩码。
    QGroupBox* tokenAccessGroup = buildBitmaskCheckGroup(
        methodGroup,
        "Token DesiredAccess 位标志组合",
        TokenDesiredAccessDefinitions,
        &m_tokenDesiredAccessChecks);
    methodLayout->addRow(ks::ui::FoldParameterSection(tokenAccessGroup));
    contentLayout->addWidget(methodGroup);

    // 2) CreateProcessW 基础参数。
    QGroupBox* basicGroup = new QGroupBox("CreateProcessW 参数（全部可选 Null）", contentWidget);
    ks::ui::StyleParameterSection(basicGroup);
    QGridLayout* basicLayout = new QGridLayout(basicGroup);
    basicLayout->setHorizontalSpacing(8);
    basicLayout->setVerticalSpacing(6);

    m_useApplicationNameCheck = new QCheckBox("启用 lpApplicationName（应用程序路径）", basicGroup);
    m_useCommandLineCheck = new QCheckBox("启用 lpCommandLine（命令行参数）", basicGroup);
    m_useCurrentDirectoryCheck = new QCheckBox("启用 lpCurrentDirectory（当前工作目录）", basicGroup);
    m_useEnvironmentCheck = new QCheckBox("启用 lpEnvironment（环境变量块）", basicGroup);
    m_environmentUnicodeCheck = new QCheckBox("环境块按 Unicode 传递（CREATE_UNICODE_ENVIRONMENT）", basicGroup);
    m_inheritHandleCheck = new QCheckBox("bInheritHandles（是否继承句柄）=TRUE", basicGroup);

    m_applicationNameEdit = new QLineEdit(basicGroup);
    m_applicationBrowseButton = new QPushButton("浏览…", basicGroup);
    m_commandLineEdit = new QLineEdit(basicGroup);
    m_currentDirectoryEdit = new QLineEdit(basicGroup);
    m_currentDirectoryBrowseButton = new QPushButton("浏览…", basicGroup);
    auto* environmentEditor = new CodeTextEdit(basicGroup);
    environmentEditor->setSyntaxLanguage(CodeTextEdit::SyntaxLanguage::PlainText);
    environmentEditor->setLineNumbersVisible(false);
    environmentEditor->setCompactMode(true);
    m_environmentEditor = environmentEditor;
    m_creationFlagsEdit = new QLineEdit("0x00000000", basicGroup);
    m_environmentEditor->setPlaceholderText("每行一个 KEY=VALUE，留空则为 null。");
    m_environmentEditor->setFixedHeight(72);

    m_applicationNameEdit->setStyleSheet(inputStyle);
    m_commandLineEdit->setStyleSheet(inputStyle);
    m_currentDirectoryEdit->setStyleSheet(inputStyle);
    m_environmentEditor->setStyleSheet(inputStyle);
    m_creationFlagsEdit->setStyleSheet(inputStyle);
    m_applicationBrowseButton->setStyleSheet(buttonStyle);
    m_currentDirectoryBrowseButton->setStyleSheet(buttonStyle);

    m_useApplicationNameCheck->setChecked(false);
    m_useCommandLineCheck->setChecked(false);
    m_useCurrentDirectoryCheck->setChecked(false);
    m_useEnvironmentCheck->setChecked(false);
    m_environmentUnicodeCheck->setChecked(true);

    basicLayout->setColumnStretch(0, 1);
    basicLayout->addWidget(m_useApplicationNameCheck, 0, 0, 1, 2);
    basicLayout->addWidget(m_applicationNameEdit, 1, 0);
    basicLayout->addWidget(m_applicationBrowseButton, 1, 1);
    basicLayout->addWidget(m_useCommandLineCheck, 2, 0, 1, 2);
    basicLayout->addWidget(m_commandLineEdit, 3, 0, 1, 2);
    basicLayout->addWidget(m_useCurrentDirectoryCheck, 4, 0, 1, 2);
    basicLayout->addWidget(m_currentDirectoryEdit, 5, 0);
    basicLayout->addWidget(m_currentDirectoryBrowseButton, 5, 1);
    basicLayout->addWidget(m_useEnvironmentCheck, 6, 0, 1, 2);
    basicLayout->addWidget(m_environmentEditor, 7, 0, 1, 2);
    basicLayout->addWidget(m_environmentUnicodeCheck, 8, 0, 1, 2);
    basicLayout->addWidget(new QLabel("dwCreationFlags（创建标志）:", basicGroup), 9, 0);
    basicLayout->addWidget(m_creationFlagsEdit, 10, 0, 1, 2);
    basicLayout->addWidget(m_inheritHandleCheck, 11, 0, 1, 2);

    // dwCreationFlags 位标志勾选区：
    // - 列出 CreateProcess 常见全部标志；
    // - 用户勾选后自动组合成掩码写回 dwCreationFlags 输入框。
    QGroupBox* creationFlagsGroup = buildBitmaskCheckGroup(
        basicGroup,
        "dwCreationFlags 位标志组合",
        CreateProcessFlagDefinitions,
        &m_creationFlagChecks);
    basicLayout->addWidget(ks::ui::FoldParameterSection(creationFlagsGroup, true), 12, 0, 1, 2);
    contentLayout->addWidget(basicGroup);

    // 3) PROCESS / THREAD SECURITY_ATTRIBUTES。
    QGroupBox* securityGroup = new QGroupBox("SECURITY_ATTRIBUTES（Process / Thread）", contentWidget);
    ks::ui::StyleParameterSection(securityGroup);
    QFormLayout* securityLayout = new QFormLayout(securityGroup);
    securityLayout->setHorizontalSpacing(8);
    securityLayout->setVerticalSpacing(6);

    m_useProcessSecurityCheck = new QCheckBox("启用 lpProcessAttributes（进程安全属性）", securityGroup);
    m_processSecurityLengthEdit = new QLineEdit("0", securityGroup);
    m_processSecurityDescriptorEdit = new QLineEdit("0", securityGroup);
    m_processSecurityInheritCheck = new QCheckBox("bInheritHandle（进程 SA）", securityGroup);

    m_useThreadSecurityCheck = new QCheckBox("启用 lpThreadAttributes（线程安全属性）", securityGroup);
    m_threadSecurityLengthEdit = new QLineEdit("0", securityGroup);
    m_threadSecurityDescriptorEdit = new QLineEdit("0", securityGroup);
    m_threadSecurityInheritCheck = new QCheckBox("bInheritHandle（线程 SA）", securityGroup);

    m_processSecurityLengthEdit->setStyleSheet(inputStyle);
    m_processSecurityDescriptorEdit->setStyleSheet(inputStyle);
    m_threadSecurityLengthEdit->setStyleSheet(inputStyle);
    m_threadSecurityDescriptorEdit->setStyleSheet(inputStyle);

    // 两个安全结构各自纵向成组，不再横跨六列挤出参数栏。
    securityLayout->addRow(m_useProcessSecurityCheck);
    securityLayout->addRow(new QLabel("nLength（结构体长度）", securityGroup), m_processSecurityLengthEdit);
    securityLayout->addRow(new QLabel("lpSecurityDescriptor（安全描述符指针）", securityGroup), m_processSecurityDescriptorEdit);
    securityLayout->addRow(m_processSecurityInheritCheck);
    securityLayout->addRow(m_useThreadSecurityCheck);
    securityLayout->addRow(new QLabel("nLength（结构体长度）", securityGroup), m_threadSecurityLengthEdit);
    securityLayout->addRow(new QLabel("lpSecurityDescriptor（安全描述符指针）", securityGroup), m_threadSecurityDescriptorEdit);
    securityLayout->addRow(m_threadSecurityInheritCheck);
    QWidget* securitySection = ks::ui::FoldParameterSection(securityGroup); // 低频安全结构保留折叠入口。
    contentLayout->addWidget(securitySection);

    // 4) STARTUPINFOW 全字段。
    QGroupBox* startupGroup = new QGroupBox("STARTUPINFOW（全部字段）", contentWidget);
    ks::ui::StyleParameterSection(startupGroup);
    QFormLayout* startupLayout = new QFormLayout(startupGroup);
    startupLayout->setHorizontalSpacing(8);
    startupLayout->setVerticalSpacing(6);
    m_useStartupInfoCheck = new QCheckBox("启用 lpStartupInfo（启动信息结构体，取消则传 NULL）", startupGroup);
    m_useStartupInfoCheck->setChecked(true);
    m_useStartupInfoCheck->setToolTip("默认启用并传入有效 STARTUPINFOW；取消勾选只用于测试 NULL 参数失败路径。");

    m_siCbEdit = new QLineEdit("0", startupGroup);
    m_siReservedEdit = new QLineEdit(startupGroup);
    m_siDesktopEdit = new QLineEdit(startupGroup);
    m_siTitleEdit = new QLineEdit(startupGroup);
    m_siXEdit = new QLineEdit("0", startupGroup);
    m_siYEdit = new QLineEdit("0", startupGroup);
    m_siXSizeEdit = new QLineEdit("0", startupGroup);
    m_siYSizeEdit = new QLineEdit("0", startupGroup);
    m_siXCountCharsEdit = new QLineEdit("0", startupGroup);
    m_siYCountCharsEdit = new QLineEdit("0", startupGroup);
    m_siFillAttributeEdit = new QLineEdit("0x00000000", startupGroup);
    m_siFlagsEdit = new QLineEdit("0x00000000", startupGroup);
    m_siShowWindowEdit = new QLineEdit("0", startupGroup);
    m_siCbReserved2Edit = new QLineEdit("0", startupGroup);
    m_siReserved2PtrEdit = new QLineEdit("0", startupGroup);
    m_siStdInputEdit = new QLineEdit("0", startupGroup);
    m_siStdOutputEdit = new QLineEdit("0", startupGroup);
    m_siStdErrorEdit = new QLineEdit("0", startupGroup);

    const QList<QLineEdit*> startupEdits{
        m_siCbEdit, m_siReservedEdit, m_siDesktopEdit, m_siTitleEdit,
        m_siXEdit, m_siYEdit, m_siXSizeEdit, m_siYSizeEdit,
        m_siXCountCharsEdit, m_siYCountCharsEdit, m_siFillAttributeEdit,
        m_siFlagsEdit, m_siShowWindowEdit, m_siCbReserved2Edit,
        m_siReserved2PtrEdit, m_siStdInputEdit, m_siStdOutputEdit, m_siStdErrorEdit
    };
    for (QLineEdit* startupEdit : startupEdits)
    {
        startupEdit->setStyleSheet(inputStyle);
    }

    startupLayout->addRow(m_useStartupInfoCheck);
    const auto addStartupField = [&startupLayout](const QString& labelText, QWidget* editorWidget, const int colOffset)
        {
            Q_UNUSED(colOffset);
            startupLayout->addRow(new QLabel(labelText), editorWidget);
        };

    addStartupField("cb（结构体大小）", m_siCbEdit, 0);
    addStartupField("lpReserved（保留字符串）", m_siReservedEdit, 2);
    addStartupField("lpDesktop（目标桌面）", m_siDesktopEdit, 4);
    addStartupField("lpTitle（窗口标题）", m_siTitleEdit, 0);
    addStartupField("dwX（窗口X坐标）", m_siXEdit, 2);
    addStartupField("dwY（窗口Y坐标）", m_siYEdit, 4);
    addStartupField("dwXSize（窗口宽）", m_siXSizeEdit, 0);
    addStartupField("dwYSize（窗口高）", m_siYSizeEdit, 2);
    addStartupField("dwXCountChars（控制台宽）", m_siXCountCharsEdit, 4);
    addStartupField("dwYCountChars（控制台高）", m_siYCountCharsEdit, 0);
    addStartupField("dwFillAttribute（控制台属性）", m_siFillAttributeEdit, 2);
    addStartupField("dwFlags（启动标志）", m_siFlagsEdit, 4);
    addStartupField("wShowWindow（显示方式）", m_siShowWindowEdit, 0);
    addStartupField("cbReserved2（保留2长度）", m_siCbReserved2Edit, 2);
    addStartupField("lpReserved2（保留2指针）", m_siReserved2PtrEdit, 4);
    addStartupField("hStdInput（标准输入句柄）", m_siStdInputEdit, 0);
    addStartupField("hStdOutput（标准输出句柄）", m_siStdOutputEdit, 2);
    addStartupField("hStdError（标准错误句柄）", m_siStdErrorEdit, 4);

    // STARTUPINFO.dwFillAttribute 位标志勾选区：
    // - 提供前景/背景颜色与样式位的可视化组合。
    QGroupBox* startupFillAttrGroup = buildBitmaskCheckGroup(
        startupGroup,
        "STARTUPINFO.dwFillAttribute 位标志组合",
        ConsoleFillAttributeDefinitions,
        &m_startupFillAttributeChecks);
    startupLayout->addRow(ks::ui::FoldParameterSection(startupFillAttrGroup));

    // STARTUPINFO.dwFlags 位标志勾选区：
    // - 列出 STARTF_* 标志；
    // - 通过复选框直接组合，并自动回填到 dwFlags 输入框。
    QGroupBox* startupFlagsGroup = buildBitmaskCheckGroup(
        startupGroup,
        "STARTUPINFO.dwFlags 位标志组合",
        StartupInfoFlagDefinitions,
        &m_startupFlagChecks);
    startupLayout->addRow(ks::ui::FoldParameterSection(startupFlagsGroup));

    QWidget* startupSection = ks::ui::FoldParameterSection(startupGroup, true); // 常用启动字段默认展开。
    contentLayout->addWidget(startupSection);

    // 5) PROCESS_INFORMATION 全字段。
    QGroupBox* processInfoGroup = new QGroupBox("PROCESS_INFORMATION（输出结构体，支持自定义初值）", contentWidget);
    ks::ui::StyleParameterSection(processInfoGroup);
    QFormLayout* processInfoLayout = new QFormLayout(processInfoGroup);
    processInfoLayout->setHorizontalSpacing(8);
    processInfoLayout->setVerticalSpacing(6);

    m_useProcessInfoCheck = new QCheckBox("启用 lpProcessInformation（进程信息输出结构，取消则传 NULL）", processInfoGroup);
    m_useProcessInfoCheck->setChecked(true);
    m_useProcessInfoCheck->setToolTip("默认启用并传入有效 PROCESS_INFORMATION；取消勾选只用于测试 NULL 参数失败路径。");
    m_piProcessHandleEdit = new QLineEdit("0", processInfoGroup);
    m_piThreadHandleEdit = new QLineEdit("0", processInfoGroup);
    m_piPidEdit = new QLineEdit("0", processInfoGroup);
    m_piTidEdit = new QLineEdit("0", processInfoGroup);
    m_piProcessHandleEdit->setStyleSheet(inputStyle);
    m_piThreadHandleEdit->setStyleSheet(inputStyle);
    m_piPidEdit->setStyleSheet(inputStyle);
    m_piTidEdit->setStyleSheet(inputStyle);

    processInfoLayout->addRow(m_useProcessInfoCheck);
    processInfoLayout->addRow(new QLabel("hProcess（输出进程句柄）", processInfoGroup), m_piProcessHandleEdit);
    processInfoLayout->addRow(new QLabel("hThread（输出线程句柄）", processInfoGroup), m_piThreadHandleEdit);
    processInfoLayout->addRow(new QLabel("dwProcessId（输出PID）", processInfoGroup), m_piPidEdit);
    processInfoLayout->addRow(new QLabel("dwThreadId（输出TID）", processInfoGroup), m_piTidEdit);
    QWidget* processInfoSection = ks::ui::FoldParameterSection(processInfoGroup); // 输出结构自定义初值仍低频折叠。
    contentLayout->addWidget(processInfoSection);

    // 6) Token 特权编辑器。
    QGroupBox* tokenPrivilegeGroup = new QGroupBox("Token 特权调整（AdjustTokenPrivileges）", contentWidget);
    ks::ui::StyleParameterSection(tokenPrivilegeGroup);
    QVBoxLayout* tokenPrivilegeLayout = new QVBoxLayout(tokenPrivilegeGroup);
    const QStringList privilegeNames = tokenPrivilegeNames();
    m_tokenPrivilegeTable = new ks::ui::VisibleTableWidget(privilegeNames.size(), 2, tokenPrivilegeGroup);
    // 特权动作用下拉框编辑，快照/对比会把配置控件误当结果表。
    ks::ui::SetTableActionBarMode(m_tokenPrivilegeTable, ks::ui::TableActionBarMode::None);
    m_tokenPrivilegeTable->setHorizontalHeaderLabels(QStringList{ "Privilege", "Action" });
    m_tokenPrivilegeTable->horizontalHeader()->setStretchLastSection(true);
    m_tokenPrivilegeTable->verticalHeader()->setVisible(false);
    m_tokenPrivilegeTable->setSelectionMode(QAbstractItemView::NoSelection);
    m_tokenPrivilegeTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_tokenPrivilegeTable->setAlternatingRowColors(true);
    m_tokenPrivilegeTable->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(m_tokenPrivilegeTable, &QTableWidget::customContextMenuRequested, this, [this](const QPoint& localPosition)
        {
            // Token 特权表复制菜单：
            // - 输入：用户右键点击的特权行；
            // - 处理：读取 Privilege 单元格和 Action 下拉框当前文本，拼成 TSV；
            // - 返回：仅写入剪贴板，不修改 Token、不调用 AdjustTokenPrivileges。
            if (m_tokenPrivilegeTable == nullptr)
            {
                return;
            }

            const int rowIndex = m_tokenPrivilegeTable->rowAt(localPosition.y());
            if (rowIndex < 0 || rowIndex >= m_tokenPrivilegeTable->rowCount())
            {
                return;
            }

            m_tokenPrivilegeTable->setCurrentCell(rowIndex, 0);

            QMenu contextMenu(m_tokenPrivilegeTable);
            contextMenu.setStyleSheet(KswordTheme::ContextMenuStyle());
            QAction* copyRowAction = contextMenu.addAction(
                QIcon(QStringLiteral(":/Icon/process_copy_row.svg")),
                QStringLiteral("复制当前行"));
            // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
            ks::ui::SetTableContextActionRole(copyRowAction, ks::ui::TableContextActionRole::CopyRows);
            if (contextMenu.exec(m_tokenPrivilegeTable->viewport()->mapToGlobal(localPosition)) != copyRowAction)
            {
                return;
            }

            const QTableWidgetItem* privilegeItem = m_tokenPrivilegeTable->item(rowIndex, 0);
            const QComboBox* actionCombo = qobject_cast<QComboBox*>(m_tokenPrivilegeTable->cellWidget(rowIndex, 1));
            QStringList rowFields;
            rowFields.reserve(2);
            rowFields << (privilegeItem != nullptr ? privilegeItem->text() : QString());
            rowFields << (actionCombo != nullptr ? actionCombo->currentText() : QString());
            QApplication::clipboard()->setText(rowFields.join(QChar('\t')));
        });

    for (int row = 0; row < privilegeNames.size(); ++row)
    {
        QTableWidgetItem* nameItem = new QTableWidgetItem(privilegeNames.at(row));
        nameItem->setFlags(nameItem->flags() & ~Qt::ItemIsEditable);
        m_tokenPrivilegeTable->setItem(row, 0, nameItem);

        QComboBox* actionCombo = new QComboBox(m_tokenPrivilegeTable);
        actionCombo->addItem("保持", static_cast<int>(ks::process::TokenPrivilegeAction::Keep));
        actionCombo->addItem("启用", static_cast<int>(ks::process::TokenPrivilegeAction::Enable));
        actionCombo->addItem("禁用", static_cast<int>(ks::process::TokenPrivilegeAction::Disable));
        actionCombo->addItem("移除", static_cast<int>(ks::process::TokenPrivilegeAction::Remove));
        actionCombo->setCurrentIndex(0);
        ks::ui::StylePrimaryCombo(actionCombo);
        m_tokenPrivilegeTable->setCellWidget(row, 1, actionCombo);
    }

    QVBoxLayout* tokenActionLayout = new QVBoxLayout();
    m_applyTokenPrivilegeButton = new QPushButton("仅应用令牌调整（不创建）", tokenPrivilegeGroup);
    m_resetTokenPrivilegeButton = new QPushButton("重置全部特权动作为保持", tokenPrivilegeGroup);
    m_applyTokenPrivilegeButton->setStyleSheet(buttonStyle);
    m_resetTokenPrivilegeButton->setStyleSheet(buttonStyle);
    tokenActionLayout->addWidget(m_applyTokenPrivilegeButton);
    tokenActionLayout->addWidget(m_resetTokenPrivilegeButton);
    // 令牌动作文字较长，纵向排列避免窄列中两个按钮横向裁切。
    ks::ui::NormalizeToolbarControl(m_applyTokenPrivilegeButton);
    ks::ui::NormalizeToolbarControl(m_resetTokenPrivilegeButton);

    tokenPrivilegeLayout->addWidget(m_tokenPrivilegeTable, 1);
    tokenPrivilegeLayout->addLayout(tokenActionLayout);
    QWidget* tokenPrivilegeSection = ks::ui::FoldParameterSection(tokenPrivilegeGroup); // 令牌特权保留独立折叠。
    contentLayout->addWidget(tokenPrivilegeSection);

    // 创建方式/基础参数在第一列，启动信息/低频结构在第二列；窄屏按原序恢复单列。
    ks::ui::ArrangeParameterColumns(contentLayout, {methodGroup, basicGroup},
        {securitySection, startupSection, processInfoSection, tokenPrivilegeSection}, 320);

    // 7) 操作按钮 + 输出日志。
    QGroupBox* actionGroup = new QGroupBox("执行与结果", contentWidget);
    ks::ui::StyleParameterSection(actionGroup);
    QVBoxLayout* actionLayout = new QVBoxLayout(actionGroup);
    QHBoxLayout* actionButtonLayout = workspace->actions();
    m_launchProcessButton = new QPushButton("执行创建进程", actionGroup);
    m_resetCreateFormButton = new QPushButton("恢复默认配置", actionGroup);
    m_launchProcessButton->setStyleSheet(buttonStyle);
    m_resetCreateFormButton->setStyleSheet(buttonStyle);
    actionButtonLayout->addWidget(m_launchProcessButton);
    actionButtonLayout->addWidget(m_resetCreateFormButton);
    actionButtonLayout->addStretch(1);
    ks::ui::NormalizeToolbarRow(actionButtonLayout);

    m_createResultOutput = new CodeTextEdit(actionGroup);
    static_cast<CodeTextEdit*>(m_createResultOutput)->setSyntaxLanguage(CodeTextEdit::SyntaxLanguage::PlainText);
    m_createResultOutput->setReadOnly(true);
    m_createResultOutput->setMinimumHeight(140);
    m_createResultOutput->setStyleSheet(inputStyle);
    m_createResultOutput->setPlaceholderText("这里显示请求参数摘要、API 返回结果和失败错误码。");

    actionLayout->addWidget(m_createResultOutput, 1);
    workspace->results()->addWidget(actionGroup, 1);
    workspace->finish();

    // 默认值补充：命令行默认跟随 applicationName。
    m_commandLineEdit->setPlaceholderText("例如: \"C:\\Windows\\System32\\notepad.exe\" C:\\test.txt");
    m_applicationNameEdit->setPlaceholderText("可执行文件路径（可为空并传 null）");
    m_currentDirectoryEdit->setPlaceholderText("工作目录（可为空并传 null）");

    // 为关键 CreateProcess 参数补充中文解释 Tooltip，便于用户理解每个字段的语义。
    m_applicationNameEdit->setToolTip("lpApplicationName：应用程序路径。可为 null，由命令行首段决定可执行文件。");
    m_commandLineEdit->setToolTip("lpCommandLine：完整命令行。可执行路径 + 参数，传入后可能被 API 就地修改。");
    m_currentDirectoryEdit->setToolTip("lpCurrentDirectory：子进程初始工作目录。");
    m_environmentEditor->setToolTip("lpEnvironment：环境变量块。每行 KEY=VALUE；禁用或启用但内容为空时传 null。取消 Unicode 时按系统 ANSI 代码页传递。");
    m_inheritHandleCheck->setToolTip("bInheritHandles：是否继承父进程可继承句柄。");
    m_creationFlagsEdit->setToolTip("dwCreationFlags：创建标志位掩码；可在下方复选框中逐位勾选组合。");
    m_useStartupInfoCheck->setToolTip("lpStartupInfo：启动信息结构体，默认传入有效 STARTUPINFOW；取消勾选才传 null。");
    m_useProcessInfoCheck->setToolTip("lpProcessInformation：默认传入有效输出结构接收 PID/TID；返回的句柄会在后端记录后立即关闭。");
    m_useProcessSecurityCheck->setToolTip("lpProcessAttributes：进程对象安全属性。");
    m_useThreadSecurityCheck->setToolTip("lpThreadAttributes：主线程对象安全属性。");
    m_siFlagsEdit->setToolTip("STARTUPINFO.dwFlags：启动标志位掩码；可在下方 STARTF 复选框中组合。");
    m_siFillAttributeEdit->setToolTip("STARTUPINFO.dwFillAttribute：控制台颜色/样式位；可在下方复选框组合。");
    m_tokenDesiredAccessEdit->setToolTip("Token DesiredAccess：令牌访问掩码；可在下方复选框组合。");

    registerNavigationTab(NavigationPage::Create, m_sideTabWidget, m_createProcessPage, blueTintedIcon(IconStart));
    refreshSideTabIconContrast();
    initializeCreateProcessConnections();
}

void ProcessDock::showProcessSettingsDialog()
{
    if (m_processSettingsDialog == nullptr)
    {
        return;
    }

    updateProcessRenderingStatus();
    // 非模态窗口复用同一组控件，重复点击齿轮只把已有窗口带回前台。
    m_processSettingsDialog->show();
    m_processSettingsDialog->raise();
    m_processSettingsDialog->activateWindow();
}

void ProcessDock::ensureDetectionPane()
{
    if (m_detectionPane) return;
    auto* layout = new QVBoxLayout(m_deepDetectionShell);
    layout->setContentsMargins(0, 0, 0, 0);
    ProcessTableModel* model = nullptr;
    QSortFilterProxyModel* proxy = nullptr;
    auto* table = createProcessTable(m_deepDetectionShell, model, proxy);
    for (int i = 0; i < toColumnIndex(TableColumn::Count); ++i) table->setColumnHidden(i, true);
    for (auto column : {TableColumn::Name, TableColumn::Pid, TableColumn::DetectionResult,
            TableColumn::DetectionMethods, TableColumn::StartTime, TableColumn::ParentPid})
        table->setColumnHidden(toColumnIndex(column), false);
    QList<int> snapshotColumns;
    for (auto column : {TableColumn::Name, TableColumn::Pid, TableColumn::ParentPid, TableColumn::DetectionResult,
            TableColumn::DetectionMethods, TableColumn::StartTime, TableColumn::ThreadCount, TableColumn::SessionId})
        snapshotColumns.append(toColumnIndex(column));
    ks::ui::SetTableColumnAutoFitEnabled(table, false);
    auto* header = table->horizontalHeader();
    header->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    const int unit = table->fontMetrics().horizontalAdvance(QLatin1Char('0'));
    int visual = 0;
    for (const auto& [column, characters] : {
            std::pair{TableColumn::Name, 25}, {TableColumn::Pid, 9}, {TableColumn::ParentPid, 10},
            {TableColumn::StartTime, 23}, {TableColumn::DetectionResult, 30}, {TableColumn::DetectionMethods, 42}})
    {
        const int logical = toColumnIndex(column);
        header->moveSection(header->visualIndex(logical), visual++);
        table->setColumnWidth(logical, unit * characters + 16);
    }
    header->setStretchLastSection(true);
    table->sortByColumn(toColumnIndex(TableColumn::Name), Qt::AscendingOrder);
    auto enumerate = [](int strategy, bool compareKernel, const ksword::detection::EnumerationReady& ready) {
        ksword::detection::ProcessEnumeration result;
        RefreshResult stats{};
        std::uint64_t userEnd = 0;
        std::unordered_map<std::uint32_t, KernelProcessSnapshotEntry> kernel;
        const auto start = steadyNow100ns();
        result.records = enumerateProcessSnapshot(strategy, compareKernel, 0, stats, userEnd, result.kernelOnly, kernel, {},
            [&](const auto& records) {
                if (!compareKernel || records.empty()) return;
                auto early = std::make_shared<ksword::detection::ProcessEnumeration>();
                early->records = records;
                early->userMethod = QString::fromLatin1(strategyToText(stats.actualStrategy));
                ready(std::move(early));
            });
        const auto userCount = result.records.size() - stats.kernelOnlyCount;
        result.userMethod = QString::fromLatin1(strategyToText(stats.actualStrategy));
        const auto report = [&](const QString& method, bool ok, bool complete, quint64 count, quint64 elapsed, const QString& detail) {
            const auto state = !ok ? QStringLiteral("失败") : complete ? QStringLiteral("完成") : QStringLiteral("部分完成");
            result.reports.push_back({method, state, QString::number(elapsed / 10000), QString::number(count), detail});
            if (!ok) ++result.failed;
            else if (complete) ++result.complete;
            else ++result.partial;
        };
        report(result.userMethod, userCount > 0, true, userCount, userEnd - start,
            userCount ? QString() : QStringLiteral("进程枚举未返回记录"));
        if (compareKernel)
            report(QStringLiteral("刷新时对比内核进程（查隐藏）"), stats.kernelQuerySucceeded, stats.kernelEnumerationComplete,
                stats.kernelEnumeratedCount, steadyNow100ns() - userEnd, QString::fromStdString(stats.kernelQueryDetailText));
        return result;
    };
    auto* tree = new QCheckBox(ks::i18n::sourceText(QStringLiteral("树形视图")), m_deepDetectionShell);
    tree->setChecked(true);
    struct SnapshotView {
        std::vector<ProcessTableRow> rows;
        std::unordered_set<std::string> collapsed;
    };
    auto snapshot = std::make_shared<SnapshotView>();
    auto render = [table, model, proxy, tree, snapshot] {
        const bool grouped = tree->isChecked() && proxy->filterRegularExpression().pattern().isEmpty();
        if (grouped == table->isSortingEnabled()) {
            table->setSortingEnabled(!grouped);
            if (grouped) proxy->sort(-1);
        }
        if (!grouped) {
            model->setRows(snapshot->rows);
            return;
        }
        std::vector<DisplayRow> processes;
        std::unordered_map<const ks::process::ProcessRecord*, size_t> indices;
        for (size_t i = 0; i < snapshot->rows.size(); ++i) {
            auto& row = snapshot->rows[i];
            if (row.rowKind != ProcessTableRowKind::Process) continue;
            processes.emplace_back().record = &row.record;
            indices.emplace(&row.record, i);
        }
        const auto ordered = buildProcessTreeDisplayOrder(std::move(processes), true);
        std::vector<ProcessTableRow> visible;
        visible.reserve(snapshot->rows.size());
        int collapsedDepth = -1;
        for (const auto& node : ordered) {
            if (collapsedDepth >= 0 && node.depth > collapsedDepth) continue;
            auto& row = visible.emplace_back(snapshot->rows[indices.at(node.record)]);
            row.depth = node.depth;
            row.hasChildren = node.hasChildren;
            row.expanded = !snapshot->collapsed.contains(row.identityKey);
            collapsedDepth = row.hasChildren && !row.expanded ? row.depth : -1;
        }
        // Observations with no verified local parent stay at the root.
        for (const auto& row : snapshot->rows)
            if (row.rowKind != ProcessTableRowKind::Process) visible.push_back(row);
        model->setRows(std::move(visible));
    };
    connect(tree, &QCheckBox::toggled, table, render);
    connect(table, &QTableView::clicked, table, [snapshot, render, model, proxy](const QModelIndex& index) {
        if (index.column() != toColumnIndex(TableColumn::Name)) return;
        const auto* row = model->rowAt(proxy->mapToSource(index).row());
        if (!row || !row->hasChildren) return;
        if (!snapshot->collapsed.erase(row->identityKey)) snapshot->collapsed.insert(row->identityKey);
        render();
    });
    m_detectionPane = new ksword::detection::ProcessDetectionPane(table, tree, render, snapshotColumns, enumerate, m_deepDetectionShell);
    layout->addWidget(m_detectionPane);
    m_detectionPane->setReportChanged([this, snapshot, render](const ksword::detection::ProcessEnumeration& base, const ksword::detection::ProcessObservations& sample) {
        std::vector<ProcessTableRow> rows;
        rows.reserve(base.records.size());
        std::unordered_map<quint32, quint64> creationByPid;
        for (const auto& record : base.records)
            creationByPid[record.pid] = r0ActionExpectedCreationTime(record);
        for (const auto& record : base.records)
        {
            auto& row = rows.emplace_back();
            row.identityKey = ks::process::BuildProcessIdentityKey(record.pid, record.creationTime100ns);
            row.record = record;
            const auto parent = creationByPid.find(record.parentPid);
            if (parent != creationByPid.end() && parent->second <= r0ActionExpectedCreationTime(record))
                row.record.parentCreationTime100ns = parent->second;
            row.isKernelOnly = base.kernelOnly.contains(row.record.pid);
            row.suspectedHidden = row.isKernelOnly && base.records.size() > base.kernelOnly.size();
            if (const auto created = r0ActionExpectedCreationTime(row.record))
                row.record.startTimeText = ks::str::FileTime100nsToLocalText(created);
            row.activitySnapshotActive = true;
            row.detectionMethods = row.isKernelOnly ? ks::i18n::sourceText(QStringLiteral("内核进程枚举")) : base.userMethod;
            row.detectionSample = sample.sampled;
        }
        mergeDetectionRows(rows, true, &sample);
        snapshot->rows = std::move(rows);
        render();
    });
}

// Merge display records only. The live cache remains the sole source of process action targets.
void ProcessDock::mergeDetectionRows(std::vector<ProcessTableRow>& rows, bool addObservedRows,
    const ksword::detection::ProcessObservations* snapshot) const
{
    using namespace ksword::detection;
    QMap<QPair<quint32, quint64>, size_t> live;
    QHash<quint32, size_t> livePids;
    QSet<QPair<quint32, quint64>> cachedIdentities;
    QSet<quint32> cachedPids;
    if (!snapshot)
    {
        for (const auto& pair : m_cacheByIdentity)
        {
            if (pair.second.isExitedInLatestRound) continue;
            cachedPids.insert(pair.second.record.pid);
            cachedIdentities.insert({pair.second.record.pid, r0ActionExpectedCreationTime(pair.second.record)});
        }
    }
    for (size_t i = 0; i < rows.size(); ++i)
    {
        auto& row = rows[i];
        if (row.rowKind != ProcessTableRowKind::Process || row.isExited) continue;
        const auto created = r0ActionExpectedCreationTime(row.record);
        live.insert({row.record.pid, created}, i);
        livePids.insert(row.record.pid, i);
        if (row.isKernelOnly) {
            if (!snapshot) row.suspectedHidden = true;
            row.detectionResult = ks::i18n::sourceText(row.suspectedHidden ? QStringLiteral("疑似隐藏 · 仅内核枚举发现") : QStringLiteral("仅内核枚举发现"));
        }
    }
    QMap<ObservationKey, size_t> additional;
    const auto search = snapshot ? QString() : currentProcessSearchText();
    const auto* sample = snapshot ? snapshot : &m_fastDetection;
    for (auto it = sample->rows.cbegin(); it != sample->rows.cend(); ++it)
    {
        const auto& [scope, pid, created, origin, imageKey] = it.key();
        const bool historical = origin != ObservationOrigin::Live;
        const auto& hit = it.value();
        const auto exact = live.constFind({pid, created});
        ProcessTableRow* target = nullptr;
        if (scope.isEmpty() && !historical && created && exact != live.cend())
            target = &rows[exact.value()];
        bool pidOnly = false;
        if (scope.isEmpty() && !historical && !created && livePids.contains(pid) &&
            r0ActionExpectedCreationTime(rows[livePids.value(pid)].record) <= sample->startFileTime)
        {
            target = &rows[livePids.value(pid)];
            pidOnly = true;
        }
        if (!target)
        {
            if (!addObservedRows) continue;
            // A filtered or collapsed live process must stay filtered/collapsed.
            // PID-only observations remain separately identified when they show a discrepancy.
            if (scope.isEmpty() && !historical && (created ? cachedIdentities.contains({pid, created}) : (cachedPids.contains(pid) && !livePids.contains(pid))))
                continue;
            const QString title = hit.image.isEmpty() ? ks::i18n::sourceText(QStringLiteral("进程名未知")) : hit.image;
            if (!search.isEmpty() && !title.contains(search, Qt::CaseInsensitive) && !QString::number(pid).contains(search)) continue;
            auto existing = additional.constFind(it.key());
            if (existing == additional.cend())
            {
                additional.insert(it.key(), rows.size());
                auto& extra = rows.emplace_back();
                extra.rowKind = ProcessTableRowKind::DetectionOnly;
                extra.record.pid = pid;
                extra.record.creationTime100ns = created;
                if (created) extra.record.startTimeText = ks::str::FileTime100nsToLocalText(created);
                extra.syntheticTitle = title;
                extra.expansionKey = QStringLiteral("%1/%2/%3/%4:%5%6").arg(pid).arg(created).arg(int(origin)).arg(scope.size()).arg(scope, imageKey);
                target = &extra;
            }
            else target = &rows[existing.value()];
        }
        target->suspectedHidden |= scope.isEmpty() && !historical && (hit.missing || hit.missingFromKernelList);
        target->detectionDifference |= hit.missing || hit.findings.contains(QStringLiteral("内核记录不一致"));
        QStringList labels;
        if (target->suspectedHidden && !target->isKernelOnly) labels << ks::i18n::sourceText(QStringLiteral("疑似隐藏"));
        if (hit.missing) labels << ks::i18n::sourceText(QStringLiteral("两次进程快照均无此 PID"));
        for (const auto& finding : hit.findings) labels << ks::i18n::sourceText(finding);
        if (labels.isEmpty())
        {
            if (historical) labels << ks::i18n::sourceText(QStringLiteral("历史或存续未核实"));
            else if (!scope.isEmpty()) labels << ks::i18n::sourceText(QStringLiteral("外部来源记录"));
            else if (hit.listed) labels << ks::i18n::sourceText(QStringLiteral("进程快照中可见"));
            else labels << ks::i18n::sourceText(QStringLiteral("其他方法报告此 PID"));
        }
        const auto append = [](QString& field, const QStringList& additions) {
            QStringList values = field.split(QStringLiteral(" · "), Qt::SkipEmptyParts);
            for (const auto& value : additions) if (!values.contains(value)) values.append(value);
            field = values.join(QStringLiteral(" · "));
        };
        QStringList methods;
        for (const auto& method : hit.methods) methods.append(ks::i18n::sourceText(method));
        if (!scope.isEmpty())
        {
            const auto file = QFileInfo(scope);
            labels << (file.isAbsolute() && !file.fileName().isEmpty() ? file.fileName() : scope);
        }
        if (pidOnly) labels << ks::i18n::sourceText(QStringLiteral("仅按 PID 对照"));
        append(target->detectionResult, labels);
        append(target->detectionMethods, methods);
        if (!target->detectionSample.isEmpty()) target->detectionSample += QChar::LineFeed;
        target->detectionSample += QStringLiteral("%1  %2  %3").arg(sample->sampled,
            scope.isEmpty() ? ks::i18n::sourceText(QStringLiteral("本机")) : scope, methods.join(QStringLiteral(", ")));
    }
    std::stable_partition(rows.begin(), rows.end(), [](const ProcessTableRow& row) {
        return row.rowKind == ProcessTableRowKind::DetectionOnly && row.detectionDifference;
    });
}

void ProcessDock::updateProcessRenderingStatus()
{
    if (m_processTable == nullptr || m_processGpuStatusLabel == nullptr)
    {
        return;
    }
    const QString backend = m_processTable->property("ksword_process_render_backend").toString();
    QString status = processContextText("process.settings.rendering_software", QStringLiteral("软件绘制"));
    if (backend == QStringLiteral("opengl"))
    {
        status = processContextText("process.settings.rendering_gpu", QStringLiteral("GPU 加速已启用"));
        const QVariantMap stats = m_processTable->property("ksword_process_gpu_frame_stats").toMap();
        if (!stats.isEmpty())
        {
            status += QStringLiteral("\n") + processContextText("process.settings.rendering_frame_stats",
                QStringLiteral("呈现回调 %1 FPS · CPU 绘制 %2 ms/帧"))
                .arg(stats.value(QStringLiteral("fps")).toDouble(), 0, 'f', 1)
                .arg(stats.value(QStringLiteral("cpu_ms")).toDouble(), 0, 'f', 2);
        }
    }
    else if (backend == QStringLiteral("opengl_pending"))
    {
        status = processContextText("process.settings.rendering_pending", QStringLiteral("GPU 加速初始化中…"));
    }
    else if (!m_processTable->property("ksword_process_gpu_fallback").toString().isEmpty())
    {
        status = processContextText("process.settings.rendering_fallback", QStringLiteral("GPU 不可用，已自动使用软件绘制"));
    }
    m_processGpuStatusLabel->setText(status);
    m_processGpuStatusLabel->setToolTip(m_processTable->property("ksword_process_gpu_renderer").toString());
}

void ProcessDock::initializeConnections()
{
    // 显示隐藏项开关只影响本地过滤；若需要重新拉 R0 标记，用户可手动刷新。
    connect(m_showKswordHiddenProcessCheck, &QCheckBox::toggled, this, [this](const bool checked) {
        kLogEvent logEvent;
        info << logEvent
            << "[ProcessDock] Ksword隐藏项显示开关变更, visible="
            << (checked ? "true" : "false")
            << eol;
        rebuildTable();
    });

    // 进程友好视图：
    // - 勾选时 buildDisplayOrder 使用应用/后台/系统分类；
    // - 取消勾选时直接切换为树状视图，两种状态互斥且无需第二个按钮。
    connect(m_friendlyViewCheck, &QCheckBox::toggled, this, [this](const bool checked) {
        // 只切换当前样本的显示方式，不丢弃已选的历史时刻。
        // 用户手动切换复选框后退出表头触发的普通扁平模式，并重置友好视图排序会话。
        // “回到进程树”状态行随后由 rebuildTable 末尾的 refreshProcessTableStateRows 同步隐藏。
        m_flatListForcedByHeaderSort = false;
        m_friendlySortActive = false;
        kLogEvent logEvent;
        info << logEvent
            << "[ProcessDock] 进程友好视图开关变更, friendlyView="
            << (checked ? "true" : "false")
            << eol;
        rebuildTable();
    });

    // 视图模式切换：重置默认可见列。
    connect(m_viewModeCombo, &QComboBox::currentIndexChanged, this, [this](const int modeIndex) {
        // 程序重建下拉项期间不响应，避免 rebuildViewModeComboItems 触发多余的刷新。
        if (m_viewModeComboUpdating)
        {
            return;
        }

        const int customIndex = currentCustomViewIndex();
        kLogEvent logEvent;
        info << logEvent
            << "[ProcessDock] 视图模式切换, itemIndex=" << modeIndex
            << ", customViewIndex=" << customIndex
            << eol;

        if (customIndex >= 0)
        {
            applyCustomView(customIndex);
        }
        else
        {
            // 切换内置预设时清空逐列覆盖：否则上一个视图里手动加的列会跟着带到新视图。
            m_userColumnVisibilityOverride.clear();
            saveProcessColumnLayoutToSettings();
            applyViewMode(currentViewMode());
        }

        m_lastProcessDetailDemandFlags = currentProcessDetailDemandFlags();
        rebuildTable();
        requestAsyncRefresh(true);
    });

    // 开始/暂停监视：仅切换标记和定时器，不阻塞 UI。
    connect(m_startButton, &QPushButton::clicked, this, [this]() {
        kLogEvent logEvent;
        info << logEvent << "[ProcessDock] 用户点击开始刷新，恢复周期刷新并同步记录进程活动。" << eol;
        m_monitoringEnabled = true;
        m_activityRecordingEnabled = true;
        if (m_activitySamples.empty())
        {
            m_activityRecordingStartTick100ns = steadyNow100ns();
            m_activityNextSequence = 0;
        }
        // 回到实时：与准星定位、状态行“回到实时”共用同一段恢复逻辑。
        // wasSnapshotActive：点击前进程表是否停在历史快照；是则立即用实时缓存重建，不等下一轮刷新。
        const bool wasSnapshotActive = isProcessActivityTableSnapshotActive();
        resumeProcessActivityLiveTimeline();
        if (m_refreshTimer != nullptr)
        {
            if (isProcessActivityRefreshAllowedNow())
            {
                m_refreshTimer->start(refreshIntervalMillisecondsFromInput());
            }
            else
            {
                m_refreshTimer->stop();
            }
        }
        if (wasSnapshotActive)
        {
            rebuildTable();
        }
        requestAsyncRefresh(true);
    });
    connect(m_pauseButton, &QPushButton::clicked, this, [this]() {
        kLogEvent logEvent;
        warn << logEvent << "[ProcessDock] 用户点击暂停刷新，周期刷新与进程活动记录一起暂停。" << eol;
        m_monitoringEnabled = false;
        m_activityRecordingEnabled = false;
        if (m_refreshTimer != nullptr)
        {
            m_refreshTimer->stop();
        }
        // 未缓存图标只属于显示增强。暂停后取消未开始任务，并丢弃在途任务的回传结果。
        ++m_processIconExtractionGeneration;
        m_processIconExtractionPool.clear();
        m_processIconPathsInFlight.clear();
        stopProcessNetworkTrafficCapture();
        stopCpuCoreUsageCapture();
        resetThreadCounterBaseline();
        updateProcessActivityStatusLabel();
    });

    // 选择列：打开添加/减少列对话框，与表头右键菜单里的同名项走同一实现。
    if (m_columnChooserButton != nullptr)
    {
        connect(m_columnChooserButton, &QPushButton::clicked, this, [this]() {
            showColumnChooserDialog();
        });
    }

    if (m_processSettingsButton != nullptr)
    {
        connect(m_processSettingsButton, &QPushButton::clicked, this, [this]() {
            showProcessSettingsDialog();
        });
    }

    // 两个间隔步进控件：
    // - 已关闭键盘跟踪，valueChanged 只在回车/失焦/点箭头/滚轮时发出一次；
    // - 用 valueChanged 而不是 editingFinished，否则点上下箭头调整后不会立即生效。
    connect(m_refreshIntervalSpin, &QDoubleSpinBox::valueChanged, this, [this](double) {
        applyRefreshIntervalInput();
    });
    connect(m_tableRefreshIntervalSpin, &QDoubleSpinBox::valueChanged, this, [this](double) {
        applyTableRefreshIntervalInput();
    });

    // 清空记录缓存：重置序号、时间轴和吸附状态。
    connect(m_activityClearButton, &QPushButton::clicked, this, [this]() {
        retireProcessActivityHistory();
        if (m_activityChartWidget != nullptr) m_activityChartWidget->notifyHistoryReset();
        // 清空后历史快照已无来源：复用同一段恢复逻辑回到实时，并隐藏快照状态行。
        resumeProcessActivityLiveTimeline();
        m_activityNextSequence = 0;
        m_activityRecordingStartTick100ns = steadyNow100ns();
        refreshProcessActivityTimeline();
        refreshProcessActivityChart();
        rebuildTable();
        updateProcessActivityStatusLabel();
    });

    // 状态行“回到实时”：退出历史快照，立即用实时数据重建进程表。
    connect(m_activityResumeLiveButton, &QPushButton::clicked, this, [this]() {
        returnProcessActivityToLive();
    });

    // 状态行“回到进程树”：取消表头排序造成的列表状态，恢复父子关系显示。
    connect(m_processRestoreTreeButton, &QPushButton::clicked, this, [this]() {
        restoreProcessTreeFromHeaderSort();
    });

    // 指标按钮：切换后只重绘图表，不改变样本缓存。
    const auto connectMetricButton = [this](QPushButton* button) {
        if (button == nullptr)
        {
            return;
        }
        connect(button, &QPushButton::toggled, this, [this]() {
            refreshProcessActivityChart();
            const int sampleIndex = (m_activityTimelineSlider != nullptr) ? m_activityTimelineSlider->value() : -1;
            if (sampleIndex >= 0)
            {
                previewProcessActivitySnapshotForIndex(sampleIndex);
            }
        });
    };
    connectMetricButton(m_activityCpuButton);
    connectMetricButton(m_activityMemoryButton);
    connectMetricButton(m_activityDiskButton);
    connectMetricButton(m_activityNetworkButton);
    connectMetricButton(m_activityGpuButton);

    // 时间轴滑块：用户拖到最右侧后进入“吸附最新”模式，否则停留历史样本。
    connect(m_activityTimelineSlider, &QSlider::valueChanged, this, [this](const int sampleIndex) {
        if (m_activityTimelineSlider == nullptr)
        {
            return;
        }
        if (!m_activityTimelineSliderUpdating)
        {
            // 用户要求：只有点击时间轴才切换表格时刻。
            // 普通 valueChanged 可能来自程序同步或键盘操作，这里只更新快照提示。
            previewProcessActivitySnapshotForIndex(sampleIndex);
            return;
        }
        previewProcessActivitySnapshotForIndex(sampleIndex);
    });

    // 后台保持刷新/记录：
    // - 未勾选时，进程页隐藏后周期刷新和记录都会自动暂停；
    // - 勾选后允许后台继续刷新，除非“不记录历史”主动禁止写记录。
    connect(m_activityBackgroundRecordCheck, &QCheckBox::toggled, this, [this]() {
        syncProcessEtwCaptureDemand();
        updateProcessActivityStatusLabel();
        if (isProcessActivityRefreshAllowedNow())
        {
            requestAsyncRefresh(true);
        }
    });

    // 不记录历史保留已有样本；切换到最近 N 次或减少 N 时立即裁剪缓存。
    const auto applyActivityHistoryRetention = [this]() {
        m_activityHistoryMode = static_cast<ActivityHistoryMode>(m_activityHistoryModeCombo->currentData().toInt());
        m_activitySamples.NotePolicyChange(); // Accepted policy generations never publish through worker results.
        m_activityHistoryLimitSpin->setVisible(m_activityHistoryMode == ActivityHistoryMode::Recent);
        const std::size_t removedSampleCount = trimProcessActivitySamples();
        refreshProcessActivityTimeline(removedSampleCount);
        updateProcessActivityStatusLabel();
        refreshProcessActivityChart();
        if (removedSampleCount > 0)
        {
            rebuildTable();
        }
    };
    connect(m_activityHistoryModeCombo, &QComboBox::currentIndexChanged, this, applyActivityHistoryRetention);
    connect(m_activityHistoryLimitSpin, &QSpinBox::valueChanged, this, applyActivityHistoryRetention);

    // 表格右键菜单。
    connect(m_processTable, &QWidget::customContextMenuRequested, this, [this](const QPoint& localPosition) {
        showTableContextMenu(localPosition);
    });

    // 表头右键菜单（列显示/隐藏）。
    connect(m_processTable->horizontalHeader(), &QHeaderView::customContextMenuRequested, this, [this](const QPoint& localPosition) {
        showHeaderContextMenu(localPosition);
    });

    // 友好视图需要保留“应用/后台/系统”分组结构，不能让 QSortFilterProxyModel 直接打散源顺序。
    // 树状视图点表头后保持友好视图未勾选，解绑父子关系并切到普通扁平枚举排序。
    connect(m_processTable->horizontalHeader(), &QHeaderView::sectionClicked, this, [this](const int logicalIndex) {
        if (!currentProcessSearchText().isEmpty())
        {
            return;
        }
        if (logicalIndex < 0 || logicalIndex >= static_cast<int>(TableColumn::Count))
        {
            return;
        }

        // 树状行的父子顺序不能直接交给普通列排序。首次点击固定升序，
        // 保持复选框未勾选，仅切换内部投影为没有父子关系的普通进程枚举。
        // 重建末尾会显示“进程树已改为列表”状态行，用户可点“回到进程树”恢复。
        const bool treeModeWasEnabled = isTreeModeEnabled();
        if (treeModeWasEnabled)
        {
            m_flatListForcedByHeaderSort = true;
            if (QHeaderView* const headerView = m_processTable->horizontalHeader())
            {
                headerView->setSortIndicator(logicalIndex, Qt::AscendingOrder);
                headerView->setSortIndicatorShown(true);
            }
            rebuildTable();
            return;
        }

        // 已由表头切换为普通扁平枚举时，排序代理会按 Qt 默认行为在升序/降序间切换。
        // 此处不再写入友好视图专用排序状态。
        if (m_flatListForcedByHeaderSort)
        {
            return;
        }

        if (m_friendlySortActive && m_friendlySortColumn == logicalIndex)
        {
            m_friendlySortOrder = (m_friendlySortOrder == Qt::AscendingOrder)
                ? Qt::DescendingOrder
                : Qt::AscendingOrder;
        }
        else
        {
            m_friendlySortColumn = logicalIndex;
            m_friendlySortOrder = Qt::AscendingOrder;
        }
        m_friendlySortActive = true;

        if (!isFriendlyViewEnabled())
        {
            return;
        }

        if (m_processSortProxy != nullptr)
        {
            m_processSortProxy->sort(toColumnIndex(TableColumn::Name), Qt::AscendingOrder);
        }
        rebuildTable();
    });

    // 搜索框输入变更后直接重建表格：
    // - 仅过滤当前缓存，不等待下一轮刷新；
    // - 这样键入 notepad 等关键词时结果会立即收敛。
    connect(m_processSearchLineEdit, &QLineEdit::textChanged, this, [this](const QString&) {
        rebuildTable();
    });

    // 切回“进程列表”页时自动聚焦搜索框：
    // - 用户无需先点一下输入框；
    // - 可以直接开始输入 notepad 等搜索词。
    connect(m_sideTabWidget, &QTabWidget::currentChanged, this, [this](const int currentIndex) {
        if (m_sideTabWidget == nullptr || currentIndex < 0)
        {
            return;
        }
        refreshSideTabIconContrast();

        QWidget* currentPage = m_sideTabWidget->widget(currentIndex);
        syncProcessEtwCaptureDemand();
        if (currentPage == m_processListPage)
        {
            if (m_processTableProjectionPending)
            {
                rebuildTable();
            }
            if (m_monitoringEnabled && m_refreshTimer != nullptr && !m_refreshTimer->isActive())
            {
                m_refreshTimer->start(refreshIntervalMillisecondsFromInput());
            }
            focusProcessSearchBox(true);
            updateProcessActivityStatusLabel();
            if (m_monitoringEnabled)
            {
                requestAsyncRefresh(true);
            }
            return;
        }
        if (currentPage == m_threadPage)
        {
            updateProcessActivityStatusLabel();
            activateThreadPage();
            return;
        }
        updateProcessActivityStatusLabel();
    });

    // currentChanged 作用：
    // - 记录当前被用户选中的进程 identityKey；
    // - 周期刷新后 rebuildTable 会按这个 key 恢复高亮。
    if (QItemSelectionModel* selectionModel = m_processTable->selectionModel())
    {
        connect(selectionModel, &QItemSelectionModel::currentChanged, this, [this](const QModelIndex& currentIndex, const QModelIndex&) {
            if (!currentIndex.isValid())
            {
                if (!m_contextMenuVisible)
                {
                    m_trackedSelectedIdentityKey.clear();
                    m_trackedSelectedIdentityKeys.clear();
                    m_trackedSelectedColumn = 0;
                }
                return;
            }

            const int currentColumn = currentIndex.column();
            if (currentColumn >= 0 && currentColumn < static_cast<int>(TableColumn::Count))
            {
                m_trackedSelectedColumn = currentColumn;
            }
            syncTrackedSelectionFromTable();
        });

        // selectionChanged 作用：
        // - 记录 Ctrl 复选后的完整行集合；
        // - 周期刷新 rebuildTable 后按 identityKey 恢复多选状态。
        connect(selectionModel, &QItemSelectionModel::selectionChanged, this, [this](const QItemSelection&, const QItemSelection&) {
            syncTrackedSelectionFromTable();
            refreshProcessActivityChart();
            if (m_activityTimelineSlider != nullptr && !m_activitySamples.empty())
            {
                previewProcessActivitySnapshotForIndex(m_activityTimelineSlider->value());
            }
        });
    }

    // pressed 作用：
    // - 左键点选某一行时同步记录点击列；
    // - 刷新恢复时尽量回到用户原来的焦点列。
    connect(m_processTable, &QAbstractItemView::pressed, this, [this](const QModelIndex& index) {
        if (!index.isValid())
        {
            return;
        }

        const ProcessTableRow* tableRow = processTableRowForViewIndex(index);
        if (tableRow != nullptr)
        {
            m_trackedSelectedIdentityKey = processTableSelectionKey(*tableRow);
        }
        if (index.column() >= 0 && index.column() < static_cast<int>(TableColumn::Count))
        {
            m_trackedSelectedColumn = index.column();
        }
        QTimer::singleShot(0, this, [this]()
        {
            syncTrackedSelectionFromTable();
        });
    });

    // 双击或无鼠标模式下 Enter：友好视图分组展开/收起，真实进程打开详情。
    ks::ui::InstallKeyboardItemActivation(m_processTable);
    connect(m_processTable, &QAbstractItemView::doubleClicked, this, [this](const QModelIndex& index) {
        const ProcessTableRow* tableRow = processTableRowForViewIndex(index);
        if (tableRow == nullptr)
        {
            return;
        }

        if (tableRow->rowKind == ProcessTableRowKind::GroupHeader ||
            tableRow->rowKind == ProcessTableRowKind::ApplicationAggregate)
        {
            if (!tableRow->expansionKey.isEmpty())
            {
                const bool defaultExpanded = tableRow->rowKind == ProcessTableRowKind::GroupHeader;
                const bool currentExpanded = m_friendlyExpandedStateByKey.value(
                    tableRow->expansionKey,
                    defaultExpanded);
                m_friendlyExpandedStateByKey.insert(tableRow->expansionKey, !currentExpanded);
                rebuildTable();
            }
            return;
        }

        if (tableRow->rowKind == ProcessTableRowKind::Process)
        {
            openProcessDetailWindowByPid(tableRow->record.pid);
        }
    });

    // Alt+E 作用：
    // - 提供与任务管理器类似的快速结束进程快捷键；
    // - 仅在“进程列表”页且存在选中行时执行“结束进程组合动作”。
    QShortcut* terminateShortcut = new QShortcut(QKeySequence(Qt::ALT | Qt::Key_E), this);
    terminateShortcut->setContext(Qt::WidgetWithChildrenShortcut);
    ks::ui::ShortcutRegistry::instance().bindShortcut(QStringLiteral("process.terminate"), QStringLiteral("结束选中进程"),
        QStringLiteral("process"), terminateShortcut);
    connect(terminateShortcut, &QShortcut::activated, this, [this]() {
        if (!isProcessListPageVisibleForRecording())
        {
            return;
        }

        if (selectedActionTargets().empty())
        {
            kLogEvent logEvent;
            warn << logEvent
                << "[ProcessDock] Alt+E 被忽略：当前没有选中可结束的进程。"
                << eol;
            return;
        }

        kLogEvent logEvent;
        info << logEvent
            << "[ProcessDock] 触发快捷键 Alt+E，执行结束进程组合动作。"
            << eol;
        executeTerminateProcessAction();
    });

    // 线程页专属连接：集中在独立函数中，避免主连接函数继续膨胀。
    initializeThreadPageConnections();
    initializeCrossViewConnections();
}

void ProcessDock::initializeCreateProcessConnections()
{
    if (m_applicationBrowseButton != nullptr)
    {
        connect(m_applicationBrowseButton, &QPushButton::clicked, this, [this]() {
            browseCreateProcessApplicationPath();
            });
    }
    if (m_currentDirectoryBrowseButton != nullptr)
    {
        connect(m_currentDirectoryBrowseButton, &QPushButton::clicked, this, [this]() {
            browseCreateProcessCurrentDirectory();
            });
    }
    if (m_launchProcessButton != nullptr)
    {
        connect(m_launchProcessButton, &QPushButton::clicked, this, [this]() {
            executeCreateProcessRequest();
            });
    }
    if (m_resetCreateFormButton != nullptr)
    {
        connect(m_resetCreateFormButton, &QPushButton::clicked, this, [this]() {
            resetCreateProcessForm();
            });
    }
    if (m_applyTokenPrivilegeButton != nullptr)
    {
        connect(m_applyTokenPrivilegeButton, &QPushButton::clicked, this, [this]() {
            executeApplyTokenPrivilegeEditsOnly();
            });
    }
    if (m_resetTokenPrivilegeButton != nullptr && m_tokenPrivilegeTable != nullptr)
    {
        connect(m_resetTokenPrivilegeButton, &QPushButton::clicked, this, [this]() {
            for (int row = 0; row < m_tokenPrivilegeTable->rowCount(); ++row)
            {
                QComboBox* actionCombo = qobject_cast<QComboBox*>(m_tokenPrivilegeTable->cellWidget(row, 1));
                if (actionCombo != nullptr)
                {
                    actionCombo->setCurrentIndex(0);
                }
            }
            appendCreateResultLine("已重置全部特权动作到“保持”。");
            });
    }

    // 选择应用程序路径后，若 lpCommandLine 为空则自动填充便于快速执行。
    if (m_applicationNameEdit != nullptr && m_commandLineEdit != nullptr)
    {
        connect(m_applicationNameEdit, &QLineEdit::textChanged, this, [this](const QString& textValue) {
            if (textValue.trimmed().isEmpty())
            {
                return;
            }
            if (m_commandLineEdit->text().trimmed().isEmpty())
            {
                m_commandLineEdit->setText(QStringLiteral("\"%1\"").arg(textValue.trimmed()));
            }
            });
    }

    if (m_createMethodCombo != nullptr && m_tokenSourcePidEdit != nullptr)
    {
        connect(m_createMethodCombo, &QComboBox::currentIndexChanged, this, [this](const int indexValue) {
            const bool tokenMode = (indexValue == 1);
            m_tokenSourcePidEdit->setEnabled(tokenMode);
            m_tokenDesiredAccessEdit->setEnabled(tokenMode);
            m_tokenDuplicatePrimaryCheck->setEnabled(tokenMode);
            m_tokenPrivilegeTable->setEnabled(tokenMode);
            m_applyTokenPrivilegeButton->setEnabled(tokenMode);
            m_resetTokenPrivilegeButton->setEnabled(tokenMode);
            appendCreateResultLine(tokenMode
                ? "已切换到 Token 创建模式。"
                : "已切换到普通 CreateProcessW 模式。");
            });
        m_createMethodCombo->setCurrentIndex(0);
    }

    // 位标志编辑联动：
    // - 勾选复选框自动组合掩码写回输入框；
    // - 手工修改输入框会反向刷新复选框状态。
    bindBitmaskEditor(m_creationFlagsEdit, &m_creationFlagChecks, "dwCreationFlags");
    bindBitmaskEditor(m_siFlagsEdit, &m_startupFlagChecks, "STARTUPINFO.dwFlags");
    bindBitmaskEditor(m_siFillAttributeEdit, &m_startupFillAttributeChecks, "STARTUPINFO.dwFillAttribute");
    bindBitmaskEditor(m_tokenDesiredAccessEdit, &m_tokenDesiredAccessChecks, "Token DesiredAccess");

    const bool tokenMode = (m_createMethodCombo != nullptr && m_createMethodCombo->currentIndex() == 1);
    if (m_tokenSourcePidEdit != nullptr) m_tokenSourcePidEdit->setEnabled(tokenMode);
    if (m_tokenDesiredAccessEdit != nullptr) m_tokenDesiredAccessEdit->setEnabled(tokenMode);
    if (m_tokenDuplicatePrimaryCheck != nullptr) m_tokenDuplicatePrimaryCheck->setEnabled(tokenMode);
    if (m_tokenPrivilegeTable != nullptr) m_tokenPrivilegeTable->setEnabled(tokenMode);
    if (m_applyTokenPrivilegeButton != nullptr) m_applyTokenPrivilegeButton->setEnabled(tokenMode);
    if (m_resetTokenPrivilegeButton != nullptr) m_resetTokenPrivilegeButton->setEnabled(tokenMode);
}

void ProcessDock::initializeTimer()
{
    // 周期监视定时器：
    // - 默认 1 秒执行后台进程刷新和活动打点；
    // - 下方进程表格是否重绘由独立“列表刷新(s)”输入框节流。
    m_refreshTimer = new QTimer(this);
    m_refreshTimer->setInterval(refreshIntervalMillisecondsFromInput());
    ks::ui::BackgroundTaskRegistry::Policy taskPolicy_process_monitor;
    taskPolicy_process_monitor.canPause = true;
    taskPolicy_process_monitor.canChangeInterval = false;
    taskPolicy_process_monitor.allowMultipleInstances = false;
    taskPolicy_process_monitor.minimumIntervalMs = 50;
    taskPolicy_process_monitor.restriction = QStringLiteral("间隔沿用原页面设置；暂停只阻止后续采样。");
    taskPolicy_process_monitor.eligible = [this]() { return m_monitoringEnabled && isProcessActivityRefreshAllowedNow(); };
    ks::ui::BackgroundTaskRegistry::instance().addTimer(QStringLiteral("process.monitor"),
        QStringLiteral("进程活动采样"), QStringLiteral("进程"), m_refreshTimer, std::move(taskPolicy_process_monitor));
    connect(m_refreshTimer, &QTimer::timeout, this, [this]() {
        requestAsyncRefresh(false);
    });
    // 首次显示前不启动，避免主窗口启动阶段后台偷跑刷新。
}

int ProcessDock::refreshIntervalMillisecondsFromInput() const
{
    // 步进控件自身已把取值限制在合法范围内，控件缺失时回退默认 1s；
    // clamp 保留为兜底，确保控件范围与定时器上下限常量始终一致。
    const double safeSeconds = (m_refreshIntervalSpin != nullptr)
        ? m_refreshIntervalSpin->value()
        : 1.0;
    const double clampedSeconds = std::clamp(
        safeSeconds,
        static_cast<double>(ActivityMinimumIntervalMilliseconds) / 1000.0,
        static_cast<double>(ActivityMaximumIntervalMilliseconds) / 1000.0);
    const int milliseconds = static_cast<int>(std::llround(clampedSeconds * 1000.0));
    return std::clamp(
        milliseconds,
        ActivityMinimumIntervalMilliseconds,
        ActivityMaximumIntervalMilliseconds);
}

void ProcessDock::applyRefreshIntervalInput()
{
    const int intervalMs = refreshIntervalMillisecondsFromInput();
    const double normalizedSeconds = static_cast<double>(intervalMs) / 1000.0;

    // 回写规范化后的值：控件范围与常量一致时是无变化写入，
    // 若将来两者出现偏差，界面显示的仍是定时器真正采用的间隔。
    if (m_refreshIntervalSpin != nullptr)
    {
        QSignalBlocker blocker(m_refreshIntervalSpin);
        m_refreshIntervalSpin->setValue(normalizedSeconds);
    }

    if (m_refreshTimer != nullptr)
    {
        m_refreshTimer->setInterval(intervalMs);
        if (m_monitoringEnabled && isProcessActivityRefreshAllowedNow())
        {
            m_refreshTimer->start(intervalMs);
        }
    }
    updateProcessActivityStatusLabel();

    kLogEvent logEvent;
    info << logEvent
        << "[ProcessDock] 活动采样/后台监视间隔变更为 "
        << intervalMs
        << " ms。"
        << eol;
}

int ProcessDock::tableRefreshIntervalMillisecondsFromInput() const
{
    // 表格刷新默认 2 秒；该值只影响 UI 重绘，不影响后台采样。
    const double safeSeconds = (m_tableRefreshIntervalSpin != nullptr)
        ? m_tableRefreshIntervalSpin->value()
        : 2.0;
    const double clampedSeconds = std::clamp(
        safeSeconds,
        static_cast<double>(ProcessTableMinimumIntervalMilliseconds) / 1000.0,
        static_cast<double>(ProcessTableMaximumIntervalMilliseconds) / 1000.0);
    const int milliseconds = static_cast<int>(std::llround(clampedSeconds * 1000.0));
    return std::clamp(
        milliseconds,
        ProcessTableMinimumIntervalMilliseconds,
        ProcessTableMaximumIntervalMilliseconds);
}

void ProcessDock::applyTableRefreshIntervalInput()
{
    const int intervalMs = tableRefreshIntervalMillisecondsFromInput();
    const double normalizedSeconds = static_cast<double>(intervalMs) / 1000.0;

    // 回写规范化后的值，保证界面显示的就是定时器真正采用的间隔。
    if (m_tableRefreshIntervalSpin != nullptr)
    {
        QSignalBlocker blocker(m_tableRefreshIntervalSpin);
        m_tableRefreshIntervalSpin->setValue(normalizedSeconds);
    }

    updateProcessActivityStatusLabel();

    kLogEvent logEvent;
    info << logEvent
        << "[ProcessDock] 进程表格刷新间隔变更为 "
        << intervalMs
        << " ms。"
        << eol;
}

void ProcessDock::focusProcessSearchBox(const bool selectAllText)
{
    if (m_processSearchLineEdit == nullptr)
    {
        return;
    }

    // 使用 singleShot(0) 把聚焦动作延后到当前事件循环尾部：
    // - 避免与页签切换、显示事件内部的焦点竞争；
    // - 保证用户切页后第一时间就能直接输入搜索词。
    QPointer<QLineEdit> guardSearchLineEdit(m_processSearchLineEdit);
    QTimer::singleShot(0, this, [guardSearchLineEdit, selectAllText]() {
        if (guardSearchLineEdit == nullptr || !guardSearchLineEdit->isVisible())
        {
            return;
        }

        guardSearchLineEdit->setFocus(Qt::ShortcutFocusReason);
        if (selectAllText)
        {
            guardSearchLineEdit->selectAll();
        }
    });
}

QString ProcessDock::currentProcessSearchText() const
{
    if (m_processSearchLineEdit == nullptr)
    {
        return QString();
    }

    return m_processSearchLineEdit->text().trimmed();
}

bool ProcessDock::processRecordMatchesSearch(const ks::process::ProcessRecord& processRecord) const
{
    const QString searchText = currentProcessSearchText();
    if (searchText.isEmpty())
    {
        return true;
    }

    // 显式 PID 过滤语法：
    // - 准星拾取会写入 pid:<数字>，保证只收敛到目标窗口所属进程；
    // - 普通纯数字输入仍保留原来的模糊搜索行为，不破坏用户既有习惯。
    const QString lowerSearchText = searchText.toLower();
    if (lowerSearchText.startsWith(QStringLiteral("pid:")) ||
        lowerSearchText.startsWith(QStringLiteral("pid=")))
    {
        bool pidParseOk = false;
        const std::uint32_t filterPid = searchText.mid(4).trimmed().toUInt(&pidParseOk);
        if (pidParseOk)
        {
            return processRecord.pid == filterPid;
        }
    }

    // 搜索字段覆盖：
    // - 进程名 / PID / 路径 / 命令行 / 用户 / 签名 / 启动时间 / 父 PID；
    // - 统一使用 contains(忽略大小写) 做模糊匹配，方便快速定位。
    const QStringList searchableFields{
        QString::fromStdString(processRecord.processName),
        QString::number(processRecord.pid),
        QString::fromStdString(processRecord.imagePath),
        QString::fromStdString(processRecord.r0ImagePath),
        QString::fromStdString(processRecord.commandLine),
        QString::fromStdString(processRecord.userName),
        QString::fromStdString(processRecord.signatureState),
        processR0StatusText(processRecord.r0Status),
        processFieldSourceText(processRecord.r0ProtectionSource),
        QString::fromStdString(processRecord.startTimeText),
        QString::number(processRecord.parentPid)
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

void ProcessDock::applyDefaultColumnWidths()
{
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::Name), 280);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::Pid), 80);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::DetectionResult), 155);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::DetectionMethods), 220);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::Cpu), 80);
    m_processTable->setColumnWidth(
        toColumnIndex(TableColumn::CpuCore),
        ks::ui::ProcessCpuCapacityCellSizeHint(
            m_processTable->fontMetrics(),
            m_logicalCpuCount).width());
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::Ram), 90);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::Disk), 95);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::Gpu), 80);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::Net), 95);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::Signature), 260);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::Path), 280);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::ParentPid), 90);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::CommandLine), 320);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::User), 180);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::StartTime), 160);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::IsAdmin), 90);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::PplLevel), 220);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::Protection), 130);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::Ppl), 120);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::HandleCount), 90);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::HandleTable), 180);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::SectionObject), 180);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::R0Status), 130);

    // ======== 任务管理器对齐列 ========
    // 宽度按“表头文案 + 典型取值”估算，用户拖动后由全局列宽自适应器保留手动值。
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::PackageName), 280);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::Status), 90);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::SessionId), 80);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::JobObject), 100);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::InjectionSurface), 170);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::CpuTime), 100);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::CycleTime), 140);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::WorkingSet), 180);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::PeakWorkingSet), 150);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::WorkingSetDelta), 150);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::ActivePrivateWorkingSet), 190);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::PrivateWorkingSet), 160);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::SharedWorkingSet), 160);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::CommitSize), 180);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::PagedPool), 120);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::NonPagedPool), 130);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::PageFaults), 110);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::PageFaultDelta), 130);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::BasePriority), 100);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::ThreadCount), 70);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::UserObjects), 90);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::GdiObjects), 90);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::IoReads), 100);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::IoWrites), 100);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::IoOther), 100);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::IoReadBytes), 130);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::IoWriteBytes), 130);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::IoOtherBytes), 130);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::OsContext), 140);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::Platform), 90);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::UacVirtualization), 110);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::Description), 260);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::DataExecutionPrevention), 130);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::ControlFlowGuard), 120);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::HardwareStackProtection), 190);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::EnterpriseContext), 110);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::DpiAwareness), 130);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::PowerThrottling), 100);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::GpuEngine), 130);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::GpuDedicatedMemory), 140);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::GpuSharedMemory), 140);
    m_processTable->setColumnWidth(toColumnIndex(TableColumn::ProcessType), 110);
}

std::vector<int> ProcessDock::defaultVisibleColumnsForViewMode(const ViewMode viewMode)
{
    // 输入：内置视图预设。
    // 处理：给出该预设默认展示的列集合；每个预设都强制包含进程名与 PID。
    // 返回：列逻辑索引集合，是 applyViewMode 与“恢复默认”共用的唯一事实来源。
    std::vector<int> visibleColumns{
        toColumnIndex(TableColumn::Name),
        toColumnIndex(TableColumn::Pid),
        toColumnIndex(TableColumn::DetectionResult),
        toColumnIndex(TableColumn::DetectionMethods)
    };

    const auto appendColumns = [&visibleColumns](const std::initializer_list<TableColumn> columns) -> void
        {
            for (const TableColumn column : columns)
            {
                visibleColumns.push_back(toColumnIndex(column));
            }
        };

    switch (viewMode)
    {
    case ViewMode::Detail:
        // 详细信息：静态与管理信息，不带性能计数器列。
        appendColumns({
            TableColumn::Status,
            TableColumn::Signature,
            TableColumn::Path,
            TableColumn::ParentPid,
            TableColumn::CommandLine,
            TableColumn::User,
            TableColumn::StartTime,
            TableColumn::IsAdmin,
            TableColumn::PplLevel,
            TableColumn::Description,
            TableColumn::Platform,
            TableColumn::Protection,
            TableColumn::Ppl,
            TableColumn::HandleTable,
            TableColumn::SectionObject,
            TableColumn::R0Status });
        break;

    case ViewMode::Memory:
        appendColumns({
            TableColumn::WorkingSet,
            TableColumn::PeakWorkingSet,
            TableColumn::WorkingSetDelta,
            TableColumn::ActivePrivateWorkingSet,
            TableColumn::PrivateWorkingSet,
            TableColumn::SharedWorkingSet,
            TableColumn::CommitSize,
            TableColumn::PagedPool,
            TableColumn::NonPagedPool,
            TableColumn::PageFaults,
            TableColumn::PageFaultDelta });
        break;

    case ViewMode::DiskIo:
        appendColumns({
            TableColumn::Disk,
            TableColumn::IoReads,
            TableColumn::IoWrites,
            TableColumn::IoOther,
            TableColumn::IoReadBytes,
            TableColumn::IoWriteBytes,
            TableColumn::IoOtherBytes });
        break;

    case ViewMode::Gpu:
        appendColumns({
            TableColumn::Gpu,
            TableColumn::GpuEngine,
            TableColumn::GpuDedicatedMemory,
            TableColumn::GpuSharedMemory,
            TableColumn::CpuTime,
            TableColumn::CycleTime });
        break;

    case ViewMode::Security:
        appendColumns({
            TableColumn::Signature,
            TableColumn::User,
            TableColumn::IsAdmin,
            TableColumn::PplLevel,
            TableColumn::UacVirtualization,
            TableColumn::DataExecutionPrevention,
            TableColumn::ControlFlowGuard,
            TableColumn::HardwareStackProtection,
            TableColumn::EnterpriseContext,
            TableColumn::JobObject,
            TableColumn::PackageName });
        break;

    case ViewMode::Kernel:
        appendColumns({
            TableColumn::Protection,
            TableColumn::Ppl,
            TableColumn::HandleTable,
            TableColumn::SectionObject,
            TableColumn::R0Status,
            TableColumn::SessionId,
            TableColumn::BasePriority,
            TableColumn::ThreadCount,
            TableColumn::HandleCount });
        break;

    case ViewMode::Monitor:
    default:
        // 监视预设只保留常用资源指标；会话和内核字段由其它预设或手动选择列提供。
        appendColumns({
            TableColumn::Cpu,
            TableColumn::WorkingSet,
            TableColumn::CommitSize,
            TableColumn::Disk,
            TableColumn::Gpu,
            TableColumn::Net,
            TableColumn::HandleCount,
            TableColumn::CpuCore });
        break;
    }

    return visibleColumns;
}

QString ProcessDock::viewModeDisplayName(const ViewMode viewMode)
{
    switch (viewMode)
    {
    case ViewMode::Detail:
        return processContextText("process.view.detail", QStringLiteral("详细信息视图"));
    case ViewMode::Memory:
        return processContextText("process.view.memory", QStringLiteral("内存视图"));
    case ViewMode::DiskIo:
        return processContextText("process.view.disk_io", QStringLiteral("磁盘 I/O 视图"));
    case ViewMode::Gpu:
        return processContextText("process.view.gpu", QStringLiteral("GPU 视图"));
    case ViewMode::Security:
        return processContextText("process.view.security", QStringLiteral("安全策略视图"));
    case ViewMode::Kernel:
        return processContextText("process.view.kernel", QStringLiteral("内核证据视图"));
    case ViewMode::Monitor:
    default:
        return processContextText("process.view.monitor", QStringLiteral("监视视图"));
    }
}

void ProcessDock::applyViewMode(const ViewMode viewMode)
{
    if (m_processTable == nullptr)
    {
        return;
    }

    const bool hideR0OnlyColumns = m_autoHideUnavailableR0Columns;

    // 先全部隐藏，再按预设打开目标列，保证状态可预测。
    for (int column = 0; column < static_cast<int>(TableColumn::Count); ++column)
    {
        m_processTable->setColumnHidden(column, true);
    }

    for (const int columnIndex : defaultVisibleColumnsForViewMode(viewMode))
    {
        if (columnIndex < 0 || columnIndex >= static_cast<int>(TableColumn::Count))
        {
            continue;
        }

        // R0 扩展整轮不可用时不展示内核专属列：整列都会是 Unavailable，没有信息量。
        if (hideR0OnlyColumns &&
            processColumnGroupOf(static_cast<TableColumn>(columnIndex)) == ProcessColumnGroup::Kernel)
        {
            continue;
        }
        m_processTable->setColumnHidden(columnIndex, false);
    }

    // 用户在“选择列”里添加/移除的列必须压在视图预设之上，
    // 否则每次切换视图都会把用户自己配的列冲掉。
    applyUserColumnVisibilityOverrides();
    applyAdaptiveColumnWidths();
}

void ProcessDock::applyCustomView(const int customIndex)
{
    if (m_processTable == nullptr ||
        customIndex < 0 ||
        customIndex >= static_cast<int>(m_customViews.size()))
    {
        return;
    }

    // 自定义视图直接定义完整列集合，因此不再叠加逐列覆盖：
    // 用户此后在“选择列”里的调整会重新写入覆盖表，并可另存为新的视图。
    m_userColumnVisibilityOverride.clear();

    const ProcessCustomView& customView = m_customViews[static_cast<std::size_t>(customIndex)];
    std::unordered_set<int> visibleColumnSet(
        customView.visibleColumns.begin(),
        customView.visibleColumns.end());
    // 进程名与 PID 是行标识，任何视图都必须保留。
    visibleColumnSet.insert(toColumnIndex(TableColumn::Name));
    visibleColumnSet.insert(toColumnIndex(TableColumn::Pid));

    for (int columnIndex = 0; columnIndex < static_cast<int>(TableColumn::Count); ++columnIndex)
    {
        bool shouldShow = (visibleColumnSet.find(columnIndex) != visibleColumnSet.end());
        if (shouldShow &&
            m_autoHideUnavailableR0Columns &&
            processColumnGroupOf(static_cast<TableColumn>(columnIndex)) == ProcessColumnGroup::Kernel)
        {
            shouldShow = false;
        }
        m_processTable->setColumnHidden(columnIndex, !shouldShow);
    }

    saveProcessColumnLayoutToSettings();
    applyAdaptiveColumnWidths();

    kLogEvent logEvent;
    info << logEvent
        << "[ProcessDock] 已应用自定义视图, name=" << customView.name.toStdString()
        << ", columnCount=" << visibleColumnSet.size()
        << eol;
}

void ProcessDock::applyAdaptiveColumnWidths()
{
    // 该函数作用：
    // - 只把进程表列切到可交互模式，并请求全局列宽自适应器按 viewport 压缩默认宽度；
    // - 不再强制 Stretch，也不修改滚动条策略，用户拖宽列后允许横向滚动条自然出现；
    // - 若用户已经手动调整过列宽，全局自适应器会跳过本次请求以保留用户宽度。
    if (m_processTable == nullptr)
    {
        return;
    }

    QHeaderView* headerView = m_processTable->horizontalHeader();
    if (headerView == nullptr)
    {
        return;
    }

    headerView->setStretchLastSection(false);
    for (int column = 0; column < static_cast<int>(TableColumn::Count); ++column)
    {
        headerView->setSectionResizeMode(column, QHeaderView::Interactive);
    }

    ks::ui::RequestTableColumnAutoFit(m_processTable);
}

void ProcessDock::resizeEvent(QResizeEvent* event)
{
    QWidget::resizeEvent(event);

    // Dock 尺寸变化后只请求一次默认自适应：
    // - 未手动调列宽时压入 viewport；
    // - 已手动调列宽时保留用户宽度，横向滚动条按需出现。
    applyAdaptiveColumnWidths();
}

void ProcessDock::requestAsyncRefresh(const bool forceRefresh)
{
    // 需求：每次刷新前都检测 Ctrl，按下则跳过本轮（无论是否强制刷新）。
    if ((::GetAsyncKeyState(VK_CONTROL) & 0x8000) != 0)
    {
        kLogEvent logEvent;
        dbg << logEvent << "[ProcessDock] 检测到 Ctrl 按下，本轮刷新跳过。" << eol;
        return;
    }

    // 非强制刷新时，暂停监视或正在刷新则直接跳过。
    if (!forceRefresh)
    {
        // 右键菜单弹出期间冻结周期刷新，防止菜单绑定项被重建后失效。
        if (m_contextMenuVisible)
        {
            kLogEvent logEvent;
            dbg << logEvent << "[ProcessDock] 右键菜单处于打开状态，本轮刷新跳过。" << eol;
            return;
        }

        if (!m_monitoringEnabled || m_refreshInProgress)
        {
            kLogEvent logEvent;
            dbg << logEvent
                << "[ProcessDock] 跳过非强制刷新, monitoringEnabled=" << (m_monitoringEnabled ? "true" : "false")
                << ", refreshInProgress=" << (m_refreshInProgress ? "true" : "false")
                << eol;
            return;
        }

        // 后台保持刷新/记录约束“是否继续刷新”：
        // - 默认离开进程列表页就不再继续刷新；
        // - 勾选后允许后台继续枚举；
        // - “不记录历史”只影响是否写记录，不应阻断列表刷新。
        if (!isProcessActivityRefreshAllowedNow())
        {
            kLogEvent logEvent;
            dbg << logEvent << "[ProcessDock] 跳过非强制刷新：进程页不可见且未启用后台保持刷新/记录。" << eol;
            updateProcessActivityStatusLabel();
            return;
        }
    }

    // 强制刷新也要避免并发任务叠加。
    if (m_refreshInProgress)
    {
        kLogEvent logEvent;
        dbg << logEvent << "[ProcessDock] 跳过刷新：当前已有后台刷新任务在执行。" << eol;
        return;
    }
    m_refreshInProgress = true;

    // 复制当前缓存快照给后台线程，避免跨线程读写冲突。
    const int strategyIndex = m_listMethods->strategyIndex();
    // 静态详情预算按“当前是否真的显示了需要打开进程才能补齐的列”判定，
    // 而不是绑定在某个具体视图上：用户在任意视图手动加上命令行/描述列时同样需要补齐。
    const bool detailModeEnabled = isStaticDetailIntensiveViewActive();
    const bool queryKernelProcessList = m_listMethods->compareKernel();
    const bool isFirstRefresh = m_cacheByIdentity.empty();
    const int staticDetailFillBudget =
        detailModeEnabled
        ? (isFirstRefresh ? 96 : 48)   // 详细视图也做预算控制，避免首轮全量静态查询导致 UI 抖动。
        : (isFirstRefresh ? 8 : 4);    // 监视视图优先速度，预算更小。
    // 按需采集位图：
    // - 只有用户真正显示了 GDI 对象、作业、缓解策略、显存等列时，才让后台为它们付出额外句柄/PDH 成本；
    // - 默认列布局下该值为 0，刷新开销与补齐这些列之前完全一致。
    const std::uint32_t detailDemandFlags = currentProcessDetailDemandFlags();
    const std::uint32_t cpuCount = m_logicalCpuCount;
    auto previousCache = m_cacheByIdentity;
    auto previousExitObservations = m_exitObservations;
    auto previousCounters = m_counterSampleByIdentity;
    syncProcessEtwCaptureDemand();
    const auto networkService = m_processNetworkTrafficCaptureStarted
        ? m_processNetworkTrafficService : nullptr;
    const auto networkLifecycle = m_processNetworkCaptureLifecycle;
    const auto networkCaptureGeneration = networkLifecycle->Generation();
    const bool resetNetworkBaseline = m_processNetworkBaselineResetRequired;
    const bool cpuCoreCaptureAllowed = m_cpuCoreUsageCaptureStarted;
    const std::uint64_t cpuCoreCaptureGeneration = m_cpuCoreCaptureLifecycle->Generation();
    const std::shared_ptr<ks::process::ProcessCpuCoreEtwMonitor> cpuCoreUsageService =
        cpuCoreCaptureAllowed ? m_cpuCoreUsageService : nullptr;
    const std::chrono::steady_clock::time_point cpuCoreSnapshotNow =
        std::chrono::steady_clock::now();
    const bool cpuCoreSnapshotDue =
        cpuCoreUsageService != nullptr &&
        (m_lastCpuCoreUsageSnapshotTime.time_since_epoch().count() == 0 ||
            std::chrono::duration_cast<std::chrono::milliseconds>(
                cpuCoreSnapshotNow - m_lastCpuCoreUsageSnapshotTime).count() >=
                CpuCoreSnapshotMinimumIntervalMilliseconds);
    if (cpuCoreSnapshotDue)
    {
        // 投递时就更新时间，刷新任务本身互斥，因此不会并发生成两份逐核心矩阵。
        m_lastCpuCoreUsageSnapshotTime = cpuCoreSnapshotNow;
    }
    const std::shared_ptr<const ks::process::CpuCoreUsageSnapshot> previousCpuCoreUsageSnapshot =
        m_latestCpuCoreUsageSnapshot;

    // ticket 用于丢弃过期结果（防止乱序覆盖）。
    const std::uint64_t localTicket = ++m_refreshTicket;
    m_lastRefreshStartTime = std::chrono::steady_clock::now();
    QPointer<ProcessDock> guard(this);

    {
        kLogEvent logEvent;
        info << logEvent
            << "[ProcessDock] 进程监视刷新开始, ticket=" << localTicket
            << ", force=" << (forceRefresh ? "true" : "false")
            << ", strategy=" << strategyToText(toStrategy(strategyIndex))
            << ", detailMode=" << (detailModeEnabled ? "true" : "false")
            << ", kernelCompare=" << (queryKernelProcessList ? "true" : "false")
            << ", staticBudget=" << staticDetailFillBudget
            << ", cacheSize=" << previousCache.size()
            << ", uiTableIntervalMs=" << tableRefreshIntervalMillisecondsFromInput()
            << ", sampleIntervalMs=" << refreshIntervalMillisecondsFromInput()
            << eol;
    }

    // QRunnable + 线程池：满足“异步刷新，不阻塞 GUI”。
    // 注意：forceUiRefresh 必须在进入后台 lambda 前保存成局部值；
    // 否则内层 QueuedConnection lambda 在工作线程里无法再引用 requestAsyncRefresh 的参数。
    const bool forceUiRefresh = forceRefresh;
    const auto fast = ksword::detection::fastMethods(m_listMethods->selectedMethods());
    QRunnable* backgroundTask = QRunnable::create([
        cpu = ks::ui::TaskCpuScope::capture(),
        guard,
        fast, detectionRevision = m_detectionRevision,
        localTicket,
        strategyIndex,
        detailModeEnabled,
        queryKernelProcessList,
        staticDetailFillBudget,
        detailDemandFlags,
        cpuCount,
        forceUiRefresh,
        previousCache = std::move(previousCache),
        previousExitObservations = std::move(previousExitObservations),
        previousCounters = std::move(previousCounters),
        networkService,
        networkLifecycle,
        networkCaptureGeneration,
        resetNetworkBaseline,
        cpuCoreUsageService,
        cpuCoreCaptureLifecycle = m_cpuCoreCaptureLifecycle,
        cpuCoreCaptureGeneration,
        cpuCoreSnapshotDue,
        previousCpuCoreUsageSnapshot]() mutable {
        const ks::ui::TaskCpuScope measurement(cpu, ks::ui::TaskCpuPhase::Worker);
        std::unordered_map<std::uint32_t, NetworkTrafficCounters> networkTrafficSnapshot;
        const auto networkHealth = networkService ? networkService->SnapshotHealth() : ks::network::ProcessNetworkEtwHealth{};
        bool networkSnapshotValid = false;
        std::uint64_t networkSnapshotTick = 0;
        if (networkService) (void)networkLifecycle->SnapshotIfCurrent(networkCaptureGeneration, [&]()
            {
                const auto health = networkService->SnapshotHealth();
                if (health.isRunning && !health.dataLossDetected && health.acceptedEvents != 0) {
                    networkTrafficSnapshot = ProcessDock::snapshotProcessNetworkTrafficCounters(networkService);
                    networkSnapshotTick = steadyNow100ns();
                    networkSnapshotValid = true;
                }
            });
        if (resetNetworkBaseline || !networkSnapshotValid)
        {
            // Preserve CPU/IO/memory baselines. The first post-pause network interval starts
            // at this snapshot and cannot spread hidden time across an instantaneous rate.
            for (auto& pair : previousCounters)
            {
                const auto cached = previousCache.find(pair.first);
                const auto counter = cached == previousCache.end()
                    ? networkTrafficSnapshot.end()
                    : networkTrafficSnapshot.find(cached->second.record.pid);
                pair.second.networkRxBytes = counter == networkTrafficSnapshot.end() ? 0 : counter->second.rxBytes;
                pair.second.networkTxBytes = counter == networkTrafficSnapshot.end() ? 0 : counter->second.txBytes;
                pair.second.hasNetworkBaseline = false;
            }
        }

        // 先在工作线程构造完整 PID/TID×核心快照，ETW 回调锁竞争不会占用 GUI 事件循环。
        std::shared_ptr<const ks::process::CpuCoreUsageSnapshot> cpuCoreUsageSnapshot =
            previousCpuCoreUsageSnapshot;
        if (cpuCoreUsageService != nullptr && cpuCoreSnapshotDue)
        {
            // 即使异步 Start 尚未完成也取得带处理器拓扑的失效态快照，让 UI 画灰槽而非假 0%。
            cpuCoreUsageSnapshot.reset();
            (void)cpuCoreCaptureLifecycle->SnapshotIfCurrent(cpuCoreCaptureGeneration, [&]()
            {
                cpuCoreUsageSnapshot = std::make_shared<ks::process::CpuCoreUsageSnapshot>(
                    cpuCoreUsageService->SnapshotAndReset());
            });
        }

        ProcessDock::RefreshResult refreshResult = ProcessDock::buildRefreshResult(
            strategyIndex,
            detailModeEnabled,
            queryKernelProcessList,
            staticDetailFillBudget,
            detailDemandFlags,
            localTicket,
            previousCache,
            previousCounters,
            networkTrafficSnapshot,
            cpuCount, networkSnapshotValid, networkSnapshotTick, previousExitObservations);
        refreshResult.detectionRevision = detectionRevision;
        if (!fast.empty())
            refreshResult.fastDetection = ksword::detection::summarizeProcesses(ksword::detection::RunSelected(fast));
        refreshResult.cpuCoreUsageSnapshot = std::move(cpuCoreUsageSnapshot);
        refreshResult.cpuCoreCaptureGeneration = cpuCoreCaptureGeneration;
        refreshResult.networkCaptureGeneration = networkCaptureGeneration;
        refreshResult.networkSnapshotValid = networkSnapshotValid;
        refreshResult.networkCaptureState = !networkHealth.isRunning ? 0 : networkHealth.dataLossDetected ? 2 : networkSnapshotValid ? 3 : 1;
        refreshResult.networkCaptureError = networkHealth.errorText;

        if (guard == nullptr)
        {
            return;
        }

        // 结果通过队列连接回主线程更新 UI。
        QMetaObject::invokeMethod(guard, [
            cpu,
            guard,
            localTicket,
            refreshResult = std::move(refreshResult),
            forceUiRefresh]() mutable {
            const ks::ui::TaskCpuScope measurement(cpu, ks::ui::TaskCpuPhase::Completion);
            if (guard == nullptr)
            {
                return;
            }

            // 只接受最新 ticket 的结果，旧结果直接丢弃。
            if (localTicket < guard->m_refreshTicket)
            {
                guard->m_refreshInProgress = false;
                return;
            }

            guard->applyRefreshResult(std::move(refreshResult), forceUiRefresh);
            guard->m_refreshInProgress = false;
        }, Qt::QueuedConnection);
    });

    backgroundTask->setAutoDelete(true);
    QThreadPool::globalInstance()->start(backgroundTask);
}

void ProcessDock::applyRefreshResult(RefreshResult refreshResult, const bool forceUiRefresh)
{
    // 后台快照不仅会重建模型，也会先替换菜单动作查询使用的进程缓存。
    // 菜单打开时把整次提交延后，避免旧行与新缓存短暂错配。
    if (ks::ui::IsTableUiCommitBlockedByContextMenu({m_processTable}))
    {
        auto deferredResult = std::make_shared<RefreshResult>(std::move(refreshResult));
        const QPointer<ProcessDock> safeThis(this);
        if (ks::ui::DeferTableUiCommitIfContextMenuOpen(
                this,
                QStringLiteral("process-main-refresh-result"),
                {m_processTable},
                [safeThis, deferredResult, forceUiRefresh]() mutable
                {
                    if (!safeThis.isNull())
                    {
                        safeThis->applyRefreshResult(std::move(*deferredResult), forceUiRefresh);
                    }
                }))
        {
            return;
        }
        refreshResult = std::move(*deferredResult);
    }

    if (refreshResult.detectionRevision == m_detectionRevision && refreshResult.fastDetection.usable)
        m_fastDetection = std::move(refreshResult.fastDetection);

    // 计算主线程观测耗时，用于“刷新状态标签”和日志输出。
    const auto nowTime = std::chrono::steady_clock::now();
    const auto elapsedMs = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(nowTime - m_lastRefreshStartTime).count());

    if (refreshResult.networkSnapshotValid &&
        refreshResult.networkCaptureGeneration == m_processNetworkCaptureLifecycle->Generation())
    {
        m_processNetworkBaselineResetRequired = false;
    }
    if (currentEtwCaptureDemand().RefreshAllowed()) ensureProcessNetworkTrafficCaptureStarted();
    const char* networkStates[] = {"网络采集未启动或已停止", "正在等待有效的网络事件与采样间隔", "网络事件发生丢失，需要重新启动采集", "网络采集正常"};
    m_networkCaptureStatus = ks::i18n::sourceText(QString::fromUtf8(networkStates[std::clamp(refreshResult.networkCaptureState, 0, 3)]));
    if (!refreshResult.networkCaptureError.empty()) m_networkCaptureStatus += QLatin1Char('\n') + QString::fromStdString(refreshResult.networkCaptureError);
    if (m_activityNetworkButton) m_activityNetworkButton->setToolTip(m_networkCaptureStatus);

    restorePersistedAffinityForNewProcesses(refreshResult);

    // 逐核心快照与本轮进程缓存来自同一次 ticket；暂停后到达的旧结果不得复活最后一帧。
    const std::shared_ptr<const ks::process::CpuCoreUsageSnapshot> previousCpuCoreSnapshot =
        m_latestCpuCoreUsageSnapshot;
    if (m_monitoringEnabled &&
        m_cpuCoreUsageCaptureDesired->load(std::memory_order_acquire) &&
        refreshResult.cpuCoreCaptureGeneration == m_cpuCoreCaptureLifecycle->Generation())
    {
        m_latestCpuCoreUsageSnapshot = std::move(refreshResult.cpuCoreUsageSnapshot);
    }
    else
    {
        m_latestCpuCoreUsageSnapshot.reset();
    }
    const bool cpuCoreSnapshotChanged =
        previousCpuCoreSnapshot != m_latestCpuCoreUsageSnapshot;

    // 把最新进程数据同步到已打开的详情窗口（若对应进程仍存在）。
    // 性能策略：
    // 1) 仅同步“可见且未最小化”的详情窗口；
    // 2) 轻微变化由节流器吸收，避免每轮刷新都触发重型解析链路。
    const std::chrono::milliseconds detailWindowSyncInterval(1500);
    for (auto windowIt = m_detailWindowByIdentity.begin(); windowIt != m_detailWindowByIdentity.end();)
    {
        if (windowIt->second == nullptr)
        {
            m_detailWindowLastSyncTimeByIdentity.erase(windowIt->first);
            windowIt = m_detailWindowByIdentity.erase(windowIt);
            continue;
        }

        const QPointer<ProcessDetailWindow>& detailWindow = windowIt->second;
        if (!detailWindow->isVisible() || detailWindow->isMinimized())
        {
            ++windowIt;
            continue;
        }

        const auto nextCacheIt = refreshResult.nextCache.find(windowIt->first);
        if (nextCacheIt == refreshResult.nextCache.end())
        {
            ++windowIt;
            continue;
        }

        const auto previousCacheIt = m_cacheByIdentity.find(windowIt->first);
        const bool hasSignificantChange =
            (previousCacheIt == m_cacheByIdentity.end()) ||
            hasDetailWindowSignificantChange(previousCacheIt->second.record, nextCacheIt->second.record);

        const auto lastSyncIt = m_detailWindowLastSyncTimeByIdentity.find(windowIt->first);
        const bool reachPeriodicSyncTime =
            (lastSyncIt == m_detailWindowLastSyncTimeByIdentity.end()) ||
            (std::chrono::duration_cast<std::chrono::milliseconds>(nowTime - lastSyncIt->second) >= detailWindowSyncInterval);

        if (hasSignificantChange || reachPeriodicSyncTime)
        {
            detailWindow->updateBaseRecord(nextCacheIt->second.record);
            syncCpuCoreUsageToDetailWindow(detailWindow, nextCacheIt->second.record);
            m_detailWindowLastSyncTimeByIdentity[windowIt->first] = nowTime;
        }
        ++windowIt;
    }

    // 用新结果替换缓存；表格重绘由独立“列表刷新(s)”节流，避免高频打点拖垮 UI。
    m_cacheByIdentity = std::move(refreshResult.nextCache);
    m_exitObservations = std::move(refreshResult.nextExitObservations);
    m_counterSampleByIdentity = std::move(refreshResult.nextCounters);
    pruneProcessNetworkTrafficCounters();

    // 每轮刷新立即为全部进程映像投递后台图标查询，表格不再等待滚动空闲期。
    queueProcessIconExtractionsForCurrentProcesses();

    appendCurrentPerformanceSamplesToDetailWindows();
    appendProcessActivitySample();
    if (!isProcessListPageVisibleForRecording() && !isProcessActivityTableSnapshotActive())
    {
        // 规范数据及历史照常推进；隐藏主表只记一次待展示状态。
        m_processTableProjectionPending = true;
    }
    const bool processTableRebuilt = shouldRebuildProcessTableForRefresh(forceUiRefresh);
    if (processTableRebuilt)
    {
        rebuildTable();
        m_lastProcessTableRebuildTime = nowTime;
    }
    else if (cpuCoreSnapshotChanged && isProcessListPageVisibleForRecording() &&
        !isProcessActivityTableSnapshotActive() && m_processTable != nullptr &&
        m_processTable->viewport() != nullptr)
    {
        // 逐核心快照独立于整表 2 秒节流：只重绘 CPU 列可见矩形，不触碰其它列或模型行。
        const int cpuColumn = toColumnIndex(TableColumn::CpuCore);
        const int cpuColumnLeft = m_processTable->columnViewportPosition(cpuColumn);
        const int cpuColumnWidth = m_processTable->columnWidth(cpuColumn);
        const QRect cpuViewportRect(
            cpuColumnLeft,
            0,
            cpuColumnWidth,
            m_processTable->viewport()->height());
        m_processTable->viewport()->update(
            cpuViewportRect.intersected(m_processTable->viewport()->rect()));
    }
    if (m_sideTabWidget != nullptr && m_sideTabWidget->currentWidget() == m_threadPage)
    {
        requestAsyncThreadRefresh(false);
    }

    // 输出详细刷新日志，便于后续性能与正确性排查。
    {
        kLogEvent logEvent;
        info << logEvent
            << "[ProcessDock] 刷新完成, elapsedMs(main)=" << elapsedMs
            << ", elapsedMs(worker)=" << refreshResult.workerElapsedMs
            << ", strategySelected=" << strategyToText(refreshResult.selectedStrategy)
            << ", strategyActual=" << strategyToText(refreshResult.actualStrategy)
            << ", enumerated=" << refreshResult.enumeratedCount
            << ", reused=" << refreshResult.reusedProcessCount
            << ", new=" << refreshResult.newProcessCount
            << ", exitedHold=" << refreshResult.exitedProcessCount
            << ", staticFilled=" << refreshResult.staticFilledCount
            << ", staticDeferred=" << refreshResult.staticDeferredCount
            << ", imagePathFilled=" << refreshResult.imagePathFilledCount
            << ", kernelCompareEnabled=" << (refreshResult.kernelCompareEnabled ? "true" : "false")
            << ", kernelQuerySucceeded=" << (refreshResult.kernelQuerySucceeded ? "true" : "false")
            << ", kernelEnumerated=" << refreshResult.kernelEnumeratedCount
            << ", kernelOnly=" << refreshResult.kernelOnlyCount
            << ", kernelDetail=" << refreshResult.kernelQueryDetailText
            << ", cacheNow=" << m_cacheByIdentity.size()
            << ", uiRebuildForced=" << (forceUiRefresh ? "true" : "false")
            << eol;
    }
}

void ProcessDock::restorePersistedAffinityForNewProcesses(RefreshResult& refreshResult)
{
    // currentIdentityKeys：用于清理已经退出进程的完成与退避记录。
    std::unordered_set<std::string> currentIdentityKeys;
    currentIdentityKeys.reserve(refreshResult.nextCache.size());

    // nowTime：整轮恢复共用单调时间，保证同一刷新中的退避判断一致。
    const std::chrono::steady_clock::time_point nowTime = std::chrono::steady_clock::now();

    // restoredRuleCount：统计本轮成功应用的持久化规则数量。
    std::size_t restoredRuleCount = 0U;

    // failedRuleCount：统计本轮实际尝试后失败的规则数量。
    std::size_t failedRuleCount = 0U;

    for (const auto& cachePair : refreshResult.nextCache)
    {
        // identityKey：PID 与创建时间组成的进程实例稳定标识。
        const std::string& identityKey = cachePair.first;

        // cacheEntry：本轮刷新得到的进程缓存条目。
        const CacheEntry& cacheEntry = cachePair.second;
        currentIdentityKeys.insert(identityKey);
        if (cacheEntry.isExitedInLatestRound || cacheEntry.isKernelOnlyInLatestRound ||
            cacheEntry.record.pid == 0U || cacheEntry.record.imagePath.empty() ||
            m_affinityRestoreCompletedIdentityKeys.find(identityKey) !=
                m_affinityRestoreCompletedIdentityKeys.end())
        {
            continue;
        }

        // retryIt：若上次恢复失败，用于判断本轮是否已到重试时间。
        const auto retryIt = m_affinityRestoreRetryByIdentity.find(identityKey);
        if (retryIt != m_affinityRestoreRetryByIdentity.end() &&
            nowTime < retryIt->second.nextAttemptTime)
        {
            continue;
        }

        // ruleFound：区分“明确无规则”和读取/应用失败，避免把失败误记为完成。
        bool ruleFound = false;

        // detailText：接收注册表读取、句柄打开或亲和性设置的诊断信息。
        std::string detailText;

        // restoreOk：仅当规则读取与实际应用均成功时为 true。
        const bool restoreOk = ks::process::restorePersistedProcessAffinityRule(
            static_cast<DWORD>(cacheEntry.record.pid),
            cacheEntry.record.imagePath,
            &ruleFound,
            &detailText);

        // 成功且明确没有规则时完成记账，不再重复查询同一进程实例。
        if (restoreOk && !ruleFound)
        {
            m_affinityRestoreCompletedIdentityKeys.insert(identityKey);
            m_affinityRestoreRetryByIdentity.erase(identityKey);
            continue;
        }

        // restoreEvent：让每次实际恢复及其诊断信息共享一个可追踪日志事件。
        kLogEvent restoreEvent;
        (restoreOk ? info : warn) << restoreEvent
            << "[ProcessDock] persisted CPU affinity restore, pid=" << cacheEntry.record.pid
            << ", imagePath=" << cacheEntry.record.imagePath
            << ", ok=" << (restoreOk ? "true" : "false")
            << ", detail=" << (detailText.empty() ? "none" : detailText) << eol;
        if (restoreOk)
        {
            m_affinityRestoreCompletedIdentityKeys.insert(identityKey);
            m_affinityRestoreRetryByIdentity.erase(identityKey);
            ++restoredRuleCount;
        }
        else
        {
            // retryState：保存本进程实例的连续失败次数与下一次重试时间。
            AffinityRestoreRetryState& retryState =
                m_affinityRestoreRetryByIdentity[identityKey];
            if (retryState.consecutiveFailureCount < std::numeric_limits<std::uint32_t>::max())
            {
                ++retryState.consecutiveFailureCount;
            }

            // retryDelay：失败次数对应的有上限指数退避时长。
            const std::chrono::milliseconds retryDelay =
                affinityRestoreRetryDelay(retryState.consecutiveFailureCount);
            retryState.nextAttemptTime = nowTime + retryDelay;

            // retryEvent：记录自动恢复仍会继续，以及下一次允许尝试的等待时间。
            kLogEvent retryEvent;
            warn << retryEvent
                << "[ProcessDock] persisted CPU affinity restore will retry, pid="
                << cacheEntry.record.pid
                << ", failureCount=" << retryState.consecutiveFailureCount
                << ", retryAfterMs=" << retryDelay.count()
                << eol;
            ++failedRuleCount;
        }
    }

    // 进程退出后清除完成记录，使未来复用 PID 但创建时间不同的实例独立判断。
    for (auto it = m_affinityRestoreCompletedIdentityKeys.begin();
         it != m_affinityRestoreCompletedIdentityKeys.end();)
    {
        if (currentIdentityKeys.find(*it) == currentIdentityKeys.end())
        {
            it = m_affinityRestoreCompletedIdentityKeys.erase(it);
        }
        else
        {
            ++it;
        }
    }

    // 同步清理退出进程的失败退避状态，避免长时间运行后积累无效 identity。
    for (auto it = m_affinityRestoreRetryByIdentity.begin();
         it != m_affinityRestoreRetryByIdentity.end();)
    {
        if (currentIdentityKeys.find(it->first) == currentIdentityKeys.end())
        {
            it = m_affinityRestoreRetryByIdentity.erase(it);
        }
        else
        {
            ++it;
        }
    }

    if (restoredRuleCount != 0U || failedRuleCount != 0U)
    {
        kLogEvent restoreSummaryEvent;
        (failedRuleCount == 0U ? info : warn) << restoreSummaryEvent
            << "[ProcessDock] persisted CPU affinity restore summary, restored=" << restoredRuleCount
            << ", failed=" << failedRuleCount << eol;
    }
}

bool ProcessDock::shouldRebuildProcessTableForRefresh(const bool forceUiRefresh) const
{
    if (!isProcessListPageVisibleForRecording())
    {
        return false;
    }
    // 明确操作及重显消费一次；不变的冻结样本不被每轮实时采样重新投影。
    if (forceUiRefresh || m_processTableProjectionPending || m_lastProcessTableRebuildTime.time_since_epoch().count() == 0)
    {
        return true;
    }

    if (isProcessActivityTableSnapshotActive())
    {
        return !isProcessActivitySnapshotProjectionCurrent();
    }

    // 非强制后台监视按独立 UI 间隔节流，避免高频采样时重建整张进程表。
    const int intervalMs = tableRefreshIntervalMillisecondsFromInput();
    const auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - m_lastProcessTableRebuildTime).count();
    return elapsedMs >= intervalMs;
}

std::vector<ks::process::ProcessRecord> ProcessDock::enumerateProcessSnapshot(
    int strategyIndex, bool queryKernelProcessList, std::uint32_t detailDemandFlags, RefreshResult& refreshResult,
    std::uint64_t& sampleTick, std::unordered_set<std::uint32_t>& kernelOnlyPidSet,
    std::unordered_map<std::uint32_t, KernelProcessSnapshotEntry>& kernelProcessByPid,
    const std::unordered_map<std::string, ksword::ark::ProcessEntry>& previousExitObservations,
    const std::function<void(const std::vector<ks::process::ProcessRecord>&)>& userListReady)
{
    const ks::process::ProcessEnumStrategy strategy = toStrategy(strategyIndex);
    std::vector<ks::process::ProcessRecord> latestProcessList = ks::process::EnumerateProcesses(
        strategy,
        &refreshResult.actualStrategy,
        detailDemandFlags & ks::process::ProcessDetailDemand::GpuMask);
    sampleTick = steadyNow100ns();
    if (userListReady) userListReady(latestProcessList);

    // 可选阶段：向 R0 请求内核进程列表，并追加“仅内核可见”的记录。
    if (queryKernelProcessList)
    {
        std::vector<KernelProcessSnapshotEntry> kernelProcessList;
        std::string kernelQueryDetailText;
        bool kernelEnumerationComplete = false;
        const bool queryKernelOk = enumerateProcessesByR0Driver(
            &kernelProcessList,
            &kernelQueryDetailText,
            &kernelEnumerationComplete);
        auto effectivePreviousExitObservations = previousExitObservations;
        const bool confirmColdResidue = queryKernelOk && std::any_of(kernelProcessList.begin(), kernelProcessList.end(),
            [&previousExitObservations](const KernelProcessSnapshotEntry& row) {
                const auto key = std::to_string(row.processObjectAddress) + ":" + std::to_string(row.creationTime100ns);
                const auto previous = previousExitObservations.find(key);
                return KswordArkProcessExitEvidenceComplete(row.exitEvidence, row.flags, row.processObjectAddress, row.creationTime100ns) &&
                    (previous == previousExitObservations.end() || !KswordArkProcessExitEvidenceComplete(
                        previous->second.exitEvidence, previous->second.flags, previous->second.processObjectAddress, previous->second.creationTime100ns));
            });
        if (confirmColdResidue)
        {
            std::vector<KernelProcessSnapshotEntry> confirmed;
            std::string confirmationDetail;
            bool confirmationComplete = false;
            if (enumerateProcessesByR0Driver(&confirmed, &confirmationDetail, &confirmationComplete))
            {
                effectivePreviousExitObservations.clear();
                for (const auto& row : kernelProcessList)
                    effectivePreviousExitObservations[std::to_string(row.processObjectAddress) + ":" + std::to_string(row.creationTime100ns)] = row;
                kernelProcessList = std::move(confirmed); // Present the newer sample, verified against the immediately preceding collection.
                kernelEnumerationComplete = confirmationComplete;
            }
            kernelQueryDetailText += " | " + confirmationDetail;
        }
        refreshResult.kernelQuerySucceeded = queryKernelOk;
        refreshResult.kernelEnumerationComplete = kernelEnumerationComplete;
        refreshResult.kernelQueryDetailText = kernelQueryDetailText;
        refreshResult.kernelEnumeratedCount = kernelProcessList.size();

        if (queryKernelOk)
        {
            // Replace a modified-PID alias with the canonical CID evidence row.
            latestProcessList.erase(std::remove_if(latestProcessList.begin(), latestProcessList.end(),
                [&kernelProcessList](const ks::process::ProcessRecord& record) {
                    return std::any_of(kernelProcessList.begin(), kernelProcessList.end(),
                        [&record](const KernelProcessSnapshotEntry& kernel) {
                            return (kernel.flags & KSWORD_ARK_PROCESS_FLAG_PID_FIELD_MISMATCH) != 0U &&
                                kernel.creationTime100ns != 0ULL && record.creationTime100ns == kernel.creationTime100ns &&
                                (record.pid == kernel.observedProcessId || record.pid == kernel.processId);
                        });
                }), latestProcessList.end());
            std::unordered_set<std::uint32_t> userPidSet;
            userPidSet.reserve(latestProcessList.size() * 2 + 1);
            kernelProcessByPid.reserve(kernelProcessList.size() * 2 + 1);
            for (const KernelProcessSnapshotEntry& kernelProcess : kernelProcessList)
            {
                kernelProcessByPid[kernelProcess.processId] = kernelProcess;
                if ((kernelProcess.flags & KSWORD_ARK_PROCESS_FLAG_CID_TABLE_ENUMERATED) != 0U &&
                    (kernelProcess.flags & KSWORD_ARK_PROCESS_FLAG_CID_TABLE_UNCONFIRMED) != 0U)
                {
                    ++refreshResult.kernelUnconfirmedCount;
                }
            }
            for (const ks::process::ProcessRecord& processRecord : latestProcessList)
            {
                userPidSet.insert(processRecord.pid);
            }

            for (const KernelProcessSnapshotEntry& kernelProcess : kernelProcessList)
            {
                const auto publicRecord = std::find_if(latestProcessList.begin(), latestProcessList.end(),
                    [&kernelProcess](const ks::process::ProcessRecord& record) {
                        return record.pid == kernelProcess.processId &&
                            (record.creationTime100ns == 0ULL || kernelProcess.creationTime100ns == 0ULL ||
                                record.creationTime100ns == kernelProcess.creationTime100ns);
                    });
                if (publicRecord != latestProcessList.end())
                {
                    continue;
                }
                const auto observationKey = std::to_string(kernelProcess.processObjectAddress) + ":" +
                    std::to_string(kernelProcess.creationTime100ns);
                const auto previous = effectivePreviousExitObservations.find(observationKey);
                refreshResult.nextExitObservations[observationKey] = kernelProcess;
                if (previous != effectivePreviousExitObservations.end() &&
                    KswordArkProcessExitedResidual(kernelProcess.exitEvidence, kernelProcess.flags,
                        kernelProcess.processObjectAddress, kernelProcess.creationTime100ns,
                        previous->second.exitEvidence, previous->second.flags,
                        previous->second.processObjectAddress, previous->second.creationTime100ns))
                {
                    ++refreshResult.kernelTerminatingCount;
                    continue;
                }
                // Retain candidates until signal, exit path and the independent CID-thread view agree.
                userPidSet.insert(kernelProcess.processId);

                ks::process::ProcessRecord kernelOnlyRecord{};
                kernelOnlyRecord.pid = kernelProcess.processId;
                kernelOnlyRecord.parentPid = kernelProcess.parentProcessId;
                mergeKernelProcessExtension(kernelOnlyRecord, kernelProcess);
                kernelOnlyRecord.creationTime100ns = kernelProcess.creationTime100ns != 0ULL
                    ? kernelProcess.creationTime100ns
                    : KernelOnlyCreationTimeSeed + static_cast<std::uint64_t>(kernelProcess.processId);
                kernelOnlyRecord.processName = std::string("[R0] ") +
                    (kernelProcess.imageName.empty() ? std::string("Unknown") : kernelProcess.imageName);
                kernelOnlyRecord.imagePath = "[仅内核枚举可见]";
                kernelOnlyRecord.commandLine = "[仅内核枚举可见]";
                kernelOnlyRecord.userName = "-";
                kernelOnlyRecord.signatureState = "KernelOnly(Hidden?)";
                kernelOnlyRecord.signaturePublisher.clear();
                kernelOnlyRecord.signatureTrusted = false;
                kernelOnlyRecord.startTimeText = "-";
                kernelOnlyRecord.architectureText = "Unknown";
                kernelOnlyRecord.priorityText = "-";
                kernelOnlyRecord.isAdmin = false;
                kernelOnlyRecord.dynamicCountersReady = true;
                kernelOnlyRecord.staticDetailsReady = true;

                latestProcessList.push_back(std::move(kernelOnlyRecord));
                kernelOnlyPidSet.insert(kernelProcess.processId);
                ++refreshResult.kernelOnlyCount;
            }
            refreshResult.kernelQueryDetailText +=
                ", anomalous=" + std::to_string(refreshResult.kernelOnlyCount) +
                ", unconfirmed=" + std::to_string(refreshResult.kernelUnconfirmedCount) +
                ", excludedResidue=" + std::to_string(refreshResult.kernelTerminatingCount);
        }
        else if (refreshResult.kernelQueryDetailText.empty())
        {
            refreshResult.kernelQueryDetailText = "query kernel process list failed";
        }
    }

    return latestProcessList;
}

ProcessDock::RefreshResult ProcessDock::buildRefreshResult(
    const int strategyIndex,
    const bool detailModeEnabled,
    const bool queryKernelProcessList,
    const int staticDetailFillBudget,
    const std::uint32_t detailDemandFlags,
    const std::uint64_t refreshTicket,
    const std::unordered_map<std::string, CacheEntry>& previousCache,
    const std::unordered_map<std::string, ks::process::CounterSample>& previousCounters,
    const std::unordered_map<std::uint32_t, ProcessDock::NetworkTrafficCounters>& networkTrafficSnapshot,
    const std::uint32_t logicalCpuCount, const bool networkSnapshotAvailable, const std::uint64_t networkSnapshotTick100ns,
    const std::unordered_map<std::string, ksword::ark::ProcessEntry>& previousExitObservations)
{
    const auto workerStartTime = std::chrono::steady_clock::now();

    RefreshResult refreshResult;
    refreshResult.nextCache.clear();
    refreshResult.nextCounters.clear();
    refreshResult.selectedStrategyIndex = strategyIndex;
    refreshResult.selectedStrategy = toStrategy(strategyIndex);
    refreshResult.actualStrategy = refreshResult.selectedStrategy;
    refreshResult.detailModeEnabled = detailModeEnabled;
    refreshResult.kernelCompareEnabled = queryKernelProcessList;

    std::uint64_t sampleTick = 0;
    std::unordered_set<std::uint32_t> kernelOnlyPidSet;
    std::unordered_map<std::uint32_t, KernelProcessSnapshotEntry> kernelProcessByPid;
    auto latestProcessList = enumerateProcessSnapshot(strategyIndex, queryKernelProcessList, detailDemandFlags,
        refreshResult, sampleTick, kernelOnlyPidSet, kernelProcessByPid, previousExitObservations);
    refreshResult.enumeratedCount = latestProcessList.size();

    // 静态详情预算控制：
    // - 预算用于限制“路径/命令行/用户/签名”等慢操作，避免首轮刷新过慢；
    // - 监视模式预算较低，详细模式预算较高。
    const std::size_t staticFillBudget = static_cast<std::size_t>(std::max(0, staticDetailFillBudget));

    // 第一阶段：预处理 identity、复用旧字段，并筛选“需要补静态详情”的 PID 列表。
    std::vector<std::string> identityKeys(latestProcessList.size());
    std::vector<bool> isNewProcess(latestProcessList.size(), false);
    std::vector<bool> shouldFillStatic(latestProcessList.size(), false);
    std::vector<bool> includeSignatureList(latestProcessList.size(), false);
    std::vector<bool> isStaticFillCandidate(latestProcessList.size(), false);
    std::vector<char> staticFillSucceeded(latestProcessList.size(), 0);

    for (std::size_t recordIndex = 0; recordIndex < latestProcessList.size(); ++recordIndex)
    {
        ks::process::ProcessRecord& processRecord = latestProcessList[recordIndex];

        // 若 creationTime 未取到，仍可用 0 参与 key（稳定但区分度降低）。
        const std::string identityKey = ks::process::BuildProcessIdentityKey(
            processRecord.pid,
            processRecord.creationTime100ns);
        identityKeys[recordIndex] = identityKey;

        const auto oldCacheIt = previousCache.find(identityKey);
        const bool isKernelOnlyRecord =
            (kernelOnlyPidSet.find(processRecord.pid) != kernelOnlyPidSet.end());
        bool needsStaticFill = false;
        bool includeSignatureCheck = false;
        if (oldCacheIt != previousCache.end())
        {
            // 复用规则：PID + 创建时间相同则复用旧静态字段（性能计数器除外）。
            const ks::process::ProcessRecord& oldRecord = oldCacheIt->second.record;
            if (processRecord.imagePath.empty()) processRecord.imagePath = oldRecord.imagePath;
            if (processRecord.commandLine.empty()) processRecord.commandLine = oldRecord.commandLine;
            if (processRecord.userName.empty()) processRecord.userName = oldRecord.userName;
            if (processRecord.signatureState.empty()) processRecord.signatureState = oldRecord.signatureState;
            if (processRecord.signaturePublisher.empty()) processRecord.signaturePublisher = oldRecord.signaturePublisher;
            if (processRecord.r0FieldFlags == 0U) processRecord.r0FieldFlags = oldRecord.r0FieldFlags;
            if (processRecord.r0ImagePath.empty()) processRecord.r0ImagePath = oldRecord.r0ImagePath;
            if (processRecord.r0Status == KSWORD_ARK_PROCESS_R0_STATUS_UNAVAILABLE) processRecord.r0Status = oldRecord.r0Status;
            // PPL 保护级别枚举是手动刷新字段，不能从上一轮缓存继承。
            processRecord.protectionLevelKnown = false;
            processRecord.protectionLevel = 0;
            processRecord.protectionLevelText.clear();
            /*
             * 注入面与 PPL 相反：它是手动筛选但**必须跨轮沿用**。
             * 进程表每秒刷新一次，每轮清空就意味着这一列永远是空的。
             * 缓存按进程身份做键，PID 复用会走新条目，不会把旧计数带到新进程上。
             */
            processRecord.injectionSurfaceState = oldRecord.injectionSurfaceState;
            processRecord.injectionDynamicRegions = oldRecord.injectionDynamicRegions;
            processRecord.injectionWritableExecRegions = oldRecord.injectionWritableExecRegions;
            processRecord.injectionDynamicBytes = oldRecord.injectionDynamicBytes;
            processRecord.r0Flags = oldRecord.r0Flags;
            processRecord.r0DynDataCapabilityMask = oldRecord.r0DynDataCapabilityMask;
            processRecord.r0Protection = oldRecord.r0Protection;
            processRecord.r0SignatureLevel = oldRecord.r0SignatureLevel;
            processRecord.r0SectionSignatureLevel = oldRecord.r0SectionSignatureLevel;
            processRecord.r0SessionSource = oldRecord.r0SessionSource;
            processRecord.r0ImagePathSource = oldRecord.r0ImagePathSource;
            processRecord.r0ProtectionSource = oldRecord.r0ProtectionSource;
            processRecord.r0SignatureLevelSource = oldRecord.r0SignatureLevelSource;
            processRecord.r0SectionSignatureLevelSource = oldRecord.r0SectionSignatureLevelSource;
            processRecord.r0ObjectTableSource = oldRecord.r0ObjectTableSource;
            processRecord.r0SectionObjectSource = oldRecord.r0SectionObjectSource;
            processRecord.r0ProtectionOffset = oldRecord.r0ProtectionOffset;
            processRecord.r0SignatureLevelOffset = oldRecord.r0SignatureLevelOffset;
            processRecord.r0SectionSignatureLevelOffset = oldRecord.r0SectionSignatureLevelOffset;
            processRecord.r0ObjectTableOffset = oldRecord.r0ObjectTableOffset;
            processRecord.r0SectionObjectOffset = oldRecord.r0SectionObjectOffset;
            processRecord.r0ObjectTableAddress = oldRecord.r0ObjectTableAddress;
            processRecord.r0SectionObjectAddress = oldRecord.r0SectionObjectAddress;
            processRecord.signatureTrusted = oldRecord.signatureTrusted;
            if (processRecord.startTimeText.empty()) processRecord.startTimeText = oldRecord.startTimeText;
            processRecord.isAdmin = oldRecord.isAdmin;
            processRecord.staticDetailsReady = oldRecord.staticDetailsReady;

            // 任务管理器对齐列中的“进程生命周期内不变”字段同样走复用路径，
            // 这样它们只在进程首次出现时采集一次，后续刷新零成本。
            processRecord.inJobObject = oldRecord.inJobObject;
            processRecord.jobObjectKnown = oldRecord.jobObjectKnown;
            processRecord.uacVirtualizationState = oldRecord.uacVirtualizationState;
            processRecord.dataExecutionPreventionState = oldRecord.dataExecutionPreventionState;
            processRecord.controlFlowGuardState = oldRecord.controlFlowGuardState;
            processRecord.hardwareStackProtectionState = oldRecord.hardwareStackProtectionState;
            processRecord.dpiAwarenessLevel = oldRecord.dpiAwarenessLevel;
            processRecord.packageNameKnown = oldRecord.packageNameKnown;
            if (processRecord.packageFullName.empty()) processRecord.packageFullName = oldRecord.packageFullName;
            if (processRecord.fileDescription.empty()) processRecord.fileDescription = oldRecord.fileDescription;
            if (processRecord.osContextText.empty()) processRecord.osContextText = oldRecord.osContextText;
            if (processRecord.enterpriseContextText.empty()) processRecord.enterpriseContextText = oldRecord.enterpriseContextText;
            if (processRecord.architectureText.empty()) processRecord.architectureText = oldRecord.architectureText;

            // GUI 资源计数是动态值：这里先继承旧值避免列在两轮之间闪烁，
            // 本轮若仍被请求会立即覆盖为最新数字。
            processRecord.gdiObjectCount = oldRecord.gdiObjectCount;
            processRecord.userObjectCount = oldRecord.userObjectCount;
            processRecord.guiResourceKnown = oldRecord.guiResourceKnown;
            ++refreshResult.reusedProcessCount;

            // 旧进程若静态字段还不完整，或签名仍 Pending，则进入“待补齐候选”。
            // 对持续失败的进程做退避，避免反复占满预算导致其它进程长期 Pending。
            const bool signaturePending = (processRecord.signatureState.empty() || processRecord.signatureState == "Pending");
            const bool baseNeedsStaticFill = !processRecord.staticDetailsReady || (detailModeEnabled && signaturePending);
            const std::uint32_t oldFailureCount = oldCacheIt->second.staticFillFailureCount;
            if (baseNeedsStaticFill && oldFailureCount >= 3)
            {
                // 失败次数高时采用“稀疏重试”：降低对主预算的持续占用。
                // 公式引入 PID 偏移，避免同一轮集中重试同一批进程。
                constexpr std::uint64_t retryBackoffPeriod = 8;
                const bool shouldRetryThisRound =
                    ((refreshTicket + static_cast<std::uint64_t>(processRecord.pid)) % retryBackoffPeriod) == 0;
                needsStaticFill = shouldRetryThisRound;
            }
            else
            {
                needsStaticFill = baseNeedsStaticFill;
            }
            includeSignatureCheck = detailModeEnabled;
        }
        else
        {
            if (isKernelOnlyRecord)
            {
                // 仅内核可见记录默认不走“新增绿色”路径，避免与红色隐藏高亮冲突。
                isNewProcess[recordIndex] = false;
                needsStaticFill = false;
                includeSignatureCheck = false;
            }
            else
            {
                // 新出现进程：计数 + 依据预算决定是否补齐静态详情。
                ++refreshResult.newProcessCount;
                isNewProcess[recordIndex] = true;
                needsStaticFill = true;
                includeSignatureCheck = detailModeEnabled;
            }
        }
        const auto kernelProcessIt = kernelProcessByPid.find(processRecord.pid);
        if (kernelProcessIt != kernelProcessByPid.end() &&
            (processRecord.creationTime100ns == 0ULL || kernelProcessIt->second.creationTime100ns == 0ULL ||
                processRecord.creationTime100ns == kernelProcessIt->second.creationTime100ns))
        {
            mergeKernelProcessExtension(processRecord, kernelProcessIt->second);
        }

        if (isKernelOnlyRecord)
        {
            processRecord.staticDetailsReady = true;
            processRecord.dynamicCountersReady = true;
            if (processRecord.signatureState.empty())
            {
                processRecord.signatureState = "KernelOnly(Hidden?)";
            }
        }

        if (needsStaticFill)
        {
            isStaticFillCandidate[recordIndex] = true;
            includeSignatureList[recordIndex] = includeSignatureCheck;
        }
    }

    // 预算选择策略：
    // - 先收集全部候选，再做“轮转挑选”；
    // - 避免固定从头挑选导致尾部进程长期 Pending。
    std::vector<std::size_t> staticFillCandidateIndices;
    staticFillCandidateIndices.reserve(latestProcessList.size());
    for (std::size_t recordIndex = 0; recordIndex < isStaticFillCandidate.size(); ++recordIndex)
    {
        if (isStaticFillCandidate[recordIndex])
        {
            staticFillCandidateIndices.push_back(recordIndex);
        }
    }

    if (!staticFillCandidateIndices.empty() && staticFillBudget > 0)
    {
        const std::size_t candidateCount = staticFillCandidateIndices.size();
        const std::size_t allowCount = std::min(staticFillBudget, candidateCount);
        const std::size_t rotationOffset =
            static_cast<std::size_t>(
                (refreshTicket * static_cast<std::uint64_t>(std::max(1, staticDetailFillBudget)))
                % static_cast<std::uint64_t>(candidateCount));
        for (std::size_t offset = 0; offset < allowCount; ++offset)
        {
            const std::size_t candidateOrder = (rotationOffset + offset) % candidateCount;
            const std::size_t selectedIndex = staticFillCandidateIndices[candidateOrder];
            shouldFillStatic[selectedIndex] = true;
        }
    }

    // 未命中预算的候选统一保持 Pending，等待后续轮次补齐。
    for (const std::size_t recordIndex : staticFillCandidateIndices)
    {
        if (shouldFillStatic[recordIndex])
        {
            continue;
        }
        ks::process::ProcessRecord& processRecord = latestProcessList[recordIndex];
        if (processRecord.signatureState.empty())
        {
            processRecord.signatureState = "Pending";
        }
        processRecord.signaturePublisher.clear();
        processRecord.signatureTrusted = false;
        ++refreshResult.staticDeferredCount;
    }

    // 第二阶段：把“路径/签名/参数”等慢静态操作并行化，减少详细视图卡顿。
    std::vector<std::size_t> staticFillIndices;
    staticFillIndices.reserve(latestProcessList.size());
    for (std::size_t recordIndex = 0; recordIndex < shouldFillStatic.size(); ++recordIndex)
    {
        if (shouldFillStatic[recordIndex])
        {
            staticFillIndices.push_back(recordIndex);
        }
    }

    if (!staticFillIndices.empty())
    {
        // 线程数量策略：
        // - 详细视图：使用更多并行度，加速签名校验；
        // - 监视视图：仅小并发，避免过度占用 CPU。
        const unsigned int hardwareThreads = std::max(1u, std::thread::hardware_concurrency());
        const unsigned int wantedThreads = detailModeEnabled
            ? std::max(4u, std::min(12u, hardwareThreads))
            : 2u;
        const unsigned int workerCount = std::max(
            1u,
            std::min<unsigned int>(wantedThreads, static_cast<unsigned int>(staticFillIndices.size())));

        std::atomic<std::size_t> nextTaskIndex{ 0 };
        std::vector<std::thread> workerThreads;
        workerThreads.reserve(workerCount);

        // 每个线程循环领取 PID 任务并调用 FillProcessStaticDetails。
        for (unsigned int workerId = 0; workerId < workerCount; ++workerId)
        {
            workerThreads.emplace_back([&]() {
                for (;;)
                {
                    const std::size_t taskOrder = nextTaskIndex.fetch_add(1);
                    if (taskOrder >= staticFillIndices.size())
                    {
                        break;
                    }

                    const std::size_t recordIndex = staticFillIndices[taskOrder];
                    const bool fillOk = ks::process::FillProcessStaticDetails(
                        latestProcessList[recordIndex],
                        includeSignatureList[recordIndex]);
                    staticFillSucceeded[recordIndex] = fillOk ? 1 : 0;

                    // 失败降级策略：
                    // - 避免签名列长期保持 Pending；
                    // - 对权限受限场景直接标注 No Access。
                    if (!fillOk && includeSignatureList[recordIndex])
                    {
                        ks::process::ProcessRecord& processRecord = latestProcessList[recordIndex];
                        if (processRecord.signatureState.empty() || processRecord.signatureState == "Pending")
                        {
                            processRecord.signatureState = "No Access";
                            processRecord.signaturePublisher.clear();
                            processRecord.signatureTrusted = false;
                        }
                    }
                }
                });
        }

        for (std::thread& workerThread : workerThreads)
        {
            if (workerThread.joinable())
            {
                workerThread.join();
            }
        }
        refreshResult.staticFilledCount += staticFillIndices.size();
    }

    // 第二阶段补充：单独全量补齐 imagePath。
    // 说明：
    // 1) 图标展示只依赖 imagePath，且路径查询比“命令行/签名”更轻；
    // 2) 不受静态详情预算限制，确保每轮已枚举进程都能进入后台图标采集。
    std::vector<std::size_t> imagePathFillIndices;
    imagePathFillIndices.reserve(latestProcessList.size());
    for (std::size_t recordIndex = 0; recordIndex < latestProcessList.size(); ++recordIndex)
    {
        const ks::process::ProcessRecord& processRecord = latestProcessList[recordIndex];
        if (processRecord.pid == 0 || !processRecord.imagePath.empty())
        {
            continue;
        }
        imagePathFillIndices.push_back(recordIndex);
    }

    if (!imagePathFillIndices.empty())
    {
        // 独立路径补齐线程池：仅执行 QueryProcessPathByPid，避免 UI 线程兜底查询造成卡顿。
        const unsigned int hardwareThreads = std::max(1u, std::thread::hardware_concurrency());
        const unsigned int wantedThreads = detailModeEnabled ? std::min(8u, hardwareThreads) : std::min(4u, hardwareThreads);
        const unsigned int workerCount = std::max(
            1u,
            std::min<unsigned int>(wantedThreads, static_cast<unsigned int>(imagePathFillIndices.size())));
        std::atomic<std::size_t> nextTaskIndex{ 0 };
        std::atomic<std::size_t> filledCount{ 0 };
        std::vector<std::thread> workerThreads;
        workerThreads.reserve(workerCount);
        for (unsigned int workerId = 0; workerId < workerCount; ++workerId)
        {
            workerThreads.emplace_back([&]() {
                for (;;)
                {
                    const std::size_t taskOrder = nextTaskIndex.fetch_add(1);
                    if (taskOrder >= imagePathFillIndices.size())
                    {
                        break;
                    }

                    const std::size_t recordIndex = imagePathFillIndices[taskOrder];
                    ks::process::ProcessRecord& processRecord = latestProcessList[recordIndex];
                    const std::string pathText = ks::process::QueryProcessPathByPid(processRecord.pid);
                    if (!pathText.empty())
                    {
                        processRecord.imagePath = pathText;
                        filledCount.fetch_add(1);
                    }
                }
                });
        }
        for (std::thread& workerThread : workerThreads)
        {
            if (workerThread.joinable())
            {
                workerThread.join();
            }
        }
        refreshResult.imagePathFilledCount = filledCount.load();
    }

    // 第二阶段补充二：任务管理器对齐列的按需字段采集。
    // 分层策略：
    // - 静态位（作业归属 / 缓解策略 / UAC 虚拟化 / 映像说明 / 操作系统上下文 / 企业上下文）
    //   在进程生命周期内不变，只在首次成功前反复尝试，成功后记账并永久跳过；
    // - 动态位（GDI 与用户对象计数）每轮都要重新读取，否则数字会停在首次采样值；
    // - GPU 位由 EnumerateProcesses 内部一次性 PDH 采样覆盖全表，不在这里逐进程处理。
    // 该阶段必须放在 imagePath 补齐之后：说明与操作系统上下文都依赖映像路径。
    std::vector<std::uint32_t> onDemandResolvedFlagsByRecord(latestProcessList.size(), 0U);
    if (detailDemandFlags != ks::process::ProcessDetailDemand::None)
    {
        constexpr std::uint32_t DynamicDemandMask = ks::process::ProcessDetailDemand::GuiResources;
        const std::uint32_t requestedDynamicFlags = detailDemandFlags & DynamicDemandMask;
        const std::uint32_t requestedStaticFlags =
            detailDemandFlags & ~(DynamicDemandMask | ks::process::ProcessDetailDemand::GpuMask);

        std::vector<std::uint32_t> onDemandRoundFlagsByRecord(latestProcessList.size(), 0U);
        std::vector<std::size_t> onDemandIndices;
        onDemandIndices.reserve(latestProcessList.size());

        for (std::size_t recordIndex = 0; recordIndex < latestProcessList.size(); ++recordIndex)
        {
            const ks::process::ProcessRecord& processRecord = latestProcessList[recordIndex];

            const auto oldCacheIt = previousCache.find(identityKeys[recordIndex]);
            const std::uint32_t alreadyResolvedFlags =
                (oldCacheIt == previousCache.end()) ? 0U : oldCacheIt->second.onDemandResolvedFlags;
            onDemandResolvedFlagsByRecord[recordIndex] = alreadyResolvedFlags;

            // PID 0 与“仅内核可见”记录没有可打开的用户态句柄，
            // 跳过可以避免每轮为它们白白执行 OpenProcess。
            if (processRecord.pid == 0 ||
                kernelOnlyPidSet.find(processRecord.pid) != kernelOnlyPidSet.end())
            {
                continue;
            }

            std::uint32_t pendingStaticFlags = requestedStaticFlags & ~alreadyResolvedFlags;
            if (processRecord.imagePath.empty())
            {
                // 映像路径还没补上时无法解析说明/清单，本轮先跳过并等待下一轮。
                pendingStaticFlags &= ~ks::process::ProcessDetailDemand::ImageFileMask;
            }

            const std::uint32_t roundFlags = requestedDynamicFlags | pendingStaticFlags;
            if (roundFlags == 0U)
            {
                continue;
            }

            onDemandRoundFlagsByRecord[recordIndex] = roundFlags;
            onDemandIndices.push_back(recordIndex);
        }

        if (!onDemandIndices.empty())
        {
            // 这些查询以 OpenProcess + 若干轻量信息类为主，并发度与图标路径补齐保持一致；
            // 由于默认列布局不会触发本阶段，这里的成本只在用户主动开启相关列后才产生。
            const unsigned int hardwareThreads = std::max(1u, std::thread::hardware_concurrency());
            const unsigned int wantedThreads = std::min(8u, hardwareThreads);
            const unsigned int workerCount = std::max(
                1u,
                std::min<unsigned int>(wantedThreads, static_cast<unsigned int>(onDemandIndices.size())));

            std::atomic<std::size_t> nextTaskIndex{ 0 };
            std::vector<std::thread> workerThreads;
            workerThreads.reserve(workerCount);
            for (unsigned int workerId = 0; workerId < workerCount; ++workerId)
            {
                workerThreads.emplace_back([&]() {
                    for (;;)
                    {
                        const std::size_t taskOrder = nextTaskIndex.fetch_add(1);
                        if (taskOrder >= onDemandIndices.size())
                        {
                            break;
                        }

                        const std::size_t recordIndex = onDemandIndices[taskOrder];
                        std::uint32_t resolvedFlags = 0U;
                        (void)ks::process::FillProcessOnDemandDetails(
                            latestProcessList[recordIndex],
                            onDemandRoundFlagsByRecord[recordIndex],
                            &resolvedFlags);

                        // 只把“确实成功”的静态位记为已完成：
                        // 被拒绝访问的进程会在后续轮次继续重试，而不是永远显示占位符。
                        onDemandResolvedFlagsByRecord[recordIndex] |=
                            (resolvedFlags & ~DynamicDemandMask);
                    }
                    });
            }
            for (std::thread& workerThread : workerThreads)
            {
                if (workerThread.joinable())
                {
                    workerThread.join();
                }
            }
        }
    }

    // 第三阶段：计算性能差值并写回缓存（该阶段仍串行，保证逻辑简单稳定）。
    for (std::size_t recordIndex = 0; recordIndex < latestProcessList.size(); ++recordIndex)
    {
        ks::process::ProcessRecord& processRecord = latestProcessList[recordIndex];
        const std::string& identityKey = identityKeys[recordIndex];

        // 若当前策略未填动态计数器，则显式刷新一次。
        if (!processRecord.dynamicCountersReady)
        {
            ks::process::RefreshProcessDynamicCounters(processRecord);
        }

        // 计算 CPU/DISK 衍生计数，并写入下一轮样本。
        ks::process::CounterSample nextSample{};
        const auto oldCounterIt = previousCounters.find(identityKey);
        const ks::process::CounterSample* oldSample =
            (oldCounterIt == previousCounters.end()) ? nullptr : &oldCounterIt->second;
        ks::process::UpdateDerivedCounters(
            processRecord,
            oldSample,
            nextSample,
            logicalCpuCount,
            sampleTick);

        // 网络吞吐计算：
        // - 输入：抓包线程按 PID 累计的 TCP/UDP 下行、上行字节；
        // - 处理：与上一轮 CounterSample 做差，再除以同一个刷新间隔；
        // - 返回：写入 ProcessRecord 的 down/up/total KB/s，同时把累计值保存到下一轮样本。
        const auto networkCounterIt = networkTrafficSnapshot.find(processRecord.pid);
        if (networkCounterIt != networkTrafficSnapshot.end())
        {
            nextSample.networkRxBytes = networkCounterIt->second.rxBytes;
            nextSample.networkTxBytes = networkCounterIt->second.txBytes;
        }
        nextSample.hasNetworkBaseline = networkSnapshotAvailable;
        nextSample.networkSampleTick100ns = networkSnapshotTick100ns ? networkSnapshotTick100ns : sampleTick;
        const ks::network::NetworkRateSample before = oldSample
            ? ks::network::NetworkRateSample{oldSample->networkRxBytes, oldSample->networkTxBytes,
                oldSample->networkSampleTick100ns, oldSample->hasNetworkBaseline} : ks::network::NetworkRateSample{};
        const auto rate = ks::network::CalculateNetworkRate(before,
            {nextSample.networkRxBytes, nextSample.networkTxBytes, nextSample.networkSampleTick100ns, networkSnapshotAvailable});
        processRecord.networkUsageKnown = rate.known;
        processRecord.netRxKBps = rate.receivedKBps;
        processRecord.netTxKBps = rate.sentKBps;
        processRecord.netKBps = rate.totalKBps;
        refreshResult.nextCounters[identityKey] = nextSample;

        CacheEntry cacheEntry{};
        cacheEntry.record = std::move(processRecord);
        cacheEntry.onDemandResolvedFlags = onDemandResolvedFlagsByRecord[recordIndex];
        cacheEntry.missingRounds = 0;
        cacheEntry.isNewInLatestRound = isNewProcess[recordIndex];
        cacheEntry.isExitedInLatestRound = false;
        cacheEntry.isKernelOnlyInLatestRound =
            (kernelOnlyPidSet.find(cacheEntry.record.pid) != kernelOnlyPidSet.end());
        {
            // staticFillAttemptCount/staticFillFailureCount 用途：
            // - 记录当前 identity 的补齐尝试历史；
            // - 下一轮用于“连续失败退避”，降低失败进程对预算的长期占用。
            const auto oldCacheIt = previousCache.find(identityKey);
            const std::uint32_t oldAttemptCount =
                (oldCacheIt == previousCache.end()) ? 0U : oldCacheIt->second.staticFillAttemptCount;
            const std::uint32_t oldFailureCount =
                (oldCacheIt == previousCache.end()) ? 0U : oldCacheIt->second.staticFillFailureCount;
            const bool attemptedThisRound = shouldFillStatic[recordIndex];
            const bool fillOkThisRound = (staticFillSucceeded[recordIndex] != 0);

            cacheEntry.staticFillAttemptCount = attemptedThisRound
                ? (oldAttemptCount + 1U)
                : oldAttemptCount;
            cacheEntry.staticFillFailureCount = attemptedThisRound
                ? (fillOkThisRound ? 0U : (oldFailureCount + 1U))
                : oldFailureCount;

            // 若当前记录已经具备可用静态详情，则主动清零失败计数。
            if (cacheEntry.record.staticDetailsReady && cacheEntry.record.signatureState != "Pending")
            {
                cacheEntry.staticFillFailureCount = 0;
            }
        }
        refreshResult.nextCache.emplace(identityKey, std::move(cacheEntry));

    }

    // 再处理退出进程：上一轮存在、本轮不存在，则保留显示 1 轮灰底。
    for (const auto& oldPair : previousCache)
    {
        if (refreshResult.nextCache.find(oldPair.first) != refreshResult.nextCache.end())
        {
            continue;
        }

        const CacheEntry& oldEntry = oldPair.second;
        if (oldEntry.isKernelOnlyInLatestRound)
        {
            // 仅内核可见记录不做“退出保留”，避免在关闭内核对比后残留一轮灰底。
            continue;
        }
        if (oldEntry.missingRounds >= 1)
        {
            // 已经保留过一轮，本次彻底移除。
            continue;
        }

        CacheEntry exitedEntry = oldEntry;
        exitedEntry.missingRounds = oldEntry.missingRounds + 1;
        exitedEntry.isNewInLatestRound = false;
        exitedEntry.isExitedInLatestRound = true;
        // 退出保留行也不能携带上一轮手动 PPL 枚举，避免灰色残留行显示过期保护级别。
        exitedEntry.record.protectionLevelKnown = false;
        exitedEntry.record.protectionLevel = 0;
        exitedEntry.record.protectionLevelText.clear();
        // 退出保留行同理不再携带注入面计数：进程已经不在了，
        // 那一列的数字只会让人以为它还在被观测。
        exitedEntry.record.injectionSurfaceState = 0U;
        exitedEntry.record.injectionDynamicRegions = 0U;
        exitedEntry.record.injectionWritableExecRegions = 0U;
        exitedEntry.record.injectionDynamicBytes = 0ULL;
        refreshResult.nextCache.emplace(oldPair.first, std::move(exitedEntry));
        ++refreshResult.exitedProcessCount;

        const auto oldCounterIt = previousCounters.find(oldPair.first);
        if (oldCounterIt != previousCounters.end())
        {
            refreshResult.nextCounters.emplace(oldPair.first, oldCounterIt->second);
        }
    }

    refreshResult.workerElapsedMs = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - workerStartTime).count());

    return refreshResult;
}

void ProcessDock::rebuildTable()
{
    if (!isProcessListPageVisibleForRecording())
    {
        m_processTableProjectionPending = true;
        return;
    }
    if (m_processTable == nullptr || m_processTableModel == nullptr || m_processSortProxy == nullptr)
    {
        return;
    }

    // 右键菜单保存的是当前模型行。菜单关闭前禁止替换模型，
    // 否则周期刷新会让菜单动作落到另一进程。
    const QPointer<ProcessDock> safeThis(this);
    if (ks::ui::DeferTablePresentationIfValueCaptureOpen(
        this,
        QStringLiteral("process-main-table-rebuild"),
        {m_processTable},
        [safeThis]()
        {
            if (!safeThis.isNull())
            {
                safeThis->rebuildTable();
            }
        }))
    {
        return;
    }

    const auto tableRebuildStartTime = std::chrono::steady_clock::now();

    if (isProcessActivityTableSnapshotActive())
    {
        rebuildProcessActivityTableSnapshotRecords();
    }

    // 记录用户当前排序列与顺序，解决“刷新后被重置为 PID 排序”的问题。
    QHeaderView* headerView = m_processTable->horizontalHeader();
    const int previousSortColumn = headerView != nullptr
        ? headerView->sortIndicatorSection()
        : toColumnIndex(TableColumn::Pid);
    const Qt::SortOrder previousSortOrder = headerView != nullptr
        ? headerView->sortIndicatorOrder()
        : Qt::AscendingOrder;
    // 表头尚未生成排序指示器时使用 PID，保证排序键快照和实际排序列一致。
    const int safePreviousSortColumn =
        (previousSortColumn >= 0 && previousSortColumn < static_cast<int>(TableColumn::Count))
        ? previousSortColumn
        : toColumnIndex(TableColumn::Pid);
    const std::string trackedIdentityKeyBeforeRebuild =
        !m_trackedSelectedIdentityKey.empty()
        ? m_trackedSelectedIdentityKey
        : selectedIdentityKey();
    std::unordered_set<std::string> trackedIdentityKeysBeforeRebuild;
    for (const std::string& identityKey : m_trackedSelectedIdentityKeys)
    {
        if (!identityKey.empty())
        {
            trackedIdentityKeysBeforeRebuild.insert(identityKey);
        }
    }
    if (!trackedIdentityKeyBeforeRebuild.empty())
    {
        trackedIdentityKeysBeforeRebuild.insert(trackedIdentityKeyBeforeRebuild);
    }
    const int trackedColumnBeforeRebuild = std::clamp(
        m_trackedSelectedColumn,
        0,
        static_cast<int>(TableColumn::Count) - 1);

    // 滚动位置快照：
    // - 保存刷新前用户视口位置；
    // - 刷新后恢复，避免每轮数据替换跳回顶部。
    QScrollBar* verticalScrollBar = m_processTable->verticalScrollBar();
    QScrollBar* horizontalScrollBar = m_processTable->horizontalScrollBar();
    const int verticalScrollValueBeforeRebuild = (verticalScrollBar != nullptr) ? verticalScrollBar->value() : 0;
    const int horizontalScrollValueBeforeRebuild = (horizontalScrollBar != nullptr) ? horizontalScrollBar->value() : 0;

    const bool activitySnapshotActive = isProcessActivityTableSnapshotActive();
    const bool searchResultActive = !currentProcessSearchText().isEmpty();
    // 实时和历史共用显示方式，树状/友好分组保留源顺序。
    const bool enableSorting = searchResultActive ||
        (!isTreeModeEnabled() && !isFriendlyViewEnabled());
    if (m_processSortProxy != nullptr)
    {
        auto* processSortProxy = static_cast<ProcessTableSortProxy*>(m_processSortProxy);
        processSortProxy->setPreserveSourceOrder(!enableSorting);
    }

    const std::vector<DisplayRow> displayRows = buildDisplayOrder();

    // 预计算所有资源/工作量列的本轮最大幅值，供单元格强度染色共用。
    // CPU/GPU 是 0~100 的绝对百分比；其它指标按当前可见进程中的同列最大幅值归一化。
    const auto previousHighlightMaximums = m_processUsageHighlightMaximums;
    m_processUsageHighlightMaximums.fill(0.0);
    for (const DisplayRow& displayRow : displayRows)
    {
        if (displayRow.record == nullptr || displayRow.rowKind == ProcessTableRowKind::GroupHeader)
        {
            continue;
        }

        for (int columnIndex = 0; columnIndex < static_cast<int>(TableColumn::Count); ++columnIndex)
        {
            const TableColumn tableColumn = static_cast<TableColumn>(columnIndex);
            double highlightValue = 0.0;
            if (!processUsageHighlightValue(*displayRow.record, tableColumn, &highlightValue))
            {
                continue;
            }
            double& maximumValue = m_processUsageHighlightMaximums[static_cast<std::size_t>(columnIndex)];
            maximumValue = std::max(maximumValue, highlightValue);
        }
    }
    // 应用聚合行会求和成员百分比，可能超过 100；单进程 CPU/GPU 染色仍必须保持绝对 0~100 标尺。
    m_processUsageHighlightMaximums[static_cast<std::size_t>(TableColumn::Cpu)] = 100.0;
    m_processUsageHighlightMaximums[static_cast<std::size_t>(TableColumn::Gpu)] = 100.0;

    // tableRows 作用：
    // - 把 DisplayRow 转成 FlatTableModel 可直接持有的轻量行快照；
    // - 所有颜色、排序键、图标都由 processTableData 按 role 懒解析；
    // - 这样每轮刷新只替换 vector，不再创建/销毁旧 item。
    // “类型”列需要每行的应用/后台/系统归类。友好视图的 DisplayRow 已经带上该信息，
    // 树状与列表视图则要单独算一次；仅在该列可见时才做，避免为隐藏列枚举窗口。
    const bool processTypeColumnVisible = isProcessColumnVisible(TableColumn::ProcessType);
    std::unordered_map<std::uint32_t, FriendlyProcessGroupType> friendlyGroupTypeByPid;
    if (processTypeColumnVisible && !isFriendlyViewEnabled())
    {
        friendlyGroupTypeByPid = buildFriendlyGroupTypeByPid();
    }

    std::vector<ProcessTableRow> tableRows;
    tableRows.reserve(displayRows.size());
    for (const DisplayRow& displayRow : displayRows)
    {
        if (displayRow.record == nullptr)
        {
            continue;
        }

        const ks::process::ProcessRecord& processRecord = *displayRow.record;
        ProcessTableRow tableRow{};
        tableRow.record = processRecord;
        tableRow.rowKind = displayRow.rowKind;
        tableRow.friendlyGroupType = displayRow.friendlyGroupType;
        if (!friendlyGroupTypeByPid.empty())
        {
            const auto groupTypeIt = friendlyGroupTypeByPid.find(processRecord.pid);
            if (groupTypeIt != friendlyGroupTypeByPid.end())
            {
                tableRow.friendlyGroupType = groupTypeIt->second;
            }
        }
        tableRow.syntheticTitle = displayRow.syntheticTitle;
        tableRow.expansionKey = displayRow.expansionKey;
        tableRow.actionIdentityKeys = displayRow.actionIdentityKeys;
        tableRow.identityKey = displayRow.rowKind == ProcessTableRowKind::Process
            ? ks::process::BuildProcessIdentityKey(processRecord.pid, processRecord.creationTime100ns)
            : std::string();
        if (displayRow.rowKind == ProcessTableRowKind::Process && !displayRow.isExited)
        {
            tableRow.cpuCoreProcessIds.push_back(processRecord.pid);
        }
        else if (displayRow.rowKind == ProcessTableRowKind::ApplicationAggregate)
        {
            // 应用父行复用现有成员 identity 列表，解析为本轮真实 PID 后交给逐核心绘制器求和。
            tableRow.cpuCoreProcessIds.reserve(
                static_cast<qsizetype>(displayRow.actionIdentityKeys.size()));
            for (const std::string& memberIdentityKey : displayRow.actionIdentityKeys)
            {
                const auto memberIt = m_cacheByIdentity.find(memberIdentityKey);
                if (memberIt == m_cacheByIdentity.end() ||
                    memberIt->second.isExitedInLatestRound)
                {
                    continue;
                }
                tableRow.cpuCoreProcessIds.push_back(memberIt->second.record.pid);
            }
        }
        tableRow.depth = displayRow.depth;
        tableRow.hasChildren = displayRow.hasChildren;
        tableRow.expanded = tableRow.rowKind == ProcessTableRowKind::ApplicationAggregate
            ? m_friendlyExpandedStateByKey.value(tableRow.expansionKey, false)
            : tableRow.rowKind == ProcessTableRowKind::GroupHeader
                ? m_friendlyExpandedStateByKey.value(tableRow.expansionKey, true) : tableRow.hasChildren;
        tableRow.isNew = displayRow.isNew;
        tableRow.isExited = displayRow.isExited;
        tableRow.isKernelOnly = displayRow.isKernelOnly;
        tableRow.activitySnapshotActive = activitySnapshotActive;
        // 逐核心 ETW 快照由 ProcessDock 全部实时行共享，不进入每行对象，避免行数级 shared_ptr 增减。
        tableRows.push_back(std::move(tableRow));
    }

    if (!activitySnapshotActive) mergeDetectionRows(tableRows);

    // 排序键快照作用：
    // - 仅比较当前用户排序列的数值键和展示键；
    // - 键未变化时保留 QSortFilterProxyModel 已有顺序，跳过一次完整排序；
    // - 新增、退出或当前排序值变化时仍按原有规则立即重新排序。
    struct ProcessSortCellSnapshot
    {
        bool hasNumericValue = false; // hasNumericValue：当前列是否提供数值排序键。
        double numericValue = 0.0;    // numericValue：ProcessNumericSortRole 的原始数值。
        QString displayText;          // displayText：数值相等或文本列时的稳定次级排序键。
    };
    const auto tableRowStableKey = [](const ProcessTableRow& tableRow) -> std::string
    {
        if (tableRow.rowKind == ProcessTableRowKind::Process)
        {
            return std::string("process:") + tableRow.identityKey;
        }
        return std::string("synthetic:")
            + std::to_string(static_cast<int>(tableRow.rowKind))
            + ":"
            + tableRow.expansionKey.toUtf8().toStdString();
    };
    const auto captureSortCell = [this, safePreviousSortColumn](const ProcessTableRow& tableRow) -> ProcessSortCellSnapshot
    {
        ProcessSortCellSnapshot snapshot{};
        bool numericParseOk = false;
        const QVariant numericSortValue = processTableData(
            tableRow,
            safePreviousSortColumn,
            ProcessNumericSortRole);
        const double numericValue = numericSortValue.toDouble(&numericParseOk);
        snapshot.hasNumericValue = numericParseOk;
        snapshot.numericValue = numericValue;
        snapshot.displayText = processTableData(
            tableRow,
            safePreviousSortColumn,
            Qt::DisplayRole).toString();
        return snapshot;
    };
    const auto requiresProcessTableResort = [&]() -> bool
    {
        // 树状和友好视图由源顺序定义结构，仍沿用原有代理排序触发路径。
        if (!enableSorting)
        {
            return true;
        }

        const std::vector<ProcessTableRow>& previousRows = m_processTableModel->rows();
        if (previousRows.size() != tableRows.size())
        {
            return true;
        }

        std::unordered_map<std::string, ProcessSortCellSnapshot> previousSortCells;
        previousSortCells.reserve(previousRows.size());
        for (const ProcessTableRow& previousRow : previousRows)
        {
            const std::string stableKey = tableRowStableKey(previousRow);
            if (stableKey.empty() ||
                !previousSortCells.emplace(stableKey, captureSortCell(previousRow)).second)
            {
                return true;
            }
        }

        for (const ProcessTableRow& nextRow : tableRows)
        {
            const std::string stableKey = tableRowStableKey(nextRow);
            const auto previousSortCellIt = previousSortCells.find(stableKey);
            if (stableKey.empty() || previousSortCellIt == previousSortCells.end())
            {
                return true;
            }

            const ProcessSortCellSnapshot nextSortCell = captureSortCell(nextRow);
            const ProcessSortCellSnapshot& previousSortCell = previousSortCellIt->second;
            if (previousSortCell.hasNumericValue != nextSortCell.hasNumericValue ||
                previousSortCell.numericValue != nextSortCell.numericValue ||
                previousSortCell.displayText != nextSortCell.displayText)
            {
                return true;
            }
        }
        return false;
    };
    const bool processTableResortRequired = requiresProcessTableResort();

    // 刷新期间临时冻结视图和选择信号，合并增量模型变更的中间态重绘。
    QSignalBlocker tableSignalBlocker(m_processTable);
    std::unique_ptr<QSignalBlocker> selectionSignalBlocker;
    if (QItemSelectionModel* selectionModel = m_processTable->selectionModel())
    {
        selectionSignalBlocker = std::make_unique<QSignalBlocker>(selectionModel);
    }
    m_processTable->setUpdatesEnabled(false);

    const std::weak_ptr<const ks::process::CpuCoreUsageSnapshot> currentCpuSnapshot(m_latestCpuCoreUsageSnapshot);
    const bool cpuSnapshotChanged = currentCpuSnapshot.owner_before(m_presentedCpuCoreUsageSnapshot)
        || m_presentedCpuCoreUsageSnapshot.owner_before(currentCpuSnapshot);
    const bool cpuSizeChanged = m_presentedLogicalCpuCount != m_logicalCpuCount;
    m_processTableModel->setRowChangeResolver([this, previousHighlightMaximums, cpuSnapshotChanged, cpuSizeChanged]
        (const ProcessTableRow& before, const ProcessTableRow& after)
        { return processTableChanges(before, after, previousHighlightMaximums, cpuSnapshotChanged, cpuSizeChanged); });
    const auto modelApplyStartTime = std::chrono::steady_clock::now();
    const ProcessTableModel::UpdateStats modelUpdateStats =
        m_processTableModel->setRows(std::move(tableRows));
    m_presentedCpuCoreUsageSnapshot = currentCpuSnapshot;
    m_presentedLogicalCpuCount = m_logicalCpuCount;
    const auto modelApplyElapsedUs = std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::steady_clock::now() - modelApplyStartTime).count();

    const auto sortStartTime = std::chrono::steady_clock::now();
    // QTableView::setSortingEnabled(true) 会立即触发排序；仅在开关状态变化时调用，防止无数据变化的周期刷新重复排序。
    const bool sortingStateChanged = (m_processTable->isSortingEnabled() != enableSorting);
    if (sortingStateChanged)
    {
        m_processTable->setSortingEnabled(enableSorting);
    }
    if (enableSorting)
    {
        if (sortingStateChanged || processTableResortRequired)
        {
            // 恢复用户上一次排序选择，而不是强制回到 PID 升序。
            m_processTable->sortByColumn(safePreviousSortColumn, previousSortOrder);
        }
    }
    else
    {
        // 树状/友好模式由 build*DisplayOrder 决定顺序；代理用第 0 列触发一次源顺序排序。
        m_processSortProxy->sort(toColumnIndex(TableColumn::Name), Qt::AscendingOrder);
        if (headerView != nullptr && isFriendlyViewEnabled())
        {
            headerView->setSortIndicatorShown(true);
            headerView->setSortIndicator(m_friendlySortColumn, m_friendlySortOrder);
        }
    }
    const auto sortElapsedUs = std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::steady_clock::now() - sortStartTime).count();

    // 按稳定选择键恢复真实进程及友好视图的应用聚合行：
    // - Ctrl 多选集合逐行用 Select|Rows 写回，避免刷新后丢失批量选择；
    // - 当前焦点只通过 NoUpdate 更新，不允许 currentIndex 把多选压成单选；
    // - 若该进程已不存在，则清空追踪状态，避免错误高亮。
    bool restoredAnySelection = false;
    QItemSelectionModel* selectionModel = m_processTable->selectionModel();
    bool selectionRestoreRequired = modelUpdateStats.modelReset;
    if (selectionModel != nullptr && !selectionRestoreRequired)
    {
        // 增量模型更新会维护 persistent index；当前实际选择仍与追踪集合一致时，不清空再重选，避免高频刷新闪烁。
        std::unordered_set<std::string> currentSelectedIdentityKeys;
        bool containsInvalidSelection = false;
        const std::vector<QModelIndex> selectedRows = selectedProcessTableRowIndexes(false);
        currentSelectedIdentityKeys.reserve(selectedRows.size());
        for (const QModelIndex& rowIndex : selectedRows)
        {
            const ProcessTableRow* selectedTableRow = processTableRowForViewIndex(rowIndex);
            const std::string selectionKey = selectedTableRow != nullptr
                ? processTableSelectionKey(*selectedTableRow) : std::string();
            if (selectionKey.empty())
            {
                containsInvalidSelection = true;
                continue;
            }
            currentSelectedIdentityKeys.insert(selectionKey);
        }

        selectionRestoreRequired =
            containsInvalidSelection ||
            currentSelectedIdentityKeys != trackedIdentityKeysBeforeRebuild;
        if (!selectionRestoreRequired && !trackedIdentityKeyBeforeRebuild.empty())
        {
            const QModelIndex currentIndex = selectionModel->currentIndex();
            const ProcessTableRow* currentTableRow = processTableRowForViewIndex(currentIndex);
            selectionRestoreRequired =
                currentTableRow == nullptr ||
                processTableSelectionKey(*currentTableRow) != trackedIdentityKeyBeforeRebuild ||
                currentIndex.column() != trackedColumnBeforeRebuild;
        }
    }
    if (selectionModel != nullptr && selectionRestoreRequired)
    {
        selectionModel->clearSelection();
        for (const std::string& identityKey : trackedIdentityKeysBeforeRebuild)
        {
            const QModelIndex rowIndex = processTableViewIndexForIdentityKey(identityKey, 0);
            if (rowIndex.isValid())
            {
                selectionModel->select(
                    rowIndex,
                    QItemSelectionModel::Select | QItemSelectionModel::Rows);
                restoredAnySelection = true;
            }
        }

        QModelIndex currentIndexToRestore = processTableViewIndexForIdentityKey(
            trackedIdentityKeyBeforeRebuild,
            trackedColumnBeforeRebuild);
        if (!currentIndexToRestore.isValid() && !trackedIdentityKeysBeforeRebuild.empty())
        {
            currentIndexToRestore = processTableViewIndexForIdentityKey(
                *trackedIdentityKeysBeforeRebuild.begin(),
                trackedColumnBeforeRebuild);
        }
        if (currentIndexToRestore.isValid())
        {
            selectionModel->setCurrentIndex(currentIndexToRestore, QItemSelectionModel::NoUpdate);
            restoredAnySelection = true;
        }
        else
        {
            selectionModel->clearCurrentIndex();
        }
    }

    if (restoredAnySelection)
    {
        syncTrackedSelectionFromTable();
        m_trackedSelectedColumn = trackedColumnBeforeRebuild;
    }
    else if (selectionRestoreRequired &&
        !trackedIdentityKeysBeforeRebuild.empty() &&
        currentProcessSearchText().isEmpty())
    {
        m_trackedSelectedIdentityKey.clear();
        m_trackedSelectedIdentityKeys.clear();
        m_trackedSelectedColumn = 0;
    }

    // 根据本轮数据刷新标题栏“占用总和”。
    updateUsageSummaryInHeader();
    applyR0ColumnAvailability(displayRows);

    // 恢复滚动位置：保持用户当前视图位置不被刷新打断。
    if (verticalScrollBar != nullptr)
    {
        verticalScrollBar->setValue(std::clamp(
            verticalScrollValueBeforeRebuild,
            verticalScrollBar->minimum(),
            verticalScrollBar->maximum()));
    }
    if (horizontalScrollBar != nullptr)
    {
        horizontalScrollBar->setValue(std::clamp(
            horizontalScrollValueBeforeRebuild,
            horizontalScrollBar->minimum(),
            horizontalScrollBar->maximum()));
    }

    // 仅实际提交完成后清 dirty；菜单延迟回调仍保留待展示状态。
    m_processTableProjectionPending = false;
    m_lastProcessTableRebuildTime = std::chrono::steady_clock::now();
    // 表格重建完成后恢复刷新绘制。
    m_processTable->setUpdatesEnabled(true);
    m_processTable->viewport()->update();
    refreshMetricAreaViews(true);
    const auto tableRebuildElapsedUs = std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::steady_clock::now() - tableRebuildStartTime).count();

    // 每次重建后同步判定计数、页底摘要与动作栏（周期刷新不登记任务卡片）。
    refreshProcessVerdictSummary(static_cast<int>(displayRows.size()));
    refreshProcessActionFooter();
    // 同步曲线下方的“历史快照”“表头排序列表”状态行：友好视图、搜索、判定筛选、
    // 表头点击和快照切换都会走到这里，状态无变化时不改动控件。
    refreshProcessTableStateRows();

    // 重建完成后输出一条细粒度日志，便于分析 UI 刷新开销与排序状态。
    kLogEvent logEvent;
    dbg << logEvent
        << "[ProcessDock] rebuildTable 完成, rows=" << displayRows.size()
        << ", treeMode=" << (isTreeModeEnabled() ? "true" : "false")
        << ", friendlyView=" << (isFriendlyViewEnabled() ? "true" : "false")
        << ", sortingEnabled=" << (enableSorting ? "true" : "false")
        << ", sortColumn=" << (enableSorting && headerView != nullptr ? headerView->sortIndicatorSection() : -1)
        << ", modelInserted=" << modelUpdateStats.insertedRowCount
        << ", modelRemoved=" << modelUpdateStats.removedRowCount
        << ", modelReordered=" << (modelUpdateStats.orderChanged ? "true" : "false")
        << ", modelReset=" << (modelUpdateStats.modelReset ? "true" : "false")
        << ", modelApplyUs=" << modelApplyElapsedUs
        << ", sortUs=" << sortElapsedUs
        << ", totalUiRebuildUs=" << tableRebuildElapsedUs
        << eol;
}

void ProcessDock::updateUsageSummaryInHeader()
{
    // 标题栏展示占用总和：
    // - QTableView 没有 headerItem，动态标题由 ProcessTableSortProxy::headerData 提供；
    // - 汇总必须基于当前数据集中的真实进程，而不是 displayRows：友好视图/树视图折叠
    //   后，子进程不会出现在 displayRows；友好视图展开时还会同时出现应用聚合行。
    // - 本函数只更新代理表头，不触碰模型行数据。
    if (m_processSortProxy == nullptr)
    {
        return;
    }

    double totalCpuPercent = 0.0;
    double totalWorkingSetMB = 0.0;
    double totalCommitMB = 0.0;
    double totalDiskMBps = 0.0;
    double totalGpuPercent = 0.0;
    double totalNetKBps = 0.0;
    bool anyNetworkKnown = false;
    std::uint64_t totalHandleCount = 0;

    const auto accumulateRecord = [this,
        &totalCpuPercent,
        &totalWorkingSetMB,
        &totalCommitMB,
        &totalDiskMBps,
        &totalGpuPercent,
        &totalNetKBps,
        &anyNetworkKnown,
        &totalHandleCount](const ks::process::ProcessRecord& processRecord, const bool isExited)
    {
        if (isExited || !processRecordMatchesSearch(processRecord))
        {
            return;
        }

        // CPU 汇总按用户要求排除“System Idle Process”(PID=0) 的空闲占比。
        const bool isSystemIdleProcess =
            (processRecord.pid == 0) ||
            (QString::fromStdString(processRecord.processName).compare("System Idle Process", Qt::CaseInsensitive) == 0);
        if (!isSystemIdleProcess)
        {
            totalCpuPercent += processRecord.cpuPercent;
        }

        totalWorkingSetMB += static_cast<double>(processRecord.rawWorkingSetBytes) / (1024.0 * 1024.0);
        if (processRecord.memoryDetailKnown)
        {
            totalCommitMB += static_cast<double>(processRecord.commitSizeBytes) / (1024.0 * 1024.0);
        }
        totalDiskMBps += processRecord.diskMBps;
        totalGpuPercent += processRecord.gpuPercent;
        if (processRecord.networkUsageKnown) { totalNetKBps += processRecord.netKBps; anyNetworkKnown = true; }
        totalHandleCount += processRecord.handleCount;
    };

    // 按当前数据源的真实进程汇总，排除合成聚合行及当前隐藏项。
    for (const auto& cachePair : displayProcessCache())
    {
        const CacheEntry& cacheEntry = cachePair.second;
        const auto& processRecord = cacheEntry.record;
        const bool hidden = (processRecord.r0Flags & KSWORD_ARK_PROCESS_FLAG_HIDDEN_BY_KSWORD_UI) != 0U ||
            (!isProcessActivityTableSnapshotActive() && m_hiddenProcessPidSet.find(processRecord.pid) != m_hiddenProcessPidSet.end());
        if (hidden && !cacheEntry.isKernelOnlyInLatestRound && (m_showKswordHiddenProcessCheck == nullptr || !m_showKswordHiddenProcessCheck->isChecked())) continue;
        accumulateRecord(processRecord, cacheEntry.isExitedInLatestRound);
    }

    QStringList headerTexts = ProcessTableHeaders;
    headerTexts[toColumnIndex(TableColumn::Cpu)] = QString("CPU %1%").arg(totalCpuPercent, 0, 'f', 2);
    headerTexts[toColumnIndex(TableColumn::WorkingSet)] += QStringLiteral(" %1 MB").arg(totalWorkingSetMB, 0, 'f', 1);
    headerTexts[toColumnIndex(TableColumn::CommitSize)] += QStringLiteral(" %1 MB").arg(totalCommitMB, 0, 'f', 1);
    headerTexts[toColumnIndex(TableColumn::Disk)] = QString("DISK %1 MB/s").arg(totalDiskMBps, 0, 'f', 2);
    headerTexts[toColumnIndex(TableColumn::Gpu)] = QString("GPU %1%").arg(totalGpuPercent, 0, 'f', 1);
    headerTexts[toColumnIndex(TableColumn::Net)] = anyNetworkKnown ? QString("Net %1 KB/s").arg(totalNetKBps, 0, 'f', 2) : QStringLiteral("Net N/A");
    headerTexts[toColumnIndex(TableColumn::HandleCount)] = QString("句柄数 %1").arg(static_cast<qulonglong>(totalHandleCount));

    auto* processSortProxy = static_cast<ProcessTableSortProxy*>(m_processSortProxy);
    processSortProxy->setHeaderTexts(std::move(headerTexts));
}

void ProcessDock::applyR0ColumnAvailability(const std::vector<DisplayRow>& displayRows)
{
    if (m_processTable == nullptr)
    {
        return;
    }

    bool hasVisibleR0Extension = false;
    for (const DisplayRow& displayRow : displayRows)
    {
        if (displayRow.record == nullptr ||
            displayRow.rowKind != ProcessTableRowKind::Process ||
            displayRow.isExited)
        {
            continue;
        }

        if (isProcessR0ExtensionVisible(*displayRow.record))
        {
            hasVisibleR0Extension = true;
            break;
        }
    }

    const bool shouldAutoHide = !hasVisibleR0Extension;
    const bool stateChanged = (m_autoHideUnavailableR0Columns != shouldAutoHide);
    m_autoHideUnavailableR0Columns = shouldAutoHide;
    if (!stateChanged)
    {
        return;
    }

    const int r0OnlyColumns[] = {
        toColumnIndex(TableColumn::Protection),
        toColumnIndex(TableColumn::Ppl),
        toColumnIndex(TableColumn::HandleTable),
        toColumnIndex(TableColumn::SectionObject),
        toColumnIndex(TableColumn::R0Status)
    };

    if (shouldAutoHide)
    {
        for (const int columnIndex : r0OnlyColumns)
        {
            m_processTable->setColumnHidden(columnIndex, true);
        }
        applyAdaptiveColumnWidths();
    }
    else
    {
        // R0 扩展重新可用时按“视图预设 + 用户列选择”整体重铺一次：
        // 直接强制显示这几列会覆盖用户在“选择列”里主动隐藏它们的决定。
        applyViewMode(currentViewMode());
    }

    kLogEvent logEvent;
    info << logEvent
        << "[ProcessDock] R0-only 列自动"
        << (shouldAutoHide ? "隐藏" : "显示")
        << ", reason="
        << (shouldAutoHide ? "所有可见行 R0 扩展均为 Unavailable" : "检测到可用 R0 扩展字段")
        << eol;
}

bool ProcessDock::isProcessActivityMetricEnabled(const ProcessActivityMetric metric) const
{
    // 按钮为空时采用默认全显示：
    // - 与初始化后的按钮状态保持一致；
    // - 这样首帧绘制不会因为控件尚未绑定而漏掉磁盘/网络/GPU。
    // 这保证面板初始化前调用也不会产生空指针。
    switch (metric)
    {
    case ProcessActivityMetric::Cpu:
        return m_activityCpuButton == nullptr || m_activityCpuButton->isChecked();
    case ProcessActivityMetric::Memory:
        return m_activityMemoryButton == nullptr || m_activityMemoryButton->isChecked();
    case ProcessActivityMetric::Disk:
        return m_activityDiskButton == nullptr || m_activityDiskButton->isChecked();
    case ProcessActivityMetric::Network:
        return m_activityNetworkButton == nullptr || m_activityNetworkButton->isChecked();
    case ProcessActivityMetric::Gpu:
        return m_activityGpuButton == nullptr || m_activityGpuButton->isChecked();
    default:
        return false;
    }
}

namespace
{
    // processActivitySampleMetricValue 作用：
    // - 根据当前选择范围提取一个样本的单项数值；
    // - selectionKeys 为空时取总体，非空时汇总对应进程。
    double processActivitySampleMetricValue(
        const ProcessDock::ProcessActivitySample& sample,
        const ProcessDock::ProcessActivityMetric metric,
        const std::vector<std::string>& selectionKeys)
    {
        if (selectionKeys.empty())
        {
            switch (metric)
            {
            case ProcessDock::ProcessActivityMetric::Cpu:
                return sample.totalCpuPercent;
            case ProcessDock::ProcessActivityMetric::Memory:
                return sample.totalMemoryMB;
            case ProcessDock::ProcessActivityMetric::Disk:
                return sample.totalDiskMBps;
            case ProcessDock::ProcessActivityMetric::Network:
                return sample.totalNetKBps;
            case ProcessDock::ProcessActivityMetric::Gpu:
                return sample.totalGpuPercent;
            default:
                return 0.0;
            }
        }

        double value = 0.0;
        for (const ProcessDock::ProcessActivityProcessPoint& processPoint : sample.processes)
        {
            if (std::find(selectionKeys.begin(), selectionKeys.end(), processPoint.identityKey) == selectionKeys.end())
            {
                continue;
            }
            switch (metric)
            {
            case ProcessDock::ProcessActivityMetric::Cpu:
                value += processPoint.cpuPercent;
                break;
            case ProcessDock::ProcessActivityMetric::Memory:
                value += processPoint.workingSetMB;
                break;
            case ProcessDock::ProcessActivityMetric::Disk:
                value += processPoint.diskMBps;
                break;
            case ProcessDock::ProcessActivityMetric::Network:
                value += processPoint.netKBps;
                break;
            case ProcessDock::ProcessActivityMetric::Gpu:
                value += processPoint.gpuPercent;
                break;
            default:
                break;
            }
        }
        return value;
    }
}

bool ProcessDock::isProcessListPageVisibleForRecording() const
{
    // 默认只有进程列表页处于当前页时才刷新/记录；
    // 用户勾选“后台保持刷新/记录”后才允许切到其它子页继续刷新/记录。
    return m_sideTabWidget != nullptr &&
        m_processListPage != nullptr &&
        m_sideTabWidget->currentWidget() == m_processListPage &&
        m_processListPage->isVisible() && !window()->isMinimized();
}

bool ProcessDock::isProcessActivityRefreshAllowedNow() const
{
    return currentEtwCaptureDemand().RefreshAllowed();
}

bool ProcessDock::isProcessActivityRecordingAllowedNow() const
{
    // 记录允许逻辑在刷新允许之上额外叠加“不记录历史”：
    // - 这样可以继续更新下方列表；
    // - 同时不污染上方时间轴样本。
    // Visible independent details require sampling, not implicit background history.
    if (!currentEtwCaptureDemand().RecordingAllowed())
    {
        return false;
    }

    if (m_activityHistoryMode == ActivityHistoryMode::None)
    {
        return false;
    }

    return true;
}

template <typename Destination, typename Source>
void ProcessDock::copyProcessActivityDynamicFields(Destination& destination, const Source& source)
{
    // 两种快照类型共享同名动态字段；集中在一处复制可避免采样与回放字段列表漂移。
    destination.cpuPercent = source.cpuPercent;
    destination.cpuCorePercent = source.cpuCorePercent;
    destination.ramMB = source.ramMB;
    destination.workingSetMB = source.workingSetMB;
    destination.diskMBps = source.diskMBps;
    destination.netKBps = source.netKBps;
    destination.networkUsageKnown = source.networkUsageKnown;
    destination.netRxKBps = source.netRxKBps;
    destination.netTxKBps = source.netTxKBps;
    destination.gpuPercent = source.gpuPercent;
    destination.threadCount = source.threadCount;
    destination.handleCount = source.handleCount;
    destination.suspendedThreadCount = source.suspendedThreadCount;
    destination.basePriority = source.basePriority;
    destination.processStateKnown = source.processStateKnown;
    destination.processSuspended = source.processSuspended;
    destination.efficiencyModeSupported = source.efficiencyModeSupported;
    destination.efficiencyModeEnabled = source.efficiencyModeEnabled;
    destination.rawCpuTime100ns = source.rawCpuTime100ns;
    destination.cycleTime = source.cycleTime;
    destination.rawWorkingSetBytes = source.rawWorkingSetBytes;
    destination.peakWorkingSetBytes = source.peakWorkingSetBytes;
    destination.privateWorkingSetBytes = source.privateWorkingSetBytes;
    destination.sharedWorkingSetBytes = source.sharedWorkingSetBytes;
    destination.commitSizeBytes = source.commitSizeBytes;
    destination.pagedPoolBytes = source.pagedPoolBytes;
    destination.nonPagedPoolBytes = source.nonPagedPoolBytes;
    destination.pageFaultCount = source.pageFaultCount;
    destination.workingSetDeltaBytes = source.workingSetDeltaBytes;
    destination.pageFaultDeltaCount = source.pageFaultDeltaCount;
    destination.cycleTimeKnown = source.cycleTimeKnown;
    destination.memoryDetailKnown = source.memoryDetailKnown;
    destination.privateWorkingSetKnown = source.privateWorkingSetKnown;
    destination.ioReadOperationCount = source.ioReadOperationCount;
    destination.ioWriteOperationCount = source.ioWriteOperationCount;
    destination.ioOtherOperationCount = source.ioOtherOperationCount;
    destination.ioReadTransferBytes = source.ioReadTransferBytes;
    destination.ioWriteTransferBytes = source.ioWriteTransferBytes;
    destination.ioOtherTransferBytes = source.ioOtherTransferBytes;
    destination.gdiObjectCount = source.gdiObjectCount;
    destination.userObjectCount = source.userObjectCount;
    destination.ioDetailKnown = source.ioDetailKnown;
    destination.guiResourceKnown = source.guiResourceKnown;
    destination.gpuDedicatedMemoryBytes = source.gpuDedicatedMemoryBytes;
    destination.gpuSharedMemoryBytes = source.gpuSharedMemoryBytes;
    destination.gpuEngineText = source.gpuEngineText;
    destination.gpuMemoryKnown = source.gpuMemoryKnown;
}

void ProcessDock::captureProcessActivityParentIdentities(ProcessActivitySample& sample)
{
    // 只在当前采样中解析父实例。较新的同 PID 进程和合成创建时间不能作父身份。
    std::unordered_map<std::uint32_t, const ProcessActivityProcessPoint*> processByPid;
    processByPid.reserve(sample.processes.size());
    for (const auto& point : sample.processes)
    {
        const auto existing = processByPid.find(point.pid);
        if (existing == processByPid.end() || existing->second->creationTime100ns < point.creationTime100ns)
        {
            processByPid[point.pid] = &point;
        }
    }
    for (auto& point : sample.processes)
    {
        point.parentCreationTime100ns = 0;
        const auto parent = processByPid.find(point.parentPid);
        if (point.parentPid == 0U || point.parentPid == point.pid || parent == processByPid.end() ||
            point.creationTime100ns == 0U || point.creationTime100ns >= KernelOnlyCreationTimeSeed)
        {
            continue;
        }
        const auto parentCreated = parent->second->creationTime100ns;
        if (parentCreated != 0U && parentCreated <= point.creationTime100ns)
        {
            point.parentCreationTime100ns = parentCreated;
        }
    }
}

void ProcessDock::appendProcessActivitySample()
{
    if (!isProcessActivityRecordingAllowedNow())
    {
        updateProcessActivityStatusLabel();
        refreshProcessActivityChart();
        return;
    }

    if (m_activityRecordingStartTick100ns == 0 || m_activitySamples.empty())
    {
        m_activityRecordingStartTick100ns = steadyNow100ns();
    }

    ProcessActivitySample sample{};
    const std::uint64_t nowTick100ns = steadyNow100ns();
    sample.sequence = m_activityNextSequence++;
    sample.elapsedMs = (nowTick100ns >= m_activityRecordingStartTick100ns)
        ? ((nowTick100ns - m_activityRecordingStartTick100ns) / 10000ULL)
        : 0ULL;
    sample.unixMilliseconds = QDateTime::currentMSecsSinceEpoch();
    sample.processes.reserve(m_cacheByIdentity.size());
    const auto visibleWindowPids = collectVisibleWindowPidSet();

    for (const auto& cachePair : m_cacheByIdentity)
    {
        const CacheEntry& cacheEntry = cachePair.second;
        if (cacheEntry.isExitedInLatestRound)
        {
            continue;
        }

        const ks::process::ProcessRecord& processRecord = cacheEntry.record;
        ProcessActivityProcessPoint processPoint{};
        processPoint.identityKey = cachePair.first;
        processPoint.processName = processRecord.processName;
        processPoint.imagePath = processRecord.imagePath;
        processPoint.iconCacheKey = processRecord.processName + "|" + processRecord.imagePath;
        processPoint.creationTime100ns = processRecord.creationTime100ns;
        processPoint.pid = processRecord.pid;
        processPoint.parentPid = processRecord.parentPid;
        processPoint.hasVisibleWindow = visibleWindowPids.contains(processRecord.pid);
        processPoint.hiddenByKsword =
            (processRecord.r0Flags & KSWORD_ARK_PROCESS_FLAG_HIDDEN_BY_KSWORD_UI) != 0U ||
            m_hiddenProcessPidSet.find(processRecord.pid) != m_hiddenProcessPidSet.end();
        processPoint.isKernelOnly = cacheEntry.isKernelOnlyInLatestRound;
        copyProcessActivityDynamicFields(processPoint, processRecord);

        const bool isSystemIdleProcess =
            (processRecord.pid == 0) ||
            (QString::fromStdString(processRecord.processName).compare("System Idle Process", Qt::CaseInsensitive) == 0);
        if (!isSystemIdleProcess)
        {
            sample.totalCpuPercent += processRecord.cpuPercent;
        }
        sample.totalMemoryMB += processRecord.workingSetMB;
        sample.totalDiskMBps += processRecord.diskMBps;
        sample.totalNetKBps += processRecord.netKBps;
        sample.totalGpuPercent += processRecord.gpuPercent;

        // 历史快照只保存轻量数据，不在采样循环重复投递图标查询：
        // - 当前进程列表会在每轮刷新时全量提交后台 Shell 图标任务；
        // - 这里复用已经就绪的路径缓存，历史行未命中时由其显示路径补投后台任务；
        // - 图标仍完全基于快照中的进程名和路径，不会额外按 PID 查询。
        if (!processPoint.iconCacheKey.empty())
        {
            const QString iconKey = QString::fromStdString(processPoint.iconCacheKey);
            const QString imagePath = QString::fromStdString(processPoint.imagePath).trimmed();
            const auto liveIconIt = m_iconCacheByPath.find(imagePath);
            if (!m_activityIconCacheByProcessKey.contains(iconKey) &&
                liveIconIt != m_iconCacheByPath.end())
            {
                if (m_activityIconCacheByProcessKey.size() >= ActivityIconCacheMaximumCount)
                {
                    m_activityIconCacheByProcessKey.erase(m_activityIconCacheByProcessKey.begin());
                }
                m_activityIconCacheByProcessKey.insert(iconKey, liveIconIt.value());
            }
        }
        sample.processes.push_back(std::move(processPoint));
    }

    captureProcessActivityParentIdentities(sample);

    // 历史表格快照与顶部折线采样解耦：表格保留选定时刻，折线仍记录后台刷新，避免恢复实时后出现时间空档。
    m_activitySamples.push_back(std::move(sample));
    const std::size_t removedSampleCount = trimProcessActivitySamples();
    if (m_activityChartWidget != nullptr)
    {
        m_activityChartWidget->notifySampleAppended();
    }
    refreshProcessActivityTimeline(removedSampleCount);
    refreshProcessActivityChart();
    updateProcessActivityStatusLabel();
}

void ProcessDock::synchronizeDetailWindowPerformanceHistory(
    ProcessDetailWindow* const detailWindow,
    const std::string& identityKey) const
{
    if (detailWindow == nullptr || identityKey.empty())
    {
        return;
    }

    std::vector<ProcessDetailWindow::PerformanceHistorySample> history;
    history.reserve(m_activitySamples.size());
    for (const ProcessActivitySample& activitySample : m_activitySamples)
    {
        const auto processPointIt = std::find_if(
            activitySample.processes.cbegin(),
            activitySample.processes.cend(),
            [&identityKey](const ProcessActivityProcessPoint& processPoint) {
                return processPoint.identityKey == identityKey;
            });
        if (processPointIt == activitySample.processes.cend())
        {
            continue;
        }

        ProcessDetailWindow::PerformanceHistorySample detailSample;
        detailSample.unixMilliseconds = activitySample.unixMilliseconds;
        detailSample.cpuPercent = processPointIt->cpuPercent;
        detailSample.cpuCorePercent = processPointIt->cpuCorePercent;
        detailSample.memoryMB = processPointIt->workingSetMB;
        detailSample.diskMBps = processPointIt->diskMBps;
        detailSample.networkRxKBps = processPointIt->netRxKBps;
        detailSample.networkUsageKnown = processPointIt->networkUsageKnown;
        detailSample.networkTxKBps = processPointIt->netTxKBps;
        detailSample.gpuPercent = processPointIt->gpuPercent;
        history.push_back(detailSample);
    }
    detailWindow->setPerformanceHistory(std::move(history));
}

void ProcessDock::appendCurrentPerformanceSamplesToDetailWindows()
{
    if (!m_monitoringEnabled)
    {
        return;
    }
    // Preserve canonical history for every opened detail while global recording is
    // authorized. Presentation still belongs to the detail's visible-page gate.
    const bool archiveAllOpenDetails = isProcessActivityRecordingAllowedNow();
    const std::int64_t sampleTime = QDateTime::currentMSecsSinceEpoch();
    for (const auto& detailWindowPair : m_detailWindowByIdentity)
    {
        ProcessDetailWindow* const detailWindow = detailWindowPair.second.data();
        if (detailWindow == nullptr ||
            (!archiveAllOpenDetails && (!detailWindow->isVisible() || detailWindow->isMinimized())))
        {
            continue;
        }
        const auto cached = m_cacheByIdentity.find(detailWindowPair.first);
        if (cached == m_cacheByIdentity.end() || cached->second.isExitedInLatestRound)
        {
            continue;
        }
        const auto& record = cached->second.record;
        ProcessDetailWindow::PerformanceHistorySample detailSample;
        detailSample.unixMilliseconds = sampleTime;
        detailSample.cpuPercent = record.cpuPercent;
        detailSample.cpuCorePercent = record.cpuCorePercent;
        detailSample.memoryMB = record.workingSetMB;
        detailSample.diskMBps = record.diskMBps;
        detailSample.networkRxKBps = record.netRxKBps;
        detailSample.networkUsageKnown = record.networkUsageKnown;
        detailSample.networkTxKBps = record.netTxKBps;
        detailSample.gpuPercent = record.gpuPercent;
        detailWindow->appendPerformanceHistorySample(detailSample);
    }
}

void ProcessDock::scheduleProcessActivityHistoryRetirement()
{
    if (m_activitySamples.retiredSize() == 0) return;
    if (m_activityHistoryRetirementTimer == nullptr)
    {
        m_activityHistoryRetirementTimer = new QTimer(this);
        m_activityHistoryRetirementTimer->setInterval(16);
        connect(m_activityHistoryRetirementTimer, &QTimer::timeout,
            this, &ProcessDock::pumpProcessActivityHistoryRetirement);
    }
    if (!m_activityHistoryRetirementTimer->isActive()) m_activityHistoryRetirementTimer->start();
    pumpProcessActivityHistoryRetirement();
}

void ProcessDock::pumpProcessActivityHistoryRetirement()
{
    // O(32) pointer handoff only: no process strings/vectors are copied or freed here.
    const auto lane = m_activityHistoryRetirementLane;
    if (lane->TryBegin(m_activitySamples, 32))
    {
        QThreadPool::globalInstance()->start(QRunnable::create([lane]() { lane->Drain(); }));
    }
    if (m_activitySamples.retiredSize() == 0 && m_activityHistoryRetirementTimer != nullptr)
    {
        m_activityHistoryRetirementTimer->stop();
    }
}

void ProcessDock::retireProcessActivityHistory(const bool finalizing)
{
    if (finalizing)
    {
        if (m_activityHistoryRetirementTimer != nullptr) m_activityHistoryRetirementTimer->stop();
        const auto lane = m_activityHistoryRetirementLane;
        // One final O(1) backing swap. The active worker, if any, consumes it itself.
        if (lane->Finalize(m_activitySamples))
        {
            QThreadPool::globalInstance()->start(QRunnable::create([lane]() { lane->Drain(); }));
        }
        return;
    }
    m_activitySamples.Clear();
    scheduleProcessActivityHistoryRetirement();
}

std::size_t ProcessDock::trimProcessActivitySamples()
{
    // 全量模式不淘汰；不记录模式保留已有历史，只停止后续采样。
    if (m_activityHistoryMode != ActivityHistoryMode::Recent)
    {
        return 0;
    }
    const std::size_t sampleLimit = static_cast<std::size_t>(m_activityHistoryLimitSpin->value());
    const std::size_t removeCount = m_activitySamples.TrimTo(sampleLimit);
    if (m_activityTableSnapshotIndex >= 0)
    {
        const auto oldIndex = static_cast<std::size_t>(m_activityTableSnapshotIndex);
        m_activityTableSnapshotIndex = oldIndex < removeCount
            ? -1 : static_cast<int>(oldIndex - removeCount);
    }
    scheduleProcessActivityHistoryRetirement();
    return removeCount;
}

void ProcessDock::refreshProcessActivityTimeline(const std::size_t removedSampleCount)
{
    if (m_activityTimelineSlider == nullptr)
    {
        return;
    }

    const bool oldUpdating = m_activityTimelineSliderUpdating;
    const int sampleCount = static_cast<int>(m_activitySamples.size());
    const auto oldTimelineIndex = static_cast<std::size_t>(std::max(0, m_activityTimelineSlider->value()));
    const int previousValue = (removedSampleCount > 0 && !m_activityTimelinePinnedToLatest)
        ? static_cast<int>(oldTimelineIndex > removedSampleCount ? oldTimelineIndex - removedSampleCount : 0)
        : m_activityTimelineSlider->value();
    const int previousMaximum = m_activityTimelineSlider->maximum();
    const bool snapshotActive = isProcessActivityTableSnapshotActive(); // 最新索引仍可能是已选快照。
    const bool shouldPinToLatest = m_activityTimelinePinnedToLatest
        || (!snapshotActive && previousValue >= previousMaximum);

    m_activityTimelineSliderUpdating = true;
    m_activityTimelineSlider->setRange(0, std::max(0, sampleCount - 1));
    if (sampleCount == 0)
    {
        m_activityTimelineSlider->setValue(0);
    }
    else if (shouldPinToLatest)
    {
        m_activityTimelineSlider->setValue(sampleCount - 1);
        m_activityTimelinePinnedToLatest = true;
    }
    else
    {
        const int restoredValue = std::clamp(previousValue, 0, sampleCount - 1);
        m_activityTimelineSlider->setValue(restoredValue);
        // 有效快照不因索引碰巧在最右端而恢复实时，后台新增一条样本也不能重 pin。
        m_activityTimelinePinnedToLatest = !snapshotActive && (restoredValue >= sampleCount - 1);
    }
    m_activityTimelineSliderUpdating = oldUpdating;

    if (sampleCount > 0)
    {
        if (m_activityTimelinePinnedToLatest)
        {
            m_activityTableSnapshotActive = false;
            m_activityTableSnapshotIndex = -1;
            m_activityTableSnapshotRecords.clear();
            m_activityTableSnapshotProjectionValid = false;
        }
        else if (isProcessActivityTableSnapshotActive())
        {
            rebuildProcessActivityTableSnapshotRecords();
        }
        previewProcessActivitySnapshotForIndex(m_activityTimelineSlider->value());
    }
    else if (m_activityChartWidget != nullptr)
    {
        m_activityChartWidget->setFocusedSampleIndex(-1);
    }
}

void ProcessDock::refreshProcessActivityChart()
{
    if (m_activityChartWidget != nullptr)
    {
        const int sampleIndex = (m_activityTimelineSlider != nullptr) ? m_activityTimelineSlider->value() : -1;
        m_activityChartWidget->setFocusedSampleIndex(sampleIndex);
        m_activityChartWidget->update();
    }
}

void ProcessDock::updateProcessActivityStatusLabel()
{
    const bool recordingAllowed = isProcessActivityRecordingAllowedNow();
    m_activityRecordingEnabled = recordingAllowed;
    updateMetricAreaState();
}

void ProcessDock::previewProcessActivitySnapshotForIndex(const int sampleIndex)
{
    // 预览只移动曲线焦点线；悬停时的完整数值由曲线 tooltip 显示。
    // m_activitySnapshotLabel 现在是“正在查看哪个时刻”的状态行文字，只由 refreshProcessTableStateRows 写入，
    // 这里不能用悬停位置改写它，否则状态行会跟着鼠标变成别的时刻。
    if (m_activitySamples.empty())
    {
        m_activityTableSnapshotActive = false;
        m_activityTableSnapshotIndex = -1;
        m_activityTableSnapshotRecords.clear();
        m_activityTableSnapshotProjectionValid = false;
        if (m_activityChartWidget != nullptr)
        {
            m_activityChartWidget->setFocusedSampleIndex(-1);
        }
        return;
    }

    const int safeIndex = std::clamp(sampleIndex, 0, static_cast<int>(m_activitySamples.size()) - 1);
    if (m_activityChartWidget != nullptr)
    {
        m_activityChartWidget->setFocusedSampleIndex(safeIndex);
    }
}

void ProcessDock::showProcessActivitySnapshotForIndex(const int sampleIndex)
{
    previewProcessActivitySnapshotForIndex(sampleIndex);
}

void ProcessDock::commitProcessActivityTimelineIndex(const int sampleIndex, const bool followLatestWhenSelected)
{
    if (m_activitySamples.empty())
    {
        m_activityTableSnapshotActive = false;
        m_activityTableSnapshotIndex = -1;
        m_activityTableSnapshotRecords.clear();
        m_activityTableSnapshotProjectionValid = false;
        previewProcessActivitySnapshotForIndex(-1);
        rebuildTable();
        updateProcessActivityStatusLabel();
        return;
    }

    const int safeIndex = std::clamp(sampleIndex, 0, static_cast<int>(m_activitySamples.size()) - 1);
    const bool followLatest = followLatestWhenSelected
        && ((m_activityTimelineSlider != nullptr && safeIndex >= m_activityTimelineSlider->maximum())
            || (safeIndex >= static_cast<int>(m_activitySamples.size()) - 1));

    // 必须先冻结旧的可见轴，再修改快照身份；历史点之间切换不重新排列折线。
    if (!followLatest && m_activityChartWidget != nullptr)
    {
        m_activityChartWidget->freezeVisibleTimelineWindow();
    }
    m_activityTimelinePinnedToLatest = followLatest;
    m_activityTableSnapshotActive = !followLatest;
    m_activityTableSnapshotIndex = followLatest ? -1 : safeIndex;
    // 冻结本次快照的采样时间：样本之后被“留存最近 N 次”淘汰出曲线时，状态行仍显示原时刻。
    m_activityTableSnapshotUnixMilliseconds = followLatest
        ? 0
        : m_activitySamples[static_cast<std::size_t>(safeIndex)].unixMilliseconds;
    if (followLatest)
    {
        m_activityTableSnapshotRecords.clear();
        m_activityTableSnapshotProjectionValid = false;
    }
    if (m_activityTimelineSlider != nullptr && m_activityTimelineSlider->value() != safeIndex)
    {
        const bool oldUpdating = m_activityTimelineSliderUpdating;
        m_activityTimelineSliderUpdating = true;
        m_activityTimelineSlider->setValue(safeIndex);
        m_activityTimelineSliderUpdating = oldUpdating;
    }

    previewProcessActivitySnapshotForIndex(safeIndex);
    rebuildProcessActivityTableSnapshotRecords();
    rebuildTable();
    updateProcessActivityStatusLabel();
}

void ProcessDock::resumeProcessActivityLiveTimeline()
{
    // 退出历史快照：进程表重新跟随最新采样，独立冻结的快照记录一并释放。
    // 这里只改状态，不改变周期刷新/暂停，也不重建表格，由调用方决定何时重建。
    m_activityTimelinePinnedToLatest = true;
    m_activityTableSnapshotActive = false;
    m_activityTableSnapshotIndex = -1;
    m_activityTableSnapshotUnixMilliseconds = 0;
    m_activityTableSnapshotRecords.clear();
    m_activityTableSnapshotProjectionValid = false;

    // 隐藏时间轴同步到最新样本；程序更新期间屏蔽用户态判定。
    if (m_activityTimelineSlider != nullptr && !m_activitySamples.empty())
    {
        const bool oldUpdating = m_activityTimelineSliderUpdating;
        m_activityTimelineSliderUpdating = true;
        m_activityTimelineSlider->setValue(static_cast<int>(m_activitySamples.size()) - 1);
        m_activityTimelineSliderUpdating = oldUpdating;
    }

    // 立即隐藏快照状态行并恢复 ▶ 按钮原说明，不等下一次表格重建。
    refreshProcessTableStateRows();
}

void ProcessDock::returnProcessActivityToLive()
{
    // 已经在实时状态（例如实时状态下点最新样本）时不重复重建表格，也不写日志。
    if (!isProcessActivityTableSnapshotActive() && m_activityTimelinePinnedToLatest)
    {
        refreshProcessTableStateRows();
        return;
    }

    // 一次“回到实时”操作只使用这一个事件 GUID。
    kLogEvent logEvent;
    info << logEvent << "[ProcessDock] 用户选择回到实时，进程表恢复显示最新数据。" << eol;

    // 复用与 ▶、准星定位相同的恢复逻辑，再用实时缓存立即重建，用户点击后马上看到最新列表。
    resumeProcessActivityLiveTimeline();
    rebuildTable();
    updateProcessActivityStatusLabel();
}

void ProcessDock::restoreProcessTreeFromHeaderSort()
{
    // 已不在表头排序列表状态（例如刚切换过友好视图）时只同步状态行。
    if (!m_flatListForcedByHeaderSort)
    {
        refreshProcessTableStateRows();
        return;
    }

    // 一次“回到进程树”操作只使用这一个事件 GUID。
    kLogEvent logEvent;
    info << logEvent << "[ProcessDock] 用户选择回到进程树，取消表头排序并恢复父子关系显示。" << eol;

    // 清除表头排序造成的列表状态；友好视图复选框本来就是未勾选，不需要改动。
    m_flatListForcedByHeaderSort = false;

    // 进程树顺序由父子关系决定，隐藏表头上残留的排序箭头，避免看起来仍按某列排序。
    if (m_processTable != nullptr)
    {
        if (QHeaderView* const headerView = m_processTable->horizontalHeader())
        {
            headerView->setSortIndicatorShown(false);
        }
    }

    // 重建后按父子关系显示，重建末尾同步隐藏本状态行。
    rebuildTable();
}

void ProcessDock::refreshProcessTableStateRows()
{
    // ① 历史快照状态行：进程表停在某个采样时刻时显示，并写明该时刻。
    // snapshotActive：下方进程表当前是否显示历史快照。
    const bool snapshotActive = isProcessActivityTableSnapshotActive();
    if (m_activitySnapshotLabel != nullptr && snapshotActive)
    {
        // snapshotTimeText：快照采样时刻，格式与曲线悬停提示一致，便于对照曲线上的蓝色竖线。
        const QString snapshotTimeText = m_activityTableSnapshotUnixMilliseconds > 0
            ? QDateTime::fromMSecsSinceEpoch(m_activityTableSnapshotUnixMilliseconds)
                .toString(QStringLiteral("HH:mm:ss.zzz"))
            : QStringLiteral("--:--:--");
        m_activitySnapshotLabel->setText(processContextText(
            "process.activity.snapshot.status",
            QStringLiteral("正在查看 %1 的历史快照，进程表暂停跟随最新数据。"))
            .arg(snapshotTimeText));
    }
    if (m_activitySnapshotStatusRow != nullptr && m_activitySnapshotStatusRow->isHidden() == snapshotActive)
    {
        m_activitySnapshotStatusRow->setVisible(snapshotActive);
    }

    // ② 工具栏 ▶ 按钮说明：快照期间说明点击会回到实时数据，回到实时后恢复原说明。
    // 只在状态变化时改绑定，语言切换由绑定自动刷新。
    if (m_startButton != nullptr && m_startButtonShowsReturnToLive != snapshotActive)
    {
        ks::i18n::LanguageManager& languageManager = ks::i18n::LanguageManager::instance();
        if (snapshotActive)
        {
            languageManager.bindToolTip(
                m_startButton,
                QStringLiteral("process.tooltip.start_live"),
                QStringLiteral("回到实时数据，并继续周期刷新进程列表"));
        }
        else
        {
            languageManager.bindToolTip(
                m_startButton,
                QStringLiteral("process.tooltip.start"),
                QStringLiteral("开始周期性刷新进程列表，并同步记录进程活动"));
        }
        m_startButtonShowsReturnToLive = snapshotActive;
    }

    // ③ 表头排序列表状态行：只在“进程树因表头排序改为列表”时显示。
    // 搜索和判定筛选本身就显示扁平结果（历史快照不套用判定筛选），这时列表不是表头排序造成的，不显示该行。
    const bool flatForOtherReason = !currentProcessSearchText().isEmpty()
        || (!snapshotActive && isProcessVerdictFilterActive());
    // flatListByHeaderSort：当前列表是否正因为表头排序而替代了进程树。
    const bool flatListByHeaderSort = m_flatListForcedByHeaderSort
        && !isFriendlyViewEnabled()
        && !flatForOtherReason;
    if (m_processFlatListStateRow != nullptr && m_processFlatListStateRow->isHidden() == flatListByHeaderSort)
    {
        m_processFlatListStateRow->setVisible(flatListByHeaderSort);
    }
}

bool ProcessDock::isProcessActivityTableSnapshotActive() const
{
    return m_activityTableSnapshotActive;
}

bool ProcessDock::isProcessActivitySnapshotProjectionCurrent() const
{
    if (!m_activityTableSnapshotProjectionValid ||
        m_activityTableSnapshotRecordingTick != m_activityRecordingStartTick100ns)
    {
        return false;
    }
    // 已淘汰的冻结样本仍由独立记录持有，不能映射到新的索引或实时进程。
    if (m_activityTableSnapshotIndex < 0 ||
        m_activityTableSnapshotIndex >= static_cast<int>(m_activitySamples.size()))
    {
        return true;
    }
    return m_activityTableSnapshotSequence ==
        m_activitySamples[static_cast<std::size_t>(m_activityTableSnapshotIndex)].sequence;
}

void ProcessDock::rebuildProcessActivityTableSnapshotRecords()
{
    if (!isProcessActivityTableSnapshotActive())
    {
        m_activityTableSnapshotRecords.clear();
        m_activityTableSnapshotProjectionValid = false;
        return;
    }

    // 采样队列可能在历史表格保持期间继续按“最近 N 次”淘汰；此时保留已复制的表格快照。
    if (m_activityTableSnapshotIndex < 0 ||
        m_activityTableSnapshotIndex >= static_cast<int>(m_activitySamples.size()))
    {
        return;
    }

    if (isProcessActivitySnapshotProjectionCurrent())
    {
        return;
    }
    m_activityTableSnapshotRecords.clear();
    m_activityTableSnapshotProjectionValid = false;

    const ProcessActivitySample& sample =
        m_activitySamples[static_cast<std::size_t>(m_activityTableSnapshotIndex)];
    const std::string snapshotTime = QDateTime::fromMSecsSinceEpoch(sample.unixMilliseconds)
        .toString(QStringLiteral("yyyy-MM-dd HH:mm:ss.zzz")).toStdString();
    m_activityTableSnapshotRecords.reserve(sample.processes.size());
    for (const ProcessActivityProcessPoint& processPoint : sample.processes)
    {
        ks::process::ProcessRecord record{};
        record.pid = processPoint.pid;
        record.parentPid = processPoint.parentPid;
        record.parentCreationTime100ns = processPoint.parentCreationTime100ns;
        record.creationTime100ns = processPoint.creationTime100ns;
        if (record.creationTime100ns == 0)
        {
            record.creationTime100ns = (sample.sequence + 1U) * 100000ULL + processPoint.pid;
        }
        record.processName = processPoint.processName.empty() ? std::string("PID ") + std::to_string(processPoint.pid) : processPoint.processName;
        record.imagePath = processPoint.imagePath.empty() ? std::string("历史快照") : processPoint.imagePath;
        record.commandLine = "时间轴历史样本";
        record.userName = "-";
        record.signatureState = "历史快照";
        record.startTimeText = snapshotTime;
        copyProcessActivityDynamicFields(record, processPoint);
        record.activePrivateWorkingSetBytes = processPoint.processSuspended
            ? 0U
            : processPoint.privateWorkingSetBytes;
        record.staticDetailsReady = true;
        record.dynamicCountersReady = true;
        CacheEntry snapshotEntry{};
        if (processPoint.hiddenByKsword) record.r0Flags |= KSWORD_ARK_PROCESS_FLAG_HIDDEN_BY_KSWORD_UI;
        snapshotEntry.record = std::move(record);
        snapshotEntry.snapshotHasVisibleWindow = processPoint.hasVisibleWindow;
        snapshotEntry.isKernelOnlyInLatestRound = processPoint.isKernelOnly;
        const auto identity = ks::process::BuildProcessIdentityKey(snapshotEntry.record.pid, snapshotEntry.record.creationTime100ns);
        m_activityTableSnapshotRecords.emplace(identity, std::move(snapshotEntry));
    }
    m_activityTableSnapshotSequence = sample.sequence;
    m_activityTableSnapshotRecordingTick = m_activityRecordingStartTick100ns;
    m_activityTableSnapshotProjectionValid = true;
}

QString ProcessDock::buildProcessActivitySnapshotText(const int sampleIndex) const
{
    if (m_activitySamples.empty())
    {
        return QStringLiteral("时间轴快照：暂无样本");
    }

    const int safeIndex = std::clamp(sampleIndex, 0, static_cast<int>(m_activitySamples.size()) - 1);
    const ProcessActivitySample& sample = m_activitySamples[static_cast<std::size_t>(safeIndex)];
    const std::vector<std::string> selectionKeys = currentProcessActivitySelectionKeys();
    std::uint32_t metricMask = 0;
    for (const ProcessActivityMetric metric : {ProcessActivityMetric::Cpu, ProcessActivityMetric::Memory,
        ProcessActivityMetric::Disk, ProcessActivityMetric::Network, ProcessActivityMetric::Gpu})
    {
        if (isProcessActivityMetricEnabled(metric))
        {
            metricMask |= 1U << static_cast<unsigned>(metric);
        }
    }
    const QString languageId = ks::i18n::LanguageManager::instance().currentLanguageId();
    if (m_activitySnapshotTextCacheValid &&
        m_activitySnapshotTextSequence == sample.sequence &&
        m_activitySnapshotTextRecordingTick == m_activityRecordingStartTick100ns &&
        m_activitySnapshotTextFirstSequence == m_activitySamples.front().sequence &&
        m_activitySnapshotTextLastSequence == m_activitySamples.back().sequence &&
        m_activitySnapshotTextSelectionKeys == selectionKeys &&
        m_activitySnapshotTextMetricMask == metricMask &&
        m_activitySnapshotTextMemoryMB == m_activityTotalPhysicalMemoryMB &&
        m_activitySnapshotTextLanguageId == languageId)
    {
        return m_activitySnapshotTextCache;
    }

    ProcessActivityChartWidget::SnapshotMetrics cachedMetrics{};
    if (m_activityChartWidget != nullptr)
    {
        cachedMetrics = m_activityChartWidget->snapshotMetrics(safeIndex, selectionKeys);
    }
    else
    {
        cachedMetrics.ready = true;
        cachedMetrics.values = {processActivitySampleMetricValue(sample, ProcessActivityMetric::Cpu, selectionKeys),
            processActivitySampleMetricValue(sample, ProcessActivityMetric::Memory, selectionKeys),
            processActivitySampleMetricValue(sample, ProcessActivityMetric::Disk, selectionKeys),
            processActivitySampleMetricValue(sample, ProcessActivityMetric::Network, selectionKeys),
            processActivitySampleMetricValue(sample, ProcessActivityMetric::Gpu, selectionKeys)};
        for (const auto& historySample : m_activitySamples)
        {
            cachedMetrics.denominators[2] = std::max(cachedMetrics.denominators[2],
                processActivitySampleMetricValue(historySample, ProcessActivityMetric::Disk, selectionKeys));
            cachedMetrics.denominators[3] = std::max(cachedMetrics.denominators[3],
                processActivitySampleMetricValue(historySample, ProcessActivityMetric::Network, selectionKeys));
        }
    }
    if (!cachedMetrics.ready)
    {
        return processContextText("process.activity.preparing", QStringLiteral("正在准备活动历史数据..."));
    }
    const double cpuValue = cachedMetrics.values[0];
    const double memoryValue = cachedMetrics.values[1];
    const double diskValue = cachedMetrics.values[2];
    const double netValue = cachedMetrics.values[3];
    const double gpuValue = cachedMetrics.values[4];
    const double maxDiskValue = cachedMetrics.denominators[2];
    const double maxNetValue = cachedMetrics.denominators[3];
    const double memoryPercent = clampPercentValue(
        (memoryValue / std::max(1.0, m_activityTotalPhysicalMemoryMB)) * 100.0);
    const double diskPercent = clampPercentValue((diskValue / std::max(1.0, maxDiskValue)) * 100.0);
    const double netPercent = clampPercentValue((netValue / std::max(1.0, maxNetValue)) * 100.0);
    std::vector<ProcessActivityProcessPoint> matchedProcesses;
    if (!selectionKeys.empty())
    {
        for (const ProcessActivityProcessPoint& processPoint : sample.processes)
        {
            if (std::find(selectionKeys.begin(), selectionKeys.end(), processPoint.identityKey) == selectionKeys.end())
            {
                continue;
            }
            matchedProcesses.push_back(processPoint);
        }
    }

    const QDateTime sampleDateTime = QDateTime::fromMSecsSinceEpoch(sample.unixMilliseconds);
    QString text = processContextText(
        "process.activity.snapshot.template",
        QStringLiteral("时间轴快照：%1 / +%2 | 范围:%3 | CPU %4% | 内存 %5% (%6 MB) | 磁盘 %7% (%8 MB/s) | 网络 %9% (%10 KB/s) | GPU %11%"))
        .arg(sampleDateTime.toString(QStringLiteral("HH:mm:ss.zzz")))
        .arg(formatActivityElapsedText(sample.elapsedMs))
        .arg(selectionKeys.empty()
            ? processContextText("process.activity.snapshot.scope.total", QStringLiteral("总体"))
            : processContextText("process.activity.snapshot.scope.selected", QStringLiteral("选中%1个进程"))
                .arg(static_cast<qulonglong>(selectionKeys.size())))
        .arg(clampPercentValue(cpuValue), 0, 'f', 2)
        .arg(memoryPercent, 0, 'f', 2)
        .arg(memoryValue, 0, 'f', 1)
        .arg(diskPercent, 0, 'f', 2)
        .arg(diskValue, 0, 'f', 2)
        .arg(netPercent, 0, 'f', 2)
        .arg(netValue, 0, 'f', 2)
        .arg(gpuValue, 0, 'f', 1);

    QStringList enabledMetricTextList;
    const ProcessActivityMetric allMetrics[] = {
        ProcessActivityMetric::Cpu,
        ProcessActivityMetric::Memory,
        ProcessActivityMetric::Disk,
        ProcessActivityMetric::Network,
        ProcessActivityMetric::Gpu
    };
    for (const ProcessActivityMetric metric : allMetrics)
    {
        if (isProcessActivityMetricEnabled(metric))
        {
            const double metricValue = cachedMetrics.values[static_cast<std::size_t>(metric)];
            double percentValue = 0.0;
            switch (metric)
            {
            case ProcessActivityMetric::Cpu:
            case ProcessActivityMetric::Gpu:
                percentValue = clampPercentValue(metricValue);
                break;
            case ProcessActivityMetric::Memory:
                percentValue = memoryPercent;
                break;
            case ProcessActivityMetric::Disk:
                percentValue = diskPercent;
                break;
            case ProcessActivityMetric::Network:
                percentValue = netPercent;
                break;
            default:
                percentValue = 0.0;
                break;
            }
            enabledMetricTextList << QStringLiteral("%1 %2%3")
                .arg(processActivityMetricText(metric))
                .arg(percentValue, 0, 'f', percentValue >= 100.0 ? 1 : 2)
                .arg(processActivityMetricUnit(metric));
        }
    }
    if (!enabledMetricTextList.isEmpty())
    {
        text += QStringLiteral(" | 当前显示: %1").arg(enabledMetricTextList.join(QStringLiteral(", ")));
    }

    if (!selectionKeys.empty())
    {
        QStringList processTextList;
        const int maxProcessPreviewCount = 4;
        for (int i = 0; i < static_cast<int>(matchedProcesses.size()) && i < maxProcessPreviewCount; ++i)
        {
            const ProcessActivityProcessPoint& processPoint = matchedProcesses[static_cast<std::size_t>(i)];
            processTextList << QStringLiteral("%1(%2)")
                .arg(QString::fromStdString(processPoint.processName.empty() ? std::string("PID") : processPoint.processName))
                .arg(processPoint.pid);
        }
        if (matchedProcesses.size() > static_cast<std::size_t>(maxProcessPreviewCount))
        {
            processTextList << QStringLiteral("...");
        }
        text += QStringLiteral(" | 进程: %1").arg(processTextList.isEmpty() ? QStringLiteral("该时刻未出现") : processTextList.join(QStringLiteral(", ")));
    }
    else
    {
        text += QStringLiteral(" | 进程数: %1").arg(static_cast<qulonglong>(sample.processes.size()));
    }

    m_activitySnapshotTextCache = text;
    m_activitySnapshotTextSequence = sample.sequence;
    m_activitySnapshotTextRecordingTick = m_activityRecordingStartTick100ns;
    m_activitySnapshotTextFirstSequence = m_activitySamples.front().sequence;
    m_activitySnapshotTextLastSequence = m_activitySamples.back().sequence;
    m_activitySnapshotTextSelectionKeys = selectionKeys;
    m_activitySnapshotTextMetricMask = metricMask;
    m_activitySnapshotTextMemoryMB = m_activityTotalPhysicalMemoryMB;
    m_activitySnapshotTextLanguageId = languageId;
    m_activitySnapshotTextCacheValid = true;
    return text;
}

std::vector<std::string> ProcessDock::currentProcessActivitySelectionKeys() const
{
    // 使用已追踪的多选集合，避免读右键菜单冻结副本；
    // 图表只关心用户当前表格选择，不应被上下文菜单动作影响。
    std::vector<std::string> selectionKeys;
    std::unordered_set<std::string> visitedSet;
    if (m_processTable != nullptr)
    {
        const std::vector<QModelIndex> selectedRows = selectedProcessTableRowIndexes(false);
        selectionKeys.reserve(selectedRows.size());
        for (const QModelIndex& rowIndex : selectedRows)
        {
            const ProcessTableRow* tableRow = processTableRowForViewIndex(rowIndex);
            if (tableRow == nullptr)
            {
                continue;
            }
            if (!tableRow->identityKey.empty() && visitedSet.insert(tableRow->identityKey).second)
            {
                selectionKeys.push_back(tableRow->identityKey);
            }
            for (const std::string& aggregateIdentityKey : tableRow->actionIdentityKeys)
            {
                if (!aggregateIdentityKey.empty() && visitedSet.insert(aggregateIdentityKey).second)
                {
                    selectionKeys.push_back(aggregateIdentityKey);
                }
            }
        }
    }
    if (isProcessActivityTableSnapshotActive() && selectionKeys.empty())
    {
        return selectionKeys;
    }
    if (selectionKeys.empty())
    {
        for (const std::string& identityKey : m_trackedSelectedIdentityKeys)
        {
            if (!identityKey.empty() &&
                m_cacheByIdentity.find(identityKey) != m_cacheByIdentity.end() &&
                visitedSet.insert(identityKey).second)
            {
                selectionKeys.push_back(identityKey);
            }
        }
    }
    return selectionKeys;
}


QVariant ProcessDock::processNumericSortValue(
    const ks::process::ProcessRecord& processRecord,
    const TableColumn column)
{
    // 排序键使用原始数值：展示文本可以带单位，但排序必须按真实大小比较。
    switch (column)
    {
    case TableColumn::Pid:
        return static_cast<double>(processRecord.pid);
    case TableColumn::Cpu:
        return processRecord.cpuPercent;
    case TableColumn::CpuCore:
        return processRecord.cpuCorePercent;
    case TableColumn::InjectionSurface:
        // 未筛选/访问受限排在最后：它们的 0 是“不知道”，
        // 和真正数出来的 0 不能排在一起。
        return Ksword::Evidence::SurfaceScreenCountsAreMeaningful(
                   static_cast<Ksword::Evidence::SurfaceScreenState>(
                       processRecord.injectionSurfaceState))
            ? static_cast<double>(processRecord.injectionDynamicRegions)
            : -1.0;
    case TableColumn::Ram:
        return processRecord.workingSetMB;
    case TableColumn::Disk:
        return processRecord.diskMBps;
    case TableColumn::Gpu:
        return processRecord.gpuPercent;
    case TableColumn::Net:
        return processRecord.networkUsageKnown ? QVariant(processRecord.netKBps) : QVariant();
    case TableColumn::ParentPid:
        return static_cast<double>(processRecord.parentPid);
    case TableColumn::StartTime:
        return static_cast<double>(processRecord.creationTime100ns);
    case TableColumn::IsAdmin:
        return processRecord.isAdmin ? 1.0 : 0.0;
    case TableColumn::PplLevel:
        return processRecord.protectionLevelKnown ? static_cast<double>(processRecord.protectionLevel) : -1.0;
    case TableColumn::Protection:
    case TableColumn::Ppl:
        return static_cast<double>(processRecord.r0Protection);
    case TableColumn::HandleCount:
        return static_cast<double>(processRecord.handleCount);
    case TableColumn::HandleTable:
        return ((processRecord.r0FieldFlags & KSWORD_ARK_PROCESS_FIELD_OBJECT_TABLE_AVAILABLE) != 0U) ? 1.0 : 0.0;
    case TableColumn::SectionObject:
        return ((processRecord.r0FieldFlags & KSWORD_ARK_PROCESS_FIELD_SECTION_OBJECT_AVAILABLE) != 0U) ? 1.0 : 0.0;
    case TableColumn::R0Status:
        return static_cast<double>(processRecord.r0Status);

    // ======== 任务管理器对齐列的数值排序键 ========
    // 展示文本带单位或千位分隔符，排序必须回到原始数值，否则 "9 K" 会排在 "10,240 K" 之后。
    case TableColumn::Status:
        return processRecord.processStateKnown
            ? (processRecord.processSuspended ? 1.0 : 0.0)
            : -1.0;
    case TableColumn::SessionId:
        return static_cast<double>(processRecord.sessionId);
    case TableColumn::JobObject:
        return processRecord.jobObjectKnown
            ? (processRecord.inJobObject ? 1.0 : 0.0)
            : -1.0;
    case TableColumn::CpuTime:
        return static_cast<double>(processRecord.rawCpuTime100ns);
    case TableColumn::CycleTime:
        return processRecord.cycleTimeKnown ? static_cast<double>(processRecord.cycleTime) : -1.0;
    case TableColumn::WorkingSet:
        return static_cast<double>(processRecord.rawWorkingSetBytes);
    case TableColumn::PeakWorkingSet:
        return static_cast<double>(processRecord.peakWorkingSetBytes);
    case TableColumn::WorkingSetDelta:
        return static_cast<double>(processRecord.workingSetDeltaBytes);
    case TableColumn::ActivePrivateWorkingSet:
        return static_cast<double>(processRecord.activePrivateWorkingSetBytes);
    case TableColumn::PrivateWorkingSet:
        return static_cast<double>(processRecord.privateWorkingSetBytes);
    case TableColumn::SharedWorkingSet:
        return static_cast<double>(processRecord.sharedWorkingSetBytes);
    case TableColumn::CommitSize:
        return static_cast<double>(processRecord.commitSizeBytes);
    case TableColumn::PagedPool:
        return static_cast<double>(processRecord.pagedPoolBytes);
    case TableColumn::NonPagedPool:
        return static_cast<double>(processRecord.nonPagedPoolBytes);
    case TableColumn::PageFaults:
        return static_cast<double>(processRecord.pageFaultCount);
    case TableColumn::PageFaultDelta:
        return static_cast<double>(processRecord.pageFaultDeltaCount);
    case TableColumn::BasePriority:
        return static_cast<double>(processRecord.basePriority);
    case TableColumn::ThreadCount:
        return static_cast<double>(processRecord.threadCount);
    case TableColumn::UserObjects:
        return processRecord.guiResourceKnown ? static_cast<double>(processRecord.userObjectCount) : -1.0;
    case TableColumn::GdiObjects:
        return processRecord.guiResourceKnown ? static_cast<double>(processRecord.gdiObjectCount) : -1.0;
    case TableColumn::IoReads:
        return static_cast<double>(processRecord.ioReadOperationCount);
    case TableColumn::IoWrites:
        return static_cast<double>(processRecord.ioWriteOperationCount);
    case TableColumn::IoOther:
        return static_cast<double>(processRecord.ioOtherOperationCount);
    case TableColumn::IoReadBytes:
        return static_cast<double>(processRecord.ioReadTransferBytes);
    case TableColumn::IoWriteBytes:
        return static_cast<double>(processRecord.ioWriteTransferBytes);
    case TableColumn::IoOtherBytes:
        return static_cast<double>(processRecord.ioOtherTransferBytes);
    case TableColumn::UacVirtualization:
        return processFeatureStateSortValue(processRecord.uacVirtualizationState);
    case TableColumn::DataExecutionPrevention:
        return processFeatureStateSortValue(processRecord.dataExecutionPreventionState);
    case TableColumn::ControlFlowGuard:
        return processFeatureStateSortValue(processRecord.controlFlowGuardState);
    case TableColumn::HardwareStackProtection:
        return processFeatureStateSortValue(processRecord.hardwareStackProtectionState);
    case TableColumn::DpiAwareness:
        return (processRecord.dpiAwarenessLevel == ks::process::ProcessDpiAwarenessLevel::Unknown)
            ? -1.0
            : static_cast<double>(static_cast<std::uint32_t>(processRecord.dpiAwarenessLevel));
    case TableColumn::PowerThrottling:
        return processRecord.efficiencyModeSupported
            ? (processRecord.efficiencyModeEnabled ? 1.0 : 0.0)
            : -1.0;
    case TableColumn::GpuDedicatedMemory:
        return processRecord.gpuMemoryKnown
            ? static_cast<double>(processRecord.gpuDedicatedMemoryBytes)
            : -1.0;
    case TableColumn::GpuSharedMemory:
        return processRecord.gpuMemoryKnown
            ? static_cast<double>(processRecord.gpuSharedMemoryBytes)
            : -1.0;
    default:
        return {};
    }
}

bool ProcessDock::processUsageHighlightValue(
    const ks::process::ProcessRecord& processRecord,
    const TableColumn column,
    double* const valueOut)
{
    if (valueOut == nullptr)
    {
        return false;
    }

    // 只对表示资源占用、累计工作量或对象数量的列做强度染色。
    // PID、会话 ID、优先级、布尔状态等虽然可排序，但数值大小不表示“占用更高”。
    switch (column)
    {
    case TableColumn::Cpu:
    case TableColumn::Ram:
    case TableColumn::Disk:
    case TableColumn::Gpu:
    case TableColumn::Net:
    case TableColumn::HandleCount:
    case TableColumn::CpuTime:
    case TableColumn::WorkingSet:
    case TableColumn::WorkingSetDelta:
    case TableColumn::ThreadCount:
        break;
    case TableColumn::CycleTime:
        if (!processRecord.cycleTimeKnown)
        {
            return false;
        }
        break;
    case TableColumn::PeakWorkingSet:
    case TableColumn::CommitSize:
    case TableColumn::PagedPool:
    case TableColumn::NonPagedPool:
    case TableColumn::PageFaults:
    case TableColumn::PageFaultDelta:
        if (!processRecord.memoryDetailKnown)
        {
            return false;
        }
        break;
    case TableColumn::ActivePrivateWorkingSet:
    case TableColumn::PrivateWorkingSet:
    case TableColumn::SharedWorkingSet:
        if (!processRecord.privateWorkingSetKnown)
        {
            return false;
        }
        break;
    case TableColumn::UserObjects:
    case TableColumn::GdiObjects:
        if (!processRecord.guiResourceKnown)
        {
            return false;
        }
        break;
    case TableColumn::IoReads:
    case TableColumn::IoWrites:
    case TableColumn::IoOther:
    case TableColumn::IoReadBytes:
    case TableColumn::IoWriteBytes:
    case TableColumn::IoOtherBytes:
        if (!processRecord.ioDetailKnown)
        {
            return false;
        }
        break;
    case TableColumn::GpuDedicatedMemory:
    case TableColumn::GpuSharedMemory:
        if (!processRecord.gpuMemoryKnown)
        {
            return false;
        }
        break;
    default:
        return false;
    }

    bool numericValueOk = false;
    const double numericValue = processNumericSortValue(processRecord, column)
        .toDouble(&numericValueOk);
    if (!numericValueOk || !std::isfinite(numericValue))
    {
        return false;
    }

    // 增量列可以为负；染色表达变化幅度，正负方向仍由单元格文本保留。
    *valueOut = std::fabs(numericValue);
    return true;
}

std::vector<ProcessDock::ProcessTableModel::ColumnChange> ProcessDock::processTableChanges(
    const ProcessTableRow& before, const ProcessTableRow& after,
    const std::array<double, static_cast<std::size_t>(TableColumn::Count)>& previousMaximums,
    bool cpuSnapshotChanged, bool cpuSizeChanged) const
{
    using Change = ProcessTableModel::ColumnChange;
    std::vector<Change> result;
    const int last = static_cast<int>(TableColumn::Count) - 1;
    if (before.suspectedHidden != after.suspectedHidden) return {{0, last, {}}};
    if (before.rowKind == ProcessTableRowKind::DetectionOnly &&
        (before.syntheticTitle != after.syntheticTitle || before.detectionResult != after.detectionResult ||
         before.detectionMethods != after.detectionMethods || before.detectionSample != after.detectionSample))
        return {{0, last, {}}};
    if (before.rowKind != after.rowKind) return {{0, last, {}}}; // includes flags/font/row semantics
    const auto& a = before.record;
    const auto& b = after.record;
    const auto add = [&](TableColumn column, int role)
        { result.push_back({static_cast<int>(column), static_cast<int>(column), {role}}); };
    if (before.identityKey != after.identityKey) result.push_back({0, last, {Qt::UserRole}});
    const bool group = after.rowKind == ProcessTableRowKind::GroupHeader;
    if (cpuSizeChanged) add(TableColumn::CpuCore, Qt::SizeHintRole);
    if (before.depth != after.depth) add(TableColumn::Name, ProcessTreeDepthRole);
    if (before.hasChildren != after.hasChildren) add(TableColumn::Name, ProcessExpandableRole);
    if (before.expanded != after.expanded) add(TableColumn::Name, ProcessExpandedRole);
    if (!group)
    {
        if (a.processName != b.processName || a.imagePath != b.imagePath)
            add(TableColumn::Name, Qt::DecorationRole); // cached icon identity; never resolve icons here
        if (a.efficiencyModeSupported != b.efficiencyModeSupported) add(TableColumn::Name, ProcessEfficiencyModeKnownRole);
        if (a.efficiencyModeEnabled != b.efficiencyModeEnabled) add(TableColumn::Name, ProcessEfficiencyModeRole);
        if (before.friendlyGroupType != after.friendlyGroupType)
        { add(TableColumn::ProcessType, Qt::DisplayRole); add(TableColumn::ProcessType, ProcessNumericSortRole); }
        if (before.cpuCoreProcessIds != after.cpuCoreProcessIds
            || before.activitySnapshotActive != after.activitySnapshotActive)
            add(TableColumn::CpuCore, ks::ui::ProcessCpuProcessIdsRole);
        const auto hasCpuSample = [](const ProcessTableRow& row)
            { return !row.activitySnapshotActive && !row.isExited && !row.cpuCoreProcessIds.isEmpty(); };
        if (hasCpuSample(before) != hasCpuSample(after) || (hasCpuSample(after) && cpuSnapshotChanged))
            add(TableColumn::CpuCore, ks::ui::ProcessCpuUsageSnapshotRole);
    }
    const bool colorStateChanged = before.isNew != after.isNew || before.isExited != after.isExited
        || before.isKernelOnly != after.isKernelOnly || a.r0Flags != b.r0Flags;
    for (int index = 0; index <= last; ++index)
    {
        const auto column = static_cast<TableColumn>(index);
        bool displayDirty = false, numericDirty = false;
        switch (column)
        {
        case TableColumn::Name:
            displayDirty = a.processName != b.processName;
            numericDirty = false;
            break;
        case TableColumn::Pid:
            displayDirty = a.pid != b.pid;
            numericDirty = a.pid != b.pid;
            break;
        case TableColumn::Cpu:
            displayDirty = a.cpuPercent != b.cpuPercent;
            numericDirty = a.cpuPercent != b.cpuPercent;
            break;
        case TableColumn::Ram:
            displayDirty = a.ramMB != b.ramMB || a.workingSetMB != b.workingSetMB;
            numericDirty = a.workingSetMB != b.workingSetMB;
            break;
        case TableColumn::Disk:
            displayDirty = a.diskMBps != b.diskMBps;
            numericDirty = a.diskMBps != b.diskMBps;
            break;
        case TableColumn::Gpu:
            displayDirty = a.gpuPercent != b.gpuPercent;
            numericDirty = a.gpuPercent != b.gpuPercent;
            break;
        case TableColumn::Net:
            displayDirty = a.netRxKBps != b.netRxKBps || a.netTxKBps != b.netTxKBps || a.networkUsageKnown != b.networkUsageKnown;
            numericDirty = a.netKBps != b.netKBps || a.networkUsageKnown != b.networkUsageKnown;
            break;
        case TableColumn::Signature:
            displayDirty = a.signatureState != b.signatureState;
            numericDirty = false;
            break;
        case TableColumn::Path:
            displayDirty = a.imagePath != b.imagePath;
            numericDirty = false;
            break;
        case TableColumn::ParentPid:
            displayDirty = a.parentPid != b.parentPid;
            numericDirty = a.parentPid != b.parentPid;
            break;
        case TableColumn::CommandLine:
            displayDirty = a.commandLine != b.commandLine;
            numericDirty = false;
            break;
        case TableColumn::User:
            displayDirty = a.userName != b.userName;
            numericDirty = false;
            break;
        case TableColumn::StartTime:
            displayDirty = a.startTimeText != b.startTimeText;
            numericDirty = a.creationTime100ns != b.creationTime100ns;
            break;
        case TableColumn::IsAdmin:
            displayDirty = a.isAdmin != b.isAdmin;
            numericDirty = a.isAdmin != b.isAdmin;
            break;
        case TableColumn::PplLevel:
            displayDirty = a.protectionLevelKnown != b.protectionLevelKnown || a.protectionLevelText != b.protectionLevelText;
            numericDirty = a.protectionLevel != b.protectionLevel || a.protectionLevelKnown != b.protectionLevelKnown;
            break;
        case TableColumn::Protection:
            displayDirty = a.r0FieldFlags != b.r0FieldFlags || a.r0Protection != b.r0Protection;
            numericDirty = a.r0Protection != b.r0Protection;
            break;
        case TableColumn::Ppl:
            displayDirty = a.r0FieldFlags != b.r0FieldFlags || a.r0Protection != b.r0Protection;
            numericDirty = a.r0Protection != b.r0Protection;
            break;
        case TableColumn::HandleCount:
            displayDirty = a.handleCount != b.handleCount;
            numericDirty = a.handleCount != b.handleCount;
            break;
        case TableColumn::HandleTable:
            displayDirty = a.r0FieldFlags != b.r0FieldFlags || a.r0ObjectTableAddress != b.r0ObjectTableAddress;
            numericDirty = a.r0FieldFlags != b.r0FieldFlags;
            break;
        case TableColumn::SectionObject:
            displayDirty = a.r0FieldFlags != b.r0FieldFlags || a.r0SectionObjectAddress != b.r0SectionObjectAddress;
            numericDirty = a.r0FieldFlags != b.r0FieldFlags;
            break;
        case TableColumn::R0Status:
            displayDirty = a.r0Status != b.r0Status;
            numericDirty = a.r0Status != b.r0Status;
            break;
        case TableColumn::PackageName:
            displayDirty = a.packageFullName != b.packageFullName || a.packageNameKnown != b.packageNameKnown;
            numericDirty = false;
            break;
        case TableColumn::Status:
            displayDirty = a.processStateKnown != b.processStateKnown || a.processSuspended != b.processSuspended;
            numericDirty = a.processStateKnown != b.processStateKnown || a.processSuspended != b.processSuspended;
            break;
        case TableColumn::SessionId:
            displayDirty = a.sessionId != b.sessionId;
            numericDirty = a.sessionId != b.sessionId;
            break;
        case TableColumn::JobObject:
            displayDirty = a.inJobObject != b.inJobObject || a.jobObjectKnown != b.jobObjectKnown;
            numericDirty = a.inJobObject != b.inJobObject || a.jobObjectKnown != b.jobObjectKnown;
            break;
        case TableColumn::CpuTime:
            displayDirty = a.rawCpuTime100ns != b.rawCpuTime100ns;
            numericDirty = a.rawCpuTime100ns != b.rawCpuTime100ns;
            break;
        case TableColumn::CycleTime:
            displayDirty = a.cycleTime != b.cycleTime || a.cycleTimeKnown != b.cycleTimeKnown;
            numericDirty = a.cycleTime != b.cycleTime || a.cycleTimeKnown != b.cycleTimeKnown;
            break;
        case TableColumn::WorkingSet:
            displayDirty = a.rawWorkingSetBytes != b.rawWorkingSetBytes;
            numericDirty = a.rawWorkingSetBytes != b.rawWorkingSetBytes;
            break;
        case TableColumn::PeakWorkingSet:
            displayDirty = a.memoryDetailKnown != b.memoryDetailKnown || a.peakWorkingSetBytes != b.peakWorkingSetBytes;
            numericDirty = a.peakWorkingSetBytes != b.peakWorkingSetBytes;
            break;
        case TableColumn::WorkingSetDelta:
            displayDirty = a.workingSetDeltaBytes != b.workingSetDeltaBytes;
            numericDirty = a.workingSetDeltaBytes != b.workingSetDeltaBytes;
            break;
        case TableColumn::ActivePrivateWorkingSet:
            displayDirty = a.activePrivateWorkingSetBytes != b.activePrivateWorkingSetBytes || a.privateWorkingSetKnown != b.privateWorkingSetKnown;
            numericDirty = a.activePrivateWorkingSetBytes != b.activePrivateWorkingSetBytes;
            break;
        case TableColumn::PrivateWorkingSet:
            displayDirty = a.privateWorkingSetBytes != b.privateWorkingSetBytes || a.privateWorkingSetKnown != b.privateWorkingSetKnown;
            numericDirty = a.privateWorkingSetBytes != b.privateWorkingSetBytes;
            break;
        case TableColumn::SharedWorkingSet:
            displayDirty = a.privateWorkingSetKnown != b.privateWorkingSetKnown || a.sharedWorkingSetBytes != b.sharedWorkingSetBytes;
            numericDirty = a.sharedWorkingSetBytes != b.sharedWorkingSetBytes;
            break;
        case TableColumn::CommitSize:
            displayDirty = a.commitSizeBytes != b.commitSizeBytes || a.memoryDetailKnown != b.memoryDetailKnown;
            numericDirty = a.commitSizeBytes != b.commitSizeBytes;
            break;
        case TableColumn::PagedPool:
            displayDirty = a.memoryDetailKnown != b.memoryDetailKnown || a.pagedPoolBytes != b.pagedPoolBytes;
            numericDirty = a.pagedPoolBytes != b.pagedPoolBytes;
            break;
        case TableColumn::NonPagedPool:
            displayDirty = a.memoryDetailKnown != b.memoryDetailKnown || a.nonPagedPoolBytes != b.nonPagedPoolBytes;
            numericDirty = a.nonPagedPoolBytes != b.nonPagedPoolBytes;
            break;
        case TableColumn::PageFaults:
            displayDirty = a.memoryDetailKnown != b.memoryDetailKnown || a.pageFaultCount != b.pageFaultCount;
            numericDirty = a.pageFaultCount != b.pageFaultCount;
            break;
        case TableColumn::PageFaultDelta:
            displayDirty = a.memoryDetailKnown != b.memoryDetailKnown || a.pageFaultDeltaCount != b.pageFaultDeltaCount;
            numericDirty = a.pageFaultDeltaCount != b.pageFaultDeltaCount;
            break;
        case TableColumn::BasePriority:
            displayDirty = a.basePriority != b.basePriority;
            numericDirty = a.basePriority != b.basePriority;
            break;
        case TableColumn::ThreadCount:
            displayDirty = a.threadCount != b.threadCount;
            numericDirty = a.threadCount != b.threadCount;
            break;
        case TableColumn::UserObjects:
            displayDirty = a.guiResourceKnown != b.guiResourceKnown || a.userObjectCount != b.userObjectCount;
            numericDirty = a.guiResourceKnown != b.guiResourceKnown || a.userObjectCount != b.userObjectCount;
            break;
        case TableColumn::GdiObjects:
            displayDirty = a.gdiObjectCount != b.gdiObjectCount || a.guiResourceKnown != b.guiResourceKnown;
            numericDirty = a.gdiObjectCount != b.gdiObjectCount || a.guiResourceKnown != b.guiResourceKnown;
            break;
        case TableColumn::IoReads:
            displayDirty = a.ioDetailKnown != b.ioDetailKnown || a.ioReadOperationCount != b.ioReadOperationCount;
            numericDirty = a.ioReadOperationCount != b.ioReadOperationCount;
            break;
        case TableColumn::IoWrites:
            displayDirty = a.ioDetailKnown != b.ioDetailKnown || a.ioWriteOperationCount != b.ioWriteOperationCount;
            numericDirty = a.ioWriteOperationCount != b.ioWriteOperationCount;
            break;
        case TableColumn::IoOther:
            displayDirty = a.ioDetailKnown != b.ioDetailKnown || a.ioOtherOperationCount != b.ioOtherOperationCount;
            numericDirty = a.ioOtherOperationCount != b.ioOtherOperationCount;
            break;
        case TableColumn::IoReadBytes:
            displayDirty = a.ioDetailKnown != b.ioDetailKnown || a.ioReadTransferBytes != b.ioReadTransferBytes;
            numericDirty = a.ioReadTransferBytes != b.ioReadTransferBytes;
            break;
        case TableColumn::IoWriteBytes:
            displayDirty = a.ioDetailKnown != b.ioDetailKnown || a.ioWriteTransferBytes != b.ioWriteTransferBytes;
            numericDirty = a.ioWriteTransferBytes != b.ioWriteTransferBytes;
            break;
        case TableColumn::IoOtherBytes:
            displayDirty = a.ioDetailKnown != b.ioDetailKnown || a.ioOtherTransferBytes != b.ioOtherTransferBytes;
            numericDirty = a.ioOtherTransferBytes != b.ioOtherTransferBytes;
            break;
        case TableColumn::OsContext:
            displayDirty = a.osContextText != b.osContextText;
            numericDirty = false;
            break;
        case TableColumn::Platform:
            displayDirty = a.architectureText != b.architectureText;
            numericDirty = false;
            break;
        case TableColumn::UacVirtualization:
            displayDirty = a.uacVirtualizationState != b.uacVirtualizationState;
            numericDirty = a.uacVirtualizationState != b.uacVirtualizationState;
            break;
        case TableColumn::Description:
            displayDirty = a.fileDescription != b.fileDescription;
            numericDirty = false;
            break;
        case TableColumn::DataExecutionPrevention:
            displayDirty = a.dataExecutionPreventionState != b.dataExecutionPreventionState;
            numericDirty = a.dataExecutionPreventionState != b.dataExecutionPreventionState;
            break;
        case TableColumn::ControlFlowGuard:
            displayDirty = a.controlFlowGuardState != b.controlFlowGuardState;
            numericDirty = a.controlFlowGuardState != b.controlFlowGuardState;
            break;
        case TableColumn::HardwareStackProtection:
            displayDirty = a.hardwareStackProtectionState != b.hardwareStackProtectionState;
            numericDirty = a.hardwareStackProtectionState != b.hardwareStackProtectionState;
            break;
        case TableColumn::DpiAwareness:
            displayDirty = a.dpiAwarenessLevel != b.dpiAwarenessLevel;
            numericDirty = a.dpiAwarenessLevel != b.dpiAwarenessLevel;
            break;
        case TableColumn::EnterpriseContext:
            displayDirty = a.enterpriseContextText != b.enterpriseContextText;
            numericDirty = false;
            break;
        case TableColumn::PowerThrottling:
            displayDirty = a.efficiencyModeEnabled != b.efficiencyModeEnabled || a.efficiencyModeSupported != b.efficiencyModeSupported;
            numericDirty = a.efficiencyModeEnabled != b.efficiencyModeEnabled || a.efficiencyModeSupported != b.efficiencyModeSupported;
            break;
        case TableColumn::GpuEngine:
            displayDirty = a.gpuEngineText != b.gpuEngineText;
            numericDirty = false;
            break;
        case TableColumn::GpuDedicatedMemory:
            displayDirty = a.gpuDedicatedMemoryBytes != b.gpuDedicatedMemoryBytes || a.gpuMemoryKnown != b.gpuMemoryKnown;
            numericDirty = a.gpuDedicatedMemoryBytes != b.gpuDedicatedMemoryBytes || a.gpuMemoryKnown != b.gpuMemoryKnown;
            break;
        case TableColumn::GpuSharedMemory:
            displayDirty = a.gpuMemoryKnown != b.gpuMemoryKnown || a.gpuSharedMemoryBytes != b.gpuSharedMemoryBytes;
            numericDirty = a.gpuMemoryKnown != b.gpuMemoryKnown || a.gpuSharedMemoryBytes != b.gpuSharedMemoryBytes;
            break;
        case TableColumn::ProcessType:
            displayDirty = false;
            numericDirty = false;
            break;
        case TableColumn::CpuCore:
            displayDirty = false;
            numericDirty = a.cpuCorePercent != b.cpuCorePercent;
            break;
        case TableColumn::DetectionResult:
            if (before.detectionResult != after.detectionResult) add(column, Qt::DisplayRole);
            if (before.detectionSample != after.detectionSample || before.detectionResult != after.detectionResult) add(column, Qt::ToolTipRole);
            if (before.detectionDifference != after.detectionDifference) add(column, Qt::ForegroundRole);
            continue;
        case TableColumn::DetectionMethods:
            if (before.detectionMethods != after.detectionMethods) add(column, Qt::DisplayRole);
            if (before.detectionSample != after.detectionSample) add(column, Qt::ToolTipRole);
            if (before.detectionDifference != after.detectionDifference) add(column, Qt::ForegroundRole);
            continue;
        case TableColumn::InjectionSurface:
            displayDirty = a.injectionDynamicRegions != b.injectionDynamicRegions || a.injectionSurfaceState != b.injectionSurfaceState || a.injectionWritableExecRegions != b.injectionWritableExecRegions;
            numericDirty = a.injectionDynamicRegions != b.injectionDynamicRegions || a.injectionSurfaceState != b.injectionSurfaceState;
            break;
        default: break;
        }
        if (column == TableColumn::Name && (group || after.rowKind == ProcessTableRowKind::ApplicationAggregate))
        {
            if (before.syntheticTitle != after.syntheticTitle) add(column, Qt::DisplayRole);
        }
        else if (!group && displayDirty
            && formatColumnText(a, column, before.depth) != formatColumnText(b, column, after.depth))
            add(column, Qt::DisplayRole);
        if (!group && numericDirty
            && processNumericSortValue(a, column) != processNumericSortValue(b, column))
            add(column, ProcessNumericSortRole);
        // Color dependencies include the per-snapshot normalization maximum,
        // not just the row's raw value. The same brush function serves painting.
        if (!group && (displayDirty || numericDirty || colorStateChanged
            || previousMaximums[static_cast<std::size_t>(index)] != m_processUsageHighlightMaximums[static_cast<std::size_t>(index)]
            || (column == TableColumn::Signature && (a.signatureTrusted != b.signatureTrusted || a.signatureState != b.signatureState))))
            for (int role : {Qt::BackgroundRole, Qt::ForegroundRole})
                if (processTableBrush(before, column, role, previousMaximums)
                    != processTableBrush(after, column, role, m_processUsageHighlightMaximums)) add(column, role);
    }
    // Only these table tooltips depend on row values; the others are constant.
    if (!group)
    {
        const auto tooltip = [&](TableColumn column, bool dirty)
        {
            if (dirty && const_cast<ProcessDock*>(this)->processTableData(before, static_cast<int>(column), Qt::ToolTipRole)
                != const_cast<ProcessDock*>(this)->processTableData(after, static_cast<int>(column), Qt::ToolTipRole))
                add(column, Qt::ToolTipRole);
        };
        tooltip(TableColumn::Name, a.processName != b.processName || a.r0Flags != b.r0Flags
            || a.efficiencyModeEnabled != b.efficiencyModeEnabled || before.isKernelOnly != after.isKernelOnly
            || before.activitySnapshotActive != after.activitySnapshotActive);
        tooltip(TableColumn::CpuCore, a.cpuPercent != b.cpuPercent || a.cpuCorePercent != b.cpuCorePercent
            || before.activitySnapshotActive != after.activitySnapshotActive);
        tooltip(TableColumn::Protection, a.r0ProtectionSource != b.r0ProtectionSource);
        tooltip(TableColumn::Ppl, a.r0ProtectionSource != b.r0ProtectionSource);
        tooltip(TableColumn::HandleTable, a.r0ObjectTableSource != b.r0ObjectTableSource);
        tooltip(TableColumn::SectionObject, a.r0SectionObjectSource != b.r0SectionObjectSource);
    }
    return result;
}

QVariant ProcessDock::processTableData(const ProcessTableRow& tableRow, const int column, const int role)
{
    // 参数和记录检查：模型可能在 reset 期间请求旧索引数据，空记录直接返回空值。
    if (column < 0 || column >= static_cast<int>(TableColumn::Count))
    {
        return {};
    }

    const ks::process::ProcessRecord& processRecord = tableRow.record;
    const TableColumn tableColumn = static_cast<TableColumn>(column);
    if (role == Qt::ForegroundRole && tableRow.suspectedHidden) return KswordTheme::ErrorColor();
    if (tableColumn == TableColumn::DetectionResult || tableColumn == TableColumn::DetectionMethods)
    {
        if (role == Qt::ForegroundRole && tableRow.detectionDifference) return KswordTheme::WarningColor();
        if (role == Qt::ToolTipRole && tableColumn == TableColumn::DetectionResult && !tableRow.detectionResult.isEmpty())
            return (tableRow.detectionResult + QChar::LineFeed + tableRow.detectionSample).trimmed();
        if (role == Qt::ToolTipRole) return tableRow.detectionSample;
        if (role == Qt::DisplayRole) return tableColumn == TableColumn::DetectionResult
            ? tableRow.detectionResult : tableRow.detectionMethods;
        return {};
    }
    if (tableRow.rowKind == ProcessTableRowKind::DetectionOnly)
    {
        if (role == Qt::ToolTipRole) return tableRow.detectionSample;
        if (role == ProcessNumericSortRole && tableColumn == TableColumn::Pid) return processRecord.pid;
        if (role == ProcessNumericSortRole && tableColumn == TableColumn::StartTime)
            return QVariant::fromValue<qulonglong>(processRecord.creationTime100ns);
        if (role == Qt::DisplayRole && tableColumn == TableColumn::Name) return tableRow.syntheticTitle;
        if (role == Qt::DisplayRole && tableColumn == TableColumn::Pid) return QString::number(processRecord.pid);
        if (role == Qt::DisplayRole && tableColumn == TableColumn::StartTime) return QString::fromStdString(processRecord.startTimeText);
        if (role == Qt::ForegroundRole && tableRow.detectionDifference) return KswordTheme::WarningColor();
        return {};
    }
    if (tableColumn == TableColumn::Net && role == Qt::ToolTipRole && !processRecord.networkUsageKnown)
        return tableRow.activitySnapshotActive
            ? ks::i18n::sourceText(QStringLiteral("此快照没有有效的网络速率样本。")) : m_networkCaptureStatus;
    if (role == Qt::UserRole)
    {
        // UserRole 作用：
        // - 保留旧表格第 0 列保存 identityKey 的数据契约；
        // - 便于后续复制、右键动作或外部调试直接从模型索引读取稳定行标识；
        // - 返回该行 PID+创建时间组成的 identityKey 文本。
        return QString::fromStdString(tableRow.identityKey);
    }
    if (tableColumn == TableColumn::Name)
    {
        if (role == ProcessTreeDepthRole)
        {
            return tableRow.depth;
        }
        if (role == ProcessRowKindRole)
        {
            return static_cast<int>(tableRow.rowKind);
        }
        if (role == ProcessExpandableRole)
        {
            return tableRow.rowKind == ProcessTableRowKind::GroupHeader ||
                tableRow.rowKind == ProcessTableRowKind::ApplicationAggregate ||
                tableRow.hasChildren;
        }
        if (role == ProcessExpandedRole)
        {
            return tableRow.expanded;
        }
    }
    if (tableColumn == TableColumn::CpuCore && role == Qt::SizeHintRole)
    {
        // CPU 列的首选宽度同时容纳现有百分比和全部逻辑处理器容量槽。
        // 返回 SizeHintRole 后，全局列宽自适应器不会把方框压成不可辨认的一排省略号。
        const QFontMetrics tableFontMetrics = m_processTable != nullptr
            ? m_processTable->fontMetrics()
            : QFontMetrics(QApplication::font());
        return ks::ui::ProcessCpuCapacityCellSizeHint(
            tableFontMetrics,
            m_logicalCpuCount);
    }
    if (tableColumn == TableColumn::CpuCore &&
        (tableRow.rowKind == ProcessTableRowKind::Process ||
            tableRow.rowKind == ProcessTableRowKind::ApplicationAggregate) &&
        !tableRow.activitySnapshotActive)
    {
        if (role == ks::ui::ProcessCpuUsageSnapshotRole &&
            m_latestCpuCoreUsageSnapshot != nullptr &&
            !tableRow.isExited &&
            !tableRow.cpuCoreProcessIds.isEmpty())
        {
            // QVariant 只复制 shared_ptr 控制块；应用父行和真实进程行共享同一轮 ETW 快照。
            return QVariant::fromValue(m_latestCpuCoreUsageSnapshot);
        }
        if (role == ks::ui::ProcessCpuProcessIdsRole)
        {
            return QVariant::fromValue(tableRow.cpuCoreProcessIds);
        }
        if (role == Qt::ToolTipRole)
        {
            return processContextText(
                "process.table.cell.cpu_core_summary_tooltip",
                QStringLiteral(
                    "CPU：%1%\n单核等效：%2%\n"
                    "每个扇形对应一个真实逻辑 CPU；悬停扇形查看处理器组、编号和本轮占用。"))
                .arg(processRecord.cpuPercent, 0, 'f', 2)
                .arg(processRecord.cpuCorePercent, 0, 'f', 2);
        }
    }
    if (tableRow.rowKind == ProcessTableRowKind::GroupHeader)
    {
        // GroupHeader is a synthetic non-process row:
        // - inputs are the stored title and expansion key;
        // - processing keeps only the Name column populated;
        // - return values are display/tooltip/paint roles, never process action data.
        if (role == Qt::DisplayRole)
        {
            if (tableColumn != TableColumn::Name)
            {
                return QString();
            }
            return tableRow.syntheticTitle;
        }
        if (role == Qt::ToolTipRole && tableColumn == TableColumn::Name)
        {
            return QStringLiteral("分类标题：双击可折叠/展开；不会作为进程操作目标。");
        }
        if (role == Qt::FontRole)
        {
            QFont font;
            font.setBold(true);
            return font;
        }
        if (role == Qt::ForegroundRole)
        {
            return QBrush(KswordTheme::PrimaryBlueColor);
        }
        if (role == Qt::BackgroundRole)
        {
            const QColor backgroundColor = KswordTheme::WithAlpha(
                KswordTheme::PrimaryBlueSubtleColor(),
                KswordTheme::IsDarkModeEnabled() ? 180 : 255);
            return QBrush(backgroundColor);
        }
        if (role == ProcessNumericSortRole)
        {
            return -1.0;
        }
        return {};
    }
    if (tableColumn == TableColumn::ProcessType)
    {
        // “类型”列的取值来自行的友好分组结果，而不是 ProcessRecord 字段；
        // rebuildTable 会在任意视图模式下为真实进程行填好 friendlyGroupType。
        if (role == Qt::DisplayRole)
        {
            return friendlyGroupTypeName(tableRow.friendlyGroupType);
        }
        if (role == ProcessNumericSortRole)
        {
            return static_cast<double>(static_cast<int>(tableRow.friendlyGroupType));
        }
    }
    if (tableRow.rowKind == ProcessTableRowKind::ApplicationAggregate)
    {
        // ApplicationAggregate is a synthetic application parent row:
        // - name comes from syntheticTitle and metrics come from the aggregate record;
        // - the row is selectable and expands actions to every real process in this application;
        // - double-click still controls expand/collapse and children remain normal process rows.
        if (role == Qt::DisplayRole)
        {
            if (tableColumn == TableColumn::Name)
            {
                return tableRow.syntheticTitle;
            }
            return formatColumnText(processRecord, tableColumn, tableRow.depth);
        }
        if (role == Qt::DecorationRole && tableColumn == TableColumn::Name)
        {
            return resolveProcessIcon(processRecord);
        }
        if (role == Qt::ToolTipRole && tableColumn == TableColumn::Name)
        {
            return processContextText(
                "process.friendly.aggregate.tooltip",
                QStringLiteral("应用聚合行：汇总该应用进程树；选中或右键后，进程动作会应用到全部成员；双击可折叠/展开。"));
        }
        if (role == Qt::FontRole)
        {
            QFont font;
            font.setBold(true);
            return font;
        }
    }
    if (role == Qt::DisplayRole)
    {
        // DisplayRole 只负责文本；Name 列层级线/图标由 delegate 统一绘制，避免图标落在缩进前。
        return formatColumnText(
            processRecord,
            tableColumn,
            tableColumn == TableColumn::Name ? 0 : tableRow.depth);
    }
    if (role == Qt::DecorationRole && tableColumn == TableColumn::Name)
    {
        // Name 列固定显示目标 EXE 图标（命中缓存后开销可控）。
        return resolveProcessIcon(processRecord);
    }
    if (role == Qt::ToolTipRole &&
        (tableColumn == TableColumn::Protection || tableColumn == TableColumn::Ppl))
    {
        // 偏移来源保留在提示中，避免每一行重复占用保护状态列。
        return processContextText(
            "process.table.cell.protection_source_tooltip",
            QStringLiteral("保护字段来源：%1"))
            .arg(processFieldSourceText(processRecord.r0ProtectionSource));
    }
    if (role == Qt::ToolTipRole && tableColumn == TableColumn::HandleTable)
    {
        return processContextText(
            "process.table.cell.handle_table_source_tooltip",
            QStringLiteral("句柄表字段来源：%1"))
            .arg(processFieldSourceText(processRecord.r0ObjectTableSource));
    }
    if (role == Qt::ToolTipRole && tableColumn == TableColumn::SectionObject)
    {
        return processContextText(
            "process.table.cell.section_object_source_tooltip",
            QStringLiteral("SectionObject 字段来源：%1"))
            .arg(processFieldSourceText(processRecord.r0SectionObjectSource));
    }
    if (role == Qt::ToolTipRole && tableColumn == TableColumn::WorkingSet)
    {
        return processContextText("process.table.cell.memory_used_tooltip",
            QStringLiteral("内存使用：总工作集（含共享页）。"));
    }
    if (role == Qt::ToolTipRole && tableColumn == TableColumn::CommitSize)
    {
        return processContextText("process.table.cell.memory_committed_tooltip",
            QStringLiteral("内存申请：私有提交量。"));
    }
    if (role == Qt::ToolTipRole && tableColumn == TableColumn::Name)
    {
        if (tableRow.activitySnapshotActive)
        {
            return QStringLiteral("历史快照行：该行来自时间轴样本，不代表当前实时进程状态。");
        }
        QString tooltip = QString::fromStdString(processRecord.processName);
        if (tableRow.isKernelOnly)
        {
            tooltip = processContextText("process.table.cell.kernel_anomaly_tooltip",
                QStringLiteral("异常进程：%1\nCID：%2；对象 PID：%3\n退出证据：0x%4 / 0x%5\n证据不完整或存在矛盾，保留显示。"))
                .arg(tooltip)
                .arg(processRecord.pid).arg(processRecord.r0ObservedProcessId)
                .arg(processRecord.r0ExitEvidence, 0, 16).arg(KSWORD_ARK_PROCESS_EXIT_REQUIRED, 0, 16);
        }
        else if (processRecord.efficiencyModeEnabled)
        {
            tooltip = QStringLiteral("%1\n效率模式已启用").arg(tooltip);
        }
        if (!tableRow.detectionSample.isEmpty()) tooltip += QChar::LineFeed + tableRow.detectionSample;
        return tooltip;
    }
    if (role == ProcessEfficiencyModeKnownRole && tableColumn == TableColumn::Name)
    {
        return processRecord.efficiencyModeSupported;
    }
    if (role == ProcessEfficiencyModeRole && tableColumn == TableColumn::Name)
    {
        return processRecord.efficiencyModeEnabled;
    }
    if (role == ProcessNumericSortRole)
    {
        return processNumericSortValue(processRecord, tableColumn);
    }
    if (role != Qt::BackgroundRole && role != Qt::ForegroundRole)
    {
        return {};
    }

    return processTableBrush(tableRow, tableColumn, role, m_processUsageHighlightMaximums);
}

QVariant ProcessDock::processTableBrush(const ProcessTableRow& tableRow, TableColumn tableColumn, int role,
    const std::array<double, static_cast<std::size_t>(TableColumn::Count)>& maximums) const
{
    const auto& processRecord = tableRow.record;
    const QColor adminYesColor = KswordTheme::SuccessColor();
    const QColor adminNoColor = KswordTheme::ErrorColor();

    // 普通退出过渡保留既有灰色动画；所有保留的内核异常候选统一标红；
    // 仅内核可见进程红色高亮；普通新增进程绿色高亮。
    if (tableRow.isExited)
    {
        return role == Qt::BackgroundRole
            ? QVariant(QBrush(KswordTheme::ExitedRowBackgroundColor()))
            : QVariant(QBrush(KswordTheme::ExitedRowForegroundColor()));
    }
    if (tableRow.isKernelOnly)
    {
        const QColor kernelOnlyForeground = KswordTheme::ErrorColor();
        const QColor kernelOnlyBackground = KswordTheme::WithAlpha(
            KswordTheme::ErrorBackgroundColor(),
            KswordTheme::IsDarkModeEnabled() ? 140 : 255);
        return role == Qt::BackgroundRole
            ? QVariant(QBrush(kernelOnlyBackground))
            : QVariant(QBrush(kernelOnlyForeground));
    }
    if (tableRow.isNew && role == Qt::BackgroundRole)
    {
        return QBrush(KswordTheme::NewRowBackgroundColor());
    }

    double usageHighlightRatio = 0.0;
    double highlightValue = 0.0;
    const bool hasUsageHighlight = processUsageHighlightValue(processRecord, tableColumn, &highlightValue);
    const double maximum = maximums[static_cast<std::size_t>(tableColumn)];
    usageHighlightRatio = maximum > 0.0 ? std::clamp(highlightValue / maximum, 0.0, 1.0) : 0.0;

    if (role == Qt::ForegroundRole)
    {
        // 管理员列：按要求使用“绿色/红色方块”直观显示状态。
        if (tableColumn == TableColumn::IsAdmin)
        {
            return QBrush(processRecord.isAdmin ? adminYesColor : adminNoColor);
        }
        // 数字签名列：非受信任时标红，方便快速识别风险进程。
        if (tableColumn == TableColumn::Signature)
        {
            if (!processRecord.signatureTrusted && processRecord.signatureState != "Pending")
            {
                return QBrush(adminNoColor);
            }
            if (processRecord.signatureTrusted)
            {
                return QBrush(adminYesColor);
            }
        }

        if (hasUsageHighlight && usageHighlightRatio >= 0.70)
        {
            return QBrush(KswordTheme::OnAccentColor());
        }
        return {};
    }

    if (hasUsageHighlight)
    {
        return QBrush(usageRatioToHighlightColor(usageHighlightRatio));
    }
    return {};
}

ks::ui::CompleteExportPublishedTable ProcessDock::makeProcessCompleteExportTable()
{
    // The shared export capture lease keeps presentation at this exact version;
    // ordinary sampling/cache/archive work continues. Copy one value row per
    // queued capture unit, then format all requested DisplayRole cells on worker.
    struct ExportRow
    {
        ks::process::ProcessRecord record;
        ProcessTableRowKind kind;
        FriendlyProcessGroupType group;
        QString title;
        QString detectionResult, detectionMethods;
        int depth = 0;
    };
    struct Values
    {
        std::map<int, ExportRow> rows;
        ks::i18n::SourceTextSnapshot translator;
        QLocale locale;
    };
    ks::ui::CompleteExportPublishedTable result;
    if (!m_processTable || !m_processTable->model()) return result;
    auto storage = std::make_shared<Values>();
    storage->translator = ks::i18n::LanguageManager::instance().sourceTextSnapshot();
    storage->locale = QLocale::system();
    const auto retained = ks::ui::RetainCompleteExportSnapshot(std::shared_ptr<const Values>(storage));
    const auto writable = std::shared_ptr<Values>(retained, storage.get());
    storage.reset();
    result.values = retained;
    result.rows = m_processTable->model()->rowCount(m_processTable->rootIndex());
    result.columns = m_processTable->model()->columnCount(m_processTable->rootIndex());
    result.sourceIdentity = QStringLiteral("process-list/%1").arg(reinterpret_cast<quintptr>(this), 0, 16);
    result.sourceVersion = ++m_processCompleteExportVersion;
    result.prepareRow = [guard = QPointer<ProcessDock>(this), writable](int row)
    {
        if (!guard || !guard->m_processTable || !guard->m_processTable->model())
            throw std::runtime_error("process export source closed");
        const auto viewIndex = guard->m_processTable->model()->index(row, 0, guard->m_processTable->rootIndex());
        const auto* source = guard->processTableRowForViewIndex(viewIndex);
        if (!source) throw std::runtime_error("process export source version changed");
        writable->rows.emplace(row, ExportRow{ source->record, source->rowKind,
            source->friendlyGroupType, source->syntheticTitle, source->detectionResult, source->detectionMethods, source->depth });
    };
    result.cell = [](const void* value, int row, int column) -> QString
    {
        const auto& values = *static_cast<const Values*>(value);
        const auto& source = values.rows.at(row);
        const auto tableColumn = static_cast<TableColumn>(column);
        ScopedProcessExportText frozen(values.translator, values.locale);
        QString display;
        if (tableColumn == TableColumn::DetectionResult) display = source.detectionResult;
        else if (tableColumn == TableColumn::DetectionMethods) display = source.detectionMethods;
        else if (source.kind == ProcessTableRowKind::DetectionOnly)
        {
            if (tableColumn == TableColumn::Name) display = source.title;
            else if (tableColumn == TableColumn::Pid) display = QString::number(source.record.pid);
            else if (tableColumn == TableColumn::StartTime) display = QString::fromStdString(source.record.startTimeText);
        }
        else if (source.kind == ProcessTableRowKind::GroupHeader)
            display = tableColumn == TableColumn::Name ? source.title : QString();
        else if (tableColumn == TableColumn::ProcessType)
            display = friendlyGroupTypeName(source.group);
        else if (source.kind == ProcessTableRowKind::ApplicationAggregate && tableColumn == TableColumn::Name)
            display = source.title;
        else
            display = formatColumnText(source.record, tableColumn,
                source.kind == ProcessTableRowKind::Process && tableColumn == TableColumn::Name ? 0 : source.depth);
        // FlatTableModel applies normal sourceText after the original resolver.
        return values.translator.sourceText(display);
    };
    return result;
}

const ProcessDock::ProcessTableRow* ProcessDock::processTableRowForViewIndex(const QModelIndex& viewIndex) const
{
    // 输入：QTableView/代理模型索引；处理：映射回 FlatTableModel 源行；返回：行指针或 nullptr。
    if (!viewIndex.isValid() || m_processSortProxy == nullptr || m_processTableModel == nullptr)
    {
        return nullptr;
    }

    const QModelIndex sourceIndex = m_processSortProxy->mapToSource(viewIndex);
    if (!sourceIndex.isValid())
    {
        return nullptr;
    }
    return m_processTableModel->rowAt(sourceIndex.row());
}

std::string ProcessDock::processTableSelectionKey(const ProcessTableRow& tableRow)
{
    if (tableRow.rowKind == ProcessTableRowKind::Process)
    {
        return tableRow.identityKey;
    }
    // 聚合父行不是单个 PID，但仍是可选的批量目标；不能用易变的度量或标题作身份。
    if (tableRow.rowKind == ProcessTableRowKind::ApplicationAggregate && !tableRow.expansionKey.isEmpty())
    {
        return std::string("aggregate:") + tableRow.expansionKey.toUtf8().toStdString();
    }
    return {};
}

QModelIndex ProcessDock::processTableViewIndexForIdentityKey(const std::string& identityKey, const int column) const
{
    // 输入：稳定选择键（真实进程或应用聚合）和目标列；返回同一对象在当前代理中的索引。
    if (identityKey.empty() || m_processSortProxy == nullptr || m_processTableModel == nullptr)
    {
        return QModelIndex();
    }

    const int safeColumn = std::clamp(column, 0, static_cast<int>(TableColumn::Count) - 1);
    const std::vector<ProcessTableRow>& rows = m_processTableModel->rows();
    for (int rowIndex = 0; rowIndex < static_cast<int>(rows.size()); ++rowIndex)
    {
        if (processTableSelectionKey(rows[static_cast<std::size_t>(rowIndex)]) != identityKey)
        {
            continue;
        }

        const QModelIndex sourceIndex = m_processTableModel->index(rowIndex, safeColumn);
        return m_processSortProxy->mapFromSource(sourceIndex);
    }
    return QModelIndex();
}

std::vector<QModelIndex> ProcessDock::selectedProcessTableRowIndexes(const bool includeCurrentFallback) const
{
    // 输入：是否允许 currentIndex 兜底；处理：按行去重选中项；返回：每行第 0 列视图索引集合。
    std::vector<QModelIndex> rowIndexes;
    if (m_processTable == nullptr)
    {
        return rowIndexes;
    }

    std::set<int> visitedRows;
    if (QItemSelectionModel* selectionModel = m_processTable->selectionModel())
    {
        const QModelIndexList selectedRows = selectionModel->selectedRows(0);
        rowIndexes.reserve(static_cast<std::size_t>(selectedRows.size()));
        for (const QModelIndex& selectedIndex : selectedRows)
        {
            if (!selectedIndex.isValid() || !visitedRows.insert(selectedIndex.row()).second)
            {
                continue;
            }
            rowIndexes.push_back(selectedIndex);
        }

        const QModelIndex currentIndex = selectionModel->currentIndex();
        if (includeCurrentFallback && rowIndexes.empty() && currentIndex.isValid())
        {
            const QModelIndex rowIndex = currentIndex.sibling(currentIndex.row(), 0);
            if (rowIndex.isValid() && visitedRows.insert(rowIndex.row()).second)
            {
                rowIndexes.push_back(rowIndex);
            }
        }
    }
    return rowIndexes;
}

ProcessDock::ProcessActionTarget ProcessDock::processActionTargetFromTableRow(const ProcessTableRow& tableRow) const
{
    // 输入：模型行；处理：优先从实时缓存取完整记录，缓存缺失时用模型行 record 兜底；返回：动作目标副本。
    ProcessActionTarget actionTarget{};
    if (tableRow.rowKind != ProcessTableRowKind::Process)
    {
        return actionTarget;
    }
    actionTarget.identityKey = tableRow.identityKey;
    actionTarget.isKernelOnly = tableRow.isKernelOnly;
    if (actionTarget.identityKey.empty())
    {
        return actionTarget;
    }

    const auto cacheIt = m_cacheByIdentity.find(actionTarget.identityKey);
    if (cacheIt != m_cacheByIdentity.end())
    {
        actionTarget.record = cacheIt->second.record;
        actionTarget.isKernelOnly = cacheIt->second.isKernelOnlyInLatestRound;
        return actionTarget;
    }
    actionTarget.record = tableRow.record;
    return actionTarget;
}

void ProcessDock::appendProcessActionTargetsFromTableRow(
    const ProcessTableRow& tableRow,
    std::vector<ProcessActionTarget>& actionTargets,
    std::unordered_set<std::string>& visitedIdentitySet) const
{
    // 真实进程行追加一个目标；应用聚合行展开全部成员，保持和 Ctrl 多选完全相同的动作语义。
    const auto appendIdentityTarget = [this, &tableRow, &actionTargets, &visitedIdentitySet](const std::string& identityKey)
    {
        if (identityKey.empty() || !visitedIdentitySet.insert(identityKey).second)
        {
            return;
        }

        ProcessActionTarget actionTarget{};
        actionTarget.identityKey = identityKey;
        const auto cacheIt = m_cacheByIdentity.find(identityKey);
        if (cacheIt != m_cacheByIdentity.end())
        {
            actionTarget.record = cacheIt->second.record;
            actionTarget.isKernelOnly = cacheIt->second.isKernelOnlyInLatestRound;
        }
        else if (tableRow.rowKind == ProcessTableRowKind::Process && identityKey == tableRow.identityKey)
        {
            actionTarget.record = tableRow.record;
            actionTarget.isKernelOnly = tableRow.isKernelOnly;
        }
        else
        {
            visitedIdentitySet.erase(identityKey);
            return;
        }
        actionTargets.push_back(std::move(actionTarget));
    };

    if (tableRow.rowKind == ProcessTableRowKind::Process)
    {
        appendIdentityTarget(tableRow.identityKey);
        return;
    }
    if (tableRow.rowKind == ProcessTableRowKind::ApplicationAggregate)
    {
        for (const std::string& identityKey : tableRow.actionIdentityKeys)
        {
            appendIdentityTarget(identityKey);
        }
    }
}

std::vector<ProcessDock::DisplayRow> ProcessDock::buildDisplayOrder() const
{
    if (isProcessActivityTableSnapshotActive())
    {
        return buildActivitySnapshotDisplayOrder();
    }

    // 搜索激活时统一返回扁平结果：
    // - 用户搜索的目标是“快速定位进程”，不需要树结构干扰；
    // - 扁平结果还能避免父节点未命中时留下孤立缩进。
    if (!currentProcessSearchText().isEmpty())
    {
        return buildListDisplayOrder();
    }

    // 判定筛选标签（需关注/无签名/隐藏）激活时同样返回扁平结果，与搜索一致。
    if (isProcessVerdictFilterActive())
    {
        return buildListDisplayOrder();
    }

    if (isFriendlyViewEnabled())
    {
        return buildFriendlyDisplayOrder();
    }

    return isTreeModeEnabled() ? buildTreeDisplayOrder() : buildListDisplayOrder();
}

std::vector<ProcessDock::DisplayRow> ProcessDock::buildActivitySnapshotDisplayOrder() const
{
    // 历史与实时走同一组投影器，只有记录和窗口归属的数据源不同。
    if (!currentProcessSearchText().isEmpty()) return buildListDisplayOrder();
    if (isFriendlyViewEnabled()) return buildFriendlyDisplayOrder();
    return isTreeModeEnabled() ? buildTreeDisplayOrder() : buildListDisplayOrder();
}

const std::unordered_map<std::string, ProcessDock::CacheEntry>& ProcessDock::displayProcessCache() const
{
    return isProcessActivityTableSnapshotActive() ? m_activityTableSnapshotRecords : m_cacheByIdentity;
}

QSet<std::uint32_t> ProcessDock::displayVisibleWindowPidSet() const
{
    if (!isProcessActivityTableSnapshotActive()) return collectVisibleWindowPidSet();
    QSet<std::uint32_t> result;
    for (const auto& entry : m_activityTableSnapshotRecords)
    {
        if (entry.second.snapshotHasVisibleWindow) result.insert(entry.second.record.pid);
    }
    return result;
}

std::uint32_t ProcessDock::displayParentPid(const ks::process::ProcessRecord& record) const
{
    if (!isProcessActivityTableSnapshotActive()) return record.parentPid;
    if (record.parentCreationTime100ns == 0U) return 0U;
    const auto parentIdentity = ks::process::BuildProcessIdentityKey(record.parentPid, record.parentCreationTime100ns);
    return m_activityTableSnapshotRecords.find(parentIdentity) != m_activityTableSnapshotRecords.end()
        ? record.parentPid : 0U;
}

std::vector<ProcessDock::DisplayRow> ProcessDock::buildListDisplayOrder() const
{
    const auto& processCache = displayProcessCache();
    std::vector<DisplayRow> displayRows;
    displayRows.reserve(processCache.size());

    for (const auto& cachePair : processCache)
    {
        const bool isKswordHidden =
            ((cachePair.second.record.r0Flags & KSWORD_ARK_PROCESS_FLAG_HIDDEN_BY_KSWORD_UI) != 0U) ||
            (!isProcessActivityTableSnapshotActive() && m_hiddenProcessPidSet.find(cachePair.second.record.pid) != m_hiddenProcessPidSet.end());
        const bool showKswordHidden =
            (m_showKswordHiddenProcessCheck != nullptr && m_showKswordHiddenProcessCheck->isChecked());
        if (isKswordHidden && !showKswordHidden && !cachePair.second.isKernelOnlyInLatestRound)
        {
            continue;
        }
        if (!processRecordMatchesSearch(cachePair.second.record))
        {
            continue;
        }
        if (!processEntryMatchesVerdictFilter(cachePair.second))
        {
            continue;
        }

        DisplayRow displayRow{};
        displayRow.record = const_cast<ks::process::ProcessRecord*>(&cachePair.second.record);
        displayRow.depth = 0;
        displayRow.isNew = cachePair.second.isNewInLatestRound;
        displayRow.isExited = cachePair.second.isExitedInLatestRound;
        displayRow.isKernelOnly = cachePair.second.isKernelOnlyInLatestRound;
        displayRows.push_back(displayRow);
    }

    std::sort(displayRows.begin(), displayRows.end(), [](const DisplayRow& leftRow, const DisplayRow& rightRow) {
        if (leftRow.record == nullptr || rightRow.record == nullptr)
        {
            return false;
        }
        return leftRow.record->pid < rightRow.record->pid;
    });
    return displayRows;
}

std::vector<ProcessDock::DisplayRow> ProcessDock::buildTreeDisplayOrder() const
{
    // 与普通列表共用筛选和状态投影，实时与历史共用下面的树排序实现。
    return buildProcessTreeDisplayOrder(buildListDisplayOrder(), isProcessActivityTableSnapshotActive());
}

std::vector<ProcessDock::DisplayRow> ProcessDock::buildProcessTreeDisplayOrder(
    std::vector<DisplayRow> rows, const bool requireParentIdentity)
{
    rows.erase(std::remove_if(rows.begin(), rows.end(), [](const DisplayRow& row) {
        return row.record == nullptr;
    }), rows.end());
    const auto rowLess = [](const DisplayRow& left, const DisplayRow& right) {
        const auto& a = *left.record;
        const auto& b = *right.record;
        const int nameOrder = QString::fromStdString(a.processName).compare(
            QString::fromStdString(b.processName), Qt::CaseInsensitive);
        if (nameOrder != 0) return nameOrder < 0;
        if (a.pid != b.pid) return a.pid < b.pid;
        return a.creationTime100ns < b.creationTime100ns;
    };
    std::sort(rows.begin(), rows.end(), rowLess);

    const std::size_t noParent = rows.size();
    std::unordered_map<std::uint32_t, std::size_t> sourceByPid;
    sourceByPid.reserve(rows.size());
    for (std::size_t index = 0; index < rows.size(); ++index)
    {
        const auto existing = sourceByPid.find(rows[index].record->pid);
        if (existing == sourceByPid.end() ||
            (rows[existing->second].isExited && !rows[index].isExited) ||
            rows[existing->second].record->creationTime100ns < rows[index].record->creationTime100ns)
        {
            sourceByPid[rows[index].record->pid] = index;
        }
    }

    std::vector<std::size_t> parents(rows.size(), noParent);
    for (std::size_t index = 0; index < rows.size(); ++index)
    {
        const auto& record = *rows[index].record;
        const auto parent = sourceByPid.find(record.parentPid);
        if (record.parentPid == 0U || record.parentPid == record.pid || parent == sourceByPid.end()) continue;
        const auto& parentRecord = *rows[parent->second].record;
        if (requireParentIdentity &&
            (record.parentCreationTime100ns == 0U ||
                parentRecord.creationTime100ns != record.parentCreationTime100ns ||
                record.creationTime100ns == 0U ||
                parentRecord.creationTime100ns > record.creationTime100ns)) continue;
        parents[index] = parent->second;
    }

    // 每个节点只走一次父链；断开环的一条边，保留全部进程且避免递归栈溢出。
    std::vector<unsigned char> state(rows.size(), 0);
    for (std::size_t index = 0; index < rows.size(); ++index)
    {
        std::size_t current = index;
        while (current != noParent && state[current] == 0)
        {
            state[current] = 1;
            const auto parent = parents[current];
            if (parent != noParent && state[parent] == 1)
            {
                parents[current] = noParent;
                break;
            }
            current = parent;
        }
        current = index;
        while (current != noParent && state[current] == 1)
        {
            state[current] = 2;
            current = parents[current];
        }
    }

    std::vector<std::vector<std::size_t>> children(rows.size());
    std::vector<std::size_t> roots;
    for (std::size_t index = 0; index < rows.size(); ++index)
    {
        if (parents[index] == noParent) roots.push_back(index);
        else children[parents[index]].push_back(index);
    }
    std::vector<std::pair<std::size_t, int>> pending;
    for (auto it = roots.rbegin(); it != roots.rend(); ++it) pending.emplace_back(*it, 0);
    std::vector<DisplayRow> result;
    result.reserve(rows.size());
    while (!pending.empty())
    {
        const auto [index, depth] = pending.back();
        pending.pop_back();
        auto row = std::move(rows[index]);
        row.depth = depth;
        row.hasChildren = !children[index].empty();
        result.push_back(std::move(row));
        for (auto it = children[index].rbegin(); it != children[index].rend(); ++it)
        {
            pending.emplace_back(*it, depth + 1);
        }
    }
    return result;
}

std::unordered_map<std::uint32_t, ProcessDock::FriendlyProcessGroupType>
ProcessDock::buildFriendlyGroupTypeByPid() const
{
    const auto& processCache = displayProcessCache();
    // 输入：当前进程缓存。
    // 处理：复用友好视图的三分类规则（可见窗口归属 -> 应用；Windows 目录下 -> 系统；其余 -> 后台）。
    // 返回：PID 到分组类型的映射，供“类型”列在任意视图模式下取值。
    std::unordered_map<std::uint32_t, FriendlyProcessGroupType> groupTypeByPid;
    groupTypeByPid.reserve(processCache.size() * 2U + 1U);

    std::unordered_map<std::uint32_t, std::uint32_t> parentPidByPid;
    parentPidByPid.reserve(processCache.size() * 2U + 1U);
    for (const auto& cachePair : processCache)
    {
        parentPidByPid[cachePair.second.record.pid] = displayParentPid(cachePair.second.record);
    }

    const QSet<std::uint32_t> visibleWindowPidSet = displayVisibleWindowPidSet();
    wchar_t windowsDirectoryBuffer[MAX_PATH]{};
    QString windowsDirectoryPath;
    const UINT windowsDirectoryLength = ::GetWindowsDirectoryW(windowsDirectoryBuffer, MAX_PATH);
    if (windowsDirectoryLength > 0U)
    {
        windowsDirectoryPath = QDir::fromNativeSeparators(
            QString::fromWCharArray(windowsDirectoryBuffer, static_cast<int>(windowsDirectoryLength))).toLower();
    }

    for (const auto& cachePair : processCache)
    {
        const ks::process::ProcessRecord& processRecord = cachePair.second.record;
        if (findFriendlyApplicationRootPid(processRecord.pid, parentPidByPid, visibleWindowPidSet) != 0U)
        {
            groupTypeByPid[processRecord.pid] = FriendlyProcessGroupType::Application;
            continue;
        }
        groupTypeByPid[processRecord.pid] =
            isFriendlyWindowsSystemProcess(processRecord, windowsDirectoryPath)
            ? FriendlyProcessGroupType::WindowsSystem
            : FriendlyProcessGroupType::Background;
    }

    return groupTypeByPid;
}

std::vector<ProcessDock::DisplayRow> ProcessDock::buildFriendlyDisplayOrder() const
{
    const auto& processCache = displayProcessCache();
    // Inputs: the displayed live/historical cache, hidden-item switch, and matching window owners.
    // Processing: classify rows into Application/Background/System, then emit a source-order
    // table that visually behaves like a tree while staying on QTableView + FlatTableModel.
    // Return: display rows containing group headers, application aggregates, and real processes.
    struct FriendlyNode
    {
        const std::string* identityKey = nullptr;
        const CacheEntry* cacheEntry = nullptr;
        std::uint32_t applicationRootPid = 0;
    };

    std::vector<FriendlyNode> nodes;
    nodes.reserve(processCache.size());
    std::unordered_map<std::uint32_t, std::uint32_t> parentPidByPid;
    parentPidByPid.reserve(processCache.size());

    for (const auto& cachePair : processCache)
    {
        const ks::process::ProcessRecord& processRecord = cachePair.second.record;
        const bool isKswordHidden =
            ((processRecord.r0Flags & KSWORD_ARK_PROCESS_FLAG_HIDDEN_BY_KSWORD_UI) != 0U) ||
            (!isProcessActivityTableSnapshotActive() && m_hiddenProcessPidSet.find(processRecord.pid) != m_hiddenProcessPidSet.end());
        const bool showKswordHidden =
            (m_showKswordHiddenProcessCheck != nullptr && m_showKswordHiddenProcessCheck->isChecked());
        if (isKswordHidden && !showKswordHidden && !cachePair.second.isKernelOnlyInLatestRound)
        {
            continue;
        }

        parentPidByPid[processRecord.pid] = displayParentPid(processRecord);
        nodes.push_back(FriendlyNode{ &cachePair.first, &cachePair.second, 0U });
    }

    const QSet<std::uint32_t> visibleWindowPidSet = displayVisibleWindowPidSet();
    wchar_t windowsDirectoryBuffer[MAX_PATH]{};
    QString windowsDirectoryPath;
    const UINT windowsDirectoryLength = ::GetWindowsDirectoryW(windowsDirectoryBuffer, MAX_PATH);
    if (windowsDirectoryLength > 0U)
    {
        windowsDirectoryPath = QDir::fromNativeSeparators(
            QString::fromWCharArray(windowsDirectoryBuffer, static_cast<int>(windowsDirectoryLength))).toLower();
    }

    std::vector<const FriendlyNode*> applicationNodes;
    std::vector<const FriendlyNode*> backgroundNodes;
    std::vector<const FriendlyNode*> systemNodes;
    applicationNodes.reserve(nodes.size());
    backgroundNodes.reserve(nodes.size());
    systemNodes.reserve(nodes.size());

    for (FriendlyNode& node : nodes)
    {
        if (node.cacheEntry == nullptr)
        {
            continue;
        }

        node.applicationRootPid = findFriendlyApplicationRootPid(
            node.cacheEntry->record.pid,
            parentPidByPid,
            visibleWindowPidSet);
        if (node.applicationRootPid != 0U)
        {
            applicationNodes.push_back(&node);
            continue;
        }

        if (isFriendlyWindowsSystemProcess(node.cacheEntry->record, windowsDirectoryPath))
        {
            systemNodes.push_back(&node);
        }
        else
        {
            backgroundNodes.push_back(&node);
        }
    }

    if (!m_metricAreaWindows.isEmpty())
    {
        m_metricFriendlyRoots.clear(); m_metricFriendlyGroups.clear();
        for (const auto* node : applicationNodes) {
            m_metricFriendlyRoots[*node->identityKey] = node->applicationRootPid;
            m_metricFriendlyGroups[*node->identityKey] = FriendlyProcessGroupType::Application;
        }
        for (const auto* node : backgroundNodes) m_metricFriendlyGroups[*node->identityKey] = FriendlyProcessGroupType::Background;
        for (const auto* node : systemNodes) m_metricFriendlyGroups[*node->identityKey] = FriendlyProcessGroupType::WindowsSystem;
    }

    const int friendlySortColumn = std::clamp(
        m_friendlySortColumn,
        0,
        static_cast<int>(TableColumn::Count) - 1);
    const Qt::SortOrder friendlySortOrder = m_friendlySortOrder;
    QHash<QPair<quint32, quint64>, QString> detectionSortText;
    const auto sortField = static_cast<TableColumn>(friendlySortColumn);
    if (!isProcessActivityTableSnapshotActive() && (sortField == TableColumn::DetectionResult || sortField == TableColumn::DetectionMethods))
    {
        std::vector<ProcessTableRow> sortRows;
        sortRows.reserve(nodes.size());
        for (const auto& node : nodes)
        {
            auto& row = sortRows.emplace_back();
            row.record = node.cacheEntry->record;
            row.isExited = node.cacheEntry->isExitedInLatestRound;
            row.isKernelOnly = node.cacheEntry->isKernelOnlyInLatestRound;
        }
        mergeDetectionRows(sortRows, false);
        for (const auto& row : sortRows)
            detectionSortText.insert({row.record.pid, row.record.creationTime100ns},
                sortField == TableColumn::DetectionResult ? row.detectionResult : row.detectionMethods);
    }
    const auto compareRecordByFriendlySort =
        [this, friendlySortColumn, friendlySortOrder, &detectionSortText](
            const ks::process::ProcessRecord& leftRecord,
            const ks::process::ProcessRecord& rightRecord) -> bool
        {
            // Inputs: two process records and the active friendly-view sort column/order.
            // Processing: reuse the model's numeric sort key or displayed text with the selected direction,
            // then use name/PID/creation time as ascending tie breakers so rows do not jitter.
            // Return: true when left should be displayed before right.
            const auto compareText = [](const QString& leftText, const QString& rightText) -> int
            {
                return leftText.localeAwareCompare(rightText);
            };

            int primaryResult = 0;
            const TableColumn tableColumn = static_cast<TableColumn>(friendlySortColumn);
            bool leftNumericOk = false;
            bool rightNumericOk = false;
            const double leftNumericValue = processNumericSortValue(leftRecord, tableColumn)
                .toDouble(&leftNumericOk);
            const double rightNumericValue = processNumericSortValue(rightRecord, tableColumn)
                .toDouble(&rightNumericOk);
            if (leftNumericOk && rightNumericOk && leftNumericValue != rightNumericValue)
            {
                primaryResult = leftNumericValue < rightNumericValue ? -1 : 1;
            }
            else if (tableColumn == TableColumn::DetectionResult || tableColumn == TableColumn::DetectionMethods)
            {
                primaryResult = compareText(detectionSortText.value({leftRecord.pid, leftRecord.creationTime100ns}),
                    detectionSortText.value({rightRecord.pid, rightRecord.creationTime100ns}));
            }
            else
            {
                primaryResult = compareText(
                    formatColumnText(leftRecord, tableColumn, 0),
                    formatColumnText(rightRecord, tableColumn, 0));
            }

            if (primaryResult != 0)
            {
                return friendlySortOrder == Qt::AscendingOrder
                    ? primaryResult < 0
                    : primaryResult > 0;
            }

            const int nameTieResult = compareText(
                QString::fromStdString(leftRecord.processName),
                QString::fromStdString(rightRecord.processName));
            if (nameTieResult != 0)
            {
                return nameTieResult < 0;
            }
            if (leftRecord.pid != rightRecord.pid)
            {
                return leftRecord.pid < rightRecord.pid;
            }
            return leftRecord.creationTime100ns < rightRecord.creationTime100ns;
        };

    const auto processSorter = [&compareRecordByFriendlySort](const FriendlyNode* leftNode, const FriendlyNode* rightNode) -> bool
    {
        if (leftNode == nullptr || rightNode == nullptr ||
            leftNode->cacheEntry == nullptr || rightNode->cacheEntry == nullptr)
        {
            return leftNode < rightNode;
        }

        return compareRecordByFriendlySort(leftNode->cacheEntry->record, rightNode->cacheEntry->record);
    };

    std::sort(applicationNodes.begin(), applicationNodes.end(), processSorter);
    std::sort(backgroundNodes.begin(), backgroundNodes.end(), processSorter);
    std::sort(systemNodes.begin(), systemNodes.end(), processSorter);

    m_friendlySyntheticRecords.clear();
    m_friendlySyntheticRecords.reserve(applicationNodes.size() + 3U);

    std::vector<DisplayRow> displayRows;
    displayRows.reserve(nodes.size() + applicationNodes.size() + 3U);

    const auto appendSyntheticRecordRow =
        [this, &displayRows](
            const ks::process::ProcessRecord& syntheticRecord,
            const ProcessTableRowKind rowKind,
            const FriendlyProcessGroupType groupType,
            const QString& title,
            const QString& expansionKey,
            const std::vector<std::string>& actionIdentityKeys,
            const int depth)
        {
            // Inputs: prepared synthetic ProcessRecord and row metadata.
            // Processing: store the record in a stable member vector, then add a DisplayRow pointer.
            // Return: no value; displayRows receives one synthetic row.
            m_friendlySyntheticRecords.push_back(syntheticRecord);

            DisplayRow displayRow{};
            displayRow.record = &m_friendlySyntheticRecords.back();
            displayRow.rowKind = rowKind;
            displayRow.friendlyGroupType = groupType;
            displayRow.syntheticTitle = title;
            displayRow.expansionKey = expansionKey;
            displayRow.actionIdentityKeys = actionIdentityKeys;
            displayRow.depth = depth;
            displayRow.hasChildren = rowKind == ProcessTableRowKind::GroupHeader ||
                rowKind == ProcessTableRowKind::ApplicationAggregate;
            displayRows.push_back(std::move(displayRow));
        };

    const auto appendGroupHeader =
        [&appendSyntheticRecordRow](const FriendlyProcessGroupType groupType, const int entryCount)
        {
            ks::process::ProcessRecord syntheticRecord{};
            syntheticRecord.processName = friendlyGroupTitle(groupType, entryCount).toStdString();
            syntheticRecord.imagePath = "[FriendlyGroup]";
            appendSyntheticRecordRow(
                syntheticRecord,
                ProcessTableRowKind::GroupHeader,
                groupType,
                friendlyGroupTitle(groupType, entryCount),
                friendlyExpansionKeyForGroup(groupType),
                {},
                0);
        };

    const auto appendRealNode =
        [&displayRows](const FriendlyNode* node, const int depth, const bool hasChildren = false)
        {
            if (node == nullptr || node->cacheEntry == nullptr)
            {
                return;
            }

            DisplayRow displayRow{};
            displayRow.record = const_cast<ks::process::ProcessRecord*>(&node->cacheEntry->record);
            displayRow.rowKind = ProcessTableRowKind::Process;
            displayRow.depth = depth;
            displayRow.hasChildren = hasChildren;
            displayRow.isNew = node->cacheEntry->isNewInLatestRound;
            displayRow.isExited = node->cacheEntry->isExitedInLatestRound;
            displayRow.isKernelOnly = node->cacheEntry->isKernelOnlyInLatestRound;
            displayRows.push_back(std::move(displayRow));
        };

    appendGroupHeader(FriendlyProcessGroupType::Application, static_cast<int>(applicationNodes.size()));
    if (m_friendlyExpandedStateByKey.value(
        friendlyExpansionKeyForGroup(FriendlyProcessGroupType::Application),
        true))
    {
        std::unordered_map<std::uint32_t, std::vector<const FriendlyNode*>> applicationNodesByRootPid;
        for (const FriendlyNode* node : applicationNodes)
        {
            if (node == nullptr || node->cacheEntry == nullptr)
            {
                continue;
            }
            const std::uint32_t rootPid = node->applicationRootPid != 0U
                ? node->applicationRootPid
                : node->cacheEntry->record.pid;
            applicationNodesByRootPid[rootPid].push_back(node);
        }

        std::vector<std::pair<std::uint32_t, std::vector<const FriendlyNode*>>> applicationBuckets;
        applicationBuckets.reserve(applicationNodesByRootPid.size());
        for (auto& bucketPair : applicationNodesByRootPid)
        {
            std::sort(bucketPair.second.begin(), bucketPair.second.end(), processSorter);
            applicationBuckets.push_back(std::make_pair(bucketPair.first, std::move(bucketPair.second)));
        }

        const auto aggregateApplicationBucket =
            [](const std::vector<const FriendlyNode*>& bucketNodes, const std::uint32_t rootPid)
            {
                std::vector<const CacheEntry*> cacheEntries;
                cacheEntries.reserve(bucketNodes.size());
                for (const FriendlyNode* node : bucketNodes)
                {
                    if (node != nullptr && node->cacheEntry != nullptr)
                    {
                        cacheEntries.push_back(node->cacheEntry);
                    }
                }
                return aggregateFriendlyApplicationRecord(cacheEntries, rootPid);
            };

        std::sort(
            applicationBuckets.begin(),
            applicationBuckets.end(),
            [&aggregateApplicationBucket, &compareRecordByFriendlySort](const auto& leftBucket, const auto& rightBucket)
            {
                const ks::process::ProcessRecord leftAggregate =
                    aggregateApplicationBucket(leftBucket.second, leftBucket.first);
                const ks::process::ProcessRecord rightAggregate =
                    aggregateApplicationBucket(rightBucket.second, rightBucket.first);
                return compareRecordByFriendlySort(leftAggregate, rightAggregate);
            });

        for (const auto& bucket : applicationBuckets)
        {
            const std::uint32_t rootPid = bucket.first;
            const std::vector<const FriendlyNode*>& bucketNodes = bucket.second;
            if (bucketNodes.empty())
            {
                continue;
            }

            const ks::process::ProcessRecord aggregateRecord =
                aggregateApplicationBucket(bucketNodes, rootPid);
            std::vector<std::string> aggregateActionIdentityKeys;
            aggregateActionIdentityKeys.reserve(bucketNodes.size());
            for (const FriendlyNode* bucketNode : bucketNodes)
            {
                if (bucketNode != nullptr &&
                    bucketNode->identityKey != nullptr &&
                    !bucketNode->identityKey->empty())
                {
                    aggregateActionIdentityKeys.push_back(*bucketNode->identityKey);
                }
            }
            appendSyntheticRecordRow(
                aggregateRecord,
                ProcessTableRowKind::ApplicationAggregate,
                FriendlyProcessGroupType::Application,
                QStringLiteral("%1 (%2)").arg(QString::fromStdString(aggregateRecord.processName)).arg(bucketNodes.size()),
                friendlyExpansionKeyForApplication(rootPid),
                aggregateActionIdentityKeys,
                1);

            if (!m_friendlyExpandedStateByKey.value(friendlyExpansionKeyForApplication(rootPid), false))
            {
                continue;
            }

            std::unordered_map<std::uint32_t, std::vector<const FriendlyNode*>> childrenByParentPid;
            childrenByParentPid.reserve(bucketNodes.size());
            for (const FriendlyNode* node : bucketNodes)
            {
                if (node == nullptr || node->cacheEntry == nullptr)
                {
                    continue;
                }
                childrenByParentPid[displayParentPid(node->cacheEntry->record)].push_back(node);
            }
            for (auto& childPair : childrenByParentPid)
            {
                std::sort(childPair.second.begin(), childPair.second.end(), processSorter);
            }

            std::unordered_set<std::uint32_t> emittedPidSet;
            const std::function<void(const FriendlyNode*, int)> appendTreeNode =
                [&](const FriendlyNode* node, const int depth)
                {
                    if (node == nullptr || node->cacheEntry == nullptr)
                    {
                        return;
                    }
                    const std::uint32_t pid = node->cacheEntry->record.pid;
                    if (!emittedPidSet.insert(pid).second)
                    {
                        return;
                    }

                    appendRealNode(
                        node,
                        depth,
                        childrenByParentPid.find(pid) != childrenByParentPid.end());
                    const auto childIt = childrenByParentPid.find(pid);
                    if (childIt == childrenByParentPid.end())
                    {
                        return;
                    }
                    for (const FriendlyNode* childNode : childIt->second)
                    {
                        appendTreeNode(childNode, depth + 1);
                    }
                };

            const auto rootIt = std::find_if(
                bucketNodes.cbegin(),
                bucketNodes.cend(),
                [rootPid](const FriendlyNode* node)
                {
                    return node != nullptr &&
                        node->cacheEntry != nullptr &&
                        node->cacheEntry->record.pid == rootPid;
                });
            if (rootIt != bucketNodes.cend())
            {
                appendTreeNode(*rootIt, 2);
            }

            for (const FriendlyNode* node : bucketNodes)
            {
                if (node == nullptr || node->cacheEntry == nullptr)
                {
                    continue;
                }
                if (emittedPidSet.find(node->cacheEntry->record.pid) == emittedPidSet.end())
                {
                    appendTreeNode(node, 2);
                }
            }
        }
    }

    const auto appendFlatGroup =
        [&](const FriendlyProcessGroupType groupType, const std::vector<const FriendlyNode*>& groupNodes)
        {
            appendGroupHeader(groupType, static_cast<int>(groupNodes.size()));
            if (!m_friendlyExpandedStateByKey.value(friendlyExpansionKeyForGroup(groupType), true))
            {
                return;
            }
            for (const FriendlyNode* node : groupNodes)
            {
                appendRealNode(node, 1);
            }
        };
    appendFlatGroup(FriendlyProcessGroupType::Background, backgroundNodes);
    appendFlatGroup(FriendlyProcessGroupType::WindowsSystem, systemNodes);

    return displayRows;
}

void ProcessDock::showTableContextMenu(const QPoint& localPosition)
{
    const QModelIndex clickedIndex = m_processTable->indexAt(localPosition);
    if (!clickedIndex.isValid())
    {
        clearContextActionBinding();
        return;
    }

    const ProcessTableRow* clickedTableRow = processTableRowForViewIndex(clickedIndex);
    if (clickedTableRow == nullptr || clickedTableRow->rowKind == ProcessTableRowKind::DetectionOnly || clickedTableRow->rowKind == ProcessTableRowKind::GroupHeader)
    {
        clearContextActionBinding();
        return;
    }

    // 右键行为：
    // - 若右键点在已有多选集合内，则保持集合不变，菜单动作对所有选中行生效；
    // - 若右键点在未选中行上，则切换为该单行，保持传统右键体验。
    if (QItemSelectionModel* selectionModel = m_processTable->selectionModel())
    {
        const bool clickedRowAlreadySelected = selectionModel->isRowSelected(clickedIndex.row(), clickedIndex.parent());
        if (!clickedRowAlreadySelected)
        {
            selectionModel->clearSelection();
            selectionModel->select(clickedIndex, QItemSelectionModel::Select | QItemSelectionModel::Rows);
        }
        selectionModel->setCurrentIndex(clickedIndex, QItemSelectionModel::NoUpdate);
    }

    bindContextActionToIndex(clickedIndex);
    showBoundProcessContextMenu(m_processTable->viewport()->mapToGlobal(localPosition));
}

void ProcessDock::showBoundProcessContextMenu(const QPoint& globalPosition, const ProcessTableRow* areaRow, const int areaColumn, const QString& areaCellText)
{

    const std::vector<ProcessActionTarget> contextActionTargets = selectedActionTargets();
    const bool hasBatchSelection = contextActionTargets.size() > 1;
    const ks::process::ProcessRecord* contextProcessRecord =
        contextActionTargets.empty() ? nullptr : &contextActionTargets.front().record;
    DWORD contextIntegrityRid = 0;
    std::string contextIntegrityDetailText;
    const bool contextIntegrityKnown = contextProcessRecord != nullptr &&
        queryProcessIntegrityRid(
            contextProcessRecord->pid,
            &contextIntegrityRid,
            &contextIntegrityDetailText);

    QMenu contextMenu(this);
    // 右键菜单显式样式：避免浅色模式在透明父控件下出现黑底黑字。
    contextMenu.setStyleSheet(buildThreadContextMenuStyle());
    // 打开菜单项悬停说明：禁用项（如“加入 R0 进程保护…”）靠 tooltip 写明不能用的原因。
    contextMenu.setToolTipsVisible(true);

    // R0 动作继续使用对应业务图标；动作文字和分组已经明确标注 R0 来源。
    const auto buildR0ActionIcon = [this](const char* iconPath) -> QIcon
    {
        return blueTintedIcon(iconPath);
    };

    QAction* copyCellAction = contextMenu.addAction(
        blueTintedIcon(":/Icon/process_copy_cell.svg"),
        processContextText("process.menu.copy_cell", QStringLiteral("复制单元格")));
    // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
    ks::ui::SetTableContextActionRole(copyCellAction, ks::ui::TableContextActionRole::CopyCell);
    QAction* copyRowAction = contextMenu.addAction(
        blueTintedIcon(":/Icon/process_copy_row.svg"),
        processContextText("process.menu.copy_row", QStringLiteral("复制行")));
    // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
    ks::ui::SetTableContextActionRole(copyRowAction, ks::ui::TableContextActionRole::CopyRows);
    contextMenu.addSeparator();
    if (hasBatchSelection)
    {
        QAction* batchHintAction = contextMenu.addAction(
            blueTintedIcon(":/Icon/process_list.svg"),
            processContextText(
                "process.menu.batch_hint",
                QStringLiteral("已选择 %1 个进程，支持批量动作")).arg(contextActionTargets.size()));
        batchHintAction->setEnabled(false);
        contextMenu.addSeparator();
    }

    if (!hasBatchSelection && contextProcessRecord != nullptr && contextProcessRecord->creationTime100ns != 0)
    {
        ks::ui::x64dbg_navigation::AddAction(&contextMenu, this,
            {contextProcessRecord->pid, contextProcessRecord->creationTime100ns, 0,
                ks::ui::x64dbg_navigation::View::Disassembly});
        contextMenu.addSeparator();
    }

    // 结束动作区：
    // - 取消“结束进程”二级菜单，改为一级动作；
    // - 进程树目标只从当前 R3 快照的父 PID 关系推导，R0 不参与识别；
    // - 结束进程及进程树都复用同一条 R3→R0 组合链。
    QAction* terminateProcessAction = contextMenu.addAction(
        blueTintedIcon(":/Icon/process_terminate.svg"),
        processContextText("process.menu.r3_terminate", QStringLiteral("R3 结束进程")));
    terminateProcessAction->setToolTip(processContextText(
        "process.menu.r3_terminate.tooltip",
        QStringLiteral("只走用户态的十四种结束方法（两轮），不调用驱动。全部失败也不会自动退到 R0——要用驱动请选下面那两项。")));
    QAction* terminateAndDeleteImageAction = contextMenu.addAction(
        blueTintedIcon(":/Icon/process_terminate.svg"),
        processContextText(
            "process.menu.terminate_delete_image",
            QStringLiteral("结束进程并删除映像文件")));
    const bool canDeleteSingleImage = contextActionTargets.size() == 1U &&
        contextActionTargets.front().record.pid != 0U &&
        contextActionTargets.front().record.creationTime100ns != 0U &&
        !contextActionTargets.front().record.imagePath.empty();
    terminateAndDeleteImageAction->setEnabled(canDeleteSingleImage);
    terminateAndDeleteImageAction->setToolTip(
        canDeleteSingleImage
            ? processContextText(
                "process.menu.terminate_delete_image.tooltip",
                QStringLiteral("绑定当前 PID 创建时间和文件 ID；确认退出后删除同一映像文件对象"))
            : processContextText(
                "process.menu.terminate_delete_image.unavailable",
                QStringLiteral("仅支持单选且必须具有可验证的 PID 创建时间与映像路径")));
    QAction* terminateProcessTreeAction = contextMenu.addAction(
        blueTintedIcon(":/Icon/process_terminate.svg"),
        processContextText("process.menu.r3_terminate_tree", QStringLiteral("R3 结束进程树")));
    /*
     * R0 两项在 2026-09-16 的 0dbbeaf1 里被折进了 R3 链的回退，这里按更早的实现
     * 恢复成独立入口：R3 的任何一种方法恰好成功，折进去的那条 R0 就根本不执行，
     * 于是"单独用 R0 结束"这件事没法发起，驱动那条通路也没法单独验证。
     */
    QAction* r0TerminateAction = contextMenu.addAction(
        buildR0ActionIcon(":/Icon/process_terminate.svg"),
        processContextText("process.menu.r0_terminate", QStringLiteral("R0结束进程")));
    r0TerminateAction->setToolTip(processContextText(
        "process.menu.r0_terminate.tooltip",
        QStringLiteral("驱动先清 PP/PPL 保护字节，再依次尝试 ZwTerminateProcess、Normal Kernel APC、逐线程终止、清零可写用户内存。私有 PspTerminateProcess ABI 尚未通过按版本 profile 核验，因此当前不可用；APC 排队后仍须确认退出，保护字节不会还原。")));
    QAction* r0TerminateTreeAction = contextMenu.addAction(
        buildR0ActionIcon(":/Icon/process_terminate.svg"),
        processContextText("process.menu.r0_terminate_tree", QStringLiteral("R0结束进程树")));
    /*
     * R-1 两项跟随右上角那个显示名（HVM / HVM / R-1）。
     *
     * 每次建菜单时现读设置而不是缓存：这个名字可以在设置页随时改，缓存下来会
     * 让菜单里叫一个名字、右上角叫另一个，而两处指的是同一个能力。
     */
    const QString hvmName = ks::settings::hvmDisplayNameLabel(
        ks::settings::loadAppearanceSettings().hvmDisplayName);
    /*
     * R-1 与 DMA 收进一个子菜单。
     *
     * 它们与上面 R3/R0 那几项的差别不是"更强"，而是**机制完全不同**，因此
     * 失败面与副作用也不同：R-1 靠 EPT 拒绝执行再注入 #PF/#UD，进程状态一个
     * 字节都没改，是客户机自己把未处理异常变成了进程终止；DMA 直接改真页，
     * 没有触发点、也没有进程作用域。把它们和 R3/R0 平铺在一起，会让人以为
     * 只是"换个更狠的按钮"。
     */
    QMenu* ringMinusOneSubMenu = contextMenu.addMenu(
        buildR0ActionIcon(":/Icon/process_terminate.svg"),
        processContextText("process.menu.ring_minus_one_group", QStringLiteral("%1 / DMA 进程操作"))
            .arg(hvmName));
    QAction* hvmFreezeAction = ringMinusOneSubMenu->addAction(
        buildR0ActionIcon(":/Icon/process_suspend.svg"),
        processContextText("process.menu.hvm_freeze", QStringLiteral("%1 冻结进程（可逆）"))
            .arg(hvmName));
    QAction* hvmTerminateAction = ringMinusOneSubMenu->addAction(
        buildR0ActionIcon(":/Icon/process_terminate.svg"),
        processContextText("process.menu.hvm_terminate", QStringLiteral("%1 结束进程"))
            .arg(hvmName));
    hvmTerminateAction->setToolTip(processContextText(
        "process.menu.hvm_terminate.tooltip",
        QStringLiteral("靠 EPT 拒绝执行并注入 #UD，RIP 不动。KSword 不直接结束进程，进程由客户机系统处理这个未处理异常时终止。")));
    QAction* hvmReleaseAction = ringMinusOneSubMenu->addAction(
        buildR0ActionIcon(":/Icon/process_refresh.svg"),
        processContextText("process.menu.hvm_release", QStringLiteral("%1 解除（冻结/结束）"))
            .arg(hvmName));
    QAction* hvmInjectAction = ringMinusOneSubMenu->addAction(
        buildR0ActionIcon(":/Icon/process_terminate.svg"),
        processContextText("process.menu.hvm_inject", QStringLiteral("%1 注入 DLL"))
            .arg(hvmName));
    QAction* hvmInjectReleaseAction = ringMinusOneSubMenu->addAction(
        buildR0ActionIcon(":/Icon/process_refresh.svg"),
        processContextText("process.menu.hvm_inject_release", QStringLiteral("%1 撤销注入"))
            .arg(hvmName));
    ringMinusOneSubMenu->addSeparator();
    QAction* dmaProcessOpAction = ringMinusOneSubMenu->addAction(
        buildR0ActionIcon(":/Icon/process_terminate.svg"),
        processContextText("process.menu.dma_process_op", QStringLiteral("DMA 注入 / 写 UD2…")));
    dmaProcessOpAction->setToolTip(processContextText(
        "process.menu.dma_process_op.tooltip",
        QStringLiteral("打开 DMA 进程操作窗口。DMA 改的是真页、没有触发点、也没有进程作用域——写入前会先证明目标页不被其它进程共享，确认共享的直接拒绝。")));

    /*
     * 高级结束进程：把组合链里的每一种方法单独摆出来。
     *
     * 存在的理由是**定位**而不是更强：组合链一口气跑十四种方法两轮，成功时你不
     * 知道是哪一种起的作用，失败时也不知道是哪一种最接近成功。单独跑一种，
     * 日志里那一条就是干净的读数。
     *
     * 条目直接由 terminateMethodTable() 生成，不另写一份名字列表——两份必然走散，
     * 而"菜单写着 A、实际跑了 B"这种错不会报错。
     */
    QMenu* advancedTerminateSubMenu = contextMenu.addMenu(
        blueTintedIcon(":/Icon/process_terminate.svg"),
        processContextText("process.menu.advanced_terminate", QStringLiteral("高级结束进程（逐方法）")));
    advancedTerminateSubMenu->setToolTipsVisible(true);
    std::vector<QAction*> advancedTerminateActions;
    advancedTerminateActions.reserve(terminateMethodTable().size());
    for (std::size_t methodIndex = 0; methodIndex < terminateMethodTable().size(); ++methodIndex)
    {
        const TerminateMethodEntry& entry = terminateMethodTable()[methodIndex];
        QAction* const methodAction = advancedTerminateSubMenu->addAction(
            QString::fromUtf8(entry.methodName));
        methodAction->setToolTip(processContextText(
            "process.menu.advanced_terminate.item_tooltip",
            QStringLiteral("只执行这一种方法一次，不跑其余方法、也不退到 R0。结果与细节写进日志面板。")));
        advancedTerminateActions.push_back(methodAction);
    }
    // 横线以下不是 R3。这几条不走上面的循环，是因为它们不在
    // terminateMethodTable() 里：表里每条的签名是 (pid, detail*)，而 R0 这条要
    // 带上创建时间做 PID 复用校验，塞进表就得把那个参数丢掉——校验没了不会报
    // 错，只会在 PID 被复用时结束错进程。
    //
    // 这里只画线不写字：本菜单的样式表接管了 QMenu::separator 且高度写死 1px，
    // QMenu::addSection 的文字没有地方渲染，写了也不会显示。
    advancedTerminateSubMenu->addSeparator();
    QAction* advancedR0OnlyAction = advancedTerminateSubMenu->addAction(
        buildR0ActionIcon(":/Icon/process_terminate.svg"),
        processContextText("process.menu.advanced_terminate_r0",
                           QStringLiteral("R0 驱动结束（四步：清保护 → ZwTerminate → 逐线程 → 清零内存）")));
    QAction* advancedHvmOnlyAction = advancedTerminateSubMenu->addAction(
        buildR0ActionIcon(":/Icon/process_terminate.svg"),
        processContextText("process.menu.advanced_terminate_hvm",
                           QStringLiteral("%1 结束（EPT 拒绝执行 + 注入 #UD）")).arg(hvmName));
    QAction* advancedDmaAction = advancedTerminateSubMenu->addAction(
        buildR0ActionIcon(":/Icon/process_terminate.svg"),
        processContextText("process.menu.advanced_terminate_dma",
                           QStringLiteral("DMA 写 UD2（需指定地址，打开窗口）")));
    QAction* screenInjectionSurfaceAction = contextMenu.addAction(
        blueTintedIcon(":/Icon/process_details.svg"),
        processContextText("process.menu.screen_injection_surface",
                           QStringLiteral("筛选注入面（填充注入面列）")));
    screenInjectionSurfaceAction->setToolTip(processContextText(
        "process.menu.screen_injection_surface.tooltip",
        QStringLiteral("只读枚举选中进程的地址空间，数出动态/非映像可执行区域。这是计数不是结论——实测绝大多数进程都有动态代码，能看的是数量的离群程度。要完整结论请开进程详情→模块→注入痕迹检查")));
    QAction* refreshPplLevelAction = contextMenu.addAction(
        blueTintedIcon(":/Icon/process_refresh.svg"),
        processContextText("process.menu.refresh_ppl", QStringLiteral("手动刷新PPL保护级别")));
    refreshPplLevelAction->setToolTip(QStringLiteral("查询 ProcessProtectionLevelInfo；结果只更新当前列表快照，不写入跨轮缓存。"));
    QMenu* r0PplLevelSubMenu = contextMenu.addMenu(
        buildR0ActionIcon(":/Icon/process_critical.svg"),
        processContextText("process.menu.set_ppl", QStringLiteral("R0设置进程保护(PPL/PP)")));
    QAction* r0PplNoneAction = r0PplLevelSubMenu->addAction(
        buildR0ActionIcon(":/Icon/process_critical.svg"),
        processContextText("process.menu.close_ppl", QStringLiteral("关闭进程保护 (0x00)")));
    r0PplNoneAction->setData(0x00U);
    // 保护预设：
    // - signer 命名/数值与 PPLcontrol 的 PsProtectedSigner* 对齐；
    // - protectionLevel = (Signer << 4) | Type；Type=1 是 PPL，Type=2 是完整 PP；
    // - 同一 signer 下 PP 强于 PPL：PPL 进程也拿不到 PP 进程的高权限句柄。
    struct ProcessProtectionSignerPreset
    {
        int signerValue;         // signerValue：Signer 数值（1~7）。
        const char* signerName;  // signerName：菜单展示名称。
        const char* meaningText; // meaningText：菜单展示释义。
    };
    const ProcessProtectionSignerPreset presetList[] =
    {
        { 1, "Authenticode", "签名代码（Authenticode）" },
        { 2, "CodeGen", "动态代码生成" },
        { 3, "Antimalware", "反恶意软件" },
        { 4, "Lsa", "本地安全机构" },
        { 5, "Windows", "Windows 组件" },
        { 6, "WinTcb", "可信计算基础（最高）" },
        { 7, "WinSystem", "系统 signer（System 进程同级）" }
    };
    struct ProcessProtectionTypePreset
    {
        unsigned int typeValue;     // typeValue：PS_PROTECTION 类型位。
        const char* sectionTextUtf8; // sectionTextUtf8：分组标题。
    };
    const ProcessProtectionTypePreset typeList[] =
    {
        { 1U, "PPL 轻量保护（Type=1）" },
        { 2U, "PP 完整保护（Type=2，更强）" }
    };
    for (const ProcessProtectionTypePreset& typeEntry : typeList)
    {
        r0PplLevelSubMenu->addSection(QString::fromUtf8(typeEntry.sectionTextUtf8));
        for (const ProcessProtectionSignerPreset& presetEntry : presetList)
        {
            const unsigned int protectionLevel =
                (static_cast<unsigned int>(presetEntry.signerValue) << 4U) | typeEntry.typeValue;
            const QString protectionLevelHexText = QStringLiteral("0x%1")
                .arg(protectionLevel, 2, 16, QChar('0'))
                .toUpper();
            QAction* presetAction = r0PplLevelSubMenu->addAction(
                buildR0ActionIcon(":/Icon/process_critical.svg"),
                QStringLiteral("%1 (%2) → %3 [%4]")
                .arg(QString::fromLatin1(presetEntry.signerName))
                .arg(presetEntry.signerValue)
                .arg(QString::fromUtf8(presetEntry.meaningText))
                .arg(protectionLevelHexText));
            presetAction->setData(protectionLevel);
        }
    }

    // 加入 R0 进程保护：
    // - 只跳到“内核审计与回调 -> 驱动回调 -> 进程保护”页并预填 PID，
    //   不在这里添加规则，也不下发驱动，由用户在保护页确认后自己点执行；
    // - 保护页的“受保护目标”一次只接收一个目标，所以只在单选时可用；
    // - 目标必须仍在最新一轮进程缓存里存活：已退出行或历史快照里已结束的进程，
    //   按 PID 加规则会落到无关进程上，直接禁用并说明原因。
    const ProcessActionTarget* protectActionTarget =
        contextActionTargets.size() == 1U ? &contextActionTargets.front() : nullptr; // protectActionTarget：唯一的右键目标，多选或无目标时为空。
    const auto protectCacheIt = protectActionTarget != nullptr
        ? m_cacheByIdentity.find(protectActionTarget->identityKey)
        : m_cacheByIdentity.end(); // protectCacheIt：按 PID+创建时间在实时缓存中找到的条目。
    const bool canAddR0ProtectTarget = protectActionTarget != nullptr
        && protectActionTarget->record.pid != 0U
        && protectCacheIt != m_cacheByIdentity.end()
        && !protectCacheIt->second.isExitedInLatestRound; // canAddR0ProtectTarget：菜单项是否可用。

    // 菜单弹出前冻结 PID 与进程名；点击时直接使用这两个值，不再读取当前选中行。
    const quint32 protectTargetProcessId = canAddR0ProtectTarget
        ? static_cast<quint32>(protectActionTarget->record.pid)
        : 0U; // protectTargetProcessId：冻结的目标 PID。
    const QString protectTargetProcessName = canAddR0ProtectTarget
        ? QString::fromStdString(protectActionTarget->record.processName)
        : QString(); // protectTargetProcessName：冻结的目标进程名。

    // 菜单项本身：图标与相邻的“R0设置进程保护”一致，悬停说明区分可用与不可用原因。
    QAction* addR0ProtectAction = contextMenu.addAction(
        buildR0ActionIcon(":/Icon/process_critical.svg"),
        processContextText("process.menu.add_r0_protect", QStringLiteral("加入 R0 进程保护…")));
    addR0ProtectAction->setEnabled(canAddR0ProtectTarget);
    if (canAddR0ProtectTarget)
    {
        addR0ProtectAction->setToolTip(processContextText(
            "process.menu.add_r0_protect.tooltip",
            QStringLiteral("打开进程保护页并填入此进程的 PID；确认后再添加规则并应用。")));
    }
    else if (hasBatchSelection)
    {
        addR0ProtectAction->setToolTip(processContextText(
            "process.menu.add_r0_protect.single_only",
            QStringLiteral("一次只能填入一个进程。请只选中一个进程。")));
    }
    else
    {
        addR0ProtectAction->setToolTip(processContextText(
            "process.menu.add_r0_protect.unavailable",
            QStringLiteral("进程已退出或没有可用的 PID。请选择正在运行的进程。")));
    }

    QMenu* r0VisibilitySubMenu = contextMenu.addMenu(
        buildR0ActionIcon(":/Icon/process_details.svg"),
        processContextText("process.menu.hide", QStringLiteral("R0进程隐藏(可恢复)")));
    QAction* r0HideUnlinkOnlyAction = r0VisibilitySubMenu->addAction(
        buildR0ActionIcon(":/Icon/process_suspend.svg"),
        processContextText("process.menu.hide_unlink", QStringLiteral("隐藏选中进程：只断链")));
    QAction* r0HidePatchPidOnlyAction = r0VisibilitySubMenu->addAction(
        buildR0ActionIcon(":/Icon/process_uncritical.svg"),
        processContextText("process.menu.hide_pid", QStringLiteral("隐藏选中进程：只改PID")));
    QAction* r0HideLegacyBothAction = r0VisibilitySubMenu->addAction(
        buildR0ActionIcon(":/Icon/process_critical.svg"),
        processContextText("process.menu.hide_legacy", QStringLiteral("隐藏选中进程：改PID+断链(旧版高风险)")));
    r0VisibilitySubMenu->addSeparator();
    QAction* r0UnhideProcessAction = r0VisibilitySubMenu->addAction(
        buildR0ActionIcon(":/Icon/process_resume.svg"),
        processContextText("process.menu.unhide", QStringLiteral("取消隐藏选中进程")));
    QAction* r0ClearHiddenProcessAction = r0VisibilitySubMenu->addAction(
        buildR0ActionIcon(":/Icon/log_clear.svg"),
        processContextText("process.menu.clear_hidden", QStringLiteral("清空全部隐藏标记")));
    r0HideUnlinkOnlyAction->setToolTip(QStringLiteral("只摘除 ActiveProcessLinks，不修改 PID；Ksword 更容易按原 PID 找回和恢复。"));
    r0HidePatchPidOnlyAction->setToolTip(QStringLiteral("只修改 UniqueProcessId，不摘链；高风险，可能影响按原 PID 查找目标。"));
    r0HideLegacyBothAction->setToolTip(QStringLiteral("兼容旧版：同时修改 UniqueProcessId 并摘除 ActiveProcessLinks；风险最高，仅用于复现实验。"));
    r0UnhideProcessAction->setToolTip(QStringLiteral("恢复由 Ksword 记录的 UniqueProcessId 和进程链表位置；若原位置不再相邻，则挂回 System 链头后。"));
    r0ClearHiddenProcessAction->setToolTip(QStringLiteral("恢复所有由 Ksword 摘链的进程，并清空驱动内记录。"));
    QMenu* criticalProcessSubMenu = contextMenu.addMenu(
        blueTintedIcon(":/Icon/process_critical.svg"),
        processContextText("process.menu.critical", QStringLiteral("关键进程 / BreakOnTermination")));
    QAction* setCriticalAction = criticalProcessSubMenu->addAction(
        blueTintedIcon(":/Icon/process_critical.svg"),
        processContextText("process.menu.r3_critical", QStringLiteral("R3设为关键进程")));
    QAction* clearCriticalAction = criticalProcessSubMenu->addAction(
        blueTintedIcon(":/Icon/process_uncritical.svg"),
        processContextText("process.menu.r3_uncritical", QStringLiteral("R3取消关键进程")));
    criticalProcessSubMenu->addSeparator();
    QAction* r0EnableBreakAction = criticalProcessSubMenu->addAction(
        buildR0ActionIcon(":/Icon/process_critical.svg"),
        processContextText("process.menu.r0_break", QStringLiteral("R0启用 BreakOnTermination")));
    QAction* r0DisableBreakAction = criticalProcessSubMenu->addAction(
        buildR0ActionIcon(":/Icon/process_uncritical.svg"),
        processContextText("process.menu.r0_unbreak", QStringLiteral("R0关闭 BreakOnTermination")));
    setCriticalAction->setToolTip(QStringLiteral("将进程标记为关键进程；意外终止可能导致系统崩溃。"));
    clearCriticalAction->setToolTip(QStringLiteral("取消进程的关键标记。"));
    r0EnableBreakAction->setToolTip(QStringLiteral("将进程标记为关键进程；意外终止可能导致系统崩溃。"));
    r0DisableBreakAction->setToolTip(QStringLiteral("取消进程的关键标记。"));
    QMenu* r0DangerSubMenu = contextMenu.addMenu(
        buildR0ActionIcon(":/Icon/process_uncritical.svg"),
        processContextText("process.menu.danger", QStringLiteral("R0危险进程标志/DKOM")));
    QAction* r0DisableApcAction = r0DangerSubMenu->addAction(
        buildR0ActionIcon(":/Icon/process_suspend.svg"),
        processContextText("process.menu.disable_apc", QStringLiteral("禁止APC插入(现有线程)")));
    QAction* r0DkomCidRemoveAction = r0DangerSubMenu->addAction(
        buildR0ActionIcon(":/Icon/process_uncritical.svg"),
        processContextText("process.menu.remove_cid", QStringLiteral("DKOM从PspCidTable删除")));
    r0DisableApcAction->setToolTip(QStringLiteral("清除目标进程现有线程 ETHREAD ApcQueueable 位；新建线程不自动继承。"));
    r0DkomCidRemoveAction->setToolTip(QStringLiteral("从 PspCidTable 清零目标 EPROCESS 的 CID 表项；高风险且不可通过本菜单恢复。"));
    contextMenu.addSeparator();

    /*
     * 挂起与效率模式都是**开关**，不是两个动作，所以各做成一个可勾选项：
     * 勾上=已挂起/已开启，点一下切到另一边。
     *
     * 勾选态取自 processStateKnown/processSuspended，这两个字段是从
     * SystemProcessInformation 的线程数组直接算出来的——不开进程句柄、不要特权，
     * 所以受保护进程上也是已知的，勾选框不会显示一个编出来的状态。
     * 只有缓冲区越界那种病态情况才是未知，那时按未勾显示（即点了就是挂起）。
     *
     * 图标**只在未勾选时给**。Qt 的菜单项里图标和勾选标记共用同一列：设了图标
     * 就画图标，勾选态改用图标底下的选中框表示，而本菜单的样式表接管了
     * QMenu::item，那个框很可能根本画不出来——勾就等于没有了。所以已勾的那一项
     * 不设图标，把那一列让给对勾；未勾的项照常显示原来的图标。
     *
     * 菜单每次右键都重建，勾选态在建的时候就定了，所以这里一次性判掉即可，
     * 不需要在点击后换图标——点完菜单就关了。
     */
    const bool contextProcessSuspended =
        contextProcessRecord != nullptr
        && contextProcessRecord->processStateKnown
        && contextProcessRecord->processSuspended;
    QAction* suspendToggleAction = nullptr;
    QAction* suspendSelectedAction = nullptr;
    QAction* resumeSelectedAction = nullptr;
    QAction* r0SuspendToggleAction = nullptr;
    QAction* r0SuspendSelectedAction = nullptr;
    QAction* r0ResumeSelectedAction = nullptr;
    // A mixed selection has no single suspended state. Batch choices name the
    // requested operation explicitly and keep the menu's frozen target binding.
    if (hasBatchSelection)
    {
        suspendSelectedAction = contextMenu.addAction(
            blueTintedIcon(":/Icon/process_suspend.svg"),
            processContextText("process.menu.suspend_selected", QStringLiteral("挂起所选进程（%1）"))
                .arg(contextActionTargets.size()));
        resumeSelectedAction = contextMenu.addAction(
            blueTintedIcon(":/Icon/process_resume.svg"),
            processContextText("process.menu.resume_selected", QStringLiteral("恢复所选进程（%1）"))
                .arg(contextActionTargets.size()));
        r0SuspendSelectedAction = contextMenu.addAction(
            buildR0ActionIcon(":/Icon/process_suspend.svg"),
            processContextText("process.menu.r0_suspend_selected", QStringLiteral("R0挂起所选进程（%1）"))
                .arg(contextActionTargets.size()));
        r0ResumeSelectedAction = contextMenu.addAction(
            buildR0ActionIcon(":/Icon/process_resume.svg"),
            processContextText("process.menu.r0_resume_selected", QStringLiteral("R0恢复所选进程（%1）"))
                .arg(contextActionTargets.size()));
        const QString batchHint = processContextText("process.menu.suspend_selected.tooltip",
            QStringLiteral("操作菜单打开时选中的全部 %1 个进程；各目标按自身 PID 和创建时间校验，并分别报告结果。"))
                .arg(contextActionTargets.size());
        for (QAction* action : {suspendSelectedAction, resumeSelectedAction,
                 r0SuspendSelectedAction, r0ResumeSelectedAction}) action->setToolTip(batchHint);
    }
    else
    {
        suspendToggleAction = contextMenu.addAction(
            processContextText("process.menu.suspend", QStringLiteral("挂起进程")));
        suspendToggleAction->setCheckable(true);
        suspendToggleAction->setChecked(contextProcessSuspended);
        if (!contextProcessSuspended)
            suspendToggleAction->setIcon(blueTintedIcon(":/Icon/process_suspend.svg"));
        r0SuspendToggleAction = contextMenu.addAction(
            processContextText("process.menu.r0_suspend", QStringLiteral("R0挂起进程")));
        r0SuspendToggleAction->setCheckable(true);
        r0SuspendToggleAction->setChecked(contextProcessSuspended);
        if (!contextProcessSuspended)
            r0SuspendToggleAction->setIcon(buildR0ActionIcon(":/Icon/process_suspend.svg"));
        r0SuspendToggleAction->setToolTip(processContextText(
            "process.menu.r0_suspend.tooltip",
            QStringLiteral("走驱动的 PsSuspendProcess，取不到则退到 Zw/NtSuspendProcess。取消勾选走 PsResumeProcess。勾选态与上面那条共用同一个读数——它反映的是进程当前是否挂起，不表示是谁挂的。")));
    }
    const bool contextEfficiencyModeEnabled =
        contextProcessRecord != nullptr
        && contextProcessRecord->efficiencyModeSupported
        && contextProcessRecord->efficiencyModeEnabled;
    QAction* efficiencyToggleAction = contextMenu.addAction(
        processContextText("process.menu.efficiency", QStringLiteral("效率模式（绿叶）")));
    efficiencyToggleAction->setCheckable(true);
    efficiencyToggleAction->setChecked(contextEfficiencyModeEnabled);
    if (!contextEfficiencyModeEnabled)
    {
        efficiencyToggleAction->setIcon(blueTintedIcon(":/Icon/process_resume.svg"));
    }
    QAction* openFolderAction = contextMenu.addAction(
        blueTintedIcon(":/Icon/process_open_folder.svg"),
        processContextText("process.menu.open_folder", QStringLiteral("打开所在目录")));
    QMenu* gotoSubMenu = contextMenu.addMenu(
        blueTintedIcon(":/Icon/process_details.svg"),
        QStringLiteral("转到"));
    QAction* openHandleAction = gotoSubMenu->addAction(
        blueTintedIcon(":/Icon/process_list.svg"), QStringLiteral("句柄"));
    QAction* openMemoryAction = gotoSubMenu->addAction(
        blueTintedIcon(":/Icon/process_details.svg"), QStringLiteral("内存"));
    QAction* openNetworkAction = gotoSubMenu->addAction(
        blueTintedIcon(":/Icon/process_main.svg"), QStringLiteral("网络"));
    QAction* openWindowAction = gotoSubMenu->addAction(
        blueTintedIcon(":/Icon/process_tree.svg"), QStringLiteral("窗口"));
    QAction* openMessageHooksAction = gotoSubMenu->addAction(
        blueTintedIcon(":/Icon/process_list.svg"),
        processContextText("process.menu.message_hooks", QStringLiteral("消息 Hook")));
    openMessageHooksAction->setToolTip(processContextText(
        "process.menu.message_hooks.tooltip",
        QStringLiteral("默认显示作用于该进程线程的非全局 Hook；窗口内可切换为安装者或双侧相关范围。")));
    openMemoryAction->setEnabled(!hasBatchSelection);
    openMessageHooksAction->setEnabled(
        !hasBatchSelection &&
        contextProcessRecord != nullptr &&
        contextProcessRecord->pid != 0U);
    if (hasBatchSelection)
    {
        openMemoryAction->setToolTip(QStringLiteral("内存页一次只能附加一个进程。"));
        openMessageHooksAction->setToolTip(processContextText(
            "process.menu.message_hooks.single.tooltip",
            QStringLiteral("消息 Hook 窗口一次只能绑定一个进程。")));
    }
    QAction* injectionPageAction = contextMenu.addAction(
        blueTintedIcon(":/Icon/process_priority.svg"),
        processContextText("process.menu.injection", QStringLiteral("DLL/Shellcode 注入")));
    injectionPageAction->setToolTip(QStringLiteral("打开进程详细信息并直达“操作”页的 DLL/Shellcode 注入区域。"));
    injectionPageAction->setEnabled(!hasBatchSelection);
    // 强开控制台是进程动作；与注入入口相邻，冻结菜单打开时的目标身份。
    QAction* forceConsoleAction = contextMenu.addAction(
        blueTintedIcon(":/Icon/memwb_assemble.svg"),
        processContextText("process.menu.force_console", QStringLiteral("强开控制台")));
    forceConsoleAction->setToolTip(processContextText(
        "process.menu.force_console.tooltip",
        QStringLiteral("为选中进程创建控制台并设置标准输入输出；使用远程执行，不加载自定义 DLL。")));
    forceConsoleAction->setEnabled(!contextActionTargets.empty() && std::all_of(
        contextActionTargets.begin(), contextActionTargets.end(), [](const ProcessActionTarget& target)
        {
            return !target.isKernelOnly && target.record.pid > 4U
                && target.record.creationTime100ns != 0;
        }));
    // 混合选区中存在不可执行身份时说明禁用原因，避免只留下灰色动作。
    if (!forceConsoleAction->isEnabled())
    {
        forceConsoleAction->setToolTip(processContextText(
            "process.menu.force_console.unavailable",
            QStringLiteral("仅支持具有可验证创建时间的用户态进程；请重新选择目标。")));
    }
    contextMenu.setToolTipsVisible(true);
    QAction* scanHotkeyAction = contextMenu.addAction(
        blueTintedIcon(":/Icon/process_refresh.svg"),
        processContextText("process.menu.hotkeys", QStringLiteral("扫描进程热键")));
    scanHotkeyAction->setToolTip(QStringLiteral("打开进程详细信息并直达“进程热键”页，扫描窗口热键、菜单快捷键、Accelerator、快捷方式和R0热键表。"));
    scanHotkeyAction->setEnabled(!hasBatchSelection);

    // 令牌特权二级菜单：
    // - 查询和调整均在线程池执行，避免 OpenProcessToken/AdjustTokenPrivileges 阻塞 GUI；
    // - 每一项用 QWidgetAction 承载无边框 QPushButton，前缀显示勾选状态，点击后菜单保持展开；
    // - 多选时只有全部目标都包含该特权才允许切换，一次点击立即提交到全部目标。
    QMenu* privilegeSubMenu = contextMenu.addMenu(
        blueTintedIcon(":/Icon/process_critical.svg"),
        processContextText("process.menu.privileges", QStringLiteral("令牌特权")));
    privilegeSubMenu->setStyleSheet(buildThreadContextMenuStyle());
    privilegeSubMenu->setToolTipsVisible(true);
    privilegeSubMenu->setToolTip(processContextText(
        "process.menu.privileges.tooltip",
        QStringLiteral("点击切换全部选中进程的令牌特权；菜单会保持展开，便于连续调整。")));
    QAction* privilegeLoadingAction = privilegeSubMenu->addAction(
        processContextText(
            "process.menu.privileges.querying",
            QStringLiteral("正在查询令牌特权...")));
    privilegeLoadingAction->setEnabled(false);

    struct ContextPrivilegeTargetState
    {
        std::uint32_t processId = 0;
        std::uint64_t creationTime100ns = 0;
        std::string processName;
        bool querySucceeded = false;
        bool usedR0 = false;
        std::vector<ks::process::TokenPrivilegeInfo> privileges;
        std::string detailText;
    };
    struct ContextPrivilegeAdjustResult
    {
        std::size_t targetIndex = 0U;
        bool succeeded = false;
        bool r0Attempted = false;
        std::string detailText;
        std::string r3DetailText;
    };

    const QPointer<ProcessDock> privilegeDockGuard(this);
    const QPointer<QMenu> privilegeMenuGuard(privilegeSubMenu);
    const std::vector<ProcessActionTarget> privilegeTargets = contextActionTargets;
    QRunnable* privilegeQueryTask = QRunnable::create([
        privilegeDockGuard,
        privilegeMenuGuard,
        privilegeTargets]() mutable
    {
        const auto targetStates = std::make_shared<std::vector<ContextPrivilegeTargetState>>();
        targetStates->reserve(privilegeTargets.size());
        for (const ProcessActionTarget& actionTarget : privilegeTargets)
        {
            ContextPrivilegeTargetState targetState;
            targetState.processId = actionTarget.record.pid;
            targetState.creationTime100ns = actionTarget.record.creationTime100ns;
            targetState.processName = actionTarget.record.processName;
            std::string r3DetailText;
            HANDLE rawIdentityHandle = nullptr;
            if (!acquireProcessActionIdentityHold(
                    targetState.processId,
                    targetState.creationTime100ns,
                    &rawIdentityHandle,
                    &targetState.detailText))
            {
                targetStates->push_back(std::move(targetState));
                continue;
            }
            const ScopedProcessActionHandle identityHandle(rawIdentityHandle);

            targetState.querySucceeded =
                ks::process::QueryTokenPrivilegesByProcessHandle(
                    rawIdentityHandle,
                    &targetState.privileges,
                    &r3DetailText);
            if (!targetState.querySucceeded)
            {
                ksword::ark::DriverClient r0Client;
                const ksword::ark::ProcessTokenPrivilegeResult r0Result =
                    r0Client.queryProcessTokenPrivileges(
                        targetState.processId,
                        targetState.creationTime100ns);
                if (r0Result.io.ok
                    && (r0Result.status == KSWORD_ARK_PROCESS_TOKEN_PRIVILEGE_STATUS_OK
                        || r0Result.status ==
                            KSWORD_ARK_PROCESS_TOKEN_PRIVILEGE_STATUS_PARTIAL))
                {
                    std::vector<ks::process::TokenPrivilegeLuidEntry> r0Entries;
                    r0Entries.reserve(r0Result.entries.size());
                    for (const ksword::ark::ProcessTokenPrivilegeEntry& r0Entry : r0Result.entries)
                    {
                        ks::process::TokenPrivilegeLuidEntry entry{};
                        entry.luidLowPart = r0Entry.luidLowPart;
                        entry.luidHighPart = r0Entry.luidHighPart;
                        entry.attributes = r0Entry.attributes;
                        r0Entries.push_back(entry);
                    }
                    targetState.querySucceeded = ks::process::BuildKnownTokenPrivilegeSnapshot(
                        r0Entries,
                        &targetState.privileges,
                        &targetState.detailText);
                    targetState.usedR0 = targetState.querySucceeded;
                }

                if (!targetState.querySucceeded)
                {
                    targetState.detailText = r3DetailText;
                    if (!r0Result.io.message.empty())
                    {
                        targetState.detailText += " | ";
                        targetState.detailText += r0Result.io.message;
                    }
                }
            }
            targetStates->push_back(std::move(targetState));
        }

        if (privilegeDockGuard == nullptr)
        {
            return;
        }
        QMetaObject::invokeMethod(privilegeDockGuard, [
            privilegeDockGuard,
            privilegeMenuGuard,
            targetStates]()
        {
            if (privilegeDockGuard == nullptr || privilegeMenuGuard == nullptr)
            {
                return;
            }

            privilegeMenuGuard->clear();
            if (targetStates->empty())
            {
                QAction* unavailableAction = privilegeMenuGuard->addAction(
                    processContextText(
                        "process.menu.privileges.unavailable",
                        QStringLiteral("无法读取全部选中进程的令牌特权。")));
                unavailableAction->setEnabled(false);
                return;
            }

            const QString privilegeButtonStyle = ks::ui::BuildFlatButtonStyle()
                // 特权菜单保留完整可点击行和文字对齐，不再绘制按钮底边。
                + QStringLiteral("QPushButton{min-width:300px;min-height:30px;max-height:30px;"
                    "padding:0 12px;text-align:left;}");

            const std::size_t privilegeCount = ks::process::KnownTokenPrivilegeNames().size();
            std::vector<std::size_t> controllablePrivilegeIndices;
            controllablePrivilegeIndices.reserve(privilegeCount);
            for (std::size_t privilegeIndex = 0U;
                 privilegeIndex < privilegeCount;
                 ++privilegeIndex)
            {
                bool controllableForAll = true;
                for (const ContextPrivilegeTargetState& targetState : *targetStates)
                {
                    if (!targetState.querySucceeded
                        || privilegeIndex >= targetState.privileges.size())
                    {
                        controllableForAll = false;
                        break;
                    }
                    const ks::process::TokenPrivilegeState privilegeState =
                        targetState.privileges[privilegeIndex].state;
                    if (privilegeState != ks::process::TokenPrivilegeState::Enabled
                        && privilegeState != ks::process::TokenPrivilegeState::Disabled)
                    {
                        controllableForAll = false;
                        break;
                    }
                }
                if (controllableForAll)
                {
                    controllablePrivilegeIndices.push_back(privilegeIndex);
                }
            }

            if (controllablePrivilegeIndices.empty())
            {
                QAction* unavailableAction = privilegeMenuGuard->addAction(
                    processContextText(
                        "process.menu.privileges.none",
                        QStringLiteral("没有可调整的令牌特权。")));
                unavailableAction->setEnabled(false);
                return;
            }

            for (const std::size_t privilegeIndex : controllablePrivilegeIndices)
            {
                QWidgetAction* rowAction = new QWidgetAction(privilegeMenuGuard);
                QPushButton* privilegeButton = new QPushButton(privilegeMenuGuard);
                privilegeButton->setCheckable(true);
                privilegeButton->setFlat(true);
                privilegeButton->setFocusPolicy(Qt::NoFocus);
                privilegeButton->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
                privilegeButton->setStyleSheet(privilegeButtonStyle);
                rowAction->setDefaultWidget(privilegeButton);
                privilegeMenuGuard->addAction(rowAction);

                const QPointer<QPushButton> privilegeButtonGuard(privilegeButton);
                const auto updatePrivilegeButton = [
                    targetStates,
                    privilegeButtonGuard,
                    privilegeIndex]()
                {
                    if (privilegeButtonGuard == nullptr)
                    {
                        return;
                    }

                    std::size_t enabledCount = 0U;
                    for (const ContextPrivilegeTargetState& targetState : *targetStates)
                    {
                        const ks::process::TokenPrivilegeState privilegeState =
                            targetState.privileges[privilegeIndex].state;
                        if (privilegeState == ks::process::TokenPrivilegeState::Enabled)
                        {
                            ++enabledCount;
                        }
                    }

                    const bool enabledForAll = enabledCount == targetStates->size();
                    const bool mixedState = enabledCount > 0U
                        && enabledCount < targetStates->size();

                    const QString checkMark = enabledForAll
                        ? QStringLiteral("✓")
                        : (mixedState ? QStringLiteral("—") : QStringLiteral(" "));
                    const QSignalBlocker signalBlocker(privilegeButtonGuard);
                    privilegeButtonGuard->setText(
                        QStringLiteral("%1  %2")
                            .arg(
                                checkMark,
                                QString::fromLatin1(
                                    ks::process::KnownTokenPrivilegeNames().at(privilegeIndex).c_str())));
                    privilegeButtonGuard->setChecked(enabledForAll);
                    privilegeButtonGuard->setEnabled(true);
                    privilegeButtonGuard->setToolTip(
                        processContextText(
                            "process.menu.privileges.toggle",
                            QStringLiteral("点击切换全部选中进程的此项令牌特权。")));
                    privilegeButtonGuard->style()->unpolish(privilegeButtonGuard);
                    privilegeButtonGuard->style()->polish(privilegeButtonGuard);
                    privilegeButtonGuard->update();
                };
                updatePrivilegeButton();

                connect(privilegeButton, &QPushButton::clicked, privilegeMenuGuard, [
                    privilegeDockGuard,
                    privilegeMenuGuard,
                    targetStates,
                    privilegeButtonGuard,
                    privilegeIndex,
                    updatePrivilegeButton](const bool enablePrivilege)
                {
                    if (privilegeDockGuard == nullptr
                        || privilegeMenuGuard == nullptr
                        || privilegeButtonGuard == nullptr)
                    {
                        return;
                    }

                    privilegeButtonGuard->setEnabled(false);

                    const std::string privilegeName =
                        ks::process::KnownTokenPrivilegeNames().at(privilegeIndex);
                    QRunnable* adjustTask = QRunnable::create([
                        privilegeDockGuard,
                        privilegeMenuGuard,
                        targetStates,
                        privilegeButtonGuard,
                        privilegeIndex,
                        privilegeName,
                        enablePrivilege,
                        updatePrivilegeButton]()
                    {
                        std::vector<ContextPrivilegeAdjustResult> adjustResults;
                        adjustResults.reserve(targetStates->size());
                        for (std::size_t targetIndex = 0U;
                             targetIndex < targetStates->size();
                             ++targetIndex)
                        {
                            ContextPrivilegeAdjustResult adjustResult;
                            adjustResult.targetIndex = targetIndex;
                            ks::process::TokenPrivilegeEdit privilegeEdit;
                            privilegeEdit.privilegeName = privilegeName;
                            privilegeEdit.action = enablePrivilege
                                ? ks::process::TokenPrivilegeAction::Enable
                                : ks::process::TokenPrivilegeAction::Disable;
                            const ContextPrivilegeTargetState& targetState =
                                (*targetStates)[targetIndex];
                            HANDLE rawIdentityHandle = nullptr;
                            if (acquireProcessActionIdentityHold(
                                    targetState.processId,
                                    targetState.creationTime100ns,
                                    &rawIdentityHandle,
                                    &adjustResult.detailText))
                            {
                                const ScopedProcessActionHandle identityHandle(
                                    rawIdentityHandle);
                                adjustResult.succeeded =
                                    ks::process::ApplyTokenPrivilegeEditsByProcessHandle(
                                        rawIdentityHandle,
                                        TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES,
                                        false,
                                        std::vector<ks::process::TokenPrivilegeEdit>{
                                            privilegeEdit },
                                        &adjustResult.detailText);
                            }
                            if (!adjustResult.succeeded)
                            {
                                adjustResult.r3DetailText = adjustResult.detailText;
                                const ks::process::TokenPrivilegeInfo& privilegeInfo =
                                    (*targetStates)[targetIndex].privileges[privilegeIndex];
                                if (privilegeInfo.luidKnown)
                                {
                                    adjustResult.r0Attempted = true;
                                    ksword::ark::ProcessTokenPrivilegeEntry r0Edit{};
                                    r0Edit.luidLowPart = privilegeInfo.luidLowPart;
                                    r0Edit.luidHighPart = privilegeInfo.luidHighPart;
                                    r0Edit.action = enablePrivilege
                                        ? KSWORD_ARK_PROCESS_TOKEN_PRIVILEGE_ACTION_ENABLE
                                        : KSWORD_ARK_PROCESS_TOKEN_PRIVILEGE_ACTION_DISABLE;
                                    ksword::ark::DriverClient r0Client;
                                    const ksword::ark::ProcessTokenPrivilegeResult r0Result =
                                        r0Client.adjustProcessTokenPrivileges(
                                            targetState.processId,
                                            targetState.creationTime100ns,
                                            std::vector<ksword::ark::ProcessTokenPrivilegeEntry>{
                                                r0Edit },
                                            false);
                                    adjustResult.succeeded = r0Result.io.ok
                                        && r0Result.status ==
                                            KSWORD_ARK_PROCESS_TOKEN_PRIVILEGE_STATUS_OK
                                        && r0Result.appliedCount == 1U;
                                    adjustResult.detailText = r0Result.io.message;
                                }
                            }
                            adjustResults.push_back(std::move(adjustResult));
                        }

                        if (privilegeDockGuard == nullptr)
                        {
                            return;
                        }
                        QMetaObject::invokeMethod(privilegeDockGuard, [
                            privilegeDockGuard,
                            privilegeMenuGuard,
                            targetStates,
                            privilegeButtonGuard,
                            privilegeIndex,
                            privilegeName,
                            enablePrivilege,
                            updatePrivilegeButton,
                            adjustResults = std::move(adjustResults)]() mutable
                        {
                            if (privilegeDockGuard == nullptr
                                || privilegeMenuGuard == nullptr
                                || privilegeButtonGuard == nullptr)
                            {
                                return;
                            }

                            bool allSucceeded = true;
                            std::size_t r0FallbackCount = 0U;
                            QStringList failureDetails;
                            for (const ContextPrivilegeAdjustResult& adjustResult : adjustResults)
                            {
                                ContextPrivilegeTargetState& targetState =
                                    (*targetStates)[adjustResult.targetIndex];
                                if (!adjustResult.r3DetailText.empty())
                                {
                                    if (adjustResult.r0Attempted)
                                    {
                                        ++r0FallbackCount;
                                    }
                                    kLogEvent r3FailureEvent;
                                    warn << r3FailureEvent
                                        << "[ProcessDock]::R3 token privilege adjustment failed, pid="
                                        << targetState.processId
                                        << "::privilege=" << privilegeName
                                        << ", enable=" << (enablePrivilege ? "true" : "false")
                                        << ", detail=" << adjustResult.r3DetailText
                                        << "::r0Attempted=" << (adjustResult.r0Attempted ? "true" : "false")
                                        << "::finalSucceeded=" << (adjustResult.succeeded ? "true" : "false")
                                        << eol;
                                }
                                if (adjustResult.succeeded)
                                {
                                    continue;
                                }

                                allSucceeded = false;
                                failureDetails.push_back(QStringLiteral("PID %1: %2")
                                    .arg(targetState.processId)
                                    .arg(QString::fromStdString(adjustResult.detailText)));
                            }

                            if (allSucceeded)
                            {
                                for (ContextPrivilegeTargetState& targetState : *targetStates)
                                {
                                    targetState.privileges[privilegeIndex].state = enablePrivilege
                                        ? ks::process::TokenPrivilegeState::Enabled
                                        : ks::process::TokenPrivilegeState::Disabled;
                                }
                            }
                            updatePrivilegeButton();
                            if (!allSucceeded)
                            {
                                privilegeButtonGuard->setToolTip(
                                    failureDetails.join(QStringLiteral("\n")));
                                privilegeMenuGuard->setToolTip(
                                    processContextText(
                                        "process.menu.privileges.adjust_failed",
                                        QStringLiteral("部分进程的令牌特权调整失败。"))
                                    + QStringLiteral("\n")
                                    + failureDetails.join(QStringLiteral("\n")));
                            }

                            kLogEvent actionEvent;
                            (allSucceeded ? info : warn) << actionEvent
                                << "[ProcessDock]::token privilege menu adjustment::privilege="
                                << privilegeName
                                << ", enable=" << (enablePrivilege ? "true" : "false")
                                << ", targetCount=" << targetStates->size()
                                << ", r0FallbackCount=" << r0FallbackCount
                                << "::allSucceeded=" << (allSucceeded ? "true" : "false")
                                << eol;
                        }, Qt::QueuedConnection);
                    });
                    adjustTask->setAutoDelete(true);
                    QThreadPool::globalInstance()->start(adjustTask);
                });
            }
        }, Qt::QueuedConnection);
    });
    privilegeQueryTask->setAutoDelete(true);
    QThreadPool::globalInstance()->start(privilegeQueryTask);

    // 跨组 CPU 亲和性矩阵：
    // - 用 QWidgetAction 承载每一行核心按钮，按钮交互不会触发 QAction::triggered，
    //   因此子菜单在连续勾选时保持展开，仅由用户点击菜单外区域关闭；
    // - 多选进程时仅在所有目标均可读取亲和性时开放，避免对部分目标产生不透明的写入；
    // - 每个目标保留自己的其余稳定坐标，只对用户点击的 Gx:Ly 做增减。
    QMenu* affinitySubMenu = contextMenu.addMenu(
        blueTintedIcon(":/Icon/process_priority.svg"),
        processContextText("process.menu.affinity", QStringLiteral("CPU 亲和性")));
    affinitySubMenu->setStyleSheet(buildThreadContextMenuStyle());
    affinitySubMenu->setToolTipsVisible(true);

    struct ContextAffinityTargetState
    {
        DWORD processId = 0;
        ks::process::ProcessAffinitySnapshot snapshot;
    };
    const auto affinityTargetStates = std::make_shared<std::vector<ContextAffinityTargetState>>();
    affinityTargetStates->reserve(contextActionTargets.size());
    bool affinityReadable = !contextActionTargets.empty();
    std::vector<ks::process::LogicalProcessorCoordinate>
        commonProcessorCoordinates;
    bool hasHardConstrainedProcessor = false;
    std::string affinityReadDetailText;
    for (const ProcessActionTarget& actionTarget : contextActionTargets)
    {
        ks::process::ProcessAffinitySnapshot affinitySnapshot;
        std::string detailText;
        if (!ks::process::QueryProcessAffinityState(
                static_cast<DWORD>(actionTarget.record.pid),
                &affinitySnapshot,
                &detailText))
        {
            affinityReadable = false;
            affinityReadDetailText = detailText;
            break;
        }
        ContextAffinityTargetState targetState;
        targetState.processId = static_cast<DWORD>(actionTarget.record.pid);
        targetState.snapshot = std::move(affinitySnapshot);
        hasHardConstrainedProcessor =
            hasHardConstrainedProcessor ||
            std::any_of(
                targetState.snapshot.processors.begin(),
                targetState.snapshot.processors.end(),
                [](const ks::process::LogicalProcessorState& processor)
                {
                    return processor.constrainedByHardAffinity;
                });
        if (affinityTargetStates->empty())
        {
            for (const ks::process::LogicalProcessorState& processor :
                 targetState.snapshot.processors)
            {
                commonProcessorCoordinates.push_back(
                    processor.coordinate);
            }
        }
        else
        {
            commonProcessorCoordinates.erase(
                std::remove_if(
                    commonProcessorCoordinates.begin(),
                    commonProcessorCoordinates.end(),
                    [&targetState](
                        const ks::process::LogicalProcessorCoordinate&
                            coordinate)
                    {
                        return std::none_of(
                            targetState.snapshot.processors.begin(),
                            targetState.snapshot.processors.end(),
                            [&coordinate](
                                const ks::process::LogicalProcessorState&
                                    processor)
                            {
                                return processor.coordinate == coordinate;
                            });
                    }),
                commonProcessorCoordinates.end());
        }
        affinityTargetStates->push_back(targetState);
    }
    ks::process::normalizeLogicalProcessorCoordinates(
        &commonProcessorCoordinates);
    const bool includeProcessorGroup =
        ks::process::logicalProcessorGroupCount(
            commonProcessorCoordinates) > 1U;
    affinitySubMenu->setToolTip(processContextText(
        includeProcessorGroup
            ? "process.menu.affinity.tooltip.multigroup"
            : "process.menu.affinity.tooltip",
        includeProcessorGroup
            ? QStringLiteral(
                "检测到多个 Windows Processor Group；按 Gx:Ly 切换 CPU Set，蓝色按钮表示已启用。")
            : QStringLiteral(
                "按 Lx 切换 CPU Set，蓝色按钮表示已启用。")));
    if (hasHardConstrainedProcessor)
    {
        affinitySubMenu->setToolTip(
            affinitySubMenu->toolTip() +
            QStringLiteral("\n") +
            processContextText(
                "process.menu.affinity.constraint_notice",
                QStringLiteral(
                    "部分处理器受现有 processor group/thread/Job/legacy affinity 约束，当前不可调度；对应按钮已禁用。")));
    }
    if (commonProcessorCoordinates.empty())
    {
        affinityReadable = false;
        if (affinityReadDetailText.empty())
        {
            affinityReadDetailText =
                "selected processes do not share an available logical processor coordinate";
        }
    }

    const auto affinityChanged = std::make_shared<bool>(false);
    if (!affinityReadable)
    {
        affinitySubMenu->setEnabled(false);
        affinitySubMenu->setToolTip(
            processContextText(
                "process.menu.affinity.unavailable",
                QStringLiteral("无法读取全部选中进程的 CPU 亲和性。")));
        kLogEvent affinityReadEvent;
        warn << affinityReadEvent
            << "[ProcessDock] context CPU affinity query failed, targetCount="
            << contextActionTargets.size()
            << ", detail="
            << (affinityReadDetailText.empty()
                ? "none"
                : affinityReadDetailText)
            << eol;
    }
    else
    {
        constexpr int affinityMatrixColumnCount = 6;
        const QString affinityCoreButtonStyle = ks::ui::BuildFlatButtonStyle()
            + QStringLiteral("QToolButton{min-width:42px;min-height:28px;padding:2px 6px;border-radius:4px;}")
            // 混合亲和性以独立实色底提示，保留已有三态业务属性。
            + QStringLiteral("QToolButton[affinityMixed=\"true\"]:enabled{"
                "background-color:palette(base);color:palette(text);}");

        const auto affinityCoordinates = std::make_shared<
            std::vector<ks::process::LogicalProcessorCoordinate>>(
                commonProcessorCoordinates);
        const auto affinityCoreButtons =
            std::make_shared<std::vector<QToolButton*>>(
                affinityCoordinates->size(),
                nullptr);
        const auto updateAffinityCoreButtons =
            [affinityTargetStates,
                affinityCoordinates,
                affinityCoreButtons]()
        {
            for (std::size_t processorIndex = 0U;
                 processorIndex < affinityCoreButtons->size();
                 ++processorIndex)
            {
                QToolButton* const coreButton =
                    (*affinityCoreButtons)[processorIndex];
                if (coreButton == nullptr)
                {
                    continue;
                }
                const ks::process::LogicalProcessorCoordinate coordinate =
                    (*affinityCoordinates)[processorIndex];
                bool availableForAll = !affinityTargetStates->empty();
                bool enabledForAll = !affinityTargetStates->empty();
                bool enabledForAny = false;
                for (const ContextAffinityTargetState& targetState : *affinityTargetStates)
                {
                    const auto processorIt = std::find_if(
                        targetState.snapshot.processors.begin(),
                        targetState.snapshot.processors.end(),
                        [&coordinate](
                            const ks::process::LogicalProcessorState&
                                processor)
                        {
                            return processor.coordinate == coordinate;
                        });
                    const bool availableForTarget =
                        processorIt != targetState.snapshot.processors.end() &&
                        processorIt->available;
                    const bool enabledForTarget =
                        availableForTarget && processorIt->selected;
                    availableForAll =
                        availableForAll && availableForTarget;
                    enabledForAll = enabledForAll && enabledForTarget;
                    enabledForAny = enabledForAny || enabledForTarget;
                }

                const QSignalBlocker signalBlocker(coreButton);
                coreButton->setEnabled(availableForAll);
                coreButton->setChecked(availableForAll && enabledForAll);
                coreButton->setProperty(
                    "affinityMixed",
                    availableForAll && enabledForAny && !enabledForAll);
                coreButton->style()->unpolish(coreButton);
                coreButton->style()->polish(coreButton);
                coreButton->update();
            }
        };

        for (std::size_t rowStart = 0U;
             rowStart < affinityCoordinates->size();
             rowStart += affinityMatrixColumnCount)
        {
            QWidgetAction* rowAction = new QWidgetAction(affinitySubMenu);
            QWidget* rowWidget = new QWidget(affinitySubMenu);
            QHBoxLayout* rowLayout = new QHBoxLayout(rowWidget);
            rowLayout->setContentsMargins(8, 3, 8, 3);
            rowLayout->setSpacing(6);
            const std::size_t rowEnd = std::min(
                rowStart + static_cast<std::size_t>(affinityMatrixColumnCount),
                affinityCoordinates->size());
            for (std::size_t processorIndex = rowStart;
                 processorIndex < rowEnd;
                 ++processorIndex)
            {
                const ks::process::LogicalProcessorCoordinate coordinate =
                    (*affinityCoordinates)[processorIndex];
                QToolButton* coreButton = new QToolButton(rowWidget);
                const auto topologyIt = std::find_if(
                    affinityTargetStates->front().snapshot.processors.begin(),
                    affinityTargetStates->front().snapshot.processors.end(),
                    [&coordinate](
                        const ks::process::LogicalProcessorState& processor)
                    {
                        return processor.coordinate == coordinate;
                    });
                const QString identityText = QString::fromStdString(
                    ks::process::processorDisplayIdentityText(
                        coordinate,
                        includeProcessorGroup));
                const QString topologyText =
                    topologyIt !=
                        affinityTargetStates->front().snapshot.processors.end()
                        ? QString::fromStdString(
                            topologyIt->topologyLabel)
                        : QString();
                coreButton->setText(
                    topologyText.isEmpty()
                        ? identityText
                        : identityText + QStringLiteral("\n") +
                            topologyText);
                coreButton->setCheckable(true);
                coreButton->setAutoRaise(false);
                coreButton->setFocusPolicy(Qt::NoFocus);
                QString processorToolTip = processContextText(
                        "process.menu.affinity.core_tooltip",
                        QStringLiteral("%1（%2）；点击切换全部选中进程的 CPU Set。"))
                        .arg(identityText, topologyText);
                bool constrainedForAnyTarget = false;
                bool unavailableForAnyTarget = false;
                for (const ContextAffinityTargetState& targetState :
                     *affinityTargetStates)
                {
                    const auto targetProcessorIt = std::find_if(
                        targetState.snapshot.processors.begin(),
                        targetState.snapshot.processors.end(),
                        [&coordinate](
                            const ks::process::LogicalProcessorState&
                                processor)
                        {
                            return processor.coordinate == coordinate;
                        });
                    if (targetProcessorIt ==
                        targetState.snapshot.processors.end())
                    {
                        unavailableForAnyTarget = true;
                        continue;
                    }
                    constrainedForAnyTarget =
                        constrainedForAnyTarget ||
                        targetProcessorIt->constrainedByHardAffinity;
                    unavailableForAnyTarget =
                        unavailableForAnyTarget ||
                        !targetProcessorIt->available;
                }
                if (constrainedForAnyTarget)
                {
                    processorToolTip += QStringLiteral("\n") +
                        processContextText(
                            "process.menu.affinity.constraint_tooltip",
                            QStringLiteral(
                                "受现有 processor group/thread/Job/legacy affinity 约束，CPU Sets 无法在当前状态下调度到此处理器。"));
                }
                else if (unavailableForAnyTarget)
                {
                    processorToolTip += QStringLiteral("\n") +
                        processContextText(
                            "process.menu.affinity.allocated_tooltip",
                            QStringLiteral(
                                "此 CPU Set 对至少一个选中进程不可用。"));
                }
                coreButton->setToolTip(processorToolTip);
                coreButton->setStyleSheet(affinityCoreButtonStyle);
                rowLayout->addWidget(coreButton);
                (*affinityCoreButtons)[processorIndex] = coreButton;
                connect(coreButton, &QToolButton::clicked, affinitySubMenu,
                    [affinitySubMenu,
                        affinityTargetStates,
                        affinityChanged,
                        updateAffinityCoreButtons,
                        coordinate,
                        coreButton](const bool enabled)
                    {
                        std::vector<ks::process::ProcessAffinityRule>
                            nextRules;
                        nextRules.reserve(affinityTargetStates->size());
                        for (const ContextAffinityTargetState& targetState :
                             *affinityTargetStates)
                        {
                            ks::process::ProcessAffinityRule nextRule;
                            if (targetState.snapshot.unrestricted)
                            {
                                for (const ks::process::LogicalProcessorState&
                                     processor :
                                     targetState.snapshot.processors)
                                {
                                    if (processor.available)
                                    {
                                        nextRule.processors.push_back(
                                            processor.coordinate);
                                    }
                                }
                            }
                            else
                            {
                                nextRule =
                                    ks::process::affinityRuleFromSnapshot(
                                        targetState.snapshot);
                            }

                            if (enabled)
                            {
                                nextRule.processors.push_back(coordinate);
                            }
                            else
                            {
                                nextRule.processors.erase(
                                    std::remove(
                                        nextRule.processors.begin(),
                                        nextRule.processors.end(),
                                        coordinate),
                                    nextRule.processors.end());
                            }
                            nextRule.selectAllAvailable = false;
                            ks::process::
                                normalizeLogicalProcessorCoordinates(
                                    &nextRule.processors);
                            if (nextRule.processors.empty())
                            {
                                const QSignalBlocker signalBlocker(
                                    coreButton);
                                coreButton->setChecked(true);
                                affinitySubMenu->setToolTip(
                                    processContextText(
                                        "process.menu.affinity.last_core",
                                        QStringLiteral(
                                            "至少保留一个可用逻辑处理器。")));
                                return;
                            }
                            nextRules.push_back(std::move(nextRule));
                        }

                        const QMessageBox::StandardButton confirmation =
                            QMessageBox::warning(
                                affinitySubMenu,
                                processContextText(
                                    "process.affinity.risk.title",
                                    QStringLiteral("CPU 亲和性风险")),
                                processContextText(
                                    "process.affinity.risk.apply",
                                    QStringLiteral(
                                        "即将应用跨处理器组/CPU Set 亲和性。可能显著降低性能，或与线程亲和性、Job 约束冲突；极端配置可能使进程无法调度或冻结，并丢失未保存数据。是否继续？")),
                                QMessageBox::Yes | QMessageBox::No,
                                QMessageBox::No);
                        if (confirmation != QMessageBox::Yes)
                        {
                            updateAffinityCoreButtons();
                            return;
                        }

                        bool allUpdated = true;
                        QStringList failedProcessDetails;
                        for (std::size_t targetIndex = 0U;
                             targetIndex < affinityTargetStates->size();
                             ++targetIndex)
                        {
                            ContextAffinityTargetState& targetState =
                                (*affinityTargetStates)[targetIndex];
                            std::string detailText;
                            if (ks::process::SetProcessAffinityRuleByPid(
                                    targetState.processId,
                                    nextRules[targetIndex],
                                    &detailText))
                            {
                                ks::process::ProcessAffinitySnapshot
                                    refreshedSnapshot;
                                if (ks::process::QueryProcessAffinityState(
                                        targetState.processId,
                                        &refreshedSnapshot,
                                        &detailText))
                                {
                                    targetState.snapshot =
                                        std::move(refreshedSnapshot);
                                    *affinityChanged = true;
                                    continue;
                                }
                            }
                            allUpdated = false;
                            failedProcessDetails << QStringLiteral("PID %1: %2")
                                .arg(targetState.processId)
                                .arg(QString::fromStdString(detailText));
                        }
                        if (!allUpdated)
                        {
                            const QString failureText = processContextText(
                                "process.menu.affinity.update_failed",
                                QStringLiteral(
                                    "CPU 亲和性更新未完全生效；详细信息已写入日志。"));
                            affinitySubMenu->setToolTip(failureText);
                            QMessageBox::warning(
                                affinitySubMenu,
                                processContextText(
                                    "process.menu.affinity",
                                    QStringLiteral("CPU 亲和性")),
                                failureText);
                        }
                        updateAffinityCoreButtons();

                        kLogEvent actionEvent;
                        (allUpdated ? info : warn) << actionEvent
                            << "[ProcessDock] 右键 CPU 亲和性更新, processor="
                            << ks::process::processorIdentityText(
                                coordinate)
                            << ", enabled="
                            << (enabled ? "true" : "false")
                            << ", targetCount="
                            << affinityTargetStates->size()
                            << ", allUpdated="
                            << (allUpdated ? "true" : "false")
                            << ", failed="
                            << (failedProcessDetails.isEmpty()
                                ? "none"
                                : failedProcessDetails
                                    .join(QStringLiteral(" | "))
                                    .toStdString())
                            << eol;
                    });
            }
            rowLayout->addStretch(1);
            rowAction->setDefaultWidget(rowWidget);
            affinitySubMenu->addAction(rowAction);
        }
        updateAffinityCoreButtons();
    }

    // 优先级二级菜单。
    QMenu* prioritySubMenu = contextMenu.addMenu(
        blueTintedIcon(":/Icon/process_priority.svg"),
        processContextText("process.menu.priority", QStringLiteral("设置进程优先级")));
    QAction* idlePriority = prioritySubMenu->addAction(blueTintedIcon(":/Icon/process_priority.svg"), "Idle");
    QAction* belowNormalPriority = prioritySubMenu->addAction(blueTintedIcon(":/Icon/process_priority.svg"), "Below Normal");
    QAction* normalPriority = prioritySubMenu->addAction(blueTintedIcon(":/Icon/process_priority.svg"), "Normal");
    QAction* aboveNormalPriority = prioritySubMenu->addAction(blueTintedIcon(":/Icon/process_priority.svg"), "Above Normal");
    QAction* highPriority = prioritySubMenu->addAction(blueTintedIcon(":/Icon/process_priority.svg"), "High");
    QAction* realtimePriority = prioritySubMenu->addAction(blueTintedIcon(":/Icon/process_priority.svg"), "Realtime");
    idlePriority->setData(0);
    belowNormalPriority->setData(1);
    normalPriority->setData(2);
    aboveNormalPriority->setData(3);
    highPriority->setData(4);
    realtimePriority->setData(5);

    // 完整性二级菜单：
    // - 读取右键目标（批量时取第一个目标）的 TokenIntegrityLevel；
    // - 用前缀圆点标出当前 RID，避免 Qt 平台 checkmark 在不同主题下不可见；
    // - 执行动作仍支持批量，所有选中进程都会尝试写入同一 Mandatory Label。
    QMenu* integritySubMenu = contextMenu.addMenu(
        blueTintedIcon(":/Icon/process_critical.svg"),
        processContextText("process.menu.integrity", QStringLiteral("完整性")));
    integritySubMenu->setToolTipsVisible(true);
    if (!contextIntegrityKnown && contextProcessRecord != nullptr)
    {
        integritySubMenu->setToolTip(QStringLiteral("当前完整性读取失败：%1")
            .arg(QString::fromStdString(contextIntegrityDetailText)));
    }
    for (const ProcessIntegrityLevelPreset& preset : ProcessIntegrityLevelPresets)
    {
        const bool isCurrentLevel = contextIntegrityKnown && contextIntegrityRid == preset.rid;
        QAction* integrityAction = integritySubMenu->addAction(
            blueTintedIcon(":/Icon/process_critical.svg"),
            QStringLiteral("%1 %2 - %3")
                .arg(isCurrentLevel ? QStringLiteral("●") : QStringLiteral(" "))
                .arg(QString::fromLatin1(preset.nameText))
                .arg(processContextText(
                    QStringLiteral("process.integrity.") + QString::fromLatin1(preset.nameText),
                    QString::fromUtf8(preset.detailText))));
        integrityAction->setData(static_cast<unsigned int>(preset.rid));
    }

    QAction* copyTokenAction = contextMenu.addAction(
        blueTintedIcon(":/Icon/process_critical.svg"),
        ks::i18n::sourceText(QStringLiteral("复制进程令牌（R0）…")));
    const bool tokenCopyTargetsValid = !contextActionTargets.empty() &&
        std::all_of(contextActionTargets.begin(), contextActionTargets.end(), [](const ProcessActionTarget& target) {
            return target.record.pid > 4U && target.record.creationTime100ns != 0ULL;
        });
    copyTokenAction->setEnabled(tokenCopyTargetsValid);
    copyTokenAction->setToolTip(ks::i18n::sourceText(QStringLiteral("从指定 PID 复制主令牌；目标必须具有真实创建时间且不能是系统进程。")));

    QAction* detailsAction = contextMenu.addAction(
        blueTintedIcon(":/Icon/process_details.svg"),
        processContextText("process.menu.details", QStringLiteral("进程详细信息")));
    detailsAction->setEnabled(!hasBatchSelection);
    contextMenu.addSeparator();
    QAction* uploadVirusTotalAction = ks::online_scan::addVirusTotalSandboxMenu(
        &contextMenu,
        this,
        [contextActionTargets]() -> ks::online_scan::SandboxUploadTarget
        {
            // 输入：右键菜单冻结的进程动作目标。
            // 处理：优先使用缓存 imagePath，若为空则交给 PID 解析兜底。
            // 返回：待上传文件路径和结果窗口来源说明。
            ks::online_scan::SandboxUploadTarget uploadTarget;
            if (contextActionTargets.empty())
            {
                return uploadTarget;
            }

            const ks::process::ProcessRecord& record = contextActionTargets.front().record;
            uploadTarget.filePath = QString::fromStdString(record.imagePath);
            uploadTarget.sourceText = QStringLiteral("进程列表 PID=%1 %2")
                .arg(record.pid)
                .arg(QString::fromStdString(record.processName));
            if (uploadTarget.filePath.trimmed().isEmpty() && record.pid != 0)
            {
                uploadTarget.filePath = QString::fromStdString(ks::process::QueryProcessPathByPid(record.pid));
            }
            return uploadTarget;
        });
    if (uploadVirusTotalAction != nullptr)
    {
        uploadVirusTotalAction->setEnabled(!contextActionTargets.empty());
    }

    m_contextMenuVisible = true;
    QAction* selectedAction = contextMenu.exec(globalPosition);
    m_contextMenuVisible = false;
    if (*affinityChanged)
    {
        // 亲和性矩阵按钮在子菜单存续期间直接写入，菜单关闭后再刷新列表，
        // 避免刷新过程重建右键绑定或导致展开中的矩阵提前收起。
        requestAsyncRefresh(true);
    }
    {
        if (selectedAction == nullptr)
        {
            clearContextActionBinding();
            return;
        }

        {
            kLogEvent logEvent;
            info << logEvent
                << "[ProcessDock] 右键菜单执行动作: " << selectedAction->text().toStdString()
                << eol;
        }

        if (areaRow != nullptr && (selectedAction == copyCellAction || selectedAction == copyRowAction))
        {
            QStringList fields;
            if (selectedAction == copyCellAction) fields.push_back(areaCellText.isNull()
                ? processTableData(*areaRow, areaColumn, Qt::DisplayRole).toString() : areaCellText);
            else for (int column = 0; column < static_cast<int>(TableColumn::Count); ++column)
                fields.push_back(processTableData(*areaRow, column, Qt::DisplayRole).toString());
            QApplication::clipboard()->setText(fields.join(QLatin1Char('\t')));
        }
        else if (selectedAction == copyCellAction) { copyCurrentCell(); }
        else if (selectedAction == copyRowAction) { copyCurrentRow(); }
        else if (selectedAction == terminateProcessAction) { executeTerminateProcessAction(); }
        else if (selectedAction == terminateAndDeleteImageAction) { executeTerminateAndDeleteImageAction(); }
        else if (selectedAction == terminateProcessTreeAction) { executeTerminateProcessTreeAction(); }
        else if (selectedAction == r0TerminateAction) { executeR0TerminateProcessAction(); }
        else if (selectedAction == r0TerminateTreeAction) { executeR0TerminateProcessTreeAction(); }
        // 可勾选项：exec() 返回时 Qt 已经把勾选态翻到了用户想要的那一边，
        // 所以 isChecked() 就是"用户要它变成什么"，不是"它原来是什么"。
        else if (selectedAction == r0SuspendToggleAction)
        {
            if (r0SuspendToggleAction->isChecked()) { executeR0SuspendProcessAction(); }
            else { executeR0ResumeProcessAction(); }
        }
        else if (selectedAction == r0SuspendSelectedAction) { executeR0SuspendProcessAction(); }
        else if (selectedAction == r0ResumeSelectedAction) { executeR0ResumeProcessAction(); }
        else if (selectedAction == dmaProcessOpAction || selectedAction == advancedDmaAction)
        {
            openDmaProcessOpWindow();
        }
        else if (selectedAction == advancedR0OnlyAction) { executeR0TerminateProcessAction(); }
        else if (selectedAction == advancedHvmOnlyAction)
        {
            executeHvmProcessDispositionAction(KSWORD_ARK_HVM_PROCESS_OP_TERMINATE);
        }
        // 成员判定而不是 !empty()：后者是个永真条件，会把它下面所有 else if
        // 分支（HVM 那几项就在后面）全吞掉，而菜单点不动不会报任何错。
        else if (std::find(advancedTerminateActions.begin(),
                           advancedTerminateActions.end(),
                           selectedAction) != advancedTerminateActions.end())
        {
            // 逐方法项：按下标找回它对应的那一条，只跑这一种。
            for (std::size_t methodIndex = 0;
                 methodIndex < advancedTerminateActions.size();
                 ++methodIndex)
            {
                if (selectedAction == advancedTerminateActions[methodIndex])
                {
                    executeSingleTerminateMethodAction(methodIndex);
                    break;
                }
            }
        }
        else if (selectedAction == hvmFreezeAction) {
            executeHvmProcessDispositionAction(
                KSWORD_ARK_HVM_PROCESS_OP_FREEZE);
        }
        else if (selectedAction == hvmTerminateAction) {
            executeHvmProcessDispositionAction(
                KSWORD_ARK_HVM_PROCESS_OP_TERMINATE);
        }
        else if (selectedAction == hvmReleaseAction) {
            executeHvmProcessDispositionAction(
                KSWORD_ARK_HVM_PROCESS_OP_RELEASE);
        }
        else if (selectedAction == hvmInjectAction) {
            executeHvmInjectAction(KSWORD_ARK_HVM_INJECT_OP_ARM);
        }
        else if (selectedAction == hvmInjectReleaseAction) {
            executeHvmInjectAction(KSWORD_ARK_HVM_INJECT_OP_RELEASE);
        }
        else if (selectedAction == r0HideUnlinkOnlyAction) {
            executeR0SetProcessHiddenAction(true, KSWORD_ARK_PROCESS_VISIBILITY_FLAG_UNLINK_ACTIVE_LIST);
        }
        else if (selectedAction == r0HidePatchPidOnlyAction) {
            executeR0SetProcessHiddenAction(true, KSWORD_ARK_PROCESS_VISIBILITY_FLAG_PATCH_UNIQUE_PID);
        }
        else if (selectedAction == r0HideLegacyBothAction) {
            executeR0SetProcessHiddenAction(true, KSWORD_ARK_PROCESS_VISIBILITY_FLAG_LEGACY_BOTH);
        }
        else if (selectedAction == r0UnhideProcessAction) { executeR0SetProcessHiddenAction(false); }
        else if (selectedAction == r0ClearHiddenProcessAction) { executeR0ClearProcessHiddenAction(); }
        else if (selectedAction == r0EnableBreakAction) { executeR0SetBreakOnTerminationAction(true); }
        else if (selectedAction == r0DisableBreakAction) { executeR0SetBreakOnTerminationAction(false); }
        else if (selectedAction == r0DisableApcAction) { executeR0DisableApcInsertionAction(); }
        else if (selectedAction == r0DkomCidRemoveAction) { executeR0DkomRemoveFromCidTableAction(); }
        else if (selectedAction == addR0ProtectAction && canAddR0ProtectTarget)
        {
            // 使用菜单弹出前冻结的 PID 与进程名，交给主窗口打开进程保护页预填草稿。
            emit requestFocusProcessProtectByCallback(
                protectTargetProcessId,
                protectTargetProcessName);
        }
        else if (selectedAction == screenInjectionSurfaceAction) { executeScreenInjectionSurfaceAction(); }
        else if (selectedAction == refreshPplLevelAction) { executeRefreshPplProtectionLevelAction(); }
        else if (selectedAction == suspendToggleAction)
        {
            if (suspendToggleAction->isChecked()) { executeSuspendAction(); }
            else { executeResumeAction(); }
        }
        else if (selectedAction == suspendSelectedAction) { executeSuspendAction(); }
        else if (selectedAction == resumeSelectedAction) { executeResumeAction(); }
        else if (selectedAction == efficiencyToggleAction)
        {
            executeSetEfficiencyModeAction(efficiencyToggleAction->isChecked());
        }
        else if (selectedAction == setCriticalAction) { executeSetCriticalAction(true); }
        else if (selectedAction == clearCriticalAction) { executeSetCriticalAction(false); }
        else if (selectedAction == openFolderAction) { executeOpenFolderAction(); }
        else if (selectedAction == openHandleAction) { executeFocusHandleAction(); }
        else if (selectedAction == openMemoryAction) { executeOpenMemoryOperationAction(); }
        else if (selectedAction == openNetworkAction) { executeFocusNetworkAction(); }
        else if (selectedAction == openWindowAction) { executeFocusWindowAction(); }
        else if (selectedAction == openMessageHooksAction && !contextActionTargets.empty())
        {
            executeOpenMessageHooksAction(contextActionTargets.front().record);
        }
        else if (selectedAction == injectionPageAction) { openSelectedProcessInjectionPage(); }
        else if (selectedAction == forceConsoleAction)
        {
            executeForceConsoleAction(contextActionTargets);
        }
        else if (selectedAction == scanHotkeyAction) { openSelectedProcessHotkeyScanner(); }
        else if (selectedAction == copyTokenAction) { executeCopyProcessTokenAction(); }
        else if (selectedAction == detailsAction) { openProcessDetailsPlaceholder(); }
        else if (selectedAction->parent() == prioritySubMenu)
        {
            executeSetPriorityAction(selectedAction->data().toInt());
        }
        else if (selectedAction->parent() == integritySubMenu)
        {
            const DWORD integrityRid = selectedAction->data().toUInt();
            executeSetProcessIntegrityAction(
                integrityRid,
                processIntegrityNameFromRid(integrityRid));
        }
        else if (selectedAction->parent() == r0PplLevelSubMenu)
        {
            const unsigned int levelValue = selectedAction->data().toUInt();
            if (levelValue > 0xFFU)
            {
                kLogEvent actionEvent;
                warn << actionEvent
                    << "[ProcessDock] R0 进程保护层级无效: levelValue="
                    << levelValue
                    << eol;
                showActionResultMessage(
                    QStringLiteral("R0设置进程保护层级"),
                    false,
                    std::string("invalid PPL level value"),
                    actionEvent);
                clearContextActionBinding();
                return;
            }

            executeR0SetPplProtectionAction(
                static_cast<std::uint8_t>(levelValue),
                selectedAction->text());
        }
    }
    clearContextActionBinding();
}

void ProcessDock::showHeaderContextMenu(const QPoint& localPosition)
{
    if (m_processTable == nullptr)
    {
        return;
    }

    QMenu columnMenu(this);
    columnMenu.setStyleSheet(KswordTheme::ContextMenuStyle());

    const int metricColumn = m_processTable->horizontalHeader()->logicalIndexAt(localPosition);
    QAction* networkRetryAction = nullptr;
    if (metricColumn == static_cast<int>(TableColumn::Net)) {
        auto* stateAction = columnMenu.addAction(m_networkCaptureStatus.isEmpty()
            ? ks::i18n::sourceText(QStringLiteral("正在准备网络统计")) : m_networkCaptureStatus.section(QLatin1Char('\n'), 0, 0));
        stateAction->setEnabled(false); stateAction->setToolTip(m_networkCaptureStatus);
        networkRetryAction = columnMenu.addAction(ks::i18n::sourceText(QStringLiteral("重启网络统计")));
        networkRetryAction->setEnabled(currentEtwCaptureDemand().RefreshAllowed());
        columnMenu.addSeparator();
    }
    QAction* areaAction = nullptr;
    if (isMetricAreaColumn(metricColumn)) {
        areaAction = columnMenu.addAction(ks::i18n::sourceText(QStringLiteral("矩形面积视图")));
        columnMenu.addSeparator();
    }

    // 顶部入口指向完整的“选择列”对话框：列数已经接近任务管理器的全量集合，
    // 只靠一次一项的右键菜单难以做批量增减。
    QAction* const chooserAction = columnMenu.addAction(
        processContextText("process.columns.menu.open_chooser", QStringLiteral("选择列...")));
    QAction* const resetAction = columnMenu.addAction(
        processContextText("process.columns.menu.reset_default", QStringLiteral("恢复默认列")));
    columnMenu.addSeparator();

    // 其余为逐列快捷勾选，保留原有的“点一下切一列”交互。
    std::vector<QAction*> columnActions;
    columnActions.reserve(static_cast<std::size_t>(TableColumn::Count));
    for (int columnIndex = 0; columnIndex < static_cast<int>(TableColumn::Count); ++columnIndex)
    {
        if (columnIndex == toColumnIndex(TableColumn::Ram))
        {
            continue;
        }
        QAction* toggleAction = columnMenu.addAction(
            translatedProcessHeader(columnIndex, ProcessTableHeaders.at(columnIndex)));
        toggleAction->setCheckable(true);
        toggleAction->setChecked(!m_processTable->isColumnHidden(columnIndex));
        toggleAction->setData(columnIndex);
        // 进程名列是行标识，不允许整列隐藏。
        toggleAction->setEnabled(columnIndex != toColumnIndex(TableColumn::Name));
        columnActions.push_back(toggleAction);
    }

    QAction* selectedAction = columnMenu.exec(QCursor::pos());
    if (selectedAction == nullptr)
    {
        return;
    }
    if (selectedAction == areaAction) { openMetricAreaWindow(metricColumn); return; }
    if (networkRetryAction && selectedAction == networkRetryAction) {
        stopProcessNetworkTrafficCapture(); ensureProcessNetworkTrafficCaptureStarted(); requestAsyncRefresh(true); return;
    }
    if (selectedAction == chooserAction)
    {
        showColumnChooserDialog();
        return;
    }
    if (selectedAction == resetAction)
    {
        resetProcessColumnsToViewDefault();
        return;
    }

    const int columnIndex = selectedAction->data().toInt();
    const bool shouldShow = selectedAction->isChecked();
    setProcessColumnVisible(columnIndex, shouldShow);

    kLogEvent logEvent;
    info << logEvent
        << "[ProcessDock] 列显示状态变更, column=" << columnIndex
        << ", header=" << ProcessTableHeaders.value(columnIndex).toStdString()
        << ", visible=" << (shouldShow ? "true" : "false")
        << eol;
}

void ProcessDock::copyCurrentCell()
{
    if (m_processTable == nullptr)
    {
        return;
    }

    int currentColumn = 0;
    if (QItemSelectionModel* selectionModel = m_processTable->selectionModel())
    {
        currentColumn = selectionModel->currentIndex().column();
    }
    currentColumn = std::clamp(currentColumn, 0, static_cast<int>(TableColumn::Count) - 1);

    const std::vector<QModelIndex> selectedRows = selectedProcessTableRowIndexes(true);
    QStringList cellTexts;
    cellTexts.reserve(static_cast<int>(selectedRows.size()));
    std::unordered_set<std::string> visitedIdentitySet;
    for (const QModelIndex& rowIndex : selectedRows)
    {
        const ProcessTableRow* tableRow = processTableRowForViewIndex(rowIndex);
        if (tableRow == nullptr)
        {
            continue;
        }
        if (!tableRow->identityKey.empty() && visitedIdentitySet.find(tableRow->identityKey) != visitedIdentitySet.end())
        {
            continue;
        }
        if (!tableRow->identityKey.empty())
        {
            visitedIdentitySet.insert(tableRow->identityKey);
        }

        const QModelIndex cellIndex = rowIndex.sibling(rowIndex.row(), currentColumn);
        cellTexts.push_back(cellIndex.data(Qt::DisplayRole).toString());
    }

    QApplication::clipboard()->setText(cellTexts.join("\n"));

    kLogEvent logEvent;
    dbg << logEvent
        << "[ProcessDock] 复制单元格, column=" << currentColumn
        << ", rowCount=" << cellTexts.size()
        << ", text=" << cellTexts.join("\\n").toStdString()
        << eol;
}

void ProcessDock::copyCurrentRow()
{
    if (m_processTable == nullptr)
    {
        return;
    }

    const std::vector<QModelIndex> selectedRows = selectedProcessTableRowIndexes(true);
    QStringList rowTexts;
    rowTexts.reserve(static_cast<int>(selectedRows.size()));
    std::unordered_set<std::string> visitedIdentitySet;
    for (const QModelIndex& rowIndex : selectedRows)
    {
        const ProcessTableRow* tableRow = processTableRowForViewIndex(rowIndex);
        if (tableRow == nullptr)
        {
            continue;
        }
        if (!tableRow->identityKey.empty() && visitedIdentitySet.find(tableRow->identityKey) != visitedIdentitySet.end())
        {
            continue;
        }
        if (!tableRow->identityKey.empty())
        {
            visitedIdentitySet.insert(tableRow->identityKey);
        }

        QStringList rowFields;
        rowFields.reserve(static_cast<int>(TableColumn::Count));
        for (int columnIndex = 0; columnIndex < static_cast<int>(TableColumn::Count); ++columnIndex)
        {
            const QModelIndex cellIndex = rowIndex.sibling(rowIndex.row(), columnIndex);
            rowFields.push_back(cellIndex.data(Qt::DisplayRole).toString());
        }
        rowTexts.push_back(rowFields.join("\t"));
    }
    QApplication::clipboard()->setText(rowTexts.join("\n"));

    kLogEvent logEvent;
    dbg << logEvent
        << "[ProcessDock] 复制整行, rowCount=" << rowTexts.size()
        << ", text=" << rowTexts.join("\\n").toStdString()
        << eol;
}


void ProcessDock::bindContextActionToIndex(const QModelIndex& clickedIndex)
{
    clearContextActionBinding();
    if (m_processTable == nullptr)
    {
        return;
    }

    // 右键动作绑定：
    // - 优先绑定当前所有选中行，让菜单动作天然支持 Ctrl 复选批量操作；
    // - 如果当前没有选中行，则退化为右键点中的单行。
    const std::vector<QModelIndex> selectedRows = selectedProcessTableRowIndexes(true);
    std::vector<QModelIndex> effectiveRows = selectedRows;
    if (effectiveRows.empty() && clickedIndex.isValid())
    {
        effectiveRows.push_back(clickedIndex.sibling(clickedIndex.row(), 0));
    }

    std::unordered_set<std::string> visitedIdentitySet;
    for (const QModelIndex& rowIndex : effectiveRows)
    {
        const ProcessTableRow* tableRow = processTableRowForViewIndex(rowIndex);
        if (tableRow == nullptr)
        {
            continue;
        }
        if (tableRow->rowKind == ProcessTableRowKind::ApplicationAggregate)
        {
            // 仅供高危动作确认框说明“聚合行已展开为多个进程”，不影响目标收集。
            m_contextActionIncludesAggregateRow = true;
        }
        appendProcessActionTargetsFromTableRow(*tableRow, m_contextActionRecords, visitedIdentitySet);
    }

    if (m_contextActionRecords.empty())
    {
        return;
    }

    m_contextActionIdentityKey = m_contextActionRecords.front().identityKey;
    m_contextActionRecord = m_contextActionRecords.front().record;
    m_hasContextActionRecord = true;
}

void ProcessDock::clearContextActionBinding()
{
    m_contextActionIdentityKey.clear();
    m_contextActionRecords.clear();
    m_contextActionIncludesAggregateRow = false;
    m_hasContextActionRecord = false;
    m_contextMenuVisible = false;
}

bool ProcessDock::actionSelectionIncludesApplicationAggregate() const
{
    // 右键菜单期间以冻结的绑定为准；快捷键等无绑定路径按当前表格选择判断。
    if (!m_contextActionRecords.empty())
    {
        return m_contextActionIncludesAggregateRow;
    }
    if (m_processTable == nullptr)
    {
        return false;
    }

    const std::vector<QModelIndex> selectedRows = selectedProcessTableRowIndexes(true);
    for (const QModelIndex& rowIndex : selectedRows)
    {
        const ProcessTableRow* tableRow = processTableRowForViewIndex(rowIndex);
        if (tableRow != nullptr && tableRow->rowKind == ProcessTableRowKind::ApplicationAggregate)
        {
            return true;
        }
    }
    return false;
}

QString ProcessDock::buildProcessActionTargetDescription(
    const std::vector<ProcessActionTarget>& actionTargets) const
{
    // kMaxListedTargets：确认框最多逐个列出的进程数，其余以“等共 N 个”概括。
    constexpr std::size_t kMaxListedTargets = 10U;
    QStringList targetTextList;
    for (std::size_t targetIndex = 0;
         targetIndex < actionTargets.size() && targetIndex < kMaxListedTargets;
         ++targetIndex)
    {
        const ks::process::ProcessRecord& record = actionTargets[targetIndex].record;
        const QString processName = QString::fromStdString(record.processName).trimmed();
        targetTextList.push_back(processName.isEmpty()
            ? QStringLiteral("PID %1").arg(record.pid)
            : QStringLiteral("%1 (PID %2)").arg(processName, QString::number(record.pid)));
    }

    // 多参数 arg 一次替换，避免进程名里的 “%N” 被后续 arg 误替换。
    const QString targetCountText = QString::number(static_cast<qulonglong>(actionTargets.size()));
    const QString joinedTargetText = targetTextList.join(QStringLiteral(", "));
    QString description = actionTargets.size() > kMaxListedTargets
        ? ks::i18n::sourceText(QStringLiteral("%1 等共 %2 个进程")).arg(joinedTargetText, targetCountText)
        : ks::i18n::sourceText(QStringLiteral("%1 个进程：%2")).arg(targetCountText, joinedTargetText);
    if (actionSelectionIncludesApplicationAggregate())
    {
        description += QLatin1Char('\n');
        description += ks::i18n::sourceText(QStringLiteral(
            "选中项包含应用聚合行，操作会作用于其展开后的全部 %1 个进程。")).arg(targetCountText);
    }
    return description;
}

std::string ProcessDock::selectedIdentityKey() const
{
    if (!m_contextActionIdentityKey.empty())
    {
        return m_contextActionIdentityKey;
    }

    if (m_processTable == nullptr)
    {
        return std::string();
    }

    if (QItemSelectionModel* selectionModel = m_processTable->selectionModel())
    {
        const QModelIndex currentIndex = selectionModel->currentIndex();
        const ProcessTableRow* tableRow = processTableRowForViewIndex(currentIndex);
        if (tableRow != nullptr && tableRow->rowKind == ProcessTableRowKind::Process)
        {
            return tableRow->identityKey;
        }
        if (tableRow != nullptr &&
            tableRow->rowKind == ProcessTableRowKind::ApplicationAggregate &&
            tableRow->actionIdentityKeys.size() == 1U)
        {
            return tableRow->actionIdentityKeys.front();
        }
    }
    return std::string();
}

ks::process::ProcessRecord* ProcessDock::selectedRecord()
{
    const std::string identityKey = selectedIdentityKey();
    if (identityKey.empty())
    {
        return nullptr;
    }

    auto cacheIt = m_cacheByIdentity.find(identityKey);
    if (cacheIt == m_cacheByIdentity.end())
    {
        if (m_hasContextActionRecord)
        {
            return &m_contextActionRecord;
        }
        return nullptr;
    }
    return &cacheIt->second.record;
}

std::vector<ProcessDock::ProcessActionTarget> ProcessDock::selectedActionTargets() const
{
    // 右键菜单弹出期间优先使用冻结的动作绑定，避免刷新或选择变化影响执行对象。
    if (!m_contextActionRecords.empty())
    {
        return m_contextActionRecords;
    }

    std::vector<ProcessActionTarget> actionTargets;
    std::unordered_set<std::string> visitedIdentitySet;

    if (m_processTable != nullptr)
    {
        const std::vector<QModelIndex> selectedRows = selectedProcessTableRowIndexes(true);
        for (const QModelIndex& rowIndex : selectedRows)
        {
            const ProcessTableRow* tableRow = processTableRowForViewIndex(rowIndex);
            if (tableRow == nullptr)
            {
                continue;
            }
            appendProcessActionTargetsFromTableRow(*tableRow, actionTargets, visitedIdentitySet);
        }
    }

    return actionTargets;
}

std::vector<ProcessDock::ProcessActionTarget> ProcessDock::processTreeActionTargets() const
{
    // 进程树识别只读取 R3 刷新写入的主进程缓存：
    // - 不读取 R0 cross-view 或 R0-only 行，避免内核枚举结果改变父子关系；
    // - 仅保留最新轮仍存活的记录，避免退出进程或 PID 复用污染树目标。
    std::unordered_map<std::uint32_t, std::vector<ProcessActionTarget>> childrenByParentPid;
    childrenByParentPid.reserve(m_cacheByIdentity.size());
    for (const auto& cachePair : m_cacheByIdentity)
    {
        const CacheEntry& cacheEntry = cachePair.second;
        if (cacheEntry.isExitedInLatestRound || cacheEntry.record.pid == 0U)
        {
            continue;
        }

        ProcessActionTarget snapshotTarget{};
        snapshotTarget.identityKey = cachePair.first;
        snapshotTarget.record = cacheEntry.record;
        childrenByParentPid[snapshotTarget.record.parentPid].push_back(std::move(snapshotTarget));
    }

    // 固定同一父节点的遍历顺序，保证同一份 R3 快照每次生成的动作列表一致。
    for (auto& childPair : childrenByParentPid)
    {
        std::vector<ProcessActionTarget>& childTargets = childPair.second;
        std::sort(childTargets.begin(), childTargets.end(), [](const ProcessActionTarget& left, const ProcessActionTarget& right)
        {
            if (left.record.pid != right.record.pid)
            {
                return left.record.pid < right.record.pid;
            }
            return left.identityKey < right.identityKey;
        });
    }

    const std::vector<ProcessActionTarget> selectedTargets = selectedActionTargets();
    std::vector<ProcessActionTarget> pendingTargets;
    pendingTargets.reserve(m_cacheByIdentity.size());
    std::unordered_set<std::uint32_t> scheduledPidSet;
    scheduledPidSet.reserve(m_cacheByIdentity.size());

    // 选中根也必须存在于 R3 主缓存，R0-only 行不会被当作进程树根。
    for (const ProcessActionTarget& selectedTarget : selectedTargets)
    {
        const auto cacheIt = m_cacheByIdentity.find(selectedTarget.identityKey);
        if (cacheIt == m_cacheByIdentity.end() ||
            cacheIt->second.isExitedInLatestRound ||
            cacheIt->second.record.pid == 0U)
        {
            continue;
        }

        const std::uint32_t processId = cacheIt->second.record.pid;
        if (!scheduledPidSet.insert(processId).second)
        {
            continue;
        }

        ProcessActionTarget rootTarget{};
        rootTarget.identityKey = cacheIt->first;
        rootTarget.record = cacheIt->second.record;
        pendingTargets.push_back(std::move(rootTarget));
    }

    std::vector<ProcessActionTarget> treeTargets;
    treeTargets.reserve(pendingTargets.size());
    for (std::size_t pendingIndex = 0U; pendingIndex < pendingTargets.size(); ++pendingIndex)
    {
        ProcessActionTarget currentTarget = pendingTargets[pendingIndex];
        treeTargets.push_back(currentTarget);

        const auto childIt = childrenByParentPid.find(currentTarget.record.pid);
        if (childIt == childrenByParentPid.end())
        {
            continue;
        }

        for (const ProcessActionTarget& childTarget : childIt->second)
        {
            if (scheduledPidSet.insert(childTarget.record.pid).second)
            {
                pendingTargets.push_back(childTarget);
            }
        }
    }

    return treeTargets;
}

void ProcessDock::clearProcessTableSelection()
{
    if (m_processTable == nullptr || m_contextMenuVisible)
    {
        return;
    }

    // hadSelectionState：
    // - 既检查 Qt 当前选择，也检查跨刷新追踪 key；
    // - 避免没有选择时反复刷新图表和 viewport。
    const bool hadSelectionState =
        !selectedProcessTableRowIndexes(true).empty() ||
        !m_trackedSelectedIdentityKey.empty() ||
        !m_trackedSelectedIdentityKeys.empty();
    if (!hadSelectionState)
    {
        return;
    }

    // 清空 Qt 选择模型：
    // - 阻断中间信号，防止 selectionChanged 在 currentIndex 尚未清空时重新写回追踪 key；
    // - 后续手动刷新活动图，保证 UI 状态只更新一次。
    {
        QSignalBlocker tableSignalBlocker(m_processTable);
        if (QItemSelectionModel* selectionModel = m_processTable->selectionModel())
        {
            QSignalBlocker selectionSignalBlocker(selectionModel);
            selectionModel->clear();
        }
        m_processTable->setCurrentIndex(QModelIndex());
    }

    // 清空 ProcessDock 自己的跨刷新选择缓存，让活动图 selectionKeys 为空并回到整体曲线。
    m_trackedSelectedIdentityKey.clear();
    m_trackedSelectedIdentityKeys.clear();
    m_trackedSelectedColumn = 0;
    clearContextActionBinding();

    refreshProcessActivityChart();
    if (m_activityTimelineSlider != nullptr && !m_activitySamples.empty())
    {
        previewProcessActivitySnapshotForIndex(m_activityTimelineSlider->value());
    }
    m_processTable->viewport()->update();

    kLogEvent logEvent;
    dbg << logEvent
        << "[ProcessDock] 已清空进程表选择，活动图切换为整体视图。"
        << eol;
}

void ProcessDock::syncTrackedSelectionFromTable()
{
    if (m_processTable == nullptr || m_contextMenuVisible)
    {
        return;
    }

    std::vector<std::string> selectedIdentityKeys;
    std::unordered_set<std::string> visitedIdentitySet;
    const std::vector<QModelIndex> selectedRows = selectedProcessTableRowIndexes(false);
    selectedIdentityKeys.reserve(selectedRows.size());

    for (const QModelIndex& rowIndex : selectedRows)
    {
        const ProcessTableRow* tableRow = processTableRowForViewIndex(rowIndex);
        const std::string selectionKey = tableRow != nullptr
            ? processTableSelectionKey(*tableRow) : std::string();
        if (selectionKey.empty())
        {
            continue;
        }
        if (!visitedIdentitySet.insert(selectionKey).second)
        {
            continue;
        }
        selectedIdentityKeys.push_back(selectionKey);
    }

    const QModelIndex currentIndex = m_processTable->selectionModel() != nullptr
        ? m_processTable->selectionModel()->currentIndex()
        : QModelIndex();
    const ProcessTableRow* currentRow = processTableRowForViewIndex(currentIndex);
    const std::string currentSelectionKey = currentRow != nullptr
        ? processTableSelectionKey(*currentRow) : std::string();
    if (!currentSelectionKey.empty())
    {
        m_trackedSelectedIdentityKey = currentSelectionKey;
        if (visitedIdentitySet.find(currentSelectionKey) == visitedIdentitySet.end())
        {
            selectedIdentityKeys.push_back(currentSelectionKey);
        }
    }
    else
    {
        m_trackedSelectedIdentityKey.clear();
    }

    m_trackedSelectedIdentityKeys = std::move(selectedIdentityKeys);
}

void ProcessDock::dispatchProcessActionTargetsInParallel(
    const QString& actionTitle,
    const std::vector<ProcessActionTarget>& actionTargets,
    const std::function<bool(const ProcessActionTarget&, std::string*)>& actionInvoker,
    const bool refreshWhenAnySucceeded,
    const bool forceAsyncWithTimeout,
    const bool requireVerifiedProcessIdentity)
{
    // 参数检查：没有目标或没有执行体时直接记录并返回。
    if (actionTargets.empty() || !actionInvoker)
    {
        kLogEvent logEvent;
        warn << logEvent
            << "[ProcessDock] 批量动作被忽略：目标为空或执行体为空, title="
            << actionTitle.toStdString()
            << eol;
        return;
    }

    // 需要 R3 身份校验的动作先验证 PID + 创建时间，并将查询句柄保持至
    // actionInvoker 返回。R0 结束进程改由驱动在已引用的 EPROCESS 上校验创建时间。
    const auto invokeAction = [actionInvoker, requireVerifiedProcessIdentity](
        const ProcessActionTarget& actionTarget,
        std::string* const detailTextOut) -> bool
    {
        if (!requireVerifiedProcessIdentity || actionTarget.isKernelOnly)
        {
            return actionInvoker(actionTarget, detailTextOut);
        }

        HANDLE rawIdentityHandle = nullptr;
        std::string identityDetailText;
        if (!acquireProcessActionIdentityHold(
                actionTarget.record.pid,
                actionTarget.record.creationTime100ns,
                &rawIdentityHandle,
                &identityDetailText))
        {
            if (detailTextOut != nullptr)
            {
                *detailTextOut = identityDetailText;
            }
            return false;
        }

        ScopedProcessActionHandle identityHandle(rawIdentityHandle);
        return actionInvoker(actionTarget, detailTextOut);
    };

    // R3 结束进程包含外部调试器和会话管理回退，单目标也必须异步执行。
    // 其它动作沿用原单目标同步语义，避免扩大本次改动范围。
    if (actionTargets.size() == 1U && !forceAsyncWithTimeout)
    {
        std::string detailText;
        const bool actionOk = invokeAction(actionTargets.front(), &detailText);
        kLogEvent actionEvent;
        (actionOk ? info : err) << actionEvent
            << "[ProcessDock] 单进程动作完成, title=" << actionTitle.toStdString()
            << ", pid=" << actionTargets.front().record.pid
            << ", ok=" << (actionOk ? "true" : "false")
            << ", detail=" << (detailText.empty() ? "无附加信息" : detailText)
            << eol;
        showActionResultMessage(actionTitle, actionOk, detailText, actionEvent);
        if (actionOk && refreshWhenAnySucceeded)
        {
            requestAsyncRefresh(true);
        }
        clearContextActionBinding();
        return;
    }

    // 批量动作：每个 PID 独立线程执行，避免一个目标卡住后阻塞后续目标。
    static constexpr int kProcessActionTimeoutMs = 15000;
    QPointer<ProcessDock> guard(this);
    const QString localActionTitle = actionTitle;
    const std::size_t targetCount = actionTargets.size();
    const auto finishedCounter = std::make_shared<std::atomic_size_t>(0U);
    const auto anySucceeded = std::make_shared<std::atomic_bool>(false);
    kLogEvent startEvent;
    info << startEvent
        << "[ProcessDock] 启动批量动作, title=" << localActionTitle.toStdString()
        << ", targetCount=" << targetCount
        << eol;

    for (const ProcessActionTarget& actionTarget : actionTargets)
    {
        // resultReported 用途：在“正常完成”和“超时看门狗”之间只允许一方回填 UI。
        // 超时后的迟到结果仍写日志和参与刷新统计，但不能覆盖已报告的失败结论。
        std::shared_ptr<std::atomic_bool> resultReported;
        if (forceAsyncWithTimeout)
        {
            resultReported = std::make_shared<std::atomic_bool>(false);
            QTimer::singleShot(
                kProcessActionTimeoutMs,
                this,
                [guard, localActionTitle, actionTarget, resultReported]()
                {
                    bool expected = false;
                    if (!resultReported->compare_exchange_strong(
                        expected,
                        true,
                        std::memory_order_acq_rel))
                    {
                        return;
                    }

                    const std::string timeoutDetail =
                        "process action timed out after 15000 ms; target may be PPL-protected or a system API is blocked";
                    kLogEvent timeoutEvent;
                    err << timeoutEvent
                        << "[ProcessDock] 进程动作超时, title="
                        << localActionTitle.toStdString()
                        << ", pid="
                        << actionTarget.record.pid
                        << ", detail="
                        << timeoutDetail
                        << eol;

                    if (guard != nullptr)
                    {
                        guard->showActionResultMessage(
                            localActionTitle,
                            false,
                            timeoutDetail,
                            timeoutEvent);
                    }
                });
        }

        std::thread([
            guard,
            localActionTitle,
            actionTarget,
            invokeAction,
            refreshWhenAnySucceeded,
            targetCount,
            finishedCounter,
            anySucceeded,
            resultReported]()
        {
            std::string detailText;
            const bool actionOk = invokeAction(actionTarget, &detailText);
            const std::string normalizedDetailText = detailText.empty() ? "无附加信息" : detailText;
            if (actionOk)
            {
                anySucceeded->store(true, std::memory_order_relaxed);
            }
            const std::size_t finishedCount =
                finishedCounter->fetch_add(1U, std::memory_order_acq_rel) + 1U;
            const bool allTargetsFinished = (finishedCount >= targetCount);

            kLogEvent threadEvent;
            (actionOk ? info : err) << threadEvent
                << "[ProcessDock] 批量动作单目标完成, title=" << localActionTitle.toStdString()
                << ", pid=" << actionTarget.record.pid
                << ", identity=" << actionTarget.identityKey
                << ", ok=" << (actionOk ? "true" : "false")
                << ", detail=" << normalizedDetailText
                << eol;

            bool reportCompletion = true;
            if (resultReported != nullptr)
            {
                bool expected = false;
                reportCompletion = resultReported->compare_exchange_strong(
                    expected,
                    true,
                    std::memory_order_acq_rel);
            }
            if (!reportCompletion)
            {
                kLogEvent lateResultEvent;
                warn << lateResultEvent
                    << "[ProcessDock] 进程动作在超时提示后返回, title="
                    << localActionTitle.toStdString()
                    << ", pid="
                    << actionTarget.record.pid
                    << ", ok="
                    << (actionOk ? "true" : "false")
                    << ", detail="
                    << normalizedDetailText
                    << eol;
            }

            if (guard == nullptr)
            {
                return;
            }

            if (reportCompletion)
            {
                QMetaObject::invokeMethod(guard, [guard, localActionTitle, actionOk, detailText]()
                {
                    if (guard == nullptr)
                    {
                        return;
                    }

                    kLogEvent uiEvent;
                    guard->showActionResultMessage(localActionTitle, actionOk, detailText, uiEvent);
                }, Qt::QueuedConnection);
            }

            if (!allTargetsFinished || guard == nullptr)
            {
                return;
            }

            QMetaObject::invokeMethod(guard, [guard, localActionTitle, refreshWhenAnySucceeded, anySucceeded]()
            {
                if (guard == nullptr)
                {
                    return;
                }

                if (refreshWhenAnySucceeded && anySucceeded->load(std::memory_order_relaxed))
                {
                    kLogEvent refreshEvent;
                    info << refreshEvent
                        << "[ProcessDock] 批量动作全部完成，触发一次刷新, title="
                        << localActionTitle.toStdString()
                        << eol;
                    guard->requestAsyncRefresh(true);
                }
            }, Qt::QueuedConnection);
        }).detach();
    }

    // 保持 R3 单目标动作的上下文清理时机，防止后台执行期间右键绑定指向旧行。
    if (forceAsyncWithTimeout && actionTargets.size() == 1U)
    {
        clearContextActionBinding();
    }
}

QString ProcessDock::formatColumnText(const ks::process::ProcessRecord& processRecord, const TableColumn column, const int depth)
{
    switch (column)
    {
    case TableColumn::Name:
        Q_UNUSED(depth);
        return QString::fromStdString(processRecord.processName);
    case TableColumn::Pid:
        return QString::number(processRecord.pid);
    case TableColumn::Cpu:
        // CPU 改为两位小数，避免低占用进程全部显示 0.0 的视觉误差。
        return QString::number(processRecord.cpuPercent, 'f', 2) + "%";
    case TableColumn::Ram:
        return processContextText("process.table.cell.ram", QStringLiteral("使用 %1 MB / 申请 %2 MB"))
            .arg(processRecord.workingSetMB, 0, 'f', 1)
            .arg(processRecord.ramMB, 0, 'f', 1);
    case TableColumn::Disk:
        return QString::number(processRecord.diskMBps, 'f', 2) + " MB/s";
    case TableColumn::Gpu:
        return QString::number(processRecord.gpuPercent, 'f', 1) + "%";
    case TableColumn::Net:
        if (!processRecord.networkUsageKnown) return QStringLiteral("N/A");
        return QStringLiteral("↓%1 / ↑%2 KB/s")
            .arg(processRecord.netRxKBps, 0, 'f', 2)
            .arg(processRecord.netTxKBps, 0, 'f', 2);
    case TableColumn::Signature:
        // 显示“厂家 + 可信状态”文本，未填充时显示 Unknown。
        return QString::fromStdString(processRecord.signatureState.empty() ? "Unknown" : processRecord.signatureState);
    case TableColumn::Path:
        return QString::fromStdString(processRecord.imagePath.empty() ? "-" : processRecord.imagePath);
    case TableColumn::ParentPid:
        return QString::number(processRecord.parentPid);
    case TableColumn::CommandLine:
        return QString::fromStdString(processRecord.commandLine.empty() ? "-" : processRecord.commandLine);
    case TableColumn::User:
        return QString::fromStdString(processRecord.userName.empty() ? "-" : processRecord.userName);
    case TableColumn::StartTime:
        return QString::fromStdString(processRecord.startTimeText);
    case TableColumn::IsAdmin:
        // 用方块 + 文本表示管理员状态（颜色在重建表格时设置）。
        return processRecord.isAdmin
            ? processContextText("process.table.cell.admin_yes", QStringLiteral("■ 是"))
            : processContextText("process.table.cell.admin_no", QStringLiteral("■ 否"));
    case TableColumn::PplLevel:
        // PPL 保护级别枚举只由用户手动刷新，不从缓存继承。
        if (!processRecord.protectionLevelKnown)
        {
            return QStringLiteral("未手动刷新");
        }
        return QString::fromStdString(processRecord.protectionLevelText.empty()
            ? "Unknown"
            : processRecord.protectionLevelText);
    case TableColumn::Protection:
        if ((processRecord.r0FieldFlags & KSWORD_ARK_PROCESS_FIELD_PROTECTION_PRESENT) == 0U)
        {
            return QStringLiteral("-");
        }
        return byteHexText(processRecord.r0Protection);
    case TableColumn::Ppl:
        if ((processRecord.r0FieldFlags & KSWORD_ARK_PROCESS_FIELD_PROTECTION_PRESENT) == 0U)
        {
            return QStringLiteral("-");
        }
        return processProtectionText(processRecord.r0Protection);
    case TableColumn::HandleCount:
        return QString::number(processRecord.handleCount);
    case TableColumn::HandleTable:
        return processPointerText(
            (processRecord.r0FieldFlags & KSWORD_ARK_PROCESS_FIELD_OBJECT_TABLE_AVAILABLE) != 0U,
            processRecord.r0ObjectTableAddress);
    case TableColumn::SectionObject:
        return processPointerText(
            (processRecord.r0FieldFlags & KSWORD_ARK_PROCESS_FIELD_SECTION_OBJECT_AVAILABLE) != 0U,
            processRecord.r0SectionObjectAddress);
    case TableColumn::R0Status:
        return processR0StatusText(processRecord.r0Status);

    // ======== 任务管理器“详细信息”页对齐列 ========
    // 统一原则：字段未采集或系统不提供时显示占位符，不用 0 冒充真实值。
    case TableColumn::PackageName:
        if (!processRecord.packageNameKnown)
        {
            return ProcessColumnUnavailableText;
        }
        // 非打包进程在任务管理器里同样是空白，这里用占位符明确表达“不属于任何程序包”。
        return processRecord.packageFullName.empty()
            ? ProcessColumnUnavailableText
            : QString::fromStdString(processRecord.packageFullName);
    case TableColumn::Status:
        if (!processRecord.processStateKnown)
        {
            return ProcessColumnUnavailableText;
        }
        return processRecord.processSuspended
            ? processContextText("process.table.cell.status_suspended", QStringLiteral("已挂起"))
            : processContextText("process.table.cell.status_running", QStringLiteral("正在运行"));
    case TableColumn::SessionId:
        return QString::number(processRecord.sessionId);
    case TableColumn::JobObject:
        // 作业对象 ID 没有公开查询接口；这里如实区分“不在作业中(0)”与“归属某个作业”。
        if (!processRecord.jobObjectKnown)
        {
            return ProcessColumnUnavailableText;
        }
        return processRecord.inJobObject
            ? processContextText("process.table.cell.job_object_member", QStringLiteral("归属作业"))
            : QStringLiteral("0");
    case TableColumn::CpuTime:
        return processCpuTimeText(processRecord.rawCpuTime100ns);
    case TableColumn::CycleTime:
        return processRecord.cycleTimeKnown
            ? processGroupedNumberText(processRecord.cycleTime)
            : ProcessColumnUnavailableText;
    case TableColumn::WorkingSet:
        return processMegabyteText(processRecord.rawWorkingSetBytes);
    case TableColumn::PeakWorkingSet:
        return processRecord.memoryDetailKnown
            ? processKilobyteText(processRecord.peakWorkingSetBytes)
            : ProcessColumnUnavailableText;
    case TableColumn::WorkingSetDelta:
        return processSignedKilobyteText(processRecord.workingSetDeltaBytes);
    case TableColumn::ActivePrivateWorkingSet:
        return processRecord.privateWorkingSetKnown
            ? processKilobyteText(processRecord.activePrivateWorkingSetBytes)
            : ProcessColumnUnavailableText;
    case TableColumn::PrivateWorkingSet:
        return processRecord.privateWorkingSetKnown
            ? processKilobyteText(processRecord.privateWorkingSetBytes)
            : ProcessColumnUnavailableText;
    case TableColumn::SharedWorkingSet:
        return processRecord.privateWorkingSetKnown
            ? processKilobyteText(processRecord.sharedWorkingSetBytes)
            : ProcessColumnUnavailableText;
    case TableColumn::CommitSize:
        return processRecord.memoryDetailKnown
            ? processMegabyteText(processRecord.commitSizeBytes)
            : ProcessColumnUnavailableText;
    case TableColumn::PagedPool:
        return processRecord.memoryDetailKnown
            ? processKilobyteText(processRecord.pagedPoolBytes)
            : ProcessColumnUnavailableText;
    case TableColumn::NonPagedPool:
        return processRecord.memoryDetailKnown
            ? processKilobyteText(processRecord.nonPagedPoolBytes)
            : ProcessColumnUnavailableText;
    case TableColumn::PageFaults:
        return processRecord.memoryDetailKnown
            ? processGroupedNumberText(processRecord.pageFaultCount)
            : ProcessColumnUnavailableText;
    case TableColumn::PageFaultDelta:
        return processRecord.memoryDetailKnown
            ? processGroupedSignedNumberText(processRecord.pageFaultDeltaCount)
            : ProcessColumnUnavailableText;
    case TableColumn::BasePriority:
        return QString::number(processRecord.basePriority);
    case TableColumn::ThreadCount:
        return QString::number(processRecord.threadCount);
    case TableColumn::UserObjects:
        return processRecord.guiResourceKnown
            ? processGroupedNumberText(processRecord.userObjectCount)
            : ProcessColumnUnavailableText;
    case TableColumn::GdiObjects:
        return processRecord.guiResourceKnown
            ? processGroupedNumberText(processRecord.gdiObjectCount)
            : ProcessColumnUnavailableText;
    case TableColumn::IoReads:
        return processRecord.ioDetailKnown
            ? processGroupedNumberText(processRecord.ioReadOperationCount)
            : ProcessColumnUnavailableText;
    case TableColumn::IoWrites:
        return processRecord.ioDetailKnown
            ? processGroupedNumberText(processRecord.ioWriteOperationCount)
            : ProcessColumnUnavailableText;
    case TableColumn::IoOther:
        return processRecord.ioDetailKnown
            ? processGroupedNumberText(processRecord.ioOtherOperationCount)
            : ProcessColumnUnavailableText;
    case TableColumn::IoReadBytes:
        return processRecord.ioDetailKnown
            ? processGroupedNumberText(processRecord.ioReadTransferBytes)
            : ProcessColumnUnavailableText;
    case TableColumn::IoWriteBytes:
        return processRecord.ioDetailKnown
            ? processGroupedNumberText(processRecord.ioWriteTransferBytes)
            : ProcessColumnUnavailableText;
    case TableColumn::IoOtherBytes:
        return processRecord.ioDetailKnown
            ? processGroupedNumberText(processRecord.ioOtherTransferBytes)
            : ProcessColumnUnavailableText;
    case TableColumn::OsContext:
        // 没有兼容性清单的映像在任务管理器里同样是空白，这里统一用占位符表示“无声明”。
        return processRecord.osContextText.empty()
            ? ProcessColumnUnavailableText
            : QString::fromStdString(processRecord.osContextText);
    case TableColumn::Platform:
        return processRecord.architectureText.empty()
            ? ProcessColumnUnavailableText
            : QString::fromStdString(processRecord.architectureText);
    case TableColumn::UacVirtualization:
        return processFeatureStateText(processRecord.uacVirtualizationState);
    case TableColumn::Description:
        return processRecord.fileDescription.empty()
            ? ProcessColumnUnavailableText
            : QString::fromStdString(processRecord.fileDescription);
    case TableColumn::DataExecutionPrevention:
        return processFeatureStateText(processRecord.dataExecutionPreventionState);
    case TableColumn::ControlFlowGuard:
        return processFeatureStateText(processRecord.controlFlowGuardState);
    case TableColumn::HardwareStackProtection:
        return processFeatureStateText(processRecord.hardwareStackProtectionState);
    case TableColumn::DpiAwareness:
        return processDpiAwarenessText(processRecord.dpiAwarenessLevel);
    case TableColumn::EnterpriseContext:
        if (processRecord.enterpriseContextText.empty())
        {
            return ProcessColumnUnavailableText;
        }
        if (processRecord.enterpriseContextText == "Personal")
        {
            return processContextText("process.table.cell.enterprise_personal", QStringLiteral("个人"));
        }
        return QString::fromStdString(processRecord.enterpriseContextText);
    case TableColumn::PowerThrottling:
        if (!processRecord.efficiencyModeSupported)
        {
            return ProcessColumnUnavailableText;
        }
        return processRecord.efficiencyModeEnabled
            ? processFeatureStateText(ks::process::ProcessFeatureState::Enabled)
            : processFeatureStateText(ks::process::ProcessFeatureState::Disabled);
    case TableColumn::GpuEngine:
        return processRecord.gpuEngineText.empty()
            ? ProcessColumnUnavailableText
            : QString::fromStdString(processRecord.gpuEngineText);
    case TableColumn::GpuDedicatedMemory:
        return processRecord.gpuMemoryKnown
            ? processMegabyteText(processRecord.gpuDedicatedMemoryBytes)
            : ProcessColumnUnavailableText;
    case TableColumn::GpuSharedMemory:
        return processRecord.gpuMemoryKnown
            ? processMegabyteText(processRecord.gpuSharedMemoryBytes)
            : ProcessColumnUnavailableText;
    case TableColumn::ProcessType:
        // 类型依赖“应用 / 后台进程 / Windows 进程”的行分组结果，
        // 该信息保存在 ProcessTableRow 而不是 ProcessRecord，由 processTableData 直接产出。
        return QString();
    case TableColumn::CpuCore:
        // CPU核心列只由 delegate 自绘真实逐核心扇形，不额外显示文本。
        return QString();
    case TableColumn::InjectionSurface:
        return processInjectionSurfaceText(processRecord);
    default:
        return QString();
    }
}

QIcon ProcessDock::blueTintedIcon(const char* iconPath, const QSize& iconSize) const
{
    // 按钮、动作和普通标签源图固定默认蓝，动态引擎在绘制时派生当前主题色。
    return ks::ui::MakeThemeAccentIcon(tintedProcessTabIcon(iconPath, KswordTheme::DefaultPrimaryAccentColor(), iconSize));
}

QIcon ProcessDock::tintedProcessTabIcon(
    const char* iconPath,
    const QColor& tintColor,
    const QSize& iconSize) const
{
    // SVG 着色流程：先按原路径渲染透明图，再用 SourceIn 覆盖指定颜色。
    QSvgRenderer renderer(QString::fromUtf8(iconPath));
    if (!renderer.isValid())
    {
        return QIcon(QString::fromUtf8(iconPath));
    }

    QPixmap iconPixmap(iconSize);
    iconPixmap.fill(Qt::transparent);

    QPainter painter(&iconPixmap);
    painter.setRenderHint(QPainter::Antialiasing, true);
    renderer.render(&painter, QRectF(0, 0, iconSize.width(), iconSize.height()));
    painter.setCompositionMode(QPainter::CompositionMode_SourceIn);
    painter.fillRect(iconPixmap.rect(), tintColor);
    painter.end();
    return QIcon(iconPixmap);
}

void ProcessDock::refreshSideTabIconContrast()
{
    if (m_sideTabWidget == nullptr)
    {
        return;
    }

    // 顶部 Tab 采用中性轻选中底；绘制时按真实底色校准，避免 Selected 被染成深色。
    const QColor accent = KswordTheme::PrimaryAccentColor();
    const QIcon processIcon = ks::ui::MakeThemeTabAccentIcon(QIcon(IconProcessMain), accent);
    const QIcon threadIcon = ks::ui::MakeThemeTabAccentIcon(QIcon(IconThreadTab), accent);
    const QIcon createIcon = ks::ui::MakeThemeTabAccentIcon(QIcon(IconStart), accent);

    if (m_processListPage != nullptr)
    {
        m_sideTabWidget->setTabIcon(m_sideTabWidget->indexOf(m_processListPage), processIcon);
    }
    if (m_threadPage != nullptr)
    {
        m_sideTabWidget->setTabIcon(m_sideTabWidget->indexOf(m_threadPage), threadIcon);
    }
    if (m_createProcessPage != nullptr)
    {
        m_sideTabWidget->setTabIcon(m_sideTabWidget->indexOf(m_createProcessPage), createIcon);
    }
}

void ProcessDock::showActionResultMessage(
    const QString& title,
    const bool actionOk,
    const std::string& detailText,
    const kLogEvent& actionEvent)
{
    if (!actionOk)
    {
        (void)ks::ui::promptForPrivilegeFailure(
            this,
            title,
            QString::fromStdString(detailText));
    }
    // 统一动作结果日志：按照规范不再弹窗，避免频繁打断用户流程。
    const std::string normalizedDetailText = detailText.empty() ? "无附加信息" : detailText;
    (actionOk ? info : err) << actionEvent
        << "[ProcessDock] 动作结果, title=" << title.toStdString()
        << ", actionOk=" << (actionOk ? "true" : "false")
        << ", detail=" << normalizedDetailText
        << eol;
}

std::string ProcessDock::buildRulerPrefix(const int depth)
{
    if (depth <= 0)
    {
        return std::string();
    }

    std::string prefixText;
    for (int index = 0; index < depth; ++index)
    {
        prefixText += (index + 1 == depth) ? "└─ " : "│  ";
    }
    return prefixText;
}

int ProcessDock::toColumnIndex(const TableColumn column)
{
    return static_cast<int>(column);
}

QString ProcessDock::processColumnDisplayName(const int columnIndex)
{
    // 输入：列逻辑索引。
    // 处理：查列表头文本表并按当前语言翻译；表定义在本文件的匿名命名空间中。
    // 返回：列名；索引越界时返回空串，调用方据此跳过该项。
    if (columnIndex < 0 || columnIndex >= ProcessTableHeaders.size())
    {
        return QString();
    }
    return translatedProcessHeader(columnIndex, ProcessTableHeaders.at(columnIndex));
}

void ProcessDock::syncEditValueFromBitmaskChecks(
    QLineEdit* const valueEdit,
    const std::vector<QCheckBox*>* const checkBoxList)
{
    // 参数合法性检查：任一为空直接返回，避免空指针访问。
    if (valueEdit == nullptr || checkBoxList == nullptr)
    {
        return;
    }

    // 先计算“所有已知位掩码 + 已勾选位掩码”，
    // 以便在回写时保留用户手工输入但列表中未覆盖的未知位。
    std::uint32_t knownMask = 0;
    std::uint32_t checkedMask = 0;
    for (QCheckBox* checkBox : *checkBoxList)
    {
        if (checkBox == nullptr)
        {
            continue;
        }
        bool convertOk = false;
        const std::uint32_t flagValue = static_cast<std::uint32_t>(
            checkBox->property("flagValue").toULongLong(&convertOk));
        if (!convertOk)
        {
            continue;
        }

        knownMask |= flagValue;
        if (checkBox->isChecked())
        {
            checkedMask |= flagValue;
        }
    }

    // 保留未知位：避免勾选一个已知位时误清空手工填入的其他位。
    bool parseOk = false;
    const std::uint32_t originalValue = parseUInt32WithDefault(valueEdit->text(), 0, &parseOk);
    const std::uint32_t unknownMask = parseOk ? (originalValue & ~knownMask) : 0;
    const std::uint32_t mergedValue = (checkedMask | unknownMask);

    const QString mergedText = QStringLiteral("0x%1")
        .arg(static_cast<qulonglong>(mergedValue), 8, 16, QChar('0'))
        .toUpper();
    if (valueEdit->text().compare(mergedText, Qt::CaseInsensitive) == 0)
    {
        return;
    }

    // 阻断 textChanged 信号，防止“回写文本 -> 再次反向同步”递归触发。
    const QSignalBlocker blocker(valueEdit);
    valueEdit->setText(mergedText);
}

void ProcessDock::syncBitmaskChecksFromEditValue(
    QLineEdit* const valueEdit,
    const std::vector<QCheckBox*>* const checkBoxList,
    const QString& fieldDisplayName)
{
    // 参数合法性检查：任一为空直接返回。
    if (valueEdit == nullptr || checkBoxList == nullptr)
    {
        return;
    }

    // 解析失败时仅跳过勾选同步，不主动覆写用户输入内容。
    bool parseOk = false;
    const std::uint32_t editValue = parseUInt32WithDefault(valueEdit->text(), 0, &parseOk);
    if (!parseOk)
    {
        Q_UNUSED(fieldDisplayName);
        return;
    }

    // 按输入值逐项更新勾选状态；使用 QSignalBlocker 防止触发 toggled 回调。
    for (QCheckBox* checkBox : *checkBoxList)
    {
        if (checkBox == nullptr)
        {
            continue;
        }

        bool convertOk = false;
        const std::uint32_t flagValue = static_cast<std::uint32_t>(
            checkBox->property("flagValue").toULongLong(&convertOk));
        if (!convertOk || flagValue == 0)
        {
            continue;
        }

        const bool shouldChecked = ((editValue & flagValue) == flagValue);
        if (checkBox->isChecked() == shouldChecked)
        {
            continue;
        }

        const QSignalBlocker blocker(checkBox);
        checkBox->setChecked(shouldChecked);
    }
}

void ProcessDock::bindBitmaskEditor(
    QLineEdit* const valueEdit,
    std::vector<QCheckBox*>* const checkBoxList,
    const QString& fieldDisplayName)
{
    // 参数校验：没有输入框或没有复选框列表则不绑定。
    if (valueEdit == nullptr || checkBoxList == nullptr)
    {
        return;
    }

    // 复选框 -> 文本框：每次勾选变化都回算位掩码。
    for (QCheckBox* checkBox : *checkBoxList)
    {
        if (checkBox == nullptr)
        {
            continue;
        }

        connect(checkBox, &QCheckBox::toggled, this, [this, valueEdit, checkBoxList, fieldDisplayName](bool) {
            syncEditValueFromBitmaskChecks(valueEdit, checkBoxList);

            kLogEvent logEvent;
            dbg << logEvent
                << "[ProcessDock] 位标志勾选变更, field="
                << fieldDisplayName.toStdString()
                << ", value="
                << valueEdit->text().toStdString()
                << eol;
            });
    }

    // 文本框 -> 复选框：支持用户手工输入十进制或 0x 十六进制。
    connect(valueEdit, &QLineEdit::textChanged, this, [this, valueEdit, checkBoxList, fieldDisplayName](const QString&) {
        syncBitmaskChecksFromEditValue(valueEdit, checkBoxList, fieldDisplayName);
        });

    // 初始同步：页面打开时让默认值和复选框状态一致。
    syncBitmaskChecksFromEditValue(valueEdit, checkBoxList, fieldDisplayName);
}

bool ProcessDock::parseUnsignedText(const QString& text, std::uint64_t& valueOut)
{
    QString normalizedText = text.trimmed();
    if (normalizedText.isEmpty())
    {
        valueOut = 0;
        return true;
    }

    int numberBase = 10;
    if (normalizedText.startsWith("0x", Qt::CaseInsensitive))
    {
        normalizedText = normalizedText.mid(2);
        numberBase = 16;
    }
    else if (normalizedText.endsWith(QStringLiteral("h"), Qt::CaseInsensitive))
    {
        normalizedText.chop(1);
        numberBase = 16;
    }

    bool parseOk = false;
    const std::uint64_t parsedValue = normalizedText.toULongLong(&parseOk, numberBase);
    if (!parseOk)
    {
        valueOut = 0;
        return false;
    }
    valueOut = parsedValue;
    return true;
}

std::uint32_t ProcessDock::parseUInt32WithDefault(
    const QString& text,
    const std::uint32_t defaultValue,
    bool* const parseOkOut)
{
    std::uint64_t parsedValue = 0;
    if (!parseUnsignedText(text, parsedValue))
    {
        if (parseOkOut != nullptr)
        {
            *parseOkOut = false;
        }
        return defaultValue;
    }
    if (parsedValue > static_cast<std::uint64_t>(std::numeric_limits<std::uint32_t>::max()))
    {
        if (parseOkOut != nullptr)
        {
            *parseOkOut = false;
        }
        return defaultValue;
    }
    if (parseOkOut != nullptr)
    {
        *parseOkOut = true;
    }
    return static_cast<std::uint32_t>(parsedValue);
}

std::uint64_t ProcessDock::parseUInt64WithDefault(
    const QString& text,
    const std::uint64_t defaultValue,
    bool* const parseOkOut)
{
    std::uint64_t parsedValue = 0;
    if (!parseUnsignedText(text, parsedValue))
    {
        if (parseOkOut != nullptr)
        {
            *parseOkOut = false;
        }
        return defaultValue;
    }
    if (parseOkOut != nullptr)
    {
        *parseOkOut = true;
    }
    return parsedValue;
}

QSet<std::uint32_t> ProcessDock::collectVisibleWindowPidSet()
{
    // Inputs: current desktop top-level window list.
    // Processing: EnumWindows collects visible, non-tool, non-owned windows and maps them to owner PIDs.
    // Return: PID set used as application roots for friendly process grouping.
    QSet<std::uint32_t> visibleWindowPidSet;
    ::EnumWindows(
        [](HWND windowHandle, LPARAM parameter) -> BOOL
        {
            auto* pidSet = reinterpret_cast<QSet<std::uint32_t>*>(parameter);
            if (pidSet == nullptr ||
                windowHandle == nullptr ||
                ::IsWindowVisible(windowHandle) == FALSE)
            {
                return TRUE;
            }

            if (::GetWindow(windowHandle, GW_OWNER) != nullptr)
            {
                return TRUE;
            }

            const LONG_PTR extendedStyle = ::GetWindowLongPtrW(windowHandle, GWL_EXSTYLE);
            if ((extendedStyle & WS_EX_TOOLWINDOW) != 0)
            {
                return TRUE;
            }

            wchar_t titleBuffer[2]{};
            if (::GetWindowTextW(windowHandle, titleBuffer, 2) <= 0)
            {
                return TRUE;
            }

            DWORD pidValue = 0;
            ::GetWindowThreadProcessId(windowHandle, &pidValue);
            if (pidValue != 0U)
            {
                pidSet->insert(static_cast<std::uint32_t>(pidValue));
            }
            return TRUE;
        },
        reinterpret_cast<LPARAM>(&visibleWindowPidSet));
    return visibleWindowPidSet;
}

std::uint32_t ProcessDock::findFriendlyApplicationRootPid(
    const std::uint32_t pid,
    const std::unordered_map<std::uint32_t, std::uint32_t>& parentPidByPid,
    const QSet<std::uint32_t>& visibleWindowPidSet)
{
    // Inputs: one PID, the PID->parent index, and visible-window root candidates.
    // Processing: walk ancestors defensively and stop on missing parents, cycles, or PID zero.
    // Return: the first visible-window PID in the ancestor chain, or 0 when the process is not an app tree.
    std::unordered_set<std::uint32_t> visitedPidSet;
    std::uint32_t currentPid = pid;
    while (currentPid != 0U && visitedPidSet.insert(currentPid).second)
    {
        if (visibleWindowPidSet.contains(currentPid))
        {
            return currentPid;
        }

        const auto parentIt = parentPidByPid.find(currentPid);
        if (parentIt == parentPidByPid.end() || parentIt->second == currentPid)
        {
            break;
        }
        currentPid = parentIt->second;
    }
    return 0U;
}

bool ProcessDock::isFriendlyWindowsSystemProcess(
    const ks::process::ProcessRecord& processRecord,
    const QString& normalizedWindowsDirectoryPath)
{
    // Inputs: a process snapshot and normalized Windows directory path.
    // Processing: classify kernel/session-manager/core Windows names or Windows-directory images as system.
    // Return: true when the row belongs under the friendly “系统” group.
    if (processRecord.pid == 0U || processRecord.pid == 4U)
    {
        return true;
    }

    const QString processName = QString::fromStdString(processRecord.processName).trimmed().toLower();
    static const QSet<QString> kSystemProcessNames = {
        QStringLiteral("system"),
        QStringLiteral("system idle process"),
        QStringLiteral("registry"),
        QStringLiteral("smss.exe"),
        QStringLiteral("csrss.exe"),
        QStringLiteral("wininit.exe"),
        QStringLiteral("winlogon.exe"),
        QStringLiteral("services.exe"),
        QStringLiteral("lsass.exe"),
        QStringLiteral("lsaiso.exe"),
        QStringLiteral("fontdrvhost.exe"),
        QStringLiteral("dwm.exe"),
        QStringLiteral("wudfhost.exe"),
        QStringLiteral("audiodg.exe"),
        QStringLiteral("memory compression")
    };
    if (kSystemProcessNames.contains(processName))
    {
        return true;
    }

    const QString imagePath = QString::fromStdString(
        !processRecord.imagePath.empty() ? processRecord.imagePath : processRecord.r0ImagePath).trimmed();
    if (imagePath.isEmpty() || normalizedWindowsDirectoryPath.isEmpty())
    {
        return false;
    }

    const QString normalizedImagePath = QDir::fromNativeSeparators(imagePath).toLower();
    return normalizedImagePath.startsWith(normalizedWindowsDirectoryPath + QStringLiteral("/"));
}

QString ProcessDock::friendlyGroupTitle(const FriendlyProcessGroupType groupType, const int entryCount)
{
    // Inputs: friendly group type and current member count.
    // Processing: format localized group names shared by headers and synthetic records.
    // Return: user-visible title text.
    switch (groupType)
    {
    case FriendlyProcessGroupType::Application:
        return processContextText("process.group.application", QStringLiteral("应用 (%1)")).arg(entryCount);
    case FriendlyProcessGroupType::WindowsSystem:
        return processContextText("process.group.system", QStringLiteral("系统 (%1)")).arg(entryCount);
    case FriendlyProcessGroupType::Background:
    default:
        return processContextText("process.group.background", QStringLiteral("后台进程 (%1)")).arg(entryCount);
    }
}

QString ProcessDock::friendlyGroupTypeName(const FriendlyProcessGroupType groupType)
{
    // 输入：友好视图分组类型。
    // 处理：返回不带成员计数的短名称，供“类型”列逐行展示。
    // 返回：与任务管理器“类型”列一致的应用 / 后台进程 / Windows 进程文本。
    switch (groupType)
    {
    case FriendlyProcessGroupType::Application:
        return processContextText("process.type.application", QStringLiteral("应用"));
    case FriendlyProcessGroupType::WindowsSystem:
        return processContextText("process.type.windows", QStringLiteral("Windows 进程"));
    case FriendlyProcessGroupType::Background:
    default:
        return processContextText("process.type.background", QStringLiteral("后台进程"));
    }
}

QString ProcessDock::friendlyExpansionKeyForGroup(const FriendlyProcessGroupType groupType)
{
    // Inputs: friendly group type.
    // Processing: convert enum to stable state key.
    // Return: key used by m_friendlyExpandedStateByKey.
    switch (groupType)
    {
    case FriendlyProcessGroupType::Application:
        return QStringLiteral("friendly:group:application");
    case FriendlyProcessGroupType::WindowsSystem:
        return QStringLiteral("friendly:group:system");
    case FriendlyProcessGroupType::Background:
    default:
        return QStringLiteral("friendly:group:background");
    }
}

QString ProcessDock::friendlyExpansionKeyForApplication(const std::uint32_t rootPid)
{
    // Inputs: an application root PID.
    // Processing: format a stable key that survives refreshes while PID remains alive.
    // Return: key used to persist aggregate expansion state.
    return QStringLiteral("friendly:app:%1").arg(static_cast<qulonglong>(rootPid));
}

ks::process::ProcessRecord ProcessDock::aggregateFriendlyApplicationRecord(
    const std::vector<const CacheEntry*>& applicationEntries,
    const std::uint32_t rootPid)
{
    // Inputs: all cache entries assigned to one application root and that root PID.
    // Processing: choose the root process as display identity and sum per-process metrics.
    // Return: synthetic ProcessRecord for the non-actionable application aggregate row.
    ks::process::ProcessRecord aggregateRecord{};
    if (applicationEntries.empty())
    {
        aggregateRecord.pid = rootPid;
        aggregateRecord.processName = "Application";
        return aggregateRecord;
    }

    const CacheEntry* identityEntry = applicationEntries.front();
    for (const CacheEntry* entry : applicationEntries)
    {
        if (entry != nullptr && entry->record.pid == rootPid)
        {
            identityEntry = entry;
            break;
        }
    }
    if (identityEntry != nullptr)
    {
        aggregateRecord = identityEntry->record;
    }

    aggregateRecord.pid = rootPid;
    aggregateRecord.parentPid = 0U;
    aggregateRecord.threadCount = 0U;
    aggregateRecord.handleCount = 0U;
    aggregateRecord.cpuPercent = 0.0;
    aggregateRecord.cpuCorePercent = 0.0;
    aggregateRecord.ramMB = 0.0;
    aggregateRecord.workingSetMB = 0.0;
    aggregateRecord.diskMBps = 0.0;
    aggregateRecord.gpuPercent = 0.0;
    aggregateRecord.netKBps = 0.0;
    aggregateRecord.networkUsageKnown = true;
    aggregateRecord.netRxKBps = 0.0;
    aggregateRecord.netTxKBps = 0.0;

    // 任务管理器对齐列同样需要在聚合行上给出整棵应用的合计值，
    // 否则折叠状态下这些列会只显示根进程的数字，与 CPU/内存列的语义不一致。
    aggregateRecord.rawWorkingSetBytes = 0;
    aggregateRecord.rawCpuTime100ns = 0;
    aggregateRecord.cycleTime = 0;
    aggregateRecord.peakWorkingSetBytes = 0;
    aggregateRecord.privateWorkingSetBytes = 0;
    aggregateRecord.activePrivateWorkingSetBytes = 0;
    aggregateRecord.sharedWorkingSetBytes = 0;
    aggregateRecord.commitSizeBytes = 0;
    aggregateRecord.pagedPoolBytes = 0;
    aggregateRecord.nonPagedPoolBytes = 0;
    aggregateRecord.pageFaultCount = 0;
    aggregateRecord.workingSetDeltaBytes = 0;
    aggregateRecord.pageFaultDeltaCount = 0;
    aggregateRecord.ioReadOperationCount = 0;
    aggregateRecord.ioWriteOperationCount = 0;
    aggregateRecord.ioOtherOperationCount = 0;
    aggregateRecord.ioReadTransferBytes = 0;
    aggregateRecord.ioWriteTransferBytes = 0;
    aggregateRecord.ioOtherTransferBytes = 0;
    aggregateRecord.gdiObjectCount = 0;
    aggregateRecord.userObjectCount = 0;
    aggregateRecord.gpuDedicatedMemoryBytes = 0;
    aggregateRecord.gpuSharedMemoryBytes = 0;
    aggregateRecord.suspendedThreadCount = 0;

    // 可用性标记先清空，再对成员做“或”合并：
    // 只要有一个成员进程拿到了该组字段，聚合行就展示合计值而不是占位符。
    aggregateRecord.memoryDetailKnown = false;
    aggregateRecord.privateWorkingSetKnown = false;
    aggregateRecord.ioDetailKnown = false;
    aggregateRecord.guiResourceKnown = false;
    aggregateRecord.gpuMemoryKnown = false;
    aggregateRecord.cycleTimeKnown = false;

    // 只有全部成员线程都处于挂起状态时，应用整体才算“已挂起”。
    std::uint32_t aggregateStateKnownCount = 0;
    std::uint32_t aggregateSuspendedCount = 0;
    std::uint32_t aggregateMemberCount = 0;

    for (const CacheEntry* entry : applicationEntries)
    {
        if (entry == nullptr)
        {
            continue;
        }
        const ks::process::ProcessRecord& memberRecord = entry->record;
        ++aggregateMemberCount;

        aggregateRecord.threadCount += memberRecord.threadCount;
        aggregateRecord.handleCount += memberRecord.handleCount;
        aggregateRecord.cpuPercent += memberRecord.cpuPercent;
        aggregateRecord.cpuCorePercent += memberRecord.cpuCorePercent;
        aggregateRecord.ramMB += memberRecord.ramMB;
        aggregateRecord.workingSetMB += memberRecord.workingSetMB;
        aggregateRecord.diskMBps += memberRecord.diskMBps;
        aggregateRecord.gpuPercent += memberRecord.gpuPercent;
        aggregateRecord.netKBps += memberRecord.netKBps;
        aggregateRecord.networkUsageKnown = aggregateRecord.networkUsageKnown && memberRecord.networkUsageKnown;
        aggregateRecord.netRxKBps += memberRecord.netRxKBps;
        aggregateRecord.netTxKBps += memberRecord.netTxKBps;

        aggregateRecord.rawWorkingSetBytes += memberRecord.rawWorkingSetBytes;
        aggregateRecord.rawCpuTime100ns += memberRecord.rawCpuTime100ns;
        aggregateRecord.cycleTime += memberRecord.cycleTime;
        aggregateRecord.peakWorkingSetBytes += memberRecord.peakWorkingSetBytes;
        aggregateRecord.privateWorkingSetBytes += memberRecord.privateWorkingSetBytes;
        aggregateRecord.activePrivateWorkingSetBytes += memberRecord.activePrivateWorkingSetBytes;
        aggregateRecord.sharedWorkingSetBytes += memberRecord.sharedWorkingSetBytes;
        aggregateRecord.commitSizeBytes += memberRecord.commitSizeBytes;
        aggregateRecord.pagedPoolBytes += memberRecord.pagedPoolBytes;
        aggregateRecord.nonPagedPoolBytes += memberRecord.nonPagedPoolBytes;
        aggregateRecord.pageFaultCount += memberRecord.pageFaultCount;
        aggregateRecord.workingSetDeltaBytes += memberRecord.workingSetDeltaBytes;
        aggregateRecord.pageFaultDeltaCount += memberRecord.pageFaultDeltaCount;
        aggregateRecord.ioReadOperationCount += memberRecord.ioReadOperationCount;
        aggregateRecord.ioWriteOperationCount += memberRecord.ioWriteOperationCount;
        aggregateRecord.ioOtherOperationCount += memberRecord.ioOtherOperationCount;
        aggregateRecord.ioReadTransferBytes += memberRecord.ioReadTransferBytes;
        aggregateRecord.ioWriteTransferBytes += memberRecord.ioWriteTransferBytes;
        aggregateRecord.ioOtherTransferBytes += memberRecord.ioOtherTransferBytes;
        aggregateRecord.gdiObjectCount += memberRecord.gdiObjectCount;
        aggregateRecord.userObjectCount += memberRecord.userObjectCount;
        aggregateRecord.gpuDedicatedMemoryBytes += memberRecord.gpuDedicatedMemoryBytes;
        aggregateRecord.gpuSharedMemoryBytes += memberRecord.gpuSharedMemoryBytes;
        aggregateRecord.suspendedThreadCount += memberRecord.suspendedThreadCount;

        aggregateRecord.memoryDetailKnown |= memberRecord.memoryDetailKnown;
        aggregateRecord.privateWorkingSetKnown |= memberRecord.privateWorkingSetKnown;
        aggregateRecord.ioDetailKnown |= memberRecord.ioDetailKnown;
        aggregateRecord.guiResourceKnown |= memberRecord.guiResourceKnown;
        aggregateRecord.gpuMemoryKnown |= memberRecord.gpuMemoryKnown;
        aggregateRecord.cycleTimeKnown |= memberRecord.cycleTimeKnown;

        if (memberRecord.processStateKnown)
        {
            ++aggregateStateKnownCount;
            if (memberRecord.processSuspended)
            {
                ++aggregateSuspendedCount;
            }
        }
    }

    aggregateRecord.processStateKnown =
        (aggregateMemberCount > 0U && aggregateStateKnownCount == aggregateMemberCount);
    aggregateRecord.processSuspended =
        (aggregateRecord.processStateKnown && aggregateSuspendedCount == aggregateMemberCount);
    return aggregateRecord;
}

void ProcessDock::appendCreateResultLine(const QString& lineText)
{
    if (m_createResultOutput == nullptr)
    {
        return;
    }

    // 结果框混合固定提示和后端原始详情；仅转换可命中的固定提示，原始错误内容保持逐字不变。
    const QString timeText = QDateTime::currentDateTime().toString("HH:mm:ss");
    m_createResultOutput->appendPlainText(QString("[%1] %2").arg(
        timeText,
        ks::i18n::sourceText(lineText)));
}

void ProcessDock::browseCreateProcessApplicationPath()
{
    const QString filePath = QFileDialog::getOpenFileName(
        this,
        "选择可执行文件",
        m_applicationNameEdit != nullptr ? m_applicationNameEdit->text().trimmed() : QString(),
        "Executable (*.exe);;All Files (*.*)");
    if (filePath.isEmpty())
    {
        return;
    }

    if (m_applicationNameEdit != nullptr)
    {
        m_applicationNameEdit->setText(filePath);
    }
    if (m_useApplicationNameCheck != nullptr)
    {
        m_useApplicationNameCheck->setChecked(true);
    }
}

void ProcessDock::browseCreateProcessCurrentDirectory()
{
    const QString startPath = m_currentDirectoryEdit != nullptr
        ? m_currentDirectoryEdit->text().trimmed()
        : QString();
    const QString directoryPath = QFileDialog::getExistingDirectory(
        this,
        "选择工作目录",
        startPath);
    if (directoryPath.isEmpty())
    {
        return;
    }

    if (m_currentDirectoryEdit != nullptr)
    {
        m_currentDirectoryEdit->setText(directoryPath);
    }
    if (m_useCurrentDirectoryCheck != nullptr)
    {
        m_useCurrentDirectoryCheck->setChecked(true);
    }
}

void ProcessDock::resetCreateProcessForm()
{
    if (m_createMethodCombo != nullptr) m_createMethodCombo->setCurrentIndex(0);
    if (m_useApplicationNameCheck != nullptr) m_useApplicationNameCheck->setChecked(false);
    if (m_applicationNameEdit != nullptr) m_applicationNameEdit->clear();
    if (m_useCommandLineCheck != nullptr) m_useCommandLineCheck->setChecked(false);
    if (m_commandLineEdit != nullptr) m_commandLineEdit->clear();
    if (m_useCurrentDirectoryCheck != nullptr) m_useCurrentDirectoryCheck->setChecked(false);
    if (m_currentDirectoryEdit != nullptr) m_currentDirectoryEdit->clear();
    if (m_useEnvironmentCheck != nullptr) m_useEnvironmentCheck->setChecked(false);
    if (m_environmentUnicodeCheck != nullptr) m_environmentUnicodeCheck->setChecked(true);
    if (m_environmentEditor != nullptr) m_environmentEditor->clear();
    if (m_inheritHandleCheck != nullptr) m_inheritHandleCheck->setChecked(false);
    if (m_creationFlagsEdit != nullptr) m_creationFlagsEdit->setText("0x00000000");

    if (m_useProcessSecurityCheck != nullptr) m_useProcessSecurityCheck->setChecked(false);
    if (m_processSecurityLengthEdit != nullptr) m_processSecurityLengthEdit->setText("0");
    if (m_processSecurityDescriptorEdit != nullptr) m_processSecurityDescriptorEdit->setText("0");
    if (m_processSecurityInheritCheck != nullptr) m_processSecurityInheritCheck->setChecked(false);
    if (m_useThreadSecurityCheck != nullptr) m_useThreadSecurityCheck->setChecked(false);
    if (m_threadSecurityLengthEdit != nullptr) m_threadSecurityLengthEdit->setText("0");
    if (m_threadSecurityDescriptorEdit != nullptr) m_threadSecurityDescriptorEdit->setText("0");
    if (m_threadSecurityInheritCheck != nullptr) m_threadSecurityInheritCheck->setChecked(false);

    if (m_useStartupInfoCheck != nullptr) m_useStartupInfoCheck->setChecked(true);
    if (m_siCbEdit != nullptr) m_siCbEdit->setText("0");
    if (m_siReservedEdit != nullptr) m_siReservedEdit->clear();
    if (m_siDesktopEdit != nullptr) m_siDesktopEdit->clear();
    if (m_siTitleEdit != nullptr) m_siTitleEdit->clear();
    if (m_siXEdit != nullptr) m_siXEdit->setText("0");
    if (m_siYEdit != nullptr) m_siYEdit->setText("0");
    if (m_siXSizeEdit != nullptr) m_siXSizeEdit->setText("0");
    if (m_siYSizeEdit != nullptr) m_siYSizeEdit->setText("0");
    if (m_siXCountCharsEdit != nullptr) m_siXCountCharsEdit->setText("0");
    if (m_siYCountCharsEdit != nullptr) m_siYCountCharsEdit->setText("0");
    if (m_siFillAttributeEdit != nullptr) m_siFillAttributeEdit->setText("0x00000000");
    if (m_siFlagsEdit != nullptr) m_siFlagsEdit->setText("0x00000000");
    if (m_siShowWindowEdit != nullptr) m_siShowWindowEdit->setText("0");
    if (m_siCbReserved2Edit != nullptr) m_siCbReserved2Edit->setText("0");
    if (m_siReserved2PtrEdit != nullptr) m_siReserved2PtrEdit->setText("0");
    if (m_siStdInputEdit != nullptr) m_siStdInputEdit->setText("0");
    if (m_siStdOutputEdit != nullptr) m_siStdOutputEdit->setText("0");
    if (m_siStdErrorEdit != nullptr) m_siStdErrorEdit->setText("0");

    if (m_useProcessInfoCheck != nullptr) m_useProcessInfoCheck->setChecked(true);
    if (m_piProcessHandleEdit != nullptr) m_piProcessHandleEdit->setText("0");
    if (m_piThreadHandleEdit != nullptr) m_piThreadHandleEdit->setText("0");
    if (m_piPidEdit != nullptr) m_piPidEdit->setText("0");
    if (m_piTidEdit != nullptr) m_piTidEdit->setText("0");

    if (m_tokenSourcePidEdit != nullptr) m_tokenSourcePidEdit->setText("0");
    if (m_tokenDesiredAccessEdit != nullptr) m_tokenDesiredAccessEdit->setText("0x00000FAB");
    if (m_tokenDuplicatePrimaryCheck != nullptr) m_tokenDuplicatePrimaryCheck->setChecked(true);

    if (m_tokenPrivilegeTable != nullptr)
    {
        for (int row = 0; row < m_tokenPrivilegeTable->rowCount(); ++row)
        {
            QComboBox* actionCombo = qobject_cast<QComboBox*>(m_tokenPrivilegeTable->cellWidget(row, 1));
            if (actionCombo != nullptr)
            {
                actionCombo->setCurrentIndex(0);
            }
        }
    }

    if (m_createResultOutput != nullptr)
    {
        m_createResultOutput->clear();
    }
    appendCreateResultLine("已恢复创建进程表单默认值。");
}

ks::process::CreateProcessRequest ProcessDock::buildCreateProcessRequestFromUi(
    bool* const buildOk,
    QString* const errorTextOut) const
{
    ks::process::CreateProcessRequest request;
    if (buildOk != nullptr)
    {
        *buildOk = false;
    }

    const auto failBuild = [errorTextOut](const QString& textValue) {
        if (errorTextOut != nullptr)
        {
            *errorTextOut = textValue;
        }
        };

    request.useApplicationName = (m_useApplicationNameCheck != nullptr && m_useApplicationNameCheck->isChecked());
    request.applicationName = (m_applicationNameEdit != nullptr) ? m_applicationNameEdit->text().trimmed().toStdString() : std::string();

    request.useCommandLine = (m_useCommandLineCheck != nullptr && m_useCommandLineCheck->isChecked());
    request.commandLine = (m_commandLineEdit != nullptr) ? m_commandLineEdit->text().trimmed().toStdString() : std::string();

    request.useCurrentDirectory = (m_useCurrentDirectoryCheck != nullptr && m_useCurrentDirectoryCheck->isChecked());
    request.currentDirectory = (m_currentDirectoryEdit != nullptr) ? m_currentDirectoryEdit->text().trimmed().toStdString() : std::string();

    request.useEnvironment = (m_useEnvironmentCheck != nullptr && m_useEnvironmentCheck->isChecked());
    request.environmentUnicode = (m_environmentUnicodeCheck != nullptr && m_environmentUnicodeCheck->isChecked());
    if (request.useEnvironment && m_environmentEditor != nullptr)
    {
        // lpEnvironment 语义：
        // - 勾选并填写至少一行 KEY=VALUE 时，后端按 Unicode/ANSI 选项构造环境块；
        // - 勾选但内容为空时，仍按 UI 提示传 nullptr，表示继承父进程环境；
        // - 这样避免把空编辑器误转成“空环境块”，导致子进程缺失 PATH 等基础变量。
        const QStringList envLines = m_environmentEditor->toPlainText().split('\n');
        for (const QString& lineText : envLines)
        {
            const QString trimmedText = lineText.trimmed();
            if (!trimmedText.isEmpty())
            {
                request.environmentEntries.push_back(trimmedText.toStdString());
            }
        }
        if (request.environmentEntries.empty())
        {
            request.useEnvironment = false;
        }
    }

    request.inheritHandles = (m_inheritHandleCheck != nullptr && m_inheritHandleCheck->isChecked());

    bool parseOk = false;
    request.creationFlags = parseUInt32WithDefault(
        m_creationFlagsEdit != nullptr ? m_creationFlagsEdit->text() : QString(),
        0,
        &parseOk);
    if (!parseOk)
    {
        failBuild("dwCreationFlags 解析失败，请输入十进制或 0x 十六进制。");
        return request;
    }
    // CREATE_UNICODE_ENVIRONMENT 既能由专用复选框表达，也能由 dwCreationFlags 位标志区手工组合。
    // 这里以最终 flags 为准反向合并，防止 UI flags 中已有 Unicode 位但环境块按 ANSI 构造。
    if ((request.creationFlags & 0x00000400U) != 0U)
    {
        request.environmentUnicode = true;
    }

    request.processAttributes.useValue = (m_useProcessSecurityCheck != nullptr && m_useProcessSecurityCheck->isChecked());
    if (request.processAttributes.useValue)
    {
        request.processAttributes.nLength = parseUInt32WithDefault(
            m_processSecurityLengthEdit != nullptr ? m_processSecurityLengthEdit->text() : QString(),
            0,
            &parseOk);
        if (!parseOk)
        {
            failBuild("Process SECURITY_ATTRIBUTES.nLength 解析失败。");
            return request;
        }
        request.processAttributes.securityDescriptor = parseUInt64WithDefault(
            m_processSecurityDescriptorEdit != nullptr ? m_processSecurityDescriptorEdit->text() : QString(),
            0,
            &parseOk);
        if (!parseOk)
        {
            failBuild("Process SECURITY_ATTRIBUTES.lpSecurityDescriptor 解析失败。");
            return request;
        }
        request.processAttributes.inheritHandle = (m_processSecurityInheritCheck != nullptr && m_processSecurityInheritCheck->isChecked());
    }

    request.threadAttributes.useValue = (m_useThreadSecurityCheck != nullptr && m_useThreadSecurityCheck->isChecked());
    if (request.threadAttributes.useValue)
    {
        request.threadAttributes.nLength = parseUInt32WithDefault(
            m_threadSecurityLengthEdit != nullptr ? m_threadSecurityLengthEdit->text() : QString(),
            0,
            &parseOk);
        if (!parseOk)
        {
            failBuild("Thread SECURITY_ATTRIBUTES.nLength 解析失败。");
            return request;
        }
        request.threadAttributes.securityDescriptor = parseUInt64WithDefault(
            m_threadSecurityDescriptorEdit != nullptr ? m_threadSecurityDescriptorEdit->text() : QString(),
            0,
            &parseOk);
        if (!parseOk)
        {
            failBuild("Thread SECURITY_ATTRIBUTES.lpSecurityDescriptor 解析失败。");
            return request;
        }
        request.threadAttributes.inheritHandle = (m_threadSecurityInheritCheck != nullptr && m_threadSecurityInheritCheck->isChecked());
    }

    request.startupInfo.useValue = (m_useStartupInfoCheck != nullptr && m_useStartupInfoCheck->isChecked());
    if (request.startupInfo.useValue)
    {
        request.startupInfo.cb = parseUInt32WithDefault(m_siCbEdit != nullptr ? m_siCbEdit->text() : QString(), 0, &parseOk);
        if (!parseOk) { failBuild("STARTUPINFO.cb 解析失败。"); return request; }
        request.startupInfo.lpReserved = (m_siReservedEdit != nullptr ? m_siReservedEdit->text() : QString()).toStdString();
        request.startupInfo.lpDesktop = (m_siDesktopEdit != nullptr ? m_siDesktopEdit->text() : QString()).toStdString();
        request.startupInfo.lpTitle = (m_siTitleEdit != nullptr ? m_siTitleEdit->text() : QString()).toStdString();
        request.startupInfo.dwX = parseUInt32WithDefault(m_siXEdit != nullptr ? m_siXEdit->text() : QString(), 0, &parseOk);
        if (!parseOk) { failBuild("STARTUPINFO.dwX 解析失败。"); return request; }
        request.startupInfo.dwY = parseUInt32WithDefault(m_siYEdit != nullptr ? m_siYEdit->text() : QString(), 0, &parseOk);
        if (!parseOk) { failBuild("STARTUPINFO.dwY 解析失败。"); return request; }
        request.startupInfo.dwXSize = parseUInt32WithDefault(m_siXSizeEdit != nullptr ? m_siXSizeEdit->text() : QString(), 0, &parseOk);
        if (!parseOk) { failBuild("STARTUPINFO.dwXSize 解析失败。"); return request; }
        request.startupInfo.dwYSize = parseUInt32WithDefault(m_siYSizeEdit != nullptr ? m_siYSizeEdit->text() : QString(), 0, &parseOk);
        if (!parseOk) { failBuild("STARTUPINFO.dwYSize 解析失败。"); return request; }
        request.startupInfo.dwXCountChars = parseUInt32WithDefault(m_siXCountCharsEdit != nullptr ? m_siXCountCharsEdit->text() : QString(), 0, &parseOk);
        if (!parseOk) { failBuild("STARTUPINFO.dwXCountChars 解析失败。"); return request; }
        request.startupInfo.dwYCountChars = parseUInt32WithDefault(m_siYCountCharsEdit != nullptr ? m_siYCountCharsEdit->text() : QString(), 0, &parseOk);
        if (!parseOk) { failBuild("STARTUPINFO.dwYCountChars 解析失败。"); return request; }
        request.startupInfo.dwFillAttribute = parseUInt32WithDefault(m_siFillAttributeEdit != nullptr ? m_siFillAttributeEdit->text() : QString(), 0, &parseOk);
        if (!parseOk) { failBuild("STARTUPINFO.dwFillAttribute 解析失败。"); return request; }
        request.startupInfo.dwFlags = parseUInt32WithDefault(m_siFlagsEdit != nullptr ? m_siFlagsEdit->text() : QString(), 0, &parseOk);
        if (!parseOk) { failBuild("STARTUPINFO.dwFlags 解析失败。"); return request; }
        request.startupInfo.wShowWindow = static_cast<std::uint16_t>(
            parseUInt32WithDefault(m_siShowWindowEdit != nullptr ? m_siShowWindowEdit->text() : QString(), 0, &parseOk));
        if (!parseOk) { failBuild("STARTUPINFO.wShowWindow 解析失败。"); return request; }
        request.startupInfo.cbReserved2 = static_cast<std::uint16_t>(
            parseUInt32WithDefault(m_siCbReserved2Edit != nullptr ? m_siCbReserved2Edit->text() : QString(), 0, &parseOk));
        if (!parseOk) { failBuild("STARTUPINFO.cbReserved2 解析失败。"); return request; }
        request.startupInfo.lpReserved2 = parseUInt64WithDefault(m_siReserved2PtrEdit != nullptr ? m_siReserved2PtrEdit->text() : QString(), 0, &parseOk);
        if (!parseOk) { failBuild("STARTUPINFO.lpReserved2 解析失败。"); return request; }
        request.startupInfo.hStdInput = parseUInt64WithDefault(m_siStdInputEdit != nullptr ? m_siStdInputEdit->text() : QString(), 0, &parseOk);
        if (!parseOk) { failBuild("STARTUPINFO.hStdInput 解析失败。"); return request; }
        request.startupInfo.hStdOutput = parseUInt64WithDefault(m_siStdOutputEdit != nullptr ? m_siStdOutputEdit->text() : QString(), 0, &parseOk);
        if (!parseOk) { failBuild("STARTUPINFO.hStdOutput 解析失败。"); return request; }
        request.startupInfo.hStdError = parseUInt64WithDefault(m_siStdErrorEdit != nullptr ? m_siStdErrorEdit->text() : QString(), 0, &parseOk);
        if (!parseOk) { failBuild("STARTUPINFO.hStdError 解析失败。"); return request; }
    }

    request.processInfo.useValue = (m_useProcessInfoCheck != nullptr && m_useProcessInfoCheck->isChecked());
    if (request.processInfo.useValue)
    {
        request.processInfo.hProcess = parseUInt64WithDefault(m_piProcessHandleEdit != nullptr ? m_piProcessHandleEdit->text() : QString(), 0, &parseOk);
        if (!parseOk) { failBuild("PROCESS_INFORMATION.hProcess 解析失败。"); return request; }
        request.processInfo.hThread = parseUInt64WithDefault(m_piThreadHandleEdit != nullptr ? m_piThreadHandleEdit->text() : QString(), 0, &parseOk);
        if (!parseOk) { failBuild("PROCESS_INFORMATION.hThread 解析失败。"); return request; }
        request.processInfo.dwProcessId = parseUInt32WithDefault(m_piPidEdit != nullptr ? m_piPidEdit->text() : QString(), 0, &parseOk);
        if (!parseOk) { failBuild("PROCESS_INFORMATION.dwProcessId 解析失败。"); return request; }
        request.processInfo.dwThreadId = parseUInt32WithDefault(m_piTidEdit != nullptr ? m_piTidEdit->text() : QString(), 0, &parseOk);
        if (!parseOk) { failBuild("PROCESS_INFORMATION.dwThreadId 解析失败。"); return request; }
    }

    request.tokenModeEnabled = (m_createMethodCombo != nullptr && m_createMethodCombo->currentIndex() == 1);
    if (request.tokenModeEnabled)
    {
        request.tokenSourcePid = parseUInt32WithDefault(
            m_tokenSourcePidEdit != nullptr ? m_tokenSourcePidEdit->text() : QString(),
            0,
            &parseOk);
        if (!parseOk)
        {
            failBuild("Token 模式 source PID 解析失败。");
            return request;
        }
        request.tokenDesiredAccess = parseUInt32WithDefault(
            m_tokenDesiredAccessEdit != nullptr ? m_tokenDesiredAccessEdit->text() : QString(),
            0,
            &parseOk);
        if (!parseOk)
        {
            failBuild("Token 模式 desired access 解析失败。");
            return request;
        }
        request.duplicatePrimaryToken = (m_tokenDuplicatePrimaryCheck != nullptr && m_tokenDuplicatePrimaryCheck->isChecked());

        if (m_tokenPrivilegeTable != nullptr)
        {
            for (int row = 0; row < m_tokenPrivilegeTable->rowCount(); ++row)
            {
                QTableWidgetItem* privilegeItem = m_tokenPrivilegeTable->item(row, 0);
                QComboBox* actionCombo = qobject_cast<QComboBox*>(m_tokenPrivilegeTable->cellWidget(row, 1));
                if (privilegeItem == nullptr || actionCombo == nullptr)
                {
                    continue;
                }

                const auto actionValue = static_cast<ks::process::TokenPrivilegeAction>(
                    actionCombo->currentData().toInt());
                if (actionValue == ks::process::TokenPrivilegeAction::Keep)
                {
                    continue;
                }

                ks::process::TokenPrivilegeEdit editItem{};
                editItem.privilegeName = privilegeItem->text().trimmed().toStdString();
                editItem.action = actionValue;
                request.tokenPrivilegeEdits.push_back(std::move(editItem));
            }
        }
    }

    if (buildOk != nullptr)
    {
        *buildOk = true;
    }
    if (errorTextOut != nullptr)
    {
        errorTextOut->clear();
    }
    return request;
}

bool ProcessDock::buildTokenPrivilegeEditRequestFromUi(
    ks::process::CreateProcessRequest* const requestOut,
    QString* const errorTextOut) const
{
    // 仅应用令牌调整时不需要 CreateProcessW 的路径、环境、STARTUPINFO 等参数。
    // 输入：requestOut 接收 Token 字段；errorTextOut 接收解析失败原因。
    // 处理：只校验 Token 模式、source PID、DesiredAccess 和特权表动作。
    // 返回：true 表示可调用 ApplyTokenPrivilegeEditsByPid；false 表示 UI 参数不满足调权要求。
    if (requestOut == nullptr)
    {
        if (errorTextOut != nullptr)
        {
            *errorTextOut = "内部错误：requestOut 为空。";
        }
        return false;
    }

    ks::process::CreateProcessRequest request;
    request.tokenModeEnabled = (m_createMethodCombo != nullptr && m_createMethodCombo->currentIndex() == 1);
    if (!request.tokenModeEnabled)
    {
        if (errorTextOut != nullptr)
        {
            *errorTextOut = "当前不是 Token 模式，无法仅应用令牌调整。";
        }
        return false;
    }

    bool parseOk = false;
    request.tokenSourcePid = parseUInt32WithDefault(
        m_tokenSourcePidEdit != nullptr ? m_tokenSourcePidEdit->text() : QString(),
        0,
        &parseOk);
    if (!parseOk)
    {
        if (errorTextOut != nullptr)
        {
            *errorTextOut = "Token 模式 source PID 解析失败。";
        }
        return false;
    }

    request.tokenDesiredAccess = parseUInt32WithDefault(
        m_tokenDesiredAccessEdit != nullptr ? m_tokenDesiredAccessEdit->text() : QString(),
        0,
        &parseOk);
    if (!parseOk)
    {
        if (errorTextOut != nullptr)
        {
            *errorTextOut = "Token 模式 desired access 解析失败。";
        }
        return false;
    }

    request.duplicatePrimaryToken = (m_tokenDuplicatePrimaryCheck != nullptr && m_tokenDuplicatePrimaryCheck->isChecked());
    if (m_tokenPrivilegeTable != nullptr)
    {
        for (int row = 0; row < m_tokenPrivilegeTable->rowCount(); ++row)
        {
            QTableWidgetItem* privilegeItem = m_tokenPrivilegeTable->item(row, 0);
            QComboBox* actionCombo = qobject_cast<QComboBox*>(m_tokenPrivilegeTable->cellWidget(row, 1));
            if (privilegeItem == nullptr || actionCombo == nullptr)
            {
                continue;
            }

            const auto actionValue = static_cast<ks::process::TokenPrivilegeAction>(
                actionCombo->currentData().toInt());
            if (actionValue == ks::process::TokenPrivilegeAction::Keep)
            {
                continue;
            }

            ks::process::TokenPrivilegeEdit editItem{};
            editItem.privilegeName = privilegeItem->text().trimmed().toStdString();
            editItem.action = actionValue;
            request.tokenPrivilegeEdits.push_back(std::move(editItem));
        }
    }

    *requestOut = std::move(request);
    if (errorTextOut != nullptr)
    {
        errorTextOut->clear();
    }
    return true;
}

void ProcessDock::executeApplyTokenPrivilegeEditsOnly()
{
    // 令牌调整动作日志：整段流程复用同一个 kLogEvent，避免离散调用链。
    kLogEvent actionEvent;
    QString errorText;
    ks::process::CreateProcessRequest request;
    if (!buildTokenPrivilegeEditRequestFromUi(&request, &errorText))
    {
        appendCreateResultLine(ks::i18n::sourceText(QStringLiteral("参数解析失败: ")) + errorText);
        err << actionEvent
            << "[ProcessDock] 令牌调整参数解析失败, error="
            << errorText.toStdString()
            << eol;
        return;
    }

    std::string detailText;
    const bool adjustOk = ks::process::ApplyTokenPrivilegeEditsByPid(
        request.tokenSourcePid,
        request.tokenDesiredAccess,
        request.duplicatePrimaryToken,
        request.tokenPrivilegeEdits,
        &detailText);
    std::ostringstream desiredAccessStream;
    desiredAccessStream << "0x" << std::uppercase << std::hex << request.tokenDesiredAccess;

    appendCreateResultLine(ks::i18n::sourceText(QStringLiteral("令牌调整结果: %1")).arg(
        ks::i18n::sourceText(adjustOk ? QStringLiteral("成功") : QStringLiteral("失败"))));
    appendCreateResultLine(detailText.empty()
        ? ks::i18n::sourceText(QStringLiteral("无附加信息"))
        : QString::fromStdString(detailText));
    (adjustOk ? info : err) << actionEvent
        << "[ProcessDock] 令牌调整完成, ok=" << (adjustOk ? "true" : "false")
        << ", sourcePid=" << request.tokenSourcePid
        << ", desiredAccess=" << desiredAccessStream.str()
        << ", duplicatePrimary=" << (request.duplicatePrimaryToken ? "true" : "false")
        << ", editCount=" << request.tokenPrivilegeEdits.size()
        << ", detail=" << (detailText.empty() ? "无附加信息" : detailText)
        << eol;
}

void ProcessDock::executeCreateProcessRequest()
{
    // 已接受的创建是不可撤销事务：重复点击不排第二个请求，隐藏/关闭页面不撤销系统调用。
    if (m_createProcessInProgress)
    {
        return;
    }

    // 创建进程动作日志：整段流程复用同一个 kLogEvent，避免离散调用链。
    kLogEvent createProcessEvent;
    bool buildOk = false;
    QString errorText;
    const ks::process::CreateProcessRequest request = buildCreateProcessRequestFromUi(&buildOk, &errorText);
    if (!buildOk)
    {
        appendCreateResultLine(ks::i18n::sourceText(QStringLiteral("参数解析失败: ")) + errorText);
        err << createProcessEvent
            << "[ProcessDock] CreateProcess 参数解析失败, error="
            << errorText.toStdString()
            << eol;
        return;
    }

    ScopedProcessActionHandle tokenIdentityHold(nullptr);
    std::uint64_t expectedTokenCreationTime100ns = 0;
    if (request.tokenModeEnabled)
    {
        bool cachedSourceExited = false;
        for (const auto& pair : m_cacheByIdentity)
        {
            const auto& record = pair.second.record;
            if (record.pid == request.tokenSourcePid && record.creationTime100ns > expectedTokenCreationTime100ns)
            {
                expectedTokenCreationTime100ns = record.creationTime100ns;
                cachedSourceExited = pair.second.isExitedInLatestRound;
            }
        }
        std::string identityError;
        const bool identityKnown = !cachedSourceExited &&
            (expectedTokenCreationTime100ns != 0U || ks::process::QueryProcessCreationTimeByPid(
                request.tokenSourcePid, &expectedTokenCreationTime100ns, &identityError));
        HANDLE rawIdentityHandle = nullptr;
        const bool pinned = identityKnown && acquireProcessActionIdentityHold(
            request.tokenSourcePid, expectedTokenCreationTime100ns, &rawIdentityHandle, &identityError);
        tokenIdentityHold = ScopedProcessActionHandle(rawIdentityHandle);
        if (!pinned || !tokenSourceIdentityIsActive(
            tokenIdentityHold.get(), expectedTokenCreationTime100ns, &identityError))
        {
            if (identityError.empty()) identityError = "process identity is unavailable; action skipped";
            appendCreateResultLine(ks::i18n::sourceText(QStringLiteral("调用结果: %1")).arg(
                ks::i18n::sourceText(QStringLiteral("失败"))));
            appendCreateResultLine(QString::fromStdString(identityError));
            err << createProcessEvent << identityError << eol;
            return;
        }
    }

    using LaunchOutcome = std::pair<bool, ks::process::CreateProcessResult>;
    const auto promise = std::make_shared<QPromise<LaunchOutcome>>();
    auto* watcher = new QFutureWatcher<LaunchOutcome>(this);
    // 记录自身禁用状态，不把父容器临时禁用永久写进按钮。
    const bool launchButtonWasEnabled = m_launchProcessButton != nullptr
        && m_launchProcessButton->isEnabledTo(m_launchProcessButton->parentWidget());
    connect(watcher, &QFutureWatcher<LaunchOutcome>::finished, this,
        [this, watcher, launchButtonWasEnabled]() {
        LaunchOutcome outcome = watcher->future().takeResult();
        watcher->deleteLater();
        m_createProcessInProgress = false;
        if (m_launchProcessButton != nullptr)
        {
            m_launchProcessButton->setEnabled(launchButtonWasEnabled);
        }
        const bool launchOk = outcome.first;
        const ks::process::CreateProcessResult& createResult = outcome.second;
        appendCreateResultLine(ks::i18n::sourceText(QStringLiteral("调用结果: %1")).arg(
            ks::i18n::sourceText(launchOk ? QStringLiteral("成功") : QStringLiteral("失败"))));
        appendCreateResultLine(ks::i18n::sourceText(QStringLiteral("路径模式: %1")).arg(
            createResult.usedTokenPath ? QStringLiteral("Token") : QStringLiteral("CreateProcessW")));
        appendCreateResultLine(ks::i18n::sourceText(QStringLiteral("错误码: %1")).arg(createResult.win32Error));
        appendCreateResultLine(QString::fromStdString(createResult.detailText));
        if (createResult.processInfoAvailable)
        {
            appendCreateResultLine(
                ks::i18n::sourceText(QStringLiteral(
                    "输出 PI: pid=%1 tid=%2（后端已关闭返回的 hProcess/hThread 句柄快照: 0x%3 / 0x%4）"))
                .arg(createResult.dwProcessId)
                .arg(createResult.dwThreadId)
                .arg(QString::number(createResult.hProcess, 16))
                .arg(QString::number(createResult.hThread, 16)));
        }
        if (launchOk)
        {
            requestAsyncRefresh(true);
        }
    });
    promise->start();
    watcher->setFuture(promise->future());
    m_createProcessInProgress = true;
    if (m_launchProcessButton != nullptr)
    {
        m_launchProcessButton->setEnabled(false);
    }

    // watcher 的结果连接属于 Dock；Dock 销毁只丢弃展示，不等待、取消或终止已接受创建。
    // 工作线程只持有请求/结果/日志事件，后端继续按原顺序关闭返回的进程和线程句柄。
    QRunnable* launchTask = QRunnable::create([request, promise, createProcessEvent,
        expectedTokenCreationTime100ns, tokenIdentityHold = std::move(tokenIdentityHold)]() {
        LaunchOutcome outcome{};
        outcome.second.usedTokenPath = request.tokenModeEnabled;
        try
        {
            if (request.tokenModeEnabled && !tokenSourceIdentityIsActive(
                tokenIdentityHold.get(), expectedTokenCreationTime100ns, &outcome.second.detailText))
            {
                outcome.second.win32Error = ERROR_PROCESS_ABORTED;
            }
            else
            {
                outcome.first = ks::process::LaunchProcess(request, &outcome.second);
            }
        }
        catch (...)
        {
            // 即使后端抛出异常，也交付一次失败并结束 future，不能让执行按钮永久停在 busy。
            outcome.first = false;
            outcome.second.success = false;
            outcome.second.win32Error = ERROR_UNHANDLED_EXCEPTION;
        }
        const auto& createResult = outcome.second;
        (outcome.first ? info : err) << createProcessEvent
            << "[ProcessDock] CreateProcess 请求完成, ok=" << (outcome.first ? "true" : "false")
            << ", tokenMode=" << (request.tokenModeEnabled ? "true" : "false")
            << ", error=" << createResult.win32Error
            << ", detail=" << createResult.detailText
            << eol;
        promise->addResult(std::move(outcome));
        promise->finish();
    });
    launchTask->setAutoDelete(true);
    QThreadPool::globalInstance()->start(launchTask);
}

bool ProcessDock::isTreeModeEnabled() const
{
    // 未勾选友好视图通常表示树状视图；点表头后内部可临时切为普通扁平枚举。
    return m_friendlyViewCheck != nullptr &&
        !m_friendlyViewCheck->isChecked() &&
        !m_flatListForcedByHeaderSort;
}

bool ProcessDock::isFriendlyViewEnabled() const
{
    // Inputs: current checkbox pointer/state.
    // Processing: guard nullptr during construction and return the user-facing switch state.
    // Return: true when friendly grouping should override the legacy tree/list order.
    return m_friendlyViewCheck != nullptr && m_friendlyViewCheck->isChecked();
}

ProcessDock::ViewMode ProcessDock::currentViewMode() const
{
    // 下拉项的 data 约定：>=0 表示内置预设的 ViewMode 值，<0 表示自定义视图。
    if (m_viewModeCombo == nullptr)
    {
        return ViewMode::Monitor;
    }

    bool parseOk = false;
    const int dataValue = m_viewModeCombo->currentData().toInt(&parseOk);
    if (!parseOk || dataValue < 0 || dataValue >= static_cast<int>(ViewMode::Count))
    {
        // 自定义视图没有对应的内置预设：按监视视图处理，
        // 它只用于“恢复默认列”和刷新预算判定，不影响自定义视图当前的列集合。
        return ViewMode::Monitor;
    }
    return static_cast<ViewMode>(dataValue);
}

int ProcessDock::currentCustomViewIndex() const
{
    if (m_viewModeCombo == nullptr)
    {
        return -1;
    }

    bool parseOk = false;
    const int dataValue = m_viewModeCombo->currentData().toInt(&parseOk);
    if (!parseOk || dataValue >= 0)
    {
        return -1;
    }

    const int customIndex = -dataValue - 1;
    return (customIndex < static_cast<int>(m_customViews.size())) ? customIndex : -1;
}

bool ProcessDock::isStaticDetailIntensiveViewActive() const
{
    // 输入：进程表当前的列显隐状态。
    // 处理：判断是否显示了需要逐进程打开句柄才能补齐的静态字段。
    // 返回：true 表示后台刷新应使用更高的静态详情预算并执行签名校验。
    // 这样做比把预算写死在“详细信息视图”上更准确：用户在监视视图里手动加上
    // 命令行或描述列时，同样需要这些字段被真正补齐。
    return isProcessColumnVisible(TableColumn::Signature) ||
        isProcessColumnVisible(TableColumn::Path) ||
        isProcessColumnVisible(TableColumn::CommandLine) ||
        isProcessColumnVisible(TableColumn::User) ||
        isProcessColumnVisible(TableColumn::Description) ||
        isProcessColumnVisible(TableColumn::Platform);
}

void ProcessDock::executeR0SuspendProcessAction()
{
    const std::vector<ProcessActionTarget> actionTargets = selectedActionTargets();
    if (actionTargets.empty())
    {
        kLogEvent logEvent;
        warn << logEvent << "[ProcessDock] executeR0SuspendProcessAction 被忽略：当前没有选中进程。" << eol;
        return;
    }

    dispatchProcessActionTargetsInParallel(
        QStringLiteral("R0挂起进程"),
        actionTargets,
        [](const ProcessActionTarget& actionTarget, std::string* detailTextOut)
        {
            return suspendProcessByR0Driver(actionTarget.record.pid, detailTextOut);
        },
        false,
        false,
        true);
}

void ProcessDock::executeR0ResumeProcessAction()
{
    const std::vector<ProcessActionTarget> actionTargets = selectedActionTargets();
    if (actionTargets.empty())
    {
        kLogEvent logEvent;
        warn << logEvent << "[ProcessDock] executeR0ResumeProcessAction 被忽略：当前没有选中进程。" << eol;
        return;
    }

    dispatchProcessActionTargetsInParallel(
        processContextText("process.menu.r0_resume", QStringLiteral("R0恢复进程")),
        actionTargets,
        [](const ProcessActionTarget& actionTarget, std::string* detailTextOut)
        {
            return resumeProcessByR0Driver(actionTarget.record.pid, detailTextOut);
        },
        false,
        false,
        true);
}

QString ProcessDock::hvmDispositionStatusAdvice(const unsigned long status)
{
    /*
     * 把状态码翻成"接下来该做什么"。
     *
     * 光把 status=3 摆给人看等于没说：这些码大部分是**前提没满足**，而每一条
     * 前提要人做的事都不一样，有两条甚至方向相反（一条是"还没起来，先 prepare"，
     * 另一条是"正在跑，先停下"）。hvm_ctl 早就在打这些提示，界面这边缺了，
     * 于是同一个拒绝在命令行下能照着做、在界面上只剩一个数字。
     */
    switch (status)
    {
    case KSWORD_ARK_HVM_PROCESS_STATUS_REQUIRES_RESIDENT_STOPPED:
        return ks::i18n::sourceText(QStringLiteral("虚拟化常驻正在运行，而安装处置要求它停着——常驻期间退出路径不持锁读这张表。请先用右上角的虚拟化按钮停止常驻，装上处置后再启动。"));
    case KSWORD_ARK_HVM_PROCESS_STATUS_NOT_PREPARED:
        return ks::i18n::sourceText(QStringLiteral("虚拟化运行时还没准备过。请先在内核页完成 prepare，并且要带 EPTP 切换后端。"));
    case KSWORD_ARK_HVM_PROCESS_STATUS_CR3_TRACKING_REQUIRED:
        return ks::i18n::sourceText(QStringLiteral("缺 CR3 追踪。处置的作用范围完全靠它来区分是哪个进程；没有它，拒绝会落到整台机器而不是一个进程上，所以这里是拒绝而不是降级。请先打开 CR3 追踪再启动常驻——这一位在常驻启动时写进 VMCS，起来之后改不了。"));
    case KSWORD_ARK_HVM_PROCESS_STATUS_EPTP_SWITCH_REQUIRED:
        return ks::i18n::sourceText(QStringLiteral("缺 EPTP 切换后端。没有第二套页表层次就没有\"受限\"可选。请在 prepare 时启用它。"));
    case KSWORD_ARK_HVM_PROCESS_STATUS_TRANSLATION_FAILED:
        return ks::i18n::sourceText(QStringLiteral("这个地址在目标进程里翻译不出物理页。请确认它确实落在该进程已映射的代码上。"));
    case KSWORD_ARK_HVM_PROCESS_STATUS_PROTECTED_TARGET:
        return ks::i18n::sourceText(QStringLiteral("拒绝对该目标动手：系统进程与本程序自身不在可处置范围内。"));
    case KSWORD_ARK_HVM_PROCESS_STATUS_ALREADY_ARMED:
        return ks::i18n::sourceText(QStringLiteral("这个进程已经有一条处置了。请先解除再重新下达。"));
    case KSWORD_ARK_HVM_PROCESS_STATUS_TABLE_FULL:
        return ks::i18n::sourceText(QStringLiteral("处置表已满。请先解除一条不再需要的。"));
    case KSWORD_ARK_HVM_PROCESS_STATUS_NOT_FOUND:
        return ks::i18n::sourceText(QStringLiteral("这个进程上没有已安装的处置。"));
    case KSWORD_ARK_HVM_PROCESS_STATUS_PROCESS_LOOKUP_FAILED:
        return ks::i18n::sourceText(QStringLiteral("找不到这个进程，它可能已经退出。"));
    case KSWORD_ARK_HVM_PROCESS_STATUS_CONFIRMATION_REQUIRED:
        return ks::i18n::sourceText(QStringLiteral("被安全策略拦下，需要显式确认。"));
    default:
        return QString();
    }
}

void ProcessDock::showHvmDispositionResult(
    const QString& title,
    const bool actionOk,
    const std::string& detailText,
    const unsigned long status,
    const kLogEvent& actionEvent,
    const QString& successAdvice)
{
    // 日志与弹窗都要：日志留调用链，弹窗让人当场看到结论。
    // 只记日志不弹窗的话，"前提没满足"这类拒绝在界面上完全无声。
    showActionResultMessage(title, actionOk, detailText, actionEvent);
    const QString detail = QString::fromStdString(detailText);
    if (actionOk)
    {
        /*
         * 成功时也要给一句话，因为"成功"在这里指的是**处置装上了**，不是
         * 目标已经死掉/停住了。这两件事之间隔着一个不确定的时间差：注入只在
         * 目标地址空间真的执行到那一页时才发生。装上之后目标可能还在列表里
         * 待一会儿——不解释的话，那段时间看起来就像失败。
         */
        QMessageBox::information(
            this,
            title,
            successAdvice.isEmpty()
                ? detail
                : (successAdvice + QStringLiteral("\n\n") + detail));
        return;
    }
    // 先说该怎么办，再附上原始那行——两者都要：一行给人看，一行给排查用。
    const QString advice = hvmDispositionStatusAdvice(status);
    QMessageBox::warning(
        this,
        title,
        advice.isEmpty() ? detail : (advice + QStringLiteral("\n\n") + detail));
}

/*
 * 把 R-1 安装的三条前提按顺序补齐。成功返回 true；失败时自己把原因报出来。
 *
 * 处置与注入共用这一段。抽出来不是为了少写几行，而是因为这里每一步的顺序都是
 * 硬的（CR3 追踪与后端只在 PREPARE / 建 VMCS 时被读；安装要求常驻停着；teardown
 * 会清掉 EPT，所以 prepare 必须排在它之后）。留两份副本，早晚有一份会先改。
 */
/*
 * 装完之后把常驻恢复回去。失败返回 true（"这一步出问题了"）。
 *
 * 单独一个函数是因为它的失败要与安装失败分开报：走到这里时东西**已经装上了**，
 * 只是没人在执行它。混成一句会让人以为什么都没发生，然后下一次安装撞上
 * ALREADY_ARMED 却不知道为什么。
 */
bool ProcessDock::stepFailedRestartResident(
    HvmActionResult& output,
    const ks::i18n::SourceTextSnapshot& translator)
{
    const ksword::hvm::HvmCommandResult started = ksword::hvm::startResident(0UL);

    if (started.ok)
    {
        return false;
    }
    output = {false, (translator.sourceText(QStringLiteral("启动常驻（已经装上了，但常驻没起来）")) +
            QStringLiteral("：") + started.message).toStdString(), KSWORD_ARK_HVM_PROCESS_STATUS_OK, {}};
    return true;
}

bool ProcessDock::prepareHvmForArming(
    HvmActionResult& output,
    const ks::i18n::SourceTextSnapshot& translator)
{
    const auto stepFailed = [&](const QString& stepName,
                                const ksword::hvm::HvmCommandResult& r) {
        if (r.ok)
        {
            return false;
        }
        output = {false, (stepName + QStringLiteral("：") + r.message).toStdString(), KSWORD_ARK_HVM_PROCESS_STATUS_OK, {}};
        return true;
    };
    // 停常驻。已经停着时返回成功，不需要先查。
    if (stepFailed(translator.sourceText(QStringLiteral("停止常驻")),
                   ksword::hvm::stopResident(0UL)))
    {
        return false;
    }
    /*
     * 释放资源。必须做，不能因为"看起来已经准备好了"就跳过：
     * 后端与 CR3 追踪都只在 PREPARE / 建 VMCS 时被读，而 ensurePrepared 在资源
     * 已就绪时不会重发 PREPARE——不先释放，这两个设置这一轮根本不会生效。
     */
    if (stepFailed(translator.sourceText(QStringLiteral("释放资源")),
                   ksword::hvm::releaseResources(0UL)))
    {
        return false;
    }
    /*
     * CR3 追踪：处置的作用域完全靠它，且只在建 VMCS 时被读。
     *
     * 必须先读再写。CR 策略的 OP_SET 是**整体替换**而不是合并
     * （hvm_cr_policy.c 里直接 `CrPolicyFlags = flags`、`Cr0PinnedMask = ...`），
     * 所以直接发一个 `0, 0, trackCr3=true, false, false` 会把用户在 CR 策略
     * 面板里配的 CR0/CR4 钉住掩码清零、把 DR 拦截和日志一起关掉——而且悄无
     * 声息。我们要改的只有 CR3 追踪这一位，其余必须原样带回去。
     *
     * 走 applyCrPolicy 而不是自己发 IOCTL，还因为它带写权限门：R-1 写权限
     * 关着的时候这条链路本来就不该改任何策略。
     */
    const ksword::hvm::HvmCrPolicyResult currentCrPolicy =
        ksword::hvm::readCrPolicy();
    const ksword::hvm::HvmCrPolicyResult crResult = ksword::hvm::applyCrPolicy(
        currentCrPolicy.ok ? currentCrPolicy.cr0PinnedMask : 0ULL,
        currentCrPolicy.ok ? currentCrPolicy.cr4PinnedMask : 0ULL,
        true,
        currentCrPolicy.ok ? currentCrPolicy.interceptDr : false,
        currentCrPolicy.ok ? currentCrPolicy.log : false);
    if (!crResult.ok)
    {
        output = {false, crResult.message.toStdString(), KSWORD_ARK_HVM_PROCESS_STATUS_CR3_TRACKING_REQUIRED, {}};
        return false;
    }
    /*
     * 受限层次的唯一来源是 EPTP 切换后端，它在 PREPARE 时选定。
     *
     * 打开它之前要先挡住互斥项：私有 EPT 与 VMFUNC 都与这套后端互斥，驱动在
     * 任何分配之前就会拒绝。手动勾这个开关的路径有这道检查，这里补上——
     * 少了它，最后一步启动常驻会以一个与真因无关的状态码失败，而处置那时
     * 已经装上了。
     */
    if (ksword::hvm::isLocalEptEnabled() || ksword::hvm::isVmFuncEnabled())
    {
        output = {false, translator.sourceText(QStringLiteral("R-1 处置需要 EPTP 切换后端，而它与「每处理器私有 EPT」「VMFUNC」互斥。请先在虚拟化菜单里关掉这两项。")).toStdString(), KSWORD_ARK_HVM_PROCESS_STATUS_EPTP_SWITCH_REQUIRED, {}};
        return false;
    }
    ksword::hvm::setEptpSwitchEnabled(true);
    if (stepFailed(translator.sourceText(QStringLiteral("准备资源")),
                   ksword::hvm::ensurePrepared()))
    {
        return false;
    }
    /* 三条前提都就位了。 */
    return true;
}

void ProcessDock::submitHvmAction(const QString& title, const ProcessActionTarget& target,
    std::function<HvmActionResult()> work)
{
    if (!m_hvmOperation) m_hvmOperation = std::make_unique<ks::ui::AsyncOperation>(this);
    if (m_hvmOperation->isBusy()) return;
    const kLogEvent event;
    const auto exceptionText = ks::i18n::sourceText(QStringLiteral("后台任务发生异常。")).toStdString();
    m_hvmOperation->submitTransaction<std::function<HvmActionResult()>, HvmActionResult>(std::move(work),
        [target, event, exceptionText](const std::function<HvmActionResult()>& action)
        {
            HvmActionResult result;
            HANDLE raw = nullptr;
            if (!target.isKernelOnly && !acquireProcessActionIdentityHold(target.record.pid,
                target.record.creationTime100ns, &raw, &result.detail)) return result;
            const ScopedProcessActionHandle identity(raw);
            try { result = action(); }
            catch (const std::exception& error) { result.detail = error.what(); }
            catch (...) { result.detail = exceptionText; }
            (result.ok ? info : err) << event << "[ProcessDock] HVM transaction completed, pid=" << target.record.pid
                << ", identity=" << target.identityKey << ", ok=" << result.ok << ", status=" << result.status
                << ", detail=" << result.detail << ", advice=" << result.advice.toStdString() << eol;
            return result;
        },
        [this, title, event](const HvmActionResult& result, std::uint64_t)
        { showHvmDispositionResult(title, result.ok, result.detail, result.status, event, result.advice); return true; },
        [this, title, event, exceptionText](std::exception_ptr)
        { showHvmDispositionResult(title, false, exceptionText, KSWORD_ARK_HVM_PROCESS_STATUS_OK, event); },
        [event](ks::ui::AsyncOperationOutcome outcome)
        { info << event << "[ProcessDock] HVM transaction cleanup, outcome=" << static_cast<int>(outcome) << eol; });
}

void ProcessDock::executeHvmProcessDispositionAction(
    const unsigned long operation)
{
    // 输入：operation 取 FREEZE / TERMINATE / RELEASE。
    // 处理：解析目标页的客户线性地址，确认后下达一次 R-1 处置。
    // 返回：无返回值；结果通过消息框与日志反馈。
    if ((m_hvmOperation && m_hvmOperation->isBusy()) || (m_hvmPreflightOperation && m_hvmPreflightOperation->isBusy())) return;
    const std::vector<ProcessActionTarget> actionTargets = selectedActionTargets();
    if (actionTargets.empty())
    {
        kLogEvent logEvent;
        warn << logEvent
            << "[ProcessDock] executeHvmProcessDispositionAction 被忽略：当前没有选中进程。"
            << eol;
        return;
    }
    const QString hvmName = ks::settings::hvmDisplayNameLabel(
        ks::settings::loadAppearanceSettings().hvmDisplayName);
    /*
     * 写权限门。冻结、结束、解除都会改变系统状态，全部归它管。
     *
     * 这道门是进程内的第二道，与驱动侧的确认令牌和 FILE_WRITE_ACCESS 并存。
     * 漏掉它的后果不是"少一层保险"，而是这条链路成了绕过它的路：菜单里把
     * R-1 设成只读观测之后，右键仍然能改 CR 策略、仍然能冻结和结束进程。
     */
    if (!ksword::hvm::isWriteAccessEnabled())
    {
        QMessageBox::information(
            this,
            hvmName,
            ks::i18n::sourceText(QStringLiteral("R-1 写权限当前是关闭的（只读观测）。进程处置会改变系统状态，请先在虚拟化菜单里开启写权限。")));
        return;
    }
    const ProcessActionTarget& target = actionTargets.front();
    const unsigned long targetPid = target.record.pid;

    if (operation == KSWORD_ARK_HVM_PROCESS_OP_RELEASE)
    {
        const QString title = ks::i18n::sourceText(QStringLiteral("%1 解除（冻结/结束）")).arg(hvmName);
        submitHvmAction(title, target, [targetPid]
        {
        ksword::ark::DriverClient releaseClient;
        const ksword::ark::HvmProcessResult releaseResult =
            releaseClient.controlHvmProcess(
                KSWORD_ARK_HVM_PROCESS_OP_RELEASE,
                targetPid,
                0ULL,
                true);

            return HvmActionResult{releaseResult.io.ok && releaseResult.response.status == KSWORD_ARK_HVM_PROCESS_STATUS_OK,
                releaseResult.io.message, releaseResult.response.status, {}};
        });
        return;
    }

    /*
     * 默认走一键：自动选页、自动补齐前提，只跟人确认一次。
     *
     * 之前的形态要求用户先开 CR3 追踪、再带 EPTP 后端 prepare、再停常驻、再回来
     * 右键、还要自己填一个十六进制地址——五步里任何一步漏掉都只换来一个拒绝码。
     * 那不是"能力强"，那是把驱动的内部约束原样倒给了用户。
     *
     * 这些约束本身没消失（安装确实要求常驻停着），但它们全都是**可以由界面代劳
     * 的顺序问题**，不是需要人做判断的问题。所以这里把整条链走完，只在动手前
     * 说清楚会发生什么。
     *
     * 按住 Shift 走旧的手选地址路径——保留它是因为自动选页有一个真实的边界：
     * 它取的是"此刻某个线程在执行的页"，对一个正好卡在别处的进程未必是最想钉
     * 的那一页。
     */
    const bool manualAddress =
        (QApplication::keyboardModifiers() & Qt::ShiftModifier) != 0;
    /*
     * 自动选页：优先取"此刻某个线程正在执行的地址"，取不到才回落到入口点。
     *
     * 顺序不能反。入口点只在启动时执行一次，对已经跑起来的进程钉在那里等于
     * 什么都没做，而那和成功在外面看不出区别——这类静默失效是这套机制最贵的
     * 失败方式，不该出现在默认路径上。
     */
    if (!m_hvmPreflightOperation) m_hvmPreflightOperation = std::make_unique<ks::ui::AsyncOperation>(this);
    m_hvmPreflightOperation->submit<ProcessActionTarget, quint64>(target,
        [](const ProcessActionTarget& value, const ks::ui::AsyncOperationToken&)
        {
            HANDLE raw = nullptr; std::string detail;
            if (!value.isKernelOnly && !acquireProcessActionIdentityHold(value.record.pid,
                value.record.creationTime100ns, &raw, &detail)) return quint64(0);
            const ScopedProcessActionHandle identity(raw);
            quint64 address = hvmProcessRunningThreadRip(value.record.pid);
            return address != 0 ? address : hvmProcessEntryPointAddress(value.record.pid);
        },
        [this, operation, target, manualAddress](const quint64& address, std::uint64_t)
        { continueHvmProcessDispositionAction(operation, target, manualAddress, address); return true; },
        [this, hvmName](std::exception_ptr)
        { const kLogEvent event; showHvmDispositionResult(hvmName, false,
            ks::i18n::sourceText(QStringLiteral("后台任务发生异常。")).toStdString(), 0, event); });
}

void ProcessDock::continueHvmProcessDispositionAction(const unsigned long operation,
    ProcessActionTarget target, const bool manualAddress, quint64 guestLinearAddress)
{
    const auto targetPid = target.record.pid;
    const QString hvmName = ks::settings::hvmDisplayNameLabel(ks::settings::loadAppearanceSettings().hvmDisplayName);
    if (manualAddress)
    {
    const QString defaultAddress = QStringLiteral("0x%1")
        .arg(guestLinearAddress, 0, 16);
    /*
     * 自建对话框而不是 QInputDialog::getText。
     *
     * QInputDialog 的标签**不自动换行**，宽度按最长的一行算。这段说明有三句话，
     * 于是对话框被撑到比主窗口还宽，右边的按钮直接被切出屏幕——实测就是这样，
     * 用户看到的是一个没有取消按钮的框。加 \n 手工断行治不了本：任何一种语言的
     * 译文变长就会重新撑破，而写这段说明的人不会再回来量一次。
     *
     * 所以显式开自动换行并限死宽度，让"文本多长"和"对话框多宽"彻底解耦。
     */
    QDialog addressDialog(this);
    addressDialog.setWindowTitle(
        ks::i18n::sourceText(QStringLiteral("%1 进程处置：选择要拒绝执行的页"))
            .arg(hvmName));
    QVBoxLayout* const addressLayout = new QVBoxLayout(&addressDialog);
    ks::ui::StyleSecondaryWindow(&addressDialog);
    ks::ui::StyleSecondaryContentLayout(addressLayout);
    QLabel* const addressHint = new QLabel(
        // 整串一行：跨行拼接会被 i18n 审计按分段逐条要词条。
        ks::i18n::sourceText(QStringLiteral("输入该进程内一个会被执行到的客户线性地址（十六进制）。\n处置作用在这个地址所在的整页上。若这一页在处置期间从未被执行，拒绝就不会发生——那和成功在外面看不出区别。\n默认值是主模块入口点，对刚启动的进程有效。")),
        &addressDialog);
    addressHint->setWordWrap(true);
    addressHint->setMaximumWidth(520);
    addressLayout->addWidget(addressHint);
    QLineEdit* const addressEdit = new QLineEdit(defaultAddress, &addressDialog);
    addressEdit->selectAll();
    addressLayout->addWidget(addressEdit);
    QDialogButtonBox* const addressButtons = new QDialogButtonBox(
        QDialogButtonBox::Ok | QDialogButtonBox::Cancel,
        &addressDialog);
    addressLayout->addWidget(addressButtons);
    ks::ui::StyleSecondaryButtonBox(addressButtons);
    connect(addressButtons, &QDialogButtonBox::accepted, &addressDialog, &QDialog::accept);
    connect(addressButtons, &QDialogButtonBox::rejected, &addressDialog, &QDialog::reject);
    addressEdit->setFocus();
    if (addressDialog.exec() != QDialog::Accepted)
    {
        return;
    }
    const QString addressText = addressEdit->text();
    bool addressParsed = false;
    guestLinearAddress =
        addressText.trimmed().startsWith(QStringLiteral("0x"), Qt::CaseInsensitive)
            ? addressText.trimmed().mid(2).toULongLong(&addressParsed, 16)
            : addressText.trimmed().toULongLong(&addressParsed, 16);
    if (!addressParsed || guestLinearAddress == 0ULL)
    {
        QMessageBox::warning(
            this,
            ks::i18n::sourceText(QStringLiteral("地址无效")),
            ks::i18n::sourceText(QStringLiteral(
                "要拒绝执行的地址必须是非零的十六进制值。")));
        return;
    }
    }
    if (guestLinearAddress == 0ULL)
    {
        QMessageBox::warning(
            this,
            ks::i18n::sourceText(QStringLiteral("地址无效")),
            ks::i18n::sourceText(QStringLiteral("取不到这个进程正在执行的地址，也读不到它的主模块入口点。按住 Shift 再点这一项可以手动指定要拒绝执行的地址。")));
        return;
    }

    const bool freezing = operation == KSWORD_ARK_HVM_PROCESS_OP_FREEZE;
    const QString actionTitle = freezing
        ? ks::i18n::sourceText(QStringLiteral("%1 冻结进程")).arg(hvmName)
        : ks::i18n::sourceText(QStringLiteral("%1 结束进程")).arg(hvmName);
    /*
     * 两段风险说明不同，因为两个操作的性质不同：冻结可逆、代价是自旋占核；
     * 结束不可逆。合成一段会让其中一个的说明是错的。
     */
    // 两串各写一行，理由同上。
    const QString riskText = freezing
        ? ks::i18n::sourceText(QStringLiteral("冻结在硬件层拒绝该地址空间执行这一页，进程状态不变、可解除。代价是被冻结的线程会在故障上自旋，持续占用一个核。生效时机取决于目标何时再执行到这一页，因此不是即时的。安装过程会自动停止并重新启动虚拟化常驻——这期间全机器的虚拟化监控是断开的。"))
        : ks::i18n::sourceText(QStringLiteral("结束在硬件层向该进程注入未定义指令异常，由系统自身的未处理异常路径拆除进程。不可逆，可能造成数据丢失。生效时机取决于目标何时再执行到这一页，因此进程退出可能有延迟。安装过程会自动停止并重新启动虚拟化常驻——这期间全机器的虚拟化监控是断开的。"));
    if (!ks::ui::confirmDestructiveAction(
            this,
            QStringLiteral("process-disposition-hvm"),
            actionTitle,
            ks::i18n::sourceText(QStringLiteral("PID %1；页 0x%2"))
                .arg(targetPid)
                .arg(guestLinearAddress, 0, 16),
            riskText))
    {
        clearContextActionBinding();
        return;
    }

    kLogEvent actionEvent;
    warn << actionEvent
        << "[ProcessDock] executeHvmProcessDispositionAction: op="
        << operation
        << " pid=" << targetPid
        << eol;
    const auto translator = ks::i18n::LanguageManager::instance().sourceTextSnapshot();
    // Accept the confirmed effect before returning to the event loop. The read
    // controller owns preflight only; the transaction retains the real outcome.
    submitHvmAction(actionTitle, target, [operation, targetPid, guestLinearAddress, actionEvent, translator, freezing]
        {
            HvmActionResult output;
    ksword::ark::DriverClient driverClient;
    /*
     * 把三条前提按顺序补齐，再下达处置，最后把常驻恢复回去。
     *
     * 顺序是硬的，不是风格：
     *   - CR3 追踪与 EPTP 后端都在**建 VMCS / prepare 时**被消费，常驻起来之后
     *     再设置不生效，所以必须排在启动常驻之前；
     *   - 安装本身要求常驻停着（退出路径不持锁读这张表），所以要先停；
     *   - teardown 会清掉 EPT 与层次池，所以 prepare 必须在 teardown 之后。
     *
     * 每一步都不检查"是不是本来就满足"，一律重做一遍：查一遍状态再决定跳过哪
     * 一步，需要把驱动的状态机在界面这边复制一份，而那份副本一旦与驱动不同步
     * 就会跳过一个其实没满足的前提，再把失败归到别处。重做是幂等的，代价只是
     * 几次 IOCTL。
     */
    /*
     * 每一步都走 ksword::hvm 那一层，不自己拼 controlHvm。
     *
     * 直接拼的代价刚刚付过一次：每条命令的许可位白名单各不相同（stop/teardown
     * 只收 UI_CONFIRMED，prepare 不收 FORCE），而驱动的检查是
     * `(flags & ~allowedFlags) != 0` —— 多给一位整条请求就是 INVALID_REQUEST，
     * 不是忽略多余的位。自己拼等于把驱动的规则在第二个地方重抄一遍，抄错了
     * 只会换回一句"请求不合法"，不说是哪一位多了。
     *
     * 那一层还顺带处理了 generation 传递、资源已就绪时不重复 PREPARE、以及把
     * 协议状态码翻成已本地化的原因——这三件如果在这里重做，就是第三份副本。
     */
    if (!prepareHvmForArming(output, translator))
    {
        return output;
    }
    // 下达处置。此刻常驻是停着的，正是安装要求的状态。
    const ksword::ark::HvmProcessResult result = driverClient.controlHvmProcess(
        operation,
        targetPid,
        static_cast<std::uint64_t>(guestLinearAddress),
        true);
    const bool armed = result.io.ok &&
        result.response.status == KSWORD_ARK_HVM_PROCESS_STATUS_OK;
    if (armed)
    {
        /*
         * 恢复常驻——处置只有在常驻起来之后才真的生效。
         * startResident 内部会按需先做自检，所以这里不用单独发一次。
         *
         * 这一步失败要单独报：处置**已经装上了**，只是没人在执行它。把它和安装
         * 失败混成一句，会让人以为什么都没发生，然后下一次安装撞上 ALREADY_ARMED
         * 却不知道为什么。
         */
        if (stepFailedRestartResident(output, translator))
        {
            return output;
        }
    }
    /*
     * 生效时机要单独说，因为它不是即时的。
     *
     * 拒绝发生在目标地址空间**执行到那一页**的那一刻。目标要是正卡在等待、
     * 睡眠或别的代码路径上，处置就一直等着——进程会继续留在列表里。不写这
     * 一句，那段等待期看起来和"没生效"完全一样，而两者要做的事相反：一个是
     * 等，一个是换一页重下。
     */
    const QString successAdvice = armed
        ? (freezing
            ? translator.sourceText(QStringLiteral("处置已装上。它在目标下一次执行到这一页时才生效，所以进程可能不会立刻停住——正卡在等待或睡眠中的进程要等它再次运行到那里。若长时间没有反应，多半是这一页没被执行到：按住 Shift 重新下达可以换一个地址。"))
            : translator.sourceText(QStringLiteral("处置已装上。它在目标下一次执行到这一页时才生效，所以进程退出可能有延迟——正卡在等待或睡眠中的进程要等它再次运行到那里，期间它会继续留在列表里。若长时间没有退出，多半是这一页没被执行到：按住 Shift 重新下达可以换一个地址。")))
        : QString();
    return HvmActionResult{armed, result.io.message, result.response.status, successAdvice};
    });
}

void ProcessDock::executeHvmInjectAction(const unsigned long operation)
{
    // 输入：operation 取 ARM（注入 DLL）或 RELEASE（撤销）。
    // 处理：补齐前提、选 DLL、下达注入，最后恢复常驻。
    // 返回：无返回值；结果通过消息框与日志反馈。
    if ((m_hvmOperation && m_hvmOperation->isBusy()) || (m_hvmPreflightOperation && m_hvmPreflightOperation->isBusy())) return;
    const std::vector<ProcessActionTarget> actionTargets = selectedActionTargets();
    if (actionTargets.empty())
    {
        kLogEvent logEvent;
        warn << logEvent
            << "[ProcessDock] executeHvmInjectAction 被忽略：当前没有选中进程。"
            << eol;
        return;
    }
    const QString hvmName = ks::settings::hvmDisplayNameLabel(
        ks::settings::loadAppearanceSettings().hvmDisplayName);
    // 往别的进程里放可执行代码，写权限门管得比处置更严，不能少。
    if (!ksword::hvm::isWriteAccessEnabled())
    {
        QMessageBox::information(
            this,
            hvmName,
            ks::i18n::sourceText(QStringLiteral("R-1 写权限当前是关闭的（只读观测）。注入会改变系统状态，请先在虚拟化菜单里开启写权限。")));
        return;
    }
    const ProcessActionTarget& target = actionTargets.front();
    const unsigned long targetPid = target.record.pid;

    if (operation == KSWORD_ARK_HVM_INJECT_OP_RELEASE)
    {
        const QString title = ks::i18n::sourceText(QStringLiteral("%1 撤销注入")).arg(hvmName);
        submitHvmAction(title, target, [targetPid]
        {
        ksword::ark::DriverClient releaseClient;
        const ksword::ark::HvmInjectResult releaseResult =
            releaseClient.controlHvmInject(
                KSWORD_ARK_HVM_INJECT_OP_RELEASE,
                targetPid, 0UL, 0ULL, 0ULL, nullptr, 0UL, true);

            return HvmActionResult{releaseResult.io.ok && releaseResult.response.status == KSWORD_ARK_HVM_INJECT_STATUS_OK,
                releaseResult.io.message, KSWORD_ARK_HVM_PROCESS_STATUS_OK, {}};
        });
        return;
    }

    const QString dllPath = QFileDialog::getOpenFileName(
        this,
        ks::i18n::sourceText(QStringLiteral("%1 注入：选择要加载的 DLL")).arg(hvmName),
        QString(),
        ks::i18n::sourceText(QStringLiteral("动态链接库 (*.dll)")));
    if (dllPath.isEmpty())
    {
        return;
    }
    /*
     * 触发地址取目标线程此刻正在执行的位置。
     *
     * 驱动从这个地址所在的页开始往前找空隙，所以它必须落在一段**会被执行到**的
     * 代码上。入口点不行：它只在启动时执行一次，对已经跑起来的进程等于永远不
     * 触发，而那和成功在外面看不出区别。
     */
    if (!m_hvmPreflightOperation) m_hvmPreflightOperation = std::make_unique<ks::ui::AsyncOperation>(this);
    m_hvmPreflightOperation->submit<ProcessActionTarget, quint64>(target,
        [](const ProcessActionTarget& value, const ks::ui::AsyncOperationToken&)
        {
            HANDLE raw = nullptr; std::string detail;
            if (!value.isKernelOnly && !acquireProcessActionIdentityHold(value.record.pid,
                value.record.creationTime100ns, &raw, &detail)) return quint64(0);
            const ScopedProcessActionHandle identity(raw);
            return hvmProcessRunningThreadRip(value.record.pid);
        },
        [this, target, dllPath](const quint64& address, std::uint64_t)
        { continueHvmInjectAction(target, dllPath, address); return true; },
        [this, hvmName](std::exception_ptr)
        { const kLogEvent event; showHvmDispositionResult(hvmName, false,
            ks::i18n::sourceText(QStringLiteral("后台任务发生异常。")).toStdString(), 0, event); });
}

void ProcessDock::continueHvmInjectAction(ProcessActionTarget target, QString dllPath, const quint64 triggerAddress)
{
    const auto targetPid = target.record.pid;
    const QString hvmName = ks::settings::hvmDisplayNameLabel(ks::settings::loadAppearanceSettings().hvmDisplayName);
    if (triggerAddress == 0ULL)
    {
        QMessageBox::warning(
            this,
            hvmName,
            ks::i18n::sourceText(QStringLiteral("取不到这个进程正在执行的地址，无法确定从哪一页开始找空隙。")));
        return;
    }
    /*
     * LoadLibraryW 在本进程里解析。
     *
     * kernel32 在同一次启动内对所有进程是同一个基址（系统 DLL 的 ASLR 每次启动
     * 重定一次，不是每进程一次），所以这里解析出来的值对目标同样成立。
     */
    const HMODULE kernel32 = ::GetModuleHandleW(L"kernel32.dll");
    const FARPROC loadLibrary = (kernel32 != nullptr)
        ? ::GetProcAddress(kernel32, "LoadLibraryW")
        : nullptr;
    if (loadLibrary == nullptr)
    {
        QMessageBox::warning(
            this,
            hvmName,
            ks::i18n::sourceText(QStringLiteral("解析 LoadLibraryW 失败，无法构造注入外壳。")));
        return;
    }

    const QString actionTitle =
        ks::i18n::sourceText(QStringLiteral("%1 注入 DLL")).arg(hvmName);
    if (!ks::ui::confirmDestructiveAction(
            this,
            QStringLiteral("process-inject-hvm"),
            actionTitle,
            ks::i18n::sourceText(QStringLiteral("PID %1；%2")).arg(targetPid).arg(dllPath),
            ks::i18n::sourceText(QStringLiteral("注入不调用任何内核 API：载荷只存在于该页的执行视图里，读这一页的人看到的仍是原始字节。它跑在目标一个正在运行的线程上——不是新线程，而是把那个线程借用一小段，因此可能与目标当前正在做的事相互干扰。生效时机取决于目标何时再执行到那一页，所以不是即时的。安装过程会自动停止并重新启动虚拟化常驻——这期间全机器的虚拟化监控是断开的。"))))
    {
        clearContextActionBinding();
        return;
    }

    kLogEvent actionEvent;
    warn << actionEvent
        << "[ProcessDock] executeHvmInjectAction: pid=" << targetPid
        << eol;
    const auto translator = ks::i18n::LanguageManager::instance().sourceTextSnapshot();
    submitHvmAction(actionTitle, target, [targetPid, triggerAddress, loadLibrary, dllPath, actionEvent, translator]
        {
            HvmActionResult output;
    if (!prepareHvmForArming(output, translator))
    {
        return output;
    }
    /*
     * 路径按 UTF-16 传（LoadLibraryW），长度不含结尾的零——驱动把超出长度的部分
     * 补零，结尾符因此是白来的。
     */
    const std::wstring widePath = dllPath.toStdWString();
    const unsigned long payloadBytes = static_cast<unsigned long>(
        widePath.size() * sizeof(wchar_t));
    ksword::ark::DriverClient driverClient;
    const ksword::ark::HvmInjectResult result = driverClient.controlHvmInject(
        KSWORD_ARK_HVM_INJECT_OP_ARM,
        targetPid,
        KSWORD_ARK_HVM_INJECT_TYPE_DLL_PATH,
        static_cast<std::uint64_t>(triggerAddress),
        static_cast<std::uint64_t>(reinterpret_cast<ULONG_PTR>(loadLibrary)),
        reinterpret_cast<const unsigned char*>(widePath.c_str()),
        payloadBytes,
        true);
    const bool armed = result.io.ok &&
        result.response.status == KSWORD_ARK_HVM_INJECT_STATUS_OK;
    if (armed)
    {
        // 注入只有在常驻起来之后才真的生效。这一步失败要单独报：注入**已经装上
        // 了**，只是没人在执行它。
        if (stepFailedRestartResident(output, translator))
        {
            return output;
        }
    }
    /*
     * 装上不等于跑过，所以这里要去读执行数。
     *
     * 返回码只说明外壳与载荷已经写进影子页，它对"这一页会不会被执行到"一无所知；
     * 而一个永远不触发的注入与一次成功的注入在返回码上完全相同。执行数是唯一能
     * 把这两件事分开的读数，因此必须读，并且要把读到的数报给人看。
     *
     * 执行数为零时再主动给目标一次继续执行的机会：静止的进程线程全停在等待里，
     * 那一页可以一直等不到。
     */
    QString injectDetail = translator.sourceText(QStringLiteral("注入已装上。它在目标下一次执行到那一页时才生效，所以可能不会立刻看到效果。若长时间没有反应，多半是那一页没被执行到，或这一带找不到足够长的空隙。"));
    if (armed)
    {
        unsigned long long executionCount =
            hvmInjectWaitForExecution(targetPid, HvmInjectSettleMilliseconds);
        std::size_t wakenedWindows = 0U;
        if (executionCount == 0ULL)
        {
            wakenedWindows = hvmProcessWakeMessageLoops(targetPid);
            if (wakenedWindows != 0U)
            {
                executionCount = hvmInjectWaitForExecution(
                    targetPid, HvmInjectSettleMilliseconds);
            }
        }
        warn << actionEvent
            << "[ProcessDock] executeHvmInjectAction: executionCount="
            << executionCount
            << " wakenedWindows=" << static_cast<unsigned long long>(wakenedWindows)
            << eol;
        if (executionCount != 0ULL)
        {
            injectDetail = translator.sourceText(QStringLiteral("载荷已经在目标里执行过 %1 次，注入确实生效了。")).arg(executionCount);
        }
        else if (wakenedWindows != 0U)
        {
            injectDetail = translator.sourceText(QStringLiteral("注入已装上，但目标还没有执行到那一页。已向它的 %1 个窗口各投递一条空消息把消息循环唤醒（不写目标内存、不建线程），仍未触发。载荷会一直挂着，目标下次执行到那一页时自然生效。")).arg(wakenedWindows);
        }
        else
        {
            injectDetail = translator.sourceText(QStringLiteral("注入已装上，但目标当前是静止的：它的线程都停在等待里，那一页还没有被执行到，而且它没有可唤醒的顶层窗口。载荷会一直挂着，等目标自己再次运行才生效——对长期空闲的后台进程，这可能一直不发生。"));
        }
    }
    return HvmActionResult{armed, result.io.message, KSWORD_ARK_HVM_PROCESS_STATUS_OK, injectDetail};
    });
}

void ProcessDock::executeR0SetProcessHiddenAction(
    const bool hidden,
    const unsigned long visibilityFlags)
{
    // 输入：hidden 指示隐藏/恢复方向，visibilityFlags 仅用于隐藏动作选择 R0 模式。
    // 处理：批量调用驱动 IOCTL，并在隐藏成功后打开内核对比与 Ksword 隐藏项显示。
    // 返回：无返回值；结果通过消息框、日志和异步刷新反馈给用户。
    const std::vector<ProcessActionTarget> actionTargets = selectedActionTargets();
    if (actionTargets.empty())
    {
        kLogEvent logEvent;
        warn << logEvent << "[ProcessDock] executeR0SetProcessHiddenAction 被忽略：当前没有选中进程。" << eol;
        return;
    }

    if (hidden)
    {
        const bool patchPid =
            ((visibilityFlags & KSWORD_ARK_PROCESS_VISIBILITY_FLAG_PATCH_UNIQUE_PID) != 0UL);
        const bool unlinkList =
            ((visibilityFlags & KSWORD_ARK_PROCESS_VISIBILITY_FLAG_UNLINK_ACTIVE_LIST) != 0UL);
        QString modeText;
        QString riskText;
        if (patchPid && unlinkList)
        {
            modeText = QStringLiteral("改 PID + 断链（旧版双操作）");
            riskText = QStringLiteral("风险：最高；可能导致按原 PID 查找困难，退出路径也更敏感。");
        }
        else if (patchPid)
        {
            modeText = QStringLiteral("只改 PID");
            riskText = QStringLiteral("风险：高；目标仍在活动链表中，但按原 PID 查找可能失效。");
        }
        else
        {
            modeText = QStringLiteral("只断链");
            riskText = QStringLiteral("风险：相对低于改 PID；不改 UniqueProcessId，Ksword 更容易按原 PID 找回。");
        }

        const QMessageBox::StandardButton choice = QMessageBox::warning(
            this,
            QStringLiteral("R0进程隐藏(可恢复)"),
            QStringLiteral(
                "将把选中的 %1 个进程写入 Ksword 驱动隐藏表。\n\n"
                "模式：%2\n"
                "%3\n\n"
                "说明：驱动只保存 Ksword 本次修改过的字段；取消隐藏/清空时按记录恢复。")
                .arg(actionTargets.size())
                .arg(modeText)
                .arg(riskText),
            QMessageBox::Yes | QMessageBox::No,
            QMessageBox::No);
        if (choice != QMessageBox::Yes)
        {
            return;
        }
    }

    std::size_t successCount = 0U;
    std::size_t failureCount = 0U;
    QStringList detailLines;
    const unsigned long action = hidden
        ? KSWORD_ARK_PROCESS_VISIBILITY_ACTION_HIDE
        : KSWORD_ARK_PROCESS_VISIBILITY_ACTION_UNHIDE;

    for (const ProcessActionTarget& actionTarget : actionTargets)
    {
        std::string detailText;
        const bool actionOk = setProcessVisibilityByR0Driver(
            actionTarget.record.pid,
            action,
            hidden ? visibilityFlags : 0UL,
            &detailText);
        if (actionOk)
        {
            ++successCount;
            if (hidden)
            {
                m_hiddenProcessPidSet.insert(actionTarget.record.pid);
            }
            else
            {
                m_hiddenProcessPidSet.erase(actionTarget.record.pid);
            }
        }
        else
        {
            ++failureCount;
        }
        detailLines.push_back(QStringLiteral("PID=%1 %2 | %3")
            .arg(actionTarget.record.pid)
            .arg(actionOk ? QStringLiteral("OK") : QStringLiteral("FAIL"))
            .arg(QString::fromStdString(detailText.empty() ? std::string("无附加信息") : detailText)));
    }

    const QString titleText = hidden
        ? QStringLiteral("R0隐藏进程")
        : QStringLiteral("R0取消隐藏进程");
    const QString summaryText = QStringLiteral("%1 完成：成功 %2，失败 %3\n\n%4")
        .arg(titleText)
        .arg(successCount)
        .arg(failureCount)
        .arg(detailLines.join(QLatin1Char('\n')));

    kLogEvent logEvent;
    (failureCount == 0U ? info : warn) << logEvent
        << "[ProcessDock] " << titleText.toStdString()
        << " completed, success=" << successCount
        << ", failure=" << failureCount
        << eol;
    showActionResultMessage(titleText, failureCount == 0U, summaryText.toStdString(), logEvent);
    if (hidden && successCount > 0U && !m_listMethods->compareKernel())
    {
        m_listMethods->enableKernelComparison();
    }
    if (hidden && successCount > 0U &&
        m_showKswordHiddenProcessCheck != nullptr &&
        !m_showKswordHiddenProcessCheck->isChecked())
    {
        m_showKswordHiddenProcessCheck->setChecked(true);
    }
    requestAsyncRefresh(true);
}

void ProcessDock::executeR0ClearProcessHiddenAction()
{
    const QMessageBox::StandardButton choice = QMessageBox::question(
        this,
        QStringLiteral("清空R0隐藏标记"),
        QStringLiteral("确定清空 Ksword 驱动内全部可恢复进程隐藏标记吗？"),
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);
    if (choice != QMessageBox::Yes)
    {
        return;
    }

    std::string detailText;
    const bool actionOk = setProcessVisibilityByR0Driver(
        0U,
        KSWORD_ARK_PROCESS_VISIBILITY_ACTION_CLEAR_ALL,
        0UL,
        &detailText);
    if (actionOk)
    {
        m_hiddenProcessPidSet.clear();
    }

    kLogEvent logEvent;
    (actionOk ? info : warn) << logEvent
        << "[ProcessDock] 清空R0隐藏标记完成, ok="
        << (actionOk ? "true" : "false")
        << ", detail=" << (detailText.empty() ? "无附加信息" : detailText)
        << eol;
    showActionResultMessage(
        QStringLiteral("清空R0隐藏标记"),
        actionOk,
        detailText.empty() ? std::string("无附加信息") : detailText,
        logEvent);
    requestAsyncRefresh(true);
}

void ProcessDock::executeR0SetBreakOnTerminationAction(const bool enabled)
{
    // BreakOnTermination：
    // - R0 侧使用 ZwSetInformationProcess，不直接硬编码 EPROCESS.Flags；
    // - 批量目标逐个分发，失败详情写入统一动作日志。
    const std::vector<ProcessActionTarget> actionTargets = selectedActionTargets();
    if (actionTargets.empty())
    {
        kLogEvent logEvent;
        warn << logEvent << "[ProcessDock] executeR0SetBreakOnTerminationAction 被忽略：当前没有选中进程。" << eol;
        return;
    }

    const QMessageBox::StandardButton choice = QMessageBox::warning(
        this,
        enabled ? QStringLiteral("启用 BreakOnTermination") : QStringLiteral("关闭 BreakOnTermination"),
        enabled
        ? QStringLiteral("将把选中的 %1 个进程设为关键进程。目标退出可能触发系统崩溃保护。是否继续？").arg(actionTargets.size())
        : QStringLiteral("将清除选中 %1 个进程的 BreakOnTermination。是否继续？").arg(actionTargets.size()),
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);
    if (choice != QMessageBox::Yes)
    {
        return;
    }

    const unsigned long action = enabled
        ? KSWORD_ARK_PROCESS_SPECIAL_ACTION_ENABLE_BREAK_ON_TERMINATION
        : KSWORD_ARK_PROCESS_SPECIAL_ACTION_DISABLE_BREAK_ON_TERMINATION;
    dispatchProcessActionTargetsInParallel(
        enabled ? QStringLiteral("R0启用BreakOnTermination") : QStringLiteral("R0关闭BreakOnTermination"),
        actionTargets,
        [action](const ProcessActionTarget& actionTarget, std::string* detailTextOut)
        {
            return setProcessSpecialFlagsByR0Driver(
                actionTarget.record.pid,
                action,
                r0ActionExpectedCreationTime(actionTarget.record),
                detailTextOut);
        },
        false,
        false,
        true);
}

void ProcessDock::executeR0DisableApcInsertionAction()
{
    // 禁 APC 插入：
    // - R0 侧只处理当前已有线程的 ApcQueueable 位；
    // - 新创建线程不在本次结果范围内，因此提示中明确边界。
    const std::vector<ProcessActionTarget> actionTargets = selectedActionTargets();
    if (actionTargets.empty())
    {
        kLogEvent logEvent;
        warn << logEvent << "[ProcessDock] executeR0DisableApcInsertionAction 被忽略：当前没有选中进程。" << eol;
        return;
    }

    const QMessageBox::StandardButton choice = QMessageBox::warning(
        this,
        QStringLiteral("禁止APC插入"),
        QStringLiteral(
            "将清除选中 %1 个进程当前线程的 ApcQueueable 位。\n\n"
            "说明：该动作影响现有线程；目标后续新建线程不自动覆盖。错误线程偏移可能导致系统不稳定。是否继续？")
            .arg(actionTargets.size()),
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);
    if (choice != QMessageBox::Yes)
    {
        return;
    }

    dispatchProcessActionTargetsInParallel(
        QStringLiteral("R0禁止APC插入"),
        actionTargets,
        [](const ProcessActionTarget& actionTarget, std::string* detailTextOut)
        {
            return setProcessSpecialFlagsByR0Driver(
                actionTarget.record.pid,
                KSWORD_ARK_PROCESS_SPECIAL_ACTION_DISABLE_APC_INSERTION,
                r0ActionExpectedCreationTime(actionTarget.record),
                detailTextOut);
        },
        false,
        false,
        true);
}

void ProcessDock::executeR0DkomRemoveFromCidTableAction()
{
    // PspCidTable DKOM：
    // - 目标对象由 R0 根据 PID 引用；
    // - UI 不传 EPROCESS 地址；
    // - 删除后 PsLookupProcessByProcessId 可能无法再找到目标，需刷新列表。
    const std::vector<ProcessActionTarget> actionTargets = selectedActionTargets();
    if (actionTargets.empty())
    {
        kLogEvent logEvent;
        warn << logEvent << "[ProcessDock] executeR0DkomRemoveFromCidTableAction 被忽略：当前没有选中进程。" << eol;
        return;
    }

    const QMessageBox::StandardButton choice = QMessageBox::critical(
        this,
        QStringLiteral("DKOM从PspCidTable删除"),
        QStringLiteral(
            "将从 PspCidTable 删除选中 %1 个进程的 CID 表项。\n\n"
            "风险：该动作不可通过当前菜单恢复，可能破坏句柄/PID 查询语义，错误系统版本或竞态会导致蓝屏。是否继续？")
            .arg(actionTargets.size()),
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);
    if (choice != QMessageBox::Yes)
    {
        return;
    }

    dispatchProcessActionTargetsInParallel(
        QStringLiteral("R0 DKOM PspCidTable删除"),
        actionTargets,
        [](const ProcessActionTarget& actionTarget, std::string* detailTextOut)
        {
            return dkomProcessByR0Driver(
                actionTarget.record.pid,
                KSWORD_ARK_PROCESS_DKOM_ACTION_REMOVE_FROM_PSP_CID_TABLE,
                detailTextOut);
        },
        false,
        false,
        true);
    requestAsyncRefresh(true);
}

void ProcessDock::executeR0SetPplProtectionAction(
    const std::uint8_t protectionLevel,
    const QString& levelDisplayText)
{
    const std::vector<ProcessActionTarget> actionTargets = selectedActionTargets();
    if (actionTargets.empty())
    {
        kLogEvent logEvent;
        warn << logEvent << "[ProcessDock] executeR0SetPplProtectionAction 被忽略：当前没有选中进程。" << eol;
        return;
    }

    const ks::process::ProcessRecord& primaryRecord = actionTargets.front().record;
    const std::uint32_t targetPid = primaryRecord.pid;
    std::uint8_t targetSignatureLevel = 0U;
    std::uint8_t targetSectionSignatureLevel = 0U;
    const bool signaturePredictionOk = resolvePplSignatureLevelsForUi(
        protectionLevel,
        &targetSignatureLevel,
        &targetSectionSignatureLevel);
    const QString currentProtectionText =
        ((primaryRecord.r0FieldFlags & KSWORD_ARK_PROCESS_FIELD_PROTECTION_PRESENT) != 0U)
        ? byteHexText(primaryRecord.r0Protection)
        : QStringLiteral("Unavailable");
    const QString currentSignatureText =
        ((primaryRecord.r0FieldFlags & KSWORD_ARK_PROCESS_FIELD_SIGNATURE_LEVEL_PRESENT) != 0U)
        ? byteHexText(primaryRecord.r0SignatureLevel)
        : QStringLiteral("Unavailable");
    const QString currentSectionSignatureText =
        ((primaryRecord.r0FieldFlags & KSWORD_ARK_PROCESS_FIELD_SECTION_SIGNATURE_LEVEL_PRESENT) != 0U)
        ? byteHexText(primaryRecord.r0SectionSignatureLevel)
        : QStringLiteral("Unavailable");
    const QString targetSignatureText = signaturePredictionOk
        ? byteHexText(targetSignatureLevel)
        : QStringLiteral("Unknown");
    const QString targetSectionSignatureText = signaturePredictionOk
        ? byteHexText(targetSectionSignatureLevel)
        : QStringLiteral("Unknown");
    const QString confirmationText = QStringLiteral(
        "将通过 R0 驱动修改目标进程 PPL/PP（EPROCESS.Protection）字段。\n\n"
        "进程: %1 (PID %2)%12\n"
        "当前 Protection: %3  来源: %4\n"
        "目标 Protection: %5  菜单: %6\n\n"
        "SignatureLevel 影响:\n"
        "  当前 SignatureLevel: %7 -> 目标: %8\n"
        "  当前 SectionSignatureLevel: %9 -> 目标: %10\n\n"
        "%11\n\n"
        "风险: 该动作会直接写 EPROCESS.Protection/SignatureLevel/SectionSignatureLevel。"
        "错误的 DynData 偏移、系统版本差异或目标进程状态变化可能导致回滚失败、访问异常或系统不稳定。"
        "继续前请确认已保存当前字段值用于手工回滚。")
        .arg(QString::fromStdString(primaryRecord.processName.empty() ? std::string("Unknown") : primaryRecord.processName))
        .arg(targetPid)
        .arg(currentProtectionText)
        .arg(processFieldSourceText(primaryRecord.r0ProtectionSource))
        .arg(byteHexText(protectionLevel))
        .arg(levelDisplayText)
        .arg(currentSignatureText)
        .arg(targetSignatureText)
        .arg(currentSectionSignatureText)
        .arg(targetSectionSignatureText)
        .arg(pplMutationCapabilityText(primaryRecord))
        .arg(actionTargets.size() > 1U ? QStringLiteral("\n批量目标数: %1，确认后每个进程会独立线程执行。").arg(actionTargets.size()) : QString());

    const QMessageBox::StandardButton confirmationButton = QMessageBox::warning(
        this,
        QStringLiteral("确认 R0 设置 PPL 层级"),
        confirmationText,
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);
    if (confirmationButton != QMessageBox::Yes)
    {
        kLogEvent cancelEvent;
        warn << cancelEvent
            << "[ProcessDock] R0 set PPL action cancelled by user, pid="
            << targetPid
            << ", protectionLevel=0x"
            << std::hex
            << std::uppercase
            << static_cast<unsigned int>(protectionLevel)
            << std::dec
            << eol;
        return;
    }

    const QString actionTitle = QStringLiteral("R0设置进程保护层级(%1)").arg(levelDisplayText);
    dispatchProcessActionTargetsInParallel(
        actionTitle,
        actionTargets,
        [protectionLevel](const ProcessActionTarget& actionTarget, std::string* detailTextOut)
        {
            return setPplProtectionLevelByR0Driver(actionTarget.record.pid, protectionLevel, detailTextOut);
        },
        false,
        false,
        true);
}

void ProcessDock::executeRefreshPplProtectionLevelAction()
{
    // 该动作只刷新用户选中的当前快照字段，不触发完整进程枚举。
    const std::vector<ProcessActionTarget> actionTargets = selectedActionTargets();
    if (actionTargets.empty())
    {
        kLogEvent logEvent;
        warn << logEvent << "[ProcessDock] PPL 保护级别刷新被忽略：当前没有选中进程。" << eol;
        return;
    }

    std::size_t successCount = 0;
    std::size_t failureCount = 0;
    QStringList resultLineList;
    resultLineList.reserve(static_cast<qsizetype>(actionTargets.size()));

    // 每个目标独立调用 GetProcessInformation，避免 PPL 列依赖旧缓存。
    for (const ProcessActionTarget& actionTarget : actionTargets)
    {
        auto cacheIt = m_cacheByIdentity.find(actionTarget.identityKey);
        if (cacheIt == m_cacheByIdentity.end())
        {
            ++failureCount;
            resultLineList.push_back(QStringLiteral("PID %1: cache missing")
                .arg(actionTarget.record.pid));
            continue;
        }

        HANDLE processHandle = nullptr;
        std::string identityDetail;
        if (!acquireProcessActionIdentityHold(
                actionTarget.record.pid,
                actionTarget.record.creationTime100ns,
                &processHandle,
                &identityDetail))
        {
            ++failureCount;
            resultLineList.push_back(QStringLiteral("PID %1: %2")
                .arg(actionTarget.record.pid)
                .arg(QString::fromStdString(identityDetail)));
            continue;
        }
        const ScopedProcessActionHandle identityHold(processHandle);

        std::uint32_t protectionLevelValue = 0;
        std::string protectionLevelText;
        std::string errorText;
        const bool queryOk = ks::process::QueryProcessProtectionLevelByPid(
            actionTarget.record.pid,
            &protectionLevelValue,
            &protectionLevelText,
            &errorText);
        if (queryOk)
        {
            cacheIt->second.record.protectionLevelKnown = true;
            cacheIt->second.record.protectionLevel = protectionLevelValue;
            cacheIt->second.record.protectionLevelText = protectionLevelText;
            ++successCount;
            resultLineList.push_back(QStringLiteral("PID %1: %2")
                .arg(actionTarget.record.pid)
                .arg(QString::fromStdString(protectionLevelText)));
        }
        else
        {
            cacheIt->second.record.protectionLevelKnown = true;
            cacheIt->second.record.protectionLevel = 0;
            cacheIt->second.record.protectionLevelText = errorText.empty()
                ? std::string("Query failed")
                : std::string("Query failed: ") + errorText;
            ++failureCount;
            resultLineList.push_back(QStringLiteral("PID %1: %2")
                .arg(actionTarget.record.pid)
                .arg(QString::fromStdString(cacheIt->second.record.protectionLevelText)));
        }
    }

    rebuildTable();
    kLogEvent actionEvent;
    (failureCount == 0 ? info : warn) << actionEvent
        << "[ProcessDock] PPL 保护级别手动刷新完成, targets=" << actionTargets.size()
        << ", success=" << successCount
        << ", failure=" << failureCount
        << ", detail=" << resultLineList.join(" | ").toStdString()
        << eol;
}

void ProcessDock::executeScreenInjectionSurfaceAction()
{
    /*
     * 注入面筛选（issue #196）。只对**选中项**执行，不跟随周期刷新：
     * 实测全机 496 个进程一轮 1073 ms（中位 2.52 ms、p95 9.5 ms），
     * 挂在每秒一次的表刷新上是不可接受的。
     *
     * 这一步只枚举地址空间，不读内存、不碰模块/PE/工作集/线程。
     * 它给出的是计数，不是结论。
     */
    const std::vector<ProcessActionTarget> actionTargets = selectedActionTargets();
    if (actionTargets.empty())
    {
        kLogEvent logEvent;
        warn << logEvent << "[ProcessDock] 注入面筛选被忽略：当前没有选中进程。" << eol;
        return;
    }

    std::size_t screenedCount = 0;
    std::size_t limitedCount = 0;
    std::size_t dynamicCodeProcessCount = 0; // dynamicCodeProcessCount：筛选成功且至少有一块动态代码区域的进程数，只用于结果摘要。
    QStringList resultLineList;
    resultLineList.reserve(static_cast<qsizetype>(actionTargets.size()));

    for (const ProcessActionTarget& actionTarget : actionTargets)
    {
        auto cacheIt = m_cacheByIdentity.find(actionTarget.identityKey);
        if (cacheIt == m_cacheByIdentity.end())
        {
            resultLineList.push_back(QStringLiteral("PID %1: cache missing")
                .arg(actionTarget.record.pid));
            continue;
        }

        const Ksword::Evidence::ProcessSurfaceScreen screen =
            ks::process::ScreenProcessInjectionSurface(
                actionTarget.record.pid,
                actionTarget.record.creationTime100ns);

        cacheIt->second.record.injectionSurfaceState =
            static_cast<std::uint32_t>(screen.state);
        cacheIt->second.record.injectionDynamicRegions = screen.dynamicCodeRegions;
        cacheIt->second.record.injectionWritableExecRegions =
            screen.writableExecutableRegions;
        cacheIt->second.record.injectionDynamicBytes = screen.dynamicCodeBytes;

        if (Ksword::Evidence::SurfaceScreenCountsAreMeaningful(screen.state))
        {
            ++screenedCount;
            // 只有筛选成功时计数才有意义；失败态下的 0 是“不知道”，不计入摘要。
            if (screen.dynamicCodeRegions > 0U)
            {
                ++dynamicCodeProcessCount;
            }
        }
        else
        {
            ++limitedCount;
        }
        resultLineList.push_back(QStringLiteral("PID %1: %2 dyn=%3 wx=%4")
            .arg(actionTarget.record.pid)
            .arg(QString::fromLatin1(
                Ksword::Evidence::SurfaceScreenStateName(screen.state)))
            .arg(screen.dynamicCodeRegions)
            .arg(screen.writableExecutableRegions));
    }

    // 结果只写进“注入面”列，而默认列组都不含这一列：
    // 筛选完成后用与表头右键勾选相同的列显隐入口把它显示出来（写入用户逐列选择并保存），
    // 这样“恢复默认列”等既有列管理照常生效。
    const int injectionColumnIndex = toColumnIndex(TableColumn::InjectionSurface); // injectionColumnIndex：“注入面”列的逻辑索引。
    if (m_processTable != nullptr && m_processTable->isColumnHidden(injectionColumnIndex))
    {
        setProcessColumnVisible(injectionColumnIndex, true);
    }

    rebuildTable();

    // 列通常排在表格最右侧，横向滚到当前行的这一格，让结果真正出现在视野里。
    if (m_processTable != nullptr && !m_processTable->isColumnHidden(injectionColumnIndex))
    {
        const QModelIndex currentIndex = m_processTable->currentIndex(); // currentIndex：当前选中行的任意单元格。
        if (currentIndex.isValid())
        {
            m_processTable->scrollTo(
                currentIndex.siblingAtColumn(injectionColumnIndex),
                QAbstractItemView::EnsureVisible);
        }
    }

    kLogEvent actionEvent;
    info << actionEvent
        << "[ProcessDock] 注入面筛选完成, targets=" << actionTargets.size()
        << ", screened=" << screenedCount
        << ", limited=" << limitedCount
        << ", detail=" << resultLineList.join(" | ").toStdString()
        << eol;

    // 进程列表页没有独立状态栏，动作结果统一写日志；这里补一条面向用户的简短摘要。
    // “未能筛选”包含访问受限、PID 已复用、筛选失败与缓存缺失，这些进程的列里会显示对应状态词。
    const std::size_t unscreenedCount = actionTargets.size() - screenedCount; // unscreenedCount：没有得到有效计数的进程数。
    const QString summaryText = ks::i18n::sourceText(
        QStringLiteral("注入面筛选完成：共 %1 个进程，%2 个有动态代码，%3 个未能筛选"))
        .arg(static_cast<qulonglong>(actionTargets.size()))
        .arg(static_cast<qulonglong>(dynamicCodeProcessCount))
        .arg(static_cast<qulonglong>(unscreenedCount)); // summaryText：本次筛选的结果摘要。
    info << actionEvent << summaryText.toStdString() << eol;
}

void ProcessDock::executeTerminateProcessAction()
{
    const std::vector<ProcessActionTarget> actionTargets = selectedActionTargets();
    if (actionTargets.empty())
    {
        kLogEvent logEvent;
        warn << logEvent << "[ProcessDock] executeTerminateProcessAction 被忽略：当前没有选中进程。" << eol;
        return;
    }

    const QString actionTitle =
        processContextText("process.menu.r3_terminate", QStringLiteral("R3 结束进程"));
    // Alt+E 与右键菜单都汇聚到这里，确认只弹一次且在派发到后台之前。
    if (!ks::ui::confirmDestructiveAction(
            this,
            QStringLiteral("process-termination-r3"),
            actionTitle,
            buildProcessActionTargetDescription(actionTargets),
            ks::i18n::sourceText(QStringLiteral(
                "结束进程不可逆：目标进程中未保存的数据会丢失。结束系统关键进程可能导致系统不稳定或蓝屏。"))))
    {
        clearContextActionBinding();
        return;
    }

    executeTerminateProcessActions(
        actionTitle,
        actionTargets,
        false,
        false);
}

void ProcessDock::executeTerminateAndDeleteImageAction()
{
    const std::vector<ProcessActionTarget> actionTargets = selectedActionTargets();
    if (actionTargets.size() != 1U ||
        actionTargets.front().record.pid == 0U ||
        actionTargets.front().record.creationTime100ns == 0U ||
        actionTargets.front().record.imagePath.empty())
    {
        kLogEvent logEvent;
        warn << logEvent
            << "[ProcessDock] executeTerminateAndDeleteImageAction 被拒绝："
            << "目标必须为一个具有创建时间和映像路径的进程。"
            << eol;
        clearContextActionBinding();
        return;
    }

    const QString actionTitle = processContextText(
        "process.menu.terminate_delete_image",
        QStringLiteral("结束进程并删除映像文件"));
    const QString targetDescription = buildProcessActionTargetDescription(actionTargets)
        + QLatin1Char('\n')
        + ks::i18n::sourceText(QStringLiteral("映像文件：%1"))
            .arg(QString::fromStdString(actionTargets.front().record.imagePath));
    if (!ks::ui::confirmDestructiveAction(
            this,
            QStringLiteral("process-terminate-delete-image"),
            actionTitle,
            targetDescription,
            ks::i18n::sourceText(QStringLiteral(
                "进程会被结束（不可逆，未保存的数据会丢失）；进程退出后其映像文件会被永久删除，不进入回收站，无法恢复。"))))
    {
        clearContextActionBinding();
        return;
    }

    executeTerminateProcessActions(
        actionTitle,
        actionTargets,
        true);
}

void ProcessDock::executeTerminateProcessTreeAction()
{
    const std::vector<ProcessActionTarget> actionTargets = processTreeActionTargets();
    if (actionTargets.empty())
    {
        kLogEvent logEvent;
        warn << logEvent
            << "[ProcessDock] executeTerminateProcessTreeAction 被忽略：选中进程未包含在当前 R3 快照中。"
            << eol;
        return;
    }

    const QString actionTitle =
        processContextText("process.menu.r3_terminate_tree", QStringLiteral("R3 结束进程树"));
    if (!ks::ui::confirmDestructiveAction(
            this,
            QStringLiteral("process-tree-termination-r3"),
            actionTitle,
            buildProcessActionTargetDescription(actionTargets),
            ks::i18n::sourceText(QStringLiteral(
                "将结束选中进程及其全部子进程，操作不可逆，这些进程中未保存的数据都会丢失。结束系统关键进程可能导致系统不稳定或蓝屏。"))))
    {
        clearContextActionBinding();
        return;
    }

    executeTerminateProcessActions(
        actionTitle,
        actionTargets,
        false,
        false);
}

/*
 * 只跑组合链里的某一种方法，一次。
 *
 * 存在的理由是定位而不是更强：组合链一口气十四种方法两轮，成功时看不出是哪一种
 * 起的作用，失败时也看不出哪一种最接近成功。这里跑完就报结果，不补其余方法、
 * 也不退到 R0——补了就又变成一个说不清是谁干的结果。
 */
void ProcessDock::executeSingleTerminateMethodAction(const std::size_t methodIndex)
{
    if (methodIndex >= terminateMethodTable().size())
    {
        kLogEvent logEvent;
        warn << logEvent
            << "[ProcessDock] executeSingleTerminateMethodAction 被忽略：方法下标越界, index="
            << static_cast<unsigned long long>(methodIndex)
            << eol;
        return;
    }
    const std::vector<ProcessActionTarget> actionTargets = selectedActionTargets();
    if (actionTargets.empty())
    {
        kLogEvent logEvent;
        warn << logEvent
            << "[ProcessDock] executeSingleTerminateMethodAction 被忽略：当前没有选中进程。"
            << eol;
        return;
    }

    const TerminateMethodEntry& entry = terminateMethodTable()[methodIndex];
    const QString methodTitle = QString::fromUtf8(entry.methodName);
    if (!ks::ui::confirmDestructiveAction(
            this,
            QStringLiteral("process-termination-single-method"),
            methodTitle,
            buildProcessActionTargetDescription(actionTargets),
            ks::i18n::sourceText(QStringLiteral(
                "结束进程不可逆：目标进程中未保存的数据会丢失。此项只执行所选的一种方法一次，失败时不会自动尝试其他方法。"))))
    {
        clearContextActionBinding();
        return;
    }
    dispatchProcessActionTargetsInParallel(
        methodTitle,
        actionTargets,
        [methodIndex](const ProcessActionTarget& actionTarget, std::string* detailTextOut)
        {
            // 下标在这里重新取表，而不是捕获引用：表是静态的，但捕获一个跨线程
            // 使用的引用没有任何好处，反而把生命周期问题引进来。
            return terminateMethodTable()[methodIndex].invokeMethod(
                actionTarget.record.pid, detailTextOut);
        },
        true,
        false,
        false);
}

/*
 * 打开 DMA 进程操作窗口。
 *
 * 做成独立窗口而不是内存页的子 Tab：它是对**进程**的处置，和内存查看/搜索不是
 * 一类东西，摆在内存页里会让人从"看内存"顺手滑到"改别人的进程"。
 */
void ProcessDock::openDmaProcessOpWindow()
{
    const std::vector<ProcessActionTarget> actionTargets = selectedActionTargets();
    if (actionTargets.empty())
    {
        kLogEvent logEvent;
        warn << logEvent << "[ProcessDock] openDmaProcessOpWindow 被忽略：当前没有选中进程。" << eol;
        return;
    }

    if (m_dmaProcessOpDialog == nullptr)
    {
        m_dmaProcessOpDialog = new QDialog(this);
        m_dmaProcessOpDialog->setWindowTitle(
            processContextText("process.menu.dma_process_op.title",
                               QStringLiteral("DMA 进程操作")));
        m_dmaProcessOpDialog->resize(900, 640);
        QVBoxLayout* const dialogLayout = new QVBoxLayout(m_dmaProcessOpDialog);
        dialogLayout->setContentsMargins(0, 0, 0, 0);
        ks::ui::StyleSecondaryWindow(m_dmaProcessOpDialog);
        m_dmaProcessOpPage = new ksword::memory_dock::DmaProcessOpPage(m_dmaProcessOpDialog);
        dialogLayout->addWidget(m_dmaProcessOpPage);
    }

    const ProcessActionTarget& target = actionTargets.front();
    m_dmaProcessOpPage->setAttachedProcess(
        target.record.pid,
        QString::fromStdString(target.record.processName));
    m_dmaProcessOpPage->refreshChannelAvailability();
    m_dmaProcessOpDialog->show();
    m_dmaProcessOpDialog->raise();
    m_dmaProcessOpDialog->activateWindow();
}

void ProcessDock::executeR0TerminateProcessAction()
{
    const std::vector<ProcessActionTarget> actionTargets = selectedActionTargets();
    if (actionTargets.empty())
    {
        kLogEvent logEvent;
        warn << logEvent << "[ProcessDock] executeR0TerminateProcessAction 被忽略：当前没有选中进程。" << eol;
        return;
    }

    executeR0TerminateProcessActions(
        processContextText("process.menu.r0_terminate", QStringLiteral("R0结束进程")),
        actionTargets);
}

void ProcessDock::executeR0TerminateProcessTreeAction()
{
    const std::vector<ProcessActionTarget> actionTargets = processTreeActionTargets();
    if (actionTargets.empty())
    {
        kLogEvent logEvent;
        warn << logEvent
            << "[ProcessDock] executeR0TerminateProcessTreeAction 被忽略：选中进程未包含在当前 R3 快照中。"
            << eol;
        QMessageBox::information(
            this,
            processContextText("process.menu.r0_terminate_tree", QStringLiteral("R0结束进程树")),
            processContextText(
                "process.action.r0_terminate_tree.r3_snapshot_unavailable",
                QStringLiteral("当前选中进程未包含在 R3 进程快照中，无法识别进程树。")));
        return;
    }

    executeR0TerminateProcessActions(
        processContextText("process.menu.r0_terminate_tree", QStringLiteral("R0结束进程树")),
        actionTargets);
}

/*
 * 只走 R0 驱动那一条，不经过任何 R3 方法。
 *
 * 2026-09-16 的 0dbbeaf1 把它折进了 R3 组合链的回退，于是"只用 R0"没法单独发起：
 * R3 的十四种方法里任何一种恰好成功，R0 这条就根本不会执行。想单独验证驱动那条
 * 通路是不是好的，那是个假读数——看起来"结束成功了"，实际上驱动一次都没被调用。
 * 这里按更早的实现恢复成独立入口，确认框也一并留着（R0 结束的失败面与 R3 不同，
 * 它能杀掉 R3 杀不动的东西，也就更容易在选错目标时造成不可逆后果）。
 */
void ProcessDock::executeR0TerminateProcessActions(
    const QString& actionTitle,
    const std::vector<ProcessActionTarget>& actionTargets)
{
    QStringList targetPidList;
    for (const ProcessActionTarget& actionTarget : actionTargets)
    {
        targetPidList.push_back(QString::number(actionTarget.record.pid));
    }
    const QString targetDescription = ks::i18n::sourceText(
        QStringLiteral("%1 个进程；PID：%2"))
        .arg(actionTargets.size())
        .arg(targetPidList.join(QStringLiteral(", ")));
    if (!ks::ui::confirmDestructiveAction(
            this,
            QStringLiteral("process-termination-r0"),
            actionTitle,
            targetDescription,
            ks::i18n::sourceText(QStringLiteral(
                "R0 结束操作不可逆，可能造成数据丢失、系统不稳定或蓝屏。请确认目标无误后再继续。"))))
    {
        clearContextActionBinding();
        return;
    }

    dispatchProcessActionTargetsInParallel(
        actionTitle,
        actionTargets,
        [](const ProcessActionTarget& actionTarget, std::string* detailTextOut)
        {
            // R3 可见目标必须有真实创建时间，交给驱动在 EPROCESS 上校验；
            // 仅 R0 可见的旧记录沿用原有兼容行为。
            const std::uint64_t expectedCreateTime100ns =
                r0ActionExpectedCreationTime(actionTarget.record);
            if (!actionTarget.isKernelOnly && expectedCreateTime100ns == 0ULL)
            {
                if (detailTextOut != nullptr)
                {
                    *detailTextOut = "process identity is unavailable; action skipped";
                }
                return false;
            }
            // 每个动作目标都会单独调用 ArkDriverClient，形成独立的结束进程 IOCTL。
            return terminateProcessByR0Driver(
                actionTarget.record.pid,
                expectedCreateTime100ns,
                detailTextOut);
        },
        true,
        false,
        false);
}

void ProcessDock::executeTerminateProcessActions(
    const QString& actionTitle,
    const std::vector<ProcessActionTarget>& actionTargets,
    const bool deleteImageAfterExit,
    const bool includeR0Fallback)
{
    if (deleteImageAfterExit && actionTargets.size() != 1U)
    {
        clearContextActionBinding();
        return;
    }

    dispatchProcessActionTargetsInParallel(
        actionTitle,
        actionTargets,
        [deleteImageAfterExit, includeR0Fallback](const ProcessActionTarget& actionTarget, std::string* detailTextOut)
        {
            // targetPid 用途：固定本次动作的目标 PID，避免中途选中行变化影响执行对象。
            const std::uint32_t targetPid = actionTarget.record.pid;
            // 单目标动作统一复用 actionEvent，保证同一调用链日志 GUID 一致。
            kLogEvent actionEvent;
            info << actionEvent
                << "[ProcessDock] 开始执行结束进程组合动作, pid=" << targetPid
                << eol;

            // 删除模式必须在任何结束方法执行前锁定精确文件对象；失败时不执行结束，
            // 防止出现“进程已结束但删除目标身份无法验证”的半完成动作。
            ks::process::CapturedProcessImageDeleteTarget capturedImageTarget;
            std::string imageCaptureDetail;
            if (deleteImageAfterExit)
            {
                const std::wstring expectedImagePath =
                    QString::fromStdString(actionTarget.record.imagePath).toStdWString();
                const bool captureOk = ks::process::CaptureProcessImageDeleteTarget(
                    targetPid,
                    actionTarget.record.creationTime100ns,
                    expectedImagePath,
                    &capturedImageTarget,
                    &imageCaptureDetail);
                if (!captureOk)
                {
                    err << actionEvent
                        << "[ProcessDock] 结束并删除映像前置身份锁定失败, pid="
                        << targetPid
                        << ", detail="
                        << imageCaptureDetail
                        << eol;
                    if (detailTextOut != nullptr)
                    {
                        *detailTextOut = "文件身份锁定失败：" + imageCaptureDetail;
                    }
                    return false;
                }
            }

            // 先做一次进程存在性检查，避免对已退出 PID 执行无意义操作。
            bool initialQueryOk = false;
            bool processStillPresent = isProcessPresentBySnapshot(targetPid, &initialQueryOk);
            if (!initialQueryOk)
            {
                warn << actionEvent
                    << "[ProcessDock] 结束进程前置存在性检查失败，将按“进程仍存在”继续处理, pid="
                    << targetPid
                    << eol;
            }
            if (!processStillPresent)
            {
                info << actionEvent
                    << "[ProcessDock] 目标进程已不存在，结束动作直接判定成功, pid="
                    << targetPid
                    << eol;
                if (deleteImageAfterExit)
                {
                    std::string deletionDetail;
                    const bool deletionOk = ks::process::DeleteCapturedProcessImage(
                        &capturedImageTarget,
                        &deletionDetail);
                    (deletionOk ? info : err) << actionEvent
                        << "[ProcessDock] 原进程在文件身份锁定后退出，执行精确映像删除, pid="
                        << targetPid
                        << ", ok="
                        << (deletionOk ? "true" : "false")
                        << ", detail="
                        << deletionDetail
                        << eol;
                    if (detailTextOut != nullptr)
                    {
                        *detailTextOut = "capture=" + imageCaptureDetail +
                            " | process=already exited | delete=" + deletionDetail;
                    }
                    return deletionOk;
                }
                if (detailTextOut != nullptr)
                {
                    *detailTextOut = "目标进程已不存在，无需执行结束动作。";
                }
                return true;
            }

            // kTerminateRoundLimit 用途：限制“全方法链”轮次，避免异常目标导致无限阻塞 UI。
            constexpr int kTerminateRoundLimit = 2;
            // processExited 用途：记录组合动作最终是否确认目标进程已退出。
            bool processExited = false;
            // actionDetailStream 用途：汇总每一轮、每一方法的细节，供最终统一输出。
            std::ostringstream actionDetailStream;
            actionDetailStream << "pid=" << targetPid;
            if (deleteImageAfterExit)
            {
                actionDetailStream << " | capture=" << imageCaptureDetail;
            }

            // 方法表取自唯一来源（terminateMethodTable），与"高级结束进程"
            // 菜单用的是同一份。之前这里另有一份就地定义的副本，两处各改一次
            // 就会走散，而那种不一致不会报错。
            const auto& terminateMethodList =
                terminateMethodTable();

            for (int roundIndex = 0; roundIndex < kTerminateRoundLimit && !processExited; ++roundIndex)
            {
                // roundNumber 用途：日志中的轮次编号（从 1 开始，便于人工排查）。
                const int roundNumber = roundIndex + 1;

                for (std::size_t methodIndex = 0;
                    methodIndex < terminateMethodList.size() && !processExited;
                    ++methodIndex)
                {
                    const TerminateMethodEntry& methodEntry = terminateMethodList[methodIndex];
                    if (methodEntry.methodName == nullptr || !methodEntry.invokeMethod)
                    {
                        continue;
                    }

                    std::string methodDetailText;
                    const bool methodOk = methodEntry.invokeMethod(targetPid, &methodDetailText);
                    const std::string normalizedMethodDetailText =
                        methodDetailText.empty() ? "无附加信息" : methodDetailText;
                    (methodOk ? info : err) << actionEvent
                        << "[ProcessDock] 结束进程组合动作-方法执行, pid="
                        << targetPid
                        << ", round="
                        << roundNumber
                        << ", method="
                        << methodEntry.methodName
                        << ", ok="
                        << (methodOk ? "true" : "false")
                        << ", detail="
                        << normalizedMethodDetailText
                        << eol;
                    actionDetailStream
                        << " | round"
                        << roundNumber
                        << ":"
                        << methodEntry.methodName
                        << "="
                        << (methodOk ? "ok" : "fail")
                        << "("
                        << normalizedMethodDetailText
                        << ")";

                    if (!methodOk)
                    {
                        warn << actionEvent
                            << "[ProcessDock] 当前方法执行失败，继续尝试下一方法, pid="
                            << targetPid
                            << ", round="
                            << roundNumber
                            << ", method="
                            << methodEntry.methodName
                            << eol;
                        continue;
                    }

                    std::string exitWaitDetail;
                    processExited = waitForProcessExitAfterSuccessfulTerminate(
                        targetPid,
                        &exitWaitDetail);
                    actionDetailStream << " | wait=" << exitWaitDetail;
                    if (processExited)
                    {
                        info << actionEvent
                            << "[ProcessDock] 成功方法等待目标进程退出完成, pid="
                            << targetPid
                            << ", round="
                            << roundNumber
                            << ", method="
                            << methodEntry.methodName
                            << ", wait="
                            << exitWaitDetail
                            << eol;
                        break;
                    }

                    warn << actionEvent
                        << "[ProcessDock] 成功方法等待 200ms 后目标仍未退出，继续尝试下一方法, pid="
                        << targetPid
                        << ", round="
                        << roundNumber
                        << ", method="
                        << methodEntry.methodName
                        << ", wait="
                        << exitWaitDetail
                        << eol;
                }

                if (!processExited)
                {
                    warn << actionEvent
                        << "[ProcessDock] 本轮全方法链执行后目标仍存活，将进入下一轮, pid="
                        << targetPid
                        << ", round="
                        << roundNumber
                        << eol;
                }
            }

            // 所有 R3 方法均未使目标退出时，才执行一次 R0 驱动回退；不把它放进
            // 两轮 R3 方法表，避免对同一目标重复下发驱动结束请求。普通可见进程在
            // 回退前再确认一次仍存在，覆盖前一成功方法的异步退出尾段。
            // includeR0Fallback 为假时这一整段不执行：菜单上的"R3 结束进程"
            // 承诺的就是"只用 R3"，一条会在背后调用驱动的动作叫这个名字就是
            // 在骗人，而且会让"单独验证 R3 这条通路"永远得不到干净的读数。
            if (!includeR0Fallback && !processExited)
            {
                actionDetailStream << " | R0 fallback=skipped (R3-only action)";
            }
            if (includeR0Fallback && !processExited && !actionTarget.isKernelOnly)
            {
                bool finalPresenceQueryOk = false;
                const bool targetStillPresentBeforeR0 = isProcessPresentBySnapshot(
                    targetPid,
                    &finalPresenceQueryOk);
                if (finalPresenceQueryOk && !targetStillPresentBeforeR0)
                {
                    processExited = true;
                    actionDetailStream << " | target=exited before R0 fallback";
                    info << actionEvent
                        << "[ProcessDock] 目标进程已退出，跳过 R0 回退, pid="
                        << targetPid
                        << eol;
                }
            }
            if (includeR0Fallback && !processExited)
            {
                constexpr const char* kR0TerminateMethodName =
                    "R0 TerminateProcess (KswordARK driver)";
                std::string r0DetailText;
                const bool r0Ok = terminateProcessByR0Driver(
                    targetPid,
                    r0ActionExpectedCreationTime(actionTarget.record),
                    &r0DetailText);
                const std::string normalizedR0DetailText =
                    r0DetailText.empty() ? "无附加信息" : r0DetailText;
                (r0Ok ? info : err) << actionEvent
                    << "[ProcessDock] 结束进程组合动作-方法执行, pid="
                    << targetPid
                    << ", round=R0"
                    << ", method="
                    << kR0TerminateMethodName
                    << ", ok="
                    << (r0Ok ? "true" : "false")
                    << ", detail="
                    << normalizedR0DetailText
                    << eol;
                actionDetailStream
                    << " | R0:"
                    << kR0TerminateMethodName
                    << "="
                    << (r0Ok ? "ok" : "fail")
                    << "("
                    << normalizedR0DetailText
                    << ")";
                if (r0Ok)
                {
                    std::string r0ExitWaitDetail;
                    processExited = waitForProcessExitAfterSuccessfulTerminate(
                        targetPid,
                        &r0ExitWaitDetail);
                    actionDetailStream << " | wait=" << r0ExitWaitDetail;
                    if (processExited)
                    {
                        info << actionEvent
                            << "[ProcessDock] 成功方法等待目标进程退出完成, pid="
                            << targetPid
                            << ", round=R0"
                            << ", method="
                            << kR0TerminateMethodName
                            << ", wait="
                            << r0ExitWaitDetail
                            << eol;
                    }
                    else
                    {
                        warn << actionEvent
                            << "[ProcessDock] 成功方法等待 200ms 后目标仍未退出，组合链结束, pid="
                            << targetPid
                            << ", round=R0"
                            << ", method="
                            << kR0TerminateMethodName
                            << ", wait="
                            << r0ExitWaitDetail
                            << eol;
                    }
                }
                else
                {
                    warn << actionEvent
                        << "[ProcessDock] 当前方法执行失败，组合链结束, pid="
                        << targetPid
                        << ", round=R0"
                        << ", method="
                        << kR0TerminateMethodName
                        << eol;
                }
            }

            if (!processExited)
            {
                err << actionEvent
                    << "[ProcessDock] 结束进程组合动作达到上限后目标仍存活, pid="
                    << targetPid
                    << ", roundLimit="
                    << kTerminateRoundLimit
                    << eol;
            }

            if (detailTextOut != nullptr)
            {
                *detailTextOut = actionDetailStream.str();
            }
            if (!processExited || !deleteImageAfterExit)
            {
                return processExited;
            }

            std::string deletionDetail;
            const bool deletionOk = ks::process::DeleteCapturedProcessImage(
                &capturedImageTarget,
                &deletionDetail);
            (deletionOk ? info : err) << actionEvent
                << "[ProcessDock] 目标进程退出后执行精确映像删除, pid="
                << targetPid
                << ", ok="
                << (deletionOk ? "true" : "false")
                << ", detail="
                << deletionDetail
                << eol;
            actionDetailStream << " | delete="
                << (deletionOk ? "ok" : "fail")
                << "("
                << deletionDetail
                << ")";
            if (detailTextOut != nullptr)
            {
                *detailTextOut = actionDetailStream.str();
            }
            return deletionOk;
        },
        true,
        true,
        true);
}

void ProcessDock::executeTerminateThreadsAction()
{
    const std::vector<ProcessActionTarget> actionTargets = selectedActionTargets();
    if (actionTargets.empty())
    {
        kLogEvent logEvent;
        warn << logEvent << "[ProcessDock] executeTerminateThreadsAction 被忽略：当前没有选中进程。" << eol;
        return;
    }

    dispatchProcessActionTargetsInParallel(
        QStringLiteral("TerminateThread(全部线程)"),
        actionTargets,
        [](const ProcessActionTarget& actionTarget, std::string* detailTextOut)
        {
            return ks::process::TerminateAllThreadsByPid(actionTarget.record.pid, detailTextOut);
        },
        true,
        false,
        true);
}

void ProcessDock::executeSuspendAction()
{
    const std::vector<ProcessActionTarget> actionTargets = selectedActionTargets();
    if (actionTargets.empty())
    {
        kLogEvent logEvent;
        warn << logEvent << "[ProcessDock] executeSuspendAction 被忽略：当前没有选中进程。" << eol;
        return;
    }

    dispatchProcessActionTargetsInParallel(
        QStringLiteral("挂起进程"),
        actionTargets,
        [](const ProcessActionTarget& actionTarget, std::string* detailTextOut)
        {
            return ks::process::SuspendProcessIfCreationTimeMatches(actionTarget.record.pid, actionTarget.record.creationTime100ns, detailTextOut);
        },
        false,
        false,
        true);
}

void ProcessDock::executeResumeAction()
{
    const std::vector<ProcessActionTarget> actionTargets = selectedActionTargets();
    if (actionTargets.empty())
    {
        kLogEvent logEvent;
        warn << logEvent << "[ProcessDock] executeResumeAction 被忽略：当前没有选中进程。" << eol;
        return;
    }

    dispatchProcessActionTargetsInParallel(
        QStringLiteral("恢复进程"),
        actionTargets,
        [](const ProcessActionTarget& actionTarget, std::string* detailTextOut)
        {
            return ks::process::ResumeProcessIfCreationTimeMatches(actionTarget.record.pid, actionTarget.record.creationTime100ns, detailTextOut);
        },
        false,
        false,
        true);
}

void ProcessDock::executeSetCriticalAction(const bool enableCritical)
{
    const std::vector<ProcessActionTarget> actionTargets = selectedActionTargets();
    if (actionTargets.empty())
    {
        kLogEvent logEvent;
        warn << logEvent << "[ProcessDock] executeSetCriticalAction 被忽略：当前没有选中进程。" << eol;
        return;
    }

    // 只有“设为关键进程”需要确认；取消关键标记是降低风险的方向，保持一键执行。
    if (enableCritical &&
        !ks::ui::confirmDestructiveAction(
            this,
            QStringLiteral("process-set-critical-r3"),
            processContextText("process.menu.r3_critical", QStringLiteral("R3设为关键进程")),
            buildProcessActionTargetDescription(actionTargets),
            ks::i18n::sourceText(QStringLiteral(
                "设为关键进程后，该进程一旦退出（包括被结束或自身崩溃），系统会立即蓝屏（CRITICAL_PROCESS_DIED），所有未保存的数据都会丢失。取消关键标记前请勿结束或关闭该进程。"))))
    {
        clearContextActionBinding();
        return;
    }

    dispatchProcessActionTargetsInParallel(
        enableCritical ? QStringLiteral("设为关键进程") : QStringLiteral("取消关键进程"),
        actionTargets,
        [enableCritical](const ProcessActionTarget& actionTarget, std::string* detailTextOut)
        {
            return ks::process::SetProcessCriticalFlag(actionTarget.record.pid, enableCritical, detailTextOut);
        },
        false,
        false,
        true);
}

void ProcessDock::executeSetPriorityAction(const int priorityActionId)
{
    const std::vector<ProcessActionTarget> actionTargets = selectedActionTargets();
    if (actionTargets.empty())
    {
        kLogEvent logEvent;
        warn << logEvent << "[ProcessDock] executeSetPriorityAction 被忽略：当前没有选中进程。" << eol;
        return;
    }

    ks::process::ProcessPriorityLevel priorityLevel = ks::process::ProcessPriorityLevel::Normal;
    switch (priorityActionId)
    {
    case 0: priorityLevel = ks::process::ProcessPriorityLevel::Idle; break;
    case 1: priorityLevel = ks::process::ProcessPriorityLevel::BelowNormal; break;
    case 2: priorityLevel = ks::process::ProcessPriorityLevel::Normal; break;
    case 3: priorityLevel = ks::process::ProcessPriorityLevel::AboveNormal; break;
    case 4: priorityLevel = ks::process::ProcessPriorityLevel::High; break;
    case 5: priorityLevel = ks::process::ProcessPriorityLevel::Realtime; break;
    default: break;
    }

    // 只有 Realtime 需要确认：它会压过系统输入与 I/O 线程，其余档位可随时改回。
    if (priorityLevel == ks::process::ProcessPriorityLevel::Realtime &&
        !ks::ui::confirmDestructiveAction(
            this,
            QStringLiteral("process-priority-realtime"),
            ks::i18n::sourceText(QStringLiteral("设为实时（Realtime）优先级")),
            buildProcessActionTargetDescription(actionTargets),
            ks::i18n::sourceText(QStringLiteral(
                "实时优先级会抢占鼠标、键盘输入和磁盘 I/O 等系统线程。目标进程一旦持续占满 CPU，系统可能失去响应，只能强制重启，未保存的数据会丢失。"))))
    {
        clearContextActionBinding();
        return;
    }

    dispatchProcessActionTargetsInParallel(
        QStringLiteral("设置进程优先级"),
        actionTargets,
        [priorityLevel](const ProcessActionTarget& actionTarget, std::string* detailTextOut)
        {
            return ks::process::SetProcessPriority(actionTarget.record.pid, priorityLevel, detailTextOut);
        },
        false,
        false,
        true);
}

void ProcessDock::executeSetProcessIntegrityAction(
    const unsigned long integrityRid,
    const QString& levelDisplayText)
{
    // 输入：完整性 RID 与菜单显示文本。
    // 处理：把选中进程快照交给统一批量执行器；每个目标先走 R0 内核 API，驱动不可用/旧驱动时回退 R3。
    // 返回：无返回值；成功/失败由 dispatchProcessActionTargetsInParallel 写入日志。
    const std::vector<ProcessActionTarget> actionTargets = selectedActionTargets();
    if (actionTargets.empty())
    {
        kLogEvent logEvent;
        warn << logEvent << "[ProcessDock] executeSetProcessIntegrityAction 被忽略：当前没有选中进程。" << eol;
        return;
    }

    const DWORD targetIntegrityRid = static_cast<DWORD>(integrityRid);
    const QString actionTitle = QStringLiteral("设置进程完整性(%1)").arg(levelDisplayText);
    dispatchProcessActionTargetsInParallel(
        actionTitle,
        actionTargets,
        [targetIntegrityRid](const ProcessActionTarget& actionTarget, std::string* detailTextOut)
        {
            return setProcessIntegrityLevelByR0ThenR3(
                actionTarget.record.pid,
                targetIntegrityRid,
                detailTextOut);
        },
        false,
        false,
        true);
}

void ProcessDock::executeCopyProcessTokenAction()
{
    // Freeze the exact menu targets before opening a modal dialog or yielding to refresh events.
    const auto targets = selectedActionTargets();
    if (targets.empty() || std::any_of(targets.begin(), targets.end(), [](const ProcessActionTarget& target) {
        return target.record.pid <= 4U || target.record.creationTime100ns == 0ULL;
    })) return;

    const QString title = ks::i18n::sourceText(QStringLiteral("复制进程令牌（R0）"));
    QDialog dialog(this);
    dialog.setWindowTitle(title);
    ks::ui::StyleSecondaryWindow(&dialog);
    auto* layout = new QVBoxLayout(&dialog);
    ks::ui::StyleSecondaryContentLayout(layout);
    auto* body = new QWidget(&dialog);
    auto* bodyLayout = new QVBoxLayout(body);
    bodyLayout->setContentsMargins(0, 0, 0, 0);
    bodyLayout->setSpacing(16);
    QStringList targetNames;
    for (const auto& target : targets)
        targetNames << QStringLiteral("%1 (%2)").arg(QString::fromStdString(target.record.processName)).arg(target.record.pid);
    auto* summary = new QLabel(ks::i18n::sourceText(QStringLiteral("目标进程：%1")).arg(targetNames.join(QStringLiteral(", "))), body);
    summary->setTextFormat(Qt::PlainText);
    summary->setWordWrap(true);
    bodyLayout->addWidget(summary);
    auto* section = new QGroupBox(ks::i18n::sourceText(QStringLiteral("令牌来源")), body);
    ks::ui::StyleSecondarySection(section);
    auto* form = new QFormLayout(section);
    auto* sourceEdit = new QLineEdit(section);
    sourceEdit->setMaximumWidth(280);
    form->addRow(ks::i18n::sourceText(QStringLiteral("来源进程 PID")), sourceEdit);
    ks::ui::StyleSecondaryForm(form, 120);
    bodyLayout->addWidget(section);
    auto* hint = new QLabel(ks::i18n::sourceText(QStringLiteral("目标将与来源共享主令牌，后续令牌修改可能影响双方。已有句柄和线程模拟令牌不会随之更新；此操作不会自动恢复原令牌。")), body);
    hint->setWordWrap(true);
    bodyLayout->addWidget(hint);
    layout->addWidget(ks::ui::CreateSecondaryFormScroll(body, &dialog));
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, &dialog);
    auto* apply = buttons->addButton(ks::i18n::sourceText(QStringLiteral("复制令牌")), QDialogButtonBox::AcceptRole);
    ks::ui::StyleSecondaryButtonBox(buttons);
    ks::ui::ApplyFlatButtonTheme(apply, ks::ui::FlatButtonTone::Danger);
    layout->addWidget(buttons);
    const auto validate = [sourceEdit, apply, targets]() {
        bool valid = false;
        const auto pid = parseUInt32WithDefault(sourceEdit->text(), 0U, &valid);
        valid = valid && pid != 0U && std::none_of(targets.begin(), targets.end(), [pid](const ProcessActionTarget& target) {
            return target.record.pid == pid;
        });
        apply->setEnabled(valid);
        apply->setToolTip(valid ? QString() : ks::i18n::sourceText(QStringLiteral("来源 PID 必须有效，且不能与目标进程相同。")));
    };
    connect(sourceEdit, &QLineEdit::textChanged, &dialog, validate);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    validate();
    dialog.resize(520, 320);
    sourceEdit->setFocus();
    if (dialog.exec() != QDialog::Accepted) return;
    const auto sourcePid = parseUInt32WithDefault(sourceEdit->text(), 0U);

    // Prefer the real enumeration identity so R0-only sources need no user-mode query handle.
    std::uint64_t sourceCreationTime = 0ULL;
    for (const auto& entry : m_cacheByIdentity)
    {
        const auto& cached = entry.second;
        if (cached.record.pid == sourcePid && !cached.isExitedInLatestRound &&
            cached.record.creationTime100ns > sourceCreationTime)
            sourceCreationTime = cached.record.creationTime100ns;
    }
    std::string identityError;
    if (!sourceCreationTime && !ks::process::QueryProcessCreationTimeByPid(sourcePid, &sourceCreationTime, &identityError))
    {
        QMessageBox::warning(this, title, ks::i18n::sourceText(QStringLiteral("无法取得来源进程的真实创建时间，请刷新进程列表后重试。")));
        return;
    }
    // Reuse the existing async action/result path; the driver verifies both referenced identities.
    dispatchProcessActionTargetsInParallel(title, targets,
        [sourcePid, sourceCreationTime](const ProcessActionTarget& target, std::string* detailText) {
            const auto result = ksword::ark::DriverClient().copyProcessToken(sourcePid, sourceCreationTime,
                target.record.pid, target.record.creationTime100ns);
            QString summaryText;
            if (result.verified)
                summaryText = ks::i18n::sourceText(QStringLiteral("主令牌已复制，回读验证成功。"));
            else if (result.applied)
                summaryText = ks::i18n::sourceText(QStringLiteral("主令牌已替换，但回读未确认；目标可能已经改变，请勿自动重试。"));
            else
                summaryText = ks::i18n::sourceText(QStringLiteral("主令牌复制失败，请检查驱动状态、偏移配置和进程身份。"));
            if (detailText != nullptr) *detailText = summaryText.toStdString() + "\n" + result.io.message;
            return result.verified;
        }, true, true, false);
}

void ProcessDock::executeSetEfficiencyModeAction(const bool enableEfficiencyMode)
{
    const std::vector<ProcessActionTarget> actionTargets = selectedActionTargets();
    if (actionTargets.empty())
    {
        kLogEvent logEvent;
        warn << logEvent << "[ProcessDock] executeSetEfficiencyModeAction 被忽略：当前没有选中进程。" << eol;
        return;
    }

    const QString actionTitle =
        enableEfficiencyMode ? QStringLiteral("开启效率模式") : QStringLiteral("关闭效率模式");
    dispatchProcessActionTargetsInParallel(
        actionTitle,
        actionTargets,
        [enableEfficiencyMode](const ProcessActionTarget& actionTarget, std::string* detailTextOut)
        {
            return ks::process::SetProcessEfficiencyMode(
                actionTarget.record.pid,
                enableEfficiencyMode,
                detailTextOut);
        },
        false,
        false,
        true);

    // UI 缓存即时更新：线程执行结果仍会独立记录；这里仅让已选行视觉状态快速响应。
    for (const ProcessActionTarget& actionTarget : actionTargets)
    {
        const auto cacheIt = m_cacheByIdentity.find(actionTarget.identityKey);
        if (cacheIt != m_cacheByIdentity.end())
        {
            cacheIt->second.record.efficiencyModeSupported = true;
            cacheIt->second.record.efficiencyModeEnabled = enableEfficiencyMode;
        }
    }
    if (m_processTable != nullptr)
    {
        m_processTable->viewport()->update();
    }
}

void ProcessDock::executeOpenFolderAction()
{
    const std::vector<ProcessActionTarget> actionTargets = selectedActionTargets();
    if (actionTargets.empty())
    {
        kLogEvent logEvent;
        warn << logEvent << "[ProcessDock] executeOpenFolderAction 被忽略：当前没有选中进程。" << eol;
        return;
    }

    dispatchProcessActionTargetsInParallel(
        QStringLiteral("打开所在目录"),
        actionTargets,
        [](const ProcessActionTarget& actionTarget, std::string* detailTextOut)
        {
            return ks::process::OpenProcessFolder(actionTarget.record.pid, detailTextOut);
        },
        false);
}

void ProcessDock::executeOpenMemoryOperationAction()
{
    const std::vector<ProcessActionTarget> actionTargets = selectedActionTargets();
    if (actionTargets.empty())
    {
        kLogEvent logEvent;
        warn << logEvent << "[ProcessDock] executeOpenMemoryOperationAction 被忽略：当前没有选中进程。" << eol;
        return;
    }
    if (actionTargets.size() != 1U)
    {
        QMessageBox::information(this, QStringLiteral("跳转到内存"), QStringLiteral("内存操作一次只能附加一个进程，请仅选择一个进程。"));
        return;
    }

    const bool invokeOk = invokeMainWindowPidSlot("focusMemoryDockByPid", actionTargets.front().record.pid);
    if (!invokeOk)
    {
        kLogEvent actionEvent;
        showActionResultMessage(
            QStringLiteral("跳转到内存操作"),
            false,
            std::string("focusMemoryDockByPid invoke failed"),
            actionEvent);
    }
}

void ProcessDock::executeFocusHandleAction()
{
    const std::vector<ProcessActionTarget> actionTargets = selectedActionTargets();
    QSet<quint32> seenPidSet;
    QStringList pidTextList;
    for (const ProcessActionTarget& target : actionTargets)
    {
        const quint32 processId = static_cast<quint32>(target.record.pid);
        if (processId != 0U && !seenPidSet.contains(processId))
        {
            seenPidSet.insert(processId);
            pidTextList.push_back(QString::number(processId));
        }
    }
    (void)invokeMainWindowPidListSlot("focusHandleDockByPids", pidTextList.join(','));
}

void ProcessDock::executeFocusNetworkAction()
{
    const std::vector<ProcessActionTarget> actionTargets = selectedActionTargets();
    QSet<quint32> seenPidSet;
    QStringList pidTextList;
    for (const ProcessActionTarget& target : actionTargets)
    {
        const quint32 processId = static_cast<quint32>(target.record.pid);
        if (processId != 0U && !seenPidSet.contains(processId))
        {
            seenPidSet.insert(processId);
            pidTextList.push_back(QString::number(processId));
        }
    }
    (void)invokeMainWindowPidListSlot("focusNetworkDockByPids", pidTextList.join(','));
}

void ProcessDock::executeFocusWindowAction()
{
    const std::vector<ProcessActionTarget> actionTargets = selectedActionTargets();
    QSet<quint32> seenPidSet;
    QStringList pidTextList;
    for (const ProcessActionTarget& target : actionTargets)
    {
        const quint32 processId = static_cast<quint32>(target.record.pid);
        if (processId != 0U && !seenPidSet.contains(processId))
        {
            seenPidSet.insert(processId);
            pidTextList.push_back(QString::number(processId));
        }
    }
    (void)invokeMainWindowPidListSlot("focusWindowDockByPids", pidTextList.join(','));
}

void ProcessDock::executeOpenMessageHooksAction(
    const ks::process::ProcessRecord& targetRecord)
{
    if (targetRecord.pid == 0U)
    {
        return;
    }

    // 使用右键菜单打开时冻结的进程快照，避免菜单关闭后选择变化导致查询错进程。
    ProcessMessageHookTarget target;
    target.processId = targetRecord.pid;
    target.sessionId = targetRecord.sessionId;
    target.creationTime100ns = targetRecord.creationTime100ns;
    target.processName = QString::fromStdString(targetRecord.processName);

    auto* hookWindow = new ProcessMessageHookWindow(target, nullptr);
    hookWindow->show();
    hookWindow->raise();
    hookWindow->activateWindow();

    kLogEvent actionEvent;
    info << actionEvent
        << "[ProcessDock] open process message hooks window, pid="
        << target.processId
        << ", sessionId="
        << target.sessionId
        << eol;
}

void ProcessDock::requestOpenProcessDetailByPid(const std::uint32_t pid)
{
    // 对外统一入口：便于 FileDock/主窗口按 PID 打开进程详情。
    kLogEvent requestDetailEvent;
    info << requestDetailEvent
        << "[ProcessDock] requestOpenProcessDetailByPid: pid="
        << pid
        << eol;
    openProcessDetailWindowByPid(pid);
}

void ProcessDock::requestOpenProcessDetailByIdentity(
    const std::uint32_t pid,
    const std::uint64_t creationTime100ns)
{
    // requestDetailEvent：记录跨模块传入的完整历史 identity。
    kLogEvent requestDetailEvent;
    info << requestDetailEvent
        << "[ProcessDock] requestOpenProcessDetailByIdentity: pid="
        << pid
        << ", creationTime100ns="
        << creationTime100ns
        << eol;

    // rejectHistoricalTarget：统一记录并提示拒绝原因，不允许静默退化为纯 PID 跳转。
    const auto rejectHistoricalTarget = [this, pid](
        const QString& messageText,
        const std::string& diagnosticText)
    {
        // rejectEvent：串联本次历史跳转被拒绝的 PID 与底层诊断。
        kLogEvent rejectEvent;
        warn << rejectEvent
            << "[ProcessDock] historical process identity rejected, pid="
            << pid
            << ", detail="
            << diagnosticText
            << eol;
        QMessageBox::information(
            this,
            QStringLiteral("历史进程已退出"),
            messageText);
    };

    // identity 缺失本身即不可验证，必须拒绝而不是打开当前占用该 PID 的进程。
    if (pid == 0U || creationTime100ns == 0U)
    {
        rejectHistoricalTarget(
            QStringLiteral(
                "该历史记录缺少可验证的进程身份。为避免 PID 复用后打开无关进程，本次跳转已取消。"),
            "historical process identity is incomplete");
        return;
    }

    // currentCreationTime100ns：跳转瞬间重新读取当前 PID 的创建时间。
    std::uint64_t currentCreationTime100ns = 0U;

    // identityDetailText：接收 OpenProcess/GetProcessTimes 失败原因。
    std::string identityDetailText;

    // identityQueryOk：只有实时身份查询成功才能继续打开历史目标。
    const bool identityQueryOk = ks::process::QueryProcessCreationTimeByPid(
        pid,
        &currentCreationTime100ns,
        &identityDetailText);
    if (!identityQueryOk)
    {
        rejectHistoricalTarget(
            QStringLiteral(
                "该历史记录对应的原进程已退出，或当前无法验证其进程身份。"
                "为避免 PID 复用后打开无关进程，本次跳转已取消。"),
            identityDetailText.empty()
                ? std::string("current process identity is unavailable")
                : identityDetailText);
        return;
    }
    if (currentCreationTime100ns != creationTime100ns)
    {
        rejectHistoricalTarget(
            QStringLiteral(
                "该历史记录对应的原进程已退出，PID %1 已被其他进程复用。"
                "为避免打开无关进程，本次跳转已取消。").arg(pid),
            "process creation time mismatch");
        return;
    }

    // identityKey：严格定位缓存中的同一进程实例，不按 PID 取任意首项。
    const std::string identityKey = ks::process::BuildProcessIdentityKey(
        pid,
        creationTime100ns);

    // cachedEntryIt：若本轮缓存仍标记目标退出，则遵循历史状态拒绝打开。
    const auto cachedEntryIt = m_cacheByIdentity.find(identityKey);
    if (cachedEntryIt != m_cacheByIdentity.end())
    {
        if (cachedEntryIt->second.isExitedInLatestRound)
        {
            rejectHistoricalTarget(
                QStringLiteral(
                    "该历史记录对应的原进程已退出。为避免 PID 复用后打开无关进程，本次跳转已取消。"),
                "cached process record is marked exited");
            return;
        }
        if (!cachedEntryIt->second.isKernelOnlyInLatestRound)
        {
            showProcessDetailWindowForRecord(
                identityKey,
                cachedEntryIt->second.record);
            return;
        }
    }

    // queriedRecord：缓存未覆盖但实时 identity 匹配时构造轻量记录，详情页后台补齐字段。
    ks::process::ProcessRecord queriedRecord{};
    queriedRecord.pid = pid;
    queriedRecord.creationTime100ns = creationTime100ns;
    queriedRecord.processName = ks::process::GetProcessNameByPID(pid);
    if (queriedRecord.processName.empty())
    {
        queriedRecord.processName = "PID_" + std::to_string(pid);
    }
    showProcessDetailWindowForRecord(identityKey, queriedRecord);
}

void ProcessDock::openProcessDetailsPlaceholder()
{
    const std::vector<ProcessActionTarget> actionTargets = selectedActionTargets();
    if (actionTargets.empty())
    {
        kLogEvent logEvent;
        warn << logEvent << "[ProcessDock] 打开进程详细信息失败：当前没有选中进程。" << eol;
        QMessageBox::warning(this, "进程详细信息", "请先在表格中选中一个进程。");
        return;
    }
    if (actionTargets.size() > 1U)
    {
        kLogEvent logEvent;
        warn << logEvent
            << "[ProcessDock] 打开进程详细信息失败：详情窗口仅支持单进程, selectedCount="
            << actionTargets.size()
            << eol;
        QMessageBox::information(this, "进程详细信息", "请只选中一个进程再打开详情窗口。");
        return;
    }

    // 详情窗口展示前不再同步补齐静态字段：
    // - 旧逻辑会在 UI 线程读取命令行、令牌和数字签名；
    // - 签名校验与权限受限进程会让“打开进程详细信息”明显卡顿；
    // - 现在先用列表缓存开窗，ProcessDetailWindow 内部后台补齐缺失字段。
    ks::process::ProcessRecord detailRecord = actionTargets.front().record;

    // identityKey 用于“一进程一窗口”复用逻辑。
    const std::string identityKey = ks::process::BuildProcessIdentityKey(
        detailRecord.pid,
        detailRecord.creationTime100ns);

    auto existingWindowIt = m_detailWindowByIdentity.find(identityKey);
    if (existingWindowIt != m_detailWindowByIdentity.end() && existingWindowIt->second != nullptr)
    {
        existingWindowIt->second->updateBaseRecord(detailRecord);
        m_detailWindowLastSyncTimeByIdentity[identityKey] = std::chrono::steady_clock::now();
        existingWindowIt->second->show();
        existingWindowIt->second->raise();
        existingWindowIt->second->activateWindow();

        kLogEvent logEvent;
        info << logEvent
            << "[ProcessDock] 复用已存在进程详情窗口, pid=" << detailRecord.pid
            << ", identity=" << identityKey
            << eol;
        return;
    }

    // 创建新的独立窗口（不属于 Docking System，可并行打开多个）。
    ProcessDetailWindow* detailWindow = new ProcessDetailWindow(detailRecord, nullptr);
    detailWindow->setAttribute(Qt::WA_DeleteOnClose, true);
    m_detailWindowByIdentity[identityKey] = detailWindow;
    m_detailWindowLastSyncTimeByIdentity[identityKey] = std::chrono::steady_clock::now();

    // 详情窗口销毁后，从缓存移除，防止悬空指针。
    connect(detailWindow, &QObject::destroyed, this, [this, identityKey]() {
        m_detailWindowByIdentity.erase(identityKey);
        m_detailWindowLastSyncTimeByIdentity.erase(identityKey);
        syncProcessEtwCaptureDemand();
    });

    // “转到父进程”由详情窗口发信号到这里统一处理。
    connect(detailWindow, &ProcessDetailWindow::requestOpenProcessByPid, this, [this](const std::uint32_t parentPid) {
        openProcessDetailWindowByPid(parentPid);
    });
    connect(detailWindow, &ProcessDetailWindow::requestOpenHandleDockByPid, this, [this](const std::uint32_t targetPid) {
        const bool invokeOk = invokeMainWindowPidSlot("focusHandleDockByPid", targetPid);
        if (!invokeOk)
        {
            kLogEvent logEvent;
            warn << logEvent
                << "[ProcessDock] requestOpenHandleDockByPid 转发失败, pid="
                << targetPid
                << eol;
        }
    });

    connectDetailWindowNavigation(detailWindow);
    detailWindow->show();
    detailWindow->raise();
    detailWindow->activateWindow();

    kLogEvent logEvent;
    info << logEvent
        << "[ProcessDock] 创建新的进程详情窗口, pid=" << detailRecord.pid
        << ", identity=" << identityKey
        << eol;
}

void ProcessDock::openSelectedProcessHotkeyScanner()
{
    // 进程列表右键“扫描进程热键”入口：
    // - 输入：当前右键菜单冻结的单个进程动作目标；
    // - 处理：复用已有详情窗口缓存，必要时创建详情窗口，然后切到热键页并触发扫描；
    // - 返回：无。批量选择时直接提示，避免一次打开多个详情窗口造成 UI 噪声。
    const std::vector<ProcessActionTarget> actionTargets = selectedActionTargets();
    if (actionTargets.empty())
    {
        kLogEvent logEvent;
        warn << logEvent << "[ProcessDock] 扫描进程热键失败：当前没有选中进程。" << eol;
        QMessageBox::warning(this, QStringLiteral("扫描进程热键"), QStringLiteral("请先在表格中选中一个进程。"));
        return;
    }
    if (actionTargets.size() > 1U)
    {
        kLogEvent logEvent;
        warn << logEvent
            << "[ProcessDock] 扫描进程热键失败：仅支持单进程, selectedCount="
            << actionTargets.size()
            << eol;
        QMessageBox::information(this, QStringLiteral("扫描进程热键"), QStringLiteral("请只选中一个进程再扫描热键。"));
        return;
    }

    ks::process::ProcessRecord detailRecord = actionTargets.front().record;
    const std::string identityKey = ks::process::BuildProcessIdentityKey(
        detailRecord.pid,
        detailRecord.creationTime100ns);

    ProcessDetailWindow* detailWindow = nullptr;
    auto existingWindowIt = m_detailWindowByIdentity.find(identityKey);
    if (existingWindowIt != m_detailWindowByIdentity.end() && existingWindowIt->second != nullptr)
    {
        detailWindow = existingWindowIt->second.data();
        detailWindow->updateBaseRecord(detailRecord);
        m_detailWindowLastSyncTimeByIdentity[identityKey] = std::chrono::steady_clock::now();
    }
    else
    {
        detailWindow = new ProcessDetailWindow(detailRecord, nullptr);
        detailWindow->setAttribute(Qt::WA_DeleteOnClose, true);
        m_detailWindowByIdentity[identityKey] = detailWindow;
        m_detailWindowLastSyncTimeByIdentity[identityKey] = std::chrono::steady_clock::now();

        connect(detailWindow, &QObject::destroyed, this, [this, identityKey]() {
            m_detailWindowByIdentity.erase(identityKey);
            m_detailWindowLastSyncTimeByIdentity.erase(identityKey);
            syncProcessEtwCaptureDemand();
        });
        connect(detailWindow, &ProcessDetailWindow::requestOpenProcessByPid, this, [this](const std::uint32_t parentPid) {
            openProcessDetailWindowByPid(parentPid);
        });
        connect(detailWindow, &ProcessDetailWindow::requestOpenHandleDockByPid, this, [this](const std::uint32_t targetPid) {
            const bool invokeOk = invokeMainWindowPidSlot("focusHandleDockByPid", targetPid);
            if (!invokeOk)
            {
                kLogEvent logEvent;
                warn << logEvent
                    << "[ProcessDock] requestOpenHandleDockByPid 转发失败, pid="
                    << targetPid
                    << eol;
            }
        });
    }

    if (detailWindow == nullptr)
    {
        kLogEvent logEvent;
        warn << logEvent << "[ProcessDock] 扫描进程热键失败：详情窗口创建失败。" << eol;
        QMessageBox::warning(this, QStringLiteral("扫描进程热键"), QStringLiteral("无法创建进程详细信息窗口。"));
        return;
    }

    connectDetailWindowNavigation(detailWindow);
    detailWindow->show();
    detailWindow->raise();
    detailWindow->activateWindow();
    detailWindow->showHotkeyTabAndRefresh();

    kLogEvent logEvent;
    info << logEvent
        << "[ProcessDock] 打开进程热键扫描入口, pid="
        << detailRecord.pid
        << ", identity="
        << identityKey
        << eol;
}

void ProcessDock::openSelectedProcessInjectionPage()
{
    // 进程列表右键“DLL/Shellcode 注入”入口：
    // - 输入：当前右键菜单冻结的单个进程动作目标；
    // - 处理：复用已有详情窗口缓存，必要时创建详情窗口，然后切到“操作”页；
    // - 返回：无。批量选择时直接提示，避免一次打开多个详情窗口造成 UI 噪声。
    const std::vector<ProcessActionTarget> actionTargets = selectedActionTargets();
    if (actionTargets.empty())
    {
        kLogEvent logEvent;
        warn << logEvent << "[ProcessDock] 打开 DLL/Shellcode 注入页失败：当前没有选中进程。" << eol;
        QMessageBox::warning(this, QStringLiteral("DLL/Shellcode 注入"), QStringLiteral("请先在表格中选中一个进程。"));
        return;
    }
    if (actionTargets.size() > 1U)
    {
        kLogEvent logEvent;
        warn << logEvent
            << "[ProcessDock] 打开 DLL/Shellcode 注入页失败：仅支持单进程, selectedCount="
            << actionTargets.size()
            << eol;
        QMessageBox::information(this, QStringLiteral("DLL/Shellcode 注入"), QStringLiteral("请只选中一个进程再打开注入页。"));
        return;
    }

    ks::process::ProcessRecord detailRecord = actionTargets.front().record;
    const std::string identityKey = ks::process::BuildProcessIdentityKey(
        detailRecord.pid,
        detailRecord.creationTime100ns);

    ProcessDetailWindow* detailWindow = nullptr;
    auto existingWindowIt = m_detailWindowByIdentity.find(identityKey);
    if (existingWindowIt != m_detailWindowByIdentity.end() && existingWindowIt->second != nullptr)
    {
        detailWindow = existingWindowIt->second.data();
        detailWindow->updateBaseRecord(detailRecord);
        m_detailWindowLastSyncTimeByIdentity[identityKey] = std::chrono::steady_clock::now();
    }
    else
    {
        detailWindow = new ProcessDetailWindow(detailRecord, nullptr);
        detailWindow->setAttribute(Qt::WA_DeleteOnClose, true);
        m_detailWindowByIdentity[identityKey] = detailWindow;
        m_detailWindowLastSyncTimeByIdentity[identityKey] = std::chrono::steady_clock::now();

        connect(detailWindow, &QObject::destroyed, this, [this, identityKey]() {
            m_detailWindowByIdentity.erase(identityKey);
            m_detailWindowLastSyncTimeByIdentity.erase(identityKey);
            syncProcessEtwCaptureDemand();
        });
        connect(detailWindow, &ProcessDetailWindow::requestOpenProcessByPid, this, [this](const std::uint32_t parentPid) {
            openProcessDetailWindowByPid(parentPid);
        });
        connect(detailWindow, &ProcessDetailWindow::requestOpenHandleDockByPid, this, [this](const std::uint32_t targetPid) {
            const bool invokeOk = invokeMainWindowPidSlot("focusHandleDockByPid", targetPid);
            if (!invokeOk)
            {
                kLogEvent logEvent;
                warn << logEvent
                    << "[ProcessDock] requestOpenHandleDockByPid 转发失败, pid="
                    << targetPid
                    << eol;
            }
        });
    }

    if (detailWindow == nullptr)
    {
        kLogEvent logEvent;
        warn << logEvent << "[ProcessDock] 打开 DLL/Shellcode 注入页失败：详情窗口创建失败。" << eol;
        QMessageBox::warning(this, QStringLiteral("DLL/Shellcode 注入"), QStringLiteral("无法创建进程详细信息窗口。"));
        return;
    }

    connectDetailWindowNavigation(detailWindow);
    detailWindow->show();
    detailWindow->raise();
    detailWindow->activateWindow();
    detailWindow->showActionTab();

    kLogEvent logEvent;
    info << logEvent
        << "[ProcessDock] 打开 DLL/Shellcode 注入页入口, pid="
        << detailRecord.pid
        << ", identity="
        << identityKey
        << eol;
}

void ProcessDock::showProcessDetailWindowForRecord(
    const std::string& identityKey,
    const ks::process::ProcessRecord& detailRecord)
{
    // existingWindowIt：同一 PID+创建时间只复用一扇详情窗口。
    const auto existingWindowIt = m_detailWindowByIdentity.find(identityKey);
    if (existingWindowIt != m_detailWindowByIdentity.end() &&
        existingWindowIt->second != nullptr)
    {
        existingWindowIt->second->updateBaseRecord(detailRecord);
        m_detailWindowLastSyncTimeByIdentity[identityKey] =
            std::chrono::steady_clock::now();
        existingWindowIt->second->show();
        existingWindowIt->second->raise();
        existingWindowIt->second->activateWindow();
        return;
    }

    // detailWindow：缺失的静态字段由窗口后台补齐，避免阻塞 UI 跳转路径。
    ProcessDetailWindow* const detailWindow =
        new ProcessDetailWindow(detailRecord, nullptr);
    detailWindow->setAttribute(Qt::WA_DeleteOnClose, true);
    m_detailWindowByIdentity[identityKey] = detailWindow;
    m_detailWindowLastSyncTimeByIdentity[identityKey] =
        std::chrono::steady_clock::now();
    connect(
        detailWindow,
        &QObject::destroyed,
        this,
        [this, identityKey]()
        {
            m_detailWindowByIdentity.erase(identityKey);
            m_detailWindowLastSyncTimeByIdentity.erase(identityKey);
            syncProcessEtwCaptureDemand();
        });
    connect(
        detailWindow,
        &ProcessDetailWindow::requestOpenProcessByPid,
        this,
        [this](const std::uint32_t parentPid)
        {
            openProcessDetailWindowByPid(parentPid);
        });
    connect(
        detailWindow,
        &ProcessDetailWindow::requestOpenHandleDockByPid,
        this,
        [this](const std::uint32_t targetPid)
        {
            // invokeOk：将详情窗口的句柄页跳转请求交给主窗口。
            const bool invokeOk =
                invokeMainWindowPidSlot("focusHandleDockByPid", targetPid);
            if (!invokeOk)
            {
                kLogEvent logEvent;
                warn << logEvent
                    << "[ProcessDock] requestOpenHandleDockByPid 转发失败, pid="
                    << targetPid
                    << eol;
            }
        });
    connectDetailWindowNavigation(detailWindow);
    detailWindow->show();
    detailWindow->raise();
    detailWindow->activateWindow();
}

void ProcessDock::openProcessDetailWindowByPid(const std::uint32_t pid)
{
    // currentCreationTime100ns：实时身份查询成功时精确选择当前 PID 的缓存项。
    std::uint64_t currentCreationTime100ns = 0U;

    // identityDetailText：普通实时表跳转不弹身份错误，仅用于决定是否回退缓存。
    std::string identityDetailText;

    // identityQueryOk：成功时避免在新旧 identity 重叠期间选择退出项。
    const bool identityQueryOk = ks::process::QueryProcessCreationTimeByPid(
        pid,
        &currentCreationTime100ns,
        &identityDetailText);
    if (identityQueryOk)
    {
        // currentIdentityKey：实时 PID 对应的唯一缓存键。
        const std::string currentIdentityKey = ks::process::BuildProcessIdentityKey(
            pid,
            currentCreationTime100ns);

        // currentCacheIt：只接受未退出、非内核占位的当前进程记录。
        const auto currentCacheIt = m_cacheByIdentity.find(currentIdentityKey);
        if (currentCacheIt != m_cacheByIdentity.end() &&
            !currentCacheIt->second.isExitedInLatestRound &&
            !currentCacheIt->second.isKernelOnlyInLatestRound)
        {
            showProcessDetailWindowForRecord(
                currentIdentityKey,
                currentCacheIt->second.record);
            return;
        }

        // queriedRecord：缓存尚未刷新时用实时 identity 构造轻量记录。
        ks::process::ProcessRecord queriedRecord{};
        queriedRecord.pid = pid;
        queriedRecord.creationTime100ns = currentCreationTime100ns;
        queriedRecord.processName = ks::process::GetProcessNameByPID(pid);
        if (queriedRecord.processName.empty())
        {
            queriedRecord.processName = "PID_" + std::to_string(pid);
        }
        showProcessDetailWindowForRecord(currentIdentityKey, queriedRecord);
        return;
    }

    // fallbackCacheEntry：受保护进程无法实时查询时，仅从未退出缓存中选择最新 identity。
    const CacheEntry* fallbackCacheEntry = nullptr;

    // fallbackIdentityKey：与 fallbackCacheEntry 同步保存其稳定键。
    std::string fallbackIdentityKey;
    for (const auto& cachePair : m_cacheByIdentity)
    {
        const CacheEntry& cacheEntry = cachePair.second;
        if (cacheEntry.record.pid != pid ||
            cacheEntry.isExitedInLatestRound ||
            cacheEntry.isKernelOnlyInLatestRound)
        {
            continue;
        }
        if (fallbackCacheEntry == nullptr ||
            cacheEntry.record.creationTime100ns >
                fallbackCacheEntry->record.creationTime100ns)
        {
            fallbackCacheEntry = &cacheEntry;
            fallbackIdentityKey = cachePair.first;
        }
    }
    if (fallbackCacheEntry != nullptr)
    {
        showProcessDetailWindowForRecord(
            fallbackIdentityKey,
            fallbackCacheEntry->record);
        return;
    }

    // queriedRecord：保留纯 PID 实时入口兼容性；历史入口不会走到此降级路径。
    ks::process::ProcessRecord queriedRecord{};
    queriedRecord.pid = pid;
    queriedRecord.processName = ks::process::GetProcessNameByPID(pid);
    if (queriedRecord.processName.empty())
    {
        queriedRecord.processName = "PID_" + std::to_string(pid);
    }
    const std::string identityKey = ks::process::BuildProcessIdentityKey(
        queriedRecord.pid,
        queriedRecord.creationTime100ns);
    showProcessDetailWindowForRecord(identityKey, queriedRecord);
}

namespace
{
    [[maybe_unused]] const bool kProcessNavigationRegistered =
        ks::ui::RegisterTypedPageNavigationCatalog<ProcessDock>(QStringLiteral("process"));
}

void ProcessDock::changeEvent(QEvent* event)
{
    const QPointer<ProcessDock> alive(this);
    QWidget::changeEvent(event);
    if (!alive || !event || !m_processTableModel) return;
    const bool language = event->type() == QEvent::LanguageChange;
    const bool color = event->type() == QEvent::PaletteChange || event->type() == QEvent::ApplicationPaletteChange;
    const bool font = event->type() == QEvent::FontChange || event->type() == QEvent::ApplicationFontChange;
    if (!language && !color && !font) return;
    // 快照状态行文字含采样时刻，属于运行时拼接的文本，语言切换后按新语言重新生成。
    if (language)
    {
        refreshProcessTableStateRows();
    }
    const QPointer<QAbstractItemModel> model(m_processTableModel);
    const int columns = model->columnCount();
    if (language && columns > 0) emit model->headerDataChanged(Qt::Horizontal, 0, columns - 1);
    if (!alive || !model || m_processTableModel != model.data()) return;
    QList<int> roles;
    if (language) roles << Qt::DisplayRole << Qt::ToolTipRole;
    if (color) roles << Qt::BackgroundRole << Qt::ForegroundRole << Qt::DecorationRole;
    if (font) roles << Qt::FontRole << Qt::SizeHintRole;
    const int rows = model->rowCount();
    if (rows > 0 && columns > 0)
        emit model->dataChanged(model->index(0, 0), model->index(rows - 1, columns - 1), roles);
}
