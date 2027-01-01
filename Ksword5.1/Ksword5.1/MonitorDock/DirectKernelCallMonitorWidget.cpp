#include "../UI/KeyboardItemActivation.h"
#include "MonitorTableExport.h"
#include "MonitorEventFilterProjection.h"
#include "DirectKernelCallMonitorWidget.h"
#include "../Framework/BackgroundTaskRegistry.h" // 登记直接内核调用监控会话与入表定时器。
#include "../UI/ProcessSelector.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/TableContextMenu.h"
#include "../UI/VisibleTableWidget.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/PageControlStyle.h"
#include "../UI/ThemeBinding.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/ParameterForm.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/InlineProgressStrip.h"     // 启动、筛选与导出的页内进度行。
#include "../UI/InlineProgressStripHost.h" // 进度行登记在页面名下，不扩充页面头文件成员。

// ============================================================
// DirectKernelCallMonitorWidget.cpp
// 作用：
// 1) 用 ETW System Syscall Provider 采集系统调用事件；
// 2) 严格解码经典进入/退出事件，关联原始 QPC、CPU 和 StackWalk 载荷身份；
// 3) 解析 ntdll/win32u 导出桩，辅助把系统调用号转换为服务名。
// ============================================================

#include "MonitorTextViewer.h"
#include "../OnlineScan/SandboxUploadActions.h"
#include "../UI/TableInteractionSupport.h"
#include "../UI/ThemeStatusRole.h"
// KernelAddressMenuActions.h / MainWindowNavigation.h：事件右键菜单跳到反汇编和内存工作台。
#include "../UI/KernelAddressMenuActions.h"
#include "../UI/MainWindowNavigation.h"
#include "../theme.h"
#include "../../../shared/evidence/SyscallEvidence.h"

#include <QAbstractItemView>
#include <QAbstractItemModel>
#include <QAction>
#include <QApplication>
#include <QByteArray>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QFile>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QElapsedTimer>
#include <QGridLayout>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QMetaObject>
#include <QPoint>
#include <QPointer>
#include <QPushButton>
#include <QRegularExpression>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QTextStream>
#include <QTimer>
#include <QVBoxLayout>

#include <algorithm>
#include <cstring>
#include <optional>
#include <utility>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <Objbase.h>
#include <TlHelp32.h>
#include <Psapi.h>
#include <evntrace.h>
#include <evntcons.h>

// 兼容旧版 SDK：EVENT_TRACE_FLAG_SYSTEMCALL 是 PERF_SYSCALL 的 legacy kernel flag。
// 若头文件未暴露该宏，使用 evntrace.h 中长期稳定的系统调用事件标志位。
#ifndef EVENT_TRACE_FLAG_SYSTEMCALL
#define EVENT_TRACE_FLAG_SYSTEMCALL 0x00000080
#endif

#pragma comment(lib, "Advapi32.lib")
#pragma comment(lib, "Psapi.lib")

namespace
{
    // directStartProgressKey：
    // - 作用：返回“直接内核调用监控启动”进度行的登记名；
    // - 调用：startCapture 创建/取回，采集线程回投与停止入口按同一登记名查找。
    QString directStartProgressKey()
    {
        return QStringLiteral("direct_kernel_call_start_progress");
    }

    // directStartStageProgress：
    // - 作用：生成启动阶段进度（0 启动系统调用会话、1 打开实时事件流）；
    // - 入参 stageIndex：阶段序号；返回：带阶段文字与“第几/共几”的进度，总量未知。
    ks::ui::AsyncProgress directStartStageProgress(const int stageIndex)
    {
        ks::ui::AsyncProgress progress;
        progress.stageIndex = stageIndex <= 0 ? 0 : 1;
        progress.stageCount = 2;
        progress.stageSource = progress.stageIndex == 0
            ? QStringLiteral("正在启动系统调用会话")
            : QStringLiteral("正在打开实时事件流");
        return progress;
    }

    // updateDirectStartProgress：
    // - 作用：在界面线程把启动进度行切到指定阶段；进度行已结束时忽略；
    // - 入参 owner：监控页；stageIndex：阶段序号。
    void updateDirectStartProgress(QWidget* const owner, const int stageIndex)
    {
        if (ks::ui::InlineProgressStrip* const strip = ks::ui::FindInlineProgressStrip(owner, directStartProgressKey()))
        {
            strip->setProgress(directStartStageProgress(stageIndex));
        }
    }

    // finishDirectStartProgress：
    // - 作用：启动完成、失败或停止时收起启动进度行；可以重复调用；
    // - 入参 owner：监控页。
    void finishDirectStartProgress(QWidget* const owner)
    {
        if (ks::ui::InlineProgressStrip* const strip = ks::ui::FindInlineProgressStrip(owner, directStartProgressKey()))
        {
            strip->finish();
        }
    }

    constexpr int kRoleGlobalSearchText = Qt::UserRole;
    constexpr int kRoleProcessSearchText = Qt::UserRole + 1;
    constexpr int kRoleServiceSearchText = Qt::UserRole + 2;
    constexpr int kRoleDetailDocument = Qt::UserRole + 3;
    constexpr int kRoleProcessCreationTime100ns = Qt::UserRole + 4;
    // kRoleCallAddress：事件行保存的用户态调用地址数值，右键“在内存工作台查看调用地址”使用。
    constexpr int kRoleCallAddress = Qt::UserRole + 5;
    // kRoleKernelServiceAddress：事件行保存的内核服务地址数值，右键“反汇编此处”使用。
    constexpr int kRoleKernelServiceAddress = Qt::UserRole + 6;
    // kRoleServiceName：事件行保存的原始服务名（未经界面翻译），用于反汇编窗口的来源说明。
    constexpr int kRoleServiceName = Qt::UserRole + 7;

    constexpr GUID kPerfInfoGuid =
        { 0xce1dbfb4, 0x137e, 0x4da6, { 0x87, 0xb0, 0x3f, 0x59, 0xaa, 0x10, 0x2c, 0xbc } };
    constexpr GUID kStackWalkGuid =
        { 0xdef2fe46, 0x7bd6, 0x4b80, { 0xbd, 0x94, 0xf5, 0x7f, 0xe2, 0x0d, 0x0c, 0xe3 } };

    std::uint64_t correlationNowMs()
    {
        return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
    }

    void retainLossCount(std::atomic<std::uint64_t>& counter, ULONG observed)
    {
        auto previous = counter.load();
        while (previous < observed && !counter.compare_exchange_weak(previous, observed)) {}
    }

    QString blueButtonStyle()
    {
        return KswordTheme::ThemedButtonStyle();
    }

    QString blueInputStyle()
    {
        return QStringLiteral(
            "QLineEdit,QSpinBox{border:1px solid %2;border-radius:3px;background:transparent;/* %3 */color:%4;padding:2px 6px;}"
            "QLineEdit:focus,QSpinBox:focus{border:1px solid %1;}")
            .arg(KswordTheme::PrimaryBlueHex)
            .arg(KswordTheme::BorderHex())
            .arg(KswordTheme::SurfaceHex())
            .arg(KswordTheme::TextPrimaryHex())
            + KswordTheme::ThemedComboBoxStyle();
    }

    QPushButton* createIconButton(QWidget* parentWidget, const QString& iconPath, const QString& tooltipText)
    {
        QPushButton* buttonPointer = new QPushButton(QIcon(iconPath), QString(), parentWidget);
        buttonPointer->setToolTip(tooltipText);
        buttonPointer->setFixedSize(QSize(30, 28));
        buttonPointer->setStyleSheet(blueButtonStyle());
        // 采集页的明确操作按钮使用实底；标题栏和其它透明工具不走本工厂。
        ks::ui::ApplyFlatButtonTheme(buttonPointer, ks::ui::FlatButtonTone::Neutral,
            ks::ui::FlatButtonAppearance::Solid);
        return buttonPointer;
    }

    QTableWidgetItem* createReadOnlyItem(const QString& text)
    {
        QTableWidgetItem* item = new QTableWidgetItem(text);
        item->setFlags(item->flags() & ~Qt::ItemIsEditable);
        return item;
    }

    QString guidToText(const GUID& guidValue)
    {
        wchar_t buffer[64] = {};
        if (::StringFromGUID2(guidValue, buffer, static_cast<int>(std::size(buffer))) <= 0)
        {
            return QStringLiteral("{00000000-0000-0000-0000-000000000000}");
        }
        return QString::fromWCharArray(buffer);
    }

    QString formatAddress(const std::uint64_t addressValue)
    {
        if (addressValue == 0)
        {
            return QStringLiteral("<未知>");
        }
        return QStringLiteral("0x%1")
            .arg(static_cast<qulonglong>(addressValue), 16, 16, QChar(u'0'))
            .toUpper();
    }

    bool isKernelModeAddress(const std::uint64_t addressValue)
    {
        // 说明：
        // - SysCallEnter 的 SysCallAddress 是内核服务例程地址，不是用户态 syscall 指令位置；
        // - x64 内核地址通常位于 canonical high-half，x86 兼容地址通常从 0x80000000 起；
        // - 该判断只用于避免把内核地址误判成“用户态直接 syscall”。
        return addressValue >= 0xFFFF000000000000ULL
            || (addressValue <= 0xFFFFFFFFULL && addressValue >= 0x80000000ULL);
    }

    QString normalizeName(const QString& text)
    {
        QString normalized = text.toLower();
        normalized.remove(QRegularExpression(QStringLiteral("[^a-z0-9]")));
        return normalized;
    }



    std::optional<std::uint32_t> tryReadSyscallNumberFromStub(
        const unsigned char* functionPointer, const std::size_t length)
    {
        if (functionPointer == nullptr)
        {
            return std::nullopt;
        }

        // Only a complete x64 service stub yields a number. An arbitrary B8
        // immediate (or a detoured export) must not populate the service map.
        const auto code = ks::evidence::syscall::InspectCode(functionPointer, length, 0);
        if (code.nativeStub && code.hasSystemCallNumber)
        {
            return code.systemCallNumber;
        }
        return std::nullopt;
    }

    bool serviceNameAllowed(const QString& exportName, const QStringList& prefixList)
    {
        for (const QString& prefixText : prefixList)
        {
            if (exportName.startsWith(prefixText, Qt::CaseSensitive))
            {
                return true;
            }
        }
        return false;
    }

    void appendSyscallExportsFromModule(
        const wchar_t* moduleName,
        const QStringList& prefixList,
        std::unordered_map<std::uint32_t, DirectKernelCallMonitorWidget::SyscallMapEntry>* mapPointer)
    {
        if (moduleName == nullptr || mapPointer == nullptr)
        {
            return;
        }

        HMODULE moduleHandle = ::GetModuleHandleW(moduleName);
        if (moduleHandle == nullptr)
        {
            moduleHandle = ::LoadLibraryW(moduleName);
        }
        if (moduleHandle == nullptr)
        {
            return;
        }

        const auto* basePointer = reinterpret_cast<const unsigned char*>(moduleHandle);
        const auto* dosHeader = reinterpret_cast<const IMAGE_DOS_HEADER*>(basePointer);
        if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE)
        {
            return;
        }

        const auto* ntHeaders = reinterpret_cast<const IMAGE_NT_HEADERS*>(basePointer + dosHeader->e_lfanew);
        if (ntHeaders->Signature != IMAGE_NT_SIGNATURE)
        {
            return;
        }

        const IMAGE_DATA_DIRECTORY& exportDirectoryInfo =
            ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        if (exportDirectoryInfo.VirtualAddress == 0 || exportDirectoryInfo.Size == 0)
        {
            return;
        }

        const auto* exportDirectory = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(
            basePointer + exportDirectoryInfo.VirtualAddress);
        const auto* nameRvaArray = reinterpret_cast<const DWORD*>(basePointer + exportDirectory->AddressOfNames);
        const auto* ordinalArray = reinterpret_cast<const WORD*>(basePointer + exportDirectory->AddressOfNameOrdinals);
        const auto* functionRvaArray = reinterpret_cast<const DWORD*>(basePointer + exportDirectory->AddressOfFunctions);
        const QString moduleText = QString::fromWCharArray(moduleName);

        for (DWORD indexValue = 0; indexValue < exportDirectory->NumberOfNames; ++indexValue)
        {
            const char* exportNamePointer = reinterpret_cast<const char*>(basePointer + nameRvaArray[indexValue]);
            const QString exportName = QString::fromLatin1(exportNamePointer);
            if (!serviceNameAllowed(exportName, prefixList))
            {
                continue;
            }

            const WORD ordinalValue = ordinalArray[indexValue];
            if (ordinalValue >= exportDirectory->NumberOfFunctions)
            {
                continue;
            }

            const DWORD functionRva = functionRvaArray[ordinalValue];
            if (functionRva >= ntHeaders->OptionalHeader.SizeOfImage)
            {
                continue;
            }
            if (functionRva >= exportDirectoryInfo.VirtualAddress
                && functionRva < exportDirectoryInfo.VirtualAddress + exportDirectoryInfo.Size)
            {
                continue;
            }

            const unsigned char* functionPointer = basePointer + functionRva;
            const std::size_t readableLength = (std::min)(std::size_t(32),
                static_cast<std::size_t>(ntHeaders->OptionalHeader.SizeOfImage - functionRva));
            const std::optional<std::uint32_t> syscallNumber = tryReadSyscallNumberFromStub(functionPointer, readableLength);
            if (!syscallNumber.has_value())
            {
                continue;
            }

            DirectKernelCallMonitorWidget::SyscallMapEntry& entry = (*mapPointer)[*syscallNumber];
            entry.syscallNumber = *syscallNumber;
            if (entry.serviceName.isEmpty())
            {
                entry.serviceName = exportName;
                entry.sourceModule = moduleText;
            }
            else if (!entry.serviceName.split(QStringLiteral(" / ")).contains(exportName))
            {
                entry.serviceName += QStringLiteral(" / %1").arg(exportName);
                entry.sourceModule += QStringLiteral(" / %1").arg(moduleText);
            }
        }
    }


}

DirectKernelCallMonitorWidget::DirectKernelCallMonitorWidget(QWidget* parent)
    : QWidget(parent)
{
    kLogEvent event;
    info << event << "[DirectKernelCallMonitorWidget] 初始化直接内核调用监控页。" << eol;

    initializeUi();
    initializeConnections();
    reloadSyscallMap();
    updateActionState();
    updateStatusLabel();

    // 后台任务登记：监控会话由后台线程读取 ETW，页面切走也不停；入表定时器在会话期间运行。
    // 会话暂停复用页面原有的“暂停事件入表”，停止仍在本页；入表定时器不能单独暂停。
    auto& taskRegistry = ks::ui::BackgroundTaskRegistry::instance(); // taskRegistry：全局后台任务登记表。
    ks::ui::BackgroundTaskRegistry::External captureSession; // captureSession：读取运行/暂停状态并委托原暂停入口。
    captureSession.running = [this]() { return m_captureRunning.load(); };
    captureSession.paused = [this]() { return m_capturePaused.load(); };
    captureSession.pause = [this](const bool paused) {
        if (!m_captureRunning.load()) return false;
        setCapturePaused(paused);
        return m_capturePaused.load() == paused;
    };
    taskRegistry.addExternal(QStringLiteral("monitor.direct_kernel_call"), QStringLiteral("直接内核调用监控"),
        QStringLiteral("监控"), this, std::move(captureSession),
        QStringLiteral("通过页面原有的暂停按钮暂停或继续；停止仍在所属页面操作。"));
    ks::ui::BackgroundTaskRegistry::Policy drainPolicy; // drainPolicy：事件入表定时器不能暂停或改间隔。
    drainPolicy.canPause = false;
    drainPolicy.canChangeInterval = false;
    drainPolicy.allowMultipleInstances = false;
    drainPolicy.minimumIntervalMs = 1;
    drainPolicy.restriction = QStringLiteral("事件队列必须随会话排空；请使用所属页面的停止入口。");
    taskRegistry.addTimer(QStringLiteral("monitor.direct_kernel_call_drain"), QStringLiteral("直接内核调用事件排空"),
        QStringLiteral("监控"), m_uiUpdateTimer, std::move(drainPolicy));
}

DirectKernelCallMonitorWidget::~DirectKernelCallMonitorWidget()
{
    if (m_tableExport) m_tableExport->close();
    if (m_eventFilterProjection) m_eventFilterProjection->close();
    stopCaptureInternal(true);
    if (m_uiUpdateTimer != nullptr)
    {
        m_uiUpdateTimer->stop();
    }
    if (m_filterDebounceTimer != nullptr)
    {
        m_filterDebounceTimer->stop();
    }

    kLogEvent event;
    info << event << "[DirectKernelCallMonitorWidget] 直接内核调用监控页已析构。" << eol;
}

void DirectKernelCallMonitorWidget::initializeUi()
{
    m_rootLayout = new QVBoxLayout(this);
    m_rootLayout->setContentsMargins(6, 6, 6, 6);
    m_rootLayout->setSpacing(6);

    m_controlPanel = new QWidget(this);
    ks::ui::StylePrimaryToolbar(m_controlPanel);
    // controlLayout：采集设置（两列字段表单）→ 采集动作行 → 映射与运行状态行，自上而下排列。
    QVBoxLayout* controlLayout = new QVBoxLayout(m_controlPanel);
    controlLayout->setContentsMargins(6, 6, 6, 6);
    controlLayout->setSpacing(6);

    // targetForm：采集对象（目标进程、全局采集、解析调用地址）；
    // limitsForm：容量设置（最大行数、缓冲区）。两表单宽窗并排、窄窗按原顺序回到单列。
    ks::ui::ParameterForm* targetForm = new ks::ui::ParameterForm(m_controlPanel);
    ks::ui::ParameterForm* limitsForm = new ks::ui::ParameterForm(m_controlPanel);
    limitsForm->setMaximumFieldWidth(240);

    // 目标进程：与 WinAPI 页同款候选下拉（名称/PID/路径可搜），首次显示时后台载入候选；
    // 仍可直接输入一个或多个 PID，解释规则见 selectedTargetPidSet。
    // 选择器自带 objectName（monitor_process_selector，首次引导目标），直接作为字段加入表单。
    m_targetProcessSelector = new ks::ui::ProcessSelector(targetForm);
    if (QComboBox* const targetCombo = m_targetProcessSelector->comboBox())
    {
        targetCombo->setToolTip(ks::i18n::sourceText(
            QStringLiteral("从候选中选择进程，或直接输入一个或多个 PID；留空时需勾选“全局采集”")));
        if (targetCombo->lineEdit() != nullptr)
        {
            targetCombo->lineEdit()->setPlaceholderText(ks::i18n::sourceText(
                QStringLiteral("选择进程或输入 PID，多个用逗号分隔")));
        }
    }
    targetForm->addField(
        QStringLiteral("目标进程"),
        m_targetProcessSelector,
        QStringLiteral("选择进程或输入 PID，多个用逗号分隔；留空时需勾选全局采集"));

    // 全局采集：事件量风险写在释义行，并以危险语气显示。
    m_globalCaptureCheck = new QCheckBox(QStringLiteral("全局采集"), targetForm);
    m_globalCaptureCheck->setToolTip(QStringLiteral("采集全系统 syscall 事件，事件量可能很大"));
    ks::ui::ParameterFieldRow* globalCaptureRow = targetForm->addWideField(
        m_globalCaptureCheck,
        QStringLiteral("记录全系统的系统调用，事件量很大"));
    globalCaptureRow->setRisky(true);

    m_resolveAddressCheck = new QCheckBox(QStringLiteral("解析调用地址"), targetForm);
    m_resolveAddressCheck->setChecked(true);
    m_resolveAddressCheck->setToolTip(QStringLiteral("关联用户调用栈并只读检查 syscall 桩，识别直接调用、疑似间接调用和 SysWhispers 兼容形态"));
    targetForm->addWideField(
        m_resolveAddressCheck,
        QStringLiteral("关联用户调用栈并检查调用桩，识别直接调用"));

    // 最大行数：范围、步长与默认值保持原样；超出时裁掉最早的事件。
    m_maxRowsSpin = new QSpinBox(limitsForm);
    m_maxRowsSpin->setRange(1000, 20000);
    m_maxRowsSpin->setSingleStep(1000);
    m_maxRowsSpin->setValue(12000);
    ks::ui::StyleStandaloneInput(m_maxRowsSpin);
    ks::ui::NormalizeToolbarControl(m_maxRowsSpin);
    limitsForm->addField(
        QStringLiteral("最大行数"),
        m_maxRowsSpin,
        QStringLiteral("表格最多保留的事件条数，超出后移除最早的事件"));

    // 缓冲区：开始采集时写入采集会话属性，运行中由 updateActionState 置灰。
    m_bufferSizeSpin = new QSpinBox(limitsForm);
    m_bufferSizeSpin->setRange(64, 4096);
    m_bufferSizeSpin->setSingleStep(64);
    m_bufferSizeSpin->setValue(512);
    ks::ui::StyleStandaloneInput(m_bufferSizeSpin);
    ks::ui::NormalizeToolbarControl(m_bufferSizeSpin);
    limitsForm->addField(
        QStringLiteral("缓冲区(KB)"),
        m_bufferSizeSpin,
        QStringLiteral("采集会话每个缓冲区的大小，单位 KB；开始后不能修改"));

    // 两个表单先按阅读顺序加入，再交给共享两列排布；标签列整体对齐。
    controlLayout->addWidget(targetForm);
    controlLayout->addWidget(limitsForm);
    ks::ui::ArrangeParameterColumns(controlLayout, { targetForm }, { limitsForm }, 300);
    ks::ui::ParameterForm::alignLabelColumns({ targetForm, limitsForm });

    m_reloadMapButton = createIconButton(
        m_controlPanel,
        QStringLiteral(":/Icon/process_refresh.svg"),
        QStringLiteral("重新解析 ntdll/win32u syscall 号映射"));
    m_startButton = createIconButton(
        m_controlPanel,
        QStringLiteral(":/Icon/process_start.svg"),
        QStringLiteral("开始直接内核调用监控"));
    // 逐页引导目标：开始监控按钮
    m_startButton->setProperty("ks_tour_target", QStringLiteral("ks_direct_kernel_call_start"));
    ks::ui::ApplyFlatButtonTheme(m_startButton, ks::ui::FlatButtonTone::Accent,
        ks::ui::FlatButtonAppearance::Solid);
    m_stopButton = createIconButton(
        m_controlPanel,
        QStringLiteral(":/Icon/process_terminate.svg"),
        QStringLiteral("停止监控"));
    m_pauseButton = createIconButton(
        m_controlPanel,
        QStringLiteral(":/Icon/process_pause.svg"),
        QStringLiteral("暂停事件入表"));
    m_clearButton = createIconButton(
        m_controlPanel,
        QStringLiteral(":/Icon/log_clear.svg"),
        QStringLiteral("清空当前事件表"));
    m_exportButton = createIconButton(
        m_controlPanel,
        QStringLiteral(":/Icon/log_export.svg"),
        QStringLiteral("导出当前可见事件为 TSV"));

    QHBoxLayout* buttonLayout = new QHBoxLayout();
    buttonLayout->setContentsMargins(0, 0, 0, 0);
    buttonLayout->setSpacing(6);
    buttonLayout->addWidget(m_reloadMapButton);
    buttonLayout->addWidget(m_startButton);
    buttonLayout->addWidget(m_stopButton);
    buttonLayout->addWidget(m_pauseButton);
    buttonLayout->addWidget(m_clearButton);
    buttonLayout->addWidget(m_exportButton);
    buttonLayout->addStretch(1);
    ks::ui::NormalizeToolbarRow(buttonLayout);
    controlLayout->addLayout(buttonLayout);

    // statusLayout：映射状态与运行状态并排显示在动作行下方。
    QHBoxLayout* statusLayout = new QHBoxLayout();
    statusLayout->setContentsMargins(0, 0, 0, 0);
    statusLayout->setSpacing(8);
    m_mapStatusLabel = new QLabel(QStringLiteral("syscall 映射：待解析"), m_controlPanel);
    ks::ui::ApplyStatusRole(m_mapStatusLabel, ks::ui::StatusRole::Idle);
    statusLayout->addWidget(m_mapStatusLabel, 1);

    m_statusLabel = new QLabel(QStringLiteral("● 空闲"), m_controlPanel);
    m_statusLabel->setWordWrap(true);
    ks::ui::ApplyStatusRole(m_statusLabel, ks::ui::StatusRole::Idle);
    statusLayout->addWidget(m_statusLabel, 1);
    controlLayout->addLayout(statusLayout);
    m_rootLayout->addWidget(m_controlPanel, 0);

    m_filterPanel = new QWidget(this);
    ks::ui::StylePrimaryToolbar(m_filterPanel);
    QGridLayout* filterLayout = new QGridLayout(m_filterPanel);
    filterLayout->setContentsMargins(6, 6, 6, 6);
    filterLayout->setHorizontalSpacing(6);
    filterLayout->setVerticalSpacing(6);

    filterLayout->addWidget(new QLabel(QStringLiteral("进程"), m_filterPanel), 0, 0);
    m_processFilterEdit = new QLineEdit(m_filterPanel);
    m_processFilterEdit->setPlaceholderText(QStringLiteral("PID / TID / 进程名"));
    m_processFilterEdit->setStyleSheet(blueInputStyle());
    filterLayout->addWidget(m_processFilterEdit, 0, 1);

    filterLayout->addWidget(new QLabel(QStringLiteral("服务"), m_filterPanel), 0, 2);
    m_serviceFilterEdit = new QLineEdit(m_filterPanel);
    m_serviceFilterEdit->setPlaceholderText(QStringLiteral("Nt/Zw/NtUser/NtGdi 或调用号"));
    m_serviceFilterEdit->setStyleSheet(blueInputStyle());
    filterLayout->addWidget(m_serviceFilterEdit, 0, 3);

    filterLayout->addWidget(new QLabel(QStringLiteral("详情"), m_filterPanel), 0, 4);
    m_detailFilterEdit = new QLineEdit(m_filterPanel);
    m_detailFilterEdit->setPlaceholderText(QStringLiteral("调用地址 / 判定 / 字段详情"));
    m_detailFilterEdit->setStyleSheet(blueInputStyle());
    filterLayout->addWidget(m_detailFilterEdit, 0, 5);

    filterLayout->addWidget(new QLabel(QStringLiteral("全字段"), m_filterPanel), 1, 0);
    m_globalFilterEdit = new QLineEdit(m_filterPanel);
    m_globalFilterEdit->setPlaceholderText(QStringLiteral("对整行文本做统一过滤"));
    m_globalFilterEdit->setStyleSheet(blueInputStyle());
    // 各列过滤提示没有统一的 search 元数据，明确登记四个结果过滤框；采集 PID 不在此列。
    for (QLineEdit* field : {m_processFilterEdit, m_serviceFilterEdit, m_detailFilterEdit, m_globalFilterEdit})
    {
        ks::ui::StyleSearchField(field);
    }
    filterLayout->addWidget(m_globalFilterEdit, 1, 1, 1, 3);

    m_regexCheck = new QCheckBox(QStringLiteral("正则"), m_filterPanel);
    m_caseCheck = new QCheckBox(QStringLiteral("区分大小写"), m_filterPanel);
    m_invertCheck = new QCheckBox(QStringLiteral("反向"), m_filterPanel);
    m_keepBottomCheck = new QCheckBox(QStringLiteral("保持贴底"), m_filterPanel);
    m_keepBottomCheck->setChecked(true);
    filterLayout->addWidget(m_regexCheck, 1, 4);
    filterLayout->addWidget(m_caseCheck, 1, 5);
    filterLayout->addWidget(m_invertCheck, 2, 0);
    filterLayout->addWidget(m_keepBottomCheck, 2, 1);

    m_clearFilterButton = createIconButton(
        m_filterPanel,
        QStringLiteral(":/Icon/log_clear.svg"),
        QStringLiteral("清空筛选条件"));
    filterLayout->addWidget(m_clearFilterButton, 2, 2);

    m_filterStatusLabel = new QLabel(QStringLiteral("筛选结果：0 / 0"), m_filterPanel);
    ks::ui::ApplyStatusRole(m_filterStatusLabel, ks::ui::StatusRole::Idle);
    filterLayout->addWidget(m_filterStatusLabel, 2, 3, 1, 3);
    m_rootLayout->addWidget(m_filterPanel, 0);

    m_eventTable = new ks::ui::VisibleTableWidget(this);
    // 逐页引导目标：调用记录表
    m_eventTable->setProperty("ks_tour_target", QStringLiteral("ks_direct_kernel_call_event_table"));
    // 系统调用主事件流需要快照取证，保留完整栏。
    ks::ui::SetTableActionBarMode(m_eventTable, ks::ui::TableActionBarMode::Full);
    m_eventTable->setColumnCount(EventColumnCount);
    m_eventTable->setHorizontalHeaderLabels(QStringList{
        QStringLiteral("时间(100ns)"),
        QStringLiteral("PID / TID"),
        QStringLiteral("进程"),
        QStringLiteral("桩内调用号（静态）"),
        QStringLiteral("服务名"),
        QStringLiteral("判定"),
        QStringLiteral("调用地址"),
        QStringLiteral("事件名"),
        QStringLiteral("详情")
    });
    m_eventTable->setAlternatingRowColors(true);
    m_eventTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_eventTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_eventTable->setSelectionMode(QAbstractItemView::ExtendedSelection);
    m_eventTable->setContextMenuPolicy(Qt::CustomContextMenu);
    m_eventTable->verticalHeader()->setVisible(false);
    m_eventTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    m_eventTable->setColumnWidth(EventColumnTime100ns, 160);
    m_eventTable->setColumnWidth(EventColumnPidTid, 100);
    m_eventTable->setColumnWidth(EventColumnProcess, 180);
    m_eventTable->setColumnWidth(EventColumnSyscallNumber, 84);
    m_eventTable->setColumnWidth(EventColumnServiceName, 220);
    m_eventTable->setColumnWidth(EventColumnVerdict, 96);
    m_eventTable->setColumnWidth(EventColumnCallAddress, 164);
    m_eventTable->setColumnWidth(EventColumnEventName, 150);
    m_eventTable->setColumnWidth(EventColumnDetail, 440);
    m_rootLayout->addWidget(m_eventTable, 1);

    m_uiUpdateTimer = new QTimer(this);
    m_uiUpdateTimer->setInterval(100);

    m_filterDebounceTimer = new QTimer(this);
    m_filterDebounceTimer->setInterval(180);
    m_filterDebounceTimer->setSingleShot(true);
}

void DirectKernelCallMonitorWidget::initializeConnections()
{
    connect(m_reloadMapButton, &QPushButton::clicked, this, [this]() {
        reloadSyscallMap();
    });
    connect(m_startButton, &QPushButton::clicked, this, [this]() {
        startCapture();
    });
    connect(m_stopButton, &QPushButton::clicked, this, [this]() {
        stopCapture();
    });
    connect(m_pauseButton, &QPushButton::clicked, this, [this]() {
        setCapturePaused(!m_capturePaused.load());
    });
    connect(m_clearButton, &QPushButton::clicked, this, [this]() {
        if (m_eventTable != nullptr)
        {
            m_eventTable->clearContents();
            m_eventTable->setRowCount(0);
        }
        updateActionState();
        updateStatusLabel();
        applyFilter();
    });
    connect(m_exportButton, &QPushButton::clicked, this, [this]() {
        exportVisibleRowsToTsv();
    });

    const auto bindFilterEdit = [this](QLineEdit* editPointer) {
        if (editPointer != nullptr)
        {
            connect(editPointer, &QLineEdit::textChanged, this, [this]() {
                scheduleFilterApply();
            });
        }
    };
    bindFilterEdit(m_processFilterEdit);
    bindFilterEdit(m_serviceFilterEdit);
    bindFilterEdit(m_detailFilterEdit);
    bindFilterEdit(m_globalFilterEdit);

    connect(m_regexCheck, &QCheckBox::toggled, this, [this]() {
        scheduleFilterApply();
    });
    connect(m_caseCheck, &QCheckBox::toggled, this, [this]() {
        scheduleFilterApply();
    });
    connect(m_invertCheck, &QCheckBox::toggled, this, [this]() {
        scheduleFilterApply();
    });
    connect(m_clearFilterButton, &QPushButton::clicked, this, [this]() {
        clearFilter();
    });

    connect(m_eventTable, &QTableWidget::customContextMenuRequested, this, [this](const QPoint& position) {
        showEventContextMenu(position);
    });
    ks::ui::InstallKeyboardItemActivation(m_eventTable);
    connect(m_eventTable, &QTableWidget::itemDoubleClicked, this, [this](QTableWidgetItem* itemPointer) {
        if (itemPointer != nullptr)
        {
            openEventDetailViewerForRow(itemPointer->row());
        }
    });
    connect(m_uiUpdateTimer, &QTimer::timeout, this, [this]() {
        flushPendingRows();
    });
    connect(m_filterDebounceTimer, &QTimer::timeout, this, [this]() {
        applyFilter();
    });
}

void DirectKernelCallMonitorWidget::reloadSyscallMap()
{
    std::unordered_map<std::uint32_t, SyscallMapEntry> newMap;
    appendSyscallExportsFromModule(
        L"ntdll.dll",
        QStringList{ QStringLiteral("Nt"), QStringLiteral("Zw") },
        &newMap);
    appendSyscallExportsFromModule(
        L"win32u.dll",
        QStringList{ QStringLiteral("NtUser"), QStringLiteral("NtGdi") },
        &newMap);

    {
        std::lock_guard<std::mutex> lock(m_syscallMapMutex);
        m_syscallMap = std::move(newMap);
    }

    if (m_mapStatusLabel != nullptr)
    {
        m_mapStatusLabel->setText(QStringLiteral("syscall 映射：%1 项（ntdll/win32u）")
            .arg(static_cast<qulonglong>(m_syscallMap.size())));
        ks::ui::ApplyStatusRole(m_mapStatusLabel,
            m_syscallMap.empty() ? ks::ui::StatusRole::Warning : ks::ui::StatusRole::Success);
    }

    kLogEvent event;
    info << event << "[DirectKernelCallMonitorWidget] 已解析 syscall 映射, count="
        << m_syscallMap.size() << eol;
}

void DirectKernelCallMonitorWidget::startCapture()
{
    if (m_captureRunning.load())
    {
        if (m_capturePaused.load())
        {
            setCapturePaused(false);
        }
        return;
    }

    if (m_captureThread != nullptr && m_captureThread->joinable())
    {
        m_captureThread->join();
        m_captureThread.reset();
    }

    if (!stopOwnedSession())
    {
        updateStatusLabel();
        return;
    }

    const std::set<std::uint32_t> pidSet = selectedTargetPidSet();
    const bool captureAll = m_globalCaptureCheck != nullptr && m_globalCaptureCheck->isChecked();
    if (pidSet.empty() && !captureAll)
    {
        QMessageBox::information(
            this,
            QStringLiteral("直接内核调用监控"),
            QStringLiteral("请先输入目标 PID，或勾选“全局采集”。"));
        return;
    }

    if (captureAll)
    {
        const QMessageBox::StandardButton answer = QMessageBox::question(
            this,
            QStringLiteral("直接内核调用监控"),
            QStringLiteral("全局 syscall 事件量可能极大，建议只在短时间窗口内采集。是否继续？"),
            QMessageBox::Yes | QMessageBox::No,
            QMessageBox::No);
        if (answer != QMessageBox::Yes)
        {
            return;
        }
    }

    if (m_eventTable != nullptr)
    {
        m_eventTable->clearContents();
        m_eventTable->setRowCount(0);
    }
    {
        std::lock_guard<std::mutex> lock(m_pendingMutex);
        m_pendingRows.clear();
        m_pendingDroppedRows = 0;
    }
    {
        std::lock_guard<std::mutex> lock(m_cacheMutex);
        m_processNameCache.clear();
        m_moduleRangeCache.clear();
        m_moduleRefreshTimes.clear();
    }
    m_stackCorrelator.Reset();
    ++m_captureIntervalGeneration;
    m_consumerIntervalGeneration = m_captureIntervalGeneration.load();
    m_frameInspectionCache.clear();
    m_stackEnableStatus.store(ERROR_SUCCESS);
    m_startTraceStatus.store(ERROR_SUCCESS);
    m_openTraceStatus.store(ERROR_SUCCESS);
    m_processTraceStatus.store(ERROR_SUCCESS);
    m_etwEventsLost.store(0);
    m_etwBuffersLost.store(0);
    m_stackMatched.store(0);
    m_stackMissing.store(0);
    m_stackConflicts.store(0);
    m_stackCapacityEvicted.store(0);
    m_lastTraceStatsQuery = {};
    LARGE_INTEGER qpcBefore{}, qpcAfter{}, frequency{};
    FILETIME captureTime{};
    ::QueryPerformanceFrequency(&frequency);
    ::QueryPerformanceCounter(&qpcBefore);
    ::GetSystemTimePreciseAsFileTime(&captureTime);
    ::QueryPerformanceCounter(&qpcAfter);
    m_qpcOrigin = static_cast<std::uint64_t>(qpcBefore.QuadPart + (qpcAfter.QuadPart - qpcBefore.QuadPart) / 2);
    m_qpcFrequency = static_cast<std::uint64_t>((std::max)(1LL, frequency.QuadPart));
    m_filetimeOrigin = (static_cast<std::uint64_t>(captureTime.dwHighDateTime) << 32) | captureTime.dwLowDateTime;
    {
        std::lock_guard<std::mutex> lock(m_captureConfigMutex);
        m_capturePidSet = pidSet;
    }

    const int bufferSizeKb = m_bufferSizeSpin != nullptr ? m_bufferSizeSpin->value() : 512;
    m_captureAllProcesses.store(captureAll);
    m_resolveCallAddress.store(m_resolveAddressCheck == nullptr || m_resolveAddressCheck->isChecked());
    m_captureRunning.store(true);
    m_capturePaused.store(false);
    m_captureStopFlag.store(false);
    m_sessionHandle.store(0);
    m_traceHandle.store(0);
    GUID sessionGuid{};
    const HRESULT guidStatus = ::CoCreateGuid(&sessionGuid);
    if (FAILED(guidStatus))
    {
        m_captureRunning.store(false);
        updateActionState();
        return;
    }
    m_sessionName = QStringLiteral("KswordDirectKernelCall-%1-%2")
        .arg(::GetCurrentProcessId()).arg(guidToText(sessionGuid));

    if (m_captureProgressPid == 0)
    {
        m_captureProgressPid = kPro.addReusable(this, "监控", "直接内核调用监控");
    }
    kPro.set(m_captureProgressPid, "准备 System Syscall ETW 会话", 0, kProgress::kIndeterminateProgress);

    if (m_uiUpdateTimer != nullptr && !m_uiUpdateTimer->isActive())
    {
        m_uiUpdateTimer->start();
    }
    // 启动进度行：插在采集控制区之后，只覆盖“启动会话 → 打开事件流”，开始接收事件后收起；
    // 取消等同于点击停止，采集线程在两个阶段之间检查停止标记。
    if (ks::ui::InlineProgressStrip* const strip = ks::ui::InsertInlineProgressStripAfter(
            this, directStartProgressKey(), m_controlPanel))
    {
        strip->setCancelToolTip(ks::i18n::sourceText(QStringLiteral("停止启动直接内核调用监控")));
        strip->setCancelHandler([this]() {
            stopCapture();
        });
        strip->start(directStartStageProgress(0).stageSource, 0);
        strip->setProgress(directStartStageProgress(0));
    }
    updateActionState();
    updateStatusLabel();

    QPointer<DirectKernelCallMonitorWidget> guardThis(this);
    m_captureThread = std::make_unique<std::thread>([guardThis, bufferSizeKb, sessionGuid]() {
        if (guardThis == nullptr)
        {
            return;
        }

        const auto reportStopped = [guardThis]()
        {
            QMetaObject::invokeMethod(qApp, [guardThis]() {
                if (guardThis == nullptr)
                {
                    return;
                }
                finishDirectStartProgress(guardThis.data());
                guardThis->m_captureRunning.store(false);
                guardThis->m_capturePaused.store(false);
                if (guardThis->m_uiUpdateTimer != nullptr)
                {
                    guardThis->flushPendingRows();
                }
                if (guardThis->m_statusLabel != nullptr)
                {
                    guardThis->m_statusLabel->setText(QStringLiteral("● 已停止"));
                    ks::ui::ApplyStatusRole(guardThis->m_statusLabel, ks::ui::StatusRole::Idle);
                }
                guardThis->updateActionState();
                guardThis->updateStatusLabel();
                kPro.set(guardThis->m_captureProgressPid, "直接内核调用监控结束", 0, 100.0f);
            }, Qt::QueuedConnection);
        };

        const std::wstring sessionNameWide = guardThis->m_sessionName.toStdWString();
        const ULONG traceNameBytes = static_cast<ULONG>((sessionNameWide.size() + 1) * sizeof(wchar_t));
        const ULONG propertyBufferSize = static_cast<ULONG>(sizeof(EVENT_TRACE_PROPERTIES) + traceNameBytes);
        std::vector<unsigned char> propertyBuffer(propertyBufferSize, 0);
        auto* properties = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(propertyBuffer.data());
        properties->Wnode.BufferSize = propertyBufferSize;
        properties->Wnode.ClientContext = 1; // QPC; header and StackWalk payload must share one clock.
        properties->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        // 私有 SystemTraceProvider 会话不能使用 SystemTraceControlGuid。
        // 如果 private logger name 搭配 SystemTraceControlGuid，StartTraceW 会返回 87。
        properties->Wnode.Guid = sessionGuid;
        properties->LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_SYSTEM_LOGGER_MODE;
        properties->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        // 使用 legacy EnableFlags 启用 syscall 事件，避免较新 System Provider
        // EnableTraceEx2 路径在部分系统/SDK 组合上返回 ERROR_INVALID_PARAMETER。
        properties->EnableFlags = EVENT_TRACE_FLAG_SYSTEMCALL;
        properties->FlushTimer = 1;
        properties->BufferSize = static_cast<ULONG>(bufferSizeKb);
        properties->MinimumBuffers = 32;
        properties->MaximumBuffers = 128;

        wchar_t* loggerNamePointer = reinterpret_cast<wchar_t*>(propertyBuffer.data() + properties->LoggerNameOffset);
        ::wcscpy_s(loggerNamePointer, sessionNameWide.size() + 1, sessionNameWide.c_str());

        TRACEHANDLE sessionHandle = 0;
        ULONG startStatus = ::StartTraceW(&sessionHandle, loggerNamePointer, properties);
        guardThis->m_startTraceStatus.store(startStatus);

        if (startStatus != ERROR_SUCCESS)
        {
            QMetaObject::invokeMethod(qApp, [guardThis, startStatus]() {
                if (guardThis == nullptr)
                {
                    return;
                }
                finishDirectStartProgress(guardThis.data());
                guardThis->m_captureRunning.store(false);
                guardThis->m_capturePaused.store(false);
                guardThis->m_statusLabel->setText(QStringLiteral("● StartTrace失败:%1").arg(startStatus));
                ks::ui::ApplyStatusRole(guardThis->m_statusLabel, ks::ui::StatusRole::Error);
                guardThis->updateActionState();
                guardThis->updateStatusLabel();
                kPro.set(guardThis->m_captureProgressPid, "System Syscall 会话启动失败", 0, 100.0f);
            }, Qt::QueuedConnection);
            return;
        }

        guardThis->m_sessionHandle.store(static_cast<std::uint64_t>(sessionHandle));
        CLASSIC_EVENT_ID stackEvent{};
        stackEvent.EventGuid = kPerfInfoGuid;
        stackEvent.Type = 51; // SysCallEnter
        guardThis->m_stackEnableStatus.store(::TraceSetInformation(
            sessionHandle, TraceStackTracingInfo, &stackEvent, sizeof(stackEvent)));
        if (guardThis->m_captureStopFlag.load())
        {
            guardThis->stopOwnedSession();
            reportStopped();
            return;
        }
        kPro.set(guardThis->m_captureProgressPid, "已启用 syscall kernel flag", 0, kProgress::kIndeterminateProgress);
        // 会话已启动：界面进度行切到第 2 阶段“打开实时事件流”。
        QMetaObject::invokeMethod(qApp, [guardThis]() {
            if (guardThis != nullptr)
            {
                updateDirectStartProgress(guardThis.data(), 1);
            }
        }, Qt::QueuedConnection);

        EVENT_TRACE_LOGFILEW traceLogFile{};
        traceLogFile.LoggerName = loggerNamePointer;
        traceLogFile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD
            | PROCESS_TRACE_MODE_RAW_TIMESTAMP;
        traceLogFile.EventRecordCallback = &DirectKernelCallMonitorWidget::eventRecordCallback;
        traceLogFile.BufferCallback = &DirectKernelCallMonitorWidget::bufferCallback;
        traceLogFile.Context = guardThis.data();

        TRACEHANDLE traceHandle = ::OpenTraceW(&traceLogFile);
        if (traceHandle == INVALID_PROCESSTRACE_HANDLE)
        {
            const ULONG lastError = ::GetLastError();
            guardThis->m_openTraceStatus.store(lastError);
            guardThis->stopOwnedSession();
            QMetaObject::invokeMethod(qApp, [guardThis, lastError]() {
                if (guardThis == nullptr)
                {
                    return;
                }
                finishDirectStartProgress(guardThis.data());
                guardThis->m_captureRunning.store(false);
                guardThis->m_capturePaused.store(false);
                guardThis->m_statusLabel->setText(QStringLiteral("● OpenTrace失败:%1").arg(lastError));
                ks::ui::ApplyStatusRole(guardThis->m_statusLabel, ks::ui::StatusRole::Error);
                guardThis->updateActionState();
                guardThis->updateStatusLabel();
                kPro.set(guardThis->m_captureProgressPid, "OpenTrace 失败", 0, 100.0f);
            }, Qt::QueuedConnection);
            return;
        }

        guardThis->m_traceHandle.store(static_cast<std::uint64_t>(traceHandle));
        if (guardThis->m_captureStopFlag.load())
        {
            const std::uint64_t ownedTraceHandle = guardThis->m_traceHandle.exchange(0);
            if (ownedTraceHandle != 0)
            {
                ::CloseTrace(static_cast<TRACEHANDLE>(ownedTraceHandle));
            }
            guardThis->stopOwnedSession();
            reportStopped();
            return;
        }
        kPro.set(guardThis->m_captureProgressPid, "接收 syscall 事件", 0, kProgress::kIndeterminateProgress);
        // 启动完成、开始接收事件：界面启动进度行收起，持续采集不再占用进度行。
        QMetaObject::invokeMethod(qApp, [guardThis]() {
            if (guardThis != nullptr)
            {
                finishDirectStartProgress(guardThis.data());
            }
        }, Qt::QueuedConnection);

        const ULONG processStatus = ::ProcessTrace(&traceHandle, 1, nullptr, nullptr);
        guardThis->m_processTraceStatus.store(processStatus == ERROR_CANCELLED ? ERROR_SUCCESS : processStatus);
        guardThis->publishCorrelatedRows(guardThis->m_stackCorrelator.Expire(correlationNowMs(), true));
        guardThis->m_frameInspectionCache.clear();
        const std::uint64_t ownedTraceHandle = guardThis->m_traceHandle.exchange(0);
        if (ownedTraceHandle != 0)
        {
            ::CloseTrace(static_cast<TRACEHANDLE>(ownedTraceHandle));
        }

        guardThis->stopOwnedSession();

        QMetaObject::invokeMethod(qApp, [guardThis, processStatus]() {
            if (guardThis == nullptr)
            {
                return;
            }
            guardThis->m_captureRunning.store(false);
            guardThis->m_capturePaused.store(false);
            if (guardThis->m_uiUpdateTimer != nullptr)
            {
                guardThis->flushPendingRows();
            }
            if (processStatus == ERROR_SUCCESS)
            {
                guardThis->m_statusLabel->setText(QStringLiteral("● 已停止"));
                ks::ui::ApplyStatusRole(guardThis->m_statusLabel, ks::ui::StatusRole::Idle);
            }
            else
            {
                guardThis->m_statusLabel->setText(QStringLiteral("● ProcessTrace结束:%1").arg(processStatus));
                ks::ui::ApplyStatusRole(guardThis->m_statusLabel, ks::ui::StatusRole::Warning);
            }
            guardThis->updateActionState();
            guardThis->updateStatusLabel();
            kPro.set(guardThis->m_captureProgressPid, "直接内核调用监控结束", 0, 100.0f);
        }, Qt::QueuedConnection);
    });
}

void DirectKernelCallMonitorWidget::stopCapture()
{
    // 用户停止：启动进度行立即收起，停止过程由状态文字说明。
    finishDirectStartProgress(this);
    stopCaptureInternal(false);
}

bool DirectKernelCallMonitorWidget::stopOwnedSession()
{
    const auto ownedSession = m_sessionHandle.exchange(0);
    if (ownedSession == 0) { return true; }
    const auto name = m_sessionName.toStdWString();
    std::vector<unsigned char> bytes(sizeof(EVENT_TRACE_PROPERTIES) + (name.size() + 1) * sizeof(wchar_t), 0);
    auto* properties = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(bytes.data());
    properties->Wnode.BufferSize = static_cast<ULONG>(bytes.size());
    properties->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
    auto* loggerName = reinterpret_cast<wchar_t*>(bytes.data() + properties->LoggerNameOffset);
    ::wcscpy_s(loggerName, name.size() + 1, name.c_str());
    const ULONG status = ::ControlTraceW(static_cast<TRACEHANDLE>(ownedSession),
        loggerName, properties, EVENT_TRACE_CONTROL_STOP);
    if (status == ERROR_SUCCESS || status == ERROR_WMI_INSTANCE_NOT_FOUND)
    {
        m_sessionStopStatus.store(ERROR_SUCCESS);
        if (status == ERROR_SUCCESS)
        {
            retainLossCount(m_etwEventsLost, properties->EventsLost);
            retainLossCount(m_etwBuffersLost, properties->RealTimeBuffersLost);
        }
        return true;
    }
    // Keep ownership after a failed stop. The consumer's final cleanup,
    // destructor, or next start can retry without touching another session.
    std::uint64_t empty = 0;
    m_sessionHandle.compare_exchange_strong(empty, ownedSession);
    m_sessionStopStatus.store(status);
    return false;
}

void DirectKernelCallMonitorWidget::stopCaptureInternal(bool waitForThread)
{
    m_captureStopFlag.store(true);

    const std::uint64_t ownedTraceHandle = m_traceHandle.exchange(0);
    if (ownedTraceHandle != 0)
    {
        ::CloseTrace(static_cast<TRACEHANDLE>(ownedTraceHandle));
    }

    stopOwnedSession();

    if (m_captureThread == nullptr || !m_captureThread->joinable())
    {
        m_captureThread.reset();
        m_captureRunning.store(false);
        m_capturePaused.store(false);
        if (m_uiUpdateTimer != nullptr)
        {
            m_uiUpdateTimer->stop();
        }
        updateActionState();
        updateStatusLabel();
        return;
    }

    if (waitForThread)
    {
        m_captureThread->join();
        m_captureThread.reset();
        stopOwnedSession();
        m_captureRunning.store(false);
        m_capturePaused.store(false);
        if (m_uiUpdateTimer != nullptr)
        {
            m_uiUpdateTimer->stop();
        }
        updateActionState();
        updateStatusLabel();
        return;
    }

    if (m_statusLabel != nullptr)
    {
        m_statusLabel->setText(QStringLiteral("● 停止中..."));
        ks::ui::ApplyStatusRole(m_statusLabel, ks::ui::StatusRole::Warning);
    }
    // 停止按钮不能转移 m_captureThread 的所有权。该线程持有 ETW 的
    // 原始 Context，析构路径需要保留 join 句柄，才能在释放 QWidget 前
    // 等待 ProcessTrace 及其回调完全结束。
    updateActionState();
    updateStatusLabel();
}

void DirectKernelCallMonitorWidget::setCapturePaused(bool paused)
{
    if (!m_captureRunning.load())
    {
        return;
    }
    m_capturePaused.store(paused);
    ++m_captureIntervalGeneration;
    updateActionState();
    updateStatusLabel();
}

void DirectKernelCallMonitorWidget::updateActionState()
{
    const bool running = m_captureRunning.load();
    const bool paused = m_capturePaused.load();
    const bool hasRows = m_eventTable != nullptr && m_eventTable->rowCount() > 0;

    if (m_targetProcessSelector != nullptr)
    {
        m_targetProcessSelector->setEnabled(!running);
    }
    if (m_globalCaptureCheck != nullptr)
    {
        m_globalCaptureCheck->setEnabled(!running);
    }
    if (m_resolveAddressCheck != nullptr)
    {
        m_resolveAddressCheck->setEnabled(!running);
    }
    if (m_bufferSizeSpin != nullptr)
    {
        m_bufferSizeSpin->setEnabled(!running);
    }
    if (m_reloadMapButton != nullptr)
    {
        m_reloadMapButton->setEnabled(!running);
    }
    if (m_startButton != nullptr)
    {
        m_startButton->setEnabled(!running || paused);
        m_startButton->setIcon(QIcon(paused
            ? QStringLiteral(":/Icon/process_resume.svg")
            : QStringLiteral(":/Icon/process_start.svg")));
        m_startButton->setToolTip(paused
            ? QStringLiteral("继续直接内核调用监控")
            : QStringLiteral("开始直接内核调用监控"));
    }
    if (m_stopButton != nullptr)
    {
        m_stopButton->setEnabled(running);
    }
    if (m_pauseButton != nullptr)
    {
        m_pauseButton->setEnabled(running);
        m_pauseButton->setIcon(QIcon(paused
            ? QStringLiteral(":/Icon/process_resume.svg")
            : QStringLiteral(":/Icon/process_pause.svg")));
        m_pauseButton->setToolTip(paused
            ? QStringLiteral("继续事件入表")
            : QStringLiteral("暂停事件入表"));
    }
    if (m_clearButton != nullptr)
    {
        m_clearButton->setEnabled(!running && hasRows);
    }
    if (m_exportButton != nullptr)
    {
        updateExportAction();
    }
}

void DirectKernelCallMonitorWidget::updateStatusLabel()
{
    if (m_statusLabel == nullptr)
    {
        return;
    }
    const int eventCount = m_eventTable != nullptr ? m_eventTable->rowCount() : 0;
    QString targetText;
    if (m_captureAllProcesses.load())
    {
        targetText = QStringLiteral("全局");
    }
    else
    {
        std::lock_guard<std::mutex> lock(m_captureConfigMutex);
        targetText = QStringLiteral("PID=%1").arg(static_cast<qulonglong>(m_capturePidSet.size()));
    }

    if (m_captureRunning.load())
    {
        if (m_capturePaused.load())
        {
            m_statusLabel->setText(QStringLiteral("● 已暂停  %1 | 事件=%2").arg(targetText).arg(eventCount));
            ks::ui::ApplyStatusRole(m_statusLabel, ks::ui::StatusRole::Warning);
        }
        else
        {
            m_statusLabel->setText(QStringLiteral("● 监听中  %1 | 事件=%2").arg(targetText).arg(eventCount));
            ks::ui::ApplyStatusRole(m_statusLabel, ks::ui::StatusRole::Info);
        }
    }
    else if (m_startTraceStatus.load() != ERROR_SUCCESS)
    {
        m_statusLabel->setText(QStringLiteral("● StartTrace失败:%1").arg(m_startTraceStatus.load()));
        ks::ui::ApplyStatusRole(m_statusLabel, ks::ui::StatusRole::Error);
    }
    else if (m_openTraceStatus.load() != ERROR_SUCCESS)
    {
        m_statusLabel->setText(QStringLiteral("● OpenTrace失败:%1").arg(m_openTraceStatus.load()));
        ks::ui::ApplyStatusRole(m_statusLabel, ks::ui::StatusRole::Error);
    }
    else if (m_processTraceStatus.load() != ERROR_SUCCESS)
    {
        m_statusLabel->setText(QStringLiteral("● ProcessTrace结束:%1").arg(m_processTraceStatus.load()));
        ks::ui::ApplyStatusRole(m_statusLabel, ks::ui::StatusRole::Warning);
    }
    else
    {
        m_statusLabel->setText(QStringLiteral("● 空闲  事件=%1").arg(eventCount));
        ks::ui::ApplyStatusRole(m_statusLabel, ks::ui::StatusRole::Idle);
    }
    std::size_t queueDropped = 0;
    {
        std::lock_guard<std::mutex> lock(m_pendingMutex);
        queueDropped = m_pendingDroppedRows;
    }
    m_statusLabel->setText(m_statusLabel->text() + QStringLiteral(
        " | 栈匹配=%1 / 缺失=%2 / 冲突=%3 / 容量淘汰=%4 | ETW 丢失=%5 / 缓冲丢失=%6 / 队列丢弃=%7")
        .arg(m_stackMatched.load()).arg(m_stackMissing.load()).arg(m_stackConflicts.load())
        .arg(m_stackCapacityEvicted.load()).arg(m_etwEventsLost.load()).arg(m_etwBuffersLost.load())
        .arg(static_cast<qulonglong>(queueDropped)));
    if (m_stackEnableStatus.load() != ERROR_SUCCESS)
    {
        m_statusLabel->setText(m_statusLabel->text() + QStringLiteral(" | 调用栈启用失败：%1").arg(m_stackEnableStatus.load()));
        ks::ui::ApplyStatusRole(m_statusLabel, ks::ui::StatusRole::Error);
    }
    if (m_sessionStopStatus.load() != ERROR_SUCCESS)
    {
        m_statusLabel->setText(m_statusLabel->text() + QStringLiteral(" | ETW 会话停止失败：%1").arg(m_sessionStopStatus.load()));
        ks::ui::ApplyStatusRole(m_statusLabel, ks::ui::StatusRole::Error);
    }
}

void WINAPI DirectKernelCallMonitorWidget::eventRecordCallback(struct _EVENT_RECORD* eventRecordPtr)
{
    if (eventRecordPtr == nullptr)
    {
        return;
    }
    EVENT_RECORD* eventRecord = reinterpret_cast<EVENT_RECORD*>(eventRecordPtr);
    if (eventRecord->UserContext == nullptr)
    {
        return;
    }
    auto* widget = reinterpret_cast<DirectKernelCallMonitorWidget*>(eventRecord->UserContext);
    widget->enqueueEventFromRecord(eventRecordPtr);
}

ULONG WINAPI DirectKernelCallMonitorWidget::bufferCallback(struct _EVENT_TRACE_LOGFILEW* traceLogFile)
{
    if (traceLogFile == nullptr || traceLogFile->Context == nullptr)
    {
        return TRUE;
    }
    auto* widget = static_cast<DirectKernelCallMonitorWidget*>(traceLogFile->Context);
    widget->synchronizeCaptureInterval();
    widget->publishCorrelatedRows(widget->m_stackCorrelator.Expire(correlationNowMs()));
    const auto now = std::chrono::steady_clock::now();
    const auto session = widget->m_sessionHandle.load();
    if (session != 0 && now - widget->m_lastTraceStatsQuery >= std::chrono::seconds(1))
    {
        widget->m_lastTraceStatsQuery = now;
        std::vector<unsigned char> bytes(sizeof(EVENT_TRACE_PROPERTIES) + 2048 * sizeof(wchar_t), 0);
        auto* properties = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(bytes.data());
        properties->Wnode.BufferSize = static_cast<ULONG>(bytes.size());
        properties->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        if (::ControlTraceW(static_cast<TRACEHANDLE>(session), nullptr, properties, EVENT_TRACE_CONTROL_QUERY) == ERROR_SUCCESS)
        {
            retainLossCount(widget->m_etwEventsLost, properties->EventsLost);
            retainLossCount(widget->m_etwBuffersLost, properties->RealTimeBuffersLost);
        }
    }
    return TRUE;
}

void DirectKernelCallMonitorWidget::enqueueRow(CapturedEventRow row)
{
    std::lock_guard<std::mutex> lock(m_pendingMutex);
    if (m_pendingRows.size() >= kPendingRowCapacity)
    {
        m_pendingRows.pop_front();
        ++m_pendingDroppedRows;
    }
    m_pendingRows.push_back(std::move(row));
}

void DirectKernelCallMonitorWidget::synchronizeCaptureInterval()
{
    const auto generation = m_captureIntervalGeneration.load();
    if (generation != m_consumerIntervalGeneration)
    {
        m_stackCorrelator.Reset();
        m_consumerIntervalGeneration = generation;
    }
}

void DirectKernelCallMonitorWidget::enqueueEventFromRecord(const struct _EVENT_RECORD* eventRecordPtr)
{
    const EVENT_RECORD* eventRecord = reinterpret_cast<const EVENT_RECORD*>(eventRecordPtr);
    if (eventRecord == nullptr)
    {
        return;
    }
    synchronizeCaptureInterval();
    if (m_captureStopFlag.load() || m_capturePaused.load())
    {
        // A discarded event or stack must never survive into another capture interval.
        m_stackCorrelator.Reset();
        return;
    }
    const auto nowMs = correlationNowMs();
    publishCorrelatedRows(m_stackCorrelator.Expire(nowMs));
    const auto opcode = eventRecord->EventHeader.EventDescriptor.Opcode;
    const std::size_t pointerSize = (eventRecord->EventHeader.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER) ? 4 : 8;
    const ks::evidence::syscall::Key key{
        static_cast<std::uint64_t>(eventRecord->EventHeader.TimeStamp.QuadPart),
        static_cast<std::uint16_t>(::GetEventProcessorIndex(eventRecord)) };
    if (::IsEqualGUID(eventRecord->EventHeader.ProviderId, kStackWalkGuid) && opcode == 32)
    {
        std::uint64_t timestamp = 0;
        std::uint32_t pid = 0, tid = 0;
        std::vector<std::uint64_t> frames;
        if (ks::evidence::syscall::ParseStackPayload(
                static_cast<const std::uint8_t*>(eventRecord->UserData), eventRecord->UserDataLength,
                pointerSize, timestamp, pid, tid, frames))
        {
            if (!shouldCapturePid(pid)) { return; }
            // Payload identity belongs to the triggering event. The stack record's
            // header may instead name the worker collecting the deferred user stack.
            publishCorrelatedRows(m_stackCorrelator.AddStack(
                {timestamp, key.cpu}, pid, tid, std::move(frames), nowMs));
        }
        return;
    }
    ks::evidence::syscall::SyscallPayload payload;
    if (!::IsEqualGUID(eventRecord->EventHeader.ProviderId, kPerfInfoGuid)
        || !ks::evidence::syscall::ParseSyscallPayload(opcode, pointerSize,
            eventRecord->UserData, eventRecord->UserDataLength, payload))
    {
        return;
    }
    auto row = buildRowFromRecord(eventRecordPtr);
    if (row.pid != UINT32_MAX && !shouldCapturePid(row.pid)) { return; }
    if (opcode == 52)
    {
        // Exit carries an NTSTATUS, never a service number or a user return PC.
        if (row.pid != UINT32_MAX && shouldCapturePid(row.pid))
        {
            row.processText = processNameForPid(row.pid, &row.processCreationTime100ns);
            row.globalSearchText += QStringLiteral(" | %1 | %2").arg(row.processText, row.time100nsText);
            enqueueRow(std::move(row));
        }
        return;
    }
    const auto pid = row.pid;
    const auto tid = row.tid;
    publishCorrelatedRows(m_stackCorrelator.AddEvent(key, pid, tid, std::move(row), nowMs));
    // Modern providers may attach the stack directly instead of emitting StackWalk.
    // Only a complete, bounded extension with usable header identity is admitted.
    if (pid == UINT32_MAX || tid == UINT32_MAX || eventRecord->ExtendedData == nullptr)
    {
        return;
    }
    for (USHORT i = 0; i < eventRecord->ExtendedDataCount; ++i)
    {
        const auto& extended = eventRecord->ExtendedData[i];
        const std::size_t width = extended.ExtType == EVENT_HEADER_EXT_TYPE_STACK_TRACE64 ? 8
            : extended.ExtType == EVENT_HEADER_EXT_TYPE_STACK_TRACE32 ? 4 : 0;
        if (width == 0 || extended.DataPtr == 0 || extended.DataSize <= 8
            || (extended.DataSize - 8) % width != 0 || (extended.DataSize - 8) / width > 192)
        {
            continue;
        }
        std::vector<std::uint64_t> frames;
        const auto* data = reinterpret_cast<const unsigned char*>(extended.DataPtr);
        for (std::size_t offset = 8; offset < extended.DataSize; offset += width)
        {
            std::uint64_t address = 0;
            std::memcpy(&address, data + offset, width);
            frames.push_back(address);
        }
        publishCorrelatedRows(m_stackCorrelator.AddStack(key, pid, tid, std::move(frames), nowMs));
    }
}

DirectKernelCallMonitorWidget::CapturedEventRow DirectKernelCallMonitorWidget::buildRowFromRecord(
    const struct _EVENT_RECORD* eventRecordPtr)
{
    const EVENT_RECORD* eventRecord = reinterpret_cast<const EVENT_RECORD*>(eventRecordPtr);
    CapturedEventRow row;
    const auto rawQpc = static_cast<std::uint64_t>(eventRecord->EventHeader.TimeStamp.QuadPart);
    const long double delta = (static_cast<long double>(rawQpc) - m_qpcOrigin) * 10000000.0L / m_qpcFrequency;
    row.eventTime100ns = static_cast<std::uint64_t>((std::max)(0.0L, static_cast<long double>(m_filetimeOrigin) + delta));
    row.time100nsText = QString::number(static_cast<qulonglong>(row.eventTime100ns));
    row.pid = eventRecord->EventHeader.ProcessId;
    row.tid = eventRecord->EventHeader.ThreadId;
    row.pidTidText = QStringLiteral("%1 / %2").arg(row.pid).arg(row.tid);
    row.pointerSize = (eventRecord->EventHeader.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER) ? 4 : 8;
    row.syscallNumberText = QStringLiteral("<未知>");
    row.serviceName = QStringLiteral("<未解析>");
    row.callAddressText = QStringLiteral("<未知>");
    row.verdictText = QStringLiteral("证据不足：未取得用户调用栈");
    if (eventRecord->EventHeader.EventDescriptor.Opcode == 51)
    {
        row.eventName = QStringLiteral("SysCallEnter");
        std::memcpy(&row.kernelServiceAddress, eventRecord->UserData, row.pointerSize);
        row.detailDocument = {};
        row.detailDocument.field(QStringLiteral("内核服务地址"), QStringLiteral("%1").arg(QStringLiteral("%1").arg(formatAddress(row.kernelServiceAddress))));
        row.detailDocument.field(QStringLiteral("原始 QPC"), QStringLiteral("%1").arg(QStringLiteral("%1").arg(static_cast<qulonglong>(rawQpc))));
    }
    else
    {
        row.eventName = QStringLiteral("SysCallExit");
        std::uint32_t status = 0;
        std::memcpy(&status, eventRecord->UserData, sizeof(status));
        row.verdictText = QStringLiteral("系统调用退出（不含调用号）");
        row.detailText = QStringLiteral("NTSTATUS=0x%1").arg(status, 8, 16, QChar(u'0'));
        row.detailDocument.field(QStringLiteral("NTSTATUS"), QStringLiteral("0x%1").arg(status, 8, 16, QChar(u'0')));
        row.globalSearchText = QStringLiteral("%1 | %2 | %3").arg(row.pidTidText, row.eventName, row.detailText);
    }
    return row;
}

void DirectKernelCallMonitorWidget::publishCorrelatedRows(
    std::vector<ks::evidence::syscall::Correlator<CapturedEventRow>::Output> outputs)
{
    for (auto& output : outputs)
    {
        switch (output.state)
        {
        case ks::evidence::syscall::CorrelationState::Matched: ++m_stackMatched; break;
        case ks::evidence::syscall::CorrelationState::MissingStack: ++m_stackMissing; break;
        case ks::evidence::syscall::CorrelationState::Ambiguous: ++m_stackConflicts; break;
        case ks::evidence::syscall::CorrelationState::CapacityEvicted: ++m_stackCapacityEvicted; break;
        }
        auto& row = output.row;
        row.pid = output.pid;
        row.tid = output.tid;
        // Rejected arrivals count as drops; do not flood the UI queue with them.
        // Global capture can show raw rows with unknown identity. PID-scoped
        // capture still requires a known header or exact stack payload identity.
        if (output.state == ks::evidence::syscall::CorrelationState::CapacityEvicted
            || !shouldCapturePid(row.pid) || m_capturePaused.load())
        {
            continue;
        }
        row.pidTidText = QStringLiteral("%1 / %2").arg(
            row.pid == UINT32_MAX ? QStringLiteral("<未知>") : QString::number(row.pid),
            row.tid == UINT32_MAX ? QStringLiteral("<未知>") : QString::number(row.tid));
        row.processText = row.pid == UINT32_MAX ? QStringLiteral("<未知>")
            : processNameForPid(row.pid, &row.processCreationTime100ns);
        if (row.pid == UINT32_MAX)
        {
            row.verdictText = QStringLiteral("证据不足：进程身份不可验证");
        }
        else if (row.processCreationTime100ns > row.eventTime100ns)
        {
            row.processText = QStringLiteral("PID %1").arg(row.pid);
            row.processCreationTime100ns = 0;
            row.verdictText = QStringLiteral("证据不足：进程身份不匹配");
        }
        else if (output.state == ks::evidence::syscall::CorrelationState::Matched)
        {
            analyzeUserStack(row, output.frames);
        }
        else if (output.state == ks::evidence::syscall::CorrelationState::Ambiguous)
        {
            row.verdictText = QStringLiteral("证据不足：调用栈关联冲突");
        }
        row.detailText = QStringLiteral("%1 | %2 | %3").arg(row.verdictText, row.callAddressText, row.serviceName);
        row.detailDocument.section(QStringLiteral("事件"));
        row.detailDocument.field(QStringLiteral("时间（100 ns）"), row.time100nsText);
        row.detailDocument.field(QStringLiteral("进程"), row.processText);
        row.detailDocument.field(QStringLiteral("PID / TID"), row.pidTidText);
        row.detailDocument.field(QStringLiteral("事件"), row.eventName);
        row.detailDocument.field(QStringLiteral("判定"), row.verdictText);
        row.detailDocument.field(QStringLiteral("调用地址"), row.callAddressText);
        row.detailDocument.field(QStringLiteral("服务名称"), row.serviceName);
        row.detailDocument.field(QStringLiteral("调用号"), row.syscallNumberText);
        row.detailDocument.field(QStringLiteral("调用栈启用状态"), QString::number(m_stackEnableStatus.load()));
        row.globalSearchText = QStringLiteral("%1 | %2 | %3 | %4 | %5")
            .arg(row.time100nsText, row.processText, row.pidTidText, row.eventName, row.detailDocument.toPlainText(false));
        enqueueRow(std::move(row));
    }
}

void DirectKernelCallMonitorWidget::analyzeUserStack(CapturedEventRow& row, const std::vector<std::uint64_t>& frames)
{
    using namespace ks::evidence::syscall;
    std::vector<std::uint64_t> userFrames;
    row.detailDocument.section(QStringLiteral("ETW 调用栈"));
    std::size_t frameIndex = 0;
    for (const auto address : frames)
    {
        row.detailDocument.field(QStringLiteral("Frame"), QStringLiteral("%1: %2")
            .arg(frameIndex++).arg(formatAddress(address)));
        if (IsUserAddress(address, row.pointerSize))
        {
            userFrames.push_back(address);
        }
    }
    if (userFrames.empty())
    {
        return;
    }
    row.callAddress = userFrames.front();
    row.callAddressText = formatAddress(row.callAddress);
    if (!m_resolveCallAddress.load())
    {
        row.verdictText = QStringLiteral("证据不足：调用地址解析已关闭");
        return;
    }
    if (row.pointerSize != 8)
    {
        row.verdictText = QStringLiteral("证据不足：当前桩检测仅支持原生 x64");
        return;
    }
    if (row.processCreationTime100ns == 0)
    {
        row.verdictText = QStringLiteral("证据不足：进程身份不可验证");
        return;
    }
    // Inspection is a bounded post-event sample, not proof that these bytes ran.
    // Cache for 250ms with process-instance identity to keep hot syscall streams
    // from repeatedly opening handles and reading the same callsite.
    const auto sampledAt = std::chrono::steady_clock::now();
    HANDLE process = nullptr;
    std::shared_ptr<void> processOwner;
    bool triedOpen = false;
    bool unsupportedArchitecture = false;
    auto openVerified = [&]() {
        if (triedOpen) { return process != nullptr; }
        triedOpen = true;
        process = ::OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | SYNCHRONIZE, FALSE, row.pid);
        FILETIME created{}, exited{}, kernel{}, user{};
        if (process != nullptr && ::GetProcessTimes(process, &created, &exited, &kernel, &user))
        {
            const auto creation = (static_cast<std::uint64_t>(created.dwHighDateTime) << 32) | created.dwLowDateTime;
            if (creation == row.processCreationTime100ns && creation <= row.eventTime100ns)
            {
                BOOL wow64 = FALSE;
                if (::IsWow64Process(process, &wow64) && !wow64)
                {
                    processOwner = std::shared_ptr<void>(process, [](void* handle) { ::CloseHandle(handle); });
                    return true;
                }
                unsupportedArchitecture = true;
            }
        }
        if (process != nullptr) { ::CloseHandle(process); process = nullptr; }
        return false;
    };
    auto readWindow = [&](std::uint64_t pc, std::vector<unsigned char>& bytes, std::size_t& pcOffset) {
        MEMORY_BASIC_INFORMATION info{};
        if (!IsUserAddress(pc) || !::VirtualQueryEx(process, reinterpret_cast<LPCVOID>(pc), &info, sizeof(info))
            || info.State != MEM_COMMIT || (info.Protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0)
        {
            return false;
        }
        const auto regionStart = reinterpret_cast<std::uint64_t>(info.BaseAddress);
        const auto regionEnd = regionStart + info.RegionSize;
        const auto start = (std::max)(regionStart, pc > 192 ? pc - 192 : 0);
        const auto end = (std::min)(regionEnd, pc + 192);
        if (end <= start) { return false; }
        bytes.resize(static_cast<std::size_t>(end - start));
        SIZE_T read = 0;
        if (!::ReadProcessMemory(process, reinterpret_cast<LPCVOID>(start), bytes.data(), bytes.size(), &read)
            || read != bytes.size())
        {
            bytes.clear();
            return false;
        }
        pcOffset = static_cast<std::size_t>(pc - start);
        return true;
    };
    std::vector<FrameEvidence> evidence;
    bool unreadable = false;
    for (std::size_t i = 0; i < (std::min)(std::size_t(2), userFrames.size()); ++i)
    {
        const auto pc = userFrames[i];
        const auto key = std::make_pair(row.pid, pc);
        auto cached = m_frameInspectionCache.find(key);
        FrameInspection inspection;
        if (cached != m_frameInspectionCache.end() && cached->second.creationTime100ns == row.processCreationTime100ns
            && ((!cached->second.readable && !cached->second.processOwner)
                || (cached->second.processOwner && ::WaitForSingleObject(cached->second.processOwner.get(), 0) == WAIT_TIMEOUT))
            && sampledAt - cached->second.sampledAt < std::chrono::milliseconds(250))
        {
            inspection = cached->second;
        }
        else
        {
            inspection.creationTime100ns = row.processCreationTime100ns;
            inspection.sampledAt = sampledAt;
            inspection.evidence.address = pc;
            if (openVerified())
            {
                inspection.processOwner = processOwner;
                MEMORY_BASIC_INFORMATION info{};
                if (::VirtualQueryEx(process, reinterpret_cast<LPCVOID>(pc), &info, sizeof(info)) && info.State == MEM_COMMIT)
                {
                    const DWORD protection = info.Protect & 0xff;
                    inspection.evidence.executable = !(info.Protect & PAGE_GUARD) &&
                        (protection == PAGE_EXECUTE || protection == PAGE_EXECUTE_READ
                         || protection == PAGE_EXECUTE_READWRITE || protection == PAGE_EXECUTE_WRITECOPY);
                    inspection.evidence.nonImage = info.Type == MEM_PRIVATE || info.Type == MEM_MAPPED;
                    inspection.moduleText = moduleNameForAddress(row.pid, pc);
                    // Toolhelp is only a presentation hint. Native-module trust
                    // comes from a MEM_IMAGE mapping with the same actual file path
                    // as our system DLL, not target-controlled loader metadata.
                    if (info.Type == MEM_IMAGE)
                    {
                        std::vector<wchar_t> mappedPath(32768, L'\0');
                        if (::GetMappedFileNameW(process, reinterpret_cast<LPVOID>(pc), mappedPath.data(), 32768))
                        {
                            bool systemIdentitiesComplete = true;
                            const QString targetPath = QString::fromWCharArray(mappedPath.data());
                            const wchar_t* nativeNames[] = {L"ntdll.dll", L"win32u.dll"};
                            for (const auto* name : nativeNames)
                            {
                                const auto localModule = ::GetModuleHandleW(name);
                                std::vector<wchar_t> localMappedPath(32768, L'\0'), localDosPath(32768, L'\0');
                                wchar_t systemDirectory[MAX_PATH]{};
                                const bool localIdentityKnown = localModule != nullptr
                                    && ::GetMappedFileNameW(::GetCurrentProcess(), localModule, localMappedPath.data(), 32768)
                                    && ::GetModuleFileNameW(localModule, localDosPath.data(), 32768)
                                    && ::GetSystemDirectoryW(systemDirectory, MAX_PATH)
                                    && QDir::cleanPath(QString::fromWCharArray(localDosPath.data())).compare(
                                        QDir::cleanPath(QString::fromWCharArray(systemDirectory) + QChar(u'/')
                                            + QString::fromWCharArray(name)), Qt::CaseInsensitive) == 0;
                                systemIdentitiesComplete &= localIdentityKnown;
                                if (localIdentityKnown
                                    && targetPath.compare(QString::fromWCharArray(localMappedPath.data()), Qt::CaseInsensitive) == 0)
                                {
                                    inspection.evidence.nativeModule = true;
                                    inspection.moduleText = QString::fromWCharArray(name);
                                    break;
                                }
                            }
                            // Unknown system identities cannot establish that an
                            // image is non-native, even if Toolhelp supplied a name.
                            inspection.evidence.moduleIdentityKnown = inspection.evidence.nativeModule || systemIdentitiesComplete;
                        }
                    }

                    std::vector<unsigned char> bytes;
                    std::size_t offset = 0;
                    if (inspection.evidence.executable && readWindow(pc, bytes, offset))
                    {
                        inspection.readable = true;
                        inspection.evidence.code = InspectCode(bytes.data(), bytes.size(), offset);
                        // A tail-jumping wrapper does not remain on the stack.
                        // For a return immediately following call rel32, inspect
                        // that call's target for the full resolver-wrapper shape.
                        if (i == 1 && offset >= 5 && bytes[offset - 5] == 0xe8)
                        {
                            std::int32_t displacement = 0;
                            std::memcpy(&displacement, bytes.data() + offset - 4, sizeof(displacement));
                            const auto target = static_cast<std::uint64_t>(static_cast<std::int64_t>(pc) + displacement);
                            std::vector<unsigned char> targetBytes;
                            std::size_t targetOffset = 0;
                            MEMORY_BASIC_INFORMATION targetInfo{};
                            if (IsUserAddress(target) && ::VirtualQueryEx(process, reinterpret_cast<LPCVOID>(target), &targetInfo, sizeof(targetInfo))
                                && targetInfo.State == MEM_COMMIT && (targetInfo.Protect & PAGE_GUARD) == 0
                                && ((targetInfo.Protect & 0xff) == PAGE_EXECUTE_READ
                                    || (targetInfo.Protect & 0xff) == PAGE_EXECUTE_READWRITE
                                    || (targetInfo.Protect & 0xff) == PAGE_EXECUTE_WRITECOPY)
                                && readWindow(target, targetBytes, targetOffset))
                            {
                                if (CompatibleWrapperAtEntry(targetBytes.data() + targetOffset,
                                        targetBytes.size() - targetOffset))
                                {
                                    inspection.evidence.code.whispererCompatible = true;
                                }
                            }
                        }
                    }
                }
            }
            if (m_frameInspectionCache.size() >= 4096) { m_frameInspectionCache.clear(); }
            m_frameInspectionCache[key] = inspection;
        }
        unreadable |= !inspection.readable;
        evidence.push_back(inspection.evidence);
        row.detailDocument.section(QStringLiteral("用户帧"));
        row.detailDocument.field(QStringLiteral("Index"), QString::number(i));
        row.detailDocument.field(QStringLiteral("Address"), formatAddress(pc));
        row.detailDocument.field(QStringLiteral("Module"), inspection.moduleText.isEmpty()
            ? QStringLiteral("<未解析>") : inspection.moduleText);
    }
    if (unsupportedArchitecture)
    {
        row.verdictText = QStringLiteral("证据不足：当前桩检测仅支持原生 x64");
        return;
    }
    const auto assessment = Assess(evidence);
    switch (assessment.path)
    {
    case PathKind::Direct: row.verdictText = QStringLiteral("疑似直接 syscall（指令已核对）"); break;
    case PathKind::Indirect:
        row.verdictText = assessment.whispererCompatible
            ? QStringLiteral("疑似间接 syscall（兼容解析桩）")
            : QStringLiteral("系统 syscall 桩（动态代码来源）");
        break;
    case PathKind::NativeStub: row.verdictText = QStringLiteral("系统 syscall 桩（来源未证明安全）"); break;
    default: row.verdictText = unreadable ? QStringLiteral("证据不足：调用代码不可读") : QStringLiteral("证据不足：未匹配 syscall 桩"); break;
    }
    if (assessment.whispererCompatible)
    {
        row.verdictText += QStringLiteral(" / SysWhispers 兼容形态");
    }
    if (assessment.path != PathKind::Indirect && !evidence.empty() && evidence.front().code.hasSystemCallNumber)
    {
        row.hasSyscallNumber = true;
        row.syscallNumber = evidence.front().code.systemCallNumber;
        row.syscallNumberText = QStringLiteral("%1 / 0x%2").arg(row.syscallNumber).arg(row.syscallNumber, 4, 16, QChar(u'0'));
        row.serviceName = serviceNameForNumber(row.syscallNumber);
        row.detailDocument.note(QStringLiteral("显示的调用号来自桩内静态立即数；未采集执行时的 EAX。"));
    }
    row.detailDocument.note(QStringLiteral("判定基于事件关联和采集后的内存样本；动态代码也可能来自 JIT、运行时或安全软件。兼容形态不能确定工具、版本或恶意性。"));
}

QString DirectKernelCallMonitorWidget::serviceNameForNumber(std::uint32_t syscallNumber) const
{
    std::lock_guard<std::mutex> lock(m_syscallMapMutex);
    const auto found = m_syscallMap.find(syscallNumber);
    if (found == m_syscallMap.end())
    {
        return QStringLiteral("<未命中映射>");
    }
    return found->second.serviceName;
}

QString DirectKernelCallMonitorWidget::processNameForPid(
    const std::uint32_t pid,
    std::uint64_t* const creationTime100nsOut)
{
    // creationTime100nsOut：默认写 0，只有缓存或实时查询成功时才返回可验证 identity。
    if (creationTime100nsOut != nullptr)
    {
        *creationTime100nsOut = 0U;
    }
    if (pid == 0U)
    {
        return QStringLiteral("System");
    }

    // nowTime：使用单调时钟决定本 PID 是否需要重新验证。
    const std::chrono::steady_clock::time_point nowTime =
        std::chrono::steady_clock::now();

    // cachedEntry：锁外查询系统时保留上一份缓存，避免持有互斥量执行 Win32 调用。
    ProcessIdentityCacheEntry cachedEntry;

    // hasCachedEntry：标记 cachedEntry 是否来自有效缓存。
    bool hasCachedEntry = false;
    {
        std::lock_guard<std::mutex> lock(m_cacheMutex);
        const auto found = m_processNameCache.find(pid);
        if (found != m_processNameCache.end())
        {
            cachedEntry = found->second;
            hasCachedEntry = true;

            // cacheAge：一秒内复用已验证 identity，避免高频 ETW 事件重复打开句柄。
            const auto cacheAge = std::chrono::duration_cast<std::chrono::milliseconds>(
                nowTime - found->second.lastValidationTime);
            if (cacheAge.count() < kProcessIdentityValidationIntervalMs)
            {
                if (creationTime100nsOut != nullptr)
                {
                    *creationTime100nsOut = found->second.creationTime100ns;
                }
                return found->second.processText;
            }
        }
    }

    // observedCreationTime100ns：本轮重新验证得到的当前进程创建时间。
    std::uint64_t observedCreationTime100ns = 0U;

    // identityDetailText：接收底层查询诊断；高频捕获路径不直接向 UI 弹窗。
    std::string identityDetailText;

    // identityQueryOk：决定是否能安全更新 PID 对应的 identity。
    const bool identityQueryOk = ks::process::QueryProcessCreationTimeByPid(
        pid,
        &observedCreationTime100ns,
        &identityDetailText);

    // identityChanged：创建时间变化表示 PID 已复用，必须重新解析名称并清理模块缓存。
    const bool identityChanged = identityQueryOk &&
        (!hasCachedEntry || cachedEntry.creationTime100ns != observedCreationTime100ns);

    // processText：查询失败时沿用旧名称；首次失败则显示纯 PID。
    QString processText = hasCachedEntry
        ? cachedEntry.processText
        : QStringLiteral("PID %1").arg(pid);
    if (identityChanged)
    {
        // processHandle：仅在首次发现或 PID 复用时查询一次映像名称。
        const HANDLE processHandle = ::OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION,
            FALSE,
            static_cast<DWORD>(pid));
        if (processHandle != nullptr)
        {
            // pathBuffer/pathLength：接收目标进程完整映像路径。
            std::vector<wchar_t> pathBuffer(32768, L'\0');
            DWORD pathLength = static_cast<DWORD>(pathBuffer.size());
            if (::QueryFullProcessImageNameW(
                    processHandle,
                    0,
                    pathBuffer.data(),
                    &pathLength) != FALSE &&
                pathLength > 0U)
            {
                // imagePath/fileName：将完整路径转换为事件表中的短名称。
                const QString imagePath = QString::fromWCharArray(
                    pathBuffer.data(),
                    static_cast<int>(pathLength));
                const QString fileName = QFileInfo(imagePath).fileName();
                processText = fileName.isEmpty()
                    ? QStringLiteral("PID %1").arg(pid)
                    : QStringLiteral("%1 (%2)").arg(fileName).arg(pid);
            }
            ::CloseHandle(processHandle);
        }
    }

    // nextCacheEntry：查询失败时保留旧 identity，最多拒绝跳转而不会误开新进程。
    ProcessIdentityCacheEntry nextCacheEntry;
    nextCacheEntry.processText = processText;
    nextCacheEntry.creationTime100ns = identityQueryOk
        ? observedCreationTime100ns
        : (hasCachedEntry ? cachedEntry.creationTime100ns : 0U);
    nextCacheEntry.lastValidationTime = nowTime;
    {
        std::lock_guard<std::mutex> lock(m_cacheMutex);
        if (identityChanged)
        {
            m_moduleRangeCache.erase(pid);
            m_moduleRefreshTimes.erase(pid);
        }
        m_processNameCache[pid] = nextCacheEntry;
    }
    if (creationTime100nsOut != nullptr)
    {
        *creationTime100nsOut = nextCacheEntry.creationTime100ns;
    }
    return processText;
}

QString DirectKernelCallMonitorWidget::moduleNameForAddress(std::uint32_t pid, std::uint64_t addressValue)
{
    if (pid == 0 || addressValue == 0) { return QString(); }
    const auto now = std::chrono::steady_clock::now();
    bool refresh = true;
    {
        std::lock_guard<std::mutex> lock(m_cacheMutex);
        const auto stamp = m_moduleRefreshTimes.find(pid);
        const auto ranges = m_moduleRangeCache.find(pid);
        bool hit = false;
        if (ranges != m_moduleRangeCache.end())
        {
            for (const auto& range : ranges->second)
            {
                hit |= addressValue >= range.startAddress && addressValue < range.endAddress;
            }
        }
        if (stamp != m_moduleRefreshTimes.end())
        {
            refresh = now - stamp->second >= std::chrono::milliseconds(hit ? 1000 : 250);
        }
    }
    // Do not hold the cache lock while taking a potentially slow module snapshot.
    if (refresh) { refreshModuleRangesForPid(pid); }
    std::lock_guard<std::mutex> lock(m_cacheMutex);
    const auto found = m_moduleRangeCache.find(pid);
    if (found != m_moduleRangeCache.end())
    {
        for (const auto& range : found->second)
        {
            if (addressValue >= range.startAddress && addressValue < range.endAddress) { return range.moduleName; }
        }
    }
    return QString();
}

void DirectKernelCallMonitorWidget::refreshModuleRangesForPid(std::uint32_t pid)
{
    std::vector<ModuleRange> ranges;
    HANDLE snapshot = ::CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snapshot != INVALID_HANDLE_VALUE)
    {
        MODULEENTRY32W entry{};
        entry.dwSize = sizeof(entry);
        if (::Module32FirstW(snapshot, &entry))
        {
            do
            {
                ModuleRange range;
                range.startAddress = reinterpret_cast<std::uint64_t>(entry.modBaseAddr);
                range.endAddress = range.startAddress + entry.modBaseSize;
                range.moduleName = QString::fromWCharArray(entry.szModule);
                range.imagePath = QString::fromWCharArray(entry.szExePath);
                ranges.push_back(std::move(range));
            } while (::Module32NextW(snapshot, &entry));
        }
        ::CloseHandle(snapshot);
    }
    std::lock_guard<std::mutex> lock(m_cacheMutex);
    m_moduleRangeCache[pid] = std::move(ranges);
    m_moduleRefreshTimes[pid] = std::chrono::steady_clock::now();
}

std::set<std::uint32_t> DirectKernelCallMonitorWidget::parsePidSet(const QString& text) const
{
    std::set<std::uint32_t> pidSet;
    const QStringList tokenList = text.split(QRegularExpression(QStringLiteral("[,;\\s]+")), Qt::SkipEmptyParts);
    for (const QString& token : tokenList)
    {
        QString normalized = token.trimmed();
        bool ok = false;
        std::uint32_t pid = 0;
        if (normalized.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive))
        {
            pid = normalized.mid(2).toUInt(&ok, 16);
        }
        else
        {
            pid = normalized.toUInt(&ok, 10);
        }
        if (ok && pid != 0)
        {
            pidSet.insert(pid);
        }
    }
    return pidSet;
}

std::set<std::uint32_t> DirectKernelCallMonitorWidget::selectedTargetPidSet() const
{
    std::set<std::uint32_t> pidSet;
    if (m_targetProcessSelector == nullptr)
    {
        return pidSet;
    }
    // 1) 选中了候选行（输入框文字就是该行）：只采集这一个进程。
    const std::uint32_t candidatePid = m_targetProcessSelector->chosenCandidatePid();
    if (candidatePid != 0U)
    {
        pidSet.insert(candidatePid);
        return pidSet;
    }
    // 2) 手动输入：沿用原有规则，逗号/分号/空白分隔，0x 前缀按十六进制。
    pidSet = parsePidSet(m_targetProcessSelector->inputText());
    if (!pidSet.empty())
    {
        return pidSet;
    }
    // 3) 输入的是进程名：只有唯一同名进程时才采用，同名多个时留空让用户从候选里选。
    const std::uint32_t namedPid = m_targetProcessSelector->uniquePidForName();
    if (namedPid != 0U)
    {
        pidSet.insert(namedPid);
    }
    return pidSet;
}

bool DirectKernelCallMonitorWidget::shouldCapturePid(std::uint32_t pid) const
{
    if (m_captureAllProcesses.load())
    {
        return true;
    }
    std::lock_guard<std::mutex> lock(m_captureConfigMutex);
    return pid != UINT32_MAX && m_capturePidSet.find(pid) != m_capturePidSet.end();
}

void DirectKernelCallMonitorWidget::flushPendingRows()
{
    if (m_eventTable == nullptr)
    {
        return;
    }

    // QMenu::exec() 会运行嵌套事件循环；定时刷新必须在读取待处理队列前进入
    // 表格提交门，否则前端裁剪会让菜单捕获的行号指向另一条事件。
    const QPointer<DirectKernelCallMonitorWidget> guardThis(this);
    if (ks::ui::DeferTableUiCommitIfContextMenuOpen(
        this,
        QStringLiteral("direct-kernel-call-event-flush"),
        { m_eventTable },
        [guardThis]()
        {
            if (!guardThis.isNull())
            {
                guardThis->flushPendingRows();
            }
        }))
    {
        return;
    }

    std::vector<CapturedEventRow> rowList;
    {
        std::lock_guard<std::mutex> lock(m_pendingMutex);
        const std::size_t takeCount = std::min(kUiFlushRowLimit, m_pendingRows.size());
        rowList.reserve(takeCount);
        for (std::size_t index = 0; index < takeCount; ++index)
        {
            rowList.push_back(std::move(m_pendingRows.front()));
            m_pendingRows.pop_front();
        }
    }
    if (rowList.empty())
    {
        // Counters and setup failures must remain visible even with zero rows.
        updateStatusLabel();
        if (!m_captureRunning.load() && m_uiUpdateTimer != nullptr)
        {
            m_uiUpdateTimer->stop();
        }
        return;
    }

    const bool updatesEnabled = m_eventTable->updatesEnabled();
    m_eventTable->setUpdatesEnabled(false);
    QElapsedTimer budgetTimer;
    budgetTimer.start();
    std::size_t renderedCount = 0;
    for (const CapturedEventRow& rowValue : rowList)
    {
        appendEventRow(rowValue);
        ++renderedCount;
        if (budgetTimer.elapsed() >= kUiFlushBudgetMs)
        {
            break;
        }
    }
    const int maxRows = m_maxRowsSpin != nullptr ? m_maxRowsSpin->value() : 12000;
    const int removeCount = std::max(0, m_eventTable->rowCount() - maxRows);
    if (removeCount > 0 && m_eventTable->model() != nullptr)
    {
        m_eventTable->model()->removeRows(0, removeCount);
    }
    m_eventTable->setUpdatesEnabled(updatesEnabled);
    if (updatesEnabled && m_eventTable->viewport() != nullptr)
    {
        m_eventTable->viewport()->update();
    }

    if (renderedCount < rowList.size())
    {
        std::lock_guard<std::mutex> lock(m_pendingMutex);
        for (std::size_t index = rowList.size(); index > renderedCount; --index)
        {
            m_pendingRows.push_front(std::move(rowList[index - 1]));
        }
        while (m_pendingRows.size() > kPendingRowCapacity)
        {
            m_pendingRows.pop_back();
            ++m_pendingDroppedRows;
        }
    }

    applyFilter();
    updateActionState();
    updateStatusLabel();

    if (m_keepBottomCheck != nullptr && m_keepBottomCheck->isChecked())
    {
        m_eventTable->scrollToBottom();
    }
}

void DirectKernelCallMonitorWidget::appendEventRow(const CapturedEventRow& rowValue)
{
    const int row = m_eventTable->rowCount();
    m_eventTable->insertRow(row);

    QTableWidgetItem* timeItem = createReadOnlyItem(rowValue.time100nsText);
    timeItem->setData(kRoleProcessSearchText, QStringLiteral("%1 | %2").arg(rowValue.pidTidText, rowValue.processText));
    timeItem->setData(kRoleServiceSearchText, QStringLiteral("%1 | %2").arg(rowValue.syscallNumberText, rowValue.serviceName));
    timeItem->setData(kRoleGlobalSearchText, rowValue.globalSearchText);
    timeItem->setData(kRoleDetailDocument, QVariant::fromValue(rowValue.detailDocument));
    timeItem->setData(
        kRoleProcessCreationTime100ns,
        QVariant::fromValue<qulonglong>(rowValue.processCreationTime100ns));
    // 保存两个地址数值和原始服务名：表格文字可能被界面翻译或格式化，
    // 右键跳转只读这些数值，避免再从显示文字里解析地址。
    timeItem->setData(
        kRoleCallAddress,
        QVariant::fromValue<qulonglong>(rowValue.callAddress));
    timeItem->setData(
        kRoleKernelServiceAddress,
        QVariant::fromValue<qulonglong>(rowValue.kernelServiceAddress));
    timeItem->setData(kRoleServiceName, rowValue.serviceName);

    m_eventTable->setItem(row, EventColumnTime100ns, timeItem);
    m_eventTable->setItem(row, EventColumnPidTid, createReadOnlyItem(rowValue.pidTidText));
    m_eventTable->setItem(row, EventColumnProcess, createReadOnlyItem(rowValue.processText));
    m_eventTable->setItem(row, EventColumnSyscallNumber, createReadOnlyItem(rowValue.syscallNumberText));
    m_eventTable->setItem(row, EventColumnServiceName, createReadOnlyItem(rowValue.serviceName));
    m_eventTable->setItem(row, EventColumnVerdict, createReadOnlyItem(rowValue.verdictText));
    m_eventTable->setItem(row, EventColumnCallAddress, createReadOnlyItem(rowValue.callAddressText));
    m_eventTable->setItem(row, EventColumnEventName, createReadOnlyItem(rowValue.eventName));
    m_eventTable->setItem(row, EventColumnDetail, createReadOnlyItem(rowValue.detailText));
    if (!m_eventFilterProjection) applyFilter();
    m_eventFilterProjection->trackRow(row);
}

void DirectKernelCallMonitorWidget::scheduleFilterApply()
{
    if (m_filterDebounceTimer != nullptr)
    {
        m_filterDebounceTimer->start();
    }
}

void DirectKernelCallMonitorWidget::applyFilter()
{
    if (!m_eventTable) return;
    // createdProjection：本次调用是否首次创建筛选对象，用于只登记一次进度行。
    const bool createdProjection = m_eventFilterProjection == nullptr;
    if (!m_eventFilterProjection)
        m_eventFilterProjection = new ks::monitor::EventFilterProjection(m_eventTable,
            [this](int row) {
                ks::monitor::EventFilterRow values;
                const auto* time = m_eventTable->item(row, EventColumnTime100ns);
                values.fields = {time ? time->data(kRoleProcessSearchText).toString() : QString(),
                    time ? time->data(kRoleServiceSearchText).toString() : QString(),
                    m_eventTable->item(row, EventColumnDetail) ? m_eventTable->item(row, EventColumnDetail)->text() : QString(),
                    time ? time->data(kRoleGlobalSearchText).toString() : QString()};
                for (int column = 0; column < EventColumnCount; ++column)
                    values.exportCells.push_back(m_eventTable->item(row, column) ? m_eventTable->item(row, column)->text() : QString());
                return values;
            },
            [this](int visible, int total, bool pending) {
                if (m_filterStatusLabel)
                {
                    m_filterStatusLabel->setText(QStringLiteral("筛选结果：%1 / %2").arg(visible).arg(total));
                    ks::ui::ApplyStatusRole(m_filterStatusLabel, pending ? ks::ui::StatusRole::Info
                        : visible > 0 ? ks::ui::StatusRole::Success : ks::ui::StatusRole::Idle);
                }
                updateActionState();
            });
    // 筛选进度行：只在刚创建筛选对象时登记一次，放在筛选栏之后、事件表之上。
    if (createdProjection && m_eventFilterProjection && m_filterPanel)
    {
        m_eventFilterProjection->setProgressStrip(ks::ui::InsertInlineProgressStripAfter(
            this, QStringLiteral("direct_kernel_call_filter_progress"), m_filterPanel));
    }
    ks::monitor::EventFilterSpec spec;
    spec.patterns = {m_processFilterEdit ? m_processFilterEdit->text() : QString(),
        m_serviceFilterEdit ? m_serviceFilterEdit->text() : QString(),
        m_detailFilterEdit ? m_detailFilterEdit->text() : QString(),m_globalFilterEdit ? m_globalFilterEdit->text() : QString()};
    spec.fieldIndexes = {0,1,2,3};
    spec.regex = m_regexCheck && m_regexCheck->isChecked();
    spec.invert = m_invertCheck && m_invertCheck->isChecked();
    spec.sensitivity = m_caseCheck && m_caseCheck->isChecked() ? Qt::CaseSensitive : Qt::CaseInsensitive;
    m_eventFilterProjection->setFilter(std::move(spec));
}

void DirectKernelCallMonitorWidget::clearFilter()
{
    const QSignalBlocker processBlocker(m_processFilterEdit);
    const QSignalBlocker serviceBlocker(m_serviceFilterEdit);
    const QSignalBlocker detailBlocker(m_detailFilterEdit);
    const QSignalBlocker globalBlocker(m_globalFilterEdit);
    const QSignalBlocker regexBlocker(m_regexCheck);
    const QSignalBlocker caseBlocker(m_caseCheck);
    const QSignalBlocker invertBlocker(m_invertCheck);

    if (m_processFilterEdit != nullptr)
    {
        m_processFilterEdit->clear();
    }
    if (m_serviceFilterEdit != nullptr)
    {
        m_serviceFilterEdit->clear();
    }
    if (m_detailFilterEdit != nullptr)
    {
        m_detailFilterEdit->clear();
    }
    if (m_globalFilterEdit != nullptr)
    {
        m_globalFilterEdit->clear();
    }
    if (m_regexCheck != nullptr)
    {
        m_regexCheck->setChecked(false);
    }
    if (m_caseCheck != nullptr)
    {
        m_caseCheck->setChecked(false);
    }
    if (m_invertCheck != nullptr)
    {
        m_invertCheck->setChecked(false);
    }
    applyFilter();
}

void DirectKernelCallMonitorWidget::updateExportAction()
{
    if (!m_exportButton) return;
    const bool preparing = m_tableExport && m_tableExport->isPreparing();
    const bool busy = m_tableExport && m_tableExport->isBusy();
    m_exportButton->setEnabled(preparing || (!busy && m_eventTable && m_eventTable->rowCount() > 0));
    auto& language = ks::i18n::LanguageManager::instance();
    m_exportButton->setText(preparing ? language.text(QStringLiteral("monitor.export.cancel_preparation"), QStringLiteral("取消导出准备"))
        : language.text(QStringLiteral("monitor.export.action"), QStringLiteral("导出")));
    m_exportButton->setToolTip(language.text(preparing ? QStringLiteral("monitor.export.preparing_hint") : busy ? QStringLiteral("monitor.export.in_progress") : QStringLiteral("monitor.export.ready_hint"),
        preparing ? QStringLiteral("正在准备完整导出；再次点击可取消准备。") : busy ? QStringLiteral("导出进行中") : QStringLiteral("导出当前结果范围")));
}

void DirectKernelCallMonitorWidget::exportVisibleRowsToTsv()
{
    const QPointer<DirectKernelCallMonitorWidget> guard(this);
    if (m_tableExport) m_tableExport->reconcile();
    if (!guard) return;
    if (m_tableExport && m_tableExport->isPreparing()) { m_tableExport->cancelPreparation(); return; }
    if (m_tableExport && m_tableExport->isBusy()) return;
    if (!m_eventTable || !m_eventTable->model()) return;
    if (m_eventTable->model()->rowCount() == 0) { QMessageBox::information(this, QStringLiteral("导出直接内核调用事件"), QStringLiteral("当前没有可导出的事件。")); return; }
    const QString path = QFileDialog::getSaveFileName(this, QStringLiteral("导出直接内核调用事件"), QStringLiteral("direct-kernel-call-events.tsv"), QStringLiteral("TSV 文件 (*.tsv);;所有文件 (*.*)"));
    if (!guard || path.trimmed().isEmpty() || (m_tableExport && m_tableExport->isBusy())) return;
    try {
    if (!m_tableExport)
    {
        m_tableExport = new ks::monitor::MonitorCanonicalExport(this);
        m_tableExport->setStateChangedCallback([guard]() { if (guard) guard->updateExportAction(); });
        // 导出进度行放在筛选栏之后、事件表之上；准备阶段可停止，写入阶段只显示进度。
        if (m_filterPanel)
        {
            m_tableExport->setProgressStrip(ks::ui::InsertInlineProgressStripAfter(
                this, QStringLiteral("direct_kernel_call_export_progress"), m_filterPanel));
        }
    }
    applyFilter();
    if (!guard) return;
    ks::monitor::MonitorCachedTableExportSnapshot values;
    values.rows = m_eventFilterProjection->retainedRowsInDisplayOrder();
    values.businessFilter = m_eventFilterProjection->currentCompiledFilter();
    values.archiveRevision = m_eventFilterProjection->retainedRowsRevision();
    values.search = ks::ui::CaptureTableSearchResultFilterSpec(m_eventTable);
    values.language = ks::i18n::LanguageManager::instance().sourceTextSnapshot();
    values.wmi = false;
    for (int column = 0; column < m_eventTable->columnCount(); ++column) {
        const auto header = m_eventTable->horizontalHeaderItem(column);
        values.headers.push_back(header ? values.language.displayText(header->text()) : QString());
    }
    const auto snapshot = ks::monitor::MakeCanonicalExportSnapshot(std::move(values));
    if (!guard) return;
    const bool started = m_tableExport->start(snapshot, QStringLiteral("monitor/retained-table/DirectKernelCallMonitorWidget"), path, QString(),
        [guard](const ks::monitor::CanonicalExportOutcome& result) {
            if (!guard) return;
            if (result.kind == ks::monitor::CanonicalExportOutcomeKind::Canceled) return;
            auto& language = ks::i18n::LanguageManager::instance();
            const QString title = language.text(QStringLiteral("monitor.export.action"), QStringLiteral("导出"));
            if (result.kind == ks::monitor::CanonicalExportOutcomeKind::Empty) {
                QMessageBox::information(guard, title, QStringLiteral("当前没有可导出的事件。")); return;
            }
            if (result.kind != ks::monitor::CanonicalExportOutcomeKind::FileFinished) {
                QMessageBox::warning(guard, title, language.text(QStringLiteral("monitor.export.not_accepted"),
                    QStringLiteral("未开始写入文件，请重试导出。"))); return;
            }
            const auto& receipt = result.receipt;
            if (receipt.phase == ks::ui::CompleteExportPhase::OutcomeUnavailable) {
                QMessageBox::warning(guard, language.text(QStringLiteral("monitor.export.result_unconfirmed_title"), QStringLiteral("导出结果待确认")),
                    language.text(QStringLiteral("monitor.export.result_unconfirmed"), QStringLiteral("导出结果尚未确认，请核对目标文件：%1")).arg(receipt.outputPath)); return;
            }
            if (!receipt.succeeded()) QMessageBox::warning(guard, title,
                language.text(QStringLiteral("monitor.export.write_failed"), QStringLiteral("导出失败：%1")).arg(receipt.nativeError));

        }, ks::monitor::CanonicalExportFormat::FlatTsv, false);
    if (!guard) return;
    if (!started) QMessageBox::information(this, ks::i18n::LanguageManager::instance().text(QStringLiteral("monitor.export.action"), QStringLiteral("导出")),
        ks::i18n::LanguageManager::instance().text(QStringLiteral("monitor.export.not_accepted"), QStringLiteral("未开始写入文件，请重试导出。")));
    } catch (...) {
        if (guard) QMessageBox::warning(guard, ks::i18n::sourceText(QStringLiteral("导出")),
            ks::i18n::LanguageManager::instance().text(QStringLiteral("monitor.export.not_accepted"), QStringLiteral("未开始写入文件，请重试导出。")));
    }
    if (guard) updateExportAction();
}

void DirectKernelCallMonitorWidget::showEventContextMenu(const QPoint& position)
{
    if (m_eventTable == nullptr)
    {
        return;
    }
    QTableWidgetItem* itemPointer = m_eventTable->itemAt(position);
    if (itemPointer == nullptr)
    {
        return;
    }

    const int row = itemPointer->row();
    QMenu menu(this);
    menu.setStyleSheet(KswordTheme::ContextMenuStyle());
    QAction* detailAction = menu.addAction(QStringLiteral("查看详情"));
    QAction* copyRowAction = menu.addAction(QStringLiteral("复制当前行"));
    // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
    ks::ui::SetTableContextActionRole(copyRowAction, ks::ui::TableContextActionRole::CopyRows);
    QAction* copyDetailAction = menu.addAction(QStringLiteral("复制详情"));
    const QTableWidgetItem* processIdItem = m_eventTable->item(row, EventColumnPidTid);
    std::uint32_t processId = 0;
    const bool hasProcessId = processIdItem != nullptr &&
        ks::online_scan::tryParsePidFromText(processIdItem->text().section(QChar(u'/'), 0, 0), &processId) &&
        processId != 0U;

    // processCreationTime100ns：从事件行角色读取捕获时的进程 identity。
    const QTableWidgetItem* const identityItem =
        m_eventTable->item(row, EventColumnTime100ns);
    const quint64 processCreationTime100ns = identityItem != nullptr
        ? identityItem->data(kRoleProcessCreationTime100ns).toULongLong()
        : 0U;

    // hasProcessIdentity：只有 PID 与创建时间都存在时才允许历史记录跳转。
    const bool hasProcessIdentity = hasProcessId && processCreationTime100ns != 0U;
    QAction* openProcessDetailAction = menu.addAction(QStringLiteral("转到进程详细信息"));
    openProcessDetailAction->setEnabled(hasProcessIdentity);
    if (hasProcessId && !hasProcessIdentity)
    {
        openProcessDetailAction->setToolTip(QStringLiteral(
            "无法验证该历史事件的进程创建时间；为避免 PID 复用后打开无关进程，已禁用跳转。"));
    }

    // ---- 调用地址与内核服务地址：弹菜单前从当前行冻结，点击时不再读表格 ----
    // frozenCallAddress：本行用户态调用地址；0 表示这条事件没有取得用户调用栈。
    const quint64 frozenCallAddress = identityItem != nullptr
        ? identityItem->data(kRoleCallAddress).toULongLong()
        : 0U;
    // frozenKernelServiceAddress：本行内核服务地址；退出事件不带这个值，为 0。
    const quint64 frozenKernelServiceAddress = identityItem != nullptr
        ? identityItem->data(kRoleKernelServiceAddress).toULongLong()
        : 0U;
    // frozenServiceName：本行原始服务名；以“<”开头的是“未解析”等占位文字，不拼进来源说明。
    QString frozenServiceName = identityItem != nullptr
        ? identityItem->data(kRoleServiceName).toString().trimmed()
        : QString();
    if (frozenServiceName.startsWith(QChar(u'<')))
    {
        frozenServiceName.clear();
    }

    // 在内存工作台查看调用地址：PID、创建时间和调用地址三者都可用时才启用；
    // 禁用原因写在悬停说明里，菜单需要打开 tooltip 显示。
    menu.setToolTipsVisible(true);
    QAction* openCallAddressAction = menu.addAction(QStringLiteral("在内存工作台查看调用地址"));
    // canOpenCallAddress：是否具备跳到内存工作台的全部条件。
    const bool canOpenCallAddress = hasProcessIdentity && frozenCallAddress != 0U;
    openCallAddressAction->setEnabled(canOpenCallAddress);
    if (frozenCallAddress == 0U)
    {
        openCallAddressAction->setToolTip(QStringLiteral("此行没有记录调用地址"));
    }
    else if (!hasProcessId)
    {
        openCallAddressAction->setToolTip(QStringLiteral("此行没有可用的 PID"));
    }
    else if (!hasProcessIdentity)
    {
        openCallAddressAction->setToolTip(QStringLiteral(
            "无法验证该历史事件的进程创建时间；为避免 PID 复用后打开无关进程，已禁用跳转。"));
    }
    else
    {
        openCallAddressAction->setToolTip(QStringLiteral("在内存页打开发起进程，定位到这个调用地址"));
    }

    // 内核服务地址：交给共享动作追加“反汇编此处”“在驱动页定位模块”。
    // 事件里没有记录内核服务所属模块，moduleText 留空，定位模块项会自动禁用并说明原因。
    ks::ui::KernelAddressJumpTarget kernelServiceTarget;
    kernelServiceTarget.address = frozenKernelServiceAddress;
    // descriptionParts：反汇编窗口来源说明的各段，按“类别 / 服务名 / 列名”拼接，空段不拼。
    QStringList descriptionParts;
    descriptionParts << ks::i18n::sourceText(QStringLiteral("直接内核调用"));
    if (!frozenServiceName.isEmpty())
    {
        descriptionParts << frozenServiceName;
    }
    descriptionParts << ks::i18n::sourceText(QStringLiteral("内核服务地址"));
    kernelServiceTarget.description = descriptionParts.join(QStringLiteral(" / "));
    // kernelServiceActions：共享动作的两项指针，点击后由共享实现自己完成跳转。
    const ks::ui::KernelAddressMenuActions kernelServiceActions =
        ks::ui::AppendKernelAddressActions(menu, this, kernelServiceTarget);

    menu.addSeparator();
    ks::online_scan::addVirusTotalSandboxMenu(
        &menu,
        this,
        [this, row]() -> ks::online_scan::SandboxUploadTarget {
            // 输入：直接内核调用事件表当前右键行。
            // 处理：从 PID/TID 列解析 PID，并查询该 PID 的进程镜像路径。
            // 返回：可上传文件路径；无法解析或进程路径不可读时返回 errorText。
            QTableWidgetItem* pidItem = m_eventTable != nullptr
                ? m_eventTable->item(row, EventColumnPidTid)
                : nullptr;
            std::uint32_t pidValue = 0;
            if (pidItem == nullptr || !ks::online_scan::tryParsePidFromText(
                    pidItem->text().section(QChar(u'/'), 0, 0), &pidValue))
            {
                return {
                    QString(),
                    QStringLiteral("直接内核调用事件"),
                    QStringLiteral("当前事件行未解析出有效 PID，无法上传发起进程文件。")
                };
            }

            const QString processPath = QString::fromStdString(ks::process::QueryProcessPathByPid(pidValue)).trimmed();
            if (processPath.isEmpty())
            {
                return {
                    QString(),
                    QStringLiteral("直接内核调用事件 PID=%1").arg(pidValue),
                    QStringLiteral("无法解析 PID=%1 的进程镜像路径。进程可能已退出，或当前权限不足。").arg(pidValue)
                };
            }

            return {
                processPath,
                QStringLiteral("直接内核调用事件 PID=%1").arg(pidValue),
                QString()
            };
        });
    QAction* selectedAction = menu.exec(m_eventTable->viewport()->mapToGlobal(position));
    if (selectedAction == nullptr)
    {
        return;
    }

    if (selectedAction == detailAction)
    {
        openEventDetailViewerForRow(row);
        return;
    }

    if (selectedAction == openProcessDetailAction)
    {
        ks::ui::OpenProcessDetailByIdentity(
            processId,
            processCreationTime100ns);
        return;
    }

    if (selectedAction == openCallAddressAction)
    {
        // 使用弹菜单前冻结的 PID、创建时间和调用地址；
        // 进程已退出或 PID 已被复用时由内存页拒绝跳转。
        ks::ui::RequestOpenProcessAddressInWorkbench(
            processId,
            processCreationTime100ns,
            frozenCallAddress);
        return;
    }

    // 共享内核地址动作已在 triggered 回调里完成跳转，这里不再处理。
    if (selectedAction == kernelServiceActions.disassembleAction
        || selectedAction == kernelServiceActions.locateModuleAction)
    {
        return;
    }

    ks::ui::FieldDocument detailText;
    QTableWidgetItem* timeItem = m_eventTable->item(row, EventColumnTime100ns);
    if (timeItem != nullptr)
    {
        detailText = timeItem->data(kRoleDetailDocument).value<ks::ui::FieldDocument>();
    }
    if (selectedAction == copyDetailAction)
    {
        QApplication::clipboard()->setText(detailText.toPlainText(true));
        return;
    }

    if (selectedAction == copyRowAction)
    {
        QStringList cellList;
        for (int column = 0; column < m_eventTable->columnCount(); ++column)
        {
            cellList << (m_eventTable->item(row, column) != nullptr ? m_eventTable->item(row, column)->text() : QString());
        }
        QApplication::clipboard()->setText(cellList.join(QChar(u'\t')));
    }
}

void DirectKernelCallMonitorWidget::openEventDetailViewerForRow(int rowIndex)
{
    if (m_eventTable == nullptr || rowIndex < 0 || rowIndex >= m_eventTable->rowCount())
    {
        return;
    }
    QTableWidgetItem* timeItem = m_eventTable->item(rowIndex, EventColumnTime100ns);
    if (timeItem == nullptr)
    {
        return;
    }
    const ks::ui::FieldDocument detailText = timeItem->data(kRoleDetailDocument).value<ks::ui::FieldDocument>();
    monitor_text_viewer::showReadOnlyDocumentWindow(
        this,
        QStringLiteral("直接内核调用详情"),
        detailText,
        QStringLiteral("monitor/direct-kernel-call/%1.txt").arg(rowIndex + 1));
}
