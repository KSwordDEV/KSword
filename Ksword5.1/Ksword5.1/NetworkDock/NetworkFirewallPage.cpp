#include "../Framework/BackgroundTaskRegistry.h"
#include "../UI/KeyboardItemActivation.h"
#include "NetworkDock.NavigationData.h"
#include "../UI/StructuredFieldView.h"
#include "../UI/TableContextMenu.h"
#include "../UI/FlatButtonTheme.h"
#include "NetworkFirewallPage.h"
#include "NetworkFirewallProgress.h"
#include "NetworkFirewallRuleEditor.h"
#include "../UI/InlineProgressStrip.h"
#include "../UI/InlineProgressStripHost.h"
#include "../UI/CodeEditorWidget.h"
#include "../UI/TableInteractionSupport.h"
#include "../UI/VisibleTableWidget.h"
#include "../UI/FlatTableModel.h"
#include "NetworkValueTableModel.h"
#include "../UI/TableRowFilterSupport.h"
#include "../UI/AsyncOperation.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/PageControlStyle.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/SecondaryPageLayout.h"
#include "../UI/DetailLayoutRegistry.h"
#include "../UI/ThemeItemForeground.h"
#include "../UI/MainWindowNavigation.h"
#include "../OnlineScan/SandboxUploadActions.h"

// ============================================================
// NetworkFirewallPage.cpp
// 作用：
// 1) 以 System Informer 的 fwmon/fwtab 思路为参照，展示 WFP 防火墙事件；
// 2) 动态解析 fwpuclnt.dll，支持历史枚举和实时订阅；
// 3) 只做 UI 展示和只读监控，不向 KswordARK 驱动发送 IOCTL。
// ============================================================

#include "../theme.h"
#include "../Framework/PrivilegeElevationPrompt.h"
#include "../Internationalization/LanguageManager.h"
#include "../ksword/process/process.h"

#include <QAbstractItemModel>
#include <QAbstractItemView>
#include <QAction>
#include <QCheckBox>
#include <QBrush>
#include <QClipboard>
#include <QComboBox>
#include <QDateTime>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QEvent>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QGroupBox>
#include <QGuiApplication>
#include <QHash>
#include <QHeaderView>
#include <QItemSelectionModel>
#include <QHBoxLayout>
#include <QIcon>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QMetaObject>
#include <QModelIndex>
#include <QPointer>
#include <QPushButton>
#include <QSet>
#include <QSplitter>
#include <QStringList>
#include <QTabWidget>
#include <QTableView>
#include <QSortFilterProxyModel>

#include <QThread>
#include <QTimer>
#include <QVBoxLayout>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <exception>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include <utility>
#include <tuple>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <comdef.h>
#include <fwpmu.h>
#include <fwpsu.h>
#include <netfw.h>
#include <Objbase.h>
#include <Rpc.h>
#include <Ws2tcpip.h>

#pragma comment(lib, "Ole32.lib")
#pragma comment(lib, "OleAut32.lib")
#pragma comment(lib, "Rpcrt4.lib")
#pragma comment(lib, "Ws2_32.lib")

namespace
{
    // FirewallTableColumn：
    // - 作用：定义防火墙事件表列索引；
    // - 处理逻辑：插入、过滤和高亮时统一引用；
    // - 返回行为：枚举本身无返回值。
    enum FirewallTableColumn : int
    {
        ColumnName = 0,
        ColumnAction,
        ColumnDirection,
        ColumnRule,
        ColumnDescription,
        ColumnLocalAddress,
        ColumnLocalPort,
        ColumnLocalHost,
        ColumnRemoteAddress,
        ColumnRemotePort,
        ColumnRemoteHost,
        ColumnProtocol,
        ColumnTimestamp,
        ColumnCount
    };

    constexpr int kMaximumDisplayedFirewallEvents = 5000;
    constexpr std::size_t kMaximumQueuedLiveEvents = 2000U;

    // FirewallFileJumpTarget：
    // - 作用：右键菜单弹出前冻结的“程序文件”跳转目标；
    // - 处理逻辑：resolveFirewallFileJumpTarget 填充，菜单点击时只读这里保存的值；
    // - 返回行为：纯结构体，无函数返回。
    struct FirewallFileJumpTarget
    {
        QString filePath;    // filePath：换算后的盘符路径或 UNC 路径；为空表示这一行没有可定位的文件。
        QString disabledTip; // disabledTip：filePath 为空时显示在菜单悬停说明里的原因（已翻译）。
    };

    // isLocalOrUncFilePath 作用：
    // - 输入 pathText：已经过 normalizeKernelImagePathForUpload 换算的路径；
    // - 处理：只认“盘符:\”开头的本机路径和“\\服务器\共享”开头的 UNC 路径；
    // - 返回：可交给文件页定位时为 true；System、相对路径、仍是 \Device\ 形式时为 false。
    // 调用方式：resolveFirewallFileJumpTarget 内部使用。
    bool isLocalOrUncFilePath(const QString& pathText)
    {
        // driveLetter：路径首字符转成 ASCII 后的字母，非 ASCII 字符得到 0。
        const char driveLetter = pathText.isEmpty() ? '\0' : pathText.at(0).toLatin1();
        // looksLikeDrivePath：形如 C:\... 的本机盘符路径。
        const bool looksLikeDrivePath = pathText.size() >= 3
            && ((driveLetter >= 'A' && driveLetter <= 'Z') || (driveLetter >= 'a' && driveLetter <= 'z'))
            && pathText.at(1) == QLatin1Char(':')
            && pathText.at(2) == QLatin1Char('\\');
        if (looksLikeDrivePath)
        {
            return true;
        }

        // looksLikeUncPath：形如 \\server\share\... 的网络路径；\\.\ 与 \\?\ 是设备前缀，不算文件路径。
        const bool looksLikeUncPath = pathText.size() > 2
            && pathText.startsWith(QStringLiteral("\\\\"))
            && !pathText.startsWith(QStringLiteral("\\\\.\\"))
            && !pathText.startsWith(QStringLiteral("\\\\?\\"));
        return looksLikeUncPath;
    }

    // resolveFirewallFileJumpTarget 作用：
    // - 输入 rawPathText：WFP 事件的程序路径（\device\harddiskvolumeN\... 形式），
    //   或防火墙规则的程序路径（可能含 %SystemRoot% 等环境变量）；
    // - 输入 emptyPathTip：原始路径为空时显示的原因（调用方已翻译），事件和规则的说法不同；
    // - 处理：复用 ks::online_scan::normalizeKernelImagePathForUpload 换算成盘符路径，
    //   再用 isLocalOrUncFilePath 确认结果可以交给文件页；换算失败时按原始形态给出原因；
    // - 返回：冻结的跳转目标；filePath 为空时 disabledTip 写明原因。
    // 调用方式：右键菜单弹出前调用一次，结果按值保存给点击处理。
    FirewallFileJumpTarget resolveFirewallFileJumpTarget(const QString& rawPathText, const QString& emptyPathTip)
    {
        // target：返回的冻结目标，默认没有路径。
        FirewallFileJumpTarget target;
        // trimmedRawPath：去掉首尾空白后的原始路径，用于判断失败原因。
        const QString trimmedRawPath = rawPathText.trimmed();
        if (trimmedRawPath.isEmpty())
        {
            target.disabledTip = emptyPathTip;
            return target;
        }

        // System 是内核本身发起的流量或规则，没有对应的程序文件。
        if (trimmedRawPath.compare(QStringLiteral("System"), Qt::CaseInsensitive) == 0)
        {
            target.disabledTip = ks::i18n::sourceText(QStringLiteral("这条记录属于系统内核（System），没有对应的程序文件"));
            return target;
        }

        // convertedPath：共享换算函数的结果；无法换算时它会原样返回清理后的文本。
        const QString convertedPath = ks::online_scan::normalizeKernelImagePathForUpload(trimmedRawPath).trimmed();
        if (isLocalOrUncFilePath(convertedPath))
        {
            target.filePath = convertedPath;
            return target;
        }

        // 换算失败：设备路径通常是磁盘已移除或挂载点没有盘符，其它形态直接说明无法识别。
        if (trimmedRawPath.startsWith(QStringLiteral("\\Device\\"), Qt::CaseInsensitive))
        {
            target.disabledTip = ks::i18n::sourceText(QStringLiteral("无法换算成盘符路径，磁盘可能已移除；可复制当前行查看原始路径"));
        }
        else
        {
            target.disabledTip = ks::i18n::sourceText(QStringLiteral("程序路径无法识别为本机文件；可复制当前行查看原始路径"));
        }
        return target;
    }

    // applyFirewallFileActionState 作用：
    // - 输入 locateAction / detailAction：菜单里的“在文件页定位”“查看文件属性”两项；
    // - 输入 target：弹菜单前冻结的跳转目标；
    // - 处理：有路径时启用并在悬停说明里写出换算后的路径；没有路径时禁用并写明原因；
    // - 返回：无。菜单需要 setToolTipsVisible(true) 才会显示这些说明。
    // 调用方式：事件表菜单和规则表菜单在 exec 之前各调用一次。
    void applyFirewallFileActionState(
        QAction* locateAction,
        QAction* detailAction,
        const FirewallFileJumpTarget& target)
    {
        if (locateAction == nullptr || detailAction == nullptr)
        {
            return;
        }

        // hasFilePath：冻结目标里是否有可交给文件页的路径。
        const bool hasFilePath = !target.filePath.isEmpty();
        locateAction->setEnabled(hasFilePath);
        detailAction->setEnabled(hasFilePath);
        if (!hasFilePath)
        {
            locateAction->setToolTip(target.disabledTip);
            detailAction->setToolTip(target.disabledTip);
            return;
        }

        // 不在弹菜单时检查文件是否存在：网络路径可能卡住右键；文件已删除时文件页只打开所在目录。
        locateAction->setToolTip(
            ks::i18n::sourceText(QStringLiteral("在文件页打开 %1 所在目录并选中它")).arg(target.filePath));
        detailAction->setToolTip(
            ks::i18n::sourceText(QStringLiteral("在 KSword 属性窗口中查看详细信息")));
    }

    void installFirewallTableCopyMenu(
        QTableView* tableWidget,
        const std::function<void(int)>& addBlockRuleHandler = {},
        const std::function<FirewallFileJumpTarget(int)>& fileTargetResolver = {})
    {
        // installFirewallTableCopyMenu 作用：
        // - 输入：WFP 事件表或规则表；
        // - 输入 addBlockRuleHandler：可选，点“预填阻断规则”时按行号预填规则草稿；
        // - 输入 fileTargetResolver：可选，按行号返回该行程序文件的冻结跳转目标；
        //   提供时菜单追加“在文件页定位”“查看文件属性”；
        // - 处理：右键点击时同步当前行，并复制该行所有可见列为 TSV；
        // - 返回：无。该菜单只复制审计/规则证据或跳转到其它页面，不修改防火墙状态。
        if (tableWidget == nullptr)
        {
            return;
        }

        tableWidget->setContextMenuPolicy(Qt::CustomContextMenu);
        QObject::connect(
            tableWidget,
            &QTableView::customContextMenuRequested,
            tableWidget,
            [tableWidget, addBlockRuleHandler, fileTargetResolver](const QPoint& localPosition)
            {
                const QModelIndex clickedIndex = tableWidget->indexAt(localPosition);
                if (clickedIndex.isValid())
                {
                    tableWidget->setCurrentIndex(clickedIndex);
                }

                QMenu contextMenu(tableWidget);
                contextMenu.setStyleSheet(KswordTheme::ContextMenuStyle());
                QAction* copyRowAction = contextMenu.addAction(
                    QIcon(QStringLiteral(":/Icon/process_copy_row.svg")),
                    QStringLiteral("复制当前行"));
                // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
                ks::ui::SetTableContextActionRole(copyRowAction, ks::ui::TableContextActionRole::CopyRows);
                copyRowAction->setEnabled(!ks::ui::IsTableRowExcludedByFilter(tableWidget, tableWidget->currentIndex().row()));
                QAction* addBlockRuleAction = nullptr;
                if (addBlockRuleHandler)
                {
                    addBlockRuleAction = contextMenu.addAction(
                        QIcon(QStringLiteral(":/Icon/process_terminate.svg")),
                        QStringLiteral("预填阻断规则"));
                    addBlockRuleAction->setEnabled(!ks::ui::IsTableRowExcludedByFilter(tableWidget, tableWidget->currentIndex().row()));
                }

                // ---- 程序文件跳转：弹菜单前从当前行冻结路径，点击时不再读表格 ----
                // locateFileAction / fileDetailAction：“在文件页定位”“查看文件属性”，未提供解析器时为空。
                QAction* locateFileAction = nullptr;
                QAction* fileDetailAction = nullptr;
                // fileTarget：当前行程序文件的冻结跳转目标，实时事件在菜单打开期间刷新也不影响它。
                FirewallFileJumpTarget fileTarget;
                if (fileTargetResolver)
                {
                    // targetRow：只认右键实际命中的行；点在空白处时不回退到之前选中的行，两项禁用。
                    const int targetRow = clickedIndex.isValid() ? clickedIndex.row() : -1;
                    const bool hasTargetRow = targetRow >= 0
                        && targetRow < tableWidget->model()->rowCount()
                        && !ks::ui::IsTableRowExcludedByFilter(tableWidget, targetRow);
                    if (hasTargetRow)
                    {
                        fileTarget = fileTargetResolver(targetRow);
                    }
                    else
                    {
                        fileTarget.disabledTip = ks::i18n::sourceText(QStringLiteral("请在一条记录上右键"));
                    }

                    // 禁用原因写在悬停说明里，菜单需要打开 tooltip 显示。
                    contextMenu.setToolTipsVisible(true);
                    contextMenu.addSeparator();
                    locateFileAction = contextMenu.addAction(
                        QIcon(QStringLiteral(":/Icon/process_open_folder.svg")),
                        QStringLiteral("在文件页定位"));
                    fileDetailAction = contextMenu.addAction(
                        QIcon(QStringLiteral(":/Icon/process_details.svg")),
                        QStringLiteral("查看文件属性"));
                    applyFirewallFileActionState(locateFileAction, fileDetailAction, fileTarget);
                }

                const QAction* selectedAction = contextMenu.exec(
                    tableWidget->viewport()->mapToGlobal(localPosition));
                // 两项跳转只使用弹菜单前冻结的路径；跳转由主窗口排队完成。
                if (selectedAction != nullptr && selectedAction == locateFileAction && !fileTarget.filePath.isEmpty())
                {
                    ks::ui::RequestLocateFileInFileDock(fileTarget.filePath);
                    return;
                }
                if (selectedAction != nullptr && selectedAction == fileDetailAction && !fileTarget.filePath.isEmpty())
                {
                    ks::ui::RequestOpenFileDetailByPath(fileTarget.filePath);
                    return;
                }
                if (selectedAction == addBlockRuleAction && addBlockRuleHandler
                    && !ks::ui::IsTableRowExcludedByFilter(tableWidget, tableWidget->currentIndex().row()))
                {
                    addBlockRuleHandler(tableWidget->currentIndex().row());
                    return;
                }
                if (selectedAction != copyRowAction)
                {
                    return;
                }

                QClipboard* clipboardObject = QGuiApplication::clipboard();
                const int rowIndex = tableWidget->currentIndex().row();
                if (clipboardObject == nullptr || rowIndex < 0 || rowIndex >= tableWidget->model()->rowCount()
                    || ks::ui::IsTableRowExcludedByFilter(tableWidget, rowIndex))
                {
                    return;
                }

                QStringList rowFields;
                rowFields.reserve(tableWidget->model()->columnCount());
                for (int columnIndex = 0; columnIndex < tableWidget->model()->columnCount(); ++columnIndex)
                {
                    rowFields.push_back(tableWidget->model()->index(rowIndex, columnIndex).data().toString());
                }
                clipboardObject->setText(rowFields.join(QLatin1Char('\t')));
            });
    }

    // FirewallRuleTableColumn：
    // - 作用：定义规则管理表列索引；
    // - 处理逻辑：插入、过滤和启停按钮状态同步时统一引用；
    // - 返回行为：枚举本身无返回值。
    enum FirewallRuleTableColumn : int
    {
        RuleColumnName = 0,
        RuleColumnEnabled,
        RuleColumnAction,
        RuleColumnDirection,
        RuleColumnProfiles,
        RuleColumnProtocol,
        RuleColumnLocalPorts,
        RuleColumnRemotePorts,
        RuleColumnApplication,
        RuleColumnService,
        RuleColumnGrouping,
        RuleColumnDescription,
        RuleColumnCount
    };

    // WfpApi：
    // - 作用：保存动态解析出的 fwpuclnt.dll 函数指针；
    // - 处理逻辑：NetworkFirewallPage::ensureWfpApiLoaded 填充；
    // - 返回行为：纯结构体，无函数返回。
    struct WfpApi
    {
        using FwpmEngineOpen0Fn = DWORD(WINAPI*)(
            const wchar_t*,
            UINT32,
            SEC_WINNT_AUTH_IDENTITY_W*,
            const FWPM_SESSION0*,
            HANDLE*);
        using FwpmEngineClose0Fn = DWORD(WINAPI*)(HANDLE);
        using FwpmEngineSetOption0Fn = DWORD(WINAPI*)(HANDLE, FWPM_ENGINE_OPTION, const FWP_VALUE0*);
        using FwpmFreeMemory0Fn = void(WINAPI*)(void**);
        using FwpmFilterGetById0Fn = DWORD(WINAPI*)(HANDLE, UINT64, FWPM_FILTER0**);
        using FwpmNetEventCreateEnumHandle0Fn = DWORD(WINAPI*)(HANDLE, const FWPM_NET_EVENT_ENUM_TEMPLATE0*, HANDLE*);
        using FwpmNetEventDestroyEnumHandle0Fn = DWORD(WINAPI*)(HANDLE, HANDLE);
        using WfpNetEventCallbackFn = void(CALLBACK*)(void*, const void*);
        using FwpmNetEventEnumGenericFn = DWORD(WINAPI*)(HANDLE, HANDLE, UINT32, void***, UINT32*);
        using FwpmNetEventSubscribeGenericFn = DWORD(WINAPI*)(
            HANDLE,
            const FWPM_NET_EVENT_SUBSCRIPTION0*,
            WfpNetEventCallbackFn,
            void*,
            HANDLE*);
        using FwpmNetEventUnsubscribe0Fn = DWORD(WINAPI*)(HANDLE, HANDLE);

        FwpmEngineOpen0Fn engineOpen = nullptr;
        FwpmEngineClose0Fn engineClose = nullptr;
        FwpmEngineSetOption0Fn engineSetOption = nullptr;
        FwpmFreeMemory0Fn freeMemory = nullptr;
        FwpmFilterGetById0Fn filterGetById = nullptr;
        FwpmNetEventCreateEnumHandle0Fn eventCreateEnumHandle = nullptr;
        FwpmNetEventDestroyEnumHandle0Fn eventDestroyEnumHandle = nullptr;
        FwpmNetEventEnumGenericFn eventEnum = nullptr;
        FwpmNetEventSubscribeGenericFn eventSubscribe = nullptr;
        FwpmNetEventUnsubscribe0Fn eventUnsubscribe = nullptr;
    };

    WfpApi g_wfpApi;

    // ScopedBstr：
    // - 作用：托管 BSTR 生命周期，减少 SysFreeString 漏释放；
    // - 处理逻辑：构造时接收 BSTR，析构自动释放；
    // - 返回行为：可通过 get()/release() 传递底层句柄。
    class ScopedBstr final
    {
    public:
        explicit ScopedBstr(BSTR value = nullptr)
            : m_value(value)
        {
        }

        ~ScopedBstr()
        {
            if (m_value != nullptr)
            {
                SysFreeString(m_value);
                m_value = nullptr;
            }
        }

        ScopedBstr(const ScopedBstr&) = delete;
        ScopedBstr& operator=(const ScopedBstr&) = delete;

        ScopedBstr(ScopedBstr&& other) noexcept
            : m_value(other.m_value)
        {
            other.m_value = nullptr;
        }

        ScopedBstr& operator=(ScopedBstr&& other) noexcept
        {
            if (this != &other)
            {
                if (m_value != nullptr)
                {
                    SysFreeString(m_value);
                }
                m_value = other.m_value;
                other.m_value = nullptr;
            }
            return *this;
        }

        BSTR get() const
        {
            return m_value;
        }

        BSTR* put()
        {
            if (m_value != nullptr)
            {
                SysFreeString(m_value);
                m_value = nullptr;
            }
            return &m_value;
        }

        BSTR release()
        {
            BSTR value = m_value;
            m_value = nullptr;
            return value;
        }

    private:
        BSTR m_value = nullptr;
    };

    // ScopedVariant：
    // - 作用：托管 VARIANT 生命周期；
    // - 处理逻辑：构造时 VariantInit，析构时 VariantClear；
    // - 返回行为：通过 get() 暴露给 COM API。
    class ScopedVariant final
    {
    public:
        ScopedVariant()
        {
            VariantInit(&m_value);
        }

        ~ScopedVariant()
        {
            VariantClear(&m_value);
        }

        ScopedVariant(const ScopedVariant&) = delete;
        ScopedVariant& operator=(const ScopedVariant&) = delete;

        VARIANT* get()
        {
            return &m_value;
        }

        const VARIANT* get() const
        {
            return &m_value;
        }

    private:
        VARIANT m_value{};
    };

    // ScopedComInitialize：
    // - 作用：在当前线程内初始化/收束 COM；
    // - 处理逻辑：构造时 CoInitializeEx，成功时析构自动 CoUninitialize；
    // - 返回行为：通过 succeeded()/result() 暴露初始化状态。
    class ScopedComInitialize final
    {
    public:
        explicit ScopedComInitialize(const DWORD coinitFlags)
            : m_result(CoInitializeEx(nullptr, coinitFlags))
        {
            m_shouldUninitialize = SUCCEEDED(m_result);
        }

        ~ScopedComInitialize()
        {
            if (m_shouldUninitialize)
            {
                CoUninitialize();
            }
        }

        bool succeeded() const
        {
            return SUCCEEDED(m_result) || m_result == RPC_E_CHANGED_MODE;
        }

        HRESULT result() const
        {
            return m_result;
        }

    private:
        HRESULT m_result = E_FAIL;
        bool m_shouldUninitialize = false;
    };

    // releaseComPointer 作用：
    // - 输入：任意 COM 接口指针；
    // - 处理：非空时执行 Release；
    // - 返回：无。
    template <typename T>
    void releaseComPointer(T*& pointerValue)
    {
        if (pointerValue != nullptr)
        {
            pointerValue->Release();
            pointerValue = nullptr;
        }
    }

    // safeText 作用：
    // - 输入：候选文本；
    // - 处理：空文本统一显示为 '-'；
    // - 返回：可显示文本。
    QString safeText(const QString& valueText)
    {
        return valueText.trimmed().isEmpty() ? QStringLiteral("-") : valueText.trimmed();
    }

    void clearFilteredFirewallSelection(QTableView* table)
    {
        if (!table || !table->selectionModel()) return;
        auto* selection = table->selectionModel();
        QItemSelection excludedSelection;
        for (const auto& row : network_value_detail::selectedRows(selection))
            if (ks::ui::IsTableRowExcludedByFilter(table, row.row()))
                excludedSelection.select(table->model()->index(row.row(), 0),
                    table->model()->index(row.row(), table->model()->columnCount() - 1));
        if (!excludedSelection.isEmpty()) selection->select(excludedSelection, QItemSelectionModel::Deselect);
        if (ks::ui::IsTableRowExcludedByFilter(table, table->currentIndex().row()))
            selection->setCurrentIndex(QModelIndex(), QItemSelectionModel::NoUpdate);
    }

    using FirewallEventModel = network_value_detail::Model<NetworkFirewallPage::FirewallEventEntry>;
    using FirewallRuleModel = network_value_detail::Model<NetworkFirewallPage::FirewallRuleEntry>;
    using HostnameCommit = std::function<void(const QHash<QString, QString>&)>;
    // HostnameProgress：主机名反查进度的 GUI 回调（只在 UI 线程调用）。
    // 参数依次为任务启动序号、已完成地址数、地址总数（含排队）、任务是否已结束。
    using HostnameProgress = std::function<void(quint64, qint64, qint64, bool)>;

    QString eventColumnText(const NetworkFirewallPage::FirewallEventEntry& entry, const int column)
    {
        switch (column)
        {
        case ColumnName: return safeText(entry.nameText);
        case ColumnAction: return safeText(entry.actionText);
        case ColumnDirection: return safeText(entry.directionText);
        case ColumnRule: return safeText(entry.ruleText);
        case ColumnDescription: return safeText(entry.descriptionText);
        case ColumnLocalAddress: return safeText(entry.localAddressText);
        case ColumnLocalPort: return safeText(entry.localPortText);
        case ColumnLocalHost: return safeText(entry.localHostText);
        case ColumnRemoteAddress: return safeText(entry.remoteAddressText);
        case ColumnRemotePort: return safeText(entry.remotePortText);
        case ColumnRemoteHost: return safeText(entry.remoteHostText);
        case ColumnProtocol: return safeText(entry.protocolText);
        case ColumnTimestamp: return safeText(entry.timestampText);
        default: return {};
        }
    }

    QString ruleColumnText(const NetworkFirewallPage::FirewallRuleEntry& entry, const int column)
    {
        switch (column)
        {
        case RuleColumnName: return safeText(entry.nameText);
        case RuleColumnEnabled: return entry.enabled ? QStringLiteral("Yes") : QStringLiteral("No");
        case RuleColumnAction: return safeText(entry.actionText);
        case RuleColumnDirection: return safeText(entry.directionText);
        case RuleColumnProfiles: return safeText(entry.profilesText);
        case RuleColumnProtocol: return safeText(entry.protocolText);
        case RuleColumnLocalPorts: return safeText(entry.localPortsText);
        case RuleColumnRemotePorts: return safeText(entry.remotePortsText);
        case RuleColumnApplication: return safeText(entry.applicationText);
        case RuleColumnService: return safeText(entry.serviceText);
        case RuleColumnGrouping: return safeText(entry.groupingText);
        case RuleColumnDescription: return safeText(entry.descriptionText);
        default: return {};
        }
    }

    template<class Entry, class Resolver>
    QString firewallSearchDocument(const Entry& entry, const int columns, Resolver resolve)
    {
        QStringList fields;
        fields.reserve(columns);
        for (int column = 0; column < columns; ++column) fields.push_back(resolve(entry, column));
        return fields.join(QLatin1Char('\n')).toCaseFolded();
    }

    bool sameFirewallRule(const NetworkFirewallPage::FirewallRuleEntry& a,
        const NetworkFirewallPage::FirewallRuleEntry& b)
    {
        // icmpTypesText 参与比较：ICMP 类型变化时规则详情同样需要刷新。
        return std::tie(a.fingerprintText, a.nameText, a.descriptionText, a.applicationText, a.serviceText,
            a.localPortsText, a.remotePortsText, a.icmpTypesText, a.localAddressesText, a.remoteAddressesText,
            a.groupingText, a.actionText, a.directionText, a.profilesText, a.protocolText, a.enabled,
            a.actionValue, a.directionValue, a.profilesValue, a.protocolValue)
            == std::tie(b.fingerprintText, b.nameText, b.descriptionText, b.applicationText, b.serviceText,
                b.localPortsText, b.remotePortsText, b.icmpTypesText, b.localAddressesText, b.remoteAddressesText,
                b.groupingText, b.actionText, b.directionText, b.profilesText, b.protocolText, b.enabled,
                b.actionValue, b.directionValue, b.profilesValue, b.protocolValue);
    }

    bool sameFirewallEvent(const NetworkFirewallPage::FirewallEventEntry& a,
        const NetworkFirewallPage::FirewallEventEntry& b)
    {
        return std::tie(a.displayIdentity, a.nameText, a.applicationPathText, a.actionText, a.directionText,
            a.ruleText, a.descriptionText, a.localAddressText, a.localPortText, a.localHostText,
            a.remoteAddressText, a.remotePortText, a.remoteHostText, a.protocolText, a.timestampText, a.isDrop)
            == std::tie(b.displayIdentity, b.nameText, b.applicationPathText, b.actionText, b.directionText,
                b.ruleText, b.descriptionText, b.localAddressText, b.localPortText, b.localHostText,
                b.remoteAddressText, b.remotePortText, b.remoteHostText, b.protocolText, b.timestampText, b.isDrop);
    }


    // rawTextOrEmpty 作用：
    // - 输入：候选文本；
    // - 处理：仅做 trimmed，保留真正空字符串；
    // - 返回：适合写回规则对象的原始文本。
    QString rawTextOrEmpty(const QString& valueText)
    {
        return valueText.trimmed();
    }

    // qStringFromBstr 作用：
    // - 输入：COM BSTR；
    // - 处理：nullptr 时返回空 QString；
    // - 返回：Qt 文本。
    QString qStringFromBstr(BSTR valueText)
    {
        return valueText == nullptr ? QString() : QString::fromWCharArray(valueText);
    }

    // bstrFromQString 作用：
    // - 输入：Qt 文本；
    // - 处理：为空时返回 nullptr，否则分配 BSTR；
    // - 返回：调用方负责释放的 BSTR。
    BSTR bstrFromQString(const QString& valueText)
    {
        const QString trimmedText = valueText.trimmed();
        if (trimmedText.isEmpty())
        {
            return nullptr;
        }
        return SysAllocString(reinterpret_cast<const OLECHAR*>(trimmedText.utf16()));
    }

    // win32ErrorText 作用：
    // - 输入：Win32 错误码；
    // - 处理：调用 FormatMessage 获取系统说明；
    // - 返回：包含错误码和说明的文本。
    QString win32ErrorText(const DWORD errorCode)
    {
        wchar_t* messageBuffer = nullptr;
        const DWORD length = FormatMessageW(
            FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
            nullptr,
            errorCode,
            0,
            reinterpret_cast<LPWSTR>(&messageBuffer),
            0,
            nullptr);
        QString messageText;
        if (length > 0 && messageBuffer != nullptr)
        {
            messageText = QString::fromWCharArray(messageBuffer).trimmed();
            LocalFree(messageBuffer);
        }
        if (messageText.isEmpty())
        {
            messageText = QStringLiteral("未知错误");
        }
        return QStringLiteral("%1 (%2)").arg(messageText).arg(errorCode);
    }

    // fileTimeToText 作用：
    // - 输入：WFP 事件 FILETIME；
    // - 处理：转为本地时间；
    // - 返回：时间文本，失败时返回 '-'。
    QString fileTimeToText(const FILETIME& fileTime)
    {
        FILETIME localFileTime{};
        SYSTEMTIME systemTime{};
        if (!FileTimeToLocalFileTime(&fileTime, &localFileTime)
            || !FileTimeToSystemTime(&localFileTime, &systemTime))
        {
            return QStringLiteral("-");
        }
        return QStringLiteral("%1-%2-%3 %4:%5:%6.%7")
            .arg(systemTime.wYear, 4, 10, QLatin1Char('0'))
            .arg(systemTime.wMonth, 2, 10, QLatin1Char('0'))
            .arg(systemTime.wDay, 2, 10, QLatin1Char('0'))
            .arg(systemTime.wHour, 2, 10, QLatin1Char('0'))
            .arg(systemTime.wMinute, 2, 10, QLatin1Char('0'))
            .arg(systemTime.wSecond, 2, 10, QLatin1Char('0'))
            .arg(systemTime.wMilliseconds, 3, 10, QLatin1Char('0'));
    }

    // protocolText 作用：
    // - 输入：IP 协议号；
    // - 处理：转换常见协议；
    // - 返回：TCP/UDP/ICMP 等可读文本。
    QString protocolText(const UINT8 protocol)
    {
        switch (protocol)
        {
        case IPPROTO_TCP:
            return QStringLiteral("TCP");
        case IPPROTO_UDP:
            return QStringLiteral("UDP");
        case IPPROTO_ICMP:
            return QStringLiteral("ICMP");
        case IPPROTO_ICMPV6:
            return QStringLiteral("ICMPv6");
        default:
            return protocol == 0
                ? QStringLiteral("-")
                : QStringLiteral("%1").arg(static_cast<unsigned int>(protocol));
        }
    }

    // firewallRuleProtocolText 作用：
    // - 输入：Windows Firewall 协议值；
    // - 处理：转换为规则管理页可读文本；
    // - 返回：TCP/UDP/Any/数字协议。
    QString firewallRuleProtocolText(const long protocolValue)
    {
        switch (protocolValue)
        {
        case NET_FW_IP_PROTOCOL_TCP:
            return QStringLiteral("TCP");
        case NET_FW_IP_PROTOCOL_UDP:
            return QStringLiteral("UDP");
        case NET_FW_IP_PROTOCOL_ANY:
            return QStringLiteral("Any");
        case 1:
            return QStringLiteral("ICMPv4");
        case 58:
            return QStringLiteral("ICMPv6");
        default:
            return QString::number(protocolValue);
        }
    }

    // firewallRuleDirectionText 作用：
    // - 输入：规则方向值；
    // - 处理：转换为 In/Out；
    // - 返回：可读文本。
    QString firewallRuleDirectionText(const long directionValue)
    {
        switch (directionValue)
        {
        case NET_FW_RULE_DIR_IN:
            return QStringLiteral("In");
        case NET_FW_RULE_DIR_OUT:
            return QStringLiteral("Out");
        default:
            return QStringLiteral("Unknown");
        }
    }

    // firewallRuleActionText 作用：
    // - 输入：规则动作值；
    // - 处理：转换为 Allow/Block；
    // - 返回：可读文本。
    QString firewallRuleActionText(const long actionValue)
    {
        switch (actionValue)
        {
        case NET_FW_ACTION_ALLOW:
            return QStringLiteral("Allow");
        case NET_FW_ACTION_BLOCK:
            return QStringLiteral("Block");
        default:
            return QStringLiteral("Unknown");
        }
    }

    // firewallProfilesText 作用：
    // - 输入：Profile 位掩码；
    // - 处理：展开为 Domain/Private/Public 文本；
    // - 返回：拼接后的可读文本。
    QString firewallProfilesText(const long profilesValue)
    {
        if (profilesValue == NET_FW_PROFILE2_ALL)
        {
            return QStringLiteral("All");
        }

        QStringList profileTextList;
        if ((profilesValue & NET_FW_PROFILE2_DOMAIN) != 0)
        {
            profileTextList.push_back(QStringLiteral("Domain"));
        }
        if ((profilesValue & NET_FW_PROFILE2_PRIVATE) != 0)
        {
            profileTextList.push_back(QStringLiteral("Private"));
        }
        if ((profilesValue & NET_FW_PROFILE2_PUBLIC) != 0)
        {
            profileTextList.push_back(QStringLiteral("Public"));
        }
        return profileTextList.isEmpty()
            ? QStringLiteral("-")
            : profileTextList.join(QStringLiteral(" | "));
    }

    // composeRuleFingerprint 作用：
    // - 输入：规则关键展示字段；
    // - 处理：生成当前快照内稳定匹配键；
    // - 返回：规则匹配指纹。
    QString composeRuleFingerprint(
        const QString& nameText,
        const QString& applicationText,
        const QString& serviceText,
        const QString& localPortsText,
        const QString& remotePortsText,
        const QString& localAddressesText,
        const QString& remoteAddressesText,
        const long protocolValue,
        const long directionValue,
        const long actionValue,
        const long profilesValue)
    {
        return QStringLiteral("%1||%2||%3||%4||%5||%6||%7||%8||%9||%10||%11")
            .arg(rawTextOrEmpty(nameText))
            .arg(rawTextOrEmpty(applicationText))
            .arg(rawTextOrEmpty(serviceText))
            .arg(rawTextOrEmpty(localPortsText))
            .arg(rawTextOrEmpty(remotePortsText))
            .arg(rawTextOrEmpty(localAddressesText))
            .arg(rawTextOrEmpty(remoteAddressesText))
            .arg(protocolValue)
            .arg(directionValue)
            .arg(actionValue)
            .arg(profilesValue);
    }

    // isFirewallIcmpProtocol 作用：
    // - 输入：Windows 防火墙规则协议值；
    // - 处理：ICMPv4 协议号为 1，ICMPv6 为 58；
    // - 返回：该协议的规则可以读取/写入 ICMP 类型与代码时返回 true。
    bool isFirewallIcmpProtocol(const long protocolValue)
    {
        return protocolValue == 1 || protocolValue == 58;
    }

    // finalizeEditedFirewallRule 作用：
    // - 输入：规则编辑器返回的规则（只含用户输入与原始取值）；
    // - 处理：按原始取值补齐协议/方向/动作/网络类型展示文本，并按新内容重算规则指纹，
    //         与原内嵌编辑器提交前的处理一致；
    // - 返回：无，直接改写传入对象。
    // 调用方式：dialog.exec() 返回 Accepted 后，对 dialog.ruleEntry() 的副本调用一次。
    void finalizeEditedFirewallRule(NetworkFirewallPage::FirewallRuleEntry& ruleEntry)
    {
        // 展示文本：与枚举结果使用同一组转换函数。
        ruleEntry.protocolText = firewallRuleProtocolText(ruleEntry.protocolValue);
        ruleEntry.directionText = firewallRuleDirectionText(ruleEntry.directionValue);
        ruleEntry.actionText = firewallRuleActionText(ruleEntry.actionValue);
        ruleEntry.profilesText = firewallProfilesText(ruleEntry.profilesValue);

        // 指纹：按编辑后的关键字段重算，字段组成与枚举时保持一致。
        ruleEntry.fingerprintText = composeRuleFingerprint(
            ruleEntry.nameText,
            ruleEntry.applicationText,
            ruleEntry.serviceText,
            ruleEntry.localPortsText,
            ruleEntry.remotePortsText,
            ruleEntry.localAddressesText,
            ruleEntry.remoteAddressesText,
            ruleEntry.protocolValue,
            ruleEntry.directionValue,
            ruleEntry.actionValue,
            ruleEntry.profilesValue);
    }

    // directionText 作用：
    // - 输入：WFP 方向值；
    // - 处理：兼容普通 FWP_DIRECTION_* 与 System Informer 使用的 DirectionMap；
    // - 返回：In/Out/FWD/BI/Unknown。
    QString directionText(const UINT32 direction)
    {
        constexpr UINT32 DirectionMapInbound = 0x3900;
        constexpr UINT32 DirectionMapOutbound = 0x3901;
        constexpr UINT32 DirectionMapForward = 0x3902;
        constexpr UINT32 DirectionMapBidirectional = 0x3903;
        switch (direction)
        {
        case FWP_DIRECTION_INBOUND:
        case DirectionMapInbound:
            return QStringLiteral("In");
        case FWP_DIRECTION_OUTBOUND:
        case DirectionMapOutbound:
            return QStringLiteral("Out");
        case DirectionMapForward:
            return QStringLiteral("FWD");
        case DirectionMapBidirectional:
            return QStringLiteral("BI");
        default:
            return QStringLiteral("Unknown");
        }
    }

    // actionText 作用：
    // - 输入：WFP 事件类型；
    // - 处理：映射为 System Informer 风格动作名；
    // - 返回：动作文本。
    QString actionText(const FWPM_NET_EVENT_TYPE type)
    {
        switch (type)
        {
        case FWPM_NET_EVENT_TYPE_CLASSIFY_DROP:
            return QStringLiteral("DROP");
        case FWPM_NET_EVENT_TYPE_IPSEC_KERNEL_DROP:
            return QStringLiteral("IPsec Block");
        case FWPM_NET_EVENT_TYPE_IPSEC_DOSP_DROP:
            return QStringLiteral("Flood Protection");
        case FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW:
            return QStringLiteral("Allowed");
        case FWPM_NET_EVENT_TYPE_CAPABILITY_DROP:
            return QStringLiteral("DROP (AppContainer)");
        case FWPM_NET_EVENT_TYPE_CAPABILITY_ALLOW:
            return QStringLiteral("Allowed (AppContainer)");
        case FWPM_NET_EVENT_TYPE_CLASSIFY_DROP_MAC:
            return QStringLiteral("DROP (MAC)");
        case FWPM_NET_EVENT_TYPE_LPM_PACKET_ARRIVAL:
            return QStringLiteral("QoS Policy Packet");
        case FWPM_NET_EVENT_TYPE_IKEEXT_MM_FAILURE:
            return QStringLiteral("VPN Failure (Phase 1)");
        case FWPM_NET_EVENT_TYPE_IKEEXT_QM_FAILURE:
            return QStringLiteral("VPN Failure (Phase 2)");
        case FWPM_NET_EVENT_TYPE_IKEEXT_EM_FAILURE:
            return QStringLiteral("VPN Auth Failure");
        default:
            return QStringLiteral("Unknown");
        }
    }

    // isDropEvent 作用：
    // - 输入：WFP 事件类型；
    // - 处理：判断该事件是否应以红色突出；
    // - 返回：DROP/Block 类事件返回 true。
    bool isDropEvent(const FWPM_NET_EVENT_TYPE type)
    {
        return type == FWPM_NET_EVENT_TYPE_CLASSIFY_DROP
            || type == FWPM_NET_EVENT_TYPE_IPSEC_KERNEL_DROP
            || type == FWPM_NET_EVENT_TYPE_IPSEC_DOSP_DROP
            || type == FWPM_NET_EVENT_TYPE_CAPABILITY_DROP
            || type == FWPM_NET_EVENT_TYPE_CLASSIFY_DROP_MAC;
    }

    // addressTextFromHeader 作用：
    // - 输入：WFP 事件头、本地/远端标志；
    // - 处理：按 IPv4/IPv6 转换地址；
    // - 返回：地址文本，字段未设置时返回空字符串。
    QString addressTextFromHeader(const FWPM_NET_EVENT_HEADER3& header, const bool localAddress)
    {
        const UINT32 addressFlag = localAddress
            ? FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET
            : FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET;
        if ((header.flags & addressFlag) == 0)
        {
            return QString();
        }

        wchar_t buffer[INET6_ADDRSTRLEN] = {};
        if (header.ipVersion == FWP_IP_VERSION_V4)
        {
            IN_ADDR address{};
            address.S_un.S_addr = htonl(localAddress ? header.localAddrV4 : header.remoteAddrV4);
            if (InetNtopW(AF_INET, &address, buffer, static_cast<DWORD>(std::size(buffer))) != nullptr)
            {
                return QString::fromWCharArray(buffer);
            }
        }
        else if (header.ipVersion == FWP_IP_VERSION_V6)
        {
            IN6_ADDR address{};
            const FWP_BYTE_ARRAY16& sourceBytes = localAddress ? header.localAddrV6 : header.remoteAddrV6;
            std::memcpy(address.u.Byte, sourceBytes.byteArray16, 16);
            if (InetNtopW(AF_INET6, &address, buffer, static_cast<DWORD>(std::size(buffer))) != nullptr)
            {
                return QString::fromWCharArray(buffer);
            }
        }
        return QString();
    }

    // portTextFromHeader 作用：
    // - 输入：WFP 事件头、本地/远端标志；
    // - 处理：提取端口字段；
    // - 返回：端口文本，字段未设置时返回空字符串。
    QString portTextFromHeader(const FWPM_NET_EVENT_HEADER3& header, const bool localPort)
    {
        const UINT32 portFlag = localPort
            ? FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET
            : FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET;
        if ((header.flags & portFlag) == 0)
        {
            return QString();
        }
        return QString::number(localPort ? header.localPort : header.remotePort);
    }

    // appPathFromHeader 作用：
    // - 输入：WFP 事件头；
    // - 处理：从 appId byte blob 中保留原始 NT/Win32 路径；
    // - 返回：应用路径或空字符串。
    QString appPathFromHeader(const FWPM_NET_EVENT_HEADER3& header)
    {
        if ((header.flags & FWPM_NET_EVENT_FLAG_APP_ID_SET) == 0
            || header.appId.data == nullptr
            || header.appId.size <= sizeof(wchar_t))
        {
            return QString();
        }

        const int charCount = static_cast<int>((header.appId.size / sizeof(wchar_t)) - 1U);
        return QString::fromWCharArray(
            reinterpret_cast<const wchar_t*>(header.appId.data),
            std::max(0, charCount)).trimmed();
    }

    // appNameFromHeader 作用：
    // - 输入：WFP 事件头；
    // - 处理：从 appId 路径提取文件名用于表格展示；
    // - 返回：应用名或空字符串。
    QString appNameFromHeader(const FWPM_NET_EVENT_HEADER3& header)
    {
        QString pathText = appPathFromHeader(header);
        pathText = pathText.replace(QLatin1Char('\\'), QLatin1Char('/'));
        const int slashIndex = pathText.lastIndexOf(QLatin1Char('/'));
        return slashIndex >= 0 ? pathText.mid(slashIndex + 1) : pathText;
    }

    // resolveHostnameText 作用：
    // - 输入：IP 地址文本；
    // - 处理：对空地址、回环/本地场景保持轻量；调用 getnameinfo 做反查；
    // - 返回：解析成功时返回主机名，否则返回空字符串。
    QString resolveHostnameText(const QString& addressText)
    {
        if (addressText.isEmpty()
            || addressText == QStringLiteral("0.0.0.0")
            || addressText == QStringLiteral("::"))
        {
            return QString();
        }

        sockaddr_storage storage{};
        int family = AF_UNSPEC;
        if (InetPtonW(AF_INET, reinterpret_cast<PCWSTR>(addressText.utf16()), &reinterpret_cast<sockaddr_in*>(&storage)->sin_addr) == 1)
        {
            family = AF_INET;
            reinterpret_cast<sockaddr_in*>(&storage)->sin_family = AF_INET;
        }
        else if (InetPtonW(AF_INET6, reinterpret_cast<PCWSTR>(addressText.utf16()), &reinterpret_cast<sockaddr_in6*>(&storage)->sin6_addr) == 1)
        {
            family = AF_INET6;
            reinterpret_cast<sockaddr_in6*>(&storage)->sin6_family = AF_INET6;
        }
        if (family == AF_UNSPEC)
        {
            return QString();
        }

        wchar_t hostBuffer[NI_MAXHOST] = {};
        const int length = family == AF_INET ? sizeof(sockaddr_in) : sizeof(sockaddr_in6);
        const int status = GetNameInfoW(
            reinterpret_cast<sockaddr*>(&storage),
            length,
            hostBuffer,
            static_cast<DWORD>(std::size(hostBuffer)),
            nullptr,
            0,
            NI_NAMEREQD);
        return status == 0 ? QString::fromWCharArray(hostBuffer) : QString();
    }

    // procAddress 作用：
    // - 输入：模块句柄和导出名；
    // - 处理：GetProcAddress 并转换为目标函数指针；
    // - 返回：目标函数指针或 nullptr。
    template <typename T>
    T procAddress(HMODULE moduleHandle, const char* name)
    {
        return reinterpret_cast<T>(GetProcAddress(moduleHandle, name));
    }

    // 规则新增/编辑对话框已拆到 NetworkFirewallRuleEditor.h/.cpp（NetworkFirewallRuleEditorDialog），
    // 对话框只收集用户输入；展示文本与指纹由本文件的 finalizeEditedFirewallRule 补齐。

    // ============================================================
    // 跨线程执行区
    // 以下文件级状态与函数只使用参数、局部变量和本文件的全局状态，绝不触碰
    // NetworkFirewallPage 的任何成员：后台任务一律 detach，页面析构后它们仍能
    // 安全跑完或提前取消，回投前再通过 FirewallAsyncTaskState 复核 owner。
    // ============================================================

    // FirewallAsyncTaskState：
    // - 作用：承载后台任务与页面之间的生命周期握手和任务串行位；
    // - 处理逻辑：页面析构时先置取消位、再清空 owner，后台任务据此放弃回投；
    // - 返回行为：纯状态结构，无函数返回。
    struct FirewallAsyncTaskState final
    {
        std::mutex dispatchMutex;                           // dispatchMutex：保护 owner 读写、实时句柄落库与回投提交。
        NetworkFirewallPage* owner = nullptr;               // owner：页面存活期间指向页面，析构时置空。
        std::atomic_bool cancelRequested{ false };          // cancelRequested：后台循环统一的取消位。
        std::atomic_bool ruleMutationInProgress{ false };   // ruleMutationInProgress：编辑/启停/删除的串行位。
        std::atomic_bool liveTransitionInProgress{ false }; // liveTransitionInProgress：实时监控启动的串行位。
        std::mutex completionMutex;                         // completionMutex：保护在跑任务计数。
        std::condition_variable completionSignal;           // completionSignal：任务退出时唤醒析构侧的限时等待。
        int activeWorkerCount = 0;                          // activeWorkerCount：仍在执行的后台任务数。
        std::mutex hostnameQueueMutex;                      // hostnameQueueMutex：保护待反查地址队列。
        QStringList pendingHostnameAddressList;             // pendingHostnameAddressList：等待反向 DNS 的地址。
        QSet<QString> pendingHostnameAddressSet;            // pendingHostnameAddressSet：队列去重集合。
        bool hostnameWorkerRunning = false;                 // hostnameWorkerRunning：同时最多一个反查任务。
        quint64 hostnameRunCounter = 0;                     // hostnameRunCounter：反查任务启动序号，界面据此丢弃旧任务的迟到进度。
    };

    // kAsyncWorkerShutdownWaitMilliseconds：析构时对在跑任务的限时等待上限。
    // 后台任务本身不触碰页面成员，超时后继续析构也是安全的，因此绝不死等。
    constexpr int kAsyncWorkerShutdownWaitMilliseconds = 500;

    // kResolvedHostnameBatchSize：反向 DNS 结果攒够多少条才回投一次。
    constexpr int kResolvedHostnameBatchSize = 64;

    // kMaximumCachedHostnameCount：反查缓存条目上限，超过后整体清空重来。
    constexpr int kMaximumCachedHostnameCount = 8192;

    std::mutex g_firewallTaskStateMutex; // g_firewallTaskStateMutex：保护页面 -> 握手状态注册表。
    QHash<const NetworkFirewallPage*, std::shared_ptr<FirewallAsyncTaskState>> g_firewallTaskStateTable; // 注册表本体。

    // acquireFirewallAsyncTaskState 作用：
    // - 输入：页面指针；
    // - 处理：取回该页面的握手状态，尚未注册时创建并把 owner 指向页面；
    // - 返回：握手状态；页面指针为空时返回空指针。
    std::shared_ptr<FirewallAsyncTaskState> acquireFirewallAsyncTaskState(NetworkFirewallPage* pagePointer)
    {
        if (pagePointer == nullptr)
        {
            return {};
        }

        std::lock_guard<std::mutex> registryGuard(g_firewallTaskStateMutex);
        const auto tableIterator = g_firewallTaskStateTable.constFind(pagePointer);
        if (tableIterator != g_firewallTaskStateTable.constEnd())
        {
            return tableIterator.value();
        }

        std::shared_ptr<FirewallAsyncTaskState> taskState = std::make_shared<FirewallAsyncTaskState>();
        taskState->owner = pagePointer;
        g_firewallTaskStateTable.insert(pagePointer, taskState);
        return taskState;
    }

    // lookupFirewallAsyncTaskState 作用：
    // - 输入：页面指针；
    // - 处理：只查询已注册的握手状态，不会新建；
    // - 返回：握手状态，未注册时返回空指针。
    std::shared_ptr<FirewallAsyncTaskState> lookupFirewallAsyncTaskState(const NetworkFirewallPage* pagePointer)
    {
        std::lock_guard<std::mutex> registryGuard(g_firewallTaskStateMutex);
        const auto tableIterator = g_firewallTaskStateTable.constFind(pagePointer);
        return tableIterator != g_firewallTaskStateTable.constEnd() ? tableIterator.value() : std::shared_ptr<FirewallAsyncTaskState>();
    }

    // detachFirewallAsyncTaskState 作用：
    // - 输入：页面指针；
    // - 处理：把握手状态摘出注册表，先置取消位再清空 owner；顺序不能颠倒，
    //         实时订阅任务正是靠“先看到取消位”才不会把回调挂到消亡中的页面上；
    // - 返回：摘出的握手状态，供调用方继续限时等待。
    std::shared_ptr<FirewallAsyncTaskState> detachFirewallAsyncTaskState(const NetworkFirewallPage* pagePointer)
    {
        std::shared_ptr<FirewallAsyncTaskState> taskState;
        {
            std::lock_guard<std::mutex> registryGuard(g_firewallTaskStateMutex);
            const auto tableIterator = g_firewallTaskStateTable.find(pagePointer);
            if (tableIterator == g_firewallTaskStateTable.end())
            {
                return taskState;
            }
            taskState = tableIterator.value();
            g_firewallTaskStateTable.erase(tableIterator);
        }

        taskState->cancelRequested.store(true);
        {
            std::lock_guard<std::mutex> dispatchGuard(taskState->dispatchMutex);
            taskState->owner = nullptr;
        }
        return taskState;
    }

    // AsyncWorkerScope：
    // - 作用：登记一个正在执行的后台任务；
    // - 处理逻辑：构造时计数加一，析构时减一并唤醒析构侧的限时等待；
    // - 返回行为：纯 RAII 对象，无函数返回。
    class AsyncWorkerScope final
    {
    public:
        explicit AsyncWorkerScope(std::shared_ptr<FirewallAsyncTaskState> taskState)
            : m_taskState(std::move(taskState))
        {
            if (m_taskState)
            {
                std::lock_guard<std::mutex> completionGuard(m_taskState->completionMutex);
                ++m_taskState->activeWorkerCount;
            }
        }

        ~AsyncWorkerScope()
        {
            if (!m_taskState)
            {
                return;
            }
            {
                std::lock_guard<std::mutex> completionGuard(m_taskState->completionMutex);
                --m_taskState->activeWorkerCount;
            }
            m_taskState->completionSignal.notify_all();
        }

        AsyncWorkerScope(const AsyncWorkerScope&) = delete;
        AsyncWorkerScope& operator=(const AsyncWorkerScope&) = delete;

    private:
        std::shared_ptr<FirewallAsyncTaskState> m_taskState;
    };

    // waitForFirewallAsyncWorkers 作用：
    // - 输入：握手状态、最长等待毫秒数；
    // - 处理：取消位已置位后限时等待在跑任务退出，超时立即返回，绝不死等；
    // - 返回：无。
    void waitForFirewallAsyncWorkers(
        const std::shared_ptr<FirewallAsyncTaskState>& taskState,
        const int timeoutMilliseconds)
    {
        if (!taskState)
        {
            return;
        }

        std::unique_lock<std::mutex> completionGuard(taskState->completionMutex);
        (void)taskState->completionSignal.wait_for(
            completionGuard,
            std::chrono::milliseconds(timeoutMilliseconds),
            [&taskState]()
            {
                return taskState->activeWorkerCount <= 0;
            });
    }

    std::mutex g_hostnameCacheMutex;              // g_hostnameCacheMutex：保护反向 DNS 结果缓存。
    QHash<QString, QString> g_hostnameCacheTable; // g_hostnameCacheTable：地址 -> 主机名，空值表示查过但无 PTR 记录。

    // lookupCachedHostnameText 作用：
    // - 输入：IP 地址文本、主机名输出；
    // - 处理：只读命中进程级反查缓存，绝不发起 DNS 请求；
    // - 返回：缓存已有结论（含“查过但没有记录”的空结果）时返回 true。
    bool lookupCachedHostnameText(const QString& addressText, QString* hostnameTextOut)
    {
        if (addressText.isEmpty())
        {
            return true;
        }

        std::lock_guard<std::mutex> cacheGuard(g_hostnameCacheMutex);
        const auto cacheIterator = g_hostnameCacheTable.constFind(addressText);
        if (cacheIterator == g_hostnameCacheTable.constEnd())
        {
            return false;
        }
        if (hostnameTextOut != nullptr)
        {
            *hostnameTextOut = cacheIterator.value();
        }
        return true;
    }

    // resolveAndCacheHostnameText 作用：
    // - 输入：IP 地址文本；
    // - 处理：命中缓存直接返回；未命中时做一次同步反向 DNS，并把结果（含空结果）写回缓存，
    //         避免同一个地址在每轮刷新里反复触发 DNS 超时；
    // - 返回：主机名，无 PTR 记录时返回空字符串。
    QString resolveAndCacheHostnameText(const QString& addressText)
    {
        QString cachedHostnameText;
        if (lookupCachedHostnameText(addressText, &cachedHostnameText))
        {
            return cachedHostnameText;
        }

        const QString resolvedHostnameText = resolveHostnameText(addressText);
        std::lock_guard<std::mutex> cacheGuard(g_hostnameCacheMutex);
        if (g_hostnameCacheTable.size() >= kMaximumCachedHostnameCount)
        {
            g_hostnameCacheTable.clear();
        }
        g_hostnameCacheTable.insert(addressText, resolvedHostnameText);
        return resolvedHostnameText;
    }

    // collectUnresolvedAddressList 作用：
    // - 输入：一批事件；
    // - 处理：挑出还没有主机名、且缓存里也没有结论的地址并去重；
    // - 返回：待异步反查的地址列表。
    QStringList collectUnresolvedAddressList(
        const std::vector<NetworkFirewallPage::FirewallEventEntry>& eventList)
    {
        QStringList pendingAddressList;
        QSet<QString> pendingAddressSet;
        for (const NetworkFirewallPage::FirewallEventEntry& eventEntry : eventList)
        {
            const std::array<QString, 2> candidateAddressList = {
                eventEntry.localAddressText,
                eventEntry.remoteAddressText
            };
            const std::array<QString, 2> resolvedHostnameList = {
                eventEntry.localHostText,
                eventEntry.remoteHostText
            };
            for (std::size_t candidateIndex = 0; candidateIndex < candidateAddressList.size(); ++candidateIndex)
            {
                const QString& addressText = candidateAddressList[candidateIndex];
                if (addressText.isEmpty() || !resolvedHostnameList[candidateIndex].isEmpty())
                {
                    continue;
                }
                if (pendingAddressSet.contains(addressText))
                {
                    continue;
                }
                if (lookupCachedHostnameText(addressText, nullptr))
                {
                    continue;
                }
                pendingAddressSet.insert(addressText);
                pendingAddressList.push_back(addressText);
            }
        }
        return pendingAddressList;
    }

    // submitResolvedHostnames 作用：
    // - 输入：规范值回填函数、握手状态、本批解析结果；
    // - 处理：在 owner 仍然有效时把值回投给 UI 线程；
    // - 返回：页面已析构返回 false，调用方据此结束反查任务。
    bool submitResolvedHostnames(
        const HostnameCommit& commit,
        const std::shared_ptr<FirewallAsyncTaskState>& taskState,
        const QHash<QString, QString>& resolvedHostnameMap)
    {
        if (resolvedHostnameMap.isEmpty())
        {
            return true;
        }

        std::lock_guard<std::mutex> dispatchGuard(taskState->dispatchMutex);
        NetworkFirewallPage* const receiver = taskState->owner;
        if (receiver == nullptr)
        {
            return false;
        }
        QMetaObject::invokeMethod(
            receiver,
            [commit, taskState, resolvedHostnameMap]()
            {
                // Only the queued GUI sink reads its guarded page. No view/model
                // enters the resolver worker, and no Qt signal runs under this mutex.
                {
                    std::lock_guard<std::mutex> stateGuard(taskState->dispatchMutex);
                    if (taskState->owner == nullptr) return;
                }
                commit(resolvedHostnameMap);
            },
            Qt::QueuedConnection);
        return true;
    }

    // submitHostnameProgress 作用：
    // - 输入：GUI 进度回调、握手状态、任务序号、已完成数、总数、是否结束；
    // - 处理：在 owner 仍然有效时把进度排队回投给 UI 线程；回调为空时什么也不做；
    // - 返回：无。只在后台反查线程调用，不触碰任何控件。
    void submitHostnameProgress(
        const HostnameProgress& progress,
        const std::shared_ptr<FirewallAsyncTaskState>& taskState,
        const quint64 runId,
        const qint64 doneCount,
        const qint64 totalCount,
        const bool finished)
    {
        if (!progress)
        {
            return;
        }

        std::lock_guard<std::mutex> dispatchGuard(taskState->dispatchMutex);
        NetworkFirewallPage* const receiver = taskState->owner;
        if (receiver == nullptr)
        {
            return;
        }
        QMetaObject::invokeMethod(
            receiver,
            [progress, taskState, runId, doneCount, totalCount, finished]()
            {
                // UI 线程再次复核 owner，页面已析构则丢弃这次进度。
                {
                    std::lock_guard<std::mutex> stateGuard(taskState->dispatchMutex);
                    if (taskState->owner == nullptr) return;
                }
                progress(runId, doneCount, totalCount, finished);
            },
            Qt::QueuedConnection);
    }

    // kHostnameProgressIntervalMs：反查进度回投的最小间隔，避免每条地址都打扰 UI 线程。
    constexpr int kHostnameProgressIntervalMs = 100;

    // runHostnameResolutionWorker 作用：
    // - 输入：GUI值回填函数、GUI进度回调、握手状态、本次任务序号；
    // - 处理：串行消费待反查队列，每条地址前检查取消位，攒够一批就回投；
    //         开始、约每 100ms、结束时各回投一次进度（已完成/已完成+排队）；
    // - 返回：无。任务只处理地址和值，不读取控件或页面成员。
    void runHostnameResolutionWorker(
        const HostnameCommit& commit,
        const HostnameProgress& progress,
        const std::shared_ptr<FirewallAsyncTaskState>& taskState,
        const quint64 runId)
    {
        // 反查任务不登记 AsyncWorkerScope：单次 GetNameInfoW 在 PTR 缺失时可能要秒级
        // 才超时返回，析构不应该为它多等；它本身不触碰页面成员，可以自行跑完退出。
        QHash<QString, QString> resolvedHostnameMap;

        // 起始进度：总数取当前排队地址数，让界面立即知道要反查多少条。
        qint64 doneCount = 0; // doneCount：本次任务已完成反查的地址数（含无 PTR 记录的）。
        qint64 initialTotal = 0;
        {
            std::lock_guard<std::mutex> queueGuard(taskState->hostnameQueueMutex);
            initialTotal = static_cast<qint64>(taskState->pendingHostnameAddressList.size());
        }
        submitHostnameProgress(progress, taskState, runId, 0, initialTotal, false);
        std::chrono::steady_clock::time_point lastProgressTime = std::chrono::steady_clock::now();

        while (true)
        {
            // 取一条待反查地址；队列为空（含用户清空）或页面析构时结束任务。
            QString addressText;
            qint64 remainingCount = 0;
            {
                std::lock_guard<std::mutex> queueGuard(taskState->hostnameQueueMutex);
                if (taskState->cancelRequested.load() || taskState->pendingHostnameAddressList.isEmpty())
                {
                    taskState->pendingHostnameAddressList.clear();
                    taskState->pendingHostnameAddressSet.clear();
                    taskState->hostnameWorkerRunning = false;
                    break;
                }
                addressText = taskState->pendingHostnameAddressList.takeFirst();
                taskState->pendingHostnameAddressSet.remove(addressText);
                remainingCount = static_cast<qint64>(taskState->pendingHostnameAddressList.size());
            }

            const QString resolvedHostnameText = resolveAndCacheHostnameText(addressText);
            if (!resolvedHostnameText.isEmpty())
            {
                resolvedHostnameMap.insert(addressText, resolvedHostnameText);
            }

            // 节流回投进度：总数 = 已完成 + 仍在排队的地址（实时事件会继续追加）。
            ++doneCount;
            const std::chrono::steady_clock::time_point nowTime = std::chrono::steady_clock::now();
            if (nowTime - lastProgressTime >= std::chrono::milliseconds(kHostnameProgressIntervalMs))
            {
                submitHostnameProgress(progress, taskState, runId, doneCount, doneCount + remainingCount, false);
                lastProgressTime = nowTime;
            }

            if (resolvedHostnameMap.size() < kResolvedHostnameBatchSize)
            {
                continue;
            }
            if (!submitResolvedHostnames(commit, taskState, resolvedHostnameMap))
            {
                std::lock_guard<std::mutex> queueGuard(taskState->hostnameQueueMutex);
                taskState->pendingHostnameAddressList.clear();
                taskState->pendingHostnameAddressSet.clear();
                taskState->hostnameWorkerRunning = false;
                return;
            }
            resolvedHostnameMap.clear();
        }

        // 收尾：先回填最后一批主机名，再通知界面本次任务结束。
        (void)submitResolvedHostnames(commit, taskState, resolvedHostnameMap);
        submitHostnameProgress(progress, taskState, runId, doneCount, doneCount, true);
    }

    // enqueueHostnameResolution 作用：
    // - 输入：GUI值回填函数、GUI进度回调（可为空）、握手状态、待反查地址列表；
    // - 处理：把地址并入去重队列，必要时 detach 唯一一个反查任务并分配任务序号；
    //         已有任务在跑时只追加地址，进度由在跑任务继续报告；
    // - 返回：无。
    void enqueueHostnameResolution(
        const HostnameCommit& commit,
        const HostnameProgress& progress,
        const std::shared_ptr<FirewallAsyncTaskState>& taskState,
        const QStringList& pendingAddressList)
    {
        if (!commit || !taskState || pendingAddressList.isEmpty())
        {
            return;
        }

        bool shouldStartWorker = false;
        quint64 runId = 0; // runId：新启动任务的序号，只在 shouldStartWorker 为 true 时有效。
        {
            std::lock_guard<std::mutex> queueGuard(taskState->hostnameQueueMutex);
            for (const QString& addressText : pendingAddressList)
            {
                if (taskState->pendingHostnameAddressSet.contains(addressText))
                {
                    continue;
                }
                taskState->pendingHostnameAddressSet.insert(addressText);
                taskState->pendingHostnameAddressList.push_back(addressText);
            }
            if (!taskState->hostnameWorkerRunning && !taskState->pendingHostnameAddressList.isEmpty())
            {
                taskState->hostnameWorkerRunning = true;
                runId = ++taskState->hostnameRunCounter;
                shouldStartWorker = true;
            }
        }
        if (!shouldStartWorker)
        {
            return;
        }

        try
        {
            std::thread([commit, progress, taskState, runId]()
            {
                runHostnameResolutionWorker(commit, progress, taskState, runId);
            }).detach();
        }
        catch (...)
        {
            // 线程创建失败时放弃主机名补全，事件表保留纯 IP 显示。
            std::lock_guard<std::mutex> queueGuard(taskState->hostnameQueueMutex);
            taskState->pendingHostnameAddressList.clear();
            taskState->pendingHostnameAddressSet.clear();
            taskState->hostnameWorkerRunning = false;
        }
    }

    std::mutex g_wfpApiLoadMutex;         // g_wfpApiLoadMutex：保护 fwpuclnt.dll 的一次性解析。
    HMODULE g_fwpuclntModule = nullptr;   // g_fwpuclntModule：常驻进程的 fwpuclnt.dll 模块句柄。
    bool g_wfpApiReady = false;           // g_wfpApiReady：g_wfpApi 是否已完整解析。

    // ensureWfpApiLoadedShared 作用：
    // - 输入：错误文本输出；
    // - 处理：进程内只解析一次 fwpuclnt.dll 导出；模块刻意常驻不卸载，避免后台任务
    //         或实时订阅回调执行到已卸载的代码；
    // - 返回：关键导出齐全时 true。
    bool ensureWfpApiLoadedShared(QString* errorTextOut)
    {
        std::lock_guard<std::mutex> loadGuard(g_wfpApiLoadMutex);
        if (g_wfpApiReady)
        {
            return true;
        }

        if (g_fwpuclntModule == nullptr)
        {
            g_fwpuclntModule = LoadLibraryW(L"fwpuclnt.dll");
        }
        if (g_fwpuclntModule == nullptr)
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = QStringLiteral("无法加载 fwpuclnt.dll：%1").arg(win32ErrorText(GetLastError()));
            }
            return false;
        }

        HMODULE moduleHandle = g_fwpuclntModule;
        g_wfpApi.engineOpen = procAddress<WfpApi::FwpmEngineOpen0Fn>(moduleHandle, "FwpmEngineOpen0");
        g_wfpApi.engineClose = procAddress<WfpApi::FwpmEngineClose0Fn>(moduleHandle, "FwpmEngineClose0");
        g_wfpApi.engineSetOption = procAddress<WfpApi::FwpmEngineSetOption0Fn>(moduleHandle, "FwpmEngineSetOption0");
        g_wfpApi.freeMemory = procAddress<WfpApi::FwpmFreeMemory0Fn>(moduleHandle, "FwpmFreeMemory0");
        g_wfpApi.filterGetById = procAddress<WfpApi::FwpmFilterGetById0Fn>(moduleHandle, "FwpmFilterGetById0");
        g_wfpApi.eventCreateEnumHandle =
            procAddress<WfpApi::FwpmNetEventCreateEnumHandle0Fn>(moduleHandle, "FwpmNetEventCreateEnumHandle0");
        g_wfpApi.eventDestroyEnumHandle =
            procAddress<WfpApi::FwpmNetEventDestroyEnumHandle0Fn>(moduleHandle, "FwpmNetEventDestroyEnumHandle0");
        g_wfpApi.eventEnum = procAddress<WfpApi::FwpmNetEventEnumGenericFn>(moduleHandle, "FwpmNetEventEnum5");
        if (g_wfpApi.eventEnum == nullptr)
        {
            g_wfpApi.eventEnum = procAddress<WfpApi::FwpmNetEventEnumGenericFn>(moduleHandle, "FwpmNetEventEnum4");
        }
        if (g_wfpApi.eventEnum == nullptr)
        {
            g_wfpApi.eventEnum = procAddress<WfpApi::FwpmNetEventEnumGenericFn>(moduleHandle, "FwpmNetEventEnum3");
        }

        g_wfpApi.eventSubscribe = procAddress<WfpApi::FwpmNetEventSubscribeGenericFn>(moduleHandle, "FwpmNetEventSubscribe4");
        if (g_wfpApi.eventSubscribe == nullptr)
        {
            g_wfpApi.eventSubscribe = procAddress<WfpApi::FwpmNetEventSubscribeGenericFn>(moduleHandle, "FwpmNetEventSubscribe3");
        }
        g_wfpApi.eventUnsubscribe =
            procAddress<WfpApi::FwpmNetEventUnsubscribe0Fn>(moduleHandle, "FwpmNetEventUnsubscribe0");

        if (g_wfpApi.engineOpen == nullptr
            || g_wfpApi.engineClose == nullptr
            || g_wfpApi.engineSetOption == nullptr
            || g_wfpApi.freeMemory == nullptr
            || g_wfpApi.filterGetById == nullptr
            || g_wfpApi.eventCreateEnumHandle == nullptr
            || g_wfpApi.eventDestroyEnumHandle == nullptr
            || g_wfpApi.eventEnum == nullptr
            || g_wfpApi.eventSubscribe == nullptr
            || g_wfpApi.eventUnsubscribe == nullptr)
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = QStringLiteral("fwpuclnt.dll 缺少必要的 WFP 导出，当前系统不支持该防火墙事件视图。");
            }
            return false;
        }

        g_wfpApiReady = true;
        return true;
    }

    // openWfpEngineShared 作用：
    // - 输入：是否启用事件收集、engine 句柄输出、错误文本输出；
    // - 处理：打开 BFE engine，必要时写入全局 net event 采集开关；两者都是到 BFE 的
    //         RPC/策略提交，必须在后台线程调用；
    // - 返回：成功时 true。
    bool openWfpEngineShared(const bool enableCollection, HANDLE* engineHandleOut, QString* errorTextOut)
    {
        if (engineHandleOut == nullptr)
        {
            return false;
        }
        *engineHandleOut = nullptr;
        if (!ensureWfpApiLoadedShared(errorTextOut))
        {
            return false;
        }

        FWPM_SESSION0 session{};
        session.displayData.name = const_cast<wchar_t*>(L"KswordFirewallMonitor");
        session.displayData.description = const_cast<wchar_t*>(L"Ksword WFP firewall event monitor");
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;

        HANDLE engineHandle = nullptr;
        DWORD status = g_wfpApi.engineOpen(nullptr, RPC_C_AUTHN_DEFAULT, nullptr, &session, &engineHandle);
        if (status != ERROR_SUCCESS)
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = QStringLiteral("打开 BFE/WFP engine 失败：%1。防火墙事件通常需要管理员权限。")
                    .arg(win32ErrorText(status));
            }
            return false;
        }

        if (enableCollection)
        {
            FWP_VALUE0 value{};
            value.type = FWP_UINT32;
            value.uint32 = TRUE;
            status = g_wfpApi.engineSetOption(engineHandle, FWPM_ENGINE_COLLECT_NET_EVENTS, &value);
            if (status != ERROR_SUCCESS)
            {
                g_wfpApi.engineClose(engineHandle);
                if (errorTextOut != nullptr)
                {
                    *errorTextOut = QStringLiteral("开启 WFP net event collection 失败：%1。请以管理员运行。")
                        .arg(win32ErrorText(status));
                }
                return false;
            }

            value.type = FWP_UINT32;
            value.uint32 = FWPM_NET_EVENT_KEYWORD_INBOUND_MCAST
                | FWPM_NET_EVENT_KEYWORD_INBOUND_BCAST
                | FWPM_NET_EVENT_KEYWORD_CAPABILITY_DROP
                | FWPM_NET_EVENT_KEYWORD_CAPABILITY_ALLOW
                | FWPM_NET_EVENT_KEYWORD_CLASSIFY_ALLOW;
            g_wfpApi.engineSetOption(engineHandle, FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS, &value);
        }

        *engineHandleOut = engineHandle;
        return true;
    }

    // closeWfpEngineShared 作用：
    // - 输入：engine 句柄、是否关闭事件收集；
    // - 处理：可选复位全局事件采集开关并关闭 engine；
    // - 返回：无。
    void closeWfpEngineShared(HANDLE engineHandle, const bool disableCollection)
    {
        if (engineHandle == nullptr || g_wfpApi.engineClose == nullptr)
        {
            return;
        }
        if (disableCollection && g_wfpApi.engineSetOption != nullptr)
        {
            FWP_VALUE0 value{};
            value.type = FWP_UINT32;
            value.uint32 = FALSE;
            g_wfpApi.engineSetOption(engineHandle, FWPM_ENGINE_COLLECT_NET_EVENTS, &value);
        }
        g_wfpApi.engineClose(engineHandle);
    }

    // convertWfpEventToEntryShared 作用：
    // - 输入：FWPM_NET_EVENT 指针、engine 句柄；
    // - 处理：提取动作、方向、地址、端口、协议、规则名等字段；主机名只查进程级缓存，
    //         绝不在这里做同步反向 DNS，否则枚举主链路和 WFP 回调线程都会被 DNS 拖住；
    // - 返回：可显示事件。
    NetworkFirewallPage::FirewallEventEntry convertWfpEventToEntryShared(
        const void* wfpEventPointer,
        HANDLE engineHandle)
    {
        NetworkFirewallPage::FirewallEventEntry entry;
        const FWPM_NET_EVENT5* eventPointer = static_cast<const FWPM_NET_EVENT5*>(wfpEventPointer);
        if (eventPointer == nullptr)
        {
            return entry;
        }

        entry.actionText = actionText(eventPointer->type);
        entry.isDrop = isDropEvent(eventPointer->type);
        entry.descriptionText = entry.actionText;
        entry.timestampText = fileTimeToText(eventPointer->header.timeStamp);
        entry.protocolText = (eventPointer->header.flags & FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET) != 0
            ? protocolText(eventPointer->header.ipProtocol)
            : QString();
        entry.localAddressText = addressTextFromHeader(eventPointer->header, true);
        entry.localPortText = portTextFromHeader(eventPointer->header, true);
        entry.remoteAddressText = addressTextFromHeader(eventPointer->header, false);
        entry.remotePortText = portTextFromHeader(eventPointer->header, false);
        entry.applicationPathText = appPathFromHeader(eventPointer->header);
        entry.nameText = appNameFromHeader(eventPointer->header);
        if (entry.nameText.isEmpty())
        {
            entry.nameText = entry.actionText;
        }

        UINT64 filterId = 0;
        UINT32 rawDirection = 0;
        switch (eventPointer->type)
        {
        case FWPM_NET_EVENT_TYPE_CLASSIFY_DROP:
            if (eventPointer->classifyDrop != nullptr)
            {
                filterId = eventPointer->classifyDrop->filterId;
                rawDirection = eventPointer->classifyDrop->msFwpDirection;
            }
            break;
        case FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW:
            if (eventPointer->classifyAllow != nullptr)
            {
                filterId = eventPointer->classifyAllow->filterId;
                rawDirection = eventPointer->classifyAllow->msFwpDirection;
            }
            break;
        case FWPM_NET_EVENT_TYPE_CAPABILITY_DROP:
            if (eventPointer->capabilityDrop != nullptr)
            {
                filterId = eventPointer->capabilityDrop->filterId;
                rawDirection = FWP_DIRECTION_OUTBOUND;
            }
            break;
        case FWPM_NET_EVENT_TYPE_CAPABILITY_ALLOW:
            if (eventPointer->capabilityAllow != nullptr)
            {
                filterId = eventPointer->capabilityAllow->filterId;
                rawDirection = FWP_DIRECTION_OUTBOUND;
            }
            break;
        case FWPM_NET_EVENT_TYPE_CLASSIFY_DROP_MAC:
            if (eventPointer->classifyDropMac != nullptr)
            {
                filterId = eventPointer->classifyDropMac->filterId;
                rawDirection = eventPointer->classifyDropMac->msFwpDirection;
            }
            break;
        case FWPM_NET_EVENT_TYPE_IPSEC_KERNEL_DROP:
            if (eventPointer->ipsecDrop != nullptr)
            {
                filterId = eventPointer->ipsecDrop->filterId;
                rawDirection = static_cast<UINT32>(eventPointer->ipsecDrop->direction);
            }
            break;
        default:
            break;
        }
        entry.directionText = directionText(rawDirection);

        if (filterId != 0 && engineHandle != nullptr && g_wfpApi.filterGetById != nullptr)
        {
            FWPM_FILTER0* filterPointer = nullptr;
            if (g_wfpApi.filterGetById(engineHandle, filterId, &filterPointer) == ERROR_SUCCESS
                && filterPointer != nullptr)
            {
                if (filterPointer->displayData.name != nullptr)
                {
                    entry.ruleText = QString::fromWCharArray(filterPointer->displayData.name);
                }
                if (filterPointer->displayData.description != nullptr)
                {
                    entry.descriptionText = QString::fromWCharArray(filterPointer->displayData.description);
                }
                g_wfpApi.freeMemory(reinterpret_cast<void**>(&filterPointer));
            }
            if (entry.ruleText.isEmpty())
            {
                entry.ruleText = QStringLiteral("FilterId=%1").arg(filterId);
            }
        }

        (void)lookupCachedHostnameText(entry.localAddressText, &entry.localHostText);
        (void)lookupCachedHostnameText(entry.remoteAddressText, &entry.remoteHostText);
        return entry;
    }

    // enumerateHistoryWithEngineShared 作用：
    // - 输入：已打开的 engine 句柄、取消位（页面析构）、错误文本输出、
    //         用户停止标记（可为空）、已读条数回调（可为空，在调用线程执行）；
    // - 处理：分批调用 FwpmNetEventEnum*，每批和每条事件前都检查取消位与停止标记，
    //         保证页面析构或用户停止时能立即收敛；每批结束后报告一次已读条数；
    // - 返回：事件列表；用户停止时返回已读取的部分。
    std::vector<NetworkFirewallPage::FirewallEventEntry> enumerateHistoryWithEngineShared(
        HANDLE engineHandle,
        const std::atomic_bool* cancelFlag,
        QString* errorTextOut,
        const std::atomic_bool* userStopFlag = nullptr,
        const std::function<void(qint64)>& progressCallback = {})
    {
        std::vector<NetworkFirewallPage::FirewallEventEntry> resultList;
        if (engineHandle == nullptr)
        {
            return resultList;
        }

        // stopRequested：页面析构的取消位或用户停止标记任一置位即停止读取。
        const auto stopRequested = [cancelFlag, userStopFlag]() -> bool
        {
            return (cancelFlag != nullptr && cancelFlag->load())
                || (userStopFlag != nullptr && userStopFlag->load());
        };

        FWPM_NET_EVENT_ENUM_TEMPLATE0 enumTemplate{};
        HANDLE enumHandle = nullptr;
        DWORD status = g_wfpApi.eventCreateEnumHandle(engineHandle, &enumTemplate, &enumHandle);
        if (status != ERROR_SUCCESS)
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = QStringLiteral("创建 WFP 事件枚举句柄失败：%1").arg(win32ErrorText(status));
            }
            return resultList;
        }

        while (!stopRequested())
        {
            void** entries = nullptr;
            UINT32 count = 0;
            status = g_wfpApi.eventEnum(engineHandle, enumHandle, 256, &entries, &count);
            if (status != ERROR_SUCCESS)
            {
                if (errorTextOut != nullptr)
                {
                    *errorTextOut = QStringLiteral("枚举 WFP 事件失败：%1").arg(win32ErrorText(status));
                }
                break;
            }
            if (count == 0 || entries == nullptr)
            {
                if (entries != nullptr)
                {
                    g_wfpApi.freeMemory(reinterpret_cast<void**>(&entries));
                }
                break;
            }

            for (UINT32 index = 0; index < count; ++index)
            {
                if (stopRequested())
                {
                    break;
                }
                if (entries[index] != nullptr)
                {
                    resultList.push_back(convertWfpEventToEntryShared(entries[index], engineHandle));
                }
            }
            g_wfpApi.freeMemory(reinterpret_cast<void**>(&entries));

            // 每批结束报告已读条数；回调自己负责节流与回投。
            if (progressCallback)
            {
                progressCallback(static_cast<qint64>(resultList.size()));
            }
            if (resultList.size() >= static_cast<std::size_t>(kMaximumDisplayedFirewallEvents))
            {
                break;
            }
        }

        g_wfpApi.eventDestroyEnumHandle(engineHandle, enumHandle);
        std::reverse(resultList.begin(), resultList.end());
        return resultList;
    }

    // FirewallRuleEnumerationProgress：规则枚举进度回调（在枚举线程调用）。
    // - 参数：已读取条数、规则总数（INetFwRules::get_Count 失败时为 0）；
    // - 返回：true 继续枚举；false 表示调用方要求立即停止（用户停止或页面析构）。
    using FirewallRuleEnumerationProgress = std::function<bool(qint64, qint64)>;

    // enumerateFirewallRulesSnapshotShared 作用：
    // - 输入：错误文本输出、可选的进度回调；
    // - 处理：在调用线程内自行初始化 COM，全量枚举系统防火墙规则并按名称排序；
    //         先读规则总数，再逐条报告进度，回调返回 false 时提前结束；
    // - 返回：规则列表（提前结束时为已读取的部分），失败时通过 errorTextOut 返回错误。
    std::vector<NetworkFirewallPage::FirewallRuleEntry> enumerateFirewallRulesSnapshotShared(
        QString* errorTextOut,
        const FirewallRuleEnumerationProgress& progressCallback = {})
    {
        std::vector<NetworkFirewallPage::FirewallRuleEntry> resultList;
        ScopedComInitialize comInitializer(COINIT_APARTMENTTHREADED);
        if (!comInitializer.succeeded())
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = QStringLiteral("初始化 COM 失败：0x%1")
                    .arg(static_cast<unsigned long>(comInitializer.result()), 0, 16);
            }
            return resultList;
        }

        INetFwPolicy2* policyPointer = nullptr;
        HRESULT result = CoCreateInstance(
            __uuidof(NetFwPolicy2),
            nullptr,
            CLSCTX_INPROC_SERVER,
            __uuidof(INetFwPolicy2),
            reinterpret_cast<void**>(&policyPointer));
        if (FAILED(result) || policyPointer == nullptr)
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = QStringLiteral("创建 INetFwPolicy2 失败：0x%1")
                    .arg(static_cast<unsigned long>(result), 0, 16);
            }
            return resultList;
        }

        INetFwRules* rulesPointer = nullptr;
        result = policyPointer->get_Rules(&rulesPointer);
        if (FAILED(result) || rulesPointer == nullptr)
        {
            releaseComPointer(policyPointer);
            if (errorTextOut != nullptr)
            {
                *errorTextOut = QStringLiteral("获取防火墙规则集合失败：0x%1")
                    .arg(static_cast<unsigned long>(result), 0, 16);
            }
            return resultList;
        }

        IUnknown* enumUnknownPointer = nullptr;
        result = rulesPointer->get__NewEnum(&enumUnknownPointer);
        if (FAILED(result) || enumUnknownPointer == nullptr)
        {
            releaseComPointer(rulesPointer);
            releaseComPointer(policyPointer);
            if (errorTextOut != nullptr)
            {
                *errorTextOut = QStringLiteral("获取规则枚举器失败：0x%1")
                    .arg(static_cast<unsigned long>(result), 0, 16);
            }
            return resultList;
        }

        IEnumVARIANT* enumVariantPointer = nullptr;
        result = enumUnknownPointer->QueryInterface(IID_IEnumVARIANT, reinterpret_cast<void**>(&enumVariantPointer));
        releaseComPointer(enumUnknownPointer);
        if (FAILED(result) || enumVariantPointer == nullptr)
        {
            releaseComPointer(rulesPointer);
            releaseComPointer(policyPointer);
            if (errorTextOut != nullptr)
            {
                *errorTextOut = QStringLiteral("转换规则枚举器失败：0x%1")
                    .arg(static_cast<unsigned long>(result), 0, 16);
            }
            return resultList;
        }

        // 规则总数：用于确定进度；读取失败时按总数未知（0）报告。
        long ruleCount = 0;
        if (FAILED(rulesPointer->get_Count(&ruleCount)) || ruleCount < 0)
        {
            ruleCount = 0;
        }
        qint64 visitedCount = 0; // visitedCount：已从枚举器取出的规则条数（含无法转换的条目）。

        while (true)
        {
            // 每取一条之前报告进度并询问是否继续；回调负责节流，不会每条都打扰 UI 线程。
            if (progressCallback && !progressCallback(visitedCount, static_cast<qint64>(ruleCount)))
            {
                break;
            }

            ScopedVariant currentVariant;
            ULONG fetchedCount = 0;
            result = enumVariantPointer->Next(1, currentVariant.get(), &fetchedCount);
            if (result != S_OK || fetchedCount == 0)
            {
                break;
            }
            ++visitedCount;
            if (currentVariant.get()->vt != VT_DISPATCH || currentVariant.get()->pdispVal == nullptr)
            {
                continue;
            }

            INetFwRule* rulePointer = nullptr;
            result = currentVariant.get()->pdispVal->QueryInterface(__uuidof(INetFwRule), reinterpret_cast<void**>(&rulePointer));
            if (FAILED(result) || rulePointer == nullptr)
            {
                continue;
            }

            NetworkFirewallPage::FirewallRuleEntry ruleEntry;
            ScopedBstr nameText;
            ScopedBstr descriptionText;
            ScopedBstr applicationText;
            ScopedBstr serviceText;
            ScopedBstr localPortsText;
            ScopedBstr remotePortsText;
            ScopedBstr localAddressesText;
            ScopedBstr remoteAddressesText;
            ScopedBstr groupingText;
            VARIANT_BOOL enabledValue = VARIANT_FALSE;
            long protocolValue = 0;
            long directionValue = 0;
            long profilesValue = 0;
            NET_FW_ACTION actionValue = NET_FW_ACTION_BLOCK;

            rulePointer->get_Name(nameText.put());
            rulePointer->get_Description(descriptionText.put());
            rulePointer->get_ApplicationName(applicationText.put());
            rulePointer->get_ServiceName(serviceText.put());
            rulePointer->get_LocalPorts(localPortsText.put());
            rulePointer->get_RemotePorts(remotePortsText.put());
            rulePointer->get_LocalAddresses(localAddressesText.put());
            rulePointer->get_RemoteAddresses(remoteAddressesText.put());
            rulePointer->get_Grouping(groupingText.put());
            rulePointer->get_Enabled(&enabledValue);
            rulePointer->get_Protocol(&protocolValue);
            rulePointer->get_Direction(reinterpret_cast<NET_FW_RULE_DIRECTION*>(&directionValue));
            rulePointer->get_Profiles(&profilesValue);
            rulePointer->get_Action(&actionValue);

            ruleEntry.nameText = rawTextOrEmpty(qStringFromBstr(nameText.get()));
            ruleEntry.descriptionText = rawTextOrEmpty(qStringFromBstr(descriptionText.get()));
            ruleEntry.applicationText = rawTextOrEmpty(qStringFromBstr(applicationText.get()));
            ruleEntry.serviceText = rawTextOrEmpty(qStringFromBstr(serviceText.get()));
            ruleEntry.localPortsText = rawTextOrEmpty(qStringFromBstr(localPortsText.get()));
            ruleEntry.remotePortsText = rawTextOrEmpty(qStringFromBstr(remotePortsText.get()));
            ruleEntry.localAddressesText = rawTextOrEmpty(qStringFromBstr(localAddressesText.get()));
            ruleEntry.remoteAddressesText = rawTextOrEmpty(qStringFromBstr(remoteAddressesText.get()));
            ruleEntry.groupingText = rawTextOrEmpty(qStringFromBstr(groupingText.get()));
            ruleEntry.enabled = enabledValue == VARIANT_TRUE;
            ruleEntry.protocolValue = protocolValue;
            ruleEntry.directionValue = directionValue;
            ruleEntry.profilesValue = profilesValue;
            ruleEntry.actionValue = static_cast<long>(actionValue);

            // ICMP 类型与代码只对 ICMPv4/ICMPv6 规则读取，其它协议不多做一次 COM 调用。
            if (isFirewallIcmpProtocol(protocolValue))
            {
                ScopedBstr icmpTypesText;
                rulePointer->get_IcmpTypesAndCodes(icmpTypesText.put());
                ruleEntry.icmpTypesText = rawTextOrEmpty(qStringFromBstr(icmpTypesText.get()));
            }
            ruleEntry.protocolText = firewallRuleProtocolText(ruleEntry.protocolValue);
            ruleEntry.directionText = firewallRuleDirectionText(ruleEntry.directionValue);
            ruleEntry.actionText = firewallRuleActionText(ruleEntry.actionValue);
            ruleEntry.profilesText = firewallProfilesText(ruleEntry.profilesValue);
            ruleEntry.fingerprintText = composeRuleFingerprint(
                ruleEntry.nameText,
                ruleEntry.applicationText,
                ruleEntry.serviceText,
                ruleEntry.localPortsText,
                ruleEntry.remotePortsText,
                ruleEntry.localAddressesText,
                ruleEntry.remoteAddressesText,
                ruleEntry.protocolValue,
                ruleEntry.directionValue,
                ruleEntry.actionValue,
                ruleEntry.profilesValue);
            resultList.push_back(std::move(ruleEntry));
            releaseComPointer(rulePointer);
        }

        releaseComPointer(enumVariantPointer);
        releaseComPointer(rulesPointer);
        releaseComPointer(policyPointer);

        std::sort(
            resultList.begin(),
            resultList.end(),
            [](const NetworkFirewallPage::FirewallRuleEntry& leftEntry,
               const NetworkFirewallPage::FirewallRuleEntry& rightEntry)
            {
                const int nameCompare = QString::compare(leftEntry.nameText, rightEntry.nameText, Qt::CaseInsensitive);
                if (nameCompare != 0)
                {
                    return nameCompare < 0;
                }
                return QString::compare(leftEntry.applicationText, rightEntry.applicationText, Qt::CaseInsensitive) < 0;
            });
        return resultList;
    }

    // firewallRuleNameOf 作用：
    // - 输入：一条系统规则；
    // - 处理：只读取规则名，供全量枚举时先做名称短路；
    // - 返回：规则名。
    QString firewallRuleNameOf(INetFwRule* rulePointer)
    {
        if (rulePointer == nullptr)
        {
            return QString();
        }
        ScopedBstr nameText;
        rulePointer->get_Name(nameText.put());
        return rawTextOrEmpty(qStringFromBstr(nameText.get()));
    }

    // firewallRuleFingerprintOf 作用：
    // - 输入：一条系统规则；
    // - 处理：读取参与匹配的 11 个属性并拼出指纹；
    // - 返回：规则指纹。
    QString firewallRuleFingerprintOf(INetFwRule* rulePointer)
    {
        if (rulePointer == nullptr)
        {
            return QString();
        }

        ScopedBstr nameText;
        ScopedBstr applicationText;
        ScopedBstr serviceText;
        ScopedBstr localPortsText;
        ScopedBstr remotePortsText;
        ScopedBstr localAddressesText;
        ScopedBstr remoteAddressesText;
        long protocolValue = 0;
        long directionValue = 0;
        long profilesValue = 0;
        NET_FW_ACTION actionValue = NET_FW_ACTION_BLOCK;

        rulePointer->get_Name(nameText.put());
        rulePointer->get_ApplicationName(applicationText.put());
        rulePointer->get_ServiceName(serviceText.put());
        rulePointer->get_LocalPorts(localPortsText.put());
        rulePointer->get_RemotePorts(remotePortsText.put());
        rulePointer->get_LocalAddresses(localAddressesText.put());
        rulePointer->get_RemoteAddresses(remoteAddressesText.put());
        rulePointer->get_Protocol(&protocolValue);
        rulePointer->get_Direction(reinterpret_cast<NET_FW_RULE_DIRECTION*>(&directionValue));
        rulePointer->get_Profiles(&profilesValue);
        rulePointer->get_Action(&actionValue);

        return composeRuleFingerprint(
            rawTextOrEmpty(qStringFromBstr(nameText.get())),
            rawTextOrEmpty(qStringFromBstr(applicationText.get())),
            rawTextOrEmpty(qStringFromBstr(serviceText.get())),
            rawTextOrEmpty(qStringFromBstr(localPortsText.get())),
            rawTextOrEmpty(qStringFromBstr(remotePortsText.get())),
            rawTextOrEmpty(qStringFromBstr(localAddressesText.get())),
            rawTextOrEmpty(qStringFromBstr(remoteAddressesText.get())),
            protocolValue,
            directionValue,
            static_cast<long>(actionValue),
            profilesValue);
    }

    // acquireFirewallRuleByFingerprint 作用：
    // - 输入：规则集合、目标规则名、目标规则指纹；
    // - 处理：先用 INetFwRules::Item 按名直取候选，指纹一致就直接命中；只有同名多条
    //         或指纹不符时才退化成全量枚举，且枚举时先读 Name 短路，避免对系统里
    //         上千条规则每条都读满 11 个属性；
    // - 返回：命中的规则指针（调用方负责 Release），未命中返回 nullptr。
    INetFwRule* acquireFirewallRuleByFingerprint(
        INetFwRules* rulesPointer,
        const QString& ruleNameText,
        const QString& fingerprintText)
    {
        if (rulesPointer == nullptr)
        {
            return nullptr;
        }

        if (!ruleNameText.isEmpty())
        {
            ScopedBstr ruleNameBstr(bstrFromQString(ruleNameText));
            INetFwRule* candidateRulePointer = nullptr;
            if (ruleNameBstr.get() != nullptr
                && SUCCEEDED(rulesPointer->Item(ruleNameBstr.get(), &candidateRulePointer))
                && candidateRulePointer != nullptr)
            {
                if (firewallRuleFingerprintOf(candidateRulePointer) == fingerprintText)
                {
                    return candidateRulePointer;
                }
                releaseComPointer(candidateRulePointer);
            }
        }

        IUnknown* enumUnknownPointer = nullptr;
        if (FAILED(rulesPointer->get__NewEnum(&enumUnknownPointer)) || enumUnknownPointer == nullptr)
        {
            return nullptr;
        }

        IEnumVARIANT* enumVariantPointer = nullptr;
        const HRESULT queryResult =
            enumUnknownPointer->QueryInterface(IID_IEnumVARIANT, reinterpret_cast<void**>(&enumVariantPointer));
        releaseComPointer(enumUnknownPointer);
        if (FAILED(queryResult) || enumVariantPointer == nullptr)
        {
            return nullptr;
        }

        INetFwRule* matchedRulePointer = nullptr;
        while (true)
        {
            ScopedVariant currentVariant;
            ULONG fetchedCount = 0;
            if (enumVariantPointer->Next(1, currentVariant.get(), &fetchedCount) != S_OK || fetchedCount == 0)
            {
                break;
            }
            if (currentVariant.get()->vt != VT_DISPATCH || currentVariant.get()->pdispVal == nullptr)
            {
                continue;
            }

            INetFwRule* rulePointer = nullptr;
            if (FAILED(currentVariant.get()->pdispVal->QueryInterface(
                    __uuidof(INetFwRule),
                    reinterpret_cast<void**>(&rulePointer)))
                || rulePointer == nullptr)
            {
                continue;
            }

            if (!ruleNameText.isEmpty() && firewallRuleNameOf(rulePointer) != ruleNameText)
            {
                releaseComPointer(rulePointer);
                continue;
            }
            if (firewallRuleFingerprintOf(rulePointer) == fingerprintText)
            {
                matchedRulePointer = rulePointer;
                break;
            }
            releaseComPointer(rulePointer);
        }

        releaseComPointer(enumVariantPointer);
        return matchedRulePointer;
    }

    // openFirewallRuleCollection 作用：
    // - 输入：策略对象输出、规则集合输出、错误文本输出；
    // - 处理：创建 INetFwPolicy2 并取出规则集合，失败时统一填充错误文本；
    // - 返回：成功时 true，调用方负责 Release 两个出参。
    bool openFirewallRuleCollection(
        INetFwPolicy2** policyPointerOut,
        INetFwRules** rulesPointerOut,
        QString* errorTextOut)
    {
        if (policyPointerOut == nullptr || rulesPointerOut == nullptr)
        {
            return false;
        }
        *policyPointerOut = nullptr;
        *rulesPointerOut = nullptr;

        INetFwPolicy2* policyPointer = nullptr;
        HRESULT result = CoCreateInstance(
            __uuidof(NetFwPolicy2),
            nullptr,
            CLSCTX_INPROC_SERVER,
            __uuidof(INetFwPolicy2),
            reinterpret_cast<void**>(&policyPointer));
        if (FAILED(result) || policyPointer == nullptr)
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = QStringLiteral("创建 INetFwPolicy2 失败：0x%1")
                    .arg(static_cast<unsigned long>(result), 0, 16);
            }
            return false;
        }

        INetFwRules* rulesPointer = nullptr;
        result = policyPointer->get_Rules(&rulesPointer);
        if (FAILED(result) || rulesPointer == nullptr)
        {
            releaseComPointer(policyPointer);
            if (errorTextOut != nullptr)
            {
                *errorTextOut = QStringLiteral("获取规则集合失败：0x%1")
                    .arg(static_cast<unsigned long>(result), 0, 16);
            }
            return false;
        }

        *policyPointerOut = policyPointer;
        *rulesPointerOut = rulesPointer;
        return true;
    }

    // updateFirewallRuleInSystemShared 作用：
    // - 输入：原规则名、原指纹、新规则内容、错误文本输出；
    // - 处理：在调用线程内自行初始化 COM，定位目标规则后逐字段写回；
    // - 返回：写回成功时 true。
    bool updateFirewallRuleInSystemShared(
        const QString& originalNameText,
        const QString& originalFingerprintText,
        const NetworkFirewallPage::FirewallRuleEntry& updatedRuleEntry,
        QString* errorTextOut)
    {
        ScopedComInitialize comInitializer(COINIT_APARTMENTTHREADED);
        if (!comInitializer.succeeded())
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = QStringLiteral("初始化 COM 失败：0x%1")
                    .arg(static_cast<unsigned long>(comInitializer.result()), 0, 16);
            }
            return false;
        }

        INetFwPolicy2* policyPointer = nullptr;
        INetFwRules* rulesPointer = nullptr;
        if (!openFirewallRuleCollection(&policyPointer, &rulesPointer, errorTextOut))
        {
            return false;
        }

        INetFwRule* rulePointer = acquireFirewallRuleByFingerprint(rulesPointer, originalNameText, originalFingerprintText);
        if (rulePointer == nullptr)
        {
            releaseComPointer(rulesPointer);
            releaseComPointer(policyPointer);
            if (errorTextOut != nullptr)
            {
                *errorTextOut = QStringLiteral("未找到要编辑的防火墙规则，规则可能已被外部修改。");
            }
            return false;
        }

        ScopedBstr updatedNameText(bstrFromQString(updatedRuleEntry.nameText));
        ScopedBstr updatedDescriptionText(bstrFromQString(updatedRuleEntry.descriptionText));
        ScopedBstr updatedApplicationText(bstrFromQString(updatedRuleEntry.applicationText));
        ScopedBstr updatedServiceText(bstrFromQString(updatedRuleEntry.serviceText));
        ScopedBstr updatedLocalPortsText(bstrFromQString(updatedRuleEntry.localPortsText));
        ScopedBstr updatedRemotePortsText(bstrFromQString(updatedRuleEntry.remotePortsText));
        ScopedBstr updatedLocalAddressesText(bstrFromQString(updatedRuleEntry.localAddressesText));
        ScopedBstr updatedRemoteAddressesText(bstrFromQString(updatedRuleEntry.remoteAddressesText));
        ScopedBstr updatedGroupingText(bstrFromQString(updatedRuleEntry.groupingText));

        HRESULT result = rulePointer->put_Name(updatedNameText.get());
        if (SUCCEEDED(result))
        {
            result = rulePointer->put_Description(updatedDescriptionText.get());
        }
        if (SUCCEEDED(result))
        {
            result = rulePointer->put_ApplicationName(updatedApplicationText.get());
        }
        if (SUCCEEDED(result))
        {
            result = rulePointer->put_ServiceName(updatedServiceText.get());
        }
        if (SUCCEEDED(result))
        {
            result = rulePointer->put_Protocol(updatedRuleEntry.protocolValue);
        }
        if (SUCCEEDED(result))
        {
            result = rulePointer->put_LocalPorts(updatedLocalPortsText.get());
        }
        if (SUCCEEDED(result))
        {
            result = rulePointer->put_RemotePorts(updatedRemotePortsText.get());
        }
        // ICMP 规则写回类型与代码：只在有值时写入（编辑器把“清空原有值”提交为“*”）；
        // 留空表示保持系统当前值，其它协议不触碰该字段，与加入此字段前的写入序列一致。
        if (SUCCEEDED(result)
            && isFirewallIcmpProtocol(updatedRuleEntry.protocolValue)
            && !updatedRuleEntry.icmpTypesText.trimmed().isEmpty())
        {
            ScopedBstr updatedIcmpTypesText(bstrFromQString(updatedRuleEntry.icmpTypesText));
            result = rulePointer->put_IcmpTypesAndCodes(updatedIcmpTypesText.get());
        }
        if (SUCCEEDED(result))
        {
            result = rulePointer->put_LocalAddresses(updatedLocalAddressesText.get());
        }
        if (SUCCEEDED(result))
        {
            result = rulePointer->put_RemoteAddresses(updatedRemoteAddressesText.get());
        }
        if (SUCCEEDED(result))
        {
            result = rulePointer->put_Grouping(updatedGroupingText.get());
        }
        if (SUCCEEDED(result))
        {
            result = rulePointer->put_Direction(static_cast<NET_FW_RULE_DIRECTION>(updatedRuleEntry.directionValue));
        }
        if (SUCCEEDED(result))
        {
            result = rulePointer->put_Profiles(updatedRuleEntry.profilesValue);
        }
        if (SUCCEEDED(result))
        {
            result = rulePointer->put_Action(static_cast<NET_FW_ACTION>(updatedRuleEntry.actionValue));
        }
        if (SUCCEEDED(result))
        {
            result = rulePointer->put_Enabled(updatedRuleEntry.enabled ? VARIANT_TRUE : VARIANT_FALSE);
        }

        releaseComPointer(rulePointer);
        releaseComPointer(rulesPointer);
        releaseComPointer(policyPointer);

        if (FAILED(result))
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = QStringLiteral("更新防火墙规则失败：0x%1")
                    .arg(static_cast<unsigned long>(result), 0, 16);
            }
            return false;
        }
        return true;
    }

    // setFirewallRuleEnabledInSystemShared 作用：
    // - 输入：规则名、规则指纹、目标启用状态、错误文本输出；
    // - 处理：在调用线程内自行初始化 COM，定位目标规则后只写 Enabled；
    // - 返回：写回成功时 true。
    bool setFirewallRuleEnabledInSystemShared(
        const QString& ruleNameText,
        const QString& fingerprintText,
        const bool enabled,
        QString* errorTextOut)
    {
        ScopedComInitialize comInitializer(COINIT_APARTMENTTHREADED);
        if (!comInitializer.succeeded())
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = QStringLiteral("初始化 COM 失败：0x%1")
                    .arg(static_cast<unsigned long>(comInitializer.result()), 0, 16);
            }
            return false;
        }

        INetFwPolicy2* policyPointer = nullptr;
        INetFwRules* rulesPointer = nullptr;
        if (!openFirewallRuleCollection(&policyPointer, &rulesPointer, errorTextOut))
        {
            return false;
        }

        INetFwRule* rulePointer = acquireFirewallRuleByFingerprint(rulesPointer, ruleNameText, fingerprintText);
        if (rulePointer == nullptr)
        {
            releaseComPointer(rulesPointer);
            releaseComPointer(policyPointer);
            if (errorTextOut != nullptr)
            {
                *errorTextOut = QStringLiteral("未找到要更新的防火墙规则，规则可能已被外部修改。");
            }
            return false;
        }

        const HRESULT result = rulePointer->put_Enabled(enabled ? VARIANT_TRUE : VARIANT_FALSE);
        releaseComPointer(rulePointer);
        releaseComPointer(rulesPointer);
        releaseComPointer(policyPointer);

        if (FAILED(result))
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = QStringLiteral("更新规则启用状态失败：0x%1")
                    .arg(static_cast<unsigned long>(result), 0, 16);
            }
            return false;
        }
        return true;
    }

    // deleteFirewallRulesFromSystemShared 作用：
    // - 输入：规则名列表、成功计数输出、错误文本输出、可选的逐条进度回调；
    // - 处理：只创建一次 INetFwPolicy2/INetFwRules，循环 Remove，避免按条数重复建 COM 对象；
    //         每删除一条调用一次 progressCallback(已删除条数, 总条数)，回调在调用线程执行，不得访问控件；
    // - 返回：全部删除成功时 true，中途失败时立即返回并保留已删数量。
    bool deleteFirewallRulesFromSystemShared(
        const QStringList& ruleNameList,
        int* deletedCountOut,
        QString* errorTextOut,
        const std::function<void(int, int)>& progressCallback = {})
    {
        if (deletedCountOut != nullptr)
        {
            *deletedCountOut = 0;
        }

        ScopedComInitialize comInitializer(COINIT_APARTMENTTHREADED);
        if (!comInitializer.succeeded())
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = QStringLiteral("初始化 COM 失败：0x%1")
                    .arg(static_cast<unsigned long>(comInitializer.result()), 0, 16);
            }
            return false;
        }

        INetFwPolicy2* policyPointer = nullptr;
        INetFwRules* rulesPointer = nullptr;
        if (!openFirewallRuleCollection(&policyPointer, &rulesPointer, errorTextOut))
        {
            return false;
        }

        HRESULT result = S_OK;
        int deletedCount = 0;
        // totalCount：本次要删除的规则总数，供进度回调显示“已删除/总数”。
        const int totalCount = static_cast<int>(ruleNameList.size());
        for (const QString& ruleNameText : ruleNameList)
        {
            ScopedBstr ruleNameBstr(bstrFromQString(ruleNameText));
            result = rulesPointer->Remove(ruleNameBstr.get());
            if (FAILED(result))
            {
                break;
            }
            ++deletedCount;
            // 每删完一条报告一次进度；删除不可逆，回调只用于显示，不提供中途停止。
            if (progressCallback)
            {
                progressCallback(deletedCount, totalCount);
            }
        }

        releaseComPointer(rulesPointer);
        releaseComPointer(policyPointer);
        if (deletedCountOut != nullptr)
        {
            *deletedCountOut = deletedCount;
        }

        if (FAILED(result))
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = QStringLiteral("删除防火墙规则失败：0x%1")
                    .arg(static_cast<unsigned long>(result), 0, 16);
            }
            return false;
        }
        return true;
    }

    // kFirewallLiveProgressKey：事件页“启动实时”进度行的登记名。
    const QString kFirewallLiveProgressKey = QStringLiteral("network_firewall_live_progress");
    // kFirewallRuleActionProgressKey：规则页新增/编辑/启停/删除规则进度行的登记名。
    const QString kFirewallRuleActionProgressKey = QStringLiteral("network_firewall_rule_action_progress");

    // startFirewallPageProgress 作用：在防火墙页登记的进度行上开始一次显示。
    // 调用方式：UI 线程提交后台任务前调用；传入页面、登记名、中文阶段源文与总量（<= 0 为忙碌滑块）。
    // 处理：规则串行位与“启动实时”过渡位保证同一进度行同一时刻只有一个使用者，这里不再分配轮次。
    void startFirewallPageProgress(const QWidget* page, const QString& key, const QString& stageText, const qint64 total)
    {
        ks::ui::InlineProgressStrip* const strip = ks::ui::FindInlineProgressStrip(page, key);
        if (strip != nullptr)
        {
            strip->start(stageText, total);
        }
    }

    // updateFirewallPageProgress 作用：更新防火墙页进度行的已完成量与总量；未运行时进度行自身忽略。
    // 调用方式：后台进度经排队回投到 UI 线程后调用。
    void updateFirewallPageProgress(const QWidget* page, const QString& key, const qint64 done, const qint64 total)
    {
        ks::ui::InlineProgressStrip* const strip = ks::ui::FindInlineProgressStrip(page, key);
        if (strip != nullptr)
        {
            strip->setProgress(done, total);
        }
    }

    // finishFirewallPageProgress 作用：结束防火墙页进度行；可以重复调用。
    // 调用方式：结果回到 UI 线程（成功、失败）或提交失败时调用。
    void finishFirewallPageProgress(const QWidget* page, const QString& key)
    {
        ks::ui::InlineProgressStrip* const strip = ks::ui::FindInlineProgressStrip(page, key);
        if (strip != nullptr)
        {
            strip->finish();
        }
    }
}

NetworkFirewallPage::NetworkFirewallPage(QWidget* parent)
    : QWidget(parent)
{
    // 后台任务与页面之间只通过这个握手状态联系，构造时即注册，避免任何任务
    // 在页面还没登记时就去创建状态。
    (void)acquireFirewallAsyncTaskState(this);
    initializeUi();
    initializeConnections();
}

void NetworkFirewallPage::changeEvent(QEvent* event)
{
    QWidget::changeEvent(event);
    if (event != nullptr && event->type() == QEvent::LanguageChange)
    {
        // FlatTableModel localizes on read. The existing model-data opt-out
        // prevents compatibility translation from walking every source cell.
        for (auto* table : {m_eventTable, m_ruleTable})
            if (table)
            {
                table->viewport()->update();
                table->horizontalHeader()->viewport()->update();
            }
        return;
    }
    if (event == nullptr || (event->type() != QEvent::PaletteChange
        && event->type() != QEvent::ApplicationPaletteChange) || m_itemThemeRefreshScheduled)
    {
        return;
    }
    // 切色只更新存量规则的语义画刷，不触发 COM 枚举、CRUD 或规则筛选。
    m_itemThemeRefreshScheduled = true;
    QTimer::singleShot(0, this, [this]() {
        ks::ui::RefreshThemeItemForegrounds(m_ruleTable);
        m_itemThemeRefreshScheduled = false;
    });
}

bool NetworkFirewallPage::eventFilter(QObject* watched, QEvent* event)
{
    if ((watched == m_eventTable || watched == m_ruleTable) && event != nullptr
        && (event->type() == QEvent::Show || event->type() == QEvent::ShowToParent))
    {
        presentPendingFirewallValues();
        if (watched == m_eventTable && m_eventFilterDirty) applyFilterToRows();
        if (watched == m_ruleTable && m_ruleFilterDirty) applyRuleFilterToRows();
    }
    return QWidget::eventFilter(watched, event);
}

NetworkFirewallPage::~NetworkFirewallPage()
{
    // 所有后台任务都只使用文件级函数和入参副本，不触碰页面成员：这里先置取消位
    // 并清空回投 owner，再限时等待在跑任务收敛。等待超时也不死等——任务继续跑到底
    // 同样安全，它们只会发现 owner 已空并放弃回投。
    m_shuttingDown.store(true);
    // 进度行先收起并停止计时器；之后到达的排队进度会因 owner 已清空或仲裁器已关闭而被丢弃。
    if (m_eventProgress) m_eventProgress->shutdown();
    if (m_ruleProgressStrip) m_ruleProgressStrip->finish();
    if (m_eventFilterOperation) m_eventFilterOperation->close();
    if (m_ruleFilterOperation) m_ruleFilterOperation->close();
    if (m_eventSourceOperation) m_eventSourceOperation->close();
    if (m_eventDiffOperation) m_eventDiffOperation->close();
    if (m_ruleDiffOperation) m_ruleDiffOperation->close();
    if (m_eventTable) m_eventTable->removeEventFilter(this);
    if (m_ruleTable)
    {
        m_ruleTable->removeEventFilter(this);
        if (m_ruleTable->selectionModel())
            QObject::disconnect(m_ruleTable->selectionModel(), nullptr, this, nullptr);
    }
    if (m_liveFlushTimer != nullptr)
    {
        m_liveFlushTimer->stop();
    }

    const std::shared_ptr<FirewallAsyncTaskState> taskState = detachFirewallAsyncTaskState(this);
    waitForFirewallAsyncWorkers(taskState, kAsyncWorkerShutdownWaitMilliseconds);

    // 实时订阅的回调上下文就是本页面，必须在对象消亡前同步退订；m_shuttingDown 已置位，
    // stopLiveMonitor 会同步完成 engine 关闭，保证进程退出前复位全局事件采集开关。
    stopLiveMonitor();
    // fwpuclnt.dll 刻意常驻进程不再卸载：detach 的后台任务可能仍在其中执行，
    // 提前 FreeLibrary 会让它们跳进已卸载的代码。
}

void NetworkFirewallPage::requestInitialRefresh()
{
    bool expected = false;
    if (!m_initialRefreshRequested.compare_exchange_strong(expected, true))
    {
        return;
    }

    refreshHistoryAsync(false);
    refreshRulesAsync(false);
}

void NetworkFirewallPage::initializeUi()
{
    m_rootLayout = new QVBoxLayout(this);
    m_rootLayout->setContentsMargins(6, 6, 6, 6);
    m_rootLayout->setSpacing(6);

    // 状态摘要与结果分类共用连续工具面，外围保留页面原有等边留白。
    QWidget* const firewallResults = new QWidget(this);
    auto* const firewallResultsLayout = new QVBoxLayout(firewallResults);
    firewallResultsLayout->setContentsMargins(0, 0, 0, 0);
    firewallResultsLayout->setSpacing(0);
    m_rootLayout->addWidget(firewallResults, 1);
    QWidget* const firewallHeader = new QWidget(firewallResults);
    QHBoxLayout* headerLayout = new QHBoxLayout(firewallHeader);
    headerLayout->setContentsMargins(8, 6, 8, 6);
    headerLayout->setSpacing(8);

    QLabel* titleLabel = new QLabel(QStringLiteral("防火墙"), this);
    titleLabel->setStyleSheet(
        QStringLiteral("font-size:18px;font-weight:700;color:%1;")
        .arg(KswordTheme::TextPrimaryHex()));
    headerLayout->addWidget(titleLabel, 0);

    m_statusLabel = new QLabel(QStringLiteral("正在加载 WFP 事件..."), this);
    m_statusLabel->setStyleSheet(
        QStringLiteral("font-size:13px;color:%1;").arg(KswordTheme::TextSecondaryHex()));
    m_statusLabel->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    headerLayout->addWidget(m_statusLabel, 1);
    firewallResultsLayout->addWidget(firewallHeader, 0);

    m_innerTabWidget = new QTabWidget(this);
    ks::ui::StyleJoinedResultTabs(m_innerTabWidget, firewallHeader);
    firewallResultsLayout->addWidget(m_innerTabWidget, 1);

    initializeEventMonitorUi();
    initializeRuleManagerUi();

    m_liveFlushTimer = new QTimer(this);
    m_liveFlushTimer->setInterval(250);
    ks::ui::BackgroundTaskRegistry::Policy taskPolicy_network_firewall_events;
    taskPolicy_network_firewall_events.canPause = false;
    taskPolicy_network_firewall_events.canChangeInterval = false;
    taskPolicy_network_firewall_events.minimumIntervalMs = 1;
    taskPolicy_network_firewall_events.restriction = QStringLiteral("事件队列必须随会话排空；请使用所属页面的停止入口。");
    // 分组写所属页面（网络），与限制说明里的“所属页面”对应。
    ks::ui::BackgroundTaskRegistry::instance().addTimer(QStringLiteral("network.firewall_events"), QStringLiteral("防火墙事件排空"),
        QStringLiteral("网络"), m_liveFlushTimer, std::move(taskPolicy_network_firewall_events));
}

void NetworkFirewallPage::initializeEventMonitorUi()
{
    m_eventMonitorPage = new QWidget(this);
    QVBoxLayout* pageLayout = new QVBoxLayout(m_eventMonitorPage);
    pageLayout->setContentsMargins(0, 0, 0, 0);
    pageLayout->setSpacing(6);

    // 业务动作与搜索同属一条工具带，表格证据区保持原有伸缩。
    QWidget* const eventToolbar = new QWidget(m_eventMonitorPage);
    ks::ui::StylePrimaryToolbar(eventToolbar);
    // eventToolbarStack：工具带纵向容器，上排为动作行，下排为进度行（默认隐藏不占位）。
    QVBoxLayout* eventToolbarStack = new QVBoxLayout(eventToolbar);
    eventToolbarStack->setContentsMargins(12, 8, 12, 8);
    eventToolbarStack->setSpacing(6);
    QHBoxLayout* toolbarLayout = new QHBoxLayout();
    toolbarLayout->setContentsMargins(0, 0, 0, 0);
    toolbarLayout->setSpacing(8);
    eventToolbarStack->addLayout(toolbarLayout);

    m_refreshHistoryButton = new QPushButton(QStringLiteral("刷新历史"), m_eventMonitorPage);
    // 逐页引导目标：刷新历史事件按钮
    m_refreshHistoryButton->setProperty("ks_tour_target", QStringLiteral("ks_network_firewall_history"));
    // 此动作使用纯色主题，保留页面原有图标、状态和业务连接。
    ks::ui::ApplyFlatButtonTheme(m_refreshHistoryButton, ks::ui::FlatButtonTone::Neutral,
        ks::ui::FlatButtonAppearance::Solid);
    m_refreshHistoryButton->setToolTip(QStringLiteral("枚举当前 BFE 会话可见的 WFP net event 历史记录"));
    toolbarLayout->addWidget(m_refreshHistoryButton, 0);

    m_startLiveButton = new QPushButton(QStringLiteral("启动实时"), m_eventMonitorPage);
    // 逐页引导目标：启动实时监控按钮
    m_startLiveButton->setProperty("ks_tour_target", QStringLiteral("ks_network_firewall_live"));
    // 此动作使用纯色主题，保留页面原有图标、状态和业务连接。
    ks::ui::ApplyFlatButtonTheme(m_startLiveButton, ks::ui::FlatButtonTone::Accent,
        ks::ui::FlatButtonAppearance::Solid);
    m_startLiveButton->setToolTip(QStringLiteral("开启 WFP net event collection 并订阅实时事件，需要管理员权限。"));
    toolbarLayout->addWidget(m_startLiveButton, 0);

    m_stopLiveButton = new QPushButton(QStringLiteral("停止实时"), m_eventMonitorPage);
    // 此动作使用纯色主题，保留页面原有图标、状态和业务连接。
    ks::ui::ApplyFlatButtonTheme(m_stopLiveButton, ks::ui::FlatButtonTone::Neutral,
        ks::ui::FlatButtonAppearance::Solid);
    m_stopLiveButton->setEnabled(false);
    m_stopLiveButton->setToolTip(QStringLiteral("停止实时监控防火墙（WFP）事件"));
    toolbarLayout->addWidget(m_stopLiveButton, 0);

    m_clearButton = new QPushButton(QStringLiteral("清空"), m_eventMonitorPage);
    // 此动作使用纯色主题，保留页面原有图标、状态和业务连接。
    ks::ui::ApplyFlatButtonTheme(m_clearButton, ks::ui::FlatButtonTone::Neutral,
        ks::ui::FlatButtonAppearance::Solid);
    m_clearButton->setToolTip(QStringLiteral("清空下方的防火墙事件列表"));
    toolbarLayout->addWidget(m_clearButton, 0);

    m_searchEdit = new QLineEdit(m_eventMonitorPage);
    ks::ui::StyleSearchField(m_searchEdit);
    m_searchEdit->setPlaceholderText(QStringLiteral("搜索 Name/Action/Rule/地址/端口/协议..."));
    m_searchEdit->setMinimumWidth(240);
    toolbarLayout->addWidget(m_searchEdit, 1);

    m_dropOnlyCheck = new QCheckBox(QStringLiteral("仅 DROP"), m_eventMonitorPage);
    toolbarLayout->addWidget(m_dropOnlyCheck, 0);
    ks::ui::NormalizeToolbarRow(toolbarLayout);

    // 进度行：历史刷新与主机名反查共用，紧贴发起刷新的按钮所在工具带；运行时才显示。
    auto* eventProgressStrip = new ks::ui::InlineProgressStrip(eventToolbar);
    eventProgressStrip->setCancelToolTip(ks::i18n::sourceText(QStringLiteral("停止读取或反查，已得到的结果保留")));
    eventToolbarStack->addWidget(eventProgressStrip);
    // “启动实时”进度行：打开防火墙引擎并订阅事件超过约 400ms 时显示；
    // 单次系统调用无法中途停止，不提供取消；与历史刷新进度行分开，默认隐藏不占位。
    ks::ui::InstallInlineProgressStrip(this, kFirewallLiveProgressKey, eventToolbarStack);
    m_eventProgress = std::make_unique<network_firewall_progress::EventAreaProgress>(eventProgressStrip);
    // 停止反查：清空待反查队列，后台在当前地址完成后结束，已回填的主机名保留。
    const std::weak_ptr<FirewallAsyncTaskState> weakTaskState = acquireFirewallAsyncTaskState(this);
    m_eventProgress->setHostnameStopHandler([weakTaskState]()
    {
        const std::shared_ptr<FirewallAsyncTaskState> taskState = weakTaskState.lock();
        if (!taskState)
        {
            return;
        }
        std::lock_guard<std::mutex> queueGuard(taskState->hostnameQueueMutex);
        taskState->pendingHostnameAddressList.clear();
        taskState->pendingHostnameAddressSet.clear();
    });
    pageLayout->addWidget(eventToolbar, 0);

    // 证据列表保留完整高度；工具色块与画布明确分层。
    ks::ui::StyleWorkspacePage(m_eventMonitorPage);
    m_eventTable = new ks::ui::TableActionTableView(m_eventMonitorPage);
    // 逐页引导目标：防火墙事件列表
    m_eventTable->setProperty("ks_tour_target", QStringLiteral("ks_network_firewall_event_table"));
    // 防火墙事件保留完整取证操作栏。
    ks::ui::SetTableActionBarMode(m_eventTable, ks::ui::TableActionBarMode::Full);
    const QStringList eventHeaders = {
        QStringLiteral("Name"),
        QStringLiteral("Action"),
        QStringLiteral("Direction"),
        QStringLiteral("Rule"),
        QStringLiteral("Description"),
        QStringLiteral("Local address"),
        QStringLiteral("Local port"),
        QStringLiteral("Local host"),
        QStringLiteral("Remote address"),
        QStringLiteral("Remote port"),
        QStringLiteral("Remote host"),
        QStringLiteral("Protocol"),
        QStringLiteral("Timestamp")
        };
    std::vector<FirewallEventModel::ColumnSpec> eventColumns;
    for (const auto& header : eventHeaders) eventColumns.push_back({header});
    m_eventValueModel = new FirewallEventModel(std::move(eventColumns),
        [](const FirewallEventEntry& entry, const int column, const int role) -> QVariant {
            if (role == Qt::DisplayRole || role == Qt::ToolTipRole) return eventColumnText(entry, column);
            if (role == Qt::UserRole) return entry.isDrop;
            if (column == ColumnName && role == Qt::UserRole + 1) return entry.applicationPathText;
            if (column == ColumnName && role == Qt::UserRole + 2) return entry.searchDocumentText;
            return {};
        }, m_eventTable, FirewallEventModel::FlagsResolver{},
        [](const FirewallEventEntry& entry) { return std::to_string(entry.displayIdentity); },
        [](const FirewallEventEntry& a, const FirewallEventEntry& b) {
            return sameFirewallEvent(a, b) ? std::vector<FirewallEventModel::ColumnChange>{}
                : std::vector<FirewallEventModel::ColumnChange>{{0, ColumnCount - 1, {}}};
        });
    auto* eventSort = new network_value_detail::SortProxy(m_eventTable);
    eventSort->setSourceModel(m_eventValueModel);
    eventSort->request = [this]() { m_eventDiffRequestedRevision.reset(); m_eventProjectionDirty = true; presentPendingFirewallValues(); };
    m_eventTable->setProperty("ks_i18n_preserve_model_data", true);
    m_eventTable->setModel(eventSort);
    ks::ui::SetTableRowFilterBusinessOwnership(m_eventTable,
        ks::ui::TableRowFilterBusinessOwnership::ExclusiveSharedIdentity);
    m_eventTable->installEventFilter(this);
    m_eventTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_eventTable->setSelectionMode(QAbstractItemView::ExtendedSelection);
    m_eventTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_eventTable->setAlternatingRowColors(true);
    m_eventTable->verticalHeader()->setVisible(false);
    m_eventTable->horizontalHeader()->setStretchLastSection(false);
    m_eventTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    m_eventTable->setColumnWidth(ColumnName, 150);
    m_eventTable->setColumnWidth(ColumnAction, 125);
    m_eventTable->setColumnWidth(ColumnDirection, 70);
    m_eventTable->setColumnWidth(ColumnRule, 230);
    m_eventTable->setColumnWidth(ColumnDescription, 210);
    m_eventTable->setColumnWidth(ColumnLocalAddress, 130);
    m_eventTable->setColumnWidth(ColumnRemoteAddress, 130);
    m_eventTable->setColumnWidth(ColumnTimestamp, 170);
    installFirewallTableCopyMenu(m_eventTable, [this](const int rowIndex)
    {
        if (m_eventTable == nullptr || rowIndex < 0 || rowIndex >= m_eventTable->model()->rowCount()
            || ks::ui::IsTableRowExcludedByFilter(m_eventTable, rowIndex))
        {
            return;
        }

        const auto textAt = [this, rowIndex](const int column) -> QString
        {
            return m_eventTable->model()->index(rowIndex, column).data().toString().trimmed();
        };
        const QString applicationPathHint = m_eventTable->model()->index(rowIndex, ColumnName)
            .data(Qt::UserRole + 1).toString().trimmed();
        const QString wfpDirection = textAt(ColumnDirection);
        const QString firewallDirection = wfpDirection.compare(QStringLiteral("In"), Qt::CaseInsensitive) == 0
            ? QStringLiteral("Inbound")
            : wfpDirection.compare(QStringLiteral("Out"), Qt::CaseInsensitive) == 0
                ? QStringLiteral("Outbound")
                : QStringLiteral("Unknown");
        addBlockRuleFromEvidence(
            textAt(ColumnRemoteAddress),
            textAt(ColumnRemotePort),
            textAt(ColumnProtocol),
            firewallDirection,
            QStringLiteral("WFP 事件"),
            0U,
            0U,
            QString(),
            applicationPathHint);
    },
    [this](const int rowIndex) -> FirewallFileJumpTarget
    {
        // 文件跳转目标解析：
        // - 输入 rowIndex：菜单弹出前的当前行（排序代理行号）；
        // - 处理：取 Name 列 UserRole+1 保存的 WFP 原始程序路径，换算成盘符路径；
        // - 返回：冻结的跳转目标。WFP 事件不含 PID，这里只提供文件跳转。
        if (m_eventTable == nullptr || m_eventTable->model() == nullptr)
        {
            return FirewallFileJumpTarget{};
        }
        // rawApplicationPath：事件里的原始 appId 路径，通常是 \device\harddiskvolumeN\... 形式。
        const QString rawApplicationPath = m_eventTable->model()->index(rowIndex, ColumnName)
            .data(Qt::UserRole + 1).toString().trimmed();
        return resolveFirewallFileJumpTarget(
            rawApplicationPath,
            ks::i18n::sourceText(QStringLiteral("此事件没有记录程序路径")));
    });
    pageLayout->addWidget(m_eventTable, 1);

    if (m_innerTabWidget != nullptr)
    {
        network_navigation_detail::AddTab(m_innerTabWidget, m_eventMonitorPage, QStringLiteral("firewall.events"));
    }
}

void NetworkFirewallPage::initializeRuleManagerUi()
{
    m_ruleManagerPage = new QWidget(this);
    QVBoxLayout* pageLayout = new QVBoxLayout(m_ruleManagerPage);
    pageLayout->setContentsMargins(0, 0, 0, 0);
    pageLayout->setSpacing(6);

    // 业务动作与搜索同属一条工具带，表格证据区保持原有伸缩。
    QWidget* const ruleToolbar = new QWidget(m_ruleManagerPage);
    ks::ui::StylePrimaryToolbar(ruleToolbar);
    // ruleToolbarStack：工具带纵向容器，上排为动作行，下排为规则刷新进度行（默认隐藏不占位）。
    QVBoxLayout* ruleToolbarStack = new QVBoxLayout(ruleToolbar);
    ruleToolbarStack->setContentsMargins(12, 8, 12, 8);
    ruleToolbarStack->setSpacing(6);
    QHBoxLayout* toolbarLayout = new QHBoxLayout();
    toolbarLayout->setContentsMargins(0, 0, 0, 0);
    toolbarLayout->setSpacing(8);
    ruleToolbarStack->addLayout(toolbarLayout);

    m_refreshRulesButton = new QPushButton(QStringLiteral("刷新规则"), m_ruleManagerPage);
    // 此动作使用纯色主题，保留页面原有图标、状态和业务连接。
    ks::ui::ApplyFlatButtonTheme(m_refreshRulesButton, ks::ui::FlatButtonTone::Neutral,
        ks::ui::FlatButtonAppearance::Solid);
    m_refreshRulesButton->setIcon(QIcon(QStringLiteral(":/Icon/process_refresh.svg")));
    m_refreshRulesButton->setToolTip(QStringLiteral("重新枚举 Windows Firewall 规则"));
    toolbarLayout->addWidget(m_refreshRulesButton, 0);

    m_addRuleButton = new QPushButton(QStringLiteral("新增"), m_ruleManagerPage);
    // 逐页引导目标：新增规则按钮
    m_addRuleButton->setProperty("ks_tour_target", QStringLiteral("ks_network_firewall_rule_add"));
    // 此动作使用纯色主题，保留页面原有图标、状态和业务连接。
    ks::ui::ApplyFlatButtonTheme(m_addRuleButton, ks::ui::FlatButtonTone::Accent,
        ks::ui::FlatButtonAppearance::Solid);
    m_addRuleButton->setIcon(QIcon(QStringLiteral(":/Icon/plus.svg")));
    m_addRuleButton->setToolTip(QStringLiteral("新增 Windows Firewall 规则"));
    toolbarLayout->addWidget(m_addRuleButton, 0);

    m_editRuleButton = new QPushButton(QStringLiteral("编辑"), m_ruleManagerPage);
    // 此动作使用纯色主题，保留页面原有图标、状态和业务连接。
    ks::ui::ApplyFlatButtonTheme(m_editRuleButton, ks::ui::FlatButtonTone::Neutral,
        ks::ui::FlatButtonAppearance::Solid);
    m_editRuleButton->setIcon(QIcon(QStringLiteral(":/Icon/process_details.svg")));
    m_editRuleButton->setToolTip(QStringLiteral("编辑选中的规则"));
    m_editRuleButton->setEnabled(false);
    toolbarLayout->addWidget(m_editRuleButton, 0);

    m_toggleRuleButton = new QPushButton(QStringLiteral("启用/禁用"), m_ruleManagerPage);
    // 此动作使用纯色主题，保留页面原有图标、状态和业务连接。
    ks::ui::ApplyFlatButtonTheme(m_toggleRuleButton, ks::ui::FlatButtonTone::Neutral,
        ks::ui::FlatButtonAppearance::Solid);
    m_toggleRuleButton->setIcon(QIcon(QStringLiteral(":/Icon/process_suspend.svg")));
    m_toggleRuleButton->setToolTip(QStringLiteral("切换选中规则的启用状态"));
    m_toggleRuleButton->setEnabled(false);
    toolbarLayout->addWidget(m_toggleRuleButton, 0);

    m_deleteRuleButton = new QPushButton(QStringLiteral("删除"), m_ruleManagerPage);
    // 逐页引导目标：删除规则按钮
    m_deleteRuleButton->setProperty("ks_tour_target", QStringLiteral("ks_network_firewall_rule_delete"));
    // 此动作使用纯色主题，保留页面原有图标、状态和业务连接。
    ks::ui::ApplyFlatButtonTheme(m_deleteRuleButton, ks::ui::FlatButtonTone::Danger,
        ks::ui::FlatButtonAppearance::Solid);
    m_deleteRuleButton->setIcon(QIcon(QStringLiteral(":/Icon/log_clear.svg")));
    m_deleteRuleButton->setToolTip(QStringLiteral("删除选中的规则"));
    m_deleteRuleButton->setEnabled(false);
    toolbarLayout->addWidget(m_deleteRuleButton, 0);

    m_ruleSearchEdit = new QLineEdit(m_ruleManagerPage);
    ks::ui::StyleSearchField(m_ruleSearchEdit);
    m_ruleSearchEdit->setPlaceholderText(QStringLiteral("搜索 Name/Application/Port/Protocol/Group..."));
    m_ruleSearchEdit->setMinimumWidth(240);
    toolbarLayout->addWidget(m_ruleSearchEdit, 1);

    m_ruleEnabledOnlyCheck = new QCheckBox(QStringLiteral("仅启用"), m_ruleManagerPage);
    toolbarLayout->addWidget(m_ruleEnabledOnlyCheck, 0);
    ks::ui::NormalizeToolbarRow(toolbarLayout);

    // 规则刷新进度行：总数来自系统规则计数，显示“已读/总数”；可停止并保留上次列表。
    m_ruleProgressStrip = new ks::ui::InlineProgressStrip(ruleToolbar);
    m_ruleProgressStrip->setCancelToolTip(ks::i18n::sourceText(QStringLiteral("停止刷新，规则列表保持上次结果")));
    ruleToolbarStack->addWidget(m_ruleProgressStrip);
    // 规则动作进度行：新增、编辑、启停与删除规则（逐条提交策略）期间显示；删除时显示“已删除/总数”。
    // 策略写入提交后不可撤回，不提供取消；与规则刷新进度行分开，默认隐藏不占位。
    ks::ui::InstallInlineProgressStrip(this, kFirewallRuleActionProgressKey, ruleToolbarStack);
    pageLayout->addWidget(ruleToolbar, 0);

    m_ruleSplitter = new QSplitter(Qt::Vertical, m_ruleManagerPage);
    // 证据列表保留完整高度；工具色块与画布明确分层。
    ks::ui::StyleWorkspacePage(m_ruleManagerPage);
    m_ruleTable = new ks::ui::TableActionTableView(m_ruleSplitter);
    // 逐页引导目标：防火墙规则列表
    m_ruleTable->setProperty("ks_tour_target", QStringLiteral("ks_network_firewall_rule_table"));
    // 规则变更具有对比意义，不能按小结果表直接隐藏。
    ks::ui::SetTableActionBarMode(m_ruleTable, ks::ui::TableActionBarMode::Full);
    const QStringList ruleHeaders = {
        QStringLiteral("Name"),
        QStringLiteral("Enabled"),
        QStringLiteral("Action"),
        QStringLiteral("Direction"),
        QStringLiteral("Profiles"),
        QStringLiteral("Protocol"),
        QStringLiteral("Local Ports"),
        QStringLiteral("Remote Ports"),
        QStringLiteral("Application"),
        QStringLiteral("Service"),
        QStringLiteral("Grouping"),
        QStringLiteral("Description")
        };
    std::vector<FirewallRuleModel::ColumnSpec> ruleColumns;
    for (const auto& header : ruleHeaders) ruleColumns.push_back({header});
    m_ruleValueModel = new FirewallRuleModel(std::move(ruleColumns),
        [](const FirewallRuleEntry& entry, const int column, const int role) -> QVariant {
            if (role == Qt::DisplayRole || role == Qt::ToolTipRole) return ruleColumnText(entry, column);
            if (role == Qt::UserRole) return entry.fingerprintText;
            if (role == Qt::UserRole + 1) return entry.enabled;
            if (column == RuleColumnName && role == Qt::UserRole + 2) return entry.searchDocumentText;
            if (role == Qt::ForegroundRole)
            {
                if (!entry.enabled) return QBrush(KswordTheme::TextSecondaryColor());
                if (column == RuleColumnAction && entry.actionValue == NET_FW_ACTION_BLOCK)
                    return QBrush(KswordTheme::ErrorColor());
            }
            if (role == ks::ui::kThemeItemForegroundRole)
            {
                if (!entry.enabled) return static_cast<int>(ks::ui::ItemForegroundRole::Secondary);
                if (column == RuleColumnAction && entry.actionValue == NET_FW_ACTION_BLOCK)
                    return static_cast<int>(ks::ui::ItemForegroundRole::Error);
            }
            return {};
        }, m_ruleTable, FirewallRuleModel::FlagsResolver{},
        [](const FirewallRuleEntry& entry) { return entry.fingerprintText.toUtf8().toStdString(); },
        [](const FirewallRuleEntry& a, const FirewallRuleEntry& b) {
            return sameFirewallRule(a, b) ? std::vector<FirewallRuleModel::ColumnChange>{}
                : std::vector<FirewallRuleModel::ColumnChange>{{0, RuleColumnCount - 1, {}}};
        });
    auto* ruleSort = new network_value_detail::SortProxy(m_ruleTable);
    ruleSort->setSourceModel(m_ruleValueModel);
    ruleSort->request = [this]() { m_ruleDiffRequestedRevision.reset(); m_ruleProjectionDirty = true; presentPendingFirewallValues(); };
    m_ruleTable->setProperty("ks_i18n_preserve_model_data", true);
    m_ruleTable->setModel(ruleSort);
    ks::ui::SetTableRowFilterBusinessOwnership(m_ruleTable,
        ks::ui::TableRowFilterBusinessOwnership::ExclusiveSharedIdentity);
    m_ruleTable->installEventFilter(this);
    m_ruleTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_ruleTable->setSelectionMode(QAbstractItemView::ExtendedSelection);
    m_ruleTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_ruleTable->setAlternatingRowColors(true);
    ks::ui::InstallThemeItemForegroundDelegate(m_ruleTable);
    m_ruleTable->verticalHeader()->setVisible(false);
    m_ruleTable->horizontalHeader()->setStretchLastSection(false);
    m_ruleTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    m_ruleTable->setColumnWidth(RuleColumnName, 180);
    m_ruleTable->setColumnWidth(RuleColumnApplication, 220);
    m_ruleTable->setColumnWidth(RuleColumnGrouping, 150);
    m_ruleTable->setColumnWidth(RuleColumnDescription, 220);
    m_ruleTable->setContextMenuPolicy(Qt::CustomContextMenu);

    // 完整详情固定放在规则表下方，默认约占页面高度四分之一。
    m_ruleDetailEditor = new ks::ui::StructuredFieldView(m_ruleSplitter);

    m_ruleDetailEditor->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("请选择一条防火墙规则查看完整详情。")));
    m_ruleSplitter->addWidget(m_ruleTable);
    m_ruleSplitter->addWidget(m_ruleDetailEditor);
    m_ruleSplitter->setStretchFactor(0, 3);
    m_ruleSplitter->setStretchFactor(1, 1);
    m_ruleSplitter->setSizes({ 720, 240 });
    pageLayout->addWidget(m_ruleSplitter, 1);

    ks::ui::DetailLayoutRegistry::registerStructuredHost(
        m_ruleTable, m_ruleDetailEditor, m_ruleManagerPage);
    // 自适应详情：条件满足时规则详情显示在主窗口右侧面板（标题“详情 · 规则管理”），否则仍在下方折叠。
    ks::ui::DetailLayoutRegistry::enableAdaptiveSidePanel(
        m_ruleDetailEditor,
        QStringLiteral("network.firewall.rules"),
        QStringLiteral("规则管理"));

    if (m_innerTabWidget != nullptr)
    {
        network_navigation_detail::AddTab(m_innerTabWidget, m_ruleManagerPage, QStringLiteral("firewall.rules"));
    }
}

void NetworkFirewallPage::initializeConnections()
{
    connect(m_refreshHistoryButton, &QPushButton::clicked, this, [this]()
    {
        refreshHistoryAsync(true);
    });
    connect(m_startLiveButton, &QPushButton::clicked, this, [this]()
    {
        startLiveMonitor();
    });
    connect(m_stopLiveButton, &QPushButton::clicked, this, [this]()
    {
        stopLiveMonitor();
    });
    connect(m_clearButton, &QPushButton::clicked, this, [this]()
    {
        if (m_eventTable != nullptr)
        {
            appendEventsToTable({}, true);
        }
    });
    connect(m_searchEdit, &QLineEdit::textChanged, this, [this]()
    {
        m_eventFilterDirty = true;
    });
    connect(m_dropOnlyCheck, &QCheckBox::toggled, this, [this]()
    {
        applyFilterToRows();
    });
    connect(m_liveFlushTimer, &QTimer::timeout, this, [this]()
    {
        flushLiveEventsToUi();
        if (m_eventFilterDirty && m_eventMonitorPage && m_eventMonitorPage->isVisible()) applyFilterToRows();
        if (m_ruleFilterDirty && m_ruleManagerPage && m_ruleManagerPage->isVisible()) applyRuleFilterToRows();
    });
    connect(m_refreshRulesButton, &QPushButton::clicked, this, [this]()
    {
        refreshRulesAsync(true);
    });
    connect(m_addRuleButton, &QPushButton::clicked, this, [this]()
    {
        addFirewallRule();
    });
    connect(m_editRuleButton, &QPushButton::clicked, this, [this]()
    {
        editSelectedFirewallRule();
    });
    connect(m_toggleRuleButton, &QPushButton::clicked, this, [this]()
    {
        toggleSelectedFirewallRuleEnabled();
    });
    connect(m_deleteRuleButton, &QPushButton::clicked, this, [this]()
    {
        deleteSelectedFirewallRules();
    });
    connect(m_ruleSearchEdit, &QLineEdit::textChanged, this, [this]()
    {
        m_ruleFilterDirty = true;
    });
    connect(m_ruleEnabledOnlyCheck, &QCheckBox::toggled, this, [this]()
    {
        applyRuleFilterToRows();
    });
    connect(m_ruleTable->selectionModel(), &QItemSelectionModel::selectionChanged, this, [this]()
    {
        updateRuleActionButtons();
        updateRuleDetailEditor();
    });
    ks::ui::InstallKeyboardItemActivation(m_ruleTable);
    connect(m_ruleTable, &QTableView::doubleClicked, this, [this](const QModelIndex&)
    {
        editSelectedFirewallRule();
    });
    connect(m_ruleTable, &QTableView::customContextMenuRequested, this, [this](const QPoint& position)
    {
        showRuleContextMenu(position);
    });
    m_liveFlushTimer->start();
}

void NetworkFirewallPage::refreshHistoryAsync(const bool forceRefresh)
{
    bool expectedValue = false;
    if (!m_refreshingHistory.compare_exchange_strong(expectedValue, true))
    {
        if (forceRefresh)
        {
            setStatusText(QStringLiteral("历史事件正在刷新，请稍候。"));
        }
        return;
    }

    if (m_refreshHistoryButton != nullptr)
    {
        m_refreshHistoryButton->setEnabled(false);
    }
    setStatusText(QStringLiteral("正在枚举 WFP 历史事件..."));

    const std::shared_ptr<FirewallAsyncTaskState> taskState = acquireFirewallAsyncTaskState(this);
    if (!taskState)
    {
        m_refreshingHistory.store(false);
        return;
    }
    const QPointer<NetworkFirewallPage> hostnameOwner(this);
    const HostnameCommit hostnameCommit = [hostnameOwner](const QHash<QString, QString>& values) {
        if (hostnameOwner) hostnameOwner->applyResolvedHostnames(values);
    };
    // hostnameProgress：反查进度只在 UI 线程交给事件页进度仲裁器。
    const HostnameProgress hostnameProgress = [hostnameOwner](
        const quint64 runId, const qint64 doneCount, const qint64 totalCount, const bool finished)
    {
        if (hostnameOwner && hostnameOwner->m_eventProgress)
        {
            hostnameOwner->m_eventProgress->updateHostname(runId, doneCount, totalCount, finished);
        }
    };

    // 本轮停止标记：进度行取消图标置位，后台在每条事件前检查；已读部分照常显示。
    const std::shared_ptr<std::atomic_bool> stopFlag = std::make_shared<std::atomic_bool>(false);
    m_historyRefreshStopFlag = stopFlag;
    if (m_eventProgress)
    {
        m_eventProgress->beginHistory([stopFlag]()
        {
            stopFlag->store(true);
        });
    }

    try
    {
        // 枚举任务只调用文件级函数，页面析构后仍可安全跑完，因此直接 detach。
        std::thread([taskState, hostnameCommit, hostnameProgress, stopFlag]()
        {
            const AsyncWorkerScope workerScope(taskState);
            std::vector<FirewallEventEntry> eventList;
            QString errorText;

            // historyProgress：每批读完后按约 100ms 节流，把已读条数排队交给 UI 线程。
            std::chrono::steady_clock::time_point lastProgressTime{};
            const auto historyProgress = [taskState, &lastProgressTime](const qint64 readCount)
            {
                const std::chrono::steady_clock::time_point nowTime = std::chrono::steady_clock::now();
                if (nowTime - lastProgressTime < std::chrono::milliseconds(100))
                {
                    return;
                }
                lastProgressTime = nowTime;
                std::lock_guard<std::mutex> progressGuard(taskState->dispatchMutex);
                NetworkFirewallPage* const progressReceiver = taskState->owner;
                if (progressReceiver == nullptr)
                {
                    return;
                }
                QMetaObject::invokeMethod(
                    progressReceiver,
                    [taskState, readCount]()
                    {
                        NetworkFirewallPage* progressPage = nullptr;
                        {
                            std::lock_guard<std::mutex> stateGuard(taskState->dispatchMutex);
                            progressPage = taskState->owner;
                        }
                        if (progressPage != nullptr && progressPage->m_eventProgress)
                        {
                            progressPage->m_eventProgress->updateHistory(readCount);
                        }
                    },
                    Qt::QueuedConnection);
            };

            try
            {
                HANDLE engineHandle = nullptr;
                if (openWfpEngineShared(false, &engineHandle, &errorText))
                {
                    try
                    {
                        eventList = enumerateHistoryWithEngineShared(
                            engineHandle,
                            &taskState->cancelRequested,
                            &errorText,
                            stopFlag.get(),
                            historyProgress);
                    }
                    catch (...)
                    {
                        closeWfpEngineShared(engineHandle, false);
                        throw;
                    }
                    closeWfpEngineShared(engineHandle, false);
                }
            }
            catch (const std::exception& exception)
            {
                errorText = QStringLiteral("刷新失败：%1").arg(QString::fromUtf8(exception.what()));
            }
            catch (...)
            {
                errorText = QStringLiteral("刷新失败");
            }

            if (taskState->cancelRequested.load())
            {
                return;
            }

            for (auto& entry : eventList)
                entry.searchDocumentText = firewallSearchDocument(entry, ColumnCount, eventColumnText);
            // 反向 DNS 已从枚举主链路里拆出来：先把 IP 摆上表，主机名交给独立任务回填。
            const QStringList pendingAddressList = collectUnresolvedAddressList(eventList);
            const auto eventValues = ks::ui::RetainCompleteExportSnapshot(std::make_shared<const std::vector<FirewallEventEntry>>(std::move(eventList)));
            // stoppedByUser：用户点了停止；已读取的部分照常显示，状态文字写明列表不完整。
            const bool stoppedByUser = stopFlag->load();

            std::lock_guard<std::mutex> dispatchGuard(taskState->dispatchMutex);
            NetworkFirewallPage* const receiver = taskState->owner;
            if (receiver == nullptr)
            {
                return;
            }

            const bool invokeOk = QMetaObject::invokeMethod(
                receiver,
                [taskState, hostnameCommit, hostnameProgress, eventList = eventValues, errorText, pendingAddressList, stoppedByUser]() mutable
                {
                    NetworkFirewallPage* pagePointer = nullptr;
                    {
                        std::lock_guard<std::mutex> stateGuard(taskState->dispatchMutex);
                        pagePointer = taskState->owner;
                    }
                    if (pagePointer == nullptr)
                    {
                        return;
                    }
                    // 结果已到：先收起历史进度（反查若在进行会接着显示）。
                    if (pagePointer->m_eventProgress)
                    {
                        pagePointer->m_eventProgress->endHistory();
                    }
                    if (errorText.isEmpty())
                    {
                        pagePointer->appendEventsToTable(eventList, true);
                        if (stoppedByUser)
                        {
                            pagePointer->setStatusText(
                                QStringLiteral("历史事件：已停止读取，显示 %1 条")
                                .arg(static_cast<int>(eventList->size())));
                        }
                        else
                        {
                            pagePointer->setStatusText(
                                QStringLiteral("历史事件：%1 条，刷新：%2")
                                .arg(static_cast<int>(eventList->size()))
                                .arg(QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss"))));
                        }
                        enqueueHostnameResolution(hostnameCommit, hostnameProgress, taskState, pendingAddressList);
                    }
                    else
                    {
                        pagePointer->setStatusText(errorText);
                    }
                    if (pagePointer->m_refreshHistoryButton != nullptr)
                    {
                        pagePointer->m_refreshHistoryButton->setEnabled(true);
                    }
                    pagePointer->m_refreshingHistory.store(false);
                },
                Qt::QueuedConnection);
            if (!invokeOk)
            {
                receiver->m_refreshingHistory.store(false);
            }
        }).detach();
    }
    catch (...)
    {
        // 线程创建失败：收起本轮历史进度并恢复按钮。
        if (m_eventProgress)
        {
            m_eventProgress->endHistory();
        }
        m_refreshingHistory.store(false);
        if (m_refreshHistoryButton != nullptr)
        {
            m_refreshHistoryButton->setEnabled(true);
        }
        setStatusText(QStringLiteral("刷新失败"));
    }
}

void NetworkFirewallPage::startLiveMonitor()
{
    if (m_liveRunning.load())
    {
        setStatusText(QStringLiteral("实时防火墙监控已经启动。"));
        return;
    }

    if (!ks::ui::isCurrentProcessElevated())
    {
        (void)ks::ui::requestAdministratorRestartForFeature(
            this,
            QStringLiteral("实时防火墙事件监控"));
        return;
    }

    const std::shared_ptr<FirewallAsyncTaskState> taskState = acquireFirewallAsyncTaskState(this);
    if (!taskState)
    {
        return;
    }
    bool expectedTransition = false;
    if (!taskState->liveTransitionInProgress.compare_exchange_strong(expectedTransition, true))
    {
        setStatusText(QStringLiteral("实时防火墙监控已经启动。"));
        return;
    }

    // FwpmEngineOpen0 是到 BFE 的 RPC，FWPM_ENGINE_COLLECT_NET_EVENTS 更是一次全局
    // 引擎策略提交，合计典型 200ms~1.5s：整段搬到后台线程，UI 侧先置灰启动按钮。
    if (m_startLiveButton != nullptr)
    {
        m_startLiveButton->setEnabled(false);
    }
    // 启动实时进度：BFE 繁忙时打开引擎与订阅可能停顿，显示忙碌滑块；结果回到 UI 线程后收起。
    startFirewallPageProgress(this, kFirewallLiveProgressKey, QStringLiteral("正在开启防火墙事件订阅"), 0);

    try
    {
        std::thread([taskState]()
        {
            const AsyncWorkerScope workerScope(taskState);
            QString errorText;
            HANDLE engineHandle = nullptr;
            bool subscribed = false;
            try
            {
                if (openWfpEngineShared(true, &engineHandle, &errorText))
                {
                    FWPM_NET_EVENT_ENUM_TEMPLATE0 enumTemplate{};
                    FWPM_NET_EVENT_SUBSCRIPTION0 subscription{};
                    subscription.enumTemplate = &enumTemplate;
                    const HRESULT guidStatus = ::CoCreateGuid(&subscription.sessionKey);
                    if (FAILED(guidStatus))
                    {
                        errorText = QStringLiteral("启动实时防火墙事件订阅失败：%1。请确认以管理员运行。")
                            .arg(win32ErrorText(static_cast<DWORD>(guidStatus)));
                    }
                    else
                    {
                        // 订阅和句柄落库必须在同一把锁内完成：页面析构会先置取消位、再抢这把锁
                        // 清空 owner，因而要么订阅根本没装上，要么句柄已经写进页面、由析构里的
                        // stopLiveMonitor 负责退订，不存在把回调挂到消亡页面上的中间态。
                        std::lock_guard<std::mutex> dispatchGuard(taskState->dispatchMutex);
                        NetworkFirewallPage* const receiver = taskState->owner;
                        if (receiver != nullptr && !taskState->cancelRequested.load())
                        {
                            HANDLE subscriptionHandle = nullptr;
                            const DWORD status = g_wfpApi.eventSubscribe(
                                engineHandle,
                                &subscription,
                                &NetworkFirewallPage::liveEventCallback,
                                receiver,
                                &subscriptionHandle);
                            if (status == ERROR_SUCCESS)
                            {
                                receiver->m_liveEngineHandle = engineHandle;
                                receiver->m_liveSubscriptionHandle = subscriptionHandle;
                                receiver->m_liveRunning.store(true);
                                subscribed = true;
                                QMetaObject::invokeMethod(
                                    receiver,
                                    [taskState]()
                                    {
                                        NetworkFirewallPage* pagePointer = nullptr;
                                        {
                                            std::lock_guard<std::mutex> stateGuard(taskState->dispatchMutex);
                                            pagePointer = taskState->owner;
                                        }
                                        taskState->liveTransitionInProgress.store(false);
                                        if (pagePointer == nullptr)
                                        {
                                            return;
                                        }
                                        // 订阅已装上：收起启动实时进度行。
                                        finishFirewallPageProgress(pagePointer, kFirewallLiveProgressKey);
                                        if (pagePointer->m_startLiveButton != nullptr)
                                        {
                                            pagePointer->m_startLiveButton->setEnabled(false);
                                        }
                                        if (pagePointer->m_stopLiveButton != nullptr)
                                        {
                                            pagePointer->m_stopLiveButton->setEnabled(true);
                                        }
                                        pagePointer->setStatusText(QStringLiteral("实时防火墙监控已启动。"));
                                    },
                                    Qt::QueuedConnection);
                            }
                            else
                            {
                                errorText = QStringLiteral("启动实时防火墙事件订阅失败：%1。请确认以管理员运行。")
                                    .arg(win32ErrorText(status));
                            }
                        }
                    }
                }
            }
            catch (...)
            {
                errorText = QStringLiteral("刷新失败");
            }

            if (subscribed)
            {
                return;
            }

            // 未能装上订阅：本任务独占 engine 句柄，就地复位采集开关并关闭。
            if (engineHandle != nullptr)
            {
                closeWfpEngineShared(engineHandle, true);
            }

            std::lock_guard<std::mutex> dispatchGuard(taskState->dispatchMutex);
            NetworkFirewallPage* const receiver = taskState->owner;
            if (receiver == nullptr)
            {
                taskState->liveTransitionInProgress.store(false);
                return;
            }
            QMetaObject::invokeMethod(
                receiver,
                [taskState, errorText]()
                {
                    NetworkFirewallPage* pagePointer = nullptr;
                    {
                        std::lock_guard<std::mutex> stateGuard(taskState->dispatchMutex);
                        pagePointer = taskState->owner;
                    }
                    taskState->liveTransitionInProgress.store(false);
                    if (pagePointer == nullptr)
                    {
                        return;
                    }
                    // 订阅未能装上：收起启动实时进度行，再显示失败原因。
                    finishFirewallPageProgress(pagePointer, kFirewallLiveProgressKey);
                    if (pagePointer->m_startLiveButton != nullptr)
                    {
                        pagePointer->m_startLiveButton->setEnabled(true);
                    }
                    if (!errorText.isEmpty())
                    {
                        pagePointer->setStatusText(errorText);
                    }
                },
                Qt::QueuedConnection);
        }).detach();
    }
    catch (...)
    {
        taskState->liveTransitionInProgress.store(false);
        // 后台线程未能创建：收起刚开始的进度行。
        finishFirewallPageProgress(this, kFirewallLiveProgressKey);
        if (m_startLiveButton != nullptr)
        {
            m_startLiveButton->setEnabled(true);
        }
        setStatusText(QStringLiteral("刷新失败"));
    }
}

void NetworkFirewallPage::stopLiveMonitor()
{
    void* engineHandleToClose = nullptr;
    {
        // 与“启动实时”后台任务共用同一把锁：实时句柄的写入与取出串行化，
        // 不会出现订阅刚装上、句柄还没落库就被停止路径漏掉的中间态。
        const std::shared_ptr<FirewallAsyncTaskState> taskState = lookupFirewallAsyncTaskState(this);
        std::unique_lock<std::mutex> dispatchGuard;
        if (taskState)
        {
            dispatchGuard = std::unique_lock<std::mutex>(taskState->dispatchMutex);
        }

        if (m_liveSubscriptionHandle != nullptr && g_wfpApi.eventUnsubscribe != nullptr && m_liveEngineHandle != nullptr)
        {
            // 退订必须同步做完：函数返回后 WFP 才保证不再回调本页面，异步化会留下悬垂上下文。
            g_wfpApi.eventUnsubscribe(
                static_cast<HANDLE>(m_liveEngineHandle),
                static_cast<HANDLE>(m_liveSubscriptionHandle));
            m_liveSubscriptionHandle = nullptr;
        }
        engineHandleToClose = m_liveEngineHandle;
        m_liveEngineHandle = nullptr;
    }

    const bool wasRunning = m_liveRunning.exchange(false);
    if (engineHandleToClose != nullptr)
    {
        if (m_shuttingDown.load())
        {
            // 析构路径：同步关闭，确保进程退出前把全局 net event 采集开关复位。
            closeWfpEngineShared(static_cast<HANDLE>(engineHandleToClose), true);
        }
        else
        {
            // 关闭事件采集同样是一次全局引擎策略提交，交给后台线程，避免按钮点击卡住界面。
            try
            {
                std::thread([engineHandleToClose]()
                {
                    closeWfpEngineShared(static_cast<HANDLE>(engineHandleToClose), true);
                }).detach();
            }
            catch (...)
            {
                closeWfpEngineShared(static_cast<HANDLE>(engineHandleToClose), true);
            }
        }
    }

    if (m_startLiveButton != nullptr)
    {
        m_startLiveButton->setEnabled(true);
    }
    if (m_stopLiveButton != nullptr)
    {
        m_stopLiveButton->setEnabled(false);
    }
    if (wasRunning)
    {
        setStatusText(QStringLiteral("实时防火墙监控已停止。"));
    }
}

void NetworkFirewallPage::appendEventsToTable(
    std::shared_ptr<const std::vector<FirewallEventEntry>> eventList, const bool clearBeforeAppend)
{
    if (!m_eventTable || m_shuttingDown.load()) return;
    const std::size_t limit = static_cast<std::size_t>(kMaximumDisplayedFirewallEvents);
    const auto incoming = eventList ? std::min(eventList->size(), limit) : 0U;
    auto mutation = std::make_shared<EventMutation>();
    mutation->previous = m_eventMutations;
    mutation->events = std::move(eventList);
    mutation->clear = clearBeforeAppend;
    mutation->firstIdentity = m_nextEventIdentity + 1;
    m_nextEventIdentity += incoming;
    m_eventCanonicalCount = std::min(limit, (clearBeforeAppend ? 0U : m_eventCanonicalCount) + incoming);
    m_eventMutations = ks::ui::RetainCompleteExportSnapshot(std::shared_ptr<const EventMutation>(std::move(mutation)));
    ++m_eventSourceRevision;
    m_eventProjectionDirty = true;
    m_eventFilterDirty = true;
    preparePendingEventSource();
}

void NetworkFirewallPage::preparePendingEventSource()
{
    if (!m_eventMutations || m_shuttingDown.load()) return;
    struct Request
    {
        std::shared_ptr<const std::vector<FirewallEventEntry>> base;
        std::shared_ptr<const EventMutation> tail;
        quint64 revision;
    };
    using Result = std::shared_ptr<const std::vector<FirewallEventEntry>>;
    const Request request{m_eventEntryList, m_eventMutations, m_eventSourceRevision};
    if (!m_eventSourceOperation) m_eventSourceOperation = new ks::ui::AsyncOperation(this);
    const QPointer<NetworkFirewallPage> owner(this);
    m_eventSourceOperation->submit<Request, Result>(request,
        [](const Request& value, const ks::ui::AsyncOperationToken& token) -> Result {
            std::vector<const EventMutation*> mutations;
            for (auto next = value.tail; next; next = next->previous) mutations.push_back(next.get());
            auto rows = *value.base;
            const std::size_t limit = static_cast<std::size_t>(kMaximumDisplayedFirewallEvents);
            for (auto next = mutations.rbegin(); next != mutations.rend(); ++next)
            {
                if (token.isCanceled()) return {};
                const auto& change = **next;
                if (change.clear) rows.clear();
                if (change.events)
                {
                    const auto first = change.events->size() > limit ? change.events->size() - limit : 0U;
                    const auto incoming = change.events->size() - first;
                    const auto keep = limit - incoming;
                    if (rows.size() > keep) rows.erase(rows.begin(), rows.end() - keep);
                    rows.reserve(rows.size() + incoming);
                    for (std::size_t i = first; i < change.events->size(); ++i)
                    {
                        auto entry = (*change.events)[i];
                        entry.displayIdentity = change.firstIdentity + i - first;
                        if (entry.searchDocumentText.isEmpty()) entry.searchDocumentText = firewallSearchDocument(entry, ColumnCount, eventColumnText);
                        rows.push_back(std::move(entry));
                    }
                }
                if (!change.hostnames.isEmpty())
                    for (auto& entry : rows)
                    {
                        bool changed = false;
                        const auto local = change.hostnames.constFind(entry.localAddressText);
                        if (local != change.hostnames.cend() && !local->isEmpty() && entry.localHostText != *local)
                        { entry.localHostText = *local; changed = true; }
                        const auto remote = change.hostnames.constFind(entry.remoteAddressText);
                        if (remote != change.hostnames.cend() && !remote->isEmpty() && entry.remoteHostText != *remote)
                        { entry.remoteHostText = *remote; changed = true; }
                        if (changed) entry.searchDocumentText = firewallSearchDocument(entry, ColumnCount, eventColumnText);
                    }
            }
            return ks::ui::RetainCompleteExportSnapshot(std::make_shared<const std::vector<FirewallEventEntry>>(std::move(rows)));
        },
        [owner, request](const Result& result, std::uint64_t ticket) {
            if (!owner || !result || !owner->m_eventSourceOperation->isCurrent(ticket)
                || owner->m_eventMutations != request.tail || owner->m_eventSourceRevision != request.revision) return true;
            owner->m_eventEntryList = result;
            owner->m_eventMutations.reset();
            owner->m_eventSourceReadyRevision = request.revision;
            owner->presentPendingFirewallValues();
            return true;
        }, [](std::exception_ptr) {});
}

void NetworkFirewallPage::presentPendingFirewallValues()
{
    if (m_shuttingDown.load()) return;
    if (m_eventProjectionDirty && m_eventSourceReadyRevision == m_eventSourceRevision && m_eventTable && m_eventTable->isVisible())
    {
        const QPointer<NetworkFirewallPage> owner(this);
        if (ks::ui::DeferTablePresentationIfValueCaptureOpen(this,
            QStringLiteral("firewall_event_value_projection"), {m_eventTable},
            [owner]() { if (owner) owner->presentPendingFirewallValues(); })) return;
        if (m_eventDiffRequestedRevision == m_eventSourceRevision
            || !m_eventValueModel->canAcceptPreparedRows(m_eventValueModel->rowsRevision())) return;
        using Model = FirewallEventModel;
        struct Request { Model::RowsHandle oldRows, rows; quint64 revision, sourceRevision, sortRevision; int columns, sortColumn; Qt::SortOrder sortOrder; ks::i18n::SourceTextSnapshot language; };
        const auto* sort = dynamic_cast<network_value_detail::SortProxy*>(m_eventTable->model());
        const Request request{m_eventValueModel->rowsHandle(), m_eventEntryList,
            m_eventValueModel->rowsRevision(), m_eventSourceRevision, sort->sortRevision(), m_eventValueModel->columnCount(), sort->sortColumn(), sort->sortOrder(), ks::i18n::LanguageManager::instance().sourceTextSnapshot()};
        const QPointer<Model> model(m_eventValueModel);
        if (!m_eventDiffOperation) m_eventDiffOperation = new ks::ui::AsyncOperation(this);
        m_eventDiffRequestedRevision = request.sourceRevision;
        m_eventDiffOperation->submit<Request, Model::PreparedRows>(request,
            [](const Request& value, const ks::ui::AsyncOperationToken&) {
                auto rows = *value.rows;
                network_value_detail::sortRows(rows, value.sortColumn, value.sortOrder, value.language, eventColumnText, value.oldRows.get(),
                    [](const FirewallEventEntry& row) { return std::to_string(row.displayIdentity); });
                return Model::prepareRows(value.oldRows, std::move(rows), value.columns,
                    [](const FirewallEventEntry& row) { return std::to_string(row.displayIdentity); },
                    [](const FirewallEventEntry& a, const FirewallEventEntry& b) {
                        return sameFirewallEvent(a, b) ? std::vector<Model::ColumnChange>{}
                            : std::vector<Model::ColumnChange>{{0, ColumnCount - 1, {}}};
                    }, value.revision);
            },
            [owner, model, sourceRevision = request.sourceRevision, sortRevision = request.sortRevision](Model::PreparedRows& result, std::uint64_t ticket) {
                if (!owner || !owner->m_eventDiffOperation->isCurrent(ticket)) return true;
                owner->m_eventDiffRequestedRevision.reset();
                auto* proxy = dynamic_cast<network_value_detail::SortProxy*>(owner->m_eventTable->model());
                if (!model || owner->m_eventValueModel != model.data() || !proxy || proxy->sourceModel() != model.data()
                    || owner->m_eventSourceRevision != sourceRevision || proxy->sortRevision() != sortRevision
                    || !model->canAcceptPreparedRows(result.baseRevision))
                { owner->presentPendingFirewallValues(); return true; }
                if (!owner->m_eventTable->isVisible()) return true;
                if (ks::ui::DeferTablePresentationIfValueCaptureOpen(owner.data(),
                    QStringLiteral("firewall_event_value_projection"), {owner->m_eventTable},
                    [owner]() { if (owner) owner->presentPendingFirewallValues(); })) return true;
                if (!owner->m_eventValueModel->setPreparedRows(std::move(result)))
                { owner->presentPendingFirewallValues(); return true; }
                if (!owner) return true;
                if (owner->m_eventSourceRevision != sourceRevision)
                { owner->presentPendingFirewallValues(); return true; }
                owner->m_eventProjectionDirty = false;
                owner->m_eventFilterSource.reset();
                owner->applyFilterToRows();
                return true;
            }, [owner](std::exception_ptr) { if (owner) owner->m_eventDiffRequestedRevision.reset(); });
    }
    if (m_ruleProjectionDirty && m_ruleTable && m_ruleTable->isVisible())
        appendRulesToTable(*m_ruleEntryList, true);
}

void NetworkFirewallPage::applyResolvedHostnames(const QHash<QString, QString>& resolvedHostnameMap)
{
    if (m_shuttingDown.load() || resolvedHostnameMap.isEmpty()) return;
    auto mutation = std::make_shared<EventMutation>();
    mutation->previous = m_eventMutations;
    mutation->hostnames = resolvedHostnameMap;
    m_eventMutations = ks::ui::RetainCompleteExportSnapshot(std::shared_ptr<const EventMutation>(std::move(mutation)));
    ++m_eventSourceRevision;
    m_eventProjectionDirty = true;
    m_eventFilterDirty = true;
    preparePendingEventSource();
}

void NetworkFirewallPage::applyFilterToRows()
{
    if (!m_eventTable) return;
    m_eventFilterDirty = true;
    if (!m_eventTable->isVisible() || m_eventProjectionDirty) return;
    const QPointer<NetworkFirewallPage> owner(this);
    if (ks::ui::DeferTablePresentationIfValueCaptureOpen(this,
        QStringLiteral("firewall_event_filter"), {m_eventTable},
        [owner]() { if (owner) owner->applyFilterToRows(); })) return;
    const auto filter = m_searchEdit ? m_searchEdit->text().trimmed().toCaseFolded() : QString();
    const bool dropOnly = m_dropOnlyCheck && m_dropOnlyCheck->isChecked();
    if (filter.isEmpty() && !dropOnly)
    {
        if (m_eventFilterOperation) m_eventFilterOperation->cancel();
        ks::ui::ApplyTableRowFilterPredicateIncrementally(m_eventTable, {});
        clearFilteredFirewallSelection(m_eventTable);
        m_eventFilterDirty = false;
        return;
    }
    // Copy the immutable value vector once per published source, never walk the
    // proxy/model roles or construct exclusions on the GUI for each search.
    if (!m_eventFilterSource)
        m_eventFilterSource = m_eventValueModel->rowsHandle();
    struct Request { std::shared_ptr<const std::vector<FirewallEventEntry>> source; QString filter; bool dropOnly; };
    using Excluded = std::shared_ptr<const QSet<quint64>>;
    const Request request{m_eventFilterSource, filter, dropOnly};
    if (!m_eventFilterOperation) m_eventFilterOperation = new ks::ui::AsyncOperation(this);
    m_eventFilterDirty = false;
    m_eventFilterOperation->submit<Request, Excluded>(request,
        [](const Request& value, const ks::ui::AsyncOperationToken& token) -> Excluded {
            auto excluded = std::make_shared<QSet<quint64>>();
            for (const auto& entry : *value.source)
            {
                if (token.isCanceled()) return {};
                if ((!value.filter.isEmpty() && !entry.searchDocumentText.contains(value.filter))
                    || (value.dropOnly && !entry.isDrop)) excluded->insert(entry.displayIdentity);
            }
            return ks::ui::RetainCompleteExportSnapshot(std::shared_ptr<const QSet<quint64>>(std::move(excluded)));
        },
        [owner, request](const Excluded& excluded, std::uint64_t ticket) {
            if (!owner || !excluded || !owner->m_eventFilterOperation->isCurrent(ticket)
                || owner->m_eventFilterSource != request.source
                || owner->m_eventProjectionDirty
                || (owner->m_searchEdit ? owner->m_searchEdit->text().trimmed().toCaseFolded() : QString()) != request.filter
                || (owner->m_dropOnlyCheck && owner->m_dropOnlyCheck->isChecked()) != request.dropOnly) return true;
            if (!owner->m_eventTable->isVisible()) { owner->m_eventFilterDirty = true; return true; }
            if (ks::ui::DeferTablePresentationIfValueCaptureOpen(owner.data(),
                QStringLiteral("firewall_event_filter"), {owner->m_eventTable},
                [owner]() { if (owner) owner->applyFilterToRows(); })) return true;
            const QPointer<FirewallEventModel> model = owner->m_eventValueModel;
            const QPointer<network_value_detail::SortProxy> proxy = dynamic_cast<network_value_detail::SortProxy*>(owner->m_eventTable->model());
            ks::ui::ApplyTableRowFilterPredicateIncrementally(owner->m_eventTable,
                [model, proxy, excluded](const QModelIndex& index) {
                    if (!model || !proxy) return false;
                    const auto* entry = model->rowAt(proxy->mapToSource(index).row());
                    return entry && excluded->contains(entry->displayIdentity);
                });
            if (owner) clearFilteredFirewallSelection(owner->m_eventTable);
            return true;
        },
        [owner](std::exception_ptr) { if (owner) owner->m_eventFilterDirty = true; });
}

void NetworkFirewallPage::flushLiveEventsToUi()
{
    // 菜单打开时不提前 drain：实时队列保留原始顺序，关闭后一次性消费。
    const QPointer<NetworkFirewallPage> safeThis(this);
    if (ks::ui::DeferTableUiCommitIfContextMenuOpen(
        this,
        QStringLiteral("firewall-live-event-flush"),
        {m_eventTable},
        [safeThis]()
        {
            if (!safeThis.isNull())
            {
                safeThis->flushLiveEventsToUi();
            }
        }))
    {
        return;
    }

    std::deque<FirewallEventEntry> queuedEvents;
    {
        std::lock_guard<std::mutex> guard(m_liveEventMutex);
        if (m_liveEventQueue.empty())
        {
            return;
        }
        queuedEvents.swap(m_liveEventQueue);
    }

    std::vector<FirewallEventEntry> eventList;
    eventList.reserve(queuedEvents.size());
    while (!queuedEvents.empty())
    {
        eventList.push_back(std::move(queuedEvents.front()));
        queuedEvents.pop_front();
    }
    const auto eventValues = ks::ui::RetainCompleteExportSnapshot(std::make_shared<const std::vector<FirewallEventEntry>>(std::move(eventList)));
    appendEventsToTable(eventValues, false);
    // 实时事件的主机名同样不在 WFP 回调线程里做同步反查，改成事后异步回填。
    // 反查进度交给事件页进度仲裁器；已有反查任务在跑时只追加地址。
    enqueueHostnameResolution(
        [safeThis](const QHash<QString, QString>& values) { if (safeThis) safeThis->applyResolvedHostnames(values); },
        [safeThis](const quint64 runId, const qint64 doneCount, const qint64 totalCount, const bool finished)
        {
            if (safeThis && safeThis->m_eventProgress)
            {
                safeThis->m_eventProgress->updateHostname(runId, doneCount, totalCount, finished);
            }
        },
        acquireFirewallAsyncTaskState(this),
        collectUnresolvedAddressList(*eventValues));
    setStatusText(QStringLiteral("实时事件：追加 %1 条，总计 %2 条")
        .arg(static_cast<int>(eventValues->size()))
        .arg(m_eventCanonicalCount));
}

void NetworkFirewallPage::setStatusText(const QString& statusText)
{
    if (QThread::currentThread() == thread())
    {
        if (m_statusLabel != nullptr)
        {
            if (m_statusLabel->text() != statusText) m_statusLabel->setText(statusText);
        }
        return;
    }
    QPointer<NetworkFirewallPage> safeThis(this);
    QMetaObject::invokeMethod(
        this,
        [safeThis, statusText]()
        {
            if (!safeThis.isNull() && safeThis->m_statusLabel != nullptr
                && safeThis->m_statusLabel->text() != statusText)
            {
                safeThis->m_statusLabel->setText(statusText);
            }
        },
        Qt::QueuedConnection);
}

void NetworkFirewallPage::refreshRulesAsync(const bool forceRefresh)
{
    bool expectedValue = false;
    if (!m_refreshingRules.compare_exchange_strong(expectedValue, true))
    {
        if (forceRefresh)
        {
            setStatusText(QStringLiteral("防火墙规则正在刷新，请稍候。"));
        }
        return;
    }

    if (m_refreshRulesButton != nullptr)
    {
        m_refreshRulesButton->setEnabled(false);
    }
    setStatusText(QStringLiteral("正在枚举 Windows Firewall 规则..."));

    const std::shared_ptr<FirewallAsyncTaskState> taskState = acquireFirewallAsyncTaskState(this);
    if (!taskState)
    {
        m_refreshingRules.store(false);
        return;
    }

    // 本轮停止标记：进度行取消图标置位，后台逐条检查；停止后保留上一份规则列表。
    const std::shared_ptr<std::atomic_bool> stopFlag = std::make_shared<std::atomic_bool>(false);
    m_ruleRefreshStopFlag = stopFlag;
    if (m_ruleProgressStrip != nullptr)
    {
        m_ruleProgressStrip->setCancelHandler([stopFlag]()
        {
            stopFlag->store(true);
        });
        m_ruleProgressStrip->start(QStringLiteral("正在读取防火墙规则"), 0);
    }

    try
    {
        // 枚举任务只调用文件级函数，页面析构后仍可安全跑完，因此直接 detach。
        std::thread([taskState, stopFlag]()
        {
            const AsyncWorkerScope workerScope(taskState);
            std::vector<FirewallRuleEntry> ruleList;
            QString errorText;

            // ruleProgress：逐条询问是否继续；约每 100ms 把“已读/总数”排队交给 UI 线程。
            // stoppedEarly：枚举确实因用户停止而提前结束（枚举已完成后才点停止不算）。
            std::chrono::steady_clock::time_point lastProgressTime{};
            bool stoppedEarly = false;
            const FirewallRuleEnumerationProgress ruleProgress =
                [taskState, stopFlag, &lastProgressTime, &stoppedEarly](const qint64 doneCount, const qint64 totalCount) -> bool
            {
                if (taskState->cancelRequested.load())
                {
                    return false;
                }
                if (stopFlag->load())
                {
                    stoppedEarly = true;
                    return false;
                }
                const std::chrono::steady_clock::time_point nowTime = std::chrono::steady_clock::now();
                if (doneCount != 0 && nowTime - lastProgressTime < std::chrono::milliseconds(100))
                {
                    return true;
                }
                lastProgressTime = nowTime;
                std::lock_guard<std::mutex> progressGuard(taskState->dispatchMutex);
                NetworkFirewallPage* const progressReceiver = taskState->owner;
                if (progressReceiver == nullptr)
                {
                    return false;
                }
                QMetaObject::invokeMethod(
                    progressReceiver,
                    [taskState, doneCount, totalCount]()
                    {
                        NetworkFirewallPage* progressPage = nullptr;
                        {
                            std::lock_guard<std::mutex> stateGuard(taskState->dispatchMutex);
                            progressPage = taskState->owner;
                        }
                        if (progressPage != nullptr && progressPage->m_ruleProgressStrip != nullptr)
                        {
                            progressPage->m_ruleProgressStrip->setProgress(doneCount, totalCount);
                        }
                    },
                    Qt::QueuedConnection);
                return true;
            };

            try
            {
                ruleList = enumerateFirewallRulesSnapshotShared(&errorText, ruleProgress);
                for (auto& entry : ruleList)
                    entry.searchDocumentText = firewallSearchDocument(entry, RuleColumnCount, ruleColumnText);
            }
            catch (const std::exception& exception)
            {
                errorText = QStringLiteral("刷新失败：%1").arg(QString::fromUtf8(exception.what()));
            }
            catch (...)
            {
                errorText = QStringLiteral("刷新失败");
            }

            if (taskState->cancelRequested.load())
            {
                return;
            }

            // 用户停止：丢弃不完整的规则列表，避免把部分规则当成系统全部规则显示。
            if (stoppedEarly && errorText.isEmpty())
            {
                ruleList.clear();
                errorText = QStringLiteral("已停止刷新，规则列表保持上次结果");
            }

            const auto ruleValues = ks::ui::RetainCompleteExportSnapshot(std::make_shared<const std::vector<FirewallRuleEntry>>(std::move(ruleList)));
            std::lock_guard<std::mutex> dispatchGuard(taskState->dispatchMutex);
            NetworkFirewallPage* const receiver = taskState->owner;
            if (receiver == nullptr)
            {
                return;
            }

            const bool invokeOk = QMetaObject::invokeMethod(
                receiver,
                [taskState, ruleList = ruleValues, errorText]() mutable
                {
                    NetworkFirewallPage* pagePointer = nullptr;
                    {
                        std::lock_guard<std::mutex> stateGuard(taskState->dispatchMutex);
                        pagePointer = taskState->owner;
                    }
                    if (pagePointer == nullptr)
                    {
                        return;
                    }
                    // 结果已到：收起进度行；菜单打开时应用结果可能延后，但进度已经结束。
                    if (pagePointer->m_ruleProgressStrip != nullptr)
                    {
                        pagePointer->m_ruleProgressStrip->finish();
                    }

                    auto applyResult = [
                        taskState,
                        ruleSnapshot = std::move(ruleList),
                        errorText]() mutable
                    {
                        NetworkFirewallPage* deferredPagePointer = nullptr;
                        {
                            std::lock_guard<std::mutex> stateGuard(taskState->dispatchMutex);
                            deferredPagePointer = taskState->owner;
                        }
                        if (deferredPagePointer == nullptr)
                        {
                            return;
                        }

                        if (errorText.isEmpty())
                        {
                            deferredPagePointer->m_ruleEntryList = ruleSnapshot;
                            ++deferredPagePointer->m_ruleSourceRevision;
                            deferredPagePointer->appendRulesToTable(*deferredPagePointer->m_ruleEntryList, true);
                            deferredPagePointer->setStatusText(
                                QStringLiteral("防火墙规则：%1 条，刷新：%2")
                                .arg(static_cast<int>(deferredPagePointer->m_ruleEntryList->size()))
                                .arg(QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss"))));
                        }
                        else
                        {
                            deferredPagePointer->setStatusText(errorText);
                        }

                        if (deferredPagePointer->m_refreshRulesButton != nullptr)
                        {
                            deferredPagePointer->m_refreshRulesButton->setEnabled(true);
                        }
                        deferredPagePointer->updateRuleActionButtons();
                        deferredPagePointer->m_refreshingRules.store(false);
                    };

                    if (ks::ui::DeferTableUiCommitIfContextMenuOpen(
                            pagePointer,
                            QStringLiteral("firewall-rule-refresh-result-apply"),
                            {pagePointer->m_ruleTable},
                            applyResult))
                    {
                        return;
                    }
                    applyResult();
                },
                Qt::QueuedConnection);
            if (!invokeOk)
            {
                receiver->m_refreshingRules.store(false);
            }
        }).detach();
    }
    catch (...)
    {
        // 线程创建失败：收起本轮进度行并恢复按钮。
        if (m_ruleProgressStrip != nullptr)
        {
            m_ruleProgressStrip->finish();
        }
        m_refreshingRules.store(false);
        if (m_refreshRulesButton != nullptr)
        {
            m_refreshRulesButton->setEnabled(true);
        }
        setStatusText(QStringLiteral("刷新失败"));
    }
}

void NetworkFirewallPage::appendRulesToTable(
    const std::vector<FirewallRuleEntry>& ruleList, const bool clearBeforeAppend)
{
    if (!m_ruleTable || m_shuttingDown.load()) return;
    (void)ruleList; // The canonical retained owner is captured below.
    // All existing producers publish complete rule snapshots. Keep the signature
    // for the established call sites; a hidden snapshot remains canonical here.
    Q_ASSERT(clearBeforeAppend);
    (void)clearBeforeAppend;
    m_ruleProjectionDirty = true;
    if (!m_ruleTable->isVisible()) return;
    const QPointer<NetworkFirewallPage> owner(this);
    if (ks::ui::DeferTablePresentationIfValueCaptureOpen(this,
        QStringLiteral("firewall-rule-table-append"), {m_ruleTable},
        [owner]() { if (owner) owner->appendRulesToTable(*owner->m_ruleEntryList, true); })) return;
    if (m_ruleDiffRequestedRevision == m_ruleSourceRevision
        || !m_ruleValueModel->canAcceptPreparedRows(m_ruleValueModel->rowsRevision())) return;
    using Model = FirewallRuleModel;
    struct Request { Model::RowsHandle oldRows, rows; quint64 revision, sourceRevision, sortRevision; int columns, sortColumn; Qt::SortOrder sortOrder; ks::i18n::SourceTextSnapshot language; };
    struct Result { Model::PreparedRows plan; bool unchanged = false; };
    const auto* sort = dynamic_cast<network_value_detail::SortProxy*>(m_ruleTable->model());
    const Request request{m_ruleValueModel->rowsHandle(), m_ruleEntryList,
        m_ruleValueModel->rowsRevision(), m_ruleSourceRevision, sort->sortRevision(), m_ruleValueModel->columnCount(), sort->sortColumn(), sort->sortOrder(), ks::i18n::LanguageManager::instance().sourceTextSnapshot()};
    const QPointer<Model> model(m_ruleValueModel);
    if (!m_ruleDiffOperation) m_ruleDiffOperation = new ks::ui::AsyncOperation(this);
    m_ruleDiffRequestedRevision = request.sourceRevision;
    m_ruleDiffOperation->submit<Request, Result>(request,
        [](const Request& value, const ks::ui::AsyncOperationToken&) {
            // Preserve the page's original unchanged-snapshot fast path,
            // including duplicate-key snapshots that must not gain a reset.
            auto rows = *value.rows;
            network_value_detail::sortRows(rows, value.sortColumn, value.sortOrder, value.language, ruleColumnText, value.oldRows.get(),
                [](const FirewallRuleEntry& row) { return row.fingerprintText.toUtf8().toStdString(); });
            if (value.oldRows->size() == rows.size()
                && std::equal(value.oldRows->cbegin(), value.oldRows->cend(), rows.cbegin(), sameFirewallRule))
            {
                Result result;
                result.plan.baseRevision = value.revision;
                result.unchanged = true;
                return result;
            }
            return Result{Model::prepareRows(value.oldRows, std::move(rows), value.columns,
                [](const FirewallRuleEntry& row) { return row.fingerprintText.toUtf8().toStdString(); },
                [](const FirewallRuleEntry& a, const FirewallRuleEntry& b) {
                    return sameFirewallRule(a, b) ? std::vector<Model::ColumnChange>{}
                        : std::vector<Model::ColumnChange>{{0, RuleColumnCount - 1, {}}};
                }, value.revision), false};
        },
        [owner, model, sourceRevision = request.sourceRevision, sortRevision = request.sortRevision](Result& result, std::uint64_t ticket) {
            if (!owner || !owner->m_ruleDiffOperation->isCurrent(ticket)) return true;
            owner->m_ruleDiffRequestedRevision.reset();
            auto* proxy = dynamic_cast<network_value_detail::SortProxy*>(owner->m_ruleTable->model());
            if (!model || owner->m_ruleValueModel != model.data() || !proxy || proxy->sourceModel() != model.data()
                || owner->m_ruleSourceRevision != sourceRevision || proxy->sortRevision() != sortRevision
                || !model->canAcceptPreparedRows(result.plan.baseRevision))
            { owner->presentPendingFirewallValues(); return true; }
            if (!owner->m_ruleTable->isVisible()) return true;
            if (ks::ui::DeferTablePresentationIfValueCaptureOpen(owner.data(),
                QStringLiteral("firewall-rule-table-append"), {owner->m_ruleTable},
                [owner]() { if (owner) owner->presentPendingFirewallValues(); })) return true;
            if (!result.unchanged && !owner->m_ruleValueModel->setPreparedRows(std::move(result.plan)))
            { owner->presentPendingFirewallValues(); return true; }
            if (!owner) return true;
            if (owner->m_ruleSourceRevision != sourceRevision)
            { owner->presentPendingFirewallValues(); return true; }
            owner->m_ruleProjectionDirty = false;
            if (!result.unchanged)
            {
                owner->m_ruleFilterSource.reset();
                owner->m_ruleFilterDirty = true;
            }
            if (result.unchanged && !owner->m_ruleFilterDirty) return true;
            owner->applyRuleFilterToRows();
            if (!owner) return true;
            owner->updateRuleActionButtons();
            if (owner) owner->updateRuleDetailEditor();
            return true;
        }, [owner](std::exception_ptr) { if (owner) owner->m_ruleDiffRequestedRevision.reset(); });
}

void NetworkFirewallPage::applyRuleFilterToRows()
{
    if (!m_ruleTable) return;
    m_ruleFilterDirty = true;
    if (!m_ruleTable->isVisible() || m_ruleProjectionDirty) return;
    const QPointer<NetworkFirewallPage> owner(this);
    if (ks::ui::DeferTablePresentationIfValueCaptureOpen(this,
        QStringLiteral("firewall_rule_filter"), {m_ruleTable},
        [owner]() { if (owner) owner->applyRuleFilterToRows(); })) return;
    const auto filter = m_ruleSearchEdit ? m_ruleSearchEdit->text().trimmed().toCaseFolded() : QString();
    const bool enabledOnly = m_ruleEnabledOnlyCheck && m_ruleEnabledOnlyCheck->isChecked();
    if (filter.isEmpty() && !enabledOnly)
    {
        if (m_ruleFilterOperation) m_ruleFilterOperation->cancel();
        ks::ui::ApplyTableRowFilterPredicateIncrementally(m_ruleTable, {});
        clearFilteredFirewallSelection(m_ruleTable);
        m_ruleFilterDirty = false;
        updateRuleActionButtons();
        return;
    }
    if (!m_ruleFilterSource)
        m_ruleFilterSource = m_ruleValueModel->rowsHandle();
    struct Request { std::shared_ptr<const std::vector<FirewallRuleEntry>> source; QString filter; bool enabledOnly; };
    struct ExcludedRows { QSet<QString> keys, duplicateKeys; std::vector<bool> rows; };
    using Excluded = std::shared_ptr<const ExcludedRows>;
    const Request request{m_ruleFilterSource, filter, enabledOnly};
    if (!m_ruleFilterOperation) m_ruleFilterOperation = new ks::ui::AsyncOperation(this);
    m_ruleFilterDirty = false;
    m_ruleFilterOperation->submit<Request, Excluded>(request,
        [](const Request& value, const ks::ui::AsyncOperationToken& token) -> Excluded {
            auto excluded = std::make_shared<ExcludedRows>();
            QSet<QString> seen;
            excluded->rows.reserve(value.source->size());
            for (const auto& entry : *value.source)
            {
                if (token.isCanceled()) return {};
                if (seen.contains(entry.fingerprintText)) excluded->duplicateKeys.insert(entry.fingerprintText);
                else seen.insert(entry.fingerprintText);
                const bool hidden = (!value.filter.isEmpty() && !entry.searchDocumentText.contains(value.filter))
                    || (value.enabledOnly && !entry.enabled);
                excluded->rows.push_back(hidden);
                if (hidden) excluded->keys.insert(entry.fingerprintText);
            }
            return ks::ui::RetainCompleteExportSnapshot(std::shared_ptr<const ExcludedRows>(std::move(excluded)));
        },
        [owner, request](const Excluded& excluded, std::uint64_t ticket) {
            if (!owner || !excluded || !owner->m_ruleFilterOperation->isCurrent(ticket)
                || owner->m_ruleFilterSource != request.source
                || owner->m_ruleProjectionDirty
                || (owner->m_ruleSearchEdit ? owner->m_ruleSearchEdit->text().trimmed().toCaseFolded() : QString()) != request.filter
                || (owner->m_ruleEnabledOnlyCheck && owner->m_ruleEnabledOnlyCheck->isChecked()) != request.enabledOnly) return true;
            if (!owner->m_ruleTable->isVisible()) { owner->m_ruleFilterDirty = true; return true; }
            if (ks::ui::DeferTablePresentationIfValueCaptureOpen(owner.data(),
                QStringLiteral("firewall_rule_filter"), {owner->m_ruleTable},
                [owner]() { if (owner) owner->applyRuleFilterToRows(); })) return true;
            const QPointer<FirewallRuleModel> model = owner->m_ruleValueModel;
            const QPointer<network_value_detail::SortProxy> proxy = dynamic_cast<network_value_detail::SortProxy*>(owner->m_ruleTable->model());
            ks::ui::ApplyTableRowFilterPredicateIncrementally(owner->m_ruleTable,
                [model, proxy, excluded](const QModelIndex& index) {
                    if (!model || !proxy) return false;
                    const int sourceRow = proxy->mapToSource(index).row();
                    const auto* entry = model->rowAt(sourceRow);
                    if (!entry) return false;
                    // Duplicate-key snapshots already reset in FlatTableModel.
                    // Keep their per-source-row outcomes distinct until then.
                    if (excluded->duplicateKeys.contains(entry->fingerprintText))
                        return sourceRow >= 0 && sourceRow < static_cast<int>(excluded->rows.size())
                            && excluded->rows[static_cast<std::size_t>(sourceRow)];
                    return excluded->keys.contains(entry->fingerprintText);
                });
            if (owner) clearFilteredFirewallSelection(owner->m_ruleTable);
            if (owner) owner->updateRuleActionButtons();
            if (owner) owner->updateRuleDetailEditor();
            return true;
        },
        [owner](std::exception_ptr) { if (owner) owner->m_ruleFilterDirty = true; });
}

void NetworkFirewallPage::updateRuleActionButtons()
{
    const int visibleSelectedRowCount = m_ruleTable
        ? static_cast<int>(network_value_detail::selectedRows(m_ruleTable->selectionModel(), 2,
            [this](int row) { return !ks::ui::IsTableRowExcludedByFilter(m_ruleTable, row); }).size()) : 0;

    const bool hasSingleSelection = visibleSelectedRowCount == 1;
    const bool hasSelection = visibleSelectedRowCount > 0;

    if (m_editRuleButton != nullptr)
    {
        m_editRuleButton->setEnabled(hasSingleSelection);
    }
    if (m_toggleRuleButton != nullptr)
    {
        m_toggleRuleButton->setEnabled(hasSingleSelection);
    }
    if (m_deleteRuleButton != nullptr)
    {
        m_deleteRuleButton->setEnabled(hasSelection);
    }

    if (m_toggleRuleButton != nullptr && hasSingleSelection)
    {
        FirewallRuleEntry selectedRuleEntryValue;
        if (selectedRuleEntry(&selectedRuleEntryValue))
        {
            const QString text = selectedRuleEntryValue.enabled ? QStringLiteral("禁用") : QStringLiteral("启用");
            if (m_toggleRuleButton->text() != text) m_toggleRuleButton->setText(text);
        }
    }
    else if (m_toggleRuleButton != nullptr)
    {
        if (m_toggleRuleButton->text() != QStringLiteral("启用/禁用"))
            m_toggleRuleButton->setText(QStringLiteral("启用/禁用"));
    }
}

void NetworkFirewallPage::updateRuleDetailEditor()
{
    if (m_ruleDetailEditor == nullptr || m_ruleTable == nullptr || !m_ruleTable->isVisible()) return;

    FirewallRuleEntry ruleEntry;
    if (!selectedRuleEntry(&ruleEntry))
    {
        m_ruleDetailEditor->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("请选择一条防火墙规则查看完整详情。")));
        return;
    }

    ks::ui::FieldDocument detailText;
    detailText.field(QStringLiteral("名称"), QStringLiteral("%1").arg(safeText(ruleEntry.nameText)));
    detailText.field(QStringLiteral("启用"), QStringLiteral("%1").arg(ruleEntry.enabled ? QStringLiteral("是") : QStringLiteral("否")));
    detailText.field(QStringLiteral("动作"), QStringLiteral("%1").arg(safeText(ruleEntry.actionText)));
    detailText.field(QStringLiteral("方向"), QStringLiteral("%1").arg(safeText(ruleEntry.directionText)));
    detailText.field(QStringLiteral("配置文件"), QStringLiteral("%1").arg(safeText(ruleEntry.profilesText)));
    detailText.field(QStringLiteral("协议"), QStringLiteral("%1").arg(safeText(ruleEntry.protocolText)));
    detailText.field(QStringLiteral("本地端口"), QStringLiteral("%1").arg(safeText(ruleEntry.localPortsText)));
    detailText.field(QStringLiteral("远端端口"), QStringLiteral("%1").arg(safeText(ruleEntry.remotePortsText)));
    // ICMP 类型只对 ICMPv4/ICMPv6 规则读取，其它协议显示为“-”。
    detailText.field(QStringLiteral("ICMP 类型"), QStringLiteral("%1").arg(safeText(ruleEntry.icmpTypesText)));
    detailText.field(QStringLiteral("本地地址"), QStringLiteral("%1").arg(safeText(ruleEntry.localAddressesText)));
    detailText.field(QStringLiteral("远端地址"), QStringLiteral("%1").arg(safeText(ruleEntry.remoteAddressesText)));
    detailText.field(QStringLiteral("应用程序"), QStringLiteral("%1").arg(safeText(ruleEntry.applicationText)));
    detailText.field(QStringLiteral("服务"), QStringLiteral("%1").arg(safeText(ruleEntry.serviceText)));
    detailText.field(QStringLiteral("分组"), QStringLiteral("%1").arg(safeText(ruleEntry.groupingText)));
    detailText.field(QStringLiteral("描述"), QStringLiteral("%1").arg(safeText(ruleEntry.descriptionText)));
    detailText.field(QStringLiteral("规则指纹"), QStringLiteral("%1").arg(safeText(ruleEntry.fingerprintText)));
    m_ruleDetailEditor->setDocument(detailText);
}

void NetworkFirewallPage::showRuleContextMenu(const QPoint& localPosition)
{
    if (m_ruleTable == nullptr)
    {
        return;
    }

    // 右键落在已经选中的行上时不能重设选择：selectRow 会把多选压回单行，
    // 用户框选十条规则再右键“删除规则”，实际只删掉了鼠标底下那一条，
    // 而且删完列表一刷新，剩下九条还在——看上去像操作没生效。
    // 只有右键点在选区之外时才把选择移过去，这也是资源管理器的行为。
    const QModelIndex clickedIndex = m_ruleTable->indexAt(localPosition);
    if (clickedIndex.isValid())
    {
        QItemSelectionModel* ruleSelectionModel = m_ruleTable->selectionModel();
        // 本表是 SelectRows，整行选中时点到的那一格自然也在选区内。
        const bool clickedRowAlreadySelected =
            ruleSelectionModel != nullptr && ruleSelectionModel->isSelected(clickedIndex);
        if (!clickedRowAlreadySelected)
        {
            m_ruleTable->setCurrentIndex(clickedIndex);
            m_ruleTable->selectRow(clickedIndex.row());
        }
        else if (ruleSelectionModel != nullptr)
        {
            // 保留整片选区，只把“当前项”移到右键处，菜单里的单条动作仍有明确目标。
            ruleSelectionModel->setCurrentIndex(clickedIndex, QItemSelectionModel::NoUpdate);
        }
    }

    FirewallRuleEntry selectedEntry;
    const bool hasSingleRule = selectedRuleEntry(&selectedEntry);
    const auto selectedRows = m_ruleTable->selectionModel() != nullptr
        ? network_value_detail::selectedRows(m_ruleTable->selectionModel(), 1,
            [this](int row) { return !ks::ui::IsTableRowExcludedByFilter(m_ruleTable, row); }) : QModelIndexList{};
    const bool hasAnySelection = std::any_of(selectedRows.cbegin(), selectedRows.cend(), [this](const QModelIndex& row) {
        return !ks::ui::IsTableRowExcludedByFilter(m_ruleTable, row.row());
    });

    QMenu menu(m_ruleTable);
    menu.setStyleSheet(KswordTheme::ContextMenuStyle());
    QAction* addAction = menu.addAction(
        QIcon(QStringLiteral(":/Icon/plus.svg")),
        QStringLiteral("新增规则"));
    QAction* editAction = menu.addAction(
        QIcon(QStringLiteral(":/Icon/process_details.svg")),
        QStringLiteral("编辑规则"));
    editAction->setEnabled(hasSingleRule);
    QAction* toggleAction = menu.addAction(
        QIcon(QStringLiteral(":/Icon/process_suspend.svg")),
        hasSingleRule && selectedEntry.enabled
            ? QStringLiteral("禁用规则")
            : QStringLiteral("启用规则"));
    toggleAction->setEnabled(hasSingleRule);
    QAction* refreshAction = menu.addAction(
        QIcon(QStringLiteral(":/Icon/process_refresh.svg")),
        QStringLiteral("刷新规则"));
    QAction* deleteAction = menu.addAction(
        QIcon(QStringLiteral(":/Icon/log_clear.svg")),
        QStringLiteral("删除规则"));
    deleteAction->setEnabled(hasAnySelection);

    // ---- 程序文件跳转：弹菜单前从右键所在行（当前项）冻结“程序”列路径，点击时不再读表格 ----
    // ruleFileTarget：当前行程序文件的冻结跳转目标；规则在菜单打开期间刷新也不影响它。
    FirewallFileJumpTarget ruleFileTarget;
    // ruleTargetIndex：只认右键实际命中的行；点在空白处时为无效索引，不回退到之前的当前项。
    const QModelIndex ruleTargetIndex = clickedIndex;
    // ruleSortProxy：规则表的排序代理，用来把视图行号换算成模型行号。
    const auto* ruleSortProxy = dynamic_cast<network_value_detail::SortProxy*>(m_ruleTable->model());
    // ruleTargetEntry：当前行对应的规则值；空白处右键、行已被筛掉或模型不可用时为空。
    const FirewallRuleEntry* ruleTargetEntry =
        ruleTargetIndex.isValid()
            && ruleSortProxy != nullptr
            && m_ruleValueModel != nullptr
            && !ks::ui::IsTableRowExcludedByFilter(m_ruleTable, ruleTargetIndex.row())
        ? m_ruleValueModel->rowAt(ruleSortProxy->mapToSource(ruleTargetIndex).row())
        : nullptr;
    if (ruleTargetEntry != nullptr)
    {
        ruleFileTarget = resolveFirewallFileJumpTarget(
            ruleTargetEntry->applicationText,
            ks::i18n::sourceText(QStringLiteral("此规则适用于所有程序，没有指定程序文件")));
    }
    else
    {
        ruleFileTarget.disabledTip = ks::i18n::sourceText(QStringLiteral("请在一条记录上右键"));
    }

    // 禁用原因写在悬停说明里，菜单需要打开 tooltip 显示。
    menu.setToolTipsVisible(true);
    menu.addSeparator();
    QAction* locateFileAction = menu.addAction(
        QIcon(QStringLiteral(":/Icon/process_open_folder.svg")),
        QStringLiteral("在文件页定位"));
    QAction* fileDetailAction = menu.addAction(
        QIcon(QStringLiteral(":/Icon/process_details.svg")),
        QStringLiteral("查看文件属性"));
    applyFirewallFileActionState(locateFileAction, fileDetailAction, ruleFileTarget);
    menu.addSeparator();
    QAction* copyAction = menu.addAction(
        QIcon(QStringLiteral(":/Icon/process_copy_row.svg")),
        QStringLiteral("复制当前行"));
    // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
    ks::ui::SetTableContextActionRole(copyAction, ks::ui::TableContextActionRole::CopyRows);
    copyAction->setEnabled(!ks::ui::IsTableRowExcludedByFilter(m_ruleTable, m_ruleTable->currentIndex().row()));

    const QAction* selectedAction = menu.exec(
        m_ruleTable->viewport()->mapToGlobal(localPosition));
    if (selectedAction == addAction)
    {
        addFirewallRule();
    }
    else if (selectedAction == editAction)
    {
        editSelectedFirewallRule();
    }
    else if (selectedAction == toggleAction)
    {
        toggleSelectedFirewallRuleEnabled();
    }
    else if (selectedAction == refreshAction)
    {
        refreshRulesAsync(true);
    }
    else if (selectedAction == deleteAction)
    {
        deleteSelectedFirewallRules();
    }
    else if (selectedAction == locateFileAction && !ruleFileTarget.filePath.isEmpty())
    {
        // 使用弹菜单前冻结的路径，跳转由主窗口排队完成。
        ks::ui::RequestLocateFileInFileDock(ruleFileTarget.filePath);
    }
    else if (selectedAction == fileDetailAction && !ruleFileTarget.filePath.isEmpty())
    {
        // 使用弹菜单前冻结的路径，跳转由主窗口排队完成。
        ks::ui::RequestOpenFileDetailByPath(ruleFileTarget.filePath);
    }
    else if (selectedAction == copyAction)
    {
        const int rowIndex = m_ruleTable->currentIndex().row();
        if (ks::ui::IsTableRowExcludedByFilter(m_ruleTable, rowIndex)) return;
        QStringList rowFields;
        rowFields.reserve(m_ruleTable->model()->columnCount());
        for (int columnIndex = 0; columnIndex < m_ruleTable->model()->columnCount(); ++columnIndex)
        {
            rowFields.push_back(m_ruleTable->model()->index(rowIndex, columnIndex).data().toString());
        }
        if (QGuiApplication::clipboard() != nullptr)
        {
            QGuiApplication::clipboard()->setText(rowFields.join(QLatin1Char('\t')));
        }
    }
}

bool NetworkFirewallPage::selectedRuleEntry(FirewallRuleEntry* ruleEntryOut) const
{
    if (ruleEntryOut == nullptr || m_ruleTable == nullptr || m_ruleTable->selectionModel() == nullptr)
    {
        return false;
    }

    const auto rows = network_value_detail::selectedRows(m_ruleTable->selectionModel(), 1,
        [this](int row) { return !ks::ui::IsTableRowExcludedByFilter(m_ruleTable, row); });
    if (rows.isEmpty()) return false;
    const auto* proxy = dynamic_cast<network_value_detail::SortProxy*>(m_ruleTable->model());
    const auto* entry = proxy ? m_ruleValueModel->rowAt(proxy->mapToSource(rows.front()).row()) : nullptr;
    if (!entry) return false;
    *ruleEntryOut = *entry;
    return true;
}

int NetworkFirewallPage::ruleNameDuplicateCount(const QString& ruleNameText) const
{
    return static_cast<int>(std::count_if(
        m_ruleEntryList->begin(),
        m_ruleEntryList->end(),
        [&ruleNameText](const FirewallRuleEntry& ruleEntry)
        {
            return ruleEntry.nameText.compare(ruleNameText, Qt::CaseSensitive) == 0;
        }));
}

// enumerateFirewallRulesSnapshot 作用：
// - 输入：错误文本输出；
// - 处理：委托给文件级的 enumerateFirewallRulesSnapshotShared；实现下沉到文件级
//         是为了让 detach 的后台任务在页面析构后也能安全跑完；
// - 返回：规则列表。
std::vector<NetworkFirewallPage::FirewallRuleEntry>
NetworkFirewallPage::enumerateFirewallRulesSnapshot(QString* errorTextOut) const
{
    return enumerateFirewallRulesSnapshotShared(errorTextOut);
}

// addFirewallRuleEntryToSystemShared 作用：
// - 输入：新规则快照、错误文本输出；
// - 处理：在调用线程初始化 COM，创建 INetFwRule 并写入 INetFwRules；不访问任何页面成员，
//         后台线程与 UI 线程都可以调用；
// - 返回：写入成功时 true，失败时通过 errorTextOut 返回错误。
static bool addFirewallRuleEntryToSystemShared(
    const NetworkFirewallPage::FirewallRuleEntry& ruleEntry,
    QString* errorTextOut)
{
    ScopedComInitialize comInitializer(COINIT_APARTMENTTHREADED);
    if (!comInitializer.succeeded())
    {
        if (errorTextOut != nullptr)
        {
            *errorTextOut = QStringLiteral("初始化 COM 失败：0x%1")
                .arg(static_cast<unsigned long>(comInitializer.result()), 0, 16);
        }
        return false;
    }

    INetFwPolicy2* policyPointer = nullptr;
    HRESULT result = CoCreateInstance(
        __uuidof(NetFwPolicy2),
        nullptr,
        CLSCTX_INPROC_SERVER,
        __uuidof(INetFwPolicy2),
        reinterpret_cast<void**>(&policyPointer));
    if (FAILED(result) || policyPointer == nullptr)
    {
        if (errorTextOut != nullptr)
        {
            *errorTextOut = QStringLiteral("创建 INetFwPolicy2 失败：0x%1")
                .arg(static_cast<unsigned long>(result), 0, 16);
        }
        return false;
    }

    INetFwRules* rulesPointer = nullptr;
    result = policyPointer->get_Rules(&rulesPointer);
    if (FAILED(result) || rulesPointer == nullptr)
    {
        releaseComPointer(policyPointer);
        if (errorTextOut != nullptr)
        {
            *errorTextOut = QStringLiteral("获取规则集合失败：0x%1")
                .arg(static_cast<unsigned long>(result), 0, 16);
        }
        return false;
    }

    INetFwRule* newRulePointer = nullptr;
    result = CoCreateInstance(
        __uuidof(NetFwRule),
        nullptr,
        CLSCTX_INPROC_SERVER,
        __uuidof(INetFwRule),
        reinterpret_cast<void**>(&newRulePointer));
    if (FAILED(result) || newRulePointer == nullptr)
    {
        releaseComPointer(rulesPointer);
        releaseComPointer(policyPointer);
        if (errorTextOut != nullptr)
        {
            *errorTextOut = QStringLiteral("创建 INetFwRule 失败：0x%1")
                .arg(static_cast<unsigned long>(result), 0, 16);
        }
        return false;
    }

    ScopedBstr nameText(bstrFromQString(ruleEntry.nameText));
    ScopedBstr descriptionText(bstrFromQString(ruleEntry.descriptionText));
    ScopedBstr applicationText(bstrFromQString(ruleEntry.applicationText));
    ScopedBstr serviceText(bstrFromQString(ruleEntry.serviceText));
    ScopedBstr localPortsText(bstrFromQString(ruleEntry.localPortsText));
    ScopedBstr remotePortsText(bstrFromQString(ruleEntry.remotePortsText));
    ScopedBstr localAddressesText(bstrFromQString(ruleEntry.localAddressesText));
    ScopedBstr remoteAddressesText(bstrFromQString(ruleEntry.remoteAddressesText));
    ScopedBstr groupingText(bstrFromQString(ruleEntry.groupingText));

    result = newRulePointer->put_Name(nameText.get());
    if (SUCCEEDED(result) && descriptionText.get() != nullptr)
    {
        result = newRulePointer->put_Description(descriptionText.get());
    }
    if (SUCCEEDED(result) && applicationText.get() != nullptr)
    {
        result = newRulePointer->put_ApplicationName(applicationText.get());
    }
    if (SUCCEEDED(result) && serviceText.get() != nullptr)
    {
        result = newRulePointer->put_ServiceName(serviceText.get());
    }
    if (SUCCEEDED(result))
    {
        result = newRulePointer->put_Protocol(ruleEntry.protocolValue);
    }
    if (SUCCEEDED(result) && localPortsText.get() != nullptr)
    {
        result = newRulePointer->put_LocalPorts(localPortsText.get());
    }
    if (SUCCEEDED(result) && remotePortsText.get() != nullptr)
    {
        result = newRulePointer->put_RemotePorts(remotePortsText.get());
    }
    // ICMP 类型与代码：仅 ICMP 规则且填写了内容时写入；留空沿用系统默认（全部类型）。
    ScopedBstr icmpTypesText(isFirewallIcmpProtocol(ruleEntry.protocolValue)
        ? bstrFromQString(ruleEntry.icmpTypesText)
        : nullptr);
    if (SUCCEEDED(result) && icmpTypesText.get() != nullptr)
    {
        result = newRulePointer->put_IcmpTypesAndCodes(icmpTypesText.get());
    }
    if (SUCCEEDED(result) && localAddressesText.get() != nullptr)
    {
        result = newRulePointer->put_LocalAddresses(localAddressesText.get());
    }
    if (SUCCEEDED(result) && remoteAddressesText.get() != nullptr)
    {
        result = newRulePointer->put_RemoteAddresses(remoteAddressesText.get());
    }
    if (SUCCEEDED(result) && groupingText.get() != nullptr)
    {
        result = newRulePointer->put_Grouping(groupingText.get());
    }
    if (SUCCEEDED(result))
    {
        result = newRulePointer->put_Direction(static_cast<NET_FW_RULE_DIRECTION>(ruleEntry.directionValue));
    }
    if (SUCCEEDED(result))
    {
        result = newRulePointer->put_Profiles(ruleEntry.profilesValue);
    }
    if (SUCCEEDED(result))
    {
        result = newRulePointer->put_Action(static_cast<NET_FW_ACTION>(ruleEntry.actionValue));
    }
    if (SUCCEEDED(result))
    {
        result = newRulePointer->put_Enabled(ruleEntry.enabled ? VARIANT_TRUE : VARIANT_FALSE);
    }
    if (SUCCEEDED(result))
    {
        result = rulesPointer->Add(newRulePointer);
    }

    releaseComPointer(newRulePointer);
    releaseComPointer(rulesPointer);
    releaseComPointer(policyPointer);

    if (FAILED(result))
    {
        if (errorTextOut != nullptr)
        {
            *errorTextOut = QStringLiteral("写入防火墙规则失败：0x%1")
                .arg(static_cast<unsigned long>(result), 0, 16);
        }
        return false;
    }
    return true;
}

// addFirewallRuleEntryToSystem 作用：
// - 输入：新规则快照、错误文本输出；
// - 处理：委托给文件级的 addFirewallRuleEntryToSystemShared，保留原成员接口；
// - 返回：写入成功时 true。
bool NetworkFirewallPage::addFirewallRuleEntryToSystem(
    const FirewallRuleEntry& ruleEntry,
    QString* errorTextOut) const
{
    return addFirewallRuleEntryToSystemShared(ruleEntry, errorTextOut);
}

// updateFirewallRuleEntryInSystem 作用：
// - 输入：原指纹、新规则内容、错误文本输出；
// - 处理：委托给文件级的 updateFirewallRuleInSystemShared；规则名取自指纹首段，
//         用于先走 INetFwRules::Item 直取而不是整表枚举；
// - 返回：写回成功时 true。
bool NetworkFirewallPage::updateFirewallRuleEntryInSystem(
    const QString& originalFingerprintText,
    const FirewallRuleEntry& updatedRuleEntry,
    QString* errorTextOut) const
{
    return updateFirewallRuleInSystemShared(
        originalFingerprintText.section(QStringLiteral("||"), 0, 0),
        originalFingerprintText,
        updatedRuleEntry,
        errorTextOut);
}

// setFirewallRuleEnabledInSystem 作用：
// - 输入：规则指纹、目标启用状态、错误文本输出；
// - 处理：委托给文件级的 setFirewallRuleEnabledInSystemShared；规则名取自指纹首段；
// - 返回：写回成功时 true。
bool NetworkFirewallPage::setFirewallRuleEnabledInSystem(
    const QString& fingerprintText,
    const bool enabled,
    QString* errorTextOut) const
{
    return setFirewallRuleEnabledInSystemShared(
        fingerprintText.section(QStringLiteral("||"), 0, 0),
        fingerprintText,
        enabled,
        errorTextOut);
}

// deleteFirewallRuleFromSystem 作用：
// - 输入：规则名称、错误文本输出；
// - 处理：委托给文件级的 deleteFirewallRulesFromSystemShared 删除单条；
// - 返回：删除成功时 true。
bool NetworkFirewallPage::deleteFirewallRuleFromSystem(
    const QString& ruleNameText,
    QString* errorTextOut) const
{
    int deletedCount = 0;
    return deleteFirewallRulesFromSystemShared(QStringList{ruleNameText}, &deletedCount, errorTextOut);
}

void NetworkFirewallPage::addFirewallRule()
{
    if (!ks::ui::isCurrentProcessElevated())
    {
        (void)ks::ui::requestAdministratorRestartForFeature(this, QStringLiteral("新增防火墙规则"));
        return;
    }
    NetworkFirewallRuleEditorDialog dialog(nullptr, this);
    if (dialog.exec() != QDialog::Accepted)
    {
        return;
    }

    // 编辑器只返回用户输入，展示文本与指纹在这里补齐，与原内嵌编辑器提交结果一致。
    FirewallRuleEntry ruleEntry = dialog.ruleEntry();
    finalizeEditedFirewallRule(ruleEntry);
    // 写入系统改为后台执行并显示进度；失败提示与成功后刷新沿用原有行为。
    submitNewFirewallRule(ruleEntry);
}

void NetworkFirewallPage::submitNewFirewallRule(const FirewallRuleEntry& ruleEntry)
{
    // taskState：页面与后台任务之间的握手状态；页面析构后 owner 置空，迟到结果被丢弃。
    const std::shared_ptr<FirewallAsyncTaskState> taskState = acquireFirewallAsyncTaskState(this);
    if (!taskState)
    {
        return;
    }
    // 新增与编辑/启停/删除共用规则串行位，避免两个策略提交交错。
    bool expectedMutation = false;
    if (!taskState->ruleMutationInProgress.compare_exchange_strong(expectedMutation, true))
    {
        // 编辑器里填好的规则这次没有写入：弹窗告知，避免只在状态栏提示而被忽略。
        QMessageBox::warning(this, QStringLiteral("新增规则失败"), QStringLiteral("防火墙规则正在刷新，请稍候。"));
        setStatusText(QStringLiteral("防火墙规则正在刷新，请稍候。"));
        return;
    }

    // 新增规则进度：INetFwRules::Add 是到防火墙服务的策略提交，提交后不可撤回，不提供取消。
    startFirewallPageProgress(this, kFirewallRuleActionProgressKey, QStringLiteral("正在写入防火墙规则"), 0);

    try
    {
        std::thread([taskState, ruleEntry]()
        {
            const AsyncWorkerScope workerScope(taskState);
            QString errorText; // errorText：写入失败时的原因，回到 UI 线程后显示。
            bool added = false; // added：规则是否已写入系统。
            try
            {
                added = addFirewallRuleEntryToSystemShared(ruleEntry, &errorText);
            }
            catch (...)
            {
                errorText = QStringLiteral("刷新失败");
            }

            std::lock_guard<std::mutex> dispatchGuard(taskState->dispatchMutex);
            NetworkFirewallPage* const receiver = taskState->owner;
            if (receiver == nullptr)
            {
                taskState->ruleMutationInProgress.store(false);
                return;
            }
            QMetaObject::invokeMethod(
                receiver,
                [taskState, added, errorText, ruleNameText = ruleEntry.nameText]()
                {
                    NetworkFirewallPage* pagePointer = nullptr;
                    {
                        std::lock_guard<std::mutex> stateGuard(taskState->dispatchMutex);
                        pagePointer = taskState->owner;
                    }
                    taskState->ruleMutationInProgress.store(false);
                    if (pagePointer == nullptr)
                    {
                        return;
                    }
                    // 写入已返回：先收起规则动作进度行，再提示或刷新。
                    finishFirewallPageProgress(pagePointer, kFirewallRuleActionProgressKey);
                    if (!added)
                    {
                        // privilegePromptHandled：权限恢复提示已展示时仅保留页面状态，不重复弹窗。
                        const bool privilegePromptHandled =
                            ks::ui::promptForPrivilegeFailure(pagePointer, QStringLiteral("新增防火墙规则"), errorText);
                        if (!privilegePromptHandled)
                        {
                            QMessageBox::warning(pagePointer, QStringLiteral("新增规则失败"), errorText);
                        }
                        pagePointer->setStatusText(errorText);
                        return;
                    }

                    pagePointer->setStatusText(QStringLiteral("已新增防火墙规则：%1").arg(ruleNameText));
                    pagePointer->refreshRulesAsync(true);
                },
                Qt::QueuedConnection);
        }).detach();
    }
    catch (...)
    {
        taskState->ruleMutationInProgress.store(false);
        // 后台线程未能创建：收起刚开始的进度行。
        finishFirewallPageProgress(this, kFirewallRuleActionProgressKey);
        setStatusText(QStringLiteral("刷新失败"));
    }
}

void NetworkFirewallPage::addBlockRuleFromEvidence(
    const QString& remoteAddress,
    const QString& remotePort,
    const QString& protocolText,
    const QString& directionText,
    const QString& sourceText,
    const std::uint32_t observedProcessId,
    const std::uint64_t expectedProcessCreationTime100ns,
    const QString& expectedProcessImagePath,
    const QString& applicationPathHint)
{
    if (!ks::ui::isCurrentProcessElevated())
    {
        (void)ks::ui::requestAdministratorRestartForFeature(this, QStringLiteral("新增防火墙规则"));
        return;
    }

    const bool isInbound = directionText.compare(QStringLiteral("Inbound"), Qt::CaseInsensitive) == 0;
    const bool isOutbound = directionText.compare(QStringLiteral("Outbound"), Qt::CaseInsensitive) == 0;
    if (!isInbound && !isOutbound)
    {
        QMessageBox::warning(
            this,
            QStringLiteral("预填阻断规则"),
            QStringLiteral("审计证据未包含可信的入站或出站方向，无法安全预填防火墙规则。"));
        return;
    }
    if (remoteAddress.trimmed().isEmpty())
    {
        QMessageBox::warning(
            this,
            QStringLiteral("预填阻断规则"),
            QStringLiteral("审计证据未包含可信的远端地址，无法安全预填防火墙规则。"));
        return;
    }

    FirewallRuleEntry initialRule;
    initialRule.nameText = QStringLiteral("KSword 阻断 - %1").arg(sourceText);

    // 不能把历史 NIDS 行中的裸 PID 直接写进规则。只有当前创建时间和镜像路径都与
    // 告警产生时的快照一致，才把“程序”条件预填到 Windows Firewall 规则中。
    bool processIdentityMatches = false;
    QString currentProcessImagePath;
    if (observedProcessId != 0U &&
        expectedProcessCreationTime100ns != 0U &&
        !expectedProcessImagePath.trimmed().isEmpty())
    {
        std::uint64_t creationTimeBeforePathRead100ns = 0U;
        if (ks::process::QueryProcessCreationTimeByPid(
                observedProcessId,
                &creationTimeBeforePathRead100ns,
                nullptr) &&
            creationTimeBeforePathRead100ns == expectedProcessCreationTime100ns)
        {
            currentProcessImagePath = QString::fromStdString(
                ks::process::QueryProcessPathByPid(observedProcessId)).trimmed();
            std::uint64_t creationTimeAfterPathRead100ns = 0U;
            if (ks::process::QueryProcessCreationTimeByPid(
                    observedProcessId,
                    &creationTimeAfterPathRead100ns,
                    nullptr) &&
                creationTimeAfterPathRead100ns == expectedProcessCreationTime100ns)
            {
                processIdentityMatches =
                    !currentProcessImagePath.isEmpty() &&
                    currentProcessImagePath.compare(
                        expectedProcessImagePath.trimmed(),
                        Qt::CaseInsensitive) == 0;
            }
        }
    }

    const QString trimmedApplicationPathHint = applicationPathHint.trimmed();
    const bool hasUsableApplicationPathHint =
        trimmedApplicationPathHint.size() >= 3 &&
        trimmedApplicationPathHint.at(1) == QLatin1Char(':') &&
        (trimmedApplicationPathHint.at(2) == QLatin1Char('\\') ||
            trimmedApplicationPathHint.at(2) == QLatin1Char('/'));
    if (processIdentityMatches)
    {
        initialRule.applicationText = currentProcessImagePath;
        initialRule.descriptionText = QStringLiteral(
            "由审计证据预填；已复核 PID=%1 的当前进程身份。请在保存前核对匹配范围。")
            .arg(observedProcessId);
    }
    else if (hasUsableApplicationPathHint)
    {
        initialRule.applicationText = trimmedApplicationPathHint;
        initialRule.descriptionText = QStringLiteral(
            "由审计证据预填；已带入 WFP 事件的应用程序路径。请在保存前核对匹配范围。");
    }
    else
    {
        initialRule.descriptionText = expectedProcessCreationTime100ns != 0U || !expectedProcessImagePath.trimmed().isEmpty()
            ? QStringLiteral("由审计证据预填；关联进程已退出、不可访问或 PID 已复用，未预填程序范围。请在保存前核对匹配范围。")
            : QStringLiteral("由审计证据预填；未能核验或提取应用程序范围。请在保存前核对匹配范围。");
    }
    initialRule.remoteAddressesText = remoteAddress.trimmed();
    initialRule.remotePortsText = remotePort.trimmed();
    initialRule.actionValue = NET_FW_ACTION_BLOCK;
    initialRule.directionValue = isInbound ? NET_FW_RULE_DIR_IN : NET_FW_RULE_DIR_OUT;
    initialRule.protocolValue = protocolText.compare(QStringLiteral("UDP"), Qt::CaseInsensitive) == 0
        ? NET_FW_IP_PROTOCOL_UDP
        : protocolText.compare(QStringLiteral("TCP"), Qt::CaseInsensitive) == 0
            ? NET_FW_IP_PROTOCOL_TCP
            : NET_FW_IP_PROTOCOL_ANY;
    initialRule.enabled = true;
    initialRule.profilesValue = NET_FW_PROFILE2_ALL;

    NetworkFirewallRuleEditorDialog dialog(&initialRule, this);
    if (dialog.exec() != QDialog::Accepted)
    {
        return;
    }
    // 编辑器只返回用户输入，展示文本与指纹在这里补齐。
    FirewallRuleEntry ruleEntry = dialog.ruleEntry();
    finalizeEditedFirewallRule(ruleEntry);
    // 写入系统改为后台执行并显示进度；失败提示与成功后刷新沿用原有行为。
    submitNewFirewallRule(ruleEntry);
}

void NetworkFirewallPage::addUdpEndpointBlockRuleFromEvidence(
    const QString& localEndpointText,
    const std::uint32_t observedProcessId)
{
    if (!ks::ui::isCurrentProcessElevated())
    {
        (void)ks::ui::requestAdministratorRestartForFeature(this, QStringLiteral("新增防火墙规则"));
        return;
    }

    const QString normalizedEndpoint = localEndpointText.trimmed();
    const int portSeparator = normalizedEndpoint.lastIndexOf(QLatin1Char(':'));
    bool portOk = false;
    const quint16 localPort = portSeparator > 0
        ? normalizedEndpoint.mid(portSeparator + 1).toUShort(&portOk, 10)
        : 0U;
    QString localAddress = portSeparator > 0
        ? normalizedEndpoint.left(portSeparator).trimmed()
        : QString();
    if (localAddress.startsWith(QLatin1Char('[')) && localAddress.endsWith(QLatin1Char(']')))
    {
        localAddress = localAddress.mid(1, localAddress.size() - 2);
    }
    if (!portOk || localPort == 0U || localAddress.isEmpty())
    {
        QMessageBox::warning(
            this,
            QStringLiteral("预填 UDP 阻断规则"),
            QStringLiteral("所选 UDP 端点格式无效，无法安全预填防火墙规则。"));
        return;
    }

    FirewallRuleEntry initialRule;
    initialRule.nameText = QStringLiteral("KSword 阻断 - NSI UDP");
    initialRule.descriptionText = QStringLiteral(
        "由 NSI UDP 端点预填；端点不携带方向，默认出站。请在保存前核对方向和匹配范围。PID=%1")
        .arg(observedProcessId);
    // 0.0.0.0/:: 代表任意本地地址；保留为空才能表达跨所有本机接口的同一端口规则。
    if (localAddress != QStringLiteral("0.0.0.0") && localAddress != QStringLiteral("::"))
    {
        initialRule.localAddressesText = localAddress;
    }
    initialRule.localPortsText = QString::number(localPort);
    initialRule.actionValue = NET_FW_ACTION_BLOCK;
    initialRule.directionValue = NET_FW_RULE_DIR_OUT;
    initialRule.protocolValue = NET_FW_IP_PROTOCOL_UDP;
    initialRule.enabled = true;
    initialRule.profilesValue = NET_FW_PROFILE2_ALL;

    NetworkFirewallRuleEditorDialog dialog(&initialRule, this);
    if (dialog.exec() != QDialog::Accepted)
    {
        return;
    }
    // 编辑器只返回用户输入，展示文本与指纹在这里补齐。
    FirewallRuleEntry ruleEntry = dialog.ruleEntry();
    finalizeEditedFirewallRule(ruleEntry);
    // 写入系统改为后台执行并显示进度；失败提示与成功后刷新沿用原有行为。
    submitNewFirewallRule(ruleEntry);
}

void NetworkFirewallPage::addTcpConnectionBlockRuleFromEvidence(
    const QString& localEndpointText,
    const QString& remoteEndpointText,
    const bool inbound,
    const std::uint32_t observedProcessId)
{
    // 写入防火墙规则需要管理员权限；未提权时沿用其它预填入口的重启提示。
    if (!ks::ui::isCurrentProcessElevated())
    {
        (void)ks::ui::requestAdministratorRestartForFeature(this, QStringLiteral("新增防火墙规则"));
        return;
    }

    // splitEndpoint：把“地址:端口”拆成地址和端口，IPv6 方括号写法去掉外层括号；
    // 返回 true 表示地址非空且端口在 1~65535 之间。
    const auto splitEndpoint = [](const QString& endpointText, QString* addressOut, quint16* portOut) -> bool
    {
        // normalizedEndpoint / portSeparator：去空白后的端点与最后一个冒号位置。
        const QString normalizedEndpoint = endpointText.trimmed();
        const int portSeparator = normalizedEndpoint.lastIndexOf(QLatin1Char(':'));
        // portOk / portValue：冒号后的十进制端口解析结果。
        bool portOk = false;
        const quint16 portValue = portSeparator > 0
            ? normalizedEndpoint.mid(portSeparator + 1).toUShort(&portOk, 10)
            : quint16(0);
        // addressText：冒号前的地址部分。
        QString addressText = portSeparator > 0
            ? normalizedEndpoint.left(portSeparator).trimmed()
            : QString();
        if (addressText.startsWith(QLatin1Char('[')) && addressText.endsWith(QLatin1Char(']')))
        {
            addressText = addressText.mid(1, addressText.size() - 2);
        }
        *addressOut = addressText;
        *portOut = portOk ? portValue : quint16(0);
        return portOk && portValue != 0U && !addressText.isEmpty();
    };

    // endpointAddress / endpointPort：入站取本地端点、出站取远端端点后拆出的地址和端口。
    QString endpointAddress;
    quint16 endpointPort = 0U;
    const bool endpointOk = splitEndpoint(
        inbound ? localEndpointText : remoteEndpointText,
        &endpointAddress,
        &endpointPort);
    // isWildcardAddress：0.0.0.0 / :: 表示任意地址；出站规则不能用它当远端条件。
    const bool isWildcardAddress =
        endpointAddress == QStringLiteral("0.0.0.0") || endpointAddress == QStringLiteral("::");
    if (!endpointOk || (!inbound && isWildcardAddress))
    {
        QMessageBox::warning(
            this,
            ks::i18n::sourceText(QStringLiteral("预填阻断规则")),
            inbound
                ? ks::i18n::sourceText(QStringLiteral("所选 TCP 连接没有可用的本地端口，无法预填规则。请刷新列表后重新选择。"))
                : ks::i18n::sourceText(QStringLiteral("所选 TCP 连接没有可用的远端地址和端口，无法预填规则。请刷新列表后重新选择。")));
        return;
    }

    // ---- 按推断方向组装初始规则：入站按本地端口，出站按远端地址和端口 ----
    FirewallRuleEntry initialRule;
    if (inbound)
    {
        initialRule.nameText = ks::i18n::sourceText(QStringLiteral("KSword 阻断 - TCP 入站"));
        initialRule.descriptionText = ks::i18n::sourceText(QStringLiteral(
            "由 TCP 监听端口预填，方向按连接状态推断为入站。请在保存前核对方向和匹配范围。PID=%1"))
            .arg(observedProcessId);
        // 任意本地地址留空，规则对本机所有接口上的这个端口生效。
        if (!isWildcardAddress)
        {
            initialRule.localAddressesText = endpointAddress;
        }
        initialRule.localPortsText = QString::number(endpointPort);
        initialRule.directionValue = NET_FW_RULE_DIR_IN;
    }
    else
    {
        initialRule.nameText = ks::i18n::sourceText(QStringLiteral("KSword 阻断 - TCP 出站"));
        initialRule.descriptionText = ks::i18n::sourceText(QStringLiteral(
            "由 TCP 连接预填，方向按连接状态推断为出站。请在保存前核对方向和匹配范围。PID=%1"))
            .arg(observedProcessId);
        initialRule.remoteAddressesText = endpointAddress;
        initialRule.remotePortsText = QString::number(endpointPort);
        initialRule.directionValue = NET_FW_RULE_DIR_OUT;
    }
    initialRule.actionValue = NET_FW_ACTION_BLOCK;
    initialRule.protocolValue = NET_FW_IP_PROTOCOL_TCP;
    initialRule.enabled = true;
    initialRule.profilesValue = NET_FW_PROFILE2_ALL;

    // ---- 规则编辑框就是确认步骤：用户点保存才写入系统，取消则不做任何修改 ----
    NetworkFirewallRuleEditorDialog dialog(&initialRule, this);
    if (dialog.exec() != QDialog::Accepted)
    {
        return;
    }
    // 编辑器只返回用户输入，展示文本与指纹在这里补齐（与 UDP 预填一致）。
    FirewallRuleEntry ruleEntry = dialog.ruleEntry();
    finalizeEditedFirewallRule(ruleEntry);
    // 写入系统改为后台执行并显示进度；失败提示与成功后刷新沿用原有行为。
    submitNewFirewallRule(ruleEntry);
}

void NetworkFirewallPage::editSelectedFirewallRule()
{
    if (!ks::ui::isCurrentProcessElevated())
    {
        (void)ks::ui::requestAdministratorRestartForFeature(this, QStringLiteral("编辑防火墙规则"));
        return;
    }
    FirewallRuleEntry originalRuleEntry;
    if (!selectedRuleEntry(&originalRuleEntry))
    {
        return;
    }

    NetworkFirewallRuleEditorDialog dialog(&originalRuleEntry, this);
    if (dialog.exec() != QDialog::Accepted)
    {
        return;
    }

    // 编辑器只返回用户输入，展示文本与指纹在这里补齐；定位仍使用原规则指纹。
    FirewallRuleEntry updatedRuleEntry = dialog.ruleEntry();
    finalizeEditedFirewallRule(updatedRuleEntry);
    const std::shared_ptr<FirewallAsyncTaskState> taskState = acquireFirewallAsyncTaskState(this);
    if (!taskState)
    {
        return;
    }
    bool expectedMutation = false;
    if (!taskState->ruleMutationInProgress.compare_exchange_strong(expectedMutation, true))
    {
        setStatusText(QStringLiteral("防火墙规则正在刷新，请稍候。"));
        return;
    }

    // 定位规则和逐字段写回都是到 MPSSVC 的策略提交，整段搬到后台线程；
    // UI 侧先置灰规则动作按钮，结果回来后由 updateRuleActionButtons 复原。
    if (m_editRuleButton != nullptr)
    {
        m_editRuleButton->setEnabled(false);
    }
    if (m_toggleRuleButton != nullptr)
    {
        m_toggleRuleButton->setEnabled(false);
    }
    if (m_deleteRuleButton != nullptr)
    {
        m_deleteRuleButton->setEnabled(false);
    }

    // 编辑规则进度：定位规则并逐字段提交策略，提交后不可撤回，不提供取消。
    startFirewallPageProgress(this, kFirewallRuleActionProgressKey, QStringLiteral("正在保存规则修改"), 0);

    try
    {
        std::thread([taskState,
                     originalNameText = originalRuleEntry.nameText,
                     originalFingerprintText = originalRuleEntry.fingerprintText,
                     updatedRuleEntry]()
        {
            const AsyncWorkerScope workerScope(taskState);
            QString errorText;
            bool updated = false;
            try
            {
                updated = updateFirewallRuleInSystemShared(
                    originalNameText,
                    originalFingerprintText,
                    updatedRuleEntry,
                    &errorText);
            }
            catch (...)
            {
                errorText = QStringLiteral("刷新失败");
            }

            std::lock_guard<std::mutex> dispatchGuard(taskState->dispatchMutex);
            NetworkFirewallPage* const receiver = taskState->owner;
            if (receiver == nullptr)
            {
                taskState->ruleMutationInProgress.store(false);
                return;
            }
            QMetaObject::invokeMethod(
                receiver,
                [taskState, updated, errorText, ruleNameText = updatedRuleEntry.nameText]()
                {
                    NetworkFirewallPage* pagePointer = nullptr;
                    {
                        std::lock_guard<std::mutex> stateGuard(taskState->dispatchMutex);
                        pagePointer = taskState->owner;
                    }
                    taskState->ruleMutationInProgress.store(false);
                    if (pagePointer == nullptr)
                    {
                        return;
                    }
                    // 写入已返回：先收起规则动作进度行，再提示或刷新。
                    finishFirewallPageProgress(pagePointer, kFirewallRuleActionProgressKey);
                    if (!updated)
                    {
                        // privilegePromptHandled：权限恢复提示已展示时仅保留页面状态，不重复弹窗。
                        const bool privilegePromptHandled =
                            ks::ui::promptForPrivilegeFailure(pagePointer, QStringLiteral("编辑防火墙规则"), errorText);
                        if (!privilegePromptHandled)
                        {
                            QMessageBox::warning(pagePointer, QStringLiteral("编辑规则失败"), errorText);
                        }
                        pagePointer->setStatusText(errorText);
                        pagePointer->updateRuleActionButtons();
                        return;
                    }

                    pagePointer->setStatusText(QStringLiteral("已更新防火墙规则：%1").arg(ruleNameText));
                    pagePointer->refreshRulesAsync(true);
                },
                Qt::QueuedConnection);
        }).detach();
    }
    catch (...)
    {
        taskState->ruleMutationInProgress.store(false);
        // 后台线程未能创建：收起刚开始的进度行。
        finishFirewallPageProgress(this, kFirewallRuleActionProgressKey);
        updateRuleActionButtons();
        setStatusText(QStringLiteral("刷新失败"));
    }
}

void NetworkFirewallPage::toggleSelectedFirewallRuleEnabled()
{
    if (!ks::ui::isCurrentProcessElevated())
    {
        (void)ks::ui::requestAdministratorRestartForFeature(this, QStringLiteral("切换防火墙规则状态"));
        return;
    }
    FirewallRuleEntry selectedRuleEntryValue;
    if (!selectedRuleEntry(&selectedRuleEntryValue))
    {
        return;
    }

    const std::shared_ptr<FirewallAsyncTaskState> taskState = acquireFirewallAsyncTaskState(this);
    if (!taskState)
    {
        return;
    }
    bool expectedMutation = false;
    if (!taskState->ruleMutationInProgress.compare_exchange_strong(expectedMutation, true))
    {
        setStatusText(QStringLiteral("防火墙规则正在刷新，请稍候。"));
        return;
    }

    // 启停同样要先在系统里定位规则再提交策略，与编辑路径一样搬到后台执行。
    if (m_editRuleButton != nullptr)
    {
        m_editRuleButton->setEnabled(false);
    }
    if (m_toggleRuleButton != nullptr)
    {
        m_toggleRuleButton->setEnabled(false);
    }
    if (m_deleteRuleButton != nullptr)
    {
        m_deleteRuleButton->setEnabled(false);
    }

    const bool targetEnabled = !selectedRuleEntryValue.enabled;
    // 启停规则进度：定位规则并提交策略，提交后不可撤回，不提供取消。
    startFirewallPageProgress(this, kFirewallRuleActionProgressKey,
        targetEnabled ? QStringLiteral("正在启用规则") : QStringLiteral("正在禁用规则"), 0);
    try
    {
        std::thread([taskState,
                     ruleNameText = selectedRuleEntryValue.nameText,
                     fingerprintText = selectedRuleEntryValue.fingerprintText,
                     targetEnabled]()
        {
            const AsyncWorkerScope workerScope(taskState);
            QString errorText;
            bool updated = false;
            try
            {
                updated = setFirewallRuleEnabledInSystemShared(ruleNameText, fingerprintText, targetEnabled, &errorText);
            }
            catch (...)
            {
                errorText = QStringLiteral("刷新失败");
            }

            std::lock_guard<std::mutex> dispatchGuard(taskState->dispatchMutex);
            NetworkFirewallPage* const receiver = taskState->owner;
            if (receiver == nullptr)
            {
                taskState->ruleMutationInProgress.store(false);
                return;
            }
            QMetaObject::invokeMethod(
                receiver,
                [taskState, updated, errorText, ruleNameText, targetEnabled]()
                {
                    NetworkFirewallPage* pagePointer = nullptr;
                    {
                        std::lock_guard<std::mutex> stateGuard(taskState->dispatchMutex);
                        pagePointer = taskState->owner;
                    }
                    taskState->ruleMutationInProgress.store(false);
                    if (pagePointer == nullptr)
                    {
                        return;
                    }
                    // 写入已返回：先收起规则动作进度行，再提示或刷新。
                    finishFirewallPageProgress(pagePointer, kFirewallRuleActionProgressKey);
                    if (!updated)
                    {
                        // privilegePromptHandled：权限恢复提示已展示时仅保留页面状态，不重复弹窗。
                        const bool privilegePromptHandled =
                            ks::ui::promptForPrivilegeFailure(pagePointer, QStringLiteral("切换防火墙规则状态"), errorText);
                        if (!privilegePromptHandled)
                        {
                            QMessageBox::warning(pagePointer, QStringLiteral("更新规则状态失败"), errorText);
                        }
                        pagePointer->setStatusText(errorText);
                        pagePointer->updateRuleActionButtons();
                        return;
                    }

                    pagePointer->setStatusText(QStringLiteral("规则 %1：%2")
                        .arg(ruleNameText)
                        .arg(targetEnabled ? QStringLiteral("已启用") : QStringLiteral("已禁用")));
                    pagePointer->refreshRulesAsync(true);
                },
                Qt::QueuedConnection);
        }).detach();
    }
    catch (...)
    {
        taskState->ruleMutationInProgress.store(false);
        // 后台线程未能创建：收起刚开始的进度行。
        finishFirewallPageProgress(this, kFirewallRuleActionProgressKey);
        updateRuleActionButtons();
        setStatusText(QStringLiteral("刷新失败"));
    }
}

void NetworkFirewallPage::deleteSelectedFirewallRules()
{
    if (!ks::ui::isCurrentProcessElevated())
    {
        (void)ks::ui::requestAdministratorRestartForFeature(this, QStringLiteral("删除防火墙规则"));
        return;
    }
    if (m_ruleTable == nullptr || m_ruleTable->selectionModel() == nullptr)
    {
        return;
    }

    QStringList ruleNameList;
    const QModelIndexList rowIndexList = network_value_detail::selectedRows(m_ruleTable->selectionModel());
    for (const QModelIndex& rowIndex : rowIndexList)
    {
        if (ks::ui::IsTableRowExcludedByFilter(m_ruleTable, rowIndex.row()))
        {
            continue;
        }
        const auto* proxy = dynamic_cast<network_value_detail::SortProxy*>(m_ruleTable->model());
        const auto* entry = proxy ? m_ruleValueModel->rowAt(proxy->mapToSource(rowIndex).row()) : nullptr;
        if (entry) ruleNameList.push_back(safeText(entry->nameText));
    }
    ruleNameList.removeDuplicates();
    if (ruleNameList.isEmpty())
    {
        return;
    }

    const int duplicateCount = ruleNameList.size() == 1 ? ruleNameDuplicateCount(ruleNameList.front()) : 0;
    // 规则名称是系统原始数据；只翻译由页面生成的确认句式，避免改写规则证据。
    QString warningText = ruleNameList.size() == 1
        ? ks::i18n::sourceText(QStringLiteral("确定删除规则“%1”吗？")).arg(ruleNameList.front())
        : ks::i18n::sourceText(QStringLiteral("确定删除选中的 %1 条规则吗？")).arg(ruleNameList.size());
    if (duplicateCount > 1)
    {
        warningText.append(ks::i18n::sourceText(
            QStringLiteral("\n注意：同名规则存在 %1 条，Windows Firewall 将按名称删除同名项。"))
            .arg(duplicateCount));
    }

    const QMessageBox::StandardButton button = QMessageBox::question(
        this,
        QStringLiteral("删除防火墙规则"),
        warningText,
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);
    if (button != QMessageBox::Yes)
    {
        return;
    }

    const std::shared_ptr<FirewallAsyncTaskState> taskState = acquireFirewallAsyncTaskState(this);
    if (!taskState)
    {
        return;
    }
    bool expectedMutation = false;
    if (!taskState->ruleMutationInProgress.compare_exchange_strong(expectedMutation, true))
    {
        setStatusText(QStringLiteral("防火墙规则正在刷新，请稍候。"));
        return;
    }

    // 每条 Remove 都是一次到 MPSSVC 的策略提交，选中多行时线性累加；整个循环搬到
    // 后台线程，并且只创建一次 INetFwPolicy2/INetFwRules 复用给所有 Remove。
    if (m_editRuleButton != nullptr)
    {
        m_editRuleButton->setEnabled(false);
    }
    if (m_toggleRuleButton != nullptr)
    {
        m_toggleRuleButton->setEnabled(false);
    }
    if (m_deleteRuleButton != nullptr)
    {
        m_deleteRuleButton->setEnabled(false);
    }

    // 删除规则进度：总数已知，显示“已删除/总数”；删除不可逆，不提供取消。
    startFirewallPageProgress(this, kFirewallRuleActionProgressKey, QStringLiteral("正在删除防火墙规则"),
        static_cast<qint64>(ruleNameList.size()));

    try
    {
        std::thread([taskState, ruleNameList]()
        {
            const AsyncWorkerScope workerScope(taskState);
            QString errorText;
            int deletedCount = 0;
            bool deleted = false;
            // lastProgressTime：上次投递进度的时间，约 100ms 节流一次，最后一条总会投递。
            std::chrono::steady_clock::time_point lastProgressTime{};
            // deleteProgress：逐条删除后的进度回调；只携带计数，经页面握手状态排队回投到 UI 线程。
            const auto deleteProgress = [&taskState, &lastProgressTime](const int doneCount, const int totalCount)
            {
                const auto nowTime = std::chrono::steady_clock::now();
                if (doneCount != totalCount && nowTime - lastProgressTime < std::chrono::milliseconds(100))
                {
                    return;
                }
                lastProgressTime = nowTime;
                std::lock_guard<std::mutex> progressGuard(taskState->dispatchMutex);
                NetworkFirewallPage* const progressReceiver = taskState->owner;
                if (progressReceiver == nullptr)
                {
                    return;
                }
                QMetaObject::invokeMethod(
                    progressReceiver,
                    [taskState, doneCount, totalCount]()
                    {
                        NetworkFirewallPage* progressPage = nullptr;
                        {
                            std::lock_guard<std::mutex> stateGuard(taskState->dispatchMutex);
                            progressPage = taskState->owner;
                        }
                        if (progressPage != nullptr)
                        {
                            updateFirewallPageProgress(progressPage, kFirewallRuleActionProgressKey,
                                static_cast<qint64>(doneCount), static_cast<qint64>(totalCount));
                        }
                    },
                    Qt::QueuedConnection);
            };
            try
            {
                deleted = deleteFirewallRulesFromSystemShared(ruleNameList, &deletedCount, &errorText, deleteProgress);
            }
            catch (...)
            {
                errorText = QStringLiteral("刷新失败");
            }

            std::lock_guard<std::mutex> dispatchGuard(taskState->dispatchMutex);
            NetworkFirewallPage* const receiver = taskState->owner;
            if (receiver == nullptr)
            {
                taskState->ruleMutationInProgress.store(false);
                return;
            }
            QMetaObject::invokeMethod(
                receiver,
                [taskState, deleted, deletedCount, errorText]()
                {
                    NetworkFirewallPage* pagePointer = nullptr;
                    {
                        std::lock_guard<std::mutex> stateGuard(taskState->dispatchMutex);
                        pagePointer = taskState->owner;
                    }
                    taskState->ruleMutationInProgress.store(false);
                    if (pagePointer == nullptr)
                    {
                        return;
                    }
                    // 删除已结束：先收起规则动作进度行，再提示或刷新。
                    finishFirewallPageProgress(pagePointer, kFirewallRuleActionProgressKey);
                    if (!deleted)
                    {
                        // privilegePromptHandled：权限恢复提示已展示时仅保留页面状态，不重复弹窗。
                        const bool privilegePromptHandled =
                            ks::ui::promptForPrivilegeFailure(pagePointer, QStringLiteral("删除防火墙规则"), errorText);
                        if (!privilegePromptHandled)
                        {
                            QMessageBox::warning(pagePointer, QStringLiteral("删除规则失败"), errorText);
                        }
                        pagePointer->setStatusText(errorText);
                    }
                    else
                    {
                        pagePointer->setStatusText(QStringLiteral("已删除 %1 条防火墙规则。").arg(deletedCount));
                    }
                    pagePointer->refreshRulesAsync(true);
                },
                Qt::QueuedConnection);
        }).detach();
    }
    catch (...)
    {
        taskState->ruleMutationInProgress.store(false);
        // 后台线程未能创建：收起刚开始的进度行。
        finishFirewallPageProgress(this, kFirewallRuleActionProgressKey);
        updateRuleActionButtons();
        setStatusText(QStringLiteral("刷新失败"));
    }
}

// ensureWfpApiLoaded 作用：
// - 输入：错误文本输出；
// - 处理：委托给文件级的 ensureWfpApiLoadedShared，模块句柄同样收在文件级，
//         这样后台任务不必依赖页面成员；
// - 返回：关键导出齐全时 true。
bool NetworkFirewallPage::ensureWfpApiLoaded(QString* errorTextOut)
{
    return ensureWfpApiLoadedShared(errorTextOut);
}

// openWfpEngine 作用：
// - 输入：是否启用事件收集、engine 句柄输出、错误文本输出；
// - 处理：委托给文件级的 openWfpEngineShared；
// - 返回：成功时 true。
bool NetworkFirewallPage::openWfpEngine(
    const bool enableCollection,
    void** engineHandleOut,
    QString* errorTextOut)
{
    if (engineHandleOut == nullptr)
    {
        return false;
    }
    HANDLE engineHandle = nullptr;
    const bool opened = openWfpEngineShared(enableCollection, &engineHandle, errorTextOut);
    *engineHandleOut = engineHandle;
    return opened;
}

// closeWfpEngine 作用：
// - 输入：engine 句柄、是否关闭事件收集；
// - 处理：委托给文件级的 closeWfpEngineShared；
// - 无返回值。
void NetworkFirewallPage::closeWfpEngine(void* engineHandle, const bool disableCollection)
{
    closeWfpEngineShared(static_cast<HANDLE>(engineHandle), disableCollection);
}

// enumerateHistoryWithEngine 作用：
// - 输入：已打开 BFE engine、错误文本输出；
// - 处理：委托给文件级的 enumerateHistoryWithEngineShared；本入口不带取消位，
//         后台历史刷新走的是带取消位的文件级版本；
// - 返回：事件列表。
std::vector<NetworkFirewallPage::FirewallEventEntry>
NetworkFirewallPage::enumerateHistoryWithEngine(void* engineHandle, QString* errorTextOut)
{
    return enumerateHistoryWithEngineShared(static_cast<HANDLE>(engineHandle), nullptr, errorTextOut);
}

// convertWfpEventToEntry 作用：
// - 输入：FWPM_NET_EVENT 指针、engine 句柄；
// - 处理：委托给文件级的 convertWfpEventToEntryShared；主机名只查缓存，
//         WFP 回调线程不会再被同步反向 DNS 拖住；
// - 返回：可显示事件。
NetworkFirewallPage::FirewallEventEntry NetworkFirewallPage::convertWfpEventToEntry(
    const void* wfpEventPointer,
    void* engineHandle)
{
    return convertWfpEventToEntryShared(wfpEventPointer, static_cast<HANDLE>(engineHandle));
}

void NetworkFirewallPage::enqueueLiveEvent(const void* wfpEventPointer)
{
    if (!m_liveRunning.load() || wfpEventPointer == nullptr)
    {
        return;
    }
    FirewallEventEntry entry = convertWfpEventToEntry(wfpEventPointer, m_liveEngineHandle);
    entry.searchDocumentText = firewallSearchDocument(entry, ColumnCount, eventColumnText);
    std::lock_guard<std::mutex> guard(m_liveEventMutex);
    while (m_liveEventQueue.size() >= kMaximumQueuedLiveEvents)
    {
        m_liveEventQueue.pop_front();
    }
    m_liveEventQueue.push_back(std::move(entry));
}

void __stdcall NetworkFirewallPage::liveEventCallback(void* context, const void* eventPointer)
{
    NetworkFirewallPage* pagePointer = static_cast<NetworkFirewallPage*>(context);
    if (pagePointer != nullptr)
    {
        pagePointer->enqueueLiveEvent(eventPointer);
    }
}
