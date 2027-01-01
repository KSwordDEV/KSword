#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QMainWindow>
#include <QTabWidget>
#include <QDockWidget>
#include <QMenuBar>
#include <QMenu>
#include <QAction>
#include <QApplication>
#include <QCloseEvent>
#include <QDragMoveEvent>
#include <QResizeEvent>
#include <QMoveEvent>
#include <QPushButton>
#include <QShowEvent>
#include <QEvent>
#include <QFont>
#include <QTimer>
#include <QElapsedTimer>
#include <QPointer>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QString>
#include <QStringList>
#include <QByteArray>
#include <QPixmap>
#include <QColor>
#include <QToolButton>
#include "UI/FeatureCatalog.h" // 功能目录数据：FeatureCatalogPageRecord 作为成员函数返回类型需要完整定义。

#include <functional>
#include <atomic>
#include <memory>
#include <string>
#include <thread>

// ADS头文件
#include "include/ads/DockManager.h"
#include "include/ads/DockWidget.h"
#include "include/ads/DockAreaWidget.h"

// 自定义Dock头文件
#include "WelcomeDock/WelcomeDock.h"
#include "ProcessDock/ProcessDock.h"
#include "NetworkDock/NetworkDock.h"
#include "MemoryDock/MemoryDock.h"
#include "FileDock/FileDock.h"
#include "ScannerDock/ScannerDock.h"
#include "DriverDock/DriverDock.h"
#include "KernelDock/KernelDock.h"
#include "HvmDock/HvmDock.h"
#include "MonitorDock/MonitorDock.h"
#include "MonitorDock/MonitorPanelWidget.h"
#include "HardwareDock/HardwareDock.h"
#include "PrivilegeDock/PrivilegeDock.h"
#include "SettingsDock/SettingsDock.h"
#include "SettingsDock/AppearanceSettings.h"
// HvmAvailability：右上角虚拟化按钮的状态从这个完整取值算，见 m_hvmAvailability。
#include "UI/HvmControl.h"
#include "UI/AsyncCleanupRegistry.h"
#include "UI/CoordinatedApplicationQuit.h"
#include "StartupDock/StartupDock.h"
#include "ServerDock/ServiceDock.h"
#include "WindowDock/WindowDock.h"
#include "RegistryDock/RegistryDock.h"
#include "MiscDock/MiscDock.h"
#include "MinidumpDock/MinidumpDock.h"
#include "句柄/HandleDock.h"

class LogDockWidget; // 前置声明：日志 Dock 面板类型。
class SosHotkeyLauncher;
class ProgressDockWidget; // 前置声明：当前操作进度面板类型。
class CodeEditorWidget; // 前置声明：即时窗口可复用代码编辑器组件。
namespace ks::log
{
    class TraceEvent; // 前置声明：日志调用链事件，Framework.h 中的 kLogEvent 即此类型。
}

namespace ks::ui
{
    class CustomTitleBar; // 前置声明：主窗口自绘标题栏组件。
    class GlobalUiSearchController; // 前置声明：标题栏全局页面搜索控制器。
    class MouselessNavigation;
    class PageNavigationBridge; // Taskbar 页面目录与跨进程导航服务。
    class McpLocalBridge; // 显式启动的本地 MCP Qt 对象桥。
    class CommandExecutionPopup; // 前置声明：标题栏 CMD 命令选项弹层。
    class FeatureNavigator; // 前置声明：主窗口左侧常驻功能目录侧栏。
    class SpotlightTour; // 前置声明：新手引导聚光灯组件（首次运行引导与列表页小引导）。
    struct UiSearchCommand; // 前置声明：全局搜索的命令条目（菜单项、状态按钮、术语、目录）。
    struct CommandExecutionOptions; // 前置声明：CMD 命令启动选项快照。
    class NotificationCardManager;
    class ShortcutManagerDialog;
    class TaskManagerDialog;
    class PersistenceManagerDialog; // 前置声明：持久化内容管理窗（工具菜单，紧挨后台任务）。
}

class QDialog;
class QScreen;
struct MainWindowShutdownServiceState;
struct MainWindowMemoryQuitState;
struct MainWindowFeatureTourState; // 前置声明：新手引导运行状态（定义见 MainWindow.FeatureTourState.h）。

class MainWindow : public QMainWindow
{
    Q_OBJECT

public:
    // StartupProgressCallback 作用：
    // - 主窗口构造期间把细分阶段进度回传给启动画面；
    // - 主函数可传入 lambda，同步百分比、翻译后的文字和稳定阶段键。
    using StartupProgressCallback = std::function<void(int, const QString&, const QString&)>;

    // QApplication 创建后、首个业务控件创建前，复用正式外观配方准备应用级主题。
    // 字体基线仍由 main 保存；窗口背景、预览和热换保持原生命周期。
    static void prepareStartupAppearance(const ks::settings::AppearanceSettings& settings);

    // 构造函数作用：
    // - 初始化主窗口菜单、Dock、布局与外观；
    // - 可选地持续回传启动阶段进度给 splash。
    // 参数 parent：Qt 父对象。
    // 参数 startupProgressCallback：启动进度回调；为空时忽略。
    // 参数 startupSystemFont：读取持久化外观配置前捕获的系统字体基线。
    explicit MainWindow(
        QWidget* parent,
        StartupProgressCallback startupProgressCallback,
        const QFont& startupSystemFont);
    ~MainWindow();

public slots:
    // focusHandleDockByPid 作用：
    // - 将“句柄”Dock 置顶并切换 PID 过滤；
    // - 供进程详情窗口发起“跳转到句柄视图”时调用。
    // 调用方式：QMetaObject::invokeMethod(mainWindow, "focusHandleDockByPid", ... )。
    // 入参 pid：目标进程 PID。
    void focusHandleDockByPid(quint32 pid);
    void focusHandleDockByPids(const QString& pidListText);

    // focusProcessProtectByCallback：
    // - 将“内核”Dock 置顶并切换到对象句柄回调的进程保护页；
    // - 供进程页右键“加入 R0 进程保护…”调用，不复制回调规则编辑逻辑；
    // - 入参 processId：进程页冻结的目标 PID，为 0 时只切页不预填；
    // - 入参 processName：同一时刻冻结的进程名，可为空；
    // - 返回：无。保护页只预填草稿，用户确认后才添加规则并应用到驱动。
    void focusProcessProtectByCallback(quint32 processId, const QString& processName);

    // focusMemoryDockByPid 作用：
    // - 将“内存”Dock 置顶并附加目标进程，便于执行内存区域查看与转储。
    // 调用方式：进程页右键菜单“跳转到内存操作”调用。
    // 入参 pid：目标进程 PID。
    void focusMemoryDockByPid(quint32 pid);
    // requestAnalysisMemoryDump：传播图将实时强身份和原始范围交给 MemoryDock 区域导出。
    // 参数 pid/creationTime：当前进程强身份；base/bytes：原始范围；kernel：true 固定 R0，false 固定 R3。
    // 调用方法：传播图仅在当前对象具备操作资格时调用；历史对象不得据此获得操作权。
    // 返回：无；无效请求由 MemoryDock 的原区域导出提示流程拒绝。
    void requestAnalysisMemoryDump(quint32 pid, quint64 creationTime, quint64 base, quint64 bytes, bool kernel);
    // focusMemoryDockDdmaPage：打开内存 Dock 并切到 DDMA 子页。
    // 右上角的 DDMA 指示灯点击后走这里——常驻虚扇区的登记与解除都在那个页面上。
    void focusMemoryDockDdmaPage();
    void focusNetworkDockByPids(const QString& pidListText);
    void startNetworkMonitorByPid(const quint32 pid);
    // 行为分析借用既有流量筛选UI时取原owner；只惰性初始化，不切页、不开始抓包。
    NetworkDock* networkFilterOwner();
    void focusWindowDockByPids(const QString& pidListText);

    // openProcessDetailByPid 作用：
    // - 打开指定 PID 的独立进程详情窗口，不改变当前 Dock 标签；
    // - 供 FileDock 的“占用句柄扫描结果”窗口跳转调用。
    // 调用方式：QMetaObject::invokeMethod(mainWindow, "openProcessDetailByPid", ... )。
    // 入参 pid：目标进程 PID。
    void openProcessDetailByPid(quint32 pid);

    // openProcessDetailByIdentity 作用：
    // - 按 PID+创建时间打开历史记录对应的独立进程详情窗口，不改变当前 Dock 标签；
    // - 调用方式：TableInteractionSupport 的历史事件跳转入口调用；
    // - 入参 pid：历史记录 PID；
    // - 入参 creationTime100ns：捕获时的进程创建时间；
    // - 返回：无；ProcessDock 负责拒绝已退出或 PID 已复用的目标。
    void openProcessDetailByIdentity(
        quint32 pid,
        quint64 creationTime100ns);

    // focusServiceDockByName 作用：
    // - 将“服务”Dock 置顶并按服务名定位到目标行；
    // - 供 StartupDock 的“转到服务管理”入口调用。
    // 入参 serviceNameText：目标服务短名。
    void focusServiceDockByName(const QString& serviceNameText);

    // openFileDetailDockByPath 作用：
    // - 置顶“文件”Dock 并打开指定文件的详情分析窗口；
    // - 供 ServiceDock 的 BinaryPath/ServiceDll 联动调用。
    // 入参 filePath：目标文件路径。
    void openFileDetailDockByPath(const QString& filePath);

    // locateFileInFileDock 作用：
    // - 置顶“文件”Dock，在文件管理页进入文件所在目录并选中该文件；
    // - 供启动项、服务、资源管理器记录等结果页的“在文件页定位”调用；
    // 调用方式：ks::ui::RequestLocateFileInFileDock 排队调用。
    // 入参 filePath：目标文件路径。
    void locateFileInFileDock(const QString& filePath);

    // openFileUnlockerDockByPath 作用：
    // - 由 Shell 右键入口复用 FileDock 内部“文件解锁器(R3/R0)”流程；
    // - 不初始化或切换文件 Dock 页面，避免启动期懒加载文件页影响弹窗显示。
    // - 供系统右键菜单命令启动后的自动联动调用。
    // 入参 filePath：目标文件或目录路径。
    void openFileUnlockerDockByPath(const QString& filePath);

    // openFileInScanner 作用：
    // - 置顶“杂项”Dock，切到“扫描器”子页并把文件路径填进扫描器；
    // - 只预填路径，用户点“扫描”后才开始分析；扫描器正忙时由扫描器弹窗说明并保持原路径；
    // - 供文件页右键“用扫描器分析”经 UI/MainWindowNavigation.h 的 RequestOpenFileInScanner 排队调用；
    // - 实现见 MainWindow.cpp，与 openMinidumpDockWithFile 相邻，复用 activateMiscDockForMergedTab。
    // 入参 filePath：目标文件完整路径；空路径直接忽略。
    void openFileInScanner(const QString& filePath);

    // ---------- 结果跳转入口（实现见 MainWindow.ResultNavigation.cpp） ----------
    // 页面通过 UI/MainWindowNavigation.h 按名字排队调用下面四个槽，不需要包含本头文件。

    // focusRegistryDockAtPath 作用：
    // - 置顶 KSword 自己的“注册表”Dock 并定位到指定键；
    // - 供启动项、服务、监控页的“打开注册表位置 / 转到注册表”调用。
    // 入参 registryPath：注册表键路径，根键可以写全称或缩写。
    // viewBits：-1 保持注册表页的当前视图，0/32/64 指定目标视图。
    void focusRegistryDockAtPath(const QString& registryPath, int viewBits = -1);

    // focusRegisteredPage 作用：
    // - 置顶指定 Dock 并切到页面目录里登记的某一页；
    // - 供风险中心、统一审计等结果页的“转到来源页 / 转到专项页”调用。
    // 入参 dockKey：Dock 布局键；pageId：页面目录里的页 id。
    void focusRegisteredPage(const QString& dockKey, const QString& pageId);

    // openProcessAddressInWorkbench 作用：
    // - 让“内存”Dock 附加目标进程，并在内存工作台定位到用户态地址；
    // - 供调用栈、线程表的“反汇编此处”调用。
    // 入参 pid：目标 PID；creationTime100ns：进程创建时间，为 0 时拒绝跳转（防止 PID 复用）；address：用户态地址。
    void openProcessAddressInWorkbench(quint32 pid, quint64 creationTime100ns, quint64 address);

    // focusDriverKernelModule 作用：
    // - 置顶“驱动”Dock，切到“内核模块”页并按模块名过滤；
    // - 供风险中心的“在驱动页定位模块”调用。
    // 入参 moduleText：模块文件名。
    void focusDriverKernelModule(const QString& moduleText);
    // navigateToPageTarget 作用：
    // - 按 Dock 布局键找到 Dock，激活后切到页面目录登记的页 id，再尽量应用筛选；
    // - 调用方式：首页体检卡片/“需要关注”行、功能目录等入口调用；
    // - 入参 dockKey：Dock 布局键（如 process、startup）；pageId：页面目录 id，可为空（只激活 Dock）；
    // - 入参 filterId：目标页筛选 id，目标页不支持时忽略，只完成跳转；
    // - 返回：无；找不到 Dock 时不做任何事。
    void navigateToPageTarget(const QString& dockKey, const QString& pageId, const QString& filterId);

    // requestR0DriverStartFromPage 作用：
    // - 页面状态区“加载驱动”按钮的入口，与首页“加载驱动”走同一条驱动启用流程；
    // - 调用方式：ks::ui::RequestDriverStart 沿页面父链找到主窗口后调用（界面线程）；
    // - 入参：无；返回：无。启动结论由流程内的提示与 r0DriverServiceStarted 信号给出。
    void requestR0DriverStartFromPage();

    // showOnlineScanSettings 作用：
    // - 打开设置窗口并切到“在线扫描”页；设置窗口已打开时只切页并提到前面；
    // - 调用方式：在线扫描“API Key 未配置”提示里的“打开设置”按钮，
    //   用 QMetaObject::invokeMethod(mainWindow, "showOnlineScanSettings") 按名字调用（界面线程）；
    // - 入参：无；返回：无。名字和签名被按字符串引用，不要改动。
    void showOnlineScanSettings();

signals:
    // r0DriverServiceStarted：R0 服务确认启动后通知等待中的功能重试其只读查询。
    void r0DriverServiceStarted();

    // 本地 MCP 监听状态变化；所有打开的设置页共用真实状态与错误快照。
    void mcpServiceStateChanged(bool running, const QString& endpoint, const QString& error);
    void mcpOperationLogAppended(const QString& line); // 有界日志新增，设置页排队接收避免重入调用栈。
    void mcpOperationLogCleared(); // 本次日志清空，同时通知所有打开的设置页。

protected:
    // eventFilter 作用：
    // - 监听 ADS 浮动 Dock 窗口的显示与尺寸变化；
    // - 在浮动窗口脱离主窗口后，同步应用主界面同款纯色/背景图填充。
    bool eventFilter(QObject* watchedObject, QEvent* event) override;

    // closeEvent 作用：
    // - 在主窗口关闭时明确触发应用退出；
    // - 避免浮动 Dock 或后台窗口残留导致进程未结束。
    // 调用方式：Qt 关闭窗口时自动回调。
    // 入参 event：关闭事件对象，函数内会 accept 并触发 quit/exit。
    void closeEvent(QCloseEvent* event) override;

    // resizeEvent 作用：
    // - 窗口尺寸变化时重新生成背景画刷，避免背景图拉伸失真；
    // - 在深浅色切换后保持背景覆盖全窗口。
    // 调用方式：Qt 在窗口尺寸改变时自动回调。
    // 入参 event：尺寸变化事件对象。
    void resizeEvent(QResizeEvent* event) override;

    // moveEvent：主窗口跨显示器移动后让屏幕通知跟随新的工作区。
    void moveEvent(QMoveEvent* event) override;

    // showEvent 作用：
    // - 主窗口首次显示后再启动延迟页面补载；
    // - 保证窗口能先出现，再继续补齐剩余 Dock 内容。
    void showEvent(QShowEvent* event) override;

    // changeEvent 作用：
    // - 监听窗口最大化/还原状态变化；
    // - 同步刷新自绘标题栏中的最大化按钮图标状态。
    void changeEvent(QEvent* event) override;

    // nativeEvent 作用：
    // - 处理无边框窗口命中测试（拖动与边缘缩放）；
    // - 在自绘标题栏可拖动区域返回 HTCAPTION。
    // 调用方式：Qt 在 Windows 消息循环中自动回调。
    // 入参 eventType/message/result：原生消息参数。
    // 返回：true=已处理；false=走基类默认处理。
    bool nativeEvent(const QByteArray& eventType, void* message, qintptr* result) override;

private:
    ks::ui::LeaveEntryStatus prepareMemoryWorkbenchesForShutdown();
    void cancelMemoryWorkbenchPreparation(const std::shared_ptr<MainWindowMemoryQuitState>&);
    std::shared_ptr<MainWindowMemoryQuitState> m_memoryQuitState;
    void beginCoordinatedShutdownWait();
    void pollCoordinatedShutdown();
    void cancelCoordinatedShutdown(bool preserveRestart = false);
    void finishCoordinatedShutdown();
    bool requestCoordinatedRestart(ks::ui::DeferredApplicationRestart::Launch launch);
    ks::ui::DeferredApplicationRestart m_shutdownRestart;
    QTimer* m_shutdownTimer = nullptr;
    QElapsedTimer m_shutdownClock;
    ks::ui::AsyncShutdownWait m_shutdownWait;
    QString m_shutdownOriginalTitle;
    std::size_t m_shutdownLastPending = static_cast<std::size_t>(-1);
    bool m_shutdownWaiting = false;
    bool m_shutdownFinalizing = false;
    bool m_shutdownCleanupReady = false;
    bool m_shutdownServiceReported = false;
    std::shared_ptr<MainWindowShutdownServiceState> m_shutdownServiceState;
    std::vector<QPointer<MemoryDock>> m_shutdownPreparedMemoryDocks;

    void initMenus();
    // initializeWindowDockMenuActions：
    // - 在辅助 Dock 创建完成后，把 ADS 原生显示/隐藏动作挂到“窗口”菜单；
    // - 菜单复选状态由 CDockWidget::toggleViewAction 自动与 Dock 开关同步。
    void initializeWindowDockMenuActions();
    void initPrivilegeStatusButtons();
    // attachPrivilegeStatusButtonsToPrimaryDockTabBar：
    // - 把全局权限状态按钮组挂到欢迎页所属主功能 Dock 的 Tab 栏右侧；
    // - 布局恢复后调用，欢迎页随用户布局移动/浮动时按钮组随该 Dock Area 移动。
    void attachPrivilegeStatusButtonsToPrimaryDockTabBar();
    void refreshPrivilegeStatusButtons();

    // applyPrivilegeButtonVisibility 作用：
    // - 按设置显示/隐藏右上角权限按钮排里的每个按钮，全部隐藏时收起整排；
    // - 同时把硬件虚拟化按钮的标题与提示换成设置里选定的称呼。
    // 调用方式：refreshPrivilegeStatusButtons 开头，以及设置变更时。
    void applyPrivilegeButtonVisibility();
    void applyPrivilegeButtonStyle(QPushButton* button, bool activeState);
    void handleR0DriverUnavailable(unsigned long win32Error);
    void handleR0PermissionRequired(unsigned long win32Error);
    void enableR0ForUserRequest();

    // handleUiAccessButtonClicked 作用：
    // - 处理标题栏 UIAccess 按钮点击；
    // - 当前实例已带 UIAccess 时降级回普通用户实例；
    // - 否则按需触发管理员提权，并尝试 SYSTEM TokenUIAccess fallback 启动。
    void handleUiAccessButtonClicked();
    void handleR0StatusButtonClicked();

    // HVM（KSwordVM，R-1 层）按钮：
    // - handleHvmStatusButtonClicked：左键切换常驻；未准备时自动准备并自检；
    // - showHvmMenu：右键/长按弹出 R-1 能力菜单（写权限开关、保持自检、故障重置）；
    // - refreshHvmStatusAsync：后台线程读取 HVM 状态快照，回到 UI 线程刷新按钮。
    //   状态查询是阻塞 IOCTL，绝不能在权限按钮的同步刷新路径里直接调用。
    void handleHvmStatusButtonClicked();
    // DDMA（磁盘直接内存访问）常驻虚扇区按钮：
    // - handleDdmaStatusButtonClicked：跳到内存页的 DDMA 子页去配置或解除常驻；
    // - applyDdmaButtonState：按当前进程级会话刷新亮灭与提示，纯本地读，无 IOCTL。
    void handleDdmaStatusButtonClicked();
    void applyDdmaButtonState();
    void showHvmMenu(const QPoint& globalPosition);
    void refreshHvmStatusAsync();
    void bindMemoryHvmAvailabilityConsumer();
    bool canRefreshHvmMemoryAvailability() const;
    void invalidateMemoryHvmAvailability(const QString& reason = {});
    void applyHvmButtonState();
    // runHvmSoak：启动常驻、保持指定毫秒数、再停止，用于证明常驻能长期存活。
    void runHvmSoak(unsigned long milliseconds);
    // runHvmFaultReset：清除可恢复的故障与回滚标记；常驻中会被驱动拒绝。
    void runHvmFaultReset();
    // runHvmPrepare/runHvmRelease：把 PREPARE 与 TEARDOWN 暴露到 HVM 菜单。
    // 缺了这两个入口，装视图/策略/域的窗口期在这个菜单里按不出来。
    void runHvmPrepare();
    void runHvmRelease();
    // handleHvmDockAction：虚拟化 页的唯一出口，逐条落到上面这些实现。
    // 两个入口共用同一批实现，是为了让确认口径不可能走出两套。
    void handleHvmDockAction(HvmDock::Action action);
    // createHvmDockContent：两处创建点（预加载与惰性补载）共用的构造与接线。
    HvmDock* createHvmDockContent();

    // hasUiAccessPrivilege 作用：
    // - 查询当前进程令牌 TokenUIAccess 状态；
    // - 返回 true 表示当前实例已经带 UIAccess 位。
    bool hasUiAccessPrivilege() const;

    // launchSelfWithSystemUiAccessToken 作用：
    // - 获取 SYSTEM 进程令牌，DuplicateTokenEx 为主令牌；
    // - 对复制令牌调用 SetTokenInformation(TokenUIAccess)；
    // - 最后通过 CreateProcessAsUserW 启动自身。
    bool launchSelfWithSystemUiAccessToken(const QStringList& arguments, QString* detailTextOut);
    bool queryR0DriverServiceRunning(bool& runningOut, bool fatalOnError);
    // suppressPrivilegeElevationPrompt：true 时权限不足只显示启动失败，不弹出管理员重启/UAC 提示。
    bool startR0DriverService(bool suppressPrivilegeElevationPrompt = false);
    bool stopR0DriverService(bool suppressErrorDialog = false);
    // prepareR0DriverServiceStop 作用：
    // - 输入：无；
    // - 处理：在 SCM 停止 KswordARK 前统一收敛 R3 长连接和 R0 运行时状态；
    // - 返回：无返回值；所有清理均为 best-effort，失败只写日志，不阻断真正的停驱请求。
    void prepareR0DriverServiceStop();
    // stopR0RuntimeConsumersBeforeServiceStop 作用：
    // - 输入：无；
    // - 处理：在停止 KswordARK 服务前关闭本进程长期持有的 R0 日志/回调等待句柄；
    // - 返回：无返回值，底层 stop 调用按 best-effort 释放资源。
    void stopR0RuntimeConsumersBeforeServiceStop();
    // startR0RuntimeConsumersAfterServiceStart 作用：
    // - 输入：无；
    // - 处理：在 KswordARK 服务启动或确认运行后恢复日志轮询和回调等待管理器；
    // - 返回：无返回值，重复调用会被各子模块幂等忽略。
    void startR0RuntimeConsumersAfterServiceStart();
    // refreshR0DynDataAfterServiceStart 作用：
    // - 输入：无；
    // - 处理：KswordARK 驱动装载后立即触发 DynData profile pack 匹配与下发；
    // - 返回：无返回值，失败只写日志，R0 功能仍可依赖驱动侧运行时兜底。
    void refreshR0DynDataAfterServiceStart();
    void startR0DriverLogPoller();
    void stopR0DriverLogPoller();
    void runR0DriverLogPollerLoop();
    void dispatchR0DriverLogRecord(const std::string& logRecordText);
    bool showUnsignedDriverFailureDialog(unsigned long errorCode, const QString& operationText);
    bool enableWindowsTestModeAndPromptReboot();
    bool isR0DriverSignatureFailure(unsigned long errorCode) const;
    void showR0FatalError(const QString& stageText, unsigned long errorCode, const QString& detailText = QString());
    void requestAdminElevationRestart(bool enableR0AfterRestart = false);
    bool hasAdminPrivilege() const;
    bool hasDebugPrivilege() const;
    bool hasSystemPrivilege() const;
    bool enableSeDebugPrivilege(std::string& errorTextOut) const;
    void initDockWidgets();
    QWidget* createDockPlaceholderWidget(const QString& titleText) const;
    void ensureDockContentInitialized(ads::CDockWidget* dockWidget, bool useColdBodies = false);
    ks::ui::PageSearchPreparation prepareNestedDockContentForNavigation(ads::CDockWidget* dockWidget,
        bool currentPageOnly = false, bool singleStep = false, bool useColdBodies = false,
        std::function<void()> resume = {});

    // BackdropBlurKind 作用：
    // - 描述“透明背景效果”配置解析后的磨砂实现方式；
    // - Windows 11 上传统 BLURBEHIND(3) 已退化为纯透明且忽略着色，
    //   DWM 云母又与分层透明窗口互斥（整窗发白），
    //   因此系统亚克力是本项目唯一可用的实时磨砂。
    enum class BackdropBlurKind
    {
        None = 0,    // None：不加磨砂，透明区域直接透出后方内容。
        Acrylic,     // Acrylic：ACCENT_ENABLE_ACRYLICBLURBEHIND，模糊+饱和度+噪点。
    };

    // applyMainWindowBackdropMaterial 作用：
    // - 下发/关闭主窗口的系统亚克力材质（SetWindowCompositionAttribute）；
    // - 透明模式下按“透明背景效果”选项启用，让透明区域呈现磨砂质感；
    // - 着色层不透明度取自 m_currentAppearanceSettings.acrylicTintOpacityPercent，
    //   模糊半径无法由此接口调整（ACCENT_POLICY 不含半径字段，由 DWM 内部固定）。
    // 入参 blurKind：解析后的材质种类；仅 Acrylic 会启用系统材质。
    // 返回：true=系统亚克力已生效（着色由系统合成，根容器不再另画着色层）。
    bool applyMainWindowBackdropMaterial(BackdropBlurKind blurKind);

    // scheduleWindowBackdropRefresh 作用：
    // - 窗口缩放、状态、激活变化或跨显示器后合并调度一次组合特性重下发；
    // - 失焦、最小化恢复与换屏都可能让系统把亚克力降级为静态回退色，
    //   需要重新下发才能恢复；
    // - 同屏移动不调用：DWM 会自动按新位置重采样后方内容（实测三种处理方式
    //   结果完全一致），继续刷新只会白白付出一次整树重绘；
    // - 仅在亚克力已生效时执行，并按节流窗口合并连续事件。
    void scheduleWindowBackdropRefresh();

    // refreshWindowBackdropMaterial 作用：
    // - 按当前“透明背景效果”配置决定是否启用毛玻璃，并同步根容器着色策略；
    // - 首次外观应用发生在原生窗口创建之前，因此 showEvent 需要再调用一次，
    //   否则启动时勾选的毛玻璃要等到下一次主题变更才会生效。
    void refreshWindowBackdropMaterial();

    // refreshBackgroundImageBlurCache 作用：
    // - 按“玻璃模糊半径”设置重建背景图的模糊副本，半径为 0 时清空副本；
    // - 主窗口根容器与浮动 Dock 背景宿主都通过 cachedBackgroundImage 取图，
    //   在这里统一生成既保证两者观感一致，又避免每次重绘都重新模糊；
    // - 系统亚克力的模糊半径由 DWM 内部固定（ACCENT_POLICY 无半径字段），
    //   因此可调半径只能作用于这一层自绘模糊。
    void refreshBackgroundImageBlurCache();

    // configureDockWidgetPersistentIdentity 作用：
    // - 为每个 ADS Dock 设置稳定 objectName；
    // - ADS saveState/restoreState 依赖 objectName 匹配 Dock，不能依赖可变标题文本；
    // - 入参 dockWidget：待配置的 Dock；dockKey：稳定英文 key。
    void configureDockWidgetPersistentIdentity(ads::CDockWidget* dockWidget, const QString& dockKey) const;

    // restoreDockLayoutFromConfig 作用：
    // - 在默认 Dock 拓扑创建完毕后读取布局配置；
    // - 成功时恢复用户上次拖拽/浮动/Tab 激活状态；
    // - 返回 true 表示恢复成功，false 表示没有配置或恢复失败。
    bool restoreDockLayoutFromConfig();

    // saveDockLayoutToConfig 作用：
    // - 退出前保存 ADS DockManager 布局状态；
    // - 配置文件保存到应用程序 exe 所在目录的 config/ksword_ads_layout.bin；
    // - 返回 true 表示写入成功。
    bool saveDockLayoutToConfig() const;

    // resetDockLayoutToDefault：丢弃已保存的停靠布局，下次启动回到默认排列。
    //
    // 存在的理由：顶部标签可以随手拖乱，而在此之前**没有任何界面入口**能回到
    // 默认，用户只能自己去 exe 目录的 config 里找那个 .bin 删掉。
    void resetDockLayoutToDefault();

    // m_suppressDockLayoutSave：重置之后阻断本次退出的布局回写。
    // 不阻断的话，删掉的文件会在关闭应用的瞬间被当前布局原样写回来。
    bool m_suppressDockLayoutSave = false;

    // resolveDockLayoutConfigPath 作用：
    // - 统一生成 ADS 布局配置文件绝对路径；
    // - 写入落点固定为应用程序 exe 所在目录的 config 文件夹，不回退源码树。
    QString resolveDockLayoutConfigPath() const;

    // showSettingsPanelFromMenu：
    // - 作用：从顶部菜单栏打开设置内容，替代主 Dock Tab 中的“设置”页签。
    // - showLanguageTab=true 时直接定位到语言设置页。
    // - initialPageId 非空时切到对应页（取值为各页 ks_page_tour_id，如 online_scan）；找不到时保持默认页。
    void showSettingsPanelFromMenu(bool showLanguageTab = false, const QString& initialPageId = QString());
    void setMcpServiceEnabled(bool enabled); // 本次启停，不改自动启动偏好或网络配置。
    // 让已创建的桥开始监听并同步设置页状态；失败时释放桥。mcpEvent 为本次启用的调用链事件（kLogEvent）。
    void startMcpBridgeListening(const ks::log::TraceEvent& mcpEvent);
    // 启动参数请求授权普通权限客户端时，在本窗口弹出确认框；用户决定后再开始监听。
    void requestMcpUacClientConsent(const ks::log::TraceEvent& mcpEvent);
    void appendMcpOperationLog(const QString& text); // 附加时间戳并裁剪旧记录，入参不含业务正文。
    void clearMcpOperationLog(); // 即时清空本次内存日志，不修改配置或其它全局日志。
    void toggleLogOutputWindow();
    void persistLogOutputWindowGeometry();
    void restoreLogOutputWindowGeometry();
    // openProjectPageFromMenu 作用：打开一个项目相关外链，失败时按 failureTitle 提示。
    void openProjectPageFromMenu(const QString& urlText, const QString& failureTitle);
    void launchRescueDesktopFromMenu(QAction* action);
    // launchSecureDeskFromMenu 作用：
    // - 发起一次 UAC runas，让当前输入桌面切到 Windows 原生 Winlogon 安全桌面；
    // - 常驻 Winlogon 的 KSwordSecureDesk 覆盖层会因输入桌面切换自动显现，
    //   用户可直接点击其中的"打开 KSword"按钮；
    // - 不打断当前主窗口；用户在 UAC 上点"否/取消"会原路返回，不影响 KSword。
    void launchSecureDeskFromMenu(QAction* action);
    std::unique_ptr<SosHotkeyLauncher> m_sosHotkeyLauncher;
    QPointer<ks::ui::ShortcutManagerDialog> m_shortcutManagerWindow;
    QPointer<ks::ui::TaskManagerDialog> m_taskManagerWindow;
    void showShortcutManagerFromMenu(bool systemPage = false);
    // m_persistenceManagerWindow：持久化内容管理窗；首次打开时创建，关闭只隐藏，随主窗口销毁。
    QPointer<ks::ui::PersistenceManagerDialog> m_persistenceManagerWindow;
    // showPersistenceManagerFromMenu 作用：创建或显示持久化内容管理窗并置前。
    // 调用方式：工具菜单“持久化内容管理”触发；无传入传出。实现见 MainWindow.PersistenceManager.cpp。
    void showPersistenceManagerFromMenu();
    // openPersistenceOwner 作用：按清单给出的导航键打开负责该条目的页面。
    // 传入 ownerKey："page:<dockKey>/<pageId>"、"settings"、"plugins"、"autostart"、"r0"；未知键忽略。
    void openPersistenceOwner(const QString& ownerKey);
    // showLicenseFromMenu 作用：读取程序同目录 LICENSE 文件并展示许可证内容。
    void showLicenseFromMenu();

    // buildTitleActionButtonStyle 作用：
    // - 统一生成标题栏左侧功能按钮样式；
    // - 在深浅主题切换后可重复应用，避免标题栏文字颜色漂移。
    // 返回：可直接设置到 QToolButton 的样式文本。
    QString buildTitleActionButtonStyle() const;

    // refreshTitleActionButtonStyles 作用：
    // - 根据当前主题刷新“选项/GitHub/窗口”三个标题栏顶级菜单按钮；
    // - 解决深色模式切换后旧浅色样式残留的问题。
    void refreshTitleActionButtonStyles();

    void initializeNextDeferredDock();

    // ensureVisibleLazyDocksInitialized 作用：
    // - 输入 reasonText：触发原因，写入日志便于排查启动黑屏；
    // - 处理：扫描 ADS 当前/可见惰性 Dock，占位页若已进入显示路径则立即挂载真实内容；
    // - 返回：无返回值。
    void ensureVisibleLazyDocksInitialized(const QString& reasonText);

    // repairKernelDockAfterLayoutRestore 作用：
    // - 输入 reasonText：触发来源，写入日志便于排查内核 Dock 启动黑屏；
    // - 处理：确认 ADS 内核 Dock 挂载的是 KernelDock 实例而不是占位页/空壳，并触发当前内部页重绘；
    // - 返回：无返回值。
    void repairKernelDockAfterLayoutRestore(const QString& reasonText);

    // reportStartupProgress 作用：
    // - 安全调用启动进度回调；
    // - 让 MainWindow 内部各阶段都能主动更新 splash 文案。
    // 入参 progressPercent：阶段进度百分比。
    // 入参 textKey：语言包中的稳定位置键。
    // 入参 fallbackText：语言包不可用时的产品兜底文本。
    void reportStartupProgress(
        int progressPercent,
        const QString& textKey,
        const QString& fallbackText) const;

    // initAppearanceSettings 作用：
    // - 读取 SettingsDock/JSON 的外观配置；
    // - 绑定系统深浅色变化回调；
    // - 启动时立即应用一次外观。
    // 调用方式：MainWindow 构造末尾调用。
    void initAppearanceSettings();

    // updateBugcheckDiagnosticsEntryVisibility 作用：把持久化配置与本次安装状态同步到杂项页入口。
    // 调用方式：杂项页构造后、设置页修改自动安装选项或安装 IOCTL 成功后调用。
    // 返回：无。
    void updateBugcheckDiagnosticsEntryVisibility();

    // installBugcheckDiagnosticsAfterServiceStart 作用：自动安装已启用时，在 R0 服务运行后后台发送安装 IOCTL。
    // 调用方式：startR0RuntimeConsumersAfterServiceStart 内部调用；返回：无，失败只记录日志。
    void installBugcheckDiagnosticsAfterServiceStart();

    // reattachDetachedFeatureDocks 作用：
    // - 把布局恢复后仍游离在浮动容器里的主功能 Dock 收回主 Dock 区；
    // - 用户的布局配置是在旧版本保存的，其中不含后来新增的 Dock，
    //   ADS restoreState 不会为它们安置位置，结果就是"新功能默认以窗口弹出"；
    // - 每次新增主功能 Dock 都会遇到同一问题，因此做成通用修复而不是特判。
    // 调用方式：restoreDockLayoutFromConfig 之后调用一次。
    void reattachDetachedFeatureDocks();

    // checkRecentCrashDumps 作用：
    // - 启动稳定后检查系统近 24 小时内是否产生过新的崩溃转储；
    // - 有则弹窗询问是否立即解析，弹窗内含"不再检查"选项；
    // - 同一个转储只询问一次，记录写入外观配置。
    // 调用方式：showEvent 的延迟任务里调用一次；设置关闭时直接返回。
    void checkRecentCrashDumps();

    // openMinidumpDockWithFile 作用：
    // - 激活"转储分析"页（必要时先完成懒加载），并让它解析指定文件；
    // - 该页已并入"杂项"Dock，函数内部会先激活杂项页再切到转储分析子页。
    // 入参 filePath：转储文件完整路径。
    void openMinidumpDockWithFile(const QString& filePath);

    // activateMiscDockForMergedTab 作用：
    // - 激活"杂项"Dock 并确保其内容控件已完成懒加载；
    // - 供"扫描器/转储分析/插件"这些已并入杂项页的入口复用。
    // 入参 tabDisplayName：目标子页显示名，仅用于失败时的日志定位。
    // 返回：杂项页内容控件；返回 nullptr 表示 Dock 尚不可用。
    MiscDock* activateMiscDockForMergedTab(const QString& tabDisplayName);

    // 杂项快捷键入口只负责路由；页面及枚举由现有窗口 Dock 唯一持有。
    void attachMiscHotkeyManagerLink(MiscDock* miscDock);
    bool activateWindowHotkeyManagement();

    void setupDockLayout();

    // initCustomTitleBar 作用：
    // - 初始化主窗口自绘标题栏并替代系统标题栏；
    // - 绑定置顶/窗口控制/命令输入三类交互信号。
    void initCustomTitleBar();

    // initGlobalUiSearchController 作用：
    // - 创建标题栏“搜索”模式的全局页面搜索控制器；
    // - 注入 Dock 列表、懒加载初始化与 Dock 置前激活回调；
    // - 连接标题栏搜索文本与输入模式信号。
    // 调用方式：initCustomTitleBar 完成标题栏创建后调用一次。
    void initGlobalUiSearchController();

    // collectSearchableDockWidgets 作用：
    // - 汇总参与全局页面搜索的 Dock 列表（主功能 Dock + 辅助 Dock）；
    // - 顺序即结果排列顺序，空指针由搜索侧忽略。
    QList<ads::CDockWidget*> collectSearchableDockWidgets() const;

    // activateDockForSearchNavigation 作用：
    // - 搜索结果激活时把目标 Dock 置前：先补齐懒加载内容，
    //   关闭态 Dock 先恢复显示，再在置顶保护下 raise 为当前页签。
    // 入参 dockWidget：目标 Dock，空指针直接忽略。
    void activateDockForSearchNavigation(ads::CDockWidget* dockWidget);

    // navigationContentForDock 作用：
    // - 返回 Dock 已创建的真实内容控件（不触发惰性构造），供页面目录跳转与筛选使用；
    // - 入参 dockWidget：主功能 Dock；返回内容控件，未创建或不认识时为 nullptr。
    QWidget* navigationContentForDock(ads::CDockWidget* dockWidget) const;

    // collectFeatureCatalogPages 作用：
    // - 汇总各主功能 Dock 已登记的页面目录（只读目录值，不创建页面），供功能目录校验、当前页高亮与“全部页面”使用；
    // - 返回：每个 Dock 一条根记录 + 每个已登记页面一条记录；current 只在 Dock 为当前页签时成立。
    QVector<ks::ui::FeatureCatalogPageRecord> collectFeatureCatalogPages() const;

    // initFeatureNavigator 作用：
    // - 创建工作区行（左侧功能目录侧栏 + 右侧 Dock 管理器），侧栏不进入 ADS 布局；
    // - 在恢复 ADS 布局之前判定首次使用（无布局文件且无侧栏设置）并恢复侧栏状态，结果存入 m_featureFirstRunSession；
    // 调用方式：构造函数在创建 m_pDockManager 之前调用一次；
    // 返回：工作区行（Dock 管理器的父控件），调用方把 Dock 管理器加入其布局后放入根布局第 1 行。
    QWidget* initFeatureNavigator();

    // connectFeatureNavigatorRefreshTriggers 作用：
    // - 把 Dock 区当前页签切换、布局恢复接到侧栏的合并刷新（不轮询）；
    // 调用方式：setupDockLayout 完成后调用一次；之后新建的 Dock 区由 dockAreaCreated 接上。
    void connectFeatureNavigatorRefreshTriggers();

    // navigateFromFeatureNavigator 作用：
    // - 侧栏条目选中后的统一跳转入口：沿用 navigateToPageTarget，再请求侧栏刷新当前页高亮；
    // - 入参 dockKey/pageId：目标 Dock 键与页 id。
    void navigateFromFeatureNavigator(const QString& dockKey, const QString& pageId);

    // revealMenuAction 作用：
    // - 按 objectName 找到标题栏菜单里的动作，展开其所在菜单并高亮该项，由用户确认执行；
    // - 入参 actionObjectName：菜单动作的 objectName；找不到时不做任何事。
    void revealMenuAction(const QString& actionObjectName);

    // collectGlobalSearchCommands 作用：
    // - 生成全局搜索的命令条目：标题栏菜单项、右侧状态按钮、术语释义与功能目录短名；
    // - 调用方式：GlobalUiSearchController 每次全局搜索开始时调用；
    // - 返回：命令条目列表（激活时菜单项只展开并高亮，不直接执行）。
    QVector<ks::ui::UiSearchCommand> collectGlobalSearchCommands();

    // syncCustomTitleBarMaximizedState 作用：
    // - 统一计算主窗口“是否处于最大化态”并刷新标题栏第二按钮图标；
    // - 兼容 Qt 状态与 Win32 Zoomed 状态，避免切换瞬间图标不一致。
    void syncCustomTitleBarMaximizedState();

    // ensureNativeFramelessWindowStyle 作用：
    // - 在无边框模式下补齐 Win32 可缩放/可最大化样式位；
    // - 修复 Win+↑/Win+↓ 与系统最大化链路偶发失效问题。
    void ensureNativeFramelessWindowStyle();

    // applyNativeWindowFrameVisualStyle 作用：
    // - 向 DWM 同步当前深浅色状态并关闭系统可见边框；
    // - 修复主窗口在焦点切换时瞬间闪出白色边框的问题。
    // 调用方式：窗口句柄创建完成后、主题切换后调用。
    void applyNativeWindowFrameVisualStyle();

    // initResizeBorderOverlays 作用：
    // - 创建四条独立的 3px 主题蓝色边框控件；
    // - 不修改根容器背景或布局，避免颜色透传污染标题栏/菜单栏。
    void initResizeBorderOverlays();

    // updateResizeBorderOverlays 作用：
    // - 根据当前窗口尺寸重新摆放四条 3px 边框；
    // - 最大化时隐藏命中层；窗口化时保留命中，非置顶状态不绘制提示。
    void updateResizeBorderOverlays();

    // applyResizeBorderOverlayStyle 作用：
    // - 置顶使用主题主蓝色，非置顶不绘制；始终保留原缩放命中区；
    // - 主题切换后可重复调用。
    void applyResizeBorderOverlayStyle();

    // handleResizeBorderOverlayEvent 作用：
    // - 处理四条边框控件的鼠标移动与按下；
    // - 左键按下时桥接为 Win32 原生边框缩放消息。
    bool handleResizeBorderOverlayEvent(QObject* watchedObject, QEvent* event);

    // ensureStartupWindowVisibleOnScreen 作用：
    // - 在主窗口首次 show 后，把窗口尺寸与位置约束到当前可见屏幕；
    // - 修复低分辨率/高缩放下窗口初始区域落到屏幕外或整体超出可视区域的问题；
    // - 仅修正普通窗口态，最大化态保持系统接管。
    void ensureStartupWindowVisibleOnScreen();

    // isWindowActuallyMaximized 作用：
    // - 综合 Qt 状态与 Win32 IsZoomed 判断真实最大化状态；
    // - 避免仅依赖 isMaximized() 造成“按钮状态漂移”。
    bool isWindowActuallyMaximized() const;

    // setWindowMaximizedBySystemCommand 作用：
    // - 通过 Win32 原生窗口状态 API 执行最大化/还原；
    // - 避免在标题栏双击鼠标消息处理中同步 SendMessage 重入，造成闪动与状态错乱。
    // 入参 targetMaximizedState：true=最大化，false=还原。
    void setWindowMaximizedBySystemCommand(bool targetMaximizedState);

    // setPinnedWindowState 作用：
    // - 设置主窗口置顶状态并同步标题栏图钉图标；
    // - 内部使用 SetWindowPos 切换 HWND_TOPMOST/HWND_NOTOPMOST。
    // 入参 pinnedState：目标置顶状态。
    // 入参 emitLog：是否记录状态切换日志。
    void setPinnedWindowState(bool pinnedState, bool emitLog = true);

    // togglePinnedWindowState 作用：
    // - 在当前置顶状态基础上做取反切换。
    void togglePinnedWindowState();

    // persistPinnedWindowPreference 作用：
    // - 将右上角图钉手动切换后的置顶偏好保存到设置 JSON；
    // - 下次启动和设置页复用同一字段。
    void persistPinnedWindowPreference();

    // setCaptureProtectionState 作用：
    // - 设置主窗口截屏屏蔽状态并同步标题栏眼睛图标；
    // - Windows 10 20H2+ 优先使用 WDA_EXCLUDEFROMCAPTURE 隐藏窗口；
    // - 旧系统回退 WDA_MONITOR，让截图/录屏里显示黑屏。
    // 入参 protectedState：true=启用截屏屏蔽，false=允许截屏。
    // 入参 emitLog：是否记录状态切换日志。
    void setCaptureProtectionState(bool protectedState, bool emitLog = true);

    // toggleCaptureProtectionState 作用：
    // - 在当前截屏屏蔽状态基础上做取反切换。
    void toggleCaptureProtectionState();

    // executeCommandInNewConsole 作用：
    // - 使用 CREATE_NEW_CONSOLE 打开可见 cmd 并执行 /K 命令；
    // - 没有弹层实例时回退到当前用户、当前权限和可见 CMD 窗口。
    // 入参 commandText：要执行的命令文本（用户输入）。
    void executeCommandInNewConsole(const QString& commandText);

    // executeCommandWithOptions 作用：
    // - 按标题栏 CMD 弹层给出的目录、用户、权限和窗口选项启动命令；
    // - 普通 CreateProcess、令牌 CreateProcessAsUser 与 UAC runas 均在这里统一收口。
    // 入参 commandText：要执行的命令文本；
    // 入参 options：弹层当前选项快照。
    void executeCommandWithOptions(
        const QString& commandText,
        const ks::ui::CommandExecutionOptions& options);

    // applyAppearanceSettings 作用：
    // - 把主题模式、背景图、透明度应用到主窗口；
    // - 强制设置窗口背景色，规避 Win11 自动接管背景问题。
    // 调用方式：初始化、设置页变更、系统颜色变化时调用。
    // 入参 settings：外观配置结构体。
    // 入参 triggerReason：触发来源文本（日志用途）。
    void applyAppearanceSettings(const ks::settings::AppearanceSettings& settings, const QString& triggerReason);

    // refreshThemeDependentVisuals 作用：
    // - 统一重建所有直接依赖深浅主题或自定义主题色的专用控件样式；
    // - 避免新增主题色消费者时只接入深浅主题变化而遗漏自定义颜色热更新。
    // 调用方式：applyAppearanceSettings 在主题视觉种子变化且主窗口 QSS 更新后调用。
    // 入参 darkModeEnabled：当前最终生效的深色模式状态；传出：无。
    void refreshThemeDependentVisuals(bool darkModeEnabled);

    // isDarkModeEffective 作用：
    // - 根据“手动深浅色/跟随系统”计算当前最终是否深色。
    // 调用方式：应用样式或重建背景时调用。
    // 入参 settings：外观配置结构体。
    // 返回：true=深色；false=浅色。
    static bool isDarkModeEffective(const ks::settings::AppearanceSettings& settings);

    // rebuildWindowBackgroundBrush 作用：
    // - 把当前纯色、背景图与透明度交给主窗口背景宿主；
    // - 实际缩放和居中在背景宿主 paintEvent 中按真实 rect 完成。
    // 调用方式：外观设置变更时调用。
    void rebuildWindowBackgroundBrush(bool includeBackgroundImage = true);

    // queueBackgroundImageValidation 作用：
    // - 仅在背景路径变化时，把路径探测与图片解码投递到线程池；
    // - UI 线程立即切换到“尚未就绪”的缓存状态，不访问 UNC 或离线盘。
    // 入参 rawImagePath：配置中原始背景路径；传出：无。
    void queueBackgroundImageValidation(const QString& rawImagePath);

    // isCachedBackgroundImageReady 作用：
    // - 只比较内存中的路径键、就绪标记和像素缓存，不执行文件系统调用；
    // - 供主题、滚动条、Dock 惰性初始化和浮动容器刷新安全复用。
    // 入参 rawImagePath：待匹配的配置路径；返回：缓存图片是否可直接使用。
    bool isCachedBackgroundImageReady(const QString& rawImagePath) const;

    // shouldRenderTransparentDockContent 作用：
    // - 判断 Dock 内容根控件是否必须放弃自绘实底；
    // - 背景图就绪要透出图片，启用透明窗口背景时要透出云母材质或桌面；
    // - 两者任一成立都不能让 Dock 画不透明背景，否则底层视觉被整块盖住。
    // 返回：true=内容层应保持透明。
    bool shouldRenderTransparentDockContent() const;

    // cachedBackgroundImage 作用：返回已在线程池完成解码的背景像素缓存。
    // 入参 rawImagePath：待匹配的配置路径；返回：可用图片指针，否则为空。
    const QPixmap* cachedBackgroundImage(const QString& rawImagePath) const;

    // applyFloatingDockContainerAppearance 作用：
    // - 创建/显示/外观设置变化时同步浮动 Dock；Resize 只调整背景宿主几何。
    // - 配方按主题种子/透明内容策略缓存；图片复用主窗口背景宿主直接绘制原图。
    void applyFloatingDockContainerAppearance(ads::CFloatingDockContainer* floatingWidget);
    QString m_floatingDockAppearanceStyleSheet;
    QColor m_floatingDockAppearanceAccentColor;
    QColor m_floatingDockAppearanceBaseColor;
    bool m_floatingDockAppearanceDarkMode = false;
    bool m_floatingDockAppearanceTransparency = false;
    int m_floatingDockAppearanceDataSurfaceAlpha = -1; // 透明内容表面实际透明度；不透明宿主固定255。

    // buildAppearanceOverlayStyleSheet 作用：
    // - 生成深色/浅色覆盖样式字符串，叠加在基础 QSS 之后。
    // 调用方式：applyAppearanceSettings 内部调用。
    // 入参 darkModeEnabled：是否使用深色样式。
    // 入参 enableDockContentTransparency：是否强制 Dock 内容层透明；
    //   背景图可用或窗口启用透明背景（云母/直透）时都必须为 true，
    //   否则 Dock 会以不透明表面盖住底层背景图或系统材质。
    // 返回：拼接后的 QSS 片段。
    QString buildAppearanceOverlayStyleSheet(
        const ks::settings::AppearanceSettings& settings,
        bool darkModeEnabled,
        bool enableDockContentTransparency) const;

    // ADS Dock Manager
    QWidget* m_mainRootContainer = nullptr; // m_mainRootContainer：主窗口根容器（承载标题栏+工作区行）。
    QVBoxLayout* m_mainRootLayout = nullptr; // m_mainRootLayout：主窗口根容器纵向布局。
    QWidget* m_mainWorkspaceRow = nullptr; // m_mainWorkspaceRow：根布局第 1 行，左侧功能目录侧栏 + 右侧 Dock 管理器。
    ks::ui::FeatureNavigator* m_featureNavigator = nullptr; // m_featureNavigator：常驻功能目录侧栏（非 ADS 控件）。
    QAction* m_featureNavigatorAction = nullptr; // m_featureNavigatorAction：“窗口”菜单里显示/隐藏侧栏的勾选项。
    // m_featureFirstRunSession：启动时判定的真正首次使用（无 ADS 布局文件且无侧栏设置），在任何写入之前取得；
    // 侧栏默认固定展开与首次运行引导自动弹出共用这一判定。
    bool m_featureFirstRunSession = false;
    ads::CDockManager* m_pDockManager = nullptr; // m_pDockManager：ADS Dock 管理器主对象。
    QWidget* m_resizeBorderTop = nullptr; // 顶部 3px 缩放命中层，置顶才显示蓝色。
    QWidget* m_resizeBorderBottom = nullptr; // 底部 3px 缩放命中层，置顶才显示蓝色。
    QWidget* m_resizeBorderLeft = nullptr; // 左侧 3px 缩放命中层，置顶才显示蓝色。
    QWidget* m_resizeBorderRight = nullptr; // 右侧 3px 缩放命中层，置顶才显示蓝色。
    QWidget* m_resizeCornerBottomLeft = nullptr; // m_resizeCornerBottomLeft：左下角 6x6 主题蓝色三角形缩放提示。
    QWidget* m_resizeCornerBottomRight = nullptr; // m_resizeCornerBottomRight：右下角 6x6 主题蓝色三角形缩放提示。

    // Dock Widgets
    ads::CDockWidget* m_dockWelcome = nullptr; // m_dockWelcome：欢迎页 Dock。
    ads::CDockWidget* m_dockProcess = nullptr; // m_dockProcess：进程页 Dock。
    ads::CDockWidget* m_dockNetwork = nullptr; // m_dockNetwork：网络页 Dock。
    ads::CDockWidget* m_dockMemory = nullptr; // m_dockMemory：内存页 Dock。
    ads::CDockWidget* m_dockFile = nullptr; // m_dockFile：文件页 Dock。
    ads::CDockWidget* m_dockDriver = nullptr; // m_dockDriver：驱动页 Dock。
    ads::CDockWidget* m_dockKernel = nullptr; // m_dockKernel：内核页 Dock。
    ads::CDockWidget* m_dockHvm = nullptr; // m_dockHvm：虚拟化 页 Dock。
    ads::CDockWidget* m_dockMonitorTab = nullptr; // m_dockMonitorTab：监控页 Dock。
    ads::CDockWidget* m_dockPrivilege = nullptr; // m_dockPrivilege：权限页 Dock。
    ads::CDockWidget* m_dockWindow = nullptr; // m_dockWindow：窗口页 Dock。
    ads::CDockWidget* m_dockRegistry = nullptr; // m_dockRegistry：注册表页 Dock。
    ads::CDockWidget* m_dockHandle = nullptr;
    ads::CDockWidget* m_dockStartup = nullptr; // m_dockStartup：启动项页 Dock。
    ads::CDockWidget* m_dockService = nullptr;
    ads::CDockWidget* m_dockMisc = nullptr;
    ads::CDockWidget* m_dockHardware = nullptr; // m_dockHardware：硬件页 Dock。
    ads::CDockWidget* m_dockCurrentOp = nullptr; // m_dockCurrentOp：底部“当前任务”辅助 Dock。
    ads::CDockWidget* m_dockLog = nullptr; // m_dockLog：底部“日志窗口”辅助 Dock。
    ads::CDockWidget* m_dockImmediate = nullptr; // 已禁用，保留成员以便后续恢复 Dock 代码。
    ads::CDockWidget* m_dockMonitor = nullptr; // m_dockMonitor：底部“监视面板”辅助 Dock。

    // 自定义Widgets
    WelcomeDock* m_welcomeWidget = nullptr; // m_welcomeWidget：欢迎页内容控件。
    ProcessDock* m_processWidget = nullptr; // m_processWidget：进程页内容控件。
    NetworkDock* m_networkWidget = nullptr; // m_networkWidget：网络页内容控件。
    MemoryDock* m_memoryWidget = nullptr; // m_memoryWidget：内存页内容控件。
    FileDock* m_fileWidget = nullptr; // m_fileWidget：文件页内容控件。
    FileDock* m_shellUnlockerFileDock = nullptr; // m_shellUnlockerFileDock：Shell 右键文件解锁器隐藏宿主。
    DriverDock* m_driverWidget = nullptr; // m_driverWidget：驱动页内容控件。
    KernelDock* m_kernelWidget = nullptr; // m_kernelWidget：内核页内容控件。
    HvmDock* m_hvmWidget = nullptr; // m_hvmWidget：虚拟化 页内容控件。
    MonitorDock* m_monitorWidget = nullptr; // m_monitorWidget：监控页内容控件。
    MonitorPanelWidget* m_monitorPanelWidget = nullptr; // m_monitorPanelWidget：监视面板性能图内容控件。
    HardwareDock* m_hardwareWidget = nullptr; // m_hardwareWidget：硬件页内容控件。
    PrivilegeDock* m_privilegeWidget = nullptr; // m_privilegeWidget：权限页内容控件。
    StartupDock* m_startupWidget = nullptr; // m_startupWidget：启动项页内容控件。
    ServiceDock* m_serviceWidget = nullptr;
    MiscDock* m_miscWidget = nullptr;
    WindowDock* m_windowWidget = nullptr; // m_windowWidget：窗口页内容控件。
    RegistryDock* m_registryWidget = nullptr; // m_registryWidget：注册表页内容控件。
    HandleDock* m_handleWidget = nullptr;
    LogDockWidget* m_logWidget = nullptr; // 非模态“日志输出”独立窗口的日志面板。
    LogDockWidget* m_dockLogWidget = nullptr; // ADS“日志窗口”中的独立日志视图。
    ProgressDockWidget* m_progressWidget = nullptr; // ADS“当前任务”中的任务进度面板。
    CodeEditorWidget* m_immediateEditorWidget = nullptr; // 已禁用，保留即时窗口实现。
    QDialog* m_logOutputWindow = nullptr;
    ks::ui::NotificationCardManager* m_notificationCardManager = nullptr;
    ks::ui::CustomTitleBar* m_customTitleBar = nullptr; // m_customTitleBar：主窗口自绘标题栏组件。
    ks::ui::GlobalUiSearchController* m_globalUiSearchController = nullptr; // m_globalUiSearchController：标题栏全局页面搜索控制器。
    ks::ui::MouselessNavigation* m_mouselessNavigation = nullptr;
    ks::ui::PageNavigationBridge* m_pageNavigationBridge = nullptr; // 不在主程序增加导航按钮。
    ks::ui::McpLocalBridge* m_mcpLocalBridge = nullptr; // 在页面及驱动后端拆除前关闭。
    QString m_mcpServiceError; // 最近一次启动失败，设置页可重试并清除此值。
    QStringList m_mcpOperationLog; // 跨 MCP 启停和设置窗口重开保留的有界操作记录。
    QPointer<QWidget> m_mcpUacConsentBox; // 正在显示的客户端授权确认框；存在时不重复弹出。
    ks::ui::CommandExecutionPopup* m_commandExecutionPopup = nullptr; // m_commandExecutionPopup：标题栏 CMD 选项弹层。
    bool m_windowPinned = false;                        // m_windowPinned：主窗口当前是否置顶。
    bool m_captureProtectionEnabled = false;            // m_captureProtectionEnabled：主窗口当前是否启用截屏屏蔽。

    // 主功能 Dock Tab 栏右侧权限按钮（纯文字）：
    // - UIAccess：SYSTEM TokenUIAccess fallback 与普通用户实例回退；
    // - Admin：管理员权限状态与提权入口；
    // - Debug：SeDebugPrivilege 状态与申请入口；
    // - System：是否 LocalSystem 身份；
    // - R0：驱动服务快捷开关。
    QWidget* m_privilegeButtonContainer = nullptr;
    QToolButton* m_optionsMenuButton = nullptr;  // m_optionsMenuButton：标题栏“选项”顶级菜单。
    QMenu* m_optionsMenu = nullptr;              // m_optionsMenu：设置/插件管理/许可证/退出。
    QToolButton* m_githubMenuButton = nullptr;   // m_githubMenuButton：标题栏“GitHub”顶级菜单。
    QMenu* m_githubMenu = nullptr;               // m_githubMenu：项目主页/发行版/问题反馈。
    QToolButton* m_windowMenuButton = nullptr;   // m_windowMenuButton：标题栏“窗口”顶级菜单。
    QMenu* m_windowMenu = nullptr;               // m_windowMenu：辅助 Dock 显示/隐藏复选菜单与日志输出窗口。
    QToolButton* m_featureCatalogButton = nullptr;            // m_featureCatalogButton：标题栏首位“功能目录”入口，选中态与侧栏展开一致。
    QToolButton* m_taskbarEntryButton = nullptr;              // m_taskbarEntryButton：标题栏“桌面状态条”入口，打开介绍窗。
    QToolButton* m_toolsMenuButton = nullptr;    // m_toolsMenuButton：标题栏"工具"顶级菜单。
    QMenu* m_toolsMenu = nullptr;                // m_toolsMenu：内核 Hook 向导等高级实验工具的入口。
    QPushButton* m_uiAccessStatusButton = nullptr; // m_uiAccessStatusButton：触发 UIAccess fallback 或降级回普通实例的入口。
    QPushButton* m_adminStatusButton = nullptr;
    QPushButton* m_debugStatusButton = nullptr;
    QPushButton* m_systemStatusButton = nullptr;
    QPushButton* m_r0StatusButton = nullptr;
    QPushButton* m_hvmStatusButton = nullptr;   // m_hvmStatusButton：KSwordVM（R-1 层）常驻开关与能力入口。
    // m_ddmaStatusButton：DDMA 常驻虚扇区指示灯，排在 R-1 右侧。
    // 亮起代表磁盘上有一块扇区正被登记为 DMA 中转站（"常驻虚扇区"）。
    // 它只是指示灯 + 跳转入口：常驻与否由内存页的 DDMA 子页决定，因为要落地
    // 必须先选磁盘、填 LBA 并确认覆盖，这三步没法塞进一次点击。
    QPushButton* m_ddmaStatusButton = nullptr;
    // m_ddmaSessionGeneration：上一次画按钮时的会话代次，用来跳过无变化的重画。
    // 配套的 m_ddmaButtonPainted 不能省：代次从 0 开始，成员也从 0 开始，
    // 只比代次会让首帧被当成"无变化"而跳过，按钮永远停在无样式状态。
    std::uint64_t m_ddmaSessionGeneration = 0;
    bool m_ddmaButtonPainted = false;
    bool m_hvmResidentActive = false;           // m_hvmResidentActive：最近一次快照中是否有处理器处于 VMX non-root。
    bool m_hvmAvailable = false;                // m_hvmAvailable：硬件与驱动是否满足常驻硬件门。
    // m_hvmAvailability：完整的可用性取值。按钮样式从它算，不用上面那个压扁的
    // 布尔量——压扁会把 NotPrepared 并进"可用"、Faulted 并进"不可用"，两处都
    // 会让按钮画出与实情相反的样子。
    ksword::hvm::HvmAvailability m_hvmAvailability =
        ksword::hvm::HvmAvailability::DriverNotRunning;
    bool m_hvmFaulted = false;                  // m_hvmFaulted：存在故障或待回滚，点击前必须先重置。
    bool m_hvmQueryInFlight = false;            // m_hvmQueryInFlight：合并并发的后台状态查询，避免请求堆积。
    bool m_hvmQueryIncludesMemoryAvailability = false;
    bool m_hvmMemoryAvailabilityFollowupPending = false;
    quint64 m_hvmMemoryAvailabilityQueryEpoch = 0;
    quint64 m_hvmMemoryAvailabilityGeneration = 0;
    bool m_hvmOperationRunning = false;         // m_hvmOperationRunning：常驻切换或保持自检期间禁用按钮。
    unsigned long m_hvmGeneration = 0;          // m_hvmGeneration：用于 compare-before 控制请求的状态代次。
    // m_hvmBackend：驱动当前选定的虚拟化后端，取 KSWORD_ARK_HVM_BACKEND_*。
    // 右键菜单靠它灰掉没有 AMD 实现的入口，与 HvmDock 上那组门用同一个判据——
    // 两边各判各的，用户会在一个入口里按不动、在另一个入口里按了没反应。
    unsigned long m_hvmBackend = 0;
    bool m_hvmNestedSupported = false;
    QString m_hvmTooltip;                       // m_hvmTooltip：最近一次快照生成的多行状态说明。
    bool m_r0DriverServiceRunning = false;      // m_r0DriverServiceRunning：KswordARK 驱动服务当前是否运行。
    bool m_r0UnavailablePromptArmed = false;   // 主窗口显示后才允许 R0 缺失提示，避免启动后台探测造成无意义弹窗。
    bool m_r0UnavailablePromptShowing = false; // 合并同一时间到达的多个 Dock/后台 R0 请求。
    bool m_r0PermissionPromptShowing = false; // 合并短时间内多个 R0 IOCTL 权限不足提示。
    bool m_suppressR0PromptsForSession = false; // “本次不再提醒”仅在当前进程内生效。
    // m_r0NotificationLifetime：让已排队的 R0 通知在窗口析构开始后自行失效。
    std::shared_ptr<std::atomic_bool> m_r0NotificationLifetime =
        std::make_shared<std::atomic_bool>(true);
    std::atomic_bool m_r0DriverLogPollerRunning{ false }; // m_r0DriverLogPollerRunning：R0 日志轮询线程运行标记。
    std::unique_ptr<std::thread> m_r0DriverLogPollerThread; // m_r0DriverLogPollerThread：R0 日志轮询线程对象。
    QTimer* m_privilegeStatusTimer = nullptr;
    QTimer* m_logWindowGeometrySaveTimer = nullptr;

    // m_startupSystemFont 作用：保存任何用户外观配置生效前的系统字体基线。
    QFont m_startupSystemFont;
    // m_currentAppearanceSettings 作用：缓存当前外观配置（主题/背景图/透明度）。
    ks::settings::AppearanceSettings m_currentAppearanceSettings;
    QString m_backgroundImageCacheKey; // m_backgroundImageCacheKey：当前异步验证对应的原始路径键。
    QString m_backgroundImageResolvedPath; // m_backgroundImageResolvedPath：线程池解析后的实际路径，仅供诊断。
    QPixmap m_backgroundImagePixmap; // m_backgroundImagePixmap：UI 线程持有的已解码背景像素。
    QPixmap m_backgroundImageBlurredPixmap; // m_backgroundImageBlurredPixmap：按当前半径模糊后的副本；半径为 0 时为空。
    int m_backgroundImageBlurRadiusApplied = -1; // m_backgroundImageBlurRadiusApplied：副本对应的模糊强度（-1=尚未生成）。
    quint64 m_backgroundImageBlurSourceCacheKey = 0; // m_backgroundImageBlurSourceCacheKey：生成副本时的源图 cacheKey。
    quint64 m_backgroundImageValidationGeneration = 0; // m_backgroundImageValidationGeneration：淘汰过期异步结果的代次。
    bool m_backgroundImageReady = false; // m_backgroundImageReady：当前路径是否已验证并成功解码。
    bool m_backgroundReadinessRefreshPending = false; // m_backgroundReadinessRefreshPending：异步结果是否要求重建视觉。
    int m_backdropMaterialState = -1; // m_backdropMaterialState：已下发的模糊种类缓存（-1 未初始化，其余为 BackdropBlurKind 值）。
    bool m_backdropRefreshQueued = false; // m_backdropRefreshQueued：是否已排队一次亚克力重采样。
    QScreen* m_lastKnownScreen = nullptr; // m_lastKnownScreen：上次 moveEvent 时所在屏幕，用于只在换屏时重下发组合特性。
    StartupProgressCallback m_startupProgressCallback; // m_startupProgressCallback：主窗口启动阶段进度回调。
    bool m_startupWindowVisibilityAdjusted = false; // m_startupWindowVisibilityAdjusted：是否已完成首次显示区域修正。
    bool m_deferredDockInitializationStarted = false; // m_deferredDockInitializationStarted：是否已启动显示后补载流程。
    bool m_dockLayoutRestoredFromConfig = false;     // m_dockLayoutRestoredFromConfig：启动时是否已从配置恢复 ADS 布局。
    bool m_pendingR0DynDataRefresh = false;          // m_pendingR0DynDataRefresh：Dock 尚未就绪时是否需要补跑 DynData 刷新。
    bool m_bugcheckDiagnosticsInstalledForSession = false; // m_bugcheckDiagnosticsInstalledForSession：当前驱动生命周期内是否已成功安装蓝屏诊断。
    bool m_bugcheckDiagnosticsEntryRequestedForSession = false; // m_bugcheckDiagnosticsEntryRequestedForSession：用户本次操作是否已请求显示诊断入口。
    std::size_t m_nextDeferredDockIndex = 0;          // m_nextDeferredDockIndex：下一个待补载 Dock 队列索引。
    std::vector<ads::CDockWidget*> m_deferredDockLoadQueue; // m_deferredDockLoadQueue：显示后依次补载的 Dock 队列。

    // ---------- 新手引导（实现见 MainWindow.FirstRunTour.cpp / MainWindow.PageTour.cpp） ----------
    // initFeatureTours：创建引导状态与首次运行引导；非救援实例另按 m_featureFirstRunSession 登记自动弹出资格
    //   （只给新用户），并安装自动弹出与逐页引导检测钩子。
    // 调用方式：构造函数末尾调用一次；菜单重播发现尚未创建时也会补调，重复调用直接返回。
    void initFeatureTours();
    // configureFirstRunTourSteps：组装首次运行引导的全部步骤；入参为引导对象，目标定位只读控件、不创建惰性页面。
    void configureFirstRunTourSteps(ks::ui::SpotlightTour* firstRunTour);
    // scheduleFirstRunTourAutoStart：延迟 delayMilliseconds 毫秒检查自动弹出；已排队时取较晚的时刻。
    void scheduleFirstRunTourAutoStart(int delayMilliseconds);
    // maybeAutoStartFirstRunTour：新用户未看过、此刻安全且用户不忙时开始首次运行引导；否则等下次激活或有限重试。
    void maybeAutoStartFirstRunTour();
    // startFirstRunTour：开始首次运行引导；replay=true 表示从“选项 › 新手引导”重播（忽略已记录版本）。
    void startFirstRunTour(bool replay);
    // prepareWelcomeDockForFeatureTour：首页步骤前把欢迎页切到前面，并记下原页签。
    void prepareWelcomeDockForFeatureTour();
    // restoreDockAfterFeatureTour：引导结束或跳过后切回开始前的页签（只在确实切换过时执行）。
    void restoreDockAfterFeatureTour();
    // dismissTransientPanelsForFeatureTour：开始引导前收起搜索结果、CMD 选项与功能目录浮层。
    void dismissTransientPanelsForFeatureTour();
    // isFeatureTourAutoStartBlocked：键盘引导面板打开、功能目录首次展开未执行、按住鼠标、正在输入或浮层打开时返回 true。
    bool isFeatureTourAutoStartBlocked() const;
    // isAnyFeatureTourRunning：任一新手引导正在显示时返回 true。
    bool isAnyFeatureTourRunning() const;
    // abortFeatureToursForShutdown：关闭主窗口、保存布局前中止正在显示的引导并停止检查定时器（中止不写进度）。
    // 调用方式：closeEvent 在 saveDockLayoutToConfig 之前调用；引导未创建时直接返回。
    void abortFeatureToursForShutdown();
    // initPageTours：创建逐页引导检查定时器，接上 Dock 区切换、Dock 可见与 Dock 内切页的触发（只在非救援实例调用）。
    void initPageTours();
    // schedulePageTourCheck：延迟检查逐页引导；contentRetry=false 表示新的触发，会清零等待重试计数。
    void schedulePageTourCheck(int delayMilliseconds, bool contentRetry = false);
    // maybeStartPageTour：当前页有引导、用户走完过首次引导、此刻安全且不忙时开始该页引导。
    void maybeStartPageTour();
    // startCurrentPageTour：开始当前页引导；replay=true 表示从“选项 › 本页引导”重看（忽略进度）；返回是否已开始。
    bool startCurrentPageTour(bool replay);
    // resolveCurrentTourPage：找出用户正在看的 Dock 与页面（只读目录值，不创建惰性页面）；
    // 传出 dock/key/pageId/content；Dock 内容仍是惰性占位时 contentPendingOut 为 true；找不到返回 false。
    bool resolveCurrentTourPage(ads::CDockWidget** dockOut, QString* keyOut, QString* pageIdOut,
        QWidget** contentOut, bool* contentPendingOut);
    // hookPageTourNavigationSignals：给 Dock 内容里的标签页与堆叠页接上切页触发（每个控件只接一次）。
    void hookPageTourNavigationSignals(QWidget* content);
    // currentPageHasTour：当前页是否有逐页引导（“本页引导”菜单项据此启用或禁用）。
    bool currentPageHasTour();
    // replayListPageTour：“选项 › 列表页引导”手动重播：当前页是列表页时重看本页引导（含列表步骤），
    // 否则先打开进程列表再重看；仍找不到列表时提示用户。
    void replayListPageTour();
    // m_featureTourState：新手引导运行状态；保持为最后一个成员，析构时最先释放，异步回调随之失效。
    std::shared_ptr<MainWindowFeatureTourState> m_featureTourState;
};

#endif // MAINWINDOW_H
