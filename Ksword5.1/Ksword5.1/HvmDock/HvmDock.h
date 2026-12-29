#pragma once

// HvmDock：KSwordVM（R-1 / hypervisor 层）的顶层功能页。
//
// 存在的理由不是"给 VT-x/EPT 页换个位置"。这套能力此前被劈成互不相通的两半：
// - 标题栏 HVM 按钮的右键菜单：常驻起停、保持自检、准备/释放资源，加视图 /
//   内存 / MSR / CR / 域 / 事件六个 R-1 面板；
// - KernelDock 的「VT-x/EPT」页：PREPARE、SELF_TEST、一次性来宾、TEARDOWN，
//   以及 EPT 规则（EPT 规则只有这一条路可达）。
// 两边零交叉引用，于是有一条必然踩中的死路：视图 / MSR / CR / 域四个面板都
// 要求"资源已准备且未常驻"，而右键菜单里唯一能做的「启动常驻」会在同一次
// 调用里准备完资源紧接着进入常驻 —— 四个面板直接从「尚未准备」跳到「常驻
// 期间不能改」，中间那个唯一可用的窗口期在 UI 里按不出来。
//
// 因此这一页做三件事：
// - 把两半的入口收进同一屏（右键菜单原样保留，老用户的肌肉记忆不动）；
// - 把生命周期顺序画出来：准备前选项 → 准备资源 → 装视图 / 策略 / 域 → 启动常驻；
// - 每个按钮灰掉时说明它在等哪一步，而不是只给一个灰按钮。
//   不属于当前后端的入口也只置灰并写明原因，不隐藏。
//
// 业务逻辑一行都不在这里：控制命令原样落到 MainWindow.Hvm.cpp 里右键菜单
// 用的同一批实现（含 confirmDestructiveAction 高危确认），准备前选项落到
// HvmPrepareOptions 里菜单同样在用的那份检查，状态读取走 ksword::hvm 门面。
// 这一页只负责把顺序和前置条件画出来。

#include <QString>
#include <QWidget>
#include "../UI/PageNavigationTabCatalog.h"
// HvmPrepareOption：准备前选项的枚举，复选框与 MainWindow 之间按它传递请求。
#include "HvmPrepareOptions.h"

#include <functional>
#include <vector>

class QCheckBox;
class QHideEvent;
class QLabel;
class QPushButton;
class QShowEvent;
class QTimer;
class QTabWidget;
class HvmGuestVmPanel;
class HvmWatchPanel;

class KernelHvmTab;

namespace ksword::hvm
{
    struct HvmState;
}

class HvmDock final : public QWidget
{
public:
    static ks::ui::PageNavigationCatalog navigationCatalog(const HvmDock* existing = nullptr);
    QWidget* activateNavigationDescriptor(const QString& id);

    // Action：这一页能发出的全部请求，一条不落地对应右键菜单里的一项。
    enum class Action
    {
        ToggleResident,
        Soak,
        PrepareResources,
        SelfTest,
        ReleaseResources,
        ResetFault,
        OpenHookWizard,
        OpenViewDialog,
        OpenDomainDialog,
        OpenMsrPolicyDialog,
        OpenCrPolicyDialog,
        OpenMemoryDialog,
        OpenEventDialog,
        // R-1 进程处置与注入。原先只能经「完整命令面板」下达——那是把主程序
        // 当 hvm_ctl 子进程拉起来的探针通路，已整条摘除。能力本身有专属 IOCTL，
        // 所以改由原生面板承载，与视图 / MSR / CR 同一条分派路径。
        OpenProcessDialog
    };

    // ActionHandler：请求的唯一出口。
    //
    // 用 std::function 而不是信号槽，是为了让这个类和它承载的 KernelHvmTab
    // 一样不带 Q_OBJECT——省掉 vcxproj 里的 QtMoc 登记这一个只在运行期
    // 才会暴露的接入点。KernelKnowledgeTab::setRouteHandler 是本仓库里
    // 同样形状的既有做法。
    using ActionHandler = std::function<void(Action)>;

    // PrepareOptionHandler：「准备前选项」复选框的唯一出口。
    // - 调用方式：MainWindow 在创建本页时设置，回调里调用 ks::ui::requestHvmPrepareOption；
    // - 传入 option：用户点的是哪一项；checked：用户想要的新值；
    // - 回调返回后本页按真实设置重画勾选，所以被拦下或取消时勾选会自动退回。
    using PrepareOptionHandler = std::function<void(ks::ui::HvmPrepareOption, bool)>;

    explicit HvmDock(QWidget* parent = nullptr);
    ~HvmDock() override = default;

    void setActionHandler(ActionHandler handler);
    void setCommandOperationHandler(std::function<void(bool)> handler);
    // setPrepareOptionHandler：设置准备前选项的请求出口，传入空函数表示不处理。
    void setPrepareOptionHandler(PrepareOptionHandler handler);

    // setOperationRunning：控制命令执行期间禁用本页全部入口。
    //
    // 这件事本页的状态轮询看不到：命令期间驱动侧状态锁被独占，查询要排在
    // 它后面才返回。只能由发起命令的那一侧（MainWindow）告诉它。
    void setOperationRunning(bool running);

    // refreshStateAsync：后台线程读一次状态快照。
    // queryState 是阻塞 IOCTL，绝不能在 UI 线程直接调用。
    void refreshStateAsync();
    void testPreparedBackend();

protected:
    void showEvent(QShowEvent* event) override;
    void hideEvent(QHideEvent* event) override;

private:
    ks::ui::PageNavigationTabCatalog m_navigationTabs;

    void initializeUi();
    void applyState(const ksword::hvm::HvmState& state);
    void updateLifecycleView();
    void requestAction(Action action);
    // createPrepareOptionsGroup：建「准备前选项」分组和其中的复选框，返回分组控件。
    // - 调用方式：initializeUi 内调用一次；传入 parent：分组的父控件。
    QWidget* createPrepareOptionsGroup(QWidget* parent);
    // requestPrepareOption：复选框被点击后把请求交给 m_prepareOptionHandler，再重画勾选与可用性。
    void requestPrepareOption(ks::ui::HvmPrepareOption option, bool checked);
    // updatePrepareOptionView：按真实设置与当前状态刷新每个复选框的文字、勾选、可用性和原因提示。
    // - 调用方式：updateLifecycleView 末尾调用；传入的四段文字是该函数已经算好的通用灰显原因。
    void updatePrepareOptionView(
        const QString& busyGate,
        const QString& driverGate,
        const QString& residentGate,
        const QString& backendGate);

    ActionHandler m_actionHandler;
    std::function<void(bool)> m_commandOperationHandler;
    PrepareOptionHandler m_prepareOptionHandler; // 准备前选项的请求出口，由 MainWindow 设置。
    QTabWidget* m_tabs = nullptr;
    HvmGuestVmPanel* m_guestVmPanel = nullptr;
    HvmWatchPanel* m_watchPanel = nullptr;
    QTimer* m_pollTimer = nullptr;

    // 只留派生位而不是整个 HvmState：把 HvmControl.h 拖进本头文件，
    // 等于把 ArkDriverClient 的包含链带进 MainWindow.h。
    bool m_driverRunning = false;      // 驱动服务在跑（availability != DriverNotRunning）。
    bool m_hardwareAvailable = false;  // 硬件门通过（Available 或 NotPrepared）。
    bool m_selfTestPassed = false;
    bool m_resourcesReady = false;     // 资源已准备，即第 2 步的窗口期已打开。
    bool m_residentActive = false;     // 至少一个逻辑处理器处于 VMX non-root。
    bool m_faulted = false;            // 存在故障或待回滚，必须先重置。
    bool m_operationRunning = false;   // 由 MainWindow 推进来的命令执行中标志。
    bool m_queryInFlight = false;      // 合并并发轮询，避免请求在驱动侧堆积。
    // 当前后端决定适用的页面和动作；查询前控制入口保持关闭。
    bool m_backendKnown = false;
    bool m_amdBackend = false;
    // 驱动回报的后端原值（KSWORD_ARK_HVM_BACKEND_*，0 为未知），准备前选项的文字随它变化。
    unsigned long m_backendValue = 0;
    bool m_nestedSupported = false;    // 当前后端支持来宾嵌套，决定「允许来宾嵌套」能否勾选。
    QString m_availabilityText;        // 不可用时的原因，直接来自门面。
    QString m_detailText;              // 快照详情，与标题栏按钮 tooltip 同源。

    QLabel* m_hintLabel = nullptr;
    QLabel* m_stepOneLabel = nullptr;
    QLabel* m_stepTwoLabel = nullptr;
    QLabel* m_stepThreeLabel = nullptr;
    QLabel* m_stateLabel = nullptr;
    QLabel* m_detailLabel = nullptr;

    QPushButton* m_prepareButton = nullptr;
    QPushButton* m_selfTestButton = nullptr;
    QPushButton* m_releaseButton = nullptr;
    QPushButton* m_evidenceButton = nullptr;
    QPushButton* m_hookWizardButton = nullptr;
    QPushButton* m_processButton = nullptr;
    QPushButton* m_viewButton = nullptr;
    QPushButton* m_domainButton = nullptr;
    QPushButton* m_msrButton = nullptr;
    QPushButton* m_crButton = nullptr;
    QPushButton* m_memoryButton = nullptr;
    QPushButton* m_eventButton = nullptr;
    QPushButton* m_residentButton = nullptr;
    QPushButton* m_soakButton = nullptr;
    QPushButton* m_resetFaultButton = nullptr;

    // PrepareOptionBox：一项准备前选项与它的复选框。
    struct PrepareOptionBox
    {
        ks::ui::HvmPrepareOption option; // 这个复选框对应的选项。
        QCheckBox* box = nullptr;        // 控制页上的复选框，由 Qt 父子关系管理生命周期。
    };
    // m_prepareOptionBoxes：按显示顺序保存全部准备前选项复选框，刷新时逐个同步。
    std::vector<PrepareOptionBox> m_prepareOptionBoxes;

    KernelHvmTab* m_hvmTab = nullptr;
};
