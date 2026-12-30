#pragma once

// ============================================================
// MiscDock.h
// 作用：
// 1) 提供“杂项”总入口页；
// 2) 通过内部 Tab 承载子功能模块；
// 3) 当前包含“引导”“声音来源”“系统变速”“虚拟定位”“驱动签名”“Shell 关联”“磁盘编辑”“应用控制”等子模块；
// 4) “扫描器”“转储分析”“插件”原为顶层 Dock，为精简 dock 栏入口数量已并入本页。
// ============================================================

#include "../Framework.h"

#include <QWidget>
#include <memory>
#include "../UI/PageNavigationTabCatalog.h"
#include "DesktopDrawing/DesktopDrawingRenderer.h"

namespace ks::window_input { struct InjectionInitialSnapshot; }

class QShowEvent;
class QLabel;
class QPushButton;
class QTabWidget;
class QVBoxLayout;
class BootEditorTab;
class MinidumpDock;
class ScannerDock;
namespace ks::ui { class AsyncOperation; }
namespace ks::misc
{
    namespace disable_dse { enum class BlockReason; }
    class DiskEditorTab;
    class ContextMenuCleanerTab;
    class ApplicationControlPage;
    class SoundSourcePage;
    class SystemTimePage;
    class VirtualLocationPage;
    class BugcheckGuardPage;
    class DisableDsePage;
    class CksPage;
    class RenderBenchmarkPage;
    class DesktopDrawingPage;
    class ClipboardGuardPage;
    class HvciBypassPage;
    class RxpfPage;
}

class MiscDock final : public QWidget
{
    Q_OBJECT

public:
    static ks::ui::PageNavigationCatalog navigationCatalog(const MiscDock* existing = nullptr,
        bool includeColdSearchBody = true);
    QWidget* activateNavigationDescriptor(const QString& id);

    // 构造函数：
    // - 作用：创建“杂项”根布局与内部 Tab。
    // - 参数 parent：Qt 父控件。
    explicit MiscDock(QWidget* parent = nullptr, bool initializeCurrentPage = true);
    ~MiscDock() override;

    // activateMinidumpTab 作用：
    // - 切换到“转储分析”子页并返回其控件；该页原为顶层 Dock，现已并入本页；
    // - 会先按需构造子页，保证返回的是真实控件而不是占位控件；
    // - 返回 nullptr 表示子页未能构造，调用方应放弃后续操作。
    // 唯一调用方是 MainWindow 的“发现新转储后自动解析”链路。
    MinidumpDock* activateMinidumpTab();

    // openFileInScanner 作用：
    // - 切换到“扫描器”子页（必要时先构造），再把文件路径交给扫描器；
    // - 扫描器只填入路径并提示点击“扫描”，不会自动开始扫描；
    // 调用方式：MainWindow::openFileInScanner 激活杂项 Dock 后调用。
    // 入参 filePath：要分析的本地文件路径。
    // 返回：true=路径已交给扫描器；false=子页未能构造、路径为空或扫描器正忙
    //       （扫描器正忙时由扫描器自己弹窗说明）。
    bool openFileInScanner(const QString& filePath);

    // 快捷键管理只在窗口 Dock 中保留一个真实页面；导航完成后更新本入口的恢复状态。
    void finishHotkeyManagementNavigation(bool opened);

    // setBugcheckDiagnosticsVisible 作用：按配置或本次安装会话状态切换蓝屏诊断页签的正文。
    // 调用方式：MainWindow 在加载配置、修改自动安装选项或手动安装完成后调用。
    // 入参 visible：true=显示并允许懒加载真实页面；false=页签仍可见，但只显示说明页
    // （一句用途说明 + “打开设置”按钮），不构造真实页面；返回：无。
    void setBugcheckDiagnosticsVisible(bool visible);

    // prepareNavigationPages：按需构造可见的嵌套页，供全局搜索/Taskbar 目录建立真实路由。
    // 只执行一次，不改变当前页签；不调用“首次激活”回调，避免目录请求启动轮询。
    // singleStep limits full search preparation to one existing page factory.
    // useColdBodies skips only factories with complete initial body values;
    // this does not mark their widgets materialized for compatibility callers.
    ks::ui::PageSearchPreparation prepareNavigationPages(bool currentPageOnly = false,
        bool singleStep = false, bool useColdBodies = false, std::function<void()> resume = {});

signals:
    void hotkeyManagementRequested();

    // bugcheckSettingsRequested：蓝屏诊断说明页的“打开设置”按钮被点击。
    // MainWindow 接收后打开设置窗口并定位到“功能”页的蓝屏诊断分组。
    void bugcheckSettingsRequested();

protected:
    void showEvent(QShowEvent* event) override;

private:
    bool m_initializeCurrentPageOnShow = false;
    int addNavigationTab(int index, QWidget* host, const QIcon& icon = {});
    QWidget* navigationHost(int index) const;
    QWidget* navigationChild(int index) const;
    ks::ui::PageNavigationTabCatalog m_navigationTabs;

    // initializeUi：
    // - 作用：初始化“杂项”页的控件树，只把页签占位控件建出来；
    // - 调用：构造函数中调用一次。
    void initializeUi(bool initializeCurrentPage);

    // ensureTabInitialized：
    // - 作用：按需构造指定页签对应的真实子页，已构造过则直接返回；
    // - 入参 tabIndex：主 Tab 的页签索引，越界或负数会被忽略；
    // - 返回：无。
    void ensureTabInitialized(int tabIndex, bool activatePage = true);
    void queueHotkeyManagementNavigation();

    // initializeXxx 系列：
    // - 作用：把对应子页构造出来并塞进自己的页签占位控件；
    // - 入参：无；
    // - 返回：无；重复调用是安全的空操作。
    void initializeBootEditorTab();
    void initializeSoundSourcePage();
    void initializeSystemTimePage();
    void initializeVirtualLocationPage();
    void initializeBugcheckGuardPage();

    // initializeBugcheckPlaceholder：
    // - 作用：构造蓝屏诊断未安装时的说明页（用途说明 + “打开设置”按钮），重复调用是空操作；
    // - 调用：ensureTabInitialized / setBugcheckDiagnosticsVisible 在需要说明页时调用；
    // - 入参/返回：无；按钮点击发出 bugcheckSettingsRequested()。
    void initializeBugcheckPlaceholder();

    // bugcheckHostLayout：
    // - 作用：取得蓝屏诊断页签占位控件的承载布局，不存在时按统一规则创建；
    // - 返回：占位控件上唯一的垂直布局；占位控件为空时返回 nullptr。
    QVBoxLayout* bugcheckHostLayout();

    // showBugcheckHostContent：
    // - 作用：让占位控件只承载 content 一个正文（说明页或真实页面），另一个移出布局并隐藏；
    // - 入参 content：要显示的正文，必须是占位控件的子控件；为空时不做任何事；
    // - 返回：无。首次挂载的控件交给 ensureTabInitialized 的首帧准备显示。
    void showBugcheckHostContent(QWidget* content);

    void initializeDisableDsePage();
    void initializeCksPage();
    void initializeContextMenuCleanerTab();
    void initializeDiskEditorTab();
    void initializeApplicationControlPage();
    void initializeClipboardGuardPage();
    void initializeRenderBenchmarkPage();
    void initializeDesktopDrawingPage();
    void initializeWindowInjectionPage();
    void initializeHvciBypassPage();
    void initializeRxpfPage();
    void initializeScannerPage();
    void initializeMinidumpPage();
    void initializePluginPage();

    // activateTabByIndex：
    // - 作用：先构造目标页签对应的子页，再把它设为当前页；
    // - 入参 tabIndex：目标页签索引，越界或负数会被忽略；
    // - 返回：无。供上面三个跨模块跳转入口复用。
    void activateTabByIndex(int tabIndex);

private:
    QVBoxLayout* m_rootLayout = nullptr;      // m_rootLayout：杂项页根布局。
    QTabWidget* m_mainTabWidget = nullptr;    // m_mainTabWidget：杂项页内部 Tab 容器。

    // ===================== 页签占位控件 =====================
    // 说明：占位控件在构造期就加入 Tab，锁定页签顺序、标题与图标；
    //       真实子页在页签首次被选中时才 new 出来塞进对应占位控件。
    QWidget* m_bootEditorHostWidget = nullptr;          // m_bootEditorHostWidget：引导页占位控件。
    QWidget* m_soundSourceHostWidget = nullptr;         // m_soundSourceHostWidget：声音来源页占位控件。
    QWidget* m_systemTimeHostWidget = nullptr;          // m_systemTimeHostWidget：系统变速页占位控件。
    QWidget* m_virtualLocationHostWidget = nullptr;     // m_virtualLocationHostWidget：虚拟定位页占位控件。
    QWidget* m_bugcheckGuardHostWidget = nullptr;       // m_bugcheckGuardHostWidget：实验性页占位控件。
    QWidget* m_disableDseHostWidget = nullptr;          // m_disableDseHostWidget：驱动签名强制页占位控件。
    QWidget* m_cksHostWidget = nullptr;                 // m_cksHostWidget：CKS 管理页占位控件。
    QWidget* m_contextMenuCleanerHostWidget = nullptr;  // m_contextMenuCleanerHostWidget：Shell 关联管理页占位控件。
    QWidget* m_diskEditorHostWidget = nullptr;          // m_diskEditorHostWidget：磁盘编辑页占位控件。
    QWidget* m_applicationControlHostWidget = nullptr;  // m_applicationControlHostWidget：应用控制页占位控件。
    QWidget* m_clipboardGuardHostWidget = nullptr;      // m_clipboardGuardHostWidget：剪贴板保护页占位控件。
    QWidget* m_renderBenchmarkHostWidget = nullptr;     // m_renderBenchmarkHostWidget：渲染基准页占位控件。
    QWidget* m_desktopDrawingHostWidget = nullptr;      // 屏幕直接绘制页占位控件。
    QWidget* m_windowInjectionHostWidget = nullptr;
    QWidget* m_hvciBypassHostWidget = nullptr;          // m_hvciBypassHostWidget：HVCI 绕过实验页占位控件。
    QWidget* m_rxpfHostWidget = nullptr;               // m_rxpfHostWidget：RXPF 模拟执行实验页占位控件。
    QWidget* m_scannerHostWidget = nullptr;             // m_scannerHostWidget：扫描器页占位控件。
    QWidget* m_minidumpHostWidget = nullptr;            // m_minidumpHostWidget：转储分析页占位控件。
    QWidget* m_pluginHostWidget = nullptr;              // m_pluginHostWidget：插件页占位控件。
    QWidget* m_themeCheckHostWidget = nullptr;          // 标准主题真实检查页的惰性宿主。
    int m_themeCheckTabIndex = -1;                      // 检查页保留原索引19。
    QWidget* m_themeCheckPage = nullptr;                // 不改变原有业务页生命周期。
    QWidget* m_hotkeyManagerHostWidget = nullptr;       // 快捷键管理仅导航到窗口 Dock 的唯一页面。
    QLabel* m_hotkeyManagerStatusLabel = nullptr;
    QPushButton* m_hotkeyManagerOpenButton = nullptr;
    int m_hotkeyManagerTabIndex = -1;                   // 追加在既有20个页签后，保持旧索引。
    int m_lastNonHotkeyTabIndex = 0;
    bool m_hotkeyNavigationPending = false;

    // ===================== 页签索引 =====================
    int m_bootEditorTabIndex = -1;          // m_bootEditorTabIndex：引导页页签索引。
    int m_soundSourceTabIndex = -1;         // m_soundSourceTabIndex：声音来源页页签索引。
    int m_systemTimeTabIndex = -1;          // m_systemTimeTabIndex：系统变速页页签索引。
    int m_virtualLocationTabIndex = -1;     // m_virtualLocationTabIndex：虚拟定位页页签索引。
    int m_bugcheckGuardTabIndex = -1;       // m_bugcheckGuardTabIndex：实验性页页签索引。
    int m_disableDseTabIndex = -1;          // m_disableDseTabIndex：驱动签名强制页页签索引。
    int m_cksTabIndex = -1;                 // m_cksTabIndex：CKS 管理页页签索引。
    int m_contextMenuCleanerTabIndex = -1;  // m_contextMenuCleanerTabIndex：Shell 关联管理页页签索引。
    int m_diskEditorTabIndex = -1;          // m_diskEditorTabIndex：磁盘编辑页页签索引。
    int m_applicationControlTabIndex = -1;  // m_applicationControlTabIndex：应用控制页页签索引。
    int m_clipboardGuardTabIndex = -1;      // m_clipboardGuardTabIndex：剪贴板保护页页签索引。
    int m_renderBenchmarkTabIndex = -1;     // m_renderBenchmarkTabIndex：渲染基准页页签索引。
    int m_desktopDrawingTabIndex = -1;      // 屏幕直接绘制页页签索引。
    int m_windowInjectionTabIndex = -1;
    int m_hvciBypassTabIndex = -1;          // m_hvciBypassTabIndex：HVCI 绕过实验页页签索引。
    int m_rxpfTabIndex = -1;               // m_rxpfTabIndex：RXPF 模拟执行实验页页签索引。
    int m_scannerTabIndex = -1;             // m_scannerTabIndex：扫描器页页签索引。
    int m_minidumpTabIndex = -1;            // m_minidumpTabIndex：转储分析页页签索引。
    int m_pluginTabIndex = -1;              // m_pluginTabIndex：插件页页签索引。

    // ===================== 子页组件（延迟赋值，未初始化时为 nullptr） =====================
    BootEditorTab* m_bootEditorTab = nullptr; // m_bootEditorTab：引导编辑器页组件。
    ks::misc::DiskEditorTab* m_diskEditorTab = nullptr; // m_diskEditorTab：磁盘编辑器页组件。
    ks::misc::ContextMenuCleanerTab* m_contextMenuCleanerTab = nullptr; // m_contextMenuCleanerTab：右键菜单清理页组件。
    ks::misc::ApplicationControlPage* m_applicationControlPage = nullptr; // m_applicationControlPage：应用控制页组件。
    ks::misc::ClipboardGuardPage* m_clipboardGuardPage = nullptr; // m_clipboardGuardPage：剪贴板保护页组件。
    ks::misc::SoundSourcePage* m_soundSourcePage = nullptr; // m_soundSourcePage：全局输出声音来源检测页。
    ks::misc::SystemTimePage* m_systemTimePage = nullptr; // m_systemTimePage：系统全局变速控制页。
    ks::misc::VirtualLocationPage* m_virtualLocationPage = nullptr; // m_virtualLocationPage：系统默认位置伪装页。
    ks::misc::BugcheckGuardPage* m_bugcheckGuardPage = nullptr; // m_bugcheckGuardPage：实验性持续拦截与蓝屏缓冲控制页。
    QWidget* m_bugcheckPlaceholderWidget = nullptr; // m_bugcheckPlaceholderWidget：蓝屏诊断未安装时代替真实页面显示的说明页。
    bool m_bugcheckDiagnosticsVisible = false; // m_bugcheckDiagnosticsVisible：蓝屏诊断入口是否由配置或本次安装授权显示。
    ks::misc::DisableDsePage* m_disableDsePage = nullptr; // m_disableDsePage：驱动签名强制（DSE）开关页。
    ks::misc::CksPage* m_cksPage = nullptr; // m_cksPage：自定义内核签名者管理页。
    ks::misc::RenderBenchmarkPage* m_renderBenchmarkPage = nullptr; // m_renderBenchmarkPage：窗口渲染与 DWM 合成基准页。
    ks::misc::DesktopDrawingPage* m_desktopDrawingPage = nullptr; // 无绘制窗口的桌面图案控制页。
    QWidget* m_windowInjectionPage = nullptr;
    ks::misc::HvciBypassPage* m_hvciBypassPage = nullptr; // m_hvciBypassPage：HVCI 绕过实验页。
    ks::misc::RxpfPage* m_rxpfPage = nullptr;           // m_rxpfPage：RXPF 模拟执行实验页。
    ScannerDock* m_scannerPage = nullptr;   // m_scannerPage：PE/ELF/Mach-O 扫描与安全编辑页。
    MinidumpDock* m_minidumpPage = nullptr; // m_minidumpPage：崩溃转储分析页。
    QWidget* m_pluginPage = nullptr;        // m_pluginPage：进程隔离 Tab 插件宿主容器。
    int m_navigationPrepareCursor = 0;
    bool m_navigationPagePreparing = false;
    bool m_navigationPagesPrepared = false; // m_navigationPagesPrepared：导航索引已完成一次嵌套页准备。
    bool m_navigationSkippedColdBodies = false;
    ks::ui::AsyncOperation* m_disableDseSearchOperation = nullptr;
    std::optional<ks::misc::disable_dse::BlockReason> m_disableDseSearchReason;
    std::function<void()> m_disableDseSearchReady;
    bool m_disableDseSearchFailed = false;
    ks::ui::AsyncOperation* m_windowInjectionSearchOperation = nullptr;
    std::shared_ptr<const ks::window_input::InjectionInitialSnapshot> m_windowInjectionSearchSnapshot;
    std::function<void()> m_windowInjectionSearchReady;
    bool m_windowInjectionSearchFailed = false;
    ks::ui::AsyncOperation* m_desktopDrawingSearchOperation = nullptr;
    std::optional<std::vector<ks::misc::desktop_drawing::Display>> m_desktopDrawingSearchDisplays;
    std::function<void()> m_desktopDrawingSearchReady;
    bool m_desktopDrawingSearchFailed = false;
};
