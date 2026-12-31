#include "BehaviorAnalysisNavigation.h"

#include "BehaviorAnalysisPage.h"
#include "DataWatchPage.h"
#include "ExecutionGroupPage.h"
#include "LightNativeControlToolbar.h"
#include "NetworkTrafficPage.h"
#include "ProcessGroupPage.h"
#include "ProjectBreakpointPane.h"
#include "../../Ui/WorkspaceHost.h"

#include <cwchar>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace Ksword::Features::BehaviorAnalysis {
namespace {

// 共享工作区控件的窗口类名（与 Ui/WorkspaceHost.cpp 一致），用于在父链上识别工作区。
constexpr wchar_t kWorkspaceHostClass[] = L"KswordARKLight.WorkspaceHost";

// IsBehaviorAnalysisWorkspace 判断某窗口是否为行为分析顶层工作区。
// 入参 window：候选窗口；返回 true 表示类名是共享工作区且直接子窗口里有本工作区的页签控件。
bool IsBehaviorAnalysisWorkspace(HWND window) {
    // className 用途：读取候选窗口类名，长度足够容纳共享工作区类名。
    wchar_t className[64]{};
    if (!::GetClassNameW(window, className, static_cast<int>(sizeof(className) / sizeof(className[0])))) {
        return false;
    }
    if (std::wcscmp(className, kWorkspaceHostClass) != 0) {
        return false;
    }
    // 页签控件是工作区的直接子窗口；嵌在其它工作区里的页面不会命中这个 ID。
    return ::GetDlgItem(window, kBehaviorAnalysisTabControlId) != nullptr;
}

// ShowAnalysisPage 把“监控与事件”页（项目页预先创建的同一个业务页）放进页签区域并显示。
// 入参 workspace：共享引用；pageHost/pageArea：工作区传入的页签宿主与区域。返回页面句柄，失败返回 nullptr。
HWND ShowAnalysisPage(const std::shared_ptr<BehaviorAnalysisWorkspace>& workspace, HWND pageHost, const RECT& pageArea) {
    if (!::IsWindow(workspace->analysis)) {
        // 项目页没有先创建它（例如项目页创建失败），在这里创建唯一一份。
        workspace->analysis = CreateBehaviorAnalysisPage(pageHost, pageArea, workspace);
        return workspace->analysis;
    }
    if (::GetParent(workspace->analysis) != pageHost) {
        // 只在父窗口不同的时候改父窗口；摊平后两页共用同一页签宿主，通常不会走到这里。
        ::SetLastError(ERROR_SUCCESS);
        if (!::SetParent(workspace->analysis, pageHost) && ::GetLastError() != ERROR_SUCCESS) {
            return nullptr;
        }
    }
    ::MoveWindow(workspace->analysis, pageArea.left, pageArea.top,
        pageArea.right - pageArea.left, pageArea.bottom - pageArea.top, TRUE);
    ::ShowWindow(workspace->analysis, SW_SHOW);
    return workspace->analysis;
}

} // namespace

HWND FindBehaviorAnalysisWorkspace(HWND source) {
    // 从 source 自身开始向上找，source 就是工作区时也能命中。
    for (HWND window = source; window; window = ::GetParent(window)) {
        if (IsBehaviorAnalysisWorkspace(window)) {
            return window;
        }
    }
    return nullptr;
}

bool ActivateBehaviorAnalysisTab(HWND source, int tabId) {
    // workspace 用途：本次切换的目标工作区；找不到说明调用方不在行为分析里。
    const HWND workspace = FindBehaviorAnalysisWorkspace(source);
    return workspace && Ui::ActivateWorkspaceHostTab(workspace, tabId, true);
}

HWND BehaviorAnalysisTabPage(HWND source, int tabId, bool materialize) {
    // workspace 用途：页签所在的工作区。
    const HWND workspace = FindBehaviorAnalysisWorkspace(source);
    return workspace ? Ui::WorkspaceHostPage(workspace, tabId, materialize) : nullptr;
}

HWND CreateBehaviorAnalysisFlatWorkspace(HWND parent, const RECT& bounds, const std::shared_ptr<LightNativeControlPort>& port) {
    // workspace 用途：七个页面共用的纯界面引用（项目目录、监控页、断点页、控制条端口），不持有后台会话。
    const auto workspace = std::make_shared<BehaviorAnalysisWorkspace>();
    workspace->controlPort = port;
    // options 用途：页签控件 ID 固定为 kBehaviorAnalysisTabControlId，默认打开“项目”。
    Ui::WorkspaceOptions options{};
    options.tabControlId = kBehaviorAnalysisTabControlId;
    options.initialTabId = kBehaviorAnalysisTabProject;

    // tabs 用途：顶层页签描述；数组顺序就是显示顺序，ID 含义见头文件。
    std::vector<Ui::WorkspaceTabDescriptor> tabs;
    tabs.push_back({kBehaviorAnalysisTabProject, L"项目", L"新建或打开项目，选择要查看的采样。",
        [workspace](HWND host, const RECT& area) {
            workspace->host = ::GetParent(host);
            // 监控与事件页只创建一次并先隐藏；项目页的动作交给它的读取槽与监控会话。
            if (!::IsWindow(workspace->analysis)) {
                workspace->analysis = CreateBehaviorAnalysisPage(host, area, workspace);
            }
            if (!workspace->analysis) {
                return static_cast<HWND>(nullptr);
            }
            ::ShowWindow(workspace->analysis, SW_HIDE);
            workspace->project = CreateBehaviorAnalysisProjectPage(host, area, workspace);
            return workspace->project;
        }});
    tabs.push_back({kBehaviorAnalysisTabMonitor, L"监控与事件", L"监控进程行为，查看事件、关系图和时间线。",
        [workspace](HWND host, const RECT& area) {
            workspace->host = ::GetParent(host);
            return ShowAnalysisPage(workspace, host, area);
        }});
    tabs.push_back({kBehaviorAnalysisTabNetwork, L"网络流量", L"抓取网络流量，或查看采样里已保存的流量。",
        [workspace](HWND host, const RECT& area) {
            workspace->host = ::GetParent(host);
            // 传入工作区：网络流量页统一使用当前项目，采样从当前项目的采样列表中选择。
            return CreateNetworkTrafficPage(host, area, workspace);
        }});
    tabs.push_back({kBehaviorAnalysisTabBreakpoints, L"断点", L"在函数、地址或程序入口设置断点，停下后查看并继续。",
        [workspace, port](HWND host, const RECT& area) {
            workspace->host = ::GetParent(host);
            workspace->breakpoints = CreateProjectBreakpointPane(host, area,
                [port, workspace](HWND owner, const RECT& content) {
                    return CreateDataWatchPage(owner, content, port, workspace);
                });
            if (workspace->breakpoints && workspace->catalog) {
                SetProjectBreakpointCatalog(workspace->breakpoints, *workspace->catalog);
            }
            return workspace->breakpoints;
        }});
    tabs.push_back({kBehaviorAnalysisTabProcessGroup, L"进程集合", L"把多个进程编成一组，统一暂停、继续和读取内存。",
        [workspace, port](HWND host, const RECT& area) {
            workspace->host = ::GetParent(host);
            return CreateProcessGroupPage(host, area, port);
        }});
    tabs.push_back({kBehaviorAnalysisTabExecutionGroup, L"执行组", L"给多个进程分别设置执行断点，统一控制和保存记录。",
        [workspace](HWND host, const RECT& area) {
            workspace->host = ::GetParent(host);
            // 传入工作区：执行组的保存位置用当前项目，断点定义从当前项目已保存的定义中选择。
            return CreateExecutionGroupPage(host, area, workspace);
        }});
    tabs.push_back({kBehaviorAnalysisTabRules, L"行为规则", L"查看规则库中的规则、说明和来源。",
        [workspace](HWND host, const RECT& area) {
            workspace->host = ::GetParent(host);
            return CreateBehaviorAnalysisRulesPage(host, area);
        }});
    return Ui::CreateWorkspaceHost(parent, bounds, std::move(tabs), std::move(options));
}

HWND CreateBehaviorAnalysisWorkspace(HWND parent, const RECT& bounds) {
    // port 用途：同一工作区的控制条端口；浮动控制条与断点页、进程集合页、监控页共用。
    const auto port = std::make_shared<LightNativeControlPort>();
    // 浮动控制条总览包住七页内容；控制条只在用户点“显示控制条”后出现。
    return CreateLightNativeControlOverview(parent, bounds, port,
        [port](HWND owner, const RECT& content) { return CreateBehaviorAnalysisFlatWorkspace(owner, content, port); });
}

HWND CreateBehaviorAnalysisControlWorkspace(HWND parent, const RECT& bounds) {
    return CreateBehaviorAnalysisWorkspace(parent, bounds);
}

} // namespace Ksword::Features::BehaviorAnalysis
