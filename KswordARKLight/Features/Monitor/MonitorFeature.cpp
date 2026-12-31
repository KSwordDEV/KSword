#include "MonitorFeature.h"

#include "EtwMonitorView.h"
#include "ApiMonitorLightPage.h"
#include "CallbackMonitorView.h"
#include "../BehaviorAnalysis/ExecutionGroupPage.h"
#include "../../Ui/WorkspaceHost.h"

#include <vector>
#include <cwchar>

namespace Ksword::Features::Monitor {
namespace {
HWND sharedMonitorWorkspace = nullptr; // 当前正式监控导航，供AA复用原ETW模型。
constexpr int kBehaviorAnalysisTabId = 3;
constexpr int kApiMonitorTabId = 4;
constexpr wchar_t kWorkspaceHostClass[] = L"KswordARKLight.WorkspaceHost";
}

HWND CreateMonitorFeaturePage(HWND parent, const RECT& bounds) {
    std::vector<Ksword::Ui::WorkspaceTabDescriptor> tabs;
    tabs.push_back({ 4, L"API Monitor", L"API事件、实际覆盖及原格式筛选配置。",
        [](HWND host, const RECT& pageBounds) { return CreateApiMonitorLightPage(host, pageBounds); } });
    tabs.push_back({ 1, L"ETW 事件", L"用户态 ETW 事件监控。",
        [](HWND host, const RECT& pageBounds) { return CreateEtwMonitorPage(host, pageBounds); } });
    tabs.push_back({ 2, L"内核回调监控", L"R0 回调事件、状态和独立读取游标。",
        [](HWND host, const RECT& pageBounds) { return CreateCallbackMonitorPage(host, pageBounds); } });
    // 行为分析工作台：项目、监控与事件、网络流量、断点、进程集合、执行组、行为规则七个页签。
    tabs.push_back({ 3, L"行为分析", L"监控进程行为、设置断点并保存采样，在同一项目里查看和对比。",
        [](HWND host, const RECT& pageBounds) {
            return Ksword::Features::BehaviorAnalysis::CreateBehaviorAnalysisExecutionWorkspace(host, pageBounds);
        } });
    Ksword::Ui::WorkspaceOptions options{};
    options.tabControlId = 68100;
    options.initialTabId = 1;
    sharedMonitorWorkspace = Ksword::Ui::CreateWorkspaceHost(parent, bounds, std::move(tabs), std::move(options));
    return sharedMonitorWorkspace;
}

bool ActivateApiMonitorFromBehaviorAnalysis(HWND behaviorAnalysisPage) {
    if (!::IsWindow(behaviorAnalysisPage)) return false;
    for (HWND ancestor = ::GetParent(behaviorAnalysisPage); ancestor; ancestor = ::GetParent(ancestor)) {
        wchar_t className[64]{};
        if (!::GetClassNameW(ancestor, className, static_cast<int>(sizeof(className) / sizeof(className[0]))) ||
            std::wcscmp(className, kWorkspaceHostClass) != 0) continue;
        const HWND behaviorWorkspacePage = Ui::WorkspaceHostPage(ancestor, kBehaviorAnalysisTabId, false);
        if (!behaviorWorkspacePage || (behaviorWorkspacePage != behaviorAnalysisPage &&
            !::IsChild(behaviorWorkspacePage, behaviorAnalysisPage))) continue;
        // 只激活包含此调用者的Monitor工作区，不创建第二个API页面或采集会话。
        return Ui::ActivateWorkspaceHostTab(ancestor, kApiMonitorTabId, true);
    }
    return false;
}

bool RequestMonitorFeatureProcess(HWND page, const DWORD processId) {
    if (!Ksword::Ui::ActivateWorkspaceHostTab(page, 1)) { return false; }
    return RequestEtwMonitorProcessFilter(Ksword::Ui::WorkspaceHostPage(page, 1, true), processId);
}

bool RequestSharedMonitorEtwFilter() {
    if (!::IsWindow(sharedMonitorWorkspace)) return false;
    const auto page = Ui::WorkspaceHostPage(sharedMonitorWorkspace, 1, true); // 复用原ETW页及其过滤模型。
    return page && RequestEtwMonitorFilterDialog(page);
}

std::optional<EtwAppliedFilterSnapshot> SharedMonitorEtwFilters() {
    if (!::IsWindow(sharedMonitorWorkspace)) {
        return std::nullopt;
    }
    const HWND page = Ui::WorkspaceHostPage(sharedMonitorWorkspace, 1, true); // 原页面唯一模型。
    return ReadEtwMonitorFilters(page);
}

HWND CreateSharedMonitorEtwFilterPage(HWND parent, const RECT& bounds) {
    if (!::IsWindow(sharedMonitorWorkspace)) {
        return nullptr;
    }
    const HWND page = Ui::WorkspaceHostPage(sharedMonitorWorkspace, 1, true); // 不激活监控导航。
    return CreateEtwMonitorFilterPage(page, parent, bounds);
}

std::uint64_t SharedMonitorEtwFilterRevision() {
    if (!::IsWindow(sharedMonitorWorkspace)) {
        return 0;
    }
    const HWND page = Ui::WorkspaceHostPage(sharedMonitorWorkspace, 1, false); // 轮询不物化隐藏页面。
    return ReadEtwMonitorFilterRevision(page);
}

bool ExcludeSharedMonitorEtwEvent(const std::wstring& providerGuid, int eventId) {
    if (!::IsWindow(sharedMonitorWorkspace)) {
        return false;
    }
    const HWND page = Ui::WorkspaceHostPage(sharedMonitorWorkspace, 1, true); // 原右键动作的真实owner。
    return RequestEtwMonitorEventExclusion(page, providerGuid, eventId);
}

} // namespace Ksword::Features::Monitor
