#include "MonitorFilterWindow.h"
#include "MonitorFeature.h"
#include "ApiMonitorLightPage.h"
#include "../Network/TrafficFilterSettingsShared.h"
#include "../../Ui/Controls.h"
#include "../../Ui/Dpi.h"
#include "../../Ui/Theme.h"
#include "../../Ui/WorkspaceHost.h"
#include "../../Ui/AsyncTask.h"

#include <commctrl.h>
#include <algorithm>

namespace Ksword::Features::Monitor {
namespace {
constexpr wchar_t kClass[] = L"KswordLight.MonitorFilterWindow"; // 独立工作区外壳，不拥有采集。
constexpr wchar_t kOwnerProperty[] = L"KswordLight.MonitorFilterOwner"; // 防止同一工作台重复创建窗口。
constexpr wchar_t kFilterSemantics[] = L"前置影响新事件保留；后置只隐藏显示，不删除已有事件。";

struct WindowState {
    HWND owner = nullptr; // 原工作台，关闭时解除属性关联。
    HWND workspace = nullptr; // 三页导航的唯一共享宿主。
    HWND explanation = nullptr; // 始终可见的筛选/采集语义说明。
};

int ExplanationHeight(HWND explanation, int width) {
    int height = Ui::Scale(40); // 无法测量时保留两行说明空间。
    if (explanation) {
        if (const HDC dc = ::GetDC(explanation)) {
            const auto previous = ::SelectObject(dc, Ui::SystemUIFont());
            RECT measured{0, 0, width, 0};
            ::DrawTextW(dc, kFilterSemantics, -1, &measured, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
            if (previous) ::SelectObject(dc, previous);
            ::ReleaseDC(explanation, dc);
            height = (std::max)(Ui::Scale(20), static_cast<int>(measured.bottom) + Ui::Scale(2));
        }
    }
    return height;
}

void Layout(WindowState& state, HWND hwnd) {
    RECT client{};
    ::GetClientRect(hwnd, &client);
    const int edge = Ui::Scale(6);
    const int gap = Ui::Scale(4);
    const int width = (std::max)(1L, client.right - edge * 2);
    const int noteHeight = ExplanationHeight(state.explanation, width);
    if (state.explanation) {
        ::MoveWindow(state.explanation, edge, edge, width, noteHeight, TRUE);
    }
    if (state.workspace) {
        const int top = edge + noteHeight + gap;
        ::MoveWindow(state.workspace, 0, top, (std::max)(1L, client.right),
            (std::max)(1, static_cast<int>(client.bottom) - top), TRUE);
    }
}

// 独立窗关闭仅隐藏，保留API规则草稿与流量参数；随真正owner销毁而释放。
LRESULT CALLBACK Proc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp) {
    auto* state = reinterpret_cast<WindowState*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
        auto next = std::make_unique<WindowState>(); // 生命周期绑定当前独立窗口。
        next->owner = reinterpret_cast<HWND>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        state = next.release();
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(state));
    }
    if (!state) return ::DefWindowProcW(hwnd, message, wp, lp);
    switch (message) {
    case WM_CREATE: {
        state->explanation = ::CreateWindowExW(0, L"STATIC", kFilterSemantics,
            WS_CHILD | WS_VISIBLE | SS_LEFT | SS_NOPREFIX, 0, 0, 1, 1, hwnd, nullptr,
            ::GetModuleHandleW(nullptr), nullptr);
        if (!state->explanation) return -1;
        ::SendMessageW(state->explanation, WM_SETFONT, reinterpret_cast<WPARAM>(Ui::SystemUIFont()), TRUE);
        std::vector<Ui::WorkspaceTabDescriptor> tabs;
        tabs.push_back({1, L"API Monitor", L"原API前置拒收和后置隐藏。", CreateApiMonitorLightFilterPage});
        tabs.push_back({2, L"ETW", L"原ETW筛选器。", CreateSharedMonitorEtwFilterPage});
        tabs.push_back({3, L"流量", L"原流量分组规则及原格式导入导出。", [](HWND host, const RECT& area) {
            return Network::CreateTrafficFilterPage(host, area, Network::SharedTrafficFilterSettings());
        }});
        Ui::WorkspaceOptions options;
        options.tabControlId = 59502;
        options.initialTabId = 1;
        RECT bounds{};
        ::GetClientRect(hwnd, &bounds);
        const int edge = Ui::Scale(6);
        const int top = edge + ExplanationHeight(state->explanation,
            (std::max)(1L, bounds.right - edge * 2)) + Ui::Scale(4);
        bounds.top = top;
        state->workspace = Ui::CreateWorkspaceHost(hwnd, bounds, std::move(tabs), std::move(options));
        Layout(*state, hwnd);
        return state->workspace ? 0 : -1;
    }
    case WM_SIZE:
        Layout(*state, hwnd);
        return 0;
    case WM_CLOSE:
        ::ShowWindow(hwnd, SW_HIDE);
        ::PostMessageW(state->owner, kMonitorFiltersChangedMessage, 0, 0);
        return 0;
    case WM_ACTIVATE:
        if (LOWORD(wp) == WA_INACTIVE) ::PostMessageW(state->owner, kMonitorFiltersChangedMessage, 0, 0);
        break;
    case kMonitorFiltersChangedMessage:
        ::PostMessageW(state->owner, message, 0, 0); // 原配置子页已完成异步保存。
        return 0;
    case WM_CTLCOLORSTATIC:
        if (reinterpret_cast<HWND>(lp) == state->explanation) {
            return Ui::PaintLabelBackground(reinterpret_cast<HDC>(wp), state->explanation,
                Ui::AppTheme().windowBrush(), Ui::AppTheme().textColor);
        }
        break;
    case WM_NCDESTROY:
        if (::GetPropW(state->owner, kOwnerProperty) == hwnd) ::RemovePropW(state->owner, kOwnerProperty);
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        delete state;
        return 0;
    }
    return ::DefWindowProcW(hwnd, message, wp, lp);
}
}

void ShowMonitorFilterWindow(HWND owner) {
    if (!owner) return;
    if (const auto existing = reinterpret_cast<HWND>(::GetPropW(owner, kOwnerProperty)); ::IsWindow(existing)) {
        ::ShowWindow(existing, SW_SHOW);
        ::SetForegroundWindow(existing);
        return;
    }
    WNDCLASSW type{}; // 只注册独立工具窗，不改变主工作台导航。
    type.lpfnWndProc = Proc;
    type.hInstance = ::GetModuleHandleW(nullptr);
    type.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    type.hbrBackground = Ui::AppTheme().windowBrush();
    type.lpszClassName = kClass;
    if (!::RegisterClassW(&type) && ::GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return;
    MONITORINFO monitor{sizeof(monitor)}; // 按owner所在显示器工作区限制初始尺寸。
    ::GetMonitorInfoW(::MonitorFromWindow(owner, MONITOR_DEFAULTTONEAREST), &monitor);
    const int width = (std::min)(Ui::Scale(1000), static_cast<int>(monitor.rcWork.right - monitor.rcWork.left));
    const int height = (std::min)(Ui::Scale(720), static_cast<int>(monitor.rcWork.bottom - monitor.rcWork.top));
    const auto window = ::CreateWindowExW(WS_EX_CONTROLPARENT, kClass, L"筛选器", WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
        monitor.rcWork.left + (monitor.rcWork.right - monitor.rcWork.left - width) / 2,
        monitor.rcWork.top + (monitor.rcWork.bottom - monitor.rcWork.top - height) / 2,
        width, height, ::GetAncestor(owner, GA_ROOT), nullptr, type.hInstance, owner);
    if (!window) return;
    ::SetPropW(owner, kOwnerProperty, window);
    ::ShowWindow(window, SW_SHOW);
}

LRESULT NotifyMonitorFilterWindow(HWND owner, UINT message) {
    const auto window = reinterpret_cast<HWND>(::GetPropW(owner, kOwnerProperty)); // 只转交本页实际创建的工具窗。
    if (!::IsWindow(window)) return 0;
    struct Notification {
        UINT message = 0; // 原退出或取消消息。
        bool busy = false; // 任一配置子页仍在处理文件事务。
    } notification{message};
    ::EnumChildWindows(window, [](HWND child, LPARAM parameter) -> BOOL {
        auto& current = *reinterpret_cast<Notification*>(parameter);
        if (::SendMessageW(child, current.message, 0, 0)) current.busy = true;
        return TRUE;
    }, reinterpret_cast<LPARAM>(&notification));
    return notification.busy ? 1 : 0;
}

void DestroyMonitorFilterWindow(HWND owner) {
    const auto window = reinterpret_cast<HWND>(::GetPropW(owner, kOwnerProperty)); // 不影响独立采集页和共享规则。
    if (::IsWindow(window)) ::DestroyWindow(window);
}

} // namespace Ksword::Features::Monitor
