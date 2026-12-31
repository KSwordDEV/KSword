#include "ApiMonitorLightPage.h"
#include "ApiMonitorLightPageState.h"
#include "../../Ui/Controls.h"
#include "../../Ui/Theme.h"
#include "../../Ui/WorkspaceHost.h"

#include <windowsx.h>

namespace Ksword::Features::Monitor {
namespace {
constexpr wchar_t kClass[] = L"KswordLight.ApiMonitor"; // 独立采集页真实窗口类。

// 页消息只收集草稿和消费值快照；注入、管道、清退和文件处理均由既有后台入口负责。
LRESULT CALLBACK Proc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp) {
    auto* page = reinterpret_cast<api_light::Page*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
        auto next = std::make_unique<api_light::Page>(); // 状态生命周期绑定原生窗口。
        next->hwnd = hwnd;
        page = next.release();
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(page));
    }
    if (!page) return ::DefWindowProcW(hwnd, message, wp, lp);
    switch (message) {
    case WM_CREATE:
        if (!api_light::CreateControls(*page)) return -1;
        page->files = std::make_unique<Ui::AsyncSnapshotTask<api_light::FileResult>>(hwnd, api_light::kCompleted);
        if (!::SetTimer(hwnd, api_light::kDisplayTimer, 250, nullptr)) return -1;
        api_light::Layout(*page);
        api_light::Refresh(*page);
        return 0;
    case api_light::kCompleted:
        if (page->files) page->files->consume(hwnd, wp, lp);
        return 0;
    case WM_SIZE:
        if (page->status) api_light::Layout(*page);
        return 0;
    case WM_TIMER:
        if (wp == api_light::kDisplayTimer && ::IsWindowVisible(hwnd)) api_light::Refresh(*page);
        return 0;
    case WM_COMMAND:
        if (page->files) api_light::Command(*page, LOWORD(wp), HIWORD(wp));
        return 0;
    case WM_NOTIFY: {
        const auto* notice = reinterpret_cast<const NMHDR*>(lp); // 原生虚拟表和结果Tab通知。
        LRESULT result = 0;
        if (!notice) break;
        if (page->list.handleNotify(*notice, result)) return result;
        if (notice->hwndFrom == page->list.hwnd() && notice->code == LVN_COLUMNCLICK) {
            const auto* column = reinterpret_cast<const NMLISTVIEW*>(lp); // 按真实列索引排序，不改原包目录。
            page->list.applySort(Ui::NextSortSpec(page->list.sortSpec(), column->iSubItem));
            return 0;
        }
        if (notice->hwndFrom == page->view && notice->code == TCN_SELCHANGE) {
            page->coverage = TabCtrl_GetCurSel(page->view) == 1;
            page->preset = 0;
            api_light::SetColumns(*page);
            page->shown.reset(); // 切换互补结果视角，不创建第二采集会话。
            api_light::Refresh(*page);
        } else if (notice->hwndFrom == page->list.hwnd() && notice->code == LVN_ITEMCHANGED)
            api_light::SelectDetail(*page);
        return 0;
    }
    case WM_CONTEXTMENU:
        if (reinterpret_cast<HWND>(wp) == page->list.hwnd() || reinterpret_cast<HWND>(wp) == ListView_GetHeader(page->list.hwnd())) {
            POINT point{GET_X_LPARAM(lp), GET_Y_LPARAM(lp)}; // 屏幕坐标，键盘调用取选中行。
            if (point.x == -1 && point.y == -1) {
                const int selected = ListView_GetNextItem(page->list.hwnd(), -1, LVNI_SELECTED);
                RECT row{};
                if (selected < 0 || !ListView_GetItemRect(page->list.hwnd(), selected, &row, LVIR_BOUNDS)) return 0;
                point = {row.left + 8, row.top + 8};
                ::ClientToScreen(page->list.hwnd(), &point);
            }
            api_light::ContextMenu(*page, point);
            return 0;
        }
        break;
    case Ui::kBeginNativeRetirementMessage:
        page->retiring = true;
        page->session.Stop();
        return 0;
    case Ui::kPollNativeRetirementMessage:
        return page->session.Busy() || (page->files && page->files->running()) ? 1 : 0;
    case Ui::kCancelNativeRetirementMessage:
        page->retiring = false;
        return 0;
    case WM_DRAWITEM:
        if (const auto* item = reinterpret_cast<const DRAWITEMSTRUCT*>(lp)) Ui::DrawThemedButton(*item);
        return TRUE;
    case WM_ERASEBKGND: {
        RECT area{}; // 页根保持显式不透明主题底色。
        ::GetClientRect(hwnd, &area);
        ::FillRect(reinterpret_cast<HDC>(wp), &area, Ui::AppTheme().windowBrush());
        return 1;
    }
    case WM_CTLCOLORSTATIC:
        if (const auto painted = Ui::PaintLabelBackground(reinterpret_cast<HDC>(wp), reinterpret_cast<HWND>(lp),
            Ui::AppTheme().windowBrush(), Ui::AppTheme().textColor)) return painted;
        break;
    case WM_NCDESTROY:
        ::KillTimer(hwnd, api_light::kDisplayTimer);
        page->session.Stop();
        page->files.reset();
        if (page->tooltip) ::DestroyWindow(page->tooltip);
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        delete page;
        return 0;
    }
    return ::DefWindowProcW(hwnd, message, wp, lp);
}

// 惰性工厂只创建本页控件；用户点击开始之前不装载Agent、不更改目标。
HWND CreateCapturePage(HWND parent, const RECT& bounds) {
    WNDCLASSW type{}; // 注册可复用原生采集页面类。
    type.lpfnWndProc = Proc;
    type.hInstance = ::GetModuleHandleW(nullptr);
    type.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    type.hbrBackground = Ui::AppTheme().windowBrush();
    type.lpszClassName = kClass;
    if (!::RegisterClassW(&type) && ::GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return nullptr;
    return ::CreateWindowExW(WS_EX_CONTROLPARENT, kClass, L"API Monitor", WS_CHILD | WS_CLIPCHILDREN,
        bounds.left, bounds.top, bounds.right - bounds.left, bounds.bottom - bounds.top,
        parent, nullptr, type.hInstance, nullptr);
}
}

HWND CreateApiMonitorLightPage(HWND parent, const RECT& bounds) {
    std::vector<Ui::WorkspaceTabDescriptor> tabs; // 导航：监控→API Monitor→采集/筛选。
    tabs.push_back({1, L"采集", L"原API Monitor采集器、事件和实际覆盖。", CreateCapturePage});
    tabs.push_back({2, L"API 筛选", L"原前置拒收和后置隐藏配置。", CreateApiMonitorLightFilterPage});
    Ui::WorkspaceOptions options; // 共享惰性工作区保留会话、参数和结果。
    options.tabControlId = 59400;
    options.initialTabId = 1;
    return Ui::CreateWorkspaceHost(parent, bounds, std::move(tabs), std::move(options));
}

} // namespace Ksword::Features::Monitor
