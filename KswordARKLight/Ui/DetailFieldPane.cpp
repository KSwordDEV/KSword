#include "DetailFieldPane.h"

#include "Dpi.h"
#include "FilterBar.h"
#include "Theme.h"

#include <commctrl.h>

#include <algorithm>
#include <iterator>
#include <memory>

// 详情字段视图的实现：容器只负责摆放“筛选框 + 字段列表”、把筛选文字交给字段列表，
// 以及 Ctrl+F / Esc 两个快捷键；字段的显示、右键复制与全部文本由 FieldListView 提供。

namespace Ksword::Ui {
namespace {

// kPaneClass 是详情字段视图容器的窗口类名。
constexpr wchar_t kPaneClass[] = L"KswordARKLight.DetailFieldPane";
// kFilterId 是内部筛选框的控件编号（防抖后以 EN_CHANGE 通知容器）。
constexpr int kFilterId = 1;
// kFieldsId 是内部字段列表的控件编号。
constexpr int kFieldsId = 2;
// kKeysSubclassId 是内部输入框与列表上快捷键子类的编号。
constexpr UINT_PTR kKeysSubclassId = 0x4446;
// kCtrlFChar 是按下 Ctrl+F 时输入框收到的 WM_CHAR 字符码；吞掉它避免提示音。
constexpr WPARAM kCtrlFChar = 6;

// PaneCreateParams 是传给 WM_NCCREATE 的创建参数。
struct PaneCreateParams {
    std::wstring cue; // 搜索框提示文字。
};

// PaneState 是容器实例状态：WM_NCCREATE 分配，WM_NCDESTROY 释放（子控件先于容器销毁）。
struct PaneState {
    HWND hwnd = nullptr;      // 容器自身。
    HWND filterBar = nullptr; // 共享筛选框。
    HWND fields = nullptr;    // 字段列表（FieldListView 容器）。
    std::wstring cue;         // 搜索框提示文字。
};

// StateFromWindow 取出容器状态；句柄为空或不是本类窗口时返回 nullptr。
PaneState* StateFromWindow(HWND hwnd)
{
    return hwnd ? reinterpret_cast<PaneState*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA)) : nullptr;
}

// FilterBarChildren 按创建顺序返回筛选框内部的子控件（输入框、正则开关、清除按钮）。
std::vector<HWND> FilterBarChildren(HWND bar)
{
    std::vector<HWND> children; // 按 Z 序（即创建顺序）收集的子控件。
    for (HWND child = bar ? ::GetWindow(bar, GW_CHILD) : nullptr; child; child = ::GetWindow(child, GW_HWNDNEXT)) {
        children.push_back(child);
    }
    return children;
}

// FilterBarEdit 返回筛选框内部的输入框；找不到时返回 nullptr。
HWND FilterBarEdit(HWND bar)
{
    for (const HWND child : FilterBarChildren(bar)) {
        wchar_t className[16]{}; // 子控件的窗口类名。
        if (::GetClassNameW(child, className, static_cast<int>(std::size(className))) && ::lstrcmpiW(className, L"Edit") == 0) {
            return child;
        }
    }
    return nullptr;
}

// FocusSearch 把焦点交给搜索框并全选已有文字，方便直接输入新的搜索词。
void FocusSearch(const PaneState& state)
{
    FocusFilterBar(state.filterBar);
    if (const HWND edit = FilterBarEdit(state.filterBar)) {
        ::SendMessageW(edit, EM_SETSEL, 0, -1);
    }
}

// ApplyFilter 把筛选框当前的文字与正则开关交给字段列表。
void ApplyFilter(const PaneState& state)
{
    SetFieldListFilter(state.fields, GetFilterBarText(state.filterBar), GetFilterBarRegexEnabled(state.filterBar));
}

// Layout 搜索框在上（有最大宽度），字段列表占满其余高度。
void Layout(const PaneState& state)
{
    RECT client{}; // 容器客户区。
    ::GetClientRect(state.hwnd, &client);
    const int width = (std::max)(1, static_cast<int>(client.right - client.left));   // 可用宽度。
    const int height = (std::max)(1, static_cast<int>(client.bottom - client.top));  // 可用高度。
    const int row = Scale(28);                                                       // 搜索框高度。
    const int gap = Scale(8);                                                        // 搜索框与列表的间距。
    ::MoveWindow(state.filterBar, 0, 0, (std::min)(width, Scale(420)), row, TRUE);
    const int listTop = (std::min)(height, row + gap); // 列表顶部。
    ::MoveWindow(state.fields, 0, listTop, width, (std::max)(1, height - listTop), TRUE);
}

// InnerKeys 是搜索框与字段列表上的快捷键子类：Ctrl+F 跳到搜索框；搜索框里按 Esc 清空搜索。
// 入参 data：所属容器的 PaneState（子控件先于容器销毁，指针在子类存续期间有效）。
LRESULT CALLBACK InnerKeys(HWND hwnd, UINT message, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR data)
{
    const auto* state = reinterpret_cast<const PaneState*>(data); // 所属容器状态。
    const bool control = (::GetKeyState(VK_CONTROL) & 0x8000) != 0; // Ctrl 是否按下。
    if (state && message == WM_KEYDOWN && wp == 'F' && control) {
        FocusSearch(*state);
        return 0;
    }
    const bool inSearch = state && hwnd == FilterBarEdit(state->filterBar); // 当前控件是否为搜索框。
    if (inSearch && message == WM_KEYDOWN && wp == VK_ESCAPE && ::GetWindowTextLengthW(hwnd) > 0) {
        SetFilterBarText(state->filterBar, L"", true); // 防抖后通知容器恢复显示全部字段。
        return 0;
    }
    // 吞掉 Ctrl+F 与搜索框里 Esc 产生的字符消息，避免输入框发出提示音。
    if (message == WM_CHAR && (wp == kCtrlFChar || (inSearch && wp == VK_ESCAPE))) {
        return 0;
    }
    if (message == WM_NCDESTROY) {
        ::RemoveWindowSubclass(hwnd, InnerKeys, id);
    }
    return ::DefSubclassProc(hwnd, message, wp, lp);
}

// PaneProc 是容器的窗口过程。
LRESULT CALLBACK PaneProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam)
{
    PaneState* state = StateFromWindow(hwnd);
    switch (message) {
    case WM_NCCREATE: {
        const auto* create = reinterpret_cast<const CREATESTRUCTW*>(lParam);
        const auto* params = create ? static_cast<const PaneCreateParams*>(create->lpCreateParams) : nullptr;
        if (!params) {
            return FALSE;
        }
        auto owned = std::make_unique<PaneState>(); // 实例状态，交给窗口持有。
        owned->hwnd = hwnd;
        owned->cue = params->cue;
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(owned.release()));
        break;
    }
    case WM_CREATE: {
        if (!state) {
            return -1;
        }
        // 共享筛选框（清除、正则开关、输入防抖）与“名称 / 值”字段列表。
        state->filterBar = CreateFilterBar(hwnd, kFilterId, state->cue, 0, 0, 1, 1);
        state->fields = CreateFieldListView(hwnd, kFieldsId, 0, 0, 1, 1);
        if (!state->filterBar || !state->fields) {
            return -1;
        }
        // 快捷键装在真正接收键盘的控件上：搜索框与字段列表内部的列表控件。
        for (const HWND target : {FilterBarEdit(state->filterBar), FieldListListView(state->fields)}) {
            if (target) {
                ::SetWindowSubclass(target, InnerKeys, kKeysSubclassId, reinterpret_cast<DWORD_PTR>(state));
            }
        }
        return 0;
    }
    case WM_SIZE:
        if (state && state->fields) {
            Layout(*state);
        }
        return 0;
    case WM_SETFOCUS:
        // 焦点交给字段列表（宿主展开详情或页面跳到详情时）。
        if (state && state->fields) {
            ::SetFocus(state->fields);
        }
        return 0;
    case WM_COMMAND:
        // 筛选框防抖结束或切换正则开关：按新条件筛选字段。
        if (state && LOWORD(wParam) == kFilterId && HIWORD(wParam) == EN_CHANGE) {
            ApplyFilter(*state);
            return 0;
        }
        break;
    case WM_ERASEBKGND: {
        RECT client{}; // 搜索框与列表之间的空隙用窗口底色填充，与详情宿主一致。
        ::GetClientRect(hwnd, &client);
        ::FillRect(reinterpret_cast<HDC>(wParam), &client, AppTheme().windowBrush());
        return 1;
    }
    case WM_NCDESTROY:
        if (state) {
            ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            delete state;
        }
        break;
    default:
        break;
    }
    return ::DefWindowProcW(hwnd, message, wParam, lParam);
}

// EnsurePaneClass 注册容器窗口类（只注册一次）。
bool EnsurePaneClass()
{
    static bool registered = false; // 是否已注册成功。
    if (registered) {
        return true;
    }
    WNDCLASSW windowClass{};
    windowClass.lpfnWndProc = PaneProc;
    windowClass.hInstance = ::GetModuleHandleW(nullptr);
    windowClass.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    windowClass.hbrBackground = nullptr;
    windowClass.lpszClassName = kPaneClass;
    registered = ::RegisterClassW(&windowClass) != 0 || ::GetLastError() == ERROR_CLASS_ALREADY_EXISTS;
    return registered;
}

} // namespace

HWND CreateDetailFieldPane(HWND parent, const int id, const std::wstring& searchCue)
{
    if (!parent || !EnsurePaneClass()) {
        return nullptr;
    }
    PaneCreateParams params; // 只在创建期间使用的参数。
    params.cue = searchCue;
    return ::CreateWindowExW(WS_EX_CONTROLPARENT, kPaneClass, L"",
        WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
        0, 0, 1, 1, parent, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), ::GetModuleHandleW(nullptr), &params);
}

void SetDetailFieldPaneGroups(HWND pane, std::vector<FieldGroup> groups)
{
    if (const PaneState* state = StateFromWindow(pane)) {
        SetFieldListGroups(state->fields, std::move(groups));
    }
}

void SetDetailFieldPaneEmptyText(HWND pane, const std::wstring& text)
{
    if (const PaneState* state = StateFromWindow(pane)) {
        SetFieldListEmptyText(state->fields, text);
    }
}

std::wstring DetailFieldPaneDocument(HWND pane)
{
    const PaneState* state = StateFromWindow(pane);
    return state ? BuildFieldListText(state->fields) : std::wstring();
}

void FocusDetailFieldPaneSearch(HWND pane)
{
    if (const PaneState* state = StateFromWindow(pane)) {
        FocusSearch(*state);
    }
}

std::vector<HWND> DetailFieldPaneTabStops(HWND pane)
{
    std::vector<HWND> stops; // 搜索框内部控件在前，字段列表在后。
    const PaneState* state = StateFromWindow(pane);
    if (!state) {
        return stops;
    }
    for (const HWND child : FilterBarChildren(state->filterBar)) {
        if ((::GetWindowLongPtrW(child, GWL_STYLE) & WS_TABSTOP) != 0) {
            stops.push_back(child);
        }
    }
    if (const HWND list = FieldListListView(state->fields)) {
        stops.push_back(list);
    }
    return stops;
}

} // namespace Ksword::Ui
