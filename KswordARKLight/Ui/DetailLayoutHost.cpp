#include "DetailLayoutHost.h"
#include "Controls.h"
#include "Dpi.h"
#include "ExportUtil.h"
#include "ParameterWorkspace.h"
#include "TextFindSupport.h"
#include "Theme.h"

#include <algorithm>
#include <array>
#include <commctrl.h>
#include <utility>
#include <vector>

namespace Ksword::Ui {
namespace {
constexpr wchar_t kClass[] = L"KswordLight.DetailLayoutHost";
constexpr wchar_t kSettings[] = L"Software\\KSwordDEV\\KswordARKLight\\Workspace";
constexpr wchar_t kValue[] = L"DetailDisplayScheme";
constexpr UINT kSchemeChanged = WM_APP + 1140;
constexpr UINT kVisibilityChanged = WM_APP + 1141;
enum : int { kToggle = 1, kFind, kCopy, kExport };
const wchar_t* Text(const wchar_t* zh, const wchar_t* en) {
    return PRIMARYLANGID(::GetThreadUILanguage()) == LANG_CHINESE ? zh : en;
}
DetailDisplayScheme LoadScheme() {
    DWORD value = 0, bytes = sizeof(value);
    if (::RegGetValueW(HKEY_CURRENT_USER, kSettings, kValue, RRF_RT_REG_DWORD,
            nullptr, &value, &bytes) != ERROR_SUCCESS || value > 3)
        return DetailDisplayScheme::BottomCollapsed;
    return static_cast<DetailDisplayScheme>(value);
}
DetailDisplayScheme& Scheme() { static auto value = LoadScheme(); return value; }
std::vector<HWND>& Hosts() { static std::vector<HWND> hosts; return hosts; }
std::wstring Document(HWND editor) {
    const int length = ::GetWindowTextLengthW(editor);
    std::wstring text(static_cast<std::size_t>(length) + 1, L'\0');
    text.resize(static_cast<std::size_t>(::GetWindowTextW(editor, text.data(), length + 1)));
    return text;
}
}

DetailDisplayScheme GlobalDetailDisplayScheme() { return Scheme(); }
bool SetGlobalDetailDisplayScheme(DetailDisplayScheme scheme) {
    const auto value = static_cast<DWORD>(scheme);
    if (value > 3) return false;
    HKEY key = nullptr;
    if (::RegCreateKeyExW(HKEY_CURRENT_USER, kSettings, 0, nullptr, 0, KEY_SET_VALUE,
            nullptr, &key, nullptr) != ERROR_SUCCESS) return false;
    const auto saved = ::RegSetValueExW(key, kValue, 0, REG_DWORD,
        reinterpret_cast<const BYTE*>(&value), sizeof(value));
    ::RegCloseKey(key);
    if (saved != ERROR_SUCCESS) return false; // Failed save does not silently apply a session-only choice.
    Scheme() = scheme;
    const auto hosts = Hosts();
    for (const auto host : hosts) if (::IsWindow(host)) ::SendMessageW(host, kSchemeChanged, 0, 0);
    return true;
}
HMENU CreateDetailDisplayMenu(UINT firstCommand) {
    const auto menu = ::CreatePopupMenu();
    if (!menu) return nullptr;
    const wchar_t* labels[]{Text(L"下方折叠", L"Below, collapsed"), Text(L"右侧", L"Right"),
        Text(L"行内（原生列表使用右侧）", L"Inline (native lists use right pane)"), Text(L"独立窗口", L"Separate window")};
    for (UINT index = 0; index < 4; ++index) ::AppendMenuW(menu, MF_STRING, firstCommand + index, labels[index]);
    UpdateDetailDisplayMenu(menu, firstCommand);
    return menu;
}
void UpdateDetailDisplayMenu(HMENU menu, UINT firstCommand) {
    ::CheckMenuRadioItem(menu, firstCommand, firstCommand + 3,
        firstCommand + static_cast<UINT>(Scheme()), MF_BYCOMMAND);
}

struct DetailLayoutHost::Impl {
    HWND page = nullptr, view = nullptr, editor = nullptr, pane = nullptr, floating = nullptr;
    std::array<HWND, 4> actions{};
    std::vector<HWND> ancestors; // Only this host's actual parent chain; no global window enumeration/timer.
    RECT area{};
    std::wstring title;
    bool available = false, pageVisible = false, expanded = false, floatingRequested = false, visibilityQueued = false;

    ~Impl() {
        for (const auto ancestor : ancestors) if (::IsWindow(ancestor))
            ::RemoveWindowSubclass(ancestor, Ancestor, reinterpret_cast<UINT_PTR>(this));
        const auto found = std::find(Hosts().begin(), Hosts().end(), pane);
        if (found != Hosts().end()) Hosts().erase(found);
        if (::IsWindow(editor)) {
            ::RemoveWindowSubclass(editor, Keys, 1140);
            ::SetParent(editor, page); // Page retains ownership of its original document/control.
        }
        if (::IsWindow(floating)) ::DestroyWindow(floating);
        if (::IsWindow(pane)) ::DestroyWindow(pane);
    }
    bool isFloating() const { return Scheme() == DetailDisplayScheme::Floating; }
    bool isRight() const {
        return (Scheme() == DetailDisplayScheme::Right || Scheme() == DetailDisplayScheme::Embedded)
            && area.right - area.left >= Scale(640);
    }
    bool visible() const {
        return pageVisible && ::IsWindowVisible(page) && !::IsIconic(::GetAncestor(page, GA_ROOT));
    }
    void arrangePane() {
        if (!pane || !editor) return;
        RECT client{};
        ::GetClientRect(pane, &client);
        const bool collapsed = !isFloating() && !isRight() && !expanded;
        ::SetWindowTextW(actions[0], collapsed ? Text(L"展开采样详情", L"Show sample details") :
            (!isFloating() && !isRight() ? Text(L"收起详情", L"Collapse details") : title.c_str()));
        for (std::size_t i = 1; i < actions.size(); ++i) ::ShowWindow(actions[i], collapsed ? SW_HIDE : SW_SHOW);
        ::ShowWindow(editor, collapsed ? SW_HIDE : SW_SHOW);
        const int width = (std::max)(1L, client.right);
        const auto dpi = ::GetDpiForWindow(pane);
        const int row = ScaleForDpi(28, dpi), gap = ScaleForDpi(8, dpi);
        if (collapsed) { ::MoveWindow(actions[0], 0, 0, width, row, TRUE); return; }
        const int top = LayoutParameterActions(actions, 0, 0, width, ScaleForDpi(112, dpi), row, gap);
        ::MoveWindow(editor, 0, top + gap, width, (std::max)(1L, client.bottom - top - gap), TRUE);
    }
    void arrange() {
        if (!pane || !view) return;
        const int width = (std::max)(1L, area.right - area.left);
        const int height = (std::max)(1L, area.bottom - area.top);
        RECT main = area, detail = area;
        if (isFloating()) {
            if (floating && ::GetParent(pane) != floating) ::SetParent(pane, floating);
            ::ShowWindow(pane, floating && available ? SW_SHOW : SW_HIDE);
            if (floating) {
                ::ShowWindow(floating, visible() && available && floatingRequested ? SW_SHOWNOACTIVATE : SW_HIDE);
                RECT client{}; ::GetClientRect(floating, &client);
                const auto dpi = ::GetDpiForWindow(floating);
                const int edge = ScaleForDpi(6, dpi);
                ::MoveWindow(pane, edge, edge, (std::max)(1L, client.right - 2 * edge),
                    (std::max)(1L, client.bottom - 2 * edge), TRUE);
            }
        } else {
            if (floating) ::ShowWindow(floating, SW_HIDE);
            if (::GetParent(pane) != page) ::SetParent(pane, page);
            if (available) {
                if (isRight()) {
                    detail.left = area.left + width * 56 / 100;
                    main.right = detail.left - Scale(8);
                } else {
                    const int size = expanded ? (std::max)(Scale(28), height * 45 / 100) : Scale(28);
                    detail.top = area.bottom - (std::min)(height, size);
                    main.bottom = detail.top - Scale(8);
                }
                ::MoveWindow(pane, detail.left, detail.top, (std::max)(1L, detail.right - detail.left),
                    (std::max)(1L, detail.bottom - detail.top), TRUE);
            }
            ::ShowWindow(pane, available ? SW_SHOW : SW_HIDE);
        }
        ::MoveWindow(view, main.left, main.top, (std::max)(1L, main.right - main.left),
            (std::max)(1L, main.bottom - main.top), TRUE);
        arrangePane();
    }
    bool show() {
        if (!available) return false;
        expanded = true;
        if (isFloating() && !floating) {
            MONITORINFO monitor{sizeof(monitor)};
            if (!::GetMonitorInfoW(::MonitorFromWindow(page, MONITOR_DEFAULTTONEAREST), &monitor)) return false;
            const int width = (std::min)(Scale(760), static_cast<int>(monitor.rcWork.right - monitor.rcWork.left));
            const int height = (std::min)(Scale(520), static_cast<int>(monitor.rcWork.bottom - monitor.rcWork.top));
            floating = ::CreateWindowExW(WS_EX_CONTROLPARENT | WS_EX_TOOLWINDOW, kClass, title.c_str(),
                WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, monitor.rcWork.left, monitor.rcWork.top,
                width, height, ::GetAncestor(page, GA_ROOT), nullptr, ::GetModuleHandleW(nullptr), this);
            if (!floating) return false;
        }
        floatingRequested = isFloating();
        arrange();
        if (isFloating() && visible()) ::SetForegroundWindow(floating);
        ::SetFocus(editor);
        return true;
    }
    static LRESULT CALLBACK Keys(HWND hwnd, UINT message, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR data) {
        auto& self = *reinterpret_cast<Impl*>(data);
        if (message == WM_KEYDOWN && hwnd != self.editor && wp == VK_ESCAPE && self.isFloating()) {
            self.floatingRequested = false; self.arrange(); ::SetFocus(self.view); return 0;
        }
        if (message == WM_KEYDOWN && hwnd == self.editor && wp == 'A' && (::GetKeyState(VK_CONTROL) & 0x8000)) {
            ::SendMessageW(hwnd, EM_SETSEL, 0, -1); return 0;
        }
        if (message == WM_KEYDOWN && wp == VK_TAB && !(::GetKeyState(VK_CONTROL) & 0x8000)) {
            const auto root = self.isFloating() ? self.floating : self.page;
            if (const auto next = ::GetNextDlgTabItem(root, hwnd, (::GetKeyState(VK_SHIFT) & 0x8000) != 0)) ::SetFocus(next);
            return 0;
        }
        if (message == WM_KEYDOWN && wp == VK_RETURN && hwnd != self.editor) {
            if (!(lp & (1LL << 30))) ::SendMessageW(hwnd, BM_CLICK, 0, 0);
            return 0;
        }
        if (message == WM_CHAR && (wp == L'\t' || ((wp == VK_ESCAPE || wp == L'\r') && hwnd != self.editor))) return 0;
        return ::DefSubclassProc(hwnd, message, wp, lp);
    }
    static LRESULT CALLBACK Ancestor(HWND hwnd, UINT message, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR data) {
        auto& self = *reinterpret_cast<Impl*>(data);
        if ((message == WM_SHOWWINDOW || (message == WM_SIZE && hwnd == ::GetAncestor(self.page, GA_ROOT)) ||
                (message == WM_WINDOWPOSCHANGED &&
                (reinterpret_cast<const WINDOWPOS*>(lp)->flags & (SWP_SHOWWINDOW | SWP_HIDEWINDOW)))) && !self.visibilityQueued) {
            self.visibilityQueued = ::PostMessageW(self.pane, kVisibilityChanged, 0, 0) != FALSE;
        }
        if (message == WM_NCDESTROY) {
            ::RemoveWindowSubclass(hwnd, Ancestor, id);
            std::erase(self.ancestors, hwnd);
        }
        return ::DefSubclassProc(hwnd, message, wp, lp);
    }
    static LRESULT CALLBACK Proc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp) {
        auto* self = reinterpret_cast<Impl*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
        if (message == WM_NCCREATE) {
            self = static_cast<Impl*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
            ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
        }
        if (!self) return ::DefWindowProcW(hwnd, message, wp, lp);
        switch (message) {
        case kVisibilityChanged:
            self->visibilityQueued = false; self->arrange(); return 0;
        case kSchemeChanged:
            self->floatingRequested = false; self->arrange(); return 0;
        case WM_SIZE:
            if (hwnd == self->floating) self->arrange();
            else self->arrangePane();
            return 0;
        case WM_DPICHANGED:
            if (hwnd == self->floating) {
                const auto& bounds = *reinterpret_cast<const RECT*>(lp);
                ::SetWindowPos(hwnd, nullptr, bounds.left, bounds.top, bounds.right - bounds.left, bounds.bottom - bounds.top,
                    SWP_NOZORDER | SWP_NOACTIVATE);
                self->arrange();
            }
            return 0;
        case WM_GETMINMAXINFO:
            if (hwnd == self->floating) {
                auto& limits = *reinterpret_cast<MINMAXINFO*>(lp);
                const auto dpi = ::GetDpiForWindow(hwnd);
                limits.ptMinTrackSize = {ScaleForDpi(340, dpi), ScaleForDpi(260, dpi)};
            }
            return 0;
        case WM_COMMAND:
            if (LOWORD(wp) == kToggle) {
                if (!self->isRight() && !self->isFloating()) self->expanded = !self->expanded;
                self->arrange();
            } else if (LOWORD(wp) == kFind) OpenTextFindSupport(self->editor);
            else if (LOWORD(wp) == kCopy) CopyTextToClipboard(hwnd, Document(self->editor), self->title);
            else if (LOWORD(wp) == kExport) {
                const auto document = Document(self->editor); // Freeze before the native save-dialog message loop.
                std::wstring error;
                const auto result = SaveUtf8TextFileWithDialog(hwnd, L"BehaviorAnalysis-sample.txt",
                    Text(L"导出采样详情", L"Export sample details"), L"Text (*.txt)\0*.txt\0All (*.*)\0*.*\0", L"txt", document, &error);
                if (result == SaveTextFileResult::Failed && ::IsWindow(hwnd)) ::MessageBoxW(hwnd, error.c_str(),
                    Text(L"导出失败", L"Export failed"), MB_OK | MB_ICONERROR);
            }
            return 0;
        case WM_CLOSE:
            self->floatingRequested = false; ::ShowWindow(hwnd, SW_HIDE); return 0;
        case WM_ERASEBKGND: {
            RECT client{}; ::GetClientRect(hwnd, &client);
            ::FillRect(reinterpret_cast<HDC>(wp), &client, AppTheme().windowBrush()); return 1;
        }
        case WM_CTLCOLORSTATIC:
        case WM_CTLCOLOREDIT:
            ::SetTextColor(reinterpret_cast<HDC>(wp), AppTheme().textColor);
            ::SetBkColor(reinterpret_cast<HDC>(wp), AppTheme().panelColor);
            return reinterpret_cast<LRESULT>(AppTheme().panelBrush());
        case WM_NCDESTROY:
            if (hwnd == self->floating) self->floating = nullptr;
            ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            break;
        }
        return ::DefWindowProcW(hwnd, message, wp, lp);
    }
};

DetailLayoutHost::DetailLayoutHost() : impl_(std::make_unique<Impl>()) {}
DetailLayoutHost::~DetailLayoutHost() = default;
bool DetailLayoutHost::create(HWND page, HWND view, HWND editor, std::wstring title) {
    auto& self = *impl_;
    self.page = page; self.view = view; self.editor = editor; self.title = std::move(title);
    WNDCLASSW cls{};
    cls.lpfnWndProc = Impl::Proc; cls.hInstance = ::GetModuleHandleW(nullptr);
    cls.hCursor = ::LoadCursorW(nullptr, IDC_ARROW); cls.lpszClassName = kClass;
    if (!::RegisterClassW(&cls) && ::GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return false;
    self.pane = ::CreateWindowExW(WS_EX_CONTROLPARENT, kClass, L"", WS_CHILD | WS_CLIPCHILDREN,
        0, 0, 1, 1, page, nullptr, cls.hInstance, &self);
    if (!self.pane || !::SetParent(editor, self.pane)) return false;
    self.actions = {CreateButton(self.pane, kToggle, self.title, 0, 0, 1, 1),
        CreateButton(self.pane, kFind, Text(L"查找…", L"Find…"), 0, 0, 1, 1),
        CreateButton(self.pane, kCopy, Text(L"复制全部", L"Copy all"), 0, 0, 1, 1),
        CreateButton(self.pane, kExport, Text(L"导出…", L"Export…"), 0, 0, 1, 1)};
    if (std::any_of(self.actions.begin(), self.actions.end(), [](HWND control) { return !control; })) return false;
    for (const auto control : self.actions) if (!::SetWindowSubclass(control, Impl::Keys, 1140, reinterpret_cast<DWORD_PTR>(&self))) return false;
    if (!::SetWindowSubclass(editor, Impl::Keys, 1140, reinterpret_cast<DWORD_PTR>(&self))) return false;
    AttachTextFindSupport(editor);
    SetWindowFontRecursive(self.pane);
    Hosts().push_back(self.pane);
    // Include the page itself: WM_SHOWWINDOW precedes the visible-bit change;
    // the coalesced notification observes the resulting state after ShowWindow.
    for (auto ancestor = page; ancestor; ancestor = ::GetParent(ancestor)) {
        if (!::SetWindowSubclass(ancestor, Impl::Ancestor, reinterpret_cast<UINT_PTR>(&self), reinterpret_cast<DWORD_PTR>(&self))) return false;
        self.ancestors.push_back(ancestor);
    }
    return true;
}
void DetailLayoutHost::layout(const RECT& area) { impl_->area = area; impl_->arrange(); }
void DetailLayoutHost::setSelectionAvailable(bool available) {
    if (impl_->available == available) return;
    impl_->available = available;
    if (!available) impl_->floatingRequested = false;
    impl_->arrange();
}
void DetailLayoutHost::setPageVisible(bool visible) { impl_->pageVisible = visible; impl_->arrange(); }
bool DetailLayoutHost::showDetails() { return impl_->show(); }

} // namespace Ksword::Ui
