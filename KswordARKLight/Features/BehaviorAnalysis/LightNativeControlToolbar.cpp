#include "LightNativeControlToolbar.h"

#include "../../Ui/Controls.h"
#include "../../Ui/Dpi.h"
#include "../../Ui/Theme.h"
#include "../../Ui/AsyncTask.h"
#include "../../Ui/MenuUtil.h"

#include <algorithm>
#include <commctrl.h>
#include <windowsx.h>
#include <string_view>
#include <utility>

namespace Ksword::Features::BehaviorAnalysis {
namespace LightAnalysisIcon {
namespace {
constexpr wchar_t kProperty[] = L"KswordLight.AnalysisIcon";
struct Button {
    std::wstring glyph; // 系统图标字符，按钮标题另供辅助功能读取。
    HFONT font = nullptr; // 当前DPI的图标字体，由按钮销毁时释放。
    bool checked = false, hover = false, keyboard = false;
    ~Button() { if (font) ::DeleteObject(font); }
};
LRESULT CALLBACK Proc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR data) {
    auto& button = *reinterpret_cast<Button*>(data);
    if (message == WM_MOUSEMOVE && !button.hover) {
        button.hover = true;
        TRACKMOUSEEVENT track{sizeof(track), TME_LEAVE, hwnd, 0};
        ::TrackMouseEvent(&track);
        ::InvalidateRect(hwnd, nullptr, FALSE);
    } else if (message == WM_MOUSELEAVE) {
        button.hover = false;
        ::InvalidateRect(hwnd, nullptr, FALSE);
    } else if (message == WM_LBUTTONDOWN) {
        button.keyboard = false;
    } else if (message == WM_KEYDOWN) {
        button.keyboard = true;
        if (wp == VK_RETURN) {
            if (!(lp & (1LL << 30)) && ::IsWindowEnabled(hwnd)) ::SendMessageW(hwnd, BM_CLICK, 0, 0);
            return 0;
        }
    } else if (message == WM_SETFOCUS) {
        button.keyboard = (::GetKeyState(VK_LBUTTON) & 0x8000) == 0;
    } else if (message == WM_DPICHANGED_AFTERPARENT || message == WM_THEMECHANGED) {
        if (button.font) ::DeleteObject(button.font);
        button.font = nullptr;
        ::InvalidateRect(hwnd, nullptr, FALSE);
    } else if (message == WM_NCDESTROY) {
        ::RemovePropW(hwnd, kProperty);
        ::RemoveWindowSubclass(hwnd, Proc, id);
        delete &button;
    }
    return ::DefSubclassProc(hwnd, message, wp, lp);
}
}
// 输入已存在的原生按钮与图标；输出安装结果，失败不转成半初始化的自绘按钮。
bool Install(HWND button, const wchar_t* glyph) {
    if (!button) return false;
    auto* state = new Button;
    state->glyph = glyph;
    if (!::SetPropW(button, kProperty, state)) { delete state; return false; }
    if (!::SetWindowSubclass(button, Proc, 73, reinterpret_cast<DWORD_PTR>(state))) {
        ::RemovePropW(button, kProperty); delete state; return false;
    }
    const auto style = ::GetWindowLongPtrW(button, GWL_STYLE);
    ::SetWindowLongPtrW(button, GWL_STYLE, (style & ~static_cast<LONG_PTR>(BS_TYPEMASK)) | BS_OWNERDRAW);
    return true;
}
// 输入父窗口、稳定动作ID和可读名称；输出同一原生BUTTON，保留原命令通知。
HWND Create(HWND parent, int id, const wchar_t* name, const wchar_t* glyph) {
    const HWND button = Ui::CreateButton(parent, id, name, 0, 0, 1, 1);
    if (Install(button, glyph)) return button;
    if (button) ::DestroyWindow(button);
    return nullptr;
}
void SetChecked(HWND button, bool checked) {
    if (auto* state = reinterpret_cast<Button*>(::GetPropW(button, kProperty)); state && state->checked != checked) {
        state->checked = checked;
        ::InvalidateRect(button, nullptr, FALSE);
    }
}
// 输入父窗口的绘制请求；输出是否识别此图标按钮，颜色复用Light主题。
bool Draw(const DRAWITEMSTRUCT& item) {
    auto* button = reinterpret_cast<Button*>(::GetPropW(item.hwndItem, kProperty));
    if (!button) return false;
    auto& theme = Ui::AppTheme();
    const bool enabled = (item.itemState & ODS_DISABLED) == 0;
    const bool pressed = (item.itemState & ODS_SELECTED) != 0;
    ::FillRect(item.hDC, &item.rcItem, theme.panelBrush());
    const auto background = button->checked || pressed ? theme.accentBrush() :
        button->hover && enabled ? theme.windowBrush() : theme.panelBrush();
    const int saved = ::SaveDC(item.hDC);
    ::SelectObject(item.hDC, background);
    ::SelectObject(item.hDC, ::GetStockObject(NULL_PEN));
    ::RoundRect(item.hDC, item.rcItem.left, item.rcItem.top, item.rcItem.right, item.rcItem.bottom, Ui::Scale(10), Ui::Scale(10));
    if (saved) ::RestoreDC(item.hDC, saved);
    if (!button->font) button->font = ::CreateFontW(-Ui::Scale(16), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe MDL2 Assets");
    Ui::DrawTextLine(item.hDC, button->glyph, item.rcItem,
        !enabled ? theme.mutedTextColor : button->checked || pressed ? theme.accentTextColor() : theme.textColor,
        button->font ? button->font : Ui::SystemUIFont(), DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    if ((item.itemState & ODS_FOCUS) && button->keyboard) {
        auto focus = item.rcItem;
        ::InflateRect(&focus, -Ui::Scale(3), -Ui::Scale(3));
        ::DrawFocusRect(item.hDC, &focus);
    }
    return true;
}
} // namespace LightAnalysisIcon
namespace {
using Action = LightNativeControlAction;
using Ui::Scale;
constexpr std::size_t kGroupBegin = static_cast<std::size_t>(Action::PauseAll);
constexpr std::size_t kGroupEnd = static_cast<std::size_t>(Action::CloseGroup);
constexpr std::size_t kPause = static_cast<std::size_t>(Action::Pause);
// 控制条按钮的显示与键盘顺序：断点会话（图标）→ 监控目标 → 进程集合（文字）。枚举 ID 与控制路由不变。
constexpr std::array kWatchOrder{Action::Pause, Action::Continue, Action::StepInto, Action::StepOverCall,
    Action::StepOut, Action::CancelStep, Action::Detach, Action::DumpMemory,
    Action::AddTarget, Action::PauseThread, Action::ResumeThread,
    Action::PauseAll, Action::PauseSelected, Action::ContinueAll, Action::ContinueSelected, Action::Recover, Action::CloseGroup};
constexpr wchar_t kFloatClass[] = L"KswordLight.BehaviorAnalysisNativeToolbarFloat";
constexpr int kFirstAction = 58600, kPin = 58620, kHide = 58621, kScope = 58622;
// 按钮名称（图标按钮的辅助功能名称，文字按钮的显示文字）；按枚举顺序排列。
constexpr std::array<const wchar_t*, kLightNativeControlActions> kLabels{
    L"继续", L"单步进入", L"单步越过", L"单步跳出", L"取消单步", L"结束并恢复",
    L"暂停集合", L"暂停所选", L"继续集合", L"继续所选", L"恢复继续", L"结束集合", L"内存转储", L"暂停", L"添加目标",
    L"暂停线程", L"恢复线程"};
// 悬停释义：一句话说明做什么和后果；按枚举顺序排列。
constexpr std::array<const wchar_t*, kLightNativeControlActions> kDescriptions{
    L"让已停下的目标继续运行。",
    L"执行一条指令后停下，遇到调用会进入函数。",
    L"执行完当前调用后停下。",
    L"执行到当前函数返回上一层后停下；映像页写入前不可用。",
    L"取消正在进行的单步。",
    L"移除断点并脱离目标，停下的线程会恢复运行。",
    L"暂停进程集合里的全部进程。",
    L"暂停进程集合页里选中的进程。",
    L"继续进程集合里已暂停的进程。",
    L"继续进程集合页里选中且已暂停的进程。",
    L"重新执行上次没完成的继续，不另发新请求。",
    L"结束进程集合的监控并恢复全部进程。",
    L"按断点页填写的起点和长度读取停下目标的内存，并保存到项目。",
    L"暂停已接入的目标进程，停下后可继续或转储内存。",
    L"向当前监控添加目标进程。",
    L"只暂停总览中选中的线程。",
    L"只撤销本次对选中线程的暂停。"};
// 图标字形（Segoe MDL2 Assets）；nullptr 表示该动作含义较复杂，用文字按钮。
constexpr std::array<const wchar_t*, kLightNativeControlActions> kGlyphs{
    L"\uE768", L"\uE8AB", L"\uE893", L"\uE8AC", L"\uE711", L"\uE71A",
    nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, L"\uE74E", L"\uE769", L"\uE710",
    nullptr, nullptr};

// TargetAction 判断动作是否交给监控页（添加目标、线程暂停/恢复），不改变集合与断点动作的归属。
bool TargetAction(Action action) {
    return action == Action::AddTarget || action == Action::PauseThread || action == Action::ResumeThread;
}
// GroupAction 判断动作是否交给进程集合页。
bool GroupAction(Action action) {
    const auto index = static_cast<std::size_t>(action);
    return index >= kGroupBegin && index <= kGroupEnd;
}
// ClusterEnd 判断动作是否为一段的最后一个按钮（其后多留间距，把三段分开）。
bool ClusterEnd(Action action) {
    return action == Action::DumpMemory || action == Action::ResumeThread || action == Action::CloseGroup;
}
// TextButton 判断动作是否以文字按钮显示。
bool TextButton(Action action) {
    return kGlyphs[static_cast<std::size_t>(action)] == nullptr;
}
// SplitLines 把多行文字按 \r\n 拆成行，跳过空行；用于把作用范围放进菜单。
std::vector<std::wstring> SplitLines(const std::wstring& text) {
    std::vector<std::wstring> lines; // lines 用途：拆出的非空行。
    std::size_t at = 0; // at 用途：当前行的起点。
    while (at <= text.size()) {
        const auto end = text.find(L"\r\n", at);
        const auto line = text.substr(at, end == std::wstring::npos ? std::wstring::npos : end - at);
        if (!line.empty()) lines.push_back(line);
        if (end == std::wstring::npos) break;
        at = end + 2;
    }
    return lines;
}
}

void LightNativeControlPort::Bind(bool group, const std::shared_ptr<LightNativeControlSource>& source) {
    (group ? group_ : dataWatch_) = source;
    Notify();
}

void LightNativeControlPort::Unbind(bool group, const std::shared_ptr<LightNativeControlSource>& source) {
    auto& slot = group ? group_ : dataWatch_;
    if (slot.lock() == source) slot.reset(); // 旧页迟到销毁不能清除后来绑定的页面。
    Notify();
}

void LightNativeControlPort::Publish(const std::shared_ptr<LightNativeControlSource>& source, LightNativeControlState state) {
    if (!source || source->state == state) return;
    source->state = std::move(state);
    if (dataWatch_.lock() == source || group_.lock() == source || targets_.lock() == source) Notify();
}

void LightNativeControlPort::BindTargets(const std::shared_ptr<LightNativeControlSource>& source) {
    targets_ = source;
    Notify();
}

void LightNativeControlPort::UnbindTargets(const std::shared_ptr<LightNativeControlSource>& source) {
    if (targets_.lock() == source) targets_.reset();
    Notify();
}

LightCaptureExecutionSnapshot LightNativeControlPort::ReadExecution() const {
    const auto source = targets_.lock();
    return source && source->readExecution ? source->readExecution() : LightCaptureExecutionSnapshot{};
}

bool LightNativeControlPort::HasCaptureOwner(DWORD pid, std::uint64_t creation) const {
    const auto source = targets_.lock();
    return pid && creation && source && source->hasCaptureOwner && source->hasCaptureOwner(pid, creation);
}

bool LightNativeControlPort::ReturnToCapture(const std::string& projectId, const std::string& sampleId) {
    const auto source = targets_.lock();
    return !projectId.empty() && !sampleId.empty() && source && source->returnToCapture &&
        source->returnToCapture(projectId, sampleId);
}

bool LightNativeControlPort::SubmitExecution(Ksword::BehaviorAnalysis::ApiTransferControl::ExecutionRequest& request) {
    const auto source = targets_.lock();
    return source && source->submitExecution && source->submitExecution(request);
}

void LightNativeControlPort::NotifyExecutionChanged() {
    Notify(); // 原采集状态刷新即使未改变目标工具条文字，也要通知执行票据及终态变化。
}

LightNativeControlState LightNativeControlPort::ReadTargets() const {
    const auto source = targets_.lock();
    return source && source->submit ? source->state : LightNativeControlState{};
}

LightNativeControlState LightNativeControlPort::Read(bool group) const {
    const auto source = (group ? group_ : dataWatch_).lock();
    auto state = source && source->submit ? source->state : LightNativeControlState{}; // 同次原owner已发布值。
    const auto targets = targets_.lock(); // 总览选择仅能收紧原页能力，不能补造可执行动作。
    if (targets && targets->acceptsSession && !targets->acceptsSession(state)) {
        state.enabled.fill(false);
        state.canPause = false;
        state.canDump = false;
        state.canStepOut = false;
        if (!state.projectId.empty() && !state.sampleId.empty()) {
            // reason 用途：已发布采样归属时才提示返回；尚未建立会话时保留原页面给出的原因。
            const std::wstring reason = L"正在查看的采样不是当前监控的采样，请先回到当前采样再操作。";
            state.scope += L"\r\n" + reason;
            state.pauseHint = reason;
            state.dumpHint = reason;
        }
    }
    return state;
}

void LightNativeControlPort::Submit(Action action) {
    // 原总览暂停入口优先交给实际附加的执行owner；忙/拒绝都不能再向集合重复派发。
    if (action == Action::PauseAll) {
        const auto execution = dataWatch_.lock();
        if (execution && execution->state.attached) {
            const auto state = Read(false); // 点击再次核对总览sample，保持实际attached时不回退其它owner。
            if (!state.canPause || !state.enabled[kPause] || !execution->submit) return;
            const auto submit = execution->submit;
            submit(Action::Pause);
            return;
        }
    }
    const auto index = static_cast<std::size_t>(action);
    if (index >= kLightNativeControlActions) return;
    const auto source = (TargetAction(action) ? targets_ : GroupAction(action) ? group_ : dataWatch_).lock();
    const auto state = TargetAction(action) ? ReadTargets() : Read(GroupAction(action)); // 与按钮使用同一选择资格入口。
    if (!source || !state.enabled[index] || !source->submit ||
        (action == Action::DumpMemory && !state.canDump) ||
        (action == Action::StepOut && !state.canStepOut) ||
        (action == Action::Pause && !state.canPause)) return;
    const auto submit = source->submit; // 同步调用前保留回调值，原页仍须重新核验最新资格。
    submit(action);
}

void LightNativeControlPort::Observe(const std::shared_ptr<std::function<void()>>& observer) {
    observers_.push_back(observer);
}

void LightNativeControlPort::Notify() {
    std::erase_if(observers_, [](const auto& item) { return item.expired(); });
    const auto observers = observers_; // 回调期间允许观察者撤回或页面发布新值。
    for (const auto& item : observers) if (const auto callback = item.lock()) (*callback)();
}

struct LightNativeControlToolbar::Impl {
    HWND overview = nullptr, body = nullptr, floating = nullptr, tooltip = nullptr; // 总览、浮窗（同一窗口）与提示窗。
    HWND pinButton = nullptr, hideButton = nullptr, scopeButton = nullptr; // 作用范围、置顶、隐藏三个窗口按钮。
    std::array<HWND, kLightNativeControlActions> buttons{}; // 按动作枚举索引的按钮句柄。
    std::array<std::wstring, kLightNativeControlActions> tips; // 每个按钮当前的悬停释义（提示窗借用其缓冲）。
    std::wstring watchText; // 断点会话的作用范围原文，作用范围菜单使用。
    std::shared_ptr<LightNativeControlPort> port; // 同一工作区的控制端口。
    std::shared_ptr<std::function<void()>> observer; // 端口状态变化时刷新按钮。
    bool retiring = false, destroying = false, pinned = false, pageVisible = false; // 页面关闭中、销毁中、置顶、所在页可见。
    bool userHidden = true; // 用户还没打开控制条，或打开后又隐藏了；默认不显示。
    POINT position{}; // 浮窗屏幕位置（用户拖动后记住）。
    bool positioned = false; // 是否已有确定的位置。
    std::array<std::wstring, 3> chromeTips; // 作用范围、置顶、隐藏三个按钮的悬停释义。

    std::vector<HWND> NavigationOrder() const {
        std::vector<HWND> order; // order 用途：键盘 Tab 顺序。
        for (const auto action : kWatchOrder) {
            if (const HWND button = buttons[static_cast<std::size_t>(action)]) order.push_back(button);
        }
        order.insert(order.end(), {scopeButton, pinButton, hideButton});
        return order;
    }

    void Hide() {
        userHidden = true;
        const HWND focus = ::GetFocus();
        const bool returnFocus = focus == floating || ::IsChild(floating, focus);
        if (floating) ::ShowWindow(floating, SW_HIDE); // 关闭与Esc不撤销任何监控或停止位置。
        if (returnFocus && ::IsWindowVisible(overview)) ::SendMessageW(overview, WM_NEXTDLGCTL, FALSE, FALSE);
    }

    void Show() {
        if (!floating || retiring || userHidden || !pageVisible || !::IsWindowVisible(overview)) return;
        if (!positioned) SizeWindow(); // 首次真正显示时再取已完成布局的总览位置。
        ::ShowWindow(floating, SW_SHOWNOACTIVATE);
    }

    static LRESULT CALLBACK Proc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp) {
        auto* self = reinterpret_cast<Impl*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
        if (message == WM_NCCREATE) {
            self = static_cast<Impl*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
            ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
        }
        if (!self) return ::DefWindowProcW(hwnd, message, wp, lp);
        switch (message) {
        case WM_COMMAND:
            if (HIWORD(wp) == BN_CLICKED) {
                const int id = LOWORD(wp);
                if (id == kHide) self->Hide();
                else if (id == kPin) {
                    self->pinned = !self->pinned;
                    LightAnalysisIcon::SetChecked(self->pinButton, self->pinned);
                    ::SetWindowPos(self->floating, self->pinned ? HWND_TOPMOST : HWND_NOTOPMOST,
                        0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
                    ::SetWindowTextW(self->pinButton, self->pinned ? L"取消置顶" : L"置顶控制条");
                    self->Refresh();
                } else if (id == kScope) {
                    RECT anchor{};
                    ::GetWindowRect(self->scopeButton, &anchor);
                    // items 用途：把作用范围逐行列成不可点的菜单项，便于完整阅读。
                    std::vector<Ui::PopupMenuItem> items;
                    UINT nextId = 1; // nextId 用途：菜单项编号（都不可点，仅用于区分）。
                    for (const auto& line : SplitLines(self->watchText)) {
                        items.push_back({nextId++, line, false, false});
                    }
                    if (items.empty()) items.push_back({1, L"断点页还没有开始监视", false, false});
                    Ui::ShowPopupMenuForCommand(hwnd, {anchor.left, anchor.bottom}, items);
                }
                else if (!self->retiring && id >= kFirstAction && id < kFirstAction + static_cast<int>(kLightNativeControlActions)) {
                    self->port->Submit(static_cast<Action>(id - kFirstAction));
                    self->Refresh();
                }
                return 0;
            }
            break;
        case WM_SIZE:
            if (hwnd == self->floating) self->ArrangeButtons(true);
            return 0;
        case WM_CLOSE:
            if (hwnd == self->floating) { self->Hide(); return 0; }
            break;
        case WM_KEYDOWN:
            if (wp == VK_ESCAPE) { self->Hide(); return 0; }
            break;
        case WM_LBUTTONDOWN: {
            // 留白与左端拖动区交给系统移动，跨DPI不累计鼠标坐标差。
            POINT point{GET_X_LPARAM(lp), GET_Y_LPARAM(lp)};
            ::ClientToScreen(hwnd, &point);
            ::ReleaseCapture();
            ::SendMessageW(hwnd, WM_NCLBUTTONDOWN, HTCAPTION, MAKELPARAM(point.x, point.y));
            return 0;
        }
        case WM_EXITSIZEMOVE: {
            RECT bounds{};
            ::GetWindowRect(hwnd, &bounds);
            self->position = {bounds.left, bounds.top};
            self->positioned = true;
            return 0;
        }
        case WM_DPICHANGED: {
            const auto* suggested = reinterpret_cast<const RECT*>(lp);
            self->position = {suggested->left, suggested->top};
            self->positioned = true;
            self->SizeWindow();
            return 0;
        }
        case WM_DRAWITEM:
            if (LightAnalysisIcon::Draw(*reinterpret_cast<const DRAWITEMSTRUCT*>(lp))) return TRUE;
            break;
        case WM_PAINT: {
            PAINTSTRUCT paint{};
            const auto dc = ::BeginPaint(hwnd, &paint);
            RECT bounds{}; ::GetClientRect(hwnd, &bounds);
            ::FillRect(dc, &bounds, Ui::AppTheme().panelBrush());
            Ui::DrawTextLine(dc, L"⋮", {0, 0, Scale(18), bounds.bottom}, Ui::AppTheme().mutedTextColor,
                Ui::SystemUIFont(), DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            ::EndPaint(hwnd, &paint);
            return 0;
        }
        case WM_CTLCOLORSTATIC:
            return Ui::PaintLabelBackground(reinterpret_cast<HDC>(wp), reinterpret_cast<HWND>(lp),
                Ui::AppTheme().windowBrush(), Ui::AppTheme().textColor);
        case WM_ERASEBKGND: {
            RECT area{};
            ::GetClientRect(hwnd, &area);
            ::FillRect(reinterpret_cast<HDC>(wp), &area, Ui::AppTheme().panelBrush());
            return 1;
        }
        case WM_NCDESTROY:
            ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            if (hwnd == self->floating) self->floating = nullptr;
            if (hwnd == self->body) self->body = nullptr;
            break;
        }
        return ::DefWindowProcW(hwnd, message, wp, lp);
    }

    static LRESULT CALLBACK Navigate(HWND hwnd, UINT message, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR data) {
        auto& self = *reinterpret_cast<Impl*>(data);
        if (message == WM_KEYDOWN && wp == VK_ESCAPE) { self.Hide(); return 0; }
        if (message == WM_KEYDOWN && wp == VK_RETURN) {
            if (!(lp & (1LL << 30)) && ::IsWindowEnabled(hwnd)) ::SendMessageW(hwnd, BM_CLICK, 0, 0);
            return 0;
        }
        if (message == WM_KEYDOWN && wp == VK_TAB) {
            const auto order = self.NavigationOrder();
            const int direction = (::GetKeyState(VK_SHIFT) & 0x8000) ? -1 : 1;
            int index = static_cast<int>(std::find(order.begin(), order.end(), hwnd) - order.begin());
            while ((index += direction) >= 0 && index < static_cast<int>(order.size())) {
                if (::IsWindowEnabled(order[static_cast<std::size_t>(index)])) {
                    ::SetFocus(order[static_cast<std::size_t>(index)]);
                    return 0;
                }
            }
            const auto first = std::find_if(order.begin(), order.end(), [](HWND button) { return ::IsWindowEnabled(button); });
            ::SetFocus(direction > 0 && first != order.end() ? *first : self.hideButton);
            return 0;
        }
        if (message == WM_CHAR && (wp == L'\t' || wp == L'\r' || wp == VK_ESCAPE)) return 0;
        return ::DefSubclassProc(hwnd, message, wp, lp);
    }

    HWND Entry(bool reverse = false) const {
        if (reverse) return hideButton;
        for (const HWND button : NavigationOrder()) if (::IsWindowEnabled(button)) return button;
        return hideButton;
    }

    // ButtonWidth 返回按钮宽度：图标按钮为正方形，文字按钮按当前字体测量文字后加左右留白。
    // 入参 button：按钮句柄；icon：是否图标按钮；row：行高。返回像素宽度。
    static int ButtonWidth(HWND button, bool icon, int row) {
        if (icon) return row;
        // text 用途：按钮当前文字。
        wchar_t text[64]{};
        const int length = ::GetWindowTextW(button, text, static_cast<int>(std::size(text)));
        const HDC dc = ::GetDC(button);
        if (!dc) return Scale(88);
        const auto prior = ::SelectObject(dc, Ui::SystemUIFont());
        SIZE extent{}; // extent 用途：文字实际像素尺寸。
        ::GetTextExtentPoint32W(dc, text, length, &extent);
        ::SelectObject(dc, prior);
        ::ReleaseDC(button, dc);
        return (std::max)(row, static_cast<int>(extent.cx) + Scale(20));
    }

    // ArrangeButtons 计算（move=true 时同时摆放）单排按钮位置，返回内容总宽度。
    // 三段动作之间多留一段间距；独立浮窗不随页面宽度换行，也不占结果区高度。
    int ArrangeButtons(bool move) {
        const int edge = Scale(6), gap = Scale(4), row = Scale(28);
        int x = Scale(18); // x 用途：下一个按钮的左边；左侧 18 像素是拖动区。
        for (const auto action : kWatchOrder) {
            const HWND button = buttons[static_cast<std::size_t>(action)];
            if (!button) continue;
            const int width = ButtonWidth(button, !TextButton(action), row);
            if (move) ::MoveWindow(button, x, edge, width, row, TRUE);
            x += width + gap;
            if (ClusterEnd(action)) x += 2 * gap;
        }
        x += gap;
        for (const HWND button : {scopeButton, pinButton, hideButton}) {
            if (button && move) ::MoveWindow(button, x, edge, row, row, TRUE);
            x += row + gap;
        }
        if (move && tooltip) {
            for (std::size_t index = 0; index < buttons.size(); ++index) {
                if (!buttons[index]) continue;
                TOOLINFOW tool{sizeof(tool)};
                tool.hwnd = body;
                tool.uId = index + 1; // 禁用按钮的画布提示，与启用按钮的HWND提示分开登记。
                ::GetWindowRect(buttons[index], &tool.rect);
                ::MapWindowPoints(nullptr, body, reinterpret_cast<POINT*>(&tool.rect), 2);
                ::SendMessageW(tooltip, TTM_NEWTOOLRECTW, 0, reinterpret_cast<LPARAM>(&tool));
            }
        }
        return x + Scale(6);
    }

    void SizeWindow() {
        if (!floating) return;
        const int row = Scale(28);
        const int windowWidth = ArrangeButtons(false); // 文字按钮宽度随文字变化，先测量再定窗口宽。
        const int windowHeight = row + Scale(12);
        MONITORINFO monitor{sizeof(monitor)};
        if (!::GetMonitorInfoW(::MonitorFromWindow(positioned ? floating : overview, MONITOR_DEFAULTTONEAREST), &monitor)) return;
        RECT anchor{}; ::GetWindowRect(overview, &anchor);
        const int x = positioned ? position.x : anchor.left + (anchor.right - anchor.left - windowWidth) / 2;
        const int y = positioned ? position.y : anchor.top + Scale(8);
        position = {std::clamp(x, static_cast<int>(monitor.rcWork.left),
            (std::max)(static_cast<int>(monitor.rcWork.left), static_cast<int>(monitor.rcWork.right) - windowWidth)),
            std::clamp(y, static_cast<int>(monitor.rcWork.top),
            (std::max)(static_cast<int>(monitor.rcWork.top), static_cast<int>(monitor.rcWork.bottom) - windowHeight))};
        ::SetWindowPos(floating, nullptr, position.x, position.y, windowWidth, windowHeight, SWP_NOZORDER | SWP_NOACTIVATE);
        ArrangeButtons(true);
    }

    void SetTip(HWND control, std::wstring& storage, std::wstring value, bool add) {
        storage = std::move(value);
        TOOLINFOW tool{sizeof(tool)};
        tool.uFlags = TTF_IDISHWND | TTF_SUBCLASS;
        tool.hwnd = body;
        tool.uId = reinterpret_cast<UINT_PTR>(control);
        ::GetWindowRect(control, &tool.rect);
        ::MapWindowPoints(nullptr, body, reinterpret_cast<POINT*>(&tool.rect), 2);
        tool.lpszText = storage.data();
        ::SendMessageW(tooltip, add ? TTM_ADDTOOLW : TTM_UPDATETIPTEXTW, 0, reinterpret_cast<LPARAM>(&tool));
        // 启用按钮接收自己的鼠标消息；禁用按钮由画布接收，二者都显示同一份完整范围。
        if (std::find(buttons.begin(), buttons.end(), control) == buttons.end()) return;
        tool.uFlags = TTF_SUBCLASS;
        tool.uId = static_cast<UINT_PTR>(std::find(buttons.begin(), buttons.end(), control) - buttons.begin()) + 1;
        ::SendMessageW(tooltip, add ? TTM_ADDTOOLW : TTM_UPDATETIPTEXTW, 0, reinterpret_cast<LPARAM>(&tool));
    }

    void Refresh() {
        if (!body || !port) return;
        const auto watch = port->Read(false), group = port->Read(true), targets = port->ReadTargets();
        // nextWatch/nextGroup 用途：两个作用范围的显示文字；页面还没发布时给出用户能理解的原因。
        const std::wstring nextWatch = watch.scope.empty() ? L"断点页还没有开始监视" : watch.scope;
        const std::wstring nextGroup = group.scope.empty() ? L"进程集合还没有配置进程" : group.scope;
        watchText = nextWatch;
        bool relabeled = false; // relabeled 用途：文字按钮的文字是否变化（变化后要重新测量宽度）。
        for (std::size_t index = 0; index < buttons.size(); ++index) {
            if (!buttons[index]) continue;
            const auto action = static_cast<Action>(index);
            // preferExecution 用途：断点目标已接入时，“暂停集合”按原规则只暂停断点目标。
            const bool preferExecution = action == Action::PauseAll && watch.attached;
            const bool isGroup = GroupAction(action) && !preferExecution;
            const bool thread = action == Action::PauseThread || action == Action::ResumeThread;
            const auto& state = TargetAction(action) ? targets : isGroup ? group : watch;
            const bool dump = action == Action::DumpMemory;
            const bool pause = action == Action::Pause || preferExecution;
            const bool stepOut = action == Action::StepOut;
            const bool enabled = !retiring && state.enabled[preferExecution ? kPause : index] &&
                (!dump || state.canDump) && (!stepOut || state.canStepOut) && (!pause || state.canPause);
            if (::IsWindowEnabled(buttons[index]) != static_cast<BOOL>(enabled)) ::EnableWindow(buttons[index], enabled);
            if (action == Action::PauseAll) {
                const auto label = preferExecution ? L"暂停断点目标" : kLabels[index];
                wchar_t current[64]{};
                ::GetWindowTextW(buttons[index], current, static_cast<int>(std::size(current)));
                if (std::wstring_view(current) != label) {
                    ::SetWindowTextW(buttons[index], label);
                    relabeled = true;
                }
            }
            // tip 用途：按钮悬停释义：动作说明 + 作用范围 + 不可用原因。
            std::wstring tip = std::wstring(kLabels[index]) + L"：" + kDescriptions[preferExecution ? kPause : index];
            const std::wstring& scope = thread ? targets.threadScope : action == Action::AddTarget ? targets.scope : isGroup ? nextGroup : nextWatch;
            if (!scope.empty()) tip += L"\r\n" + scope;
            if (dump) tip += L"\r\n" + (watch.dumpHint.empty() ? std::wstring(L"需要打开项目、目标已停下并填写内存范围。") : watch.dumpHint);
            if (pause) tip += L"\r\n" + (watch.pauseHint.empty() ? std::wstring(L"需要目标已接入并在等待命中。") : watch.pauseHint);
            if (preferExecution) tip += L"\r\n断点目标已接入，这个按钮只暂停断点目标，不暂停整个集合。";
            if (!enabled && !thread && !pause && !dump) {
                tip += isGroup ? L"\r\n当前不可用：进程集合没有可操作的进程。" : L"\r\n当前不可用：没有停下的目标，或有操作尚未完成。";
            }
            if (tips[index] != tip) SetTip(buttons[index], tips[index], std::move(tip), tips[index].empty());
        }
        if (relabeled) SizeWindow();
        // chrome 用途：作用范围、置顶、隐藏三个窗口按钮的悬停释义。
        const std::array<std::wstring, 3> chrome{
            L"当前作用范围\r\n" + nextWatch + L"\r\n" + (targets.scope.empty() ? std::wstring(L"尚未选择监控目标") : targets.scope),
            pinned ? L"取消置顶；不影响监控" : L"置顶控制条；不影响监控",
            L"隐藏控制条（Esc），监控和记录照常进行。"};
        const std::array handles{scopeButton, pinButton, hideButton};
        for (std::size_t index = 0; index < handles.size(); ++index) {
            if (chromeTips[index] != chrome[index]) SetTip(handles[index], chromeTips[index], chrome[index], chromeTips[index].empty());
        }
    }
};

LightNativeControlToolbar::LightNativeControlToolbar() : impl_(std::make_unique<Impl>()) {}
LightNativeControlToolbar::~LightNativeControlToolbar() { Destroy(); }

bool LightNativeControlToolbar::Create(HWND overview, std::shared_ptr<LightNativeControlPort> port) {
    auto& self = *impl_;
    self.overview = overview;
    self.port = std::move(port);
    if (!self.port) return false;
    WNDCLASSW type{};
    type.lpfnWndProc = Impl::Proc;
    type.hInstance = ::GetModuleHandleW(nullptr);
    type.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    type.hbrBackground = Ui::AppTheme().windowBrush();
    type.lpszClassName = kFloatClass;
    if (!::RegisterClassW(&type) && ::GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return false;
    self.body = self.floating = ::CreateWindowExW(WS_EX_CONTROLPARENT | WS_EX_TOOLWINDOW, kFloatClass,
        L"行为分析控制条", WS_POPUP | WS_CLIPCHILDREN,
        0, 0, 1, 1, ::GetAncestor(overview, GA_ROOT), nullptr, type.hInstance, &self);
    if (!self.body) return false;
    for (std::size_t index = 0; index < self.buttons.size(); ++index) {
        const auto action = static_cast<Action>(index);
        const int id = kFirstAction + static_cast<int>(index);
        // 含义简单的动作用图标（带悬停释义），集合与线程动作用文字按钮，避免同一图标表示多种范围。
        self.buttons[index] = TextButton(action)
            ? Ui::CreateButton(self.body, id, kLabels[index], 0, 0, 1, 1)
            : LightAnalysisIcon::Create(self.body, id, kLabels[index], kGlyphs[index]);
        if (!self.buttons[index] || !::SetWindowSubclass(self.buttons[index], Impl::Navigate, 1, reinterpret_cast<DWORD_PTR>(&self))) return false;
    }
    self.scopeButton = LightAnalysisIcon::Create(self.body, kScope, L"当前作用范围", L"\uE946");
    self.pinButton = LightAnalysisIcon::Create(self.body, kPin, L"置顶控制条", L"\uE718");
    self.hideButton = LightAnalysisIcon::Create(self.body, kHide, L"隐藏控制条", L"\uE921");
    for (const HWND button : {self.scopeButton, self.pinButton, self.hideButton}) {
        if (!button || !::SetWindowSubclass(button, Impl::Navigate, 1, reinterpret_cast<DWORD_PTR>(&self))) return false;
    }
    self.tooltip = ::CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, nullptr, WS_POPUP | TTS_ALWAYSTIP,
        CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, self.body, nullptr, type.hInstance, nullptr);
    if (!self.tooltip) return false;
    ::SendMessageW(self.tooltip, TTM_SETMAXTIPWIDTH, 0, Scale(560));
    self.observer = std::make_shared<std::function<void()>>([&self] { self.Refresh(); });
    self.port->Observe(self.observer);
    Ui::SetWindowFontRecursive(self.body);
    self.SizeWindow();
    self.Refresh();
    return true;
}

int LightNativeControlToolbar::Layout(int, int, int, int) {
    return 0; // 无页内工具条、作用域行或“浮出”占位。
}

void LightNativeControlToolbar::Open() {
    auto& self = *impl_;
    self.userHidden = false;
    self.Show();
}

void LightNativeControlToolbar::SetPageVisible(bool visible) {
    auto& self = *impl_;
    self.pageVisible = visible;
    if (!visible) {
        if (self.floating) ::ShowWindow(self.floating, SW_HIDE);
    } else {
        self.Show(); // Show 自行检查“用户已打开且未隐藏”，切回页面不会替用户打开。
    }
}

void LightNativeControlToolbar::Destroy() {
    auto& self = *impl_;
    self.destroying = true;
    self.observer.reset(); // 先断开UI回调，再销毁浮窗或页面，拒绝后续发布触及旧控件。
    if (self.tooltip) ::DestroyWindow(self.tooltip);
    if (self.floating) ::DestroyWindow(self.floating);
    if (::IsWindow(self.body)) ::DestroyWindow(self.body);
    self.tooltip = self.floating = self.body = nullptr;
    self.port.reset();
}

void LightNativeControlToolbar::SetRetiring(bool retiring) {
    impl_->retiring = retiring;
    impl_->Refresh();
    if (retiring && impl_->floating) ::ShowWindow(impl_->floating, SW_HIDE);
    else impl_->Show();
}
HWND LightNativeControlToolbar::Entry(bool reverse) const {
    // 只有控制条正在显示时才提供键盘入口；未打开时不替用户显示。
    if (!impl_->floating || !::IsWindowVisible(impl_->floating)) return nullptr;
    return impl_->Entry(reverse);
}
bool LightNativeControlToolbar::HandleCommand(WPARAM) {
    return false;
}

namespace {
constexpr wchar_t kOverviewClass[] = L"KswordLight.BehaviorAnalysisControlOverview";
// kAnalysisPageVisibility：页面显隐通知；kRefreshToolbarVisibility：延后重算显隐；kShowToolbar：页面请求显示控制条。
constexpr UINT kAnalysisPageVisibility = WM_APP + 967, kRefreshToolbarVisibility = WM_APP + 968, kShowToolbar = WM_APP + 969;
struct Overview {
    HWND hwnd = nullptr, content = nullptr; // 总览窗口与内部工作区。
    std::vector<HWND> controlPages; // 放有“显示控制条”的页面（监控与事件、断点）；任一可见时控制条才能显示。
    std::vector<HWND> visibilityHosts; // 已订阅显隐变化的祖先窗口。
    LightNativeControlToolbar toolbar; // 唯一浮动控制条。
    std::shared_ptr<LightNativeControlPort> port; // 同一工作区的控制端口。
    std::function<HWND(HWND, const RECT&)> createContent; // 内部工作区工厂。
};

LRESULT CALLBACK VisibilityProc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR data) {
    // 分析页仍向直接宿主发送原局部导航消息；穿过嵌套Tab返回唯一工具条。
    if (message == kFocusLightNativeToolbar)
        return ::SendMessageW(reinterpret_cast<HWND>(data), message, wp, lp);
    const auto result = ::DefSubclassProc(hwnd, message, wp, lp);
    if (message == WM_SHOWWINDOW || message == WM_SIZE || (message == WM_WINDOWPOSCHANGED &&
        (reinterpret_cast<const WINDOWPOS*>(lp)->flags & (SWP_SHOWWINDOW | SWP_HIDEWINDOW)))) {
        ::PostMessageW(reinterpret_cast<HWND>(data), kRefreshToolbarVisibility, 0, 0);
    }
    if (message == WM_NCDESTROY) ::RemoveWindowSubclass(hwnd, VisibilityProc, id);
    return result;
}

// RegisterControlPage 记录一个放有“显示控制条”的页面，并订阅它到总览之间的祖先窗口显隐变化。
// 入参 page：总览状态；source：页面窗口。
void RegisterControlPage(Overview& page, HWND source) {
    if (!::IsWindow(source)) return;
    std::erase_if(page.controlPages, [](HWND item) { return !::IsWindow(item); });
    if (std::find(page.controlPages.begin(), page.controlPages.end(), source) == page.controlPages.end()) {
        page.controlPages.push_back(source);
    }
    // 覆盖内部工作区切页时子页本身收不到显隐消息的路径。
    for (HWND host = ::GetParent(source); host; host = ::GetParent(host)) {
        if (host == page.hwnd || std::find(page.visibilityHosts.begin(), page.visibilityHosts.end(), host) != page.visibilityHosts.end()) continue;
        if (::SetWindowSubclass(host, VisibilityProc, reinterpret_cast<UINT_PTR>(page.hwnd), reinterpret_cast<DWORD_PTR>(page.hwnd)))
            page.visibilityHosts.push_back(host);
    }
}

void RefreshToolbarVisibility(Overview& page) {
    // anyPage 用途：是否有放着“显示控制条”的页面正在显示。
    bool anyPage = false;
    for (const HWND source : page.controlPages) {
        if (::IsWindow(source) && ::IsWindowVisible(source)) {
            anyPage = true;
            break;
        }
    }
    page.toolbar.SetPageVisible(anyPage && ::IsWindowVisible(page.hwnd) &&
        !::IsIconic(::GetAncestor(page.hwnd, GA_ROOT)));
}

void LayoutOverview(Overview& page) {
    RECT area{};
    ::GetClientRect(page.hwnd, &area);
    if (!page.content) return; // 创建阶段不访问尚未创建的工具条控件。
    ::MoveWindow(page.content, 0, 0, (std::max)(1L, area.right), (std::max)(1L, area.bottom), TRUE);
}

LRESULT CALLBACK OverviewProc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp) {
    auto* page = reinterpret_cast<Overview*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
        const auto* input = static_cast<Overview*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        auto owned = std::make_unique<Overview>();
        owned->hwnd = hwnd;
        owned->port = input->port;
        owned->createContent = input->createContent;
        page = owned.release();
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(page));
    }
    if (!page) return ::DefWindowProcW(hwnd, message, wp, lp);
    switch (message) {
    case WM_CREATE: {
        if (!page->toolbar.Create(hwnd, page->port)) return -1;
        const RECT initial{0, 0, 1, 1};
        page->content = page->createContent(hwnd, initial);
        if (!page->content) return -1;
        for (HWND host = ::GetParent(hwnd); host; host = ::GetParent(host)) {
            if (::SetWindowSubclass(host, VisibilityProc, reinterpret_cast<UINT_PTR>(hwnd), reinterpret_cast<DWORD_PTR>(hwnd)))
                page->visibilityHosts.push_back(host);
        }
        ::ShowWindow(page->content, SW_SHOWNA);
        LayoutOverview(*page);
        return 0;
    }
    case WM_SIZE: LayoutOverview(*page); return 0;
    case kAnalysisPageVisibility:
        RegisterControlPage(*page, reinterpret_cast<HWND>(lp));
        ::PostMessageW(hwnd, kRefreshToolbarVisibility, 0, 0); // ShowWindow完成后再读真实祖先可见性。
        return 0;
    case kShowToolbar:
        // 用户点了“显示控制条”：先登记页面并按当前可见性同步，再打开控制条。
        RegisterControlPage(*page, reinterpret_cast<HWND>(lp));
        RefreshToolbarVisibility(*page);
        page->toolbar.Open();
        return 1;
    case WM_SHOWWINDOW:
        ::PostMessageW(hwnd, kRefreshToolbarVisibility, 0, 0);
        break;
    case kRefreshToolbarVisibility: RefreshToolbarVisibility(*page); return 0;
    case WM_COMMAND: if (page->toolbar.HandleCommand(wp)) return 0; break;
    case kFocusLightNativeToolbar:
        if (const HWND entry = page->toolbar.Entry(wp != 0); entry && ::IsWindowEnabled(entry)) { ::SetFocus(entry); return 1; }
        return 0;
    case WM_NEXTDLGCTL:
        if (page->content) {
            const HWND next = ::GetNextDlgTabItem(page->content, nullptr, wp != 0);
            if (next) ::SetFocus(next);
        }
        return 0;
    case Ui::kBeginNativeRetirementMessage: page->toolbar.SetRetiring(true); return 0;
    case Ui::kCancelNativeRetirementMessage: page->toolbar.SetRetiring(false); return 0;
    case WM_ERASEBKGND: {
        RECT area{};
        ::GetClientRect(hwnd, &area);
        ::FillRect(reinterpret_cast<HDC>(wp), &area, Ui::AppTheme().windowBrush());
        return 1;
    }
    case WM_DESTROY:
        for (const auto host : page->visibilityHosts) {
            if (::IsWindow(host)) ::RemoveWindowSubclass(host, VisibilityProc, reinterpret_cast<UINT_PTR>(hwnd));
        }
        page->toolbar.Destroy();
        return 0;
    case WM_NCDESTROY:
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        delete page;
        return 0;
    }
    return ::DefWindowProcW(hwnd, message, wp, lp);
}

// FindOverview 沿父链找到浮动控制条总览窗口；找不到返回 nullptr。
HWND FindOverview(HWND source) {
    for (auto host = ::GetParent(source); host; host = ::GetParent(host)) {
        wchar_t name[96]{};
        if (::GetClassNameW(host, name, static_cast<int>(std::size(name))) && std::wstring_view(name) == kOverviewClass) {
            return host;
        }
    }
    return nullptr;
}
}

void NotifyLightNativeToolbarPage(HWND source, bool visible) {
    if (const HWND host = FindOverview(source)) {
        ::SendMessageW(host, kAnalysisPageVisibility, visible, reinterpret_cast<LPARAM>(source));
    }
}

bool ShowLightNativeToolbar(HWND source) {
    const HWND host = FindOverview(source); // host 用途：包住本页面的总览窗口。
    return host && ::SendMessageW(host, kShowToolbar, 0, reinterpret_cast<LPARAM>(source)) != 0;
}

HWND CreateLightNativeControlOverview(HWND parent, const RECT& bounds, std::shared_ptr<LightNativeControlPort> port,
    std::function<HWND(HWND, const RECT&)> createContent) {
    WNDCLASSW type{};
    type.lpfnWndProc = OverviewProc;
    type.hInstance = ::GetModuleHandleW(nullptr);
    type.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    type.hbrBackground = Ui::AppTheme().windowBrush();
    type.lpszClassName = kOverviewClass;
    if (!::RegisterClassW(&type) && ::GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return nullptr;
    Overview input;
    input.port = std::move(port);
    input.createContent = std::move(createContent);
    return ::CreateWindowExW(WS_EX_CONTROLPARENT, kOverviewClass, L"行为分析总览", WS_CHILD | WS_CLIPCHILDREN,
        bounds.left, bounds.top, bounds.right - bounds.left, bounds.bottom - bounds.top, parent, nullptr, type.hInstance, &input);
}

} // namespace Ksword::Features::BehaviorAnalysis
