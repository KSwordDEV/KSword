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
constexpr std::array kWatchOrder{Action::Pause, Action::Continue, Action::StepInto, Action::StepOverCall,
    Action::StepOut, Action::CancelStep, Action::Detach, Action::DumpMemory, Action::AddTarget,
    Action::PauseThread, Action::ResumeThread}; // 视觉/键盘顺序，枚举ID及控制路由不迁移。
constexpr wchar_t kFloatClass[] = L"KswordLight.BehaviorAnalysisNativeToolbarFloat";
constexpr int kFirstAction = 58600, kPin = 58620, kHide = 58621, kScope = 58622;
constexpr std::array<const wchar_t*, kLightNativeControlActions> kLabels{
    L"继续停点", L"步入 Into", L"步过 OverCall", L"跳出 Out", L"取消步进", L"脱离监控",
    L"暂停本集合", L"暂停集合所选", L"继续本集合", L"继续集合所选", L"恢复原继续票据", L"关闭本集合", L"内存转储", L"主动暂停", L"添加目标",
    L"暂停选中线程", L"恢复选中线程"};
constexpr std::array<const wchar_t*, kLightNativeControlActions> kDescriptions{
    L"继续当前会话中已确认暂停的目标；使用原断点页当前选中的停止位置。", L"让当前停止的线程执行一条机器指令；使用已确认的停止位置。",
    L"让当前停止的线程执行到本次函数调用之后；使用已确认的停止位置。", L"从当前线程的调用栈返回上一层；映像写入前的暂停不支持此操作。",
    L"请求取消当前单步操作；结果由原监控会话确认。", L"结束当前写入或执行监控，并释放本轮监控资源。",
    L"暂停本集合全部冻结成员，不作用于整系统。", L"暂停原集合页成员表中全部所选实例。",
    L"继续本集合中已确认暂停的成员。", L"仅继续原集合页成员表中所选且已确认暂停的实例。",
    L"恢复原集合页当前选中的继续请求，不另发新请求。", L"结束本集合监控，并释放本轮监控资源。",
    L"按原写入或执行页指定的内存起点及范围，读取当前已暂停目标并保存到本会话项目；缺页如实保留部分结果，读取失败不保存旧快照。",
    L"只暂停当前执行监控已经接入并设防的进程实例，不暂停系统其它进程。暂停完成后才能继续或转储内存；本次手动暂停不支持单步。采集与归档不因隐藏工具条而停止。",
    L"打开同采样添加目标弹窗，复用原五种起点及未提交草稿；点击添加才交给原采集所有者。",
    L"只暂停当前总览明确选中、且监控会话已核对身份的线程，不暂停整个进程或其它线程。",
    L"只解除本轮对选中线程增加的一次挂起；保留其它原因造成的暂停，操作被接受不代表线程已经运行。"};
constexpr std::array<const wchar_t*, kLightNativeControlActions> kGlyphs{
    L"\uE768", L"\uE8AB", L"\uE893", L"\uE8AC", L"\uE711", L"\uE8D5",
    L"\uE769", L"\uE769", L"\uE768", L"\uE768", L"\uE777", L"\uE71A", L"\uE722", L"\uE769", L"\uE710",
    L"\uE769", L"\uE768"};
// 总览线程动作与添加目标借用同一原页面端口，不改变原集合/停点动作的所有者。
bool TargetAction(Action action) {
    return action == Action::AddTarget || action == Action::PauseThread || action == Action::ResumeThread;
}
bool GroupAction(Action action) {
    const auto index = static_cast<std::size_t>(action);
    return index >= kGroupBegin && index <= kGroupEnd;
}
// 输入原提示行，输出已知提示的普通语言；仅整行相等才替换，路径和对象身份原样保留。
std::wstring PlainControlText(std::wstring text) {
    constexpr std::pair<const wchar_t*, const wchar_t*> terms[]{
        {L"只请求原写入/执行owner暂停当前已附加实例；受理不代表已停止。", L"请求当前写入或执行监控暂停已接入的目标；操作被接受不代表目标已经停止。"},
        {L"原owner尚未实际附加目标。", L"监控会话尚未实际接入目标。"},
        {L"已有在途控制、读取或API操作。", L"已有控制、读取或API操作等待完成。"},
        {L"原暂停请求Pending，等待实际回执，不重复暂停。", L"暂停请求等待处理，尚未确认停止，请勿重复暂停。"},
        {L"需要原绑定Armed，且没有Held停点、运行中步进或恢复责任。", L"需要目标已接入并设防，且没有已暂停目标、单步操作或恢复操作等待完成。"},
        {L"当前可请求pause/N；ManualPause可继续及转储，本批不提供步进或执行观测保存。", L"当前可请求暂停；手动暂停后可以继续或转储内存，不支持单步或执行观察保存。"},
        {L"采集成员绑定由原采集worker处理；暂停与清退使用原采集入口。", L"采集线程负责接入成员；暂停与结束监控请使用原采集入口。"},
        {L"范围来自原写入/执行页的内存起点及范围字节；相机冻结后读取并保存本次结果。", L"按原写入或执行页指定的内存起点及范围读取并保存本次结果。"},
        {L"本会话内存归档已阻断，请核对原页归档回执。", L"本会话无法继续归档内存，请查看原页的归档结果。"},
        {L"需原会话当前完整Held停点，且无在途控制或清退。", L"需要当前会话中已确认的完整暂停位置，且没有控制或清退操作等待完成。"},
        {L"主动暂停已受理，等待原生停止事件（Pending）", L"暂停请求已接受，等待实际停止事件"},
        {L"已主动暂停（ManualPause），可继续或读取完整停点内存", L"已手动暂停，可以继续或读取当前暂停目标的内存"}};
    std::size_t at = 0; // 逐行检查，不在路径、函数名或标识符内部替换词段。
    while (at < text.size()) {
        const auto end = text.find(L"\r\n", at);
        auto length = (end == std::wstring::npos ? text.size() : end) - at;
        for (const auto& [from, to] : terms) {
            if (std::wstring_view(text).substr(at, length) != from) continue;
            text.replace(at, length, to);
            length = std::char_traits<wchar_t>::length(to);
            break;
        }
        at += length + 2;
    }
    return text;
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
            const std::wstring reason = L"当前显示的采样与活动会话不匹配，请返回当前活动采样后操作。"; // 已发布归属才提示返回，未建会话保持原原因。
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
    HWND overview = nullptr, body = nullptr, floating = nullptr, tooltip = nullptr;
    HWND pinButton = nullptr, hideButton = nullptr, scopeButton = nullptr;
    std::array<HWND, kLightNativeControlActions> buttons{};
    std::array<std::wstring, kLightNativeControlActions> tips;
    std::wstring watchText;
    std::shared_ptr<LightNativeControlPort> port;
    std::shared_ptr<std::function<void()>> observer;
    bool retiring = false, destroying = false, pinned = false, pageVisible = false, userHidden = false;
    POINT position{};
    bool positioned = false;
    std::array<std::wstring, 3> chromeTips;

    std::vector<HWND> NavigationOrder() const {
        std::vector<HWND> order;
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
        if (!floating || retiring || !pageVisible || !::IsWindowVisible(overview)) return;
        userHidden = false;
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
                    ::SetWindowTextW(self->pinButton, self->pinned ? L"取消工具条置顶" : L"工具条置顶");
                    self->Refresh();
                } else if (id == kScope) {
                    RECT anchor{};
                    ::GetWindowRect(self->scopeButton, &anchor);
                    Ui::ShowPopupMenuForCommand(hwnd, {anchor.left, anchor.bottom}, {{1, self->watchText, false, false}});
                }
                else if (!self->retiring && id >= kFirstAction && id < kFirstAction + static_cast<int>(kLightNativeControlActions)) {
                    self->port->Submit(static_cast<Action>(id - kFirstAction));
                    self->Refresh();
                }
                return 0;
            }
            break;
        case WM_SIZE:
            if (hwnd == self->floating) self->Arrange();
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

    // 固定单排；独立工具窗不按页面宽度换行，也不占用结果区高度。
    void Arrange() {
        const int edge = Scale(6), gap = Scale(4), row = Scale(28);
        int x = Scale(18);
        for (const auto action : kWatchOrder) {
            const HWND button = buttons[static_cast<std::size_t>(action)];
            if (!button) continue;
            ::MoveWindow(button, x, edge, row, row, TRUE);
            x += row + gap;
            if (action == Action::Detach || action == Action::AddTarget) x += gap;
        }
        x += gap;
        for (const HWND button : {scopeButton, pinButton, hideButton}) {
            if (button) ::MoveWindow(button, x, edge, row, row, TRUE);
            x += row + gap;
        }
        if (tooltip) {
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
    }

    void SizeWindow() {
        if (!floating) return;
        const int row = Scale(28), gap = Scale(4);
        const int windowWidth = Scale(18) + static_cast<int>(kWatchOrder.size() + 3) * (row + gap) + 3 * gap + Scale(6);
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
        Arrange();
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
        const std::wstring nextWatch = watch.scope.empty() ? L"断点编辑：尚无实时会话" : watch.scope;
        const std::wstring nextGroup = group.scope.empty() ? L"本集合：请先在集合页配置实例" : group.scope;
        watchText = PlainControlText(nextWatch);
        for (std::size_t index = 0; index < buttons.size(); ++index) {
            if (!buttons[index]) continue;
            const bool preferExecution = static_cast<Action>(index) == Action::PauseAll && watch.attached;
            const bool isGroup = GroupAction(static_cast<Action>(index)) && !preferExecution;
            const bool thread = static_cast<Action>(index) == Action::PauseThread || static_cast<Action>(index) == Action::ResumeThread;
            const auto& state = TargetAction(static_cast<Action>(index)) ? targets : isGroup ? group : watch;
            const bool dump = static_cast<Action>(index) == Action::DumpMemory;
            const bool pause = static_cast<Action>(index) == Action::Pause || preferExecution;
            const bool stepOut = static_cast<Action>(index) == Action::StepOut;
            const bool enabled = !retiring && state.enabled[preferExecution ? kPause : index] &&
                (!dump || state.canDump) && (!stepOut || state.canStepOut) && (!pause || state.canPause);
            if (::IsWindowEnabled(buttons[index]) != static_cast<BOOL>(enabled)) ::EnableWindow(buttons[index], enabled);
            if (static_cast<Action>(index) == Action::PauseAll) {
                const auto label = preferExecution ? L"暂停本端会话" : kLabels[index];
                wchar_t current[64]{};
                ::GetWindowTextW(buttons[index], current, static_cast<int>(std::size(current)));
                if (std::wstring_view(current) != label) ::SetWindowTextW(buttons[index], label);
            }
            std::wstring tip = std::wstring(kLabels[index]) + L"\r\n" + kDescriptions[preferExecution ? kPause : index];
            tip += L"\r\n" + (thread ? targets.threadScope : static_cast<Action>(index) == Action::AddTarget ? targets.scope : isGroup ? nextGroup : nextWatch);
            if (dump) tip += L"\r\n" + (watch.dumpHint.empty() ? L"需要当前项目、已确认暂停的目标及有效内存范围。" : watch.dumpHint);
            if (pause) tip += L"\r\n" + (watch.pauseHint.empty() ?
                L"需要目标已经接入并设防，且当前没有暂停、单步或恢复操作尚待完成。" : watch.pauseHint);
            if (static_cast<Action>(index) == Action::PauseAll) tip += preferExecution
                ? L"\r\n只操作当前已接入的执行监控目标；不可操作时不会改为暂停整个集合。"
                : L"\r\n作用于原集合页的全部成员。";
            if (!thread && static_cast<Action>(index) != Action::AddTarget) tip += isGroup ? L"\r\n范围来自原集合页，与历史图选区无关。" :
                L"\r\n范围来自当前断点编辑或采集会话；查看历史记录不会获得控制该对象的权限。";
            if (!enabled && !thread) tip += L"\r\n当前不可操作：请核对目标、停止位置及是否仍有操作等待完成。";
            tip = PlainControlText(std::move(tip));
            if (tips[index] != tip) SetTip(buttons[index], tips[index], std::move(tip), tips[index].empty());
        }
        const std::array<std::wstring, 3> chrome{
            PlainControlText(L"当前作用范围\r\n" + nextWatch + L"\r\n" + (targets.scope.empty() ? L"尚未选择采集目标" : targets.scope)),
            pinned ? L"取消置顶；不改变监控状态" : L"工具条置顶；不改变监控状态",
            L"隐藏工具条（Esc）；采集和归档继续。切回分析页或使用原工具条键盘入口可重新显示。"};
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
    for (const auto name : {kFloatClass}) {
        type.lpszClassName = name;
        if (!::RegisterClassW(&type) && ::GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return false;
    }
    self.body = self.floating = ::CreateWindowExW(WS_EX_CONTROLPARENT | WS_EX_TOOLWINDOW, kFloatClass,
        L"行为分析控制", WS_POPUP | WS_CLIPCHILDREN,
        0, 0, 1, 1, ::GetAncestor(overview, GA_ROOT), nullptr, type.hInstance, &self);
    if (!self.body) return false;
    for (std::size_t index = 0; index < self.buttons.size(); ++index) {
        // 集合页已从真实导航撤销，工具条不再创建指向旧集合选区的动作。
        if (GroupAction(static_cast<Action>(index))) continue;
        self.buttons[index] = LightAnalysisIcon::Create(self.body, kFirstAction + static_cast<int>(index), kLabels[index], kGlyphs[index]);
        if (!self.buttons[index] || !::SetWindowSubclass(self.buttons[index], Impl::Navigate, 1, reinterpret_cast<DWORD_PTR>(&self))) return false;
    }
    self.scopeButton = LightAnalysisIcon::Create(self.body, kScope, L"当前作用范围", L"\uE946");
    self.pinButton = LightAnalysisIcon::Create(self.body, kPin, L"工具条置顶开关", L"\uE718");
    self.hideButton = LightAnalysisIcon::Create(self.body, kHide, L"隐藏工具条", L"\uE711");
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
    self.Refresh();
    self.SizeWindow();
    return true;
}

int LightNativeControlToolbar::Layout(int, int, int, int) {
    return 0; // 无页内工具条、作用域行或“浮出”占位。
}

void LightNativeControlToolbar::SetPageVisible(bool visible) {
    auto& self = *impl_;
    const bool returning = visible && !self.pageVisible;
    self.pageVisible = visible;
    if (!visible) { if (self.floating) ::ShowWindow(self.floating, SW_HIDE); }
    else if (returning || !self.userHidden) self.Show();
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
    else if (!impl_->userHidden) impl_->Show();
}
HWND LightNativeControlToolbar::Entry(bool reverse) const {
    impl_->Show();
    return impl_->Entry(reverse);
}
bool LightNativeControlToolbar::HandleCommand(WPARAM) {
    return false;
}

namespace {
constexpr wchar_t kOverviewClass[] = L"KswordLight.BehaviorAnalysisControlOverview";
constexpr UINT kAnalysisPageVisibility = WM_APP + 967, kRefreshToolbarVisibility = WM_APP + 968;
struct Overview {
    HWND hwnd = nullptr, content = nullptr;
    HWND analysisPage = nullptr;
    bool analysisShown = false;
    std::vector<HWND> visibilityHosts;
    LightNativeControlToolbar toolbar;
    std::shared_ptr<LightNativeControlPort> port;
    std::function<HWND(HWND, const RECT&)> createContent;
};

void RefreshToolbarVisibility(Overview& page) {
    page.toolbar.SetPageVisible(page.analysisShown && ::IsWindow(page.analysisPage) &&
        ::IsWindowVisible(page.analysisPage) && ::IsWindowVisible(page.hwnd) &&
        !::IsIconic(::GetAncestor(page.hwnd, GA_ROOT)));
}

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
        page->analysisPage = reinterpret_cast<HWND>(lp);
        page->analysisShown = wp != 0;
        // 输入真实分析页祖先链；仅订阅这些宿主，覆盖内部工作区隐藏而子页未收消息的路径。
        for (HWND host = ::GetParent(page->analysisPage); host; host = ::GetParent(host)) {
            if (host == hwnd || std::find(page->visibilityHosts.begin(), page->visibilityHosts.end(), host) != page->visibilityHosts.end()) continue;
            if (::SetWindowSubclass(host, VisibilityProc, reinterpret_cast<UINT_PTR>(hwnd), reinterpret_cast<DWORD_PTR>(hwnd)))
                page->visibilityHosts.push_back(host);
        }
        ::PostMessageW(hwnd, kRefreshToolbarVisibility, 0, 0); // ShowWindow完成后再读真实祖先可见性。
        return 0;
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
}

void NotifyLightNativeToolbarPage(HWND source, bool visible) {
    for (auto host = ::GetParent(source); host; host = ::GetParent(host)) {
        wchar_t name[96]{};
        if (::GetClassNameW(host, name, static_cast<int>(std::size(name))) && std::wstring_view(name) == kOverviewClass) {
            ::SendMessageW(host, kAnalysisPageVisibility, visible, reinterpret_cast<LPARAM>(source));
            return;
        }
    }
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
