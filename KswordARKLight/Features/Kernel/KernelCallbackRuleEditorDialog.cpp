#include "KernelCallbackRuleEditorDialog.h"

#include "../../Ui/Controls.h"
#include "../../Ui/Dpi.h"
#include "../../Ui/Theme.h"

#include <commctrl.h>

#include <algorithm>
#include <cstddef>
#include <cwchar>
#include <iterator>
#include <limits>

namespace Ksword::Features::Kernel {
namespace {

constexpr wchar_t kEditorClass[] = L"KswordARKLight.CallbackRuleEditor";
constexpr wchar_t kFormPaneClass[] = L"KswordARKLight.CallbackRuleEditorForm";

// 控件编号。保存和取消使用 IDOK / IDCANCEL，回车键和 Esc 键由 IsDialogMessageW 映射到它们。
constexpr int kActionComboId = 101;
constexpr int kMatchComboId = 102;
constexpr int kInitiatorEditId = 103;
constexpr int kTargetEditId = 104;
constexpr int kTimeoutEditId = 105;
constexpr int kDecisionComboId = 106;
constexpr int kHintTextId = 107;

// 表单与底部动作栏的尺寸、列位置，单位为 96 DPI 下的像素。
// 屏幕放得下时窗口正好容纳两者；放不下时表单滚动，动作栏始终可见。
constexpr int kClientWidth = 600;
constexpr int kFormHeight = 368;
constexpr int kActionBarHeight = 50;
constexpr int kScrollLine = 24;
constexpr int kFocusMargin = 8;
constexpr int kMargin = 14;
constexpr int kLabelWidth = 100;
constexpr int kFieldLeft = 122;
constexpr int kFieldWidth = kClientWidth - kFieldLeft - kMargin;

constexpr wchar_t kDefaultTimeoutText[] = L"5000";

// RuleAction 是动作选项，数值同时是 kActionOptions 的下标。
enum RuleAction : int {
    ActionLog = 0,
    ActionAllow,
    ActionDeny,
    ActionAsk,
    ActionStrip
};

// RuleMatch 是匹配模式选项，数值同时是 kMatchOptions 的下标。
enum RuleMatch : int {
    MatchWildcard = 0,
    MatchExact,
    MatchPrefix,
    MatchRegex
};

// RuleDecision 是询问超时后的决策选项。
enum RuleDecision : int {
    DecisionAllow = 0,
    DecisionDeny
};

// EditorOption 保存一个下拉选项的文字和说明。
struct EditorOption {
    const wchar_t* text;    // 选项文字，也是写回规则的字段值。
    const wchar_t* hint;    // 选中该项时显示的说明。
};

constexpr EditorOption kActionOptions[] = {
    { L"记录", L"命中后记录事件并放行，不再检查其余规则。" },
    { L"允许", L"命中后放行，不再检查其余规则。" },
    { L"拒绝", L"命中后阻止该操作。" },
    { L"询问用户", L"命中后等待你允许或拒绝，超时按超时决策处理。" },
    { L"降权拦截", L"命中后削减句柄权限，句柄仍可打开。" },
};

constexpr EditorOption kMatchOptions[] = {
    { L"通配", L"支持 * 和 ?，单独一个 * 匹配全部。字母需大写，盘符用 * 代替，例如 *\\NOTEPAD.EXE。" },
    { L"精确", L"整串相同才命中，* 按普通字符比较。需填写完整的内核路径。" },
    { L"前缀", L"以填写内容开头即命中，* 按普通字符比较。需填写内核路径的开头。" },
    { L"正则", L"只能搭配“询问用户”。驱动不筛选正则，会询问此类型的全部操作。" },
};

// FormPaneState 保存表单滚动区的内容尺寸和当前滚动位置，单位为实际像素。
struct FormPaneState {
    int contentWidth = 0;
    int contentHeight = 0;
    int offsetX = 0;
    int offsetY = 0;
};

// EditorLayout 是按屏幕工作区算出的窗口布局，单位为实际像素。
struct EditorLayout {
    RECT window{};              // 窗口的屏幕坐标。
    int clientWidth = 0;        // 客户区宽度，表单与动作栏共用。
    int formViewHeight = 0;     // 表单可见高度，动作栏紧接在它下方。
    bool verticalScroll = false;
    bool horizontalScroll = false;
};

// EditorState 保存一次编辑过程中的控件句柄和结果。
struct EditorState {
    FormPaneState form;
    HWND formPane = nullptr;        // 表单滚动区，字段都放在里面。
    CallbackRuleEditorValues* values = nullptr;
    std::wstring summary;
    HWND actionCombo = nullptr;
    HWND actionHint = nullptr;
    HWND matchCombo = nullptr;
    HWND matchHint = nullptr;
    HWND initiatorEdit = nullptr;
    HWND targetEdit = nullptr;
    HWND timeoutEdit = nullptr;
    HWND decisionCombo = nullptr;
    HWND timeoutHint = nullptr;
    HWND disabledOwner = nullptr;   // 对话框打开期间被停用的主窗口，恢复后清空。
    bool saved = false;
};

// RuleTypeText 返回回调类型名称，与规则页签标题一致。
const wchar_t* RuleTypeText(const int typeIndex) {
    switch (typeIndex) {
    case 0: return L"注册表";
    case 1: return L"进程创建";
    case 2: return L"线程创建";
    case 3: return L"镜像加载";
    case 4: return L"对象管理器";
    case 5: return L"文件系统微过滤器";
    default: return L"未知类型";
    }
}

// PatternHintText 说明两个匹配框各自比较什么内容，依据驱动各回调传入的目标文本。
const wchar_t* PatternHintText(const int typeIndex) {
    switch (typeIndex) {
    case 0: return L"发起程序填映像路径；目标填注册表键路径，形如 \\REGISTRY\\MACHINE\\SOFTWARE。"
        L"读写值、删除值和重命名键时，路径后会接上“\\名称”，覆盖整个键请用前缀或通配。";
    case 1: return L"发起程序填创建者的映像路径；目标填新进程的映像路径。";
    case 2: return L"发起程序填创建者的映像路径；目标填线程所属进程的映像路径。";
    case 3: return L"发起程序填加载者的映像路径；目标填被加载映像的路径。";
    case 4: return L"发起程序填打开句柄的程序路径；目标填被打开进程的映像路径。";
    case 5: return L"发起程序填映像路径；目标填文件路径，形如 \\Device\\HarddiskVolume3\\Users。";
    default: return L"";
    }
}

// SupportsAskUser 判断回调类型能否等待用户应答；只有注册表和文件系统微过滤器支持。
bool SupportsAskUser(const int typeIndex) {
    return typeIndex == 0 || typeIndex == 5;
}

// IsActionAllowed 判断动作是否适用于回调类型，规则与驱动加载规则时的检查一致。
bool IsActionAllowed(const int typeIndex, const int action) {
    if (action == ActionLog) {
        return true;
    }
    switch (typeIndex) {
    case 0:
    case 5:
        return action == ActionAllow || action == ActionDeny || action == ActionAsk;
    case 1:
        return action == ActionAllow || action == ActionDeny;
    case 4:
        return action == ActionAllow || action == ActionStrip;
    default:
        return false;
    }
}

// IsMatchAllowed 判断匹配模式是否适用于回调类型；正则只能用于可询问用户的类型。
bool IsMatchAllowed(const int typeIndex, const int match) {
    return match != MatchRegex || SupportsAskUser(typeIndex);
}

// ContainsText 判断 text 是否包含任意一个关键字。
bool ContainsText(const std::wstring& text, const wchar_t* chineseWord, const wchar_t* englishWord) {
    return text.find(chineseWord) != std::wstring::npos || text.find(englishWord) != std::wstring::npos;
}

// ActionFromText 识别规则中已有的动作文字；关键字和顺序与应用规则时的转换相同。
int ActionFromText(const std::wstring& text) {
    if (ContainsText(text, L"拒绝", L"Deny")) {
        return ActionDeny;
    }
    if (ContainsText(text, L"允许", L"Allow")) {
        return ActionAllow;
    }
    if (ContainsText(text, L"询问", L"Ask")) {
        return ActionAsk;
    }
    if (ContainsText(text, L"降权", L"Strip")) {
        return ActionStrip;
    }
    return ActionLog;
}

// MatchFromText 识别规则中已有的匹配模式文字；关键字和顺序与应用规则时的转换相同。
int MatchFromText(const std::wstring& text) {
    if (ContainsText(text, L"正则", L"Regex") || text.find(L"regex") != std::wstring::npos) {
        return MatchRegex;
    }
    if (ContainsText(text, L"通配", L"Wildcard") || text.find(L'*') != std::wstring::npos) {
        return MatchWildcard;
    }
    if (ContainsText(text, L"前缀", L"Prefix")) {
        return MatchPrefix;
    }
    if (ContainsText(text, L"精确", L"Exact")) {
        return MatchExact;
    }
    return MatchWildcard;
}

// DecisionFromText 识别规则中已有的超时决策文字，无法识别时按允许处理。
int DecisionFromText(const std::wstring& text) {
    return ContainsText(text, L"拒绝", L"Deny") ? DecisionDeny : DecisionAllow;
}

// ReadControlText 读取控件的完整文字；空控件返回空串。
std::wstring ReadControlText(HWND control) {
    const int length = control ? ::GetWindowTextLengthW(control) : 0;
    if (length <= 0) {
        return {};
    }
    std::wstring text(static_cast<std::size_t>(length), L'\0');
    const int copied = ::GetWindowTextW(control, text.data(), length + 1);
    text.resize(static_cast<std::size_t>(std::max(0, copied)));
    return text;
}

// AddOption 向下拉框追加一项，并把选项值存进该项；selected 为 true 时选中它。
void AddOption(HWND combo, const wchar_t* text, const int option, const bool selected) {
    const LRESULT index = ::SendMessageW(combo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(text));
    if (index < 0) {
        return;
    }
    ::SendMessageW(combo, CB_SETITEMDATA, static_cast<WPARAM>(index), static_cast<LPARAM>(option));
    if (selected) {
        ::SendMessageW(combo, CB_SETCURSEL, static_cast<WPARAM>(index), 0);
    }
}

// SelectedOption 返回下拉框当前选中的选项值，没有选中时返回 -1。
int SelectedOption(HWND combo) {
    const LRESULT selection = ::SendMessageW(combo, CB_GETCURSEL, 0, 0);
    if (selection < 0) {
        return -1;
    }
    return static_cast<int>(::SendMessageW(combo, CB_GETITEMDATA, static_cast<WPARAM>(selection), 0));
}

// CreateEditorChild 按 96 DPI 坐标创建一个子控件，坐标在这里换算成实际像素。
HWND CreateEditorChild(
    HWND parent,
    const DWORD exStyle,
    const wchar_t* className,
    const wchar_t* text,
    const DWORD style,
    const int controlId,
    const int x,
    const int y,
    const int width,
    const int height) {
    return ::CreateWindowExW(
        exStyle,
        className,
        text,
        WS_CHILD | WS_VISIBLE | style,
        Ksword::Ui::Scale(x),
        Ksword::Ui::Scale(y),
        Ksword::Ui::Scale(width),
        Ksword::Ui::Scale(height),
        parent,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(controlId)),
        ::GetModuleHandleW(nullptr),
        nullptr);
}

// CreateFieldLabel 创建左侧字段名，与同一行的输入控件垂直对齐。
void CreateFieldLabel(HWND parent, const wchar_t* text, const int x, const int rowTop, const int width) {
    CreateEditorChild(parent, 0, WC_STATICW, text, SS_LEFT | SS_NOPREFIX, 0, x, rowTop + 4, width, 18);
}

// CreateHint 创建字段下方的说明文字，内容过长时自动换行。
HWND CreateHint(HWND parent, const wchar_t* text, const int y, const int height) {
    return CreateEditorChild(parent, 0, WC_STATICW, text, SS_LEFT | SS_NOPREFIX,
        kHintTextId, kFieldLeft, y, kFieldWidth, height);
}

// RefreshDependentControls 按当前动作和匹配模式刷新说明，并启用或停用超时设置。
void RefreshDependentControls(const EditorState& state) {
    const int action = SelectedOption(state.actionCombo);
    const int match = SelectedOption(state.matchCombo);
    ::SetWindowTextW(state.actionHint, action >= 0
        ? kActionOptions[action].hint
        : L"原动作不适用于此类规则，请重新选择。");
    ::SetWindowTextW(state.matchHint, match >= 0
        ? kMatchOptions[match].hint
        : L"原匹配模式不适用于此类规则，请重新选择。");

    const bool askUser = action == ActionAsk;
    if (askUser) {
        const std::wstring timeoutText = ReadControlText(state.timeoutEdit);
        if (timeoutText.empty() || timeoutText == L"0") {
            ::SetWindowTextW(state.timeoutEdit, kDefaultTimeoutText);
        }
    }
    ::EnableWindow(state.timeoutEdit, askUser ? TRUE : FALSE);
    ::EnableWindow(state.decisionCombo, askUser ? TRUE : FALSE);
    ::SetWindowTextW(state.timeoutHint, askUser
        ? L"驱动最多等待 600000 毫秒。没有点击“接收待决策”时，直接采用超时决策。"
        : L"只有动作为“询问用户”时使用。");
}

// ScrollLimit 返回滚动区在指定方向上最多能滚动的像素数；bar 为 SB_VERT 或 SB_HORZ。
int ScrollLimit(HWND pane, const FormPaneState& form, const int bar) {
    RECT client{};
    ::GetClientRect(pane, &client);
    const int content = bar == SB_VERT ? form.contentHeight : form.contentWidth;
    const int viewport = bar == SB_VERT ? static_cast<int>(client.bottom) : static_cast<int>(client.right);
    return std::max(0, content - viewport);
}

// UpdateScrollBar 把内容尺寸、可见尺寸和当前位置写进滚动条；没有该方向滚动条时不做任何事。
void UpdateScrollBar(HWND pane, const FormPaneState& form, const int bar) {
    const LONG_PTR style = ::GetWindowLongPtrW(pane, GWL_STYLE);
    if ((style & (bar == SB_VERT ? WS_VSCROLL : WS_HSCROLL)) == 0) {
        return;
    }
    RECT client{};
    ::GetClientRect(pane, &client);
    SCROLLINFO info{};
    info.cbSize = sizeof(info);
    info.fMask = SIF_RANGE | SIF_PAGE | SIF_POS | SIF_DISABLENOSCROLL;
    info.nMin = 0;
    info.nMax = std::max(0, (bar == SB_VERT ? form.contentHeight : form.contentWidth) - 1);
    info.nPage = static_cast<UINT>(bar == SB_VERT ? client.bottom : client.right);
    info.nPos = bar == SB_VERT ? form.offsetY : form.offsetX;
    ::SetScrollInfo(pane, bar, &info, TRUE);
}

// ScrollFormTo 把表单滚动到指定位置，超出范围时取边界；子控件随内容一起移动。
void ScrollFormTo(HWND pane, FormPaneState& form, const int x, const int y) {
    const int targetX = std::min(std::max(0, x), ScrollLimit(pane, form, SB_HORZ));
    const int targetY = std::min(std::max(0, y), ScrollLimit(pane, form, SB_VERT));
    const int deltaX = form.offsetX - targetX;
    const int deltaY = form.offsetY - targetY;
    if (deltaX == 0 && deltaY == 0) {
        return;
    }
    form.offsetX = targetX;
    form.offsetY = targetY;
    ::ScrollWindowEx(pane, deltaX, deltaY, nullptr, nullptr, nullptr, nullptr,
        SW_SCROLLCHILDREN | SW_INVALIDATE | SW_ERASE);
    UpdateScrollBar(pane, form, SB_HORZ);
    UpdateScrollBar(pane, form, SB_VERT);
    ::UpdateWindow(pane);
}

// FieldRevealBottom 返回字段连同下方说明的底边，单位为 96 DPI 下的像素。
int FieldRevealBottom(const int controlId) {
    switch (controlId) {
    case kActionComboId: return 110;
    case kMatchComboId: return 180;
    case kInitiatorEditId:
    case kTargetEditId: return 296;
    case kTimeoutEditId:
    case kDecisionComboId: return 366;
    default: return 0;
    }
}

// ScrollChildIntoView 让获得焦点的输入控件连同字段名和说明一起可见，供 Tab 键切换和输入错误定位使用。
void ScrollChildIntoView(HWND pane, FormPaneState& form, HWND child) {
    RECT client{};
    RECT rect{};
    if (!::GetClientRect(pane, &client) || !::GetWindowRect(child, &rect)) {
        return;
    }
    ::MapWindowPoints(HWND_DESKTOP, pane, reinterpret_cast<POINT*>(&rect), 2);
    // 左边扩展到字段名，下边扩展到说明文字的末行。
    rect.left = std::min<LONG>(rect.left, Ksword::Ui::Scale(kMargin) - form.offsetX);
    rect.bottom = std::max<LONG>(rect.bottom,
        Ksword::Ui::Scale(FieldRevealBottom(::GetDlgCtrlID(child))) - form.offsetY);
    const int margin = Ksword::Ui::Scale(kFocusMargin);
    int moveX = 0;
    int moveY = 0;
    // 先保证右下边可见，再保证左上边可见；控件比可见区大时以左上角为准。
    if (rect.right + margin > client.right) {
        moveX = rect.right + margin - client.right;
    }
    if (rect.left - moveX < margin) {
        moveX = rect.left - margin;
    }
    if (rect.bottom + margin > client.bottom) {
        moveY = rect.bottom + margin - client.bottom;
    }
    if (rect.top - moveY < margin) {
        moveY = rect.top - margin;
    }
    ScrollFormTo(pane, form, form.offsetX + moveX, form.offsetY + moveY);
}

// ScrollFormByCommand 处理滚动条消息；command 为 SB_* 动作，bar 为 SB_VERT 或 SB_HORZ。
void ScrollFormByCommand(HWND pane, FormPaneState& form, const int bar, const int command) {
    SCROLLINFO info{};
    info.cbSize = sizeof(info);
    info.fMask = SIF_ALL;
    if (!::GetScrollInfo(pane, bar, &info)) {
        return;
    }
    const int line = Ksword::Ui::Scale(kScrollLine);
    const int page = std::max(line, static_cast<int>(info.nPage) - line);
    int position = bar == SB_VERT ? form.offsetY : form.offsetX;
    switch (command) {
    case SB_LINEUP: position -= line; break;
    case SB_LINEDOWN: position += line; break;
    case SB_PAGEUP: position -= page; break;
    case SB_PAGEDOWN: position += page; break;
    case SB_TOP: position = 0; break;
    case SB_BOTTOM: position = ScrollLimit(pane, form, bar); break;
    case SB_THUMBTRACK:
    case SB_THUMBPOSITION: position = info.nTrackPos; break;
    default: return;
    }
    if (bar == SB_VERT) {
        ScrollFormTo(pane, form, form.offsetX, position);
    } else {
        ScrollFormTo(pane, form, position, form.offsetY);
    }
}

// FormPaneProc 是表单滚动区的窗口过程：自己处理滚动，控件通知和配色请求转交给对话框。
LRESULT CALLBACK FormPaneProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam) {
    auto* form = reinterpret_cast<FormPaneState*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
        const auto* create = reinterpret_cast<const CREATESTRUCTW*>(lParam);
        form = create ? static_cast<FormPaneState*>(create->lpCreateParams) : nullptr;
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(form));
    }
    switch (message) {
    case WM_VSCROLL:
    case WM_HSCROLL:
        if (form) {
            ScrollFormByCommand(hwnd, *form, message == WM_VSCROLL ? SB_VERT : SB_HORZ, LOWORD(wParam));
        }
        return 0;
    case WM_MOUSEWHEEL:
        if (form && ScrollLimit(hwnd, *form, SB_VERT) > 0) {
            // 一格滚轮滚动三行；高精度滚轮按实际增量换算。
            const int distance = ::MulDiv(GET_WHEEL_DELTA_WPARAM(wParam),
                Ksword::Ui::Scale(kScrollLine) * 3, WHEEL_DELTA);
            ScrollFormTo(hwnd, *form, form->offsetX, form->offsetY - distance);
            return 0;
        }
        break;
    case WM_COMMAND:
        // 输入框和下拉框由键盘或程序取得焦点时滚动到可见位置，再把通知交给对话框。
        // 鼠标按下期间不滚动：控件会从指针下移开，松开时可能误选下拉项或多选文字。
        if (form && lParam != 0 && ::GetKeyState(VK_LBUTTON) >= 0 &&
            (HIWORD(wParam) == EN_SETFOCUS || HIWORD(wParam) == CBN_SETFOCUS)) {
            ScrollChildIntoView(hwnd, *form, reinterpret_cast<HWND>(lParam));
        }
        return ::SendMessageW(::GetParent(hwnd), message, wParam, lParam);
    case WM_CTLCOLORSTATIC:
    case WM_CTLCOLOREDIT:
        return ::SendMessageW(::GetParent(hwnd), message, wParam, lParam);
    case WM_NCDESTROY:
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        return 0;
    default:
        break;
    }
    return ::DefWindowProcW(hwnd, message, wParam, lParam);
}

// CreateFormPane 创建表单滚动区。WS_EX_CONTROLPARENT 让 Tab 键能进入其中的控件。
HWND CreateFormPane(HWND dialog, EditorState& state, const EditorLayout& layout) {
    state.form.contentWidth = Ksword::Ui::Scale(kClientWidth);
    state.form.contentHeight = Ksword::Ui::Scale(kFormHeight);
    const DWORD scrollStyle = (layout.verticalScroll ? WS_VSCROLL : 0UL) |
        (layout.horizontalScroll ? WS_HSCROLL : 0UL);
    HWND pane = ::CreateWindowExW(
        WS_EX_CONTROLPARENT,
        kFormPaneClass,
        L"",
        WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | scrollStyle,
        0,
        0,
        layout.clientWidth,
        layout.formViewHeight,
        dialog,
        nullptr,
        ::GetModuleHandleW(nullptr),
        &state.form);
    if (pane) {
        UpdateScrollBar(pane, state.form, SB_HORZ);
        UpdateScrollBar(pane, state.form, SB_VERT);
    }
    return pane;
}

// CreateEditorControls 创建全部控件并填入规则当前值。
// 字段放进可滚动的表单区，“保存规则”和“取消”固定在它下方；表单区创建失败时返回 false。
bool CreateEditorControls(HWND dialog, EditorState& state, const EditorLayout& layout) {
    HWND hwnd = CreateFormPane(dialog, state, layout);
    if (!hwnd) {
        return false;
    }
    state.formPane = hwnd;
    const CallbackRuleEditorValues& values = *state.values;
    // patternWidth：匹配框宽度。需要水平滚动时缩到可见宽度内，输入时字段名不会被滚出去。
    int patternWidth = kFieldWidth;
    if (layout.horizontalScroll) {
        const int visibleWidth = layout.clientWidth -
            (layout.verticalScroll ? ::GetSystemMetrics(SM_CXVSCROLL) : 0);
        const int logicalWidth = ::MulDiv(visibleWidth, kClientWidth, state.form.contentWidth);
        patternWidth = std::min(kFieldWidth, std::max(120, logicalWidth - kFieldLeft - kMargin));
    }
    const std::wstring summary = std::wstring(RuleTypeText(values.typeIndex)) + L" | " + state.summary;
    CreateEditorChild(hwnd, 0, WC_STATICW, summary.c_str(), SS_LEFT | SS_NOPREFIX | SS_ENDELLIPSIS,
        0, kMargin, 14, kClientWidth - kMargin * 2, 20);

    constexpr DWORD comboStyle = WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST | CBS_HASSTRINGS;
    CreateFieldLabel(hwnd, L"动作", kMargin, 44, kLabelWidth);
    state.actionCombo = CreateEditorChild(hwnd, 0, WC_COMBOBOXW, L"", comboStyle,
        kActionComboId, kFieldLeft, 44, 180, 200);
    const int currentAction = ActionFromText(values.action);
    for (int action = 0; action < static_cast<int>(std::size(kActionOptions)); ++action) {
        if (IsActionAllowed(values.typeIndex, action)) {
            AddOption(state.actionCombo, kActionOptions[action].text, action, action == currentAction);
        }
    }
    state.actionHint = CreateHint(hwnd, L"", 74, 18);
    CreateHint(hwnd, L"规则组和规则都按优先级数值从小到大匹配，只执行命中的第一条。", 92, 18);

    CreateFieldLabel(hwnd, L"匹配模式", kMargin, 116, kLabelWidth);
    state.matchCombo = CreateEditorChild(hwnd, 0, WC_COMBOBOXW, L"", comboStyle,
        kMatchComboId, kFieldLeft, 116, 180, 200);
    const int currentMatch = MatchFromText(values.matchMode);
    for (int match = 0; match < static_cast<int>(std::size(kMatchOptions)); ++match) {
        if (IsMatchAllowed(values.typeIndex, match)) {
            AddOption(state.matchCombo, kMatchOptions[match].text, match, match == currentMatch);
        }
    }
    state.matchHint = CreateHint(hwnd, L"", 146, 34);

    CreateFieldLabel(hwnd, L"发起程序匹配", kMargin, 186, kLabelWidth);
    state.initiatorEdit = CreateEditorChild(hwnd, WS_EX_CLIENTEDGE, WC_EDITW,
        values.initiatorPattern.empty() ? L"*" : values.initiatorPattern.c_str(),
        WS_TABSTOP | ES_AUTOHSCROLL, kInitiatorEditId, kFieldLeft, 186, patternWidth, 24);
    CreateFieldLabel(hwnd, L"目标程序匹配", kMargin, 218, kLabelWidth);
    state.targetEdit = CreateEditorChild(hwnd, WS_EX_CLIENTEDGE, WC_EDITW,
        values.targetPattern.empty() ? L"*" : values.targetPattern.c_str(),
        WS_TABSTOP | ES_AUTOHSCROLL, kTargetEditId, kFieldLeft, 218, patternWidth, 24);
    CreateHint(hwnd, PatternHintText(values.typeIndex), 246, 50);

    CreateFieldLabel(hwnd, L"超时毫秒", kMargin, 304, kLabelWidth);
    state.timeoutEdit = CreateEditorChild(hwnd, WS_EX_CLIENTEDGE, WC_EDITW,
        std::to_wstring(values.timeoutMs).c_str(),
        WS_TABSTOP | ES_AUTOHSCROLL | ES_NUMBER, kTimeoutEditId, kFieldLeft, 304, 110, 24);
    ::SendMessageW(state.timeoutEdit, EM_SETLIMITTEXT, 10, 0);
    CreateFieldLabel(hwnd, L"超时决策", 256, 304, 64);
    state.decisionCombo = CreateEditorChild(hwnd, 0, WC_COMBOBOXW, L"", comboStyle,
        kDecisionComboId, 324, 304, 110, 120);
    const int currentDecision = DecisionFromText(values.timeoutDefault);
    AddOption(state.decisionCombo, L"允许", DecisionAllow, currentDecision == DecisionAllow);
    AddOption(state.decisionCombo, L"拒绝", DecisionDeny, currentDecision == DecisionDeny);
    state.timeoutHint = CreateHint(hwnd, L"", 332, 34);

    // 动作栏的按钮靠窗口右侧排列，不随表单滚动。
    const int buttonTop = layout.formViewHeight + Ksword::Ui::Scale(8);
    HWND saveButton = Ksword::Ui::CreateButton(dialog, IDOK, L"保存规则",
        layout.clientWidth - Ksword::Ui::Scale(kMargin + 80 + 8 + 96), buttonTop,
        Ksword::Ui::Scale(96), Ksword::Ui::Scale(28));
    ::SendMessageW(saveButton, BM_SETSTYLE, BS_DEFPUSHBUTTON, TRUE);
    Ksword::Ui::CreateButton(dialog, IDCANCEL, L"取消",
        layout.clientWidth - Ksword::Ui::Scale(kMargin + 80), buttonTop,
        Ksword::Ui::Scale(80), Ksword::Ui::Scale(28));

    Ksword::Ui::SetWindowFontRecursive(dialog);
    RefreshDependentControls(state);
    return true;
}

// ShowInputError 提示一项输入错误，并把焦点放回需要修改的控件。
void ShowInputError(HWND hwnd, const wchar_t* text, HWND control) {
    ::MessageBoxW(hwnd, text, L"规则未保存", MB_OK | MB_ICONWARNING);
    ::SetFocus(control);
}

// ConfirmSave 说明保存后的后果并询问是否继续；默认按钮为“否”。
bool ConfirmSave(HWND hwnd, const std::wstring& text, HWND control) {
    if (::MessageBoxW(hwnd, text.c_str(), L"保存规则", MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING) == IDYES) {
        return true;
    }
    ::SetFocus(control);
    return false;
}

// ParseTimeout 解析询问超时；只接受 1 到 32 位无符号整数上限之间的十进制整数。
bool ParseTimeout(const std::wstring& text, std::uint32_t& timeoutMs) {
    if (text.empty() || text.size() > 10U || text.find_first_not_of(L"0123456789") != std::wstring::npos) {
        return false;
    }
    const unsigned long long value = std::wcstoull(text.c_str(), nullptr, 10);
    if (value == 0ULL || value > (std::numeric_limits<std::uint32_t>::max)()) {
        return false;
    }
    timeoutMs = static_cast<std::uint32_t>(value);
    return true;
}

// ReadPattern 读取匹配框；留空与填 * 相同，与应用规则时的处理一致。
std::wstring ReadPattern(HWND control) {
    std::wstring pattern = ReadControlText(control);
    if (pattern.empty()) {
        pattern = L"*";
    }
    return pattern;
}

// IsMatchAllPattern 判断匹配内容是否只由 * 组成。
bool IsMatchAllPattern(const std::wstring& pattern) {
    return pattern.find_first_not_of(L'*') == std::wstring::npos;
}

// ToUpperPattern 把匹配内容转换为大写；驱动按大写字母比较通配规则。
std::wstring ToUpperPattern(std::wstring pattern) {
    if (!pattern.empty()) {
        ::CharUpperBuffW(pattern.data(), static_cast<DWORD>(pattern.size()));
    }
    return pattern;
}

// MatchAllWarningText 返回规则覆盖此类型全部操作时的后果；不影响系统的动作返回空指针。
// decision 是超时决策，只在动作为“询问用户”时使用：驱动没有接收者可通知时直接采用它。
const wchar_t* MatchAllWarningText(const int action, const int decision) {
    switch (action) {
    case ActionDeny:
        return L"此规则匹配该类型的全部操作，应用后会全部阻止，系统可能无法正常使用。\n\n仍要保存此规则？";
    case ActionStrip:
        return L"此规则匹配全部进程，应用后会削减所有进程和线程句柄的权限，程序可能无法正常工作。\n\n仍要保存此规则？";
    case ActionAsk:
        if (decision == DecisionDeny) {
            return L"此规则匹配该类型的全部操作。应用后，没有点击“接收待决策”时会全部阻止；"
                L"点击后每次操作都等待应答，超时即阻止。系统可能无法正常使用。\n\n仍要保存此规则？";
        }
        return L"此规则匹配该类型的全部操作。应用并点击“接收待决策”后，每次操作都会等待应答，"
            L"系统可能变慢或卡住。\n\n仍要保存此规则？";
    default:
        return nullptr;
    }
}

// SaveEditorValues 校验输入并写回规则字段；校验失败或用户返回修改时返回 false。
bool SaveEditorValues(HWND hwnd, const EditorState& state) {
    const int action = SelectedOption(state.actionCombo);
    if (action < 0) {
        ShowInputError(hwnd, L"没有选择动作，请选择一个动作。", state.actionCombo);
        return false;
    }
    const int match = SelectedOption(state.matchCombo);
    if (match < 0) {
        ShowInputError(hwnd, L"没有选择匹配模式，请选择一种匹配模式。", state.matchCombo);
        return false;
    }
    if (match == MatchRegex && action != ActionAsk) {
        ShowInputError(hwnd, L"正则匹配只能搭配“询问用户”，请更换动作或匹配模式。", state.matchCombo);
        return false;
    }

    CallbackRuleEditorValues edited = *state.values;
    const int decision = SelectedOption(state.decisionCombo);
    if (action == ActionAsk) {
        if (!ParseTimeout(ReadControlText(state.timeoutEdit), edited.timeoutMs)) {
            ShowInputError(hwnd, L"超时毫秒无效，请填写 1 到 4294967295 之间的整数。", state.timeoutEdit);
            return false;
        }
        edited.timeoutDefault = decision == DecisionDeny ? L"拒绝" : L"允许";
    }
    edited.action = kActionOptions[action].text;
    edited.matchMode = kMatchOptions[match].text;
    edited.initiatorPattern = ReadPattern(state.initiatorEdit);
    edited.targetPattern = ReadPattern(state.targetEdit);

    const bool initiatorMatchesAll = IsMatchAllPattern(edited.initiatorPattern);
    const bool targetMatchesAll = IsMatchAllPattern(edited.targetPattern);
    if ((match == MatchExact || match == MatchPrefix) && (initiatorMatchesAll || targetMatchesAll)) {
        if (!ConfirmSave(hwnd,
                L"精确和前缀匹配把 * 当作普通字符，此规则不会命中任何操作。\n\n仍要保存此规则？",
                initiatorMatchesAll ? state.initiatorEdit : state.targetEdit)) {
            return false;
        }
    }
    if (match == MatchWildcard) {
        const std::wstring upperInitiator = ToUpperPattern(edited.initiatorPattern);
        const std::wstring upperTarget = ToUpperPattern(edited.targetPattern);
        const bool initiatorChanged = upperInitiator != edited.initiatorPattern;
        if (initiatorChanged || upperTarget != edited.targetPattern) {
            if (!ConfirmSave(hwnd,
                    L"通配匹配只识别大写字母，含小写字母的规则不会命中。\n\n是否改为大写并保存？",
                    initiatorChanged ? state.initiatorEdit : state.targetEdit)) {
                return false;
            }
            edited.initiatorPattern = upperInitiator;
            edited.targetPattern = upperTarget;
        }
    }
    const bool matchesEverything = match == MatchRegex ||
        (match == MatchWildcard && initiatorMatchesAll && targetMatchesAll);
    const wchar_t* warning = matchesEverything ? MatchAllWarningText(action, decision) : nullptr;
    if (warning != nullptr && !ConfirmSave(hwnd, warning, state.targetEdit)) {
        return false;
    }

    *state.values = edited;
    return true;
}

// EnableOwner 恢复被停用的主窗口；没有停用或已经恢复时不做任何事。
void EnableOwner(EditorState& state) {
    if (state.disabledOwner != nullptr) {
        ::EnableWindow(state.disabledOwner, TRUE);
        state.disabledOwner = nullptr;
    }
}

// CloseEditor 先恢复主窗口再销毁对话框。
// 主窗口此时可以接收激活，系统会把前台交还给它，不会切换到其他程序。
void CloseEditor(HWND hwnd, EditorState& state) {
    EnableOwner(state);
    ::DestroyWindow(hwnd);
}

LRESULT CALLBACK EditorWindowProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam) {
    auto* state = reinterpret_cast<EditorState*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
        const auto* create = reinterpret_cast<const CREATESTRUCTW*>(lParam);
        state = create ? static_cast<EditorState*>(create->lpCreateParams) : nullptr;
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(state));
    }
    switch (message) {
    case WM_CREATE:
        // 控件在窗口建好、量出边框尺寸之后再创建，见 ShowCallbackRuleEditor。
        return state ? 0 : -1;
    case WM_COMMAND:
        if (!state) {
            break;
        }
        switch (LOWORD(wParam)) {
        case kActionComboId:
        case kMatchComboId:
            if (HIWORD(wParam) == CBN_SELCHANGE) {
                RefreshDependentControls(*state);
            }
            return 0;
        case IDOK:
            if (SaveEditorValues(hwnd, *state)) {
                state->saved = true;
                CloseEditor(hwnd, *state);
            }
            return 0;
        case IDCANCEL:
            CloseEditor(hwnd, *state);
            return 0;
        default:
            break;
        }
        break;
    case WM_CLOSE:
        if (!state) {
            break;
        }
        CloseEditor(hwnd, *state);
        return 0;
    case WM_CTLCOLORSTATIC: {
        // 停用的输入框也会发送此消息，PaintLabelBackground 只处理文字标签，其余交给系统绘制。
        HWND child = reinterpret_cast<HWND>(lParam);
        const COLORREF textColor = ::GetDlgCtrlID(child) == kHintTextId
            ? Ksword::Ui::AppTheme().mutedTextColor
            : Ksword::Ui::AppTheme().textColor;
        const LRESULT labelBrush = Ksword::Ui::PaintLabelBackground(reinterpret_cast<HDC>(wParam), child,
            Ksword::Ui::AppTheme().windowBrush(), textColor);
        if (labelBrush != 0) {
            return labelBrush;
        }
        break;
    }
    case WM_CTLCOLOREDIT:
        ::SetBkColor(reinterpret_cast<HDC>(wParam), Ksword::Ui::AppTheme().panelColor);
        ::SetTextColor(reinterpret_cast<HDC>(wParam), Ksword::Ui::AppTheme().textColor);
        return reinterpret_cast<LRESULT>(Ksword::Ui::AppTheme().panelBrush());
    case WM_NCDESTROY:
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        return 0;
    default:
        break;
    }
    return ::DefWindowProcW(hwnd, message, wParam, lParam);
}

// WorkAreaFor 返回主窗口所在屏幕的工作区；没有主窗口或查询失败时取主屏幕的工作区。
RECT WorkAreaFor(HWND owner) {
    MONITORINFO monitor{};
    monitor.cbSize = sizeof(monitor);
    if (owner && ::GetMonitorInfoW(::MonitorFromWindow(owner, MONITOR_DEFAULTTONEAREST), &monitor)) {
        return monitor.rcWork;
    }
    RECT work{ 0, 0, ::GetSystemMetrics(SM_CXSCREEN), ::GetSystemMetrics(SM_CYSCREEN) };
    ::SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    return work;
}

// CenteredStart 返回居中后的起点，并保证长度为 length 的窗口落在 [workStart, workEnd] 之内。
int CenteredStart(const int ownerStart, const int ownerEnd, const int workStart, const int workEnd, const int length) {
    const int centered = ownerStart + (ownerEnd - ownerStart - length) / 2;
    return std::max(workStart, std::min(centered, workEnd - length));
}

// ComputeEditorLayout 按工作区计算窗口布局。
// dialog 已创建但还没有显示，用它量出当前显示缩放下的实际边框尺寸；owner 可以为空。
EditorLayout ComputeEditorLayout(HWND dialog, HWND owner) {
    const RECT work = WorkAreaFor(owner);
    RECT windowRect{};
    RECT clientRect{};
    ::GetWindowRect(dialog, &windowRect);
    ::GetClientRect(dialog, &clientRect);
    const int frameWidth = static_cast<int>((windowRect.right - windowRect.left) - clientRect.right);
    const int frameHeight = static_cast<int>((windowRect.bottom - windowRect.top) - clientRect.bottom);

    const int formWidth = Ksword::Ui::Scale(kClientWidth);
    const int formHeight = Ksword::Ui::Scale(kFormHeight);
    const int actionHeight = Ksword::Ui::Scale(kActionBarHeight);
    const int barWidth = ::GetSystemMetrics(SM_CXVSCROLL);
    const int barHeight = ::GetSystemMetrics(SM_CYHSCROLL);
    const int maxClientWidth = std::max(1, static_cast<int>(work.right - work.left) - frameWidth);
    const int maxFormHeight = std::max(1, static_cast<int>(work.bottom - work.top) - frameHeight - actionHeight);

    EditorLayout layout;
    // 一个方向的滚动条会占用另一个方向的空间，出现水平滚动条后要重新判断垂直方向。
    layout.verticalScroll = formHeight > maxFormHeight;
    layout.horizontalScroll = formWidth + (layout.verticalScroll ? barWidth : 0) > maxClientWidth;
    if (layout.horizontalScroll && !layout.verticalScroll) {
        layout.verticalScroll = formHeight + barHeight > maxFormHeight;
    }
    layout.clientWidth = std::min(maxClientWidth, formWidth + (layout.verticalScroll ? barWidth : 0));
    layout.formViewHeight = std::min(maxFormHeight, formHeight + (layout.horizontalScroll ? barHeight : 0));

    RECT ownerRect = work;
    if (owner) {
        ::GetWindowRect(owner, &ownerRect);
    }
    const int width = layout.clientWidth + frameWidth;
    const int height = layout.formViewHeight + actionHeight + frameHeight;
    layout.window.left = CenteredStart(ownerRect.left, ownerRect.right, work.left, work.right, width);
    layout.window.top = CenteredStart(ownerRect.top, ownerRect.bottom, work.top, work.bottom, height);
    layout.window.right = layout.window.left + width;
    layout.window.bottom = layout.window.top + height;
    return layout;
}

// RegisterFormPaneClass 注册表单滚动区的窗口类；重复注册视为成功。
bool RegisterFormPaneClass() {
    WNDCLASSW windowClass{};
    windowClass.lpfnWndProc = FormPaneProc;
    windowClass.hInstance = ::GetModuleHandleW(nullptr);
    windowClass.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    windowClass.hbrBackground = Ksword::Ui::AppTheme().windowBrush();
    windowClass.lpszClassName = kFormPaneClass;
    if (::RegisterClassW(&windowClass)) {
        return true;
    }
    return ::GetLastError() == ERROR_CLASS_ALREADY_EXISTS;
}

// RegisterEditorClass 注册对话框窗口类；重复注册视为成功。
bool RegisterEditorClass() {
    WNDCLASSW windowClass{};
    windowClass.lpfnWndProc = EditorWindowProc;
    windowClass.hInstance = ::GetModuleHandleW(nullptr);
    windowClass.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    windowClass.hbrBackground = Ksword::Ui::AppTheme().windowBrush();
    windowClass.lpszClassName = kEditorClass;
    if (::RegisterClassW(&windowClass)) {
        return true;
    }
    return ::GetLastError() == ERROR_CLASS_ALREADY_EXISTS;
}

// RouteWheelToForm 处理发给对话框的滚轮消息，返回 true 表示消息已处理。
// 表单可滚动时滚动表单，否则忽略落在收起下拉框上的滚轮：它会切换选项，容易误改规则。
// 有下拉列表展开时不处理，由列表自己滚动。
bool RouteWheelToForm(HWND dialog, const EditorState& state, const MSG& message) {
    if (message.message != WM_MOUSEWHEEL ||
        (message.hwnd != dialog && !::IsChild(dialog, message.hwnd))) {
        return false;
    }
    bool targetsCombo = false;
    for (HWND combo : { state.actionCombo, state.matchCombo, state.decisionCombo }) {
        if (::SendMessageW(combo, CB_GETDROPPEDSTATE, 0, 0) != 0) {
            return false;
        }
        targetsCombo = targetsCombo || message.hwnd == combo;
    }
    if (ScrollLimit(state.formPane, state.form, SB_VERT) > 0) {
        ::SendMessageW(state.formPane, WM_MOUSEWHEEL, message.wParam, message.lParam);
        return true;
    }
    return targetsCombo;
}

} // namespace

bool ShowCallbackRuleEditor(
    HWND parent,
    const std::wstring& title,
    const std::wstring& ruleSummary,
    CallbackRuleEditorValues& values) {
    if (!RegisterEditorClass() || !RegisterFormPaneClass()) {
        return false;
    }
    EditorState state;
    state.values = &values;
    state.summary = ruleSummary;

    HWND owner = parent ? ::GetAncestor(parent, GA_ROOT) : nullptr;
    constexpr DWORD style = WS_POPUP | WS_CAPTION | WS_SYSMENU;
    constexpr DWORD exStyle = WS_EX_DLGMODALFRAME;
    // 先在主窗口所在屏幕创建隐藏窗口，量出边框后再确定最终大小和位置。
    const RECT work = WorkAreaFor(owner);
    HWND dialog = ::CreateWindowExW(
        exStyle,
        kEditorClass,
        title.c_str(),
        style,
        work.left,
        work.top,
        Ksword::Ui::Scale(kClientWidth),
        Ksword::Ui::Scale(kFormHeight + kActionBarHeight),
        owner,
        nullptr,
        ::GetModuleHandleW(nullptr),
        &state);
    if (!dialog) {
        return false;
    }
    const EditorLayout layout = ComputeEditorLayout(dialog, owner);
    ::SetWindowPos(dialog, nullptr, layout.window.left, layout.window.top,
        layout.window.right - layout.window.left, layout.window.bottom - layout.window.top,
        SWP_NOZORDER | SWP_NOACTIVATE);
    if (!CreateEditorControls(dialog, state, layout)) {
        ::DestroyWindow(dialog);
        return false;
    }

    if (owner && ::IsWindowEnabled(owner) != FALSE) {
        ::EnableWindow(owner, FALSE);
        state.disabledOwner = owner;
    }
    ::ShowWindow(dialog, SW_SHOW);
    ::UpdateWindow(dialog);
    ::SetFocus(state.actionCombo);

    MSG message{};
    bool sawQuit = false;
    int quitCode = 0;
    while (::IsWindow(dialog)) {
        const BOOL result = ::GetMessageW(&message, nullptr, 0, 0);
        if (result <= 0) {
            if (result == 0) {
                sawQuit = true;
                quitCode = static_cast<int>(message.wParam);
            }
            break;
        }
        if (RouteWheelToForm(dialog, state, message)) {
            continue;
        }
        if (!::IsDialogMessageW(dialog, &message)) {
            ::TranslateMessage(&message);
            ::DispatchMessageW(&message);
        }
    }
    if (::IsWindow(dialog)) {
        CloseEditor(dialog, state);
    }
    EnableOwner(state);
    if (sawQuit) {
        ::PostQuitMessage(quitCode);
        return false;
    }
    return state.saved;
}

} // namespace Ksword::Features::Kernel
