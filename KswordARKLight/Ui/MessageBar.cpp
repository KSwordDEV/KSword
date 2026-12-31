#include "MessageBar.h"

#include "Controls.h"
#include "Dpi.h"
#include "ExportUtil.h"
#include "IconButton.h"
#include "MenuUtil.h"
#include "Theme.h"

#include <commctrl.h>
#include <windowsx.h>

#include <algorithm>
#include <memory>

namespace Ksword::Ui {
namespace {

// kMessageBarClass 是消息条窗口类名。
constexpr wchar_t kMessageBarClass[] = L"KswordARKLight.MessageBar";
// 内部子控件编号。
constexpr int kActionButtonId = 1;
constexpr int kCloseButtonId = 2;
// kTextToolId 是文字区域悬停提示的工具编号。
constexpr UINT_PTR kTextToolId = 1;
// kCopyMenuId 是右键菜单“复制消息”的命令编号。
constexpr UINT kCopyMenuId = 1;
// kSuccessColor / kWarningColor 是成功与警告的强调色（主题里没有这两种，按浅色主题取中等饱和度）。
constexpr COLORREF kSuccessColor = RGB(46, 125, 50);
constexpr COLORREF kWarningColor = RGB(176, 112, 0);

// MessageBarCreateParams 是传给 WM_NCCREATE 的创建参数。
struct MessageBarCreateParams {
    int id = 0; // 控件 ID。
};

// MessageBarState 是消息条实例状态，WM_NCCREATE 分配、WM_NCDESTROY 释放。
struct MessageBarState {
    HWND hwnd = nullptr;           // 消息条自身。
    HWND actionButton = nullptr;   // 可选动作按钮。
    HWND closeButton = nullptr;    // 关闭按钮。
    HWND tooltip = nullptr;        // 悬停提示。
    int notifyId = 0;              // 控件 ID（用于可见性通知）。
    MessageBarContent content;     // 当前消息。
    bool shown = false;            // 当前是否显示。
    RECT textRect{};               // 文字区域（最近一次布局）。
    std::wstring tipText;          // 文字提示缓冲。
};

// StateFromWindow 取出窗口状态。
MessageBarState* StateFromWindow(HWND hwnd)
{
    return hwnd ? reinterpret_cast<MessageBarState*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA)) : nullptr;
}

// LevelColor 返回级别对应的强调色。
COLORREF LevelColor(const MessageLevel level)
{
    switch (level) {
    case MessageLevel::Success:
        return kSuccessColor;
    case MessageLevel::Warning:
        return kWarningColor;
    case MessageLevel::Error:
        return AppTheme().dangerColor;
    case MessageLevel::Info:
        break;
    }
    return AppTheme().accentColor;
}

// LevelGlyph 返回级别对应的图标字形。
const wchar_t* LevelGlyph(const MessageLevel level)
{
    switch (level) {
    case MessageLevel::Success:
        return kGlyphSuccess;
    case MessageLevel::Warning:
        return kGlyphWarning;
    case MessageLevel::Error:
        return kGlyphError;
    case MessageLevel::Info:
        break;
    }
    return kGlyphInfo;
}

// BlendColor 按比例混合两种颜色；amount 为 0 时返回 base，为 1 时返回 tint。
COLORREF BlendColor(const COLORREF base, const COLORREF tint, const double amount)
{
    const auto mix = [amount](const BYTE from, const BYTE to) {
        return static_cast<BYTE>(static_cast<double>(from) + (static_cast<double>(to) - static_cast<double>(from)) * amount);
    };
    return RGB(mix(GetRValue(base), GetRValue(tint)), mix(GetGValue(base), GetGValue(tint)), mix(GetBValue(base), GetBValue(tint)));
}

// NotifyVisibility 通知父窗口消息条显示状态变化，便于重新布局。
void NotifyVisibility(const MessageBarState& state)
{
    HWND parent = ::GetParent(state.hwnd); // 业务页面。
    if (parent && state.notifyId != 0) {
        ::SendMessageW(parent, WM_COMMAND, MAKEWPARAM(state.notifyId, kMessageBarVisibilityChanged),
            reinterpret_cast<LPARAM>(state.hwnd));
    }
}

// Layout 摆放动作按钮与关闭按钮，并计算文字区域。
void Layout(MessageBarState& state)
{
    RECT client{}; // 消息条客户区。
    ::GetClientRect(state.hwnd, &client);
    const int height = static_cast<int>(client.bottom - client.top); // 消息条高度。
    const int margin = Scale(3);                                     // 按钮上下留白。
    const int buttonHeight = (std::max)(1, height - margin * 2);     // 按钮高度。
    int right = static_cast<int>(client.right) - margin;             // 从右向左摆放的游标。

    // 关闭按钮：正方形，最右侧。
    if (state.closeButton) {
        if (state.content.closable) {
            right -= buttonHeight;
            ::MoveWindow(state.closeButton, right, margin, buttonHeight, buttonHeight, TRUE);
            ::ShowWindow(state.closeButton, SW_SHOW);
            right -= Scale(6);
        } else {
            ::ShowWindow(state.closeButton, SW_HIDE);
        }
    }
    // 动作按钮：按文字宽度，位于关闭按钮左侧。
    if (state.actionButton) {
        if (state.content.actionCommandId != 0 && !state.content.actionText.empty()) {
            HDC dc = ::GetDC(state.hwnd);
            HGDIOBJ oldFont = ::SelectObject(dc, SystemUIFont());
            SIZE size{}; // 动作文字尺寸。
            ::GetTextExtentPoint32W(dc, state.content.actionText.c_str(), static_cast<int>(state.content.actionText.size()), &size);
            ::SelectObject(dc, oldFont);
            ::ReleaseDC(state.hwnd, dc);
            const int width = (std::max)(Scale(64), static_cast<int>(size.cx) + Scale(24)); // 按钮宽度。
            right -= width;
            ::SetWindowTextW(state.actionButton, state.content.actionText.c_str());
            ::MoveWindow(state.actionButton, right, margin, width, buttonHeight, TRUE);
            ::ShowWindow(state.actionButton, SW_SHOW);
            right -= Scale(8);
        } else {
            ::ShowWindow(state.actionButton, SW_HIDE);
        }
    }
    // 文字：图标之后到按钮之前。
    state.textRect = RECT{ Scale(34), 0, (std::max)(Scale(34), right), height };
    if (state.tooltip) {
        TOOLINFOW tool{};
        tool.cbSize = sizeof(tool);
        tool.hwnd = state.hwnd;
        tool.uId = kTextToolId;
        tool.rect = state.textRect;
        ::SendMessageW(state.tooltip, TTM_NEWTOOLRECTW, 0, reinterpret_cast<LPARAM>(&tool));
    }
}

// Paint 绘制底色、左侧色条、级别图标与文字。
void Paint(const MessageBarState& state, HDC dc)
{
    RECT client{}; // 消息条客户区。
    ::GetClientRect(state.hwnd, &client);
    const COLORREF accent = LevelColor(state.content.level);                          // 级别强调色。
    const COLORREF background = BlendColor(AppTheme().panelColor, accent, 0.12);      // 浅色底。
    HBRUSH fill = ::CreateSolidBrush(background);
    ::FillRect(dc, &client, fill);
    ::DeleteObject(fill);

    // 左侧 3 像素色条，让级别在余光里也能分辨。
    RECT stripe{ client.left, client.top, client.left + Scale(3), client.bottom };
    HBRUSH stripeBrush = ::CreateSolidBrush(accent);
    ::FillRect(dc, &stripe, stripeBrush);
    ::DeleteObject(stripeBrush);

    // 级别图标。
    RECT glyphRect{ Scale(10), client.top, Scale(30), client.bottom };
    DrawTextLine(dc, LevelGlyph(state.content.level), glyphRect, accent, IconGlyphFont(),
        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

    // 文字：单行截断，完整内容在悬停提示和右键复制里。
    DrawTextLine(dc, state.content.text, state.textRect, AppTheme().textColor, SystemUIFont(),
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
}

// ShowContextMenu 右键菜单：复制消息全文（错误码等可直接粘贴给别人）。
void ShowContextMenu(MessageBarState& state, POINT screenPoint)
{
    if (screenPoint.x == -1 && screenPoint.y == -1) {
        RECT rect{}; // 键盘呼出菜单时以控件左上角为锚点。
        ::GetWindowRect(state.hwnd, &rect);
        screenPoint = POINT{ rect.left + Scale(16), rect.top + Scale(16) };
    }
    std::vector<PopupMenuItem> items;
    items.push_back(MakeMenuItem(kCopyMenuId, L"复制消息", !state.content.text.empty(), L"没有消息"));
    const UINT command = ShowPopupMenuForCommand(state.hwnd, screenPoint, items);
    if (command == kCopyMenuId) {
        CopyTextToClipboard(state.hwnd, state.content.text, L"页内消息");
    }
}

// MessageBarProc 是消息条窗口过程。
LRESULT CALLBACK MessageBarProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam)
{
    MessageBarState* state = StateFromWindow(hwnd);
    switch (message) {
    case WM_NCCREATE: {
        const auto* create = reinterpret_cast<const CREATESTRUCTW*>(lParam);
        const auto* params = create ? static_cast<const MessageBarCreateParams*>(create->lpCreateParams) : nullptr;
        if (!params) {
            return FALSE;
        }
        auto owned = std::make_unique<MessageBarState>();
        owned->hwnd = hwnd;
        owned->notifyId = params->id;
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(owned.release()));
        break;
    }
    case WM_CREATE:
        if (state) {
            state->tooltip = CreateToolTipHost(hwnd);
            state->closeButton = CreateIconButton(hwnd, kCloseButtonId, kGlyphClose, L"关闭此消息", state->tooltip,
                0, 0, Scale(22), Scale(22));
            state->actionButton = ::CreateWindowExW(0, L"BUTTON", L"", WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON,
                0, 0, 0, 0, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kActionButtonId)),
                ::GetModuleHandleW(nullptr), nullptr);
            if (state->actionButton) {
                ::SendMessageW(state->actionButton, WM_SETFONT, reinterpret_cast<WPARAM>(SystemUIFont()), TRUE);
            }
            // 文字区域提示：内容由 TTN_GETDISPINFO 现取。
            if (state->tooltip) {
                TOOLINFOW tool{};
                tool.cbSize = sizeof(tool);
                tool.uFlags = TTF_SUBCLASS;
                tool.hwnd = hwnd;
                tool.uId = kTextToolId;
                tool.lpszText = LPSTR_TEXTCALLBACKW;
                ::SendMessageW(state->tooltip, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&tool));
            }
        }
        return 0;
    case WM_SIZE:
        if (state) {
            Layout(*state);
            ::InvalidateRect(hwnd, nullptr, TRUE);
        }
        return 0;
    case WM_COMMAND:
        if (state && HIWORD(wParam) == BN_CLICKED) {
            if (LOWORD(wParam) == kCloseButtonId) {
                HideMessageBar(hwnd);
                return 0;
            }
            if (LOWORD(wParam) == kActionButtonId && state->content.actionCommandId != 0) {
                HWND parent = ::GetParent(hwnd); // 业务页面。
                if (parent) {
                    ::SendMessageW(parent, WM_COMMAND, MAKEWPARAM(state->content.actionCommandId, BN_CLICKED),
                        reinterpret_cast<LPARAM>(hwnd));
                }
                return 0;
            }
        }
        break;
    case WM_NOTIFY: {
        auto* header = reinterpret_cast<NMHDR*>(lParam);
        if (state && header && header->hwndFrom == state->tooltip && header->code == TTN_GETDISPINFOW &&
            header->idFrom == kTextToolId) {
            auto* info = reinterpret_cast<NMTTDISPINFOW*>(lParam);
            state->tipText = state->content.text;
            info->lpszText = state->tipText.data();
            return 0;
        }
        break;
    }
    case WM_CONTEXTMENU:
        if (state) {
            ShowContextMenu(*state, POINT{ GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) });
            return 0;
        }
        break;
    case WM_ERASEBKGND:
        return 1;
    case WM_PAINT: {
        PAINTSTRUCT paint{};
        HDC dc = ::BeginPaint(hwnd, &paint);
        if (state) {
            Paint(*state, dc);
        }
        ::EndPaint(hwnd, &paint);
        return 0;
    }
    case WM_DESTROY:
        if (state && state->tooltip) {
            ::DestroyWindow(state->tooltip);
            state->tooltip = nullptr;
        }
        break;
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

// EnsureMessageBarClass 注册窗口类（只注册一次）。
bool EnsureMessageBarClass()
{
    static bool registered = false; // 是否已注册成功。
    if (registered) {
        return true;
    }
    WNDCLASSW windowClass{};
    windowClass.lpfnWndProc = MessageBarProc;
    windowClass.hInstance = ::GetModuleHandleW(nullptr);
    windowClass.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    windowClass.hbrBackground = nullptr;
    windowClass.lpszClassName = kMessageBarClass;
    registered = ::RegisterClassW(&windowClass) != 0 || ::GetLastError() == ERROR_CLASS_ALREADY_EXISTS;
    return registered;
}

} // namespace

HWND CreateMessageBar(HWND parent, const int id, const int x, const int y, const int width, const int height)
{
    if (!parent || !EnsureMessageBarClass()) {
        return nullptr;
    }
    MessageBarCreateParams params; // 只在创建期间使用的参数。
    params.id = id;
    // 初始不带 WS_VISIBLE：没有消息时不占位置，ShowMessageBar 时再显示。
    return ::CreateWindowExW(WS_EX_CONTROLPARENT, kMessageBarClass, L"",
        WS_CHILD | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
        x, y, (std::max)(1, width), (std::max)(1, height), parent,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), ::GetModuleHandleW(nullptr), &params);
}

int MessageBarPreferredHeight()
{
    return Scale(30);
}

void ShowMessageBar(HWND bar, const MessageBarContent& content)
{
    MessageBarState* state = StateFromWindow(bar);
    if (!state) {
        return;
    }
    const bool wasShown = state->shown; // 替换前是否已显示。
    state->content = content;
    state->shown = true;
    Layout(*state);
    ::ShowWindow(bar, SW_SHOW);
    ::InvalidateRect(bar, nullptr, TRUE);
    // 只有从隐藏变为显示时才通知父窗口重新布局；替换内容不改变占位。
    if (!wasShown) {
        NotifyVisibility(*state);
    }
}

void ShowMessageBar(HWND bar, const MessageLevel level, const std::wstring& text)
{
    MessageBarContent content; // 只有级别和文字的消息。
    content.level = level;
    content.text = text;
    ShowMessageBar(bar, content);
}

void HideMessageBar(HWND bar)
{
    MessageBarState* state = StateFromWindow(bar);
    if (!state || !state->shown) {
        return;
    }
    state->shown = false;
    ::ShowWindow(bar, SW_HIDE);
    NotifyVisibility(*state);
}

bool IsMessageBarShown(HWND bar)
{
    const MessageBarState* state = StateFromWindow(bar);
    return state != nullptr && state->shown;
}

bool GetMessageBarLevel(HWND bar, MessageLevel& level)
{
    const MessageBarState* state = StateFromWindow(bar);
    if (!state || !state->shown) {
        return false;
    }
    level = state->content.level;
    return true;
}

} // namespace Ksword::Ui
