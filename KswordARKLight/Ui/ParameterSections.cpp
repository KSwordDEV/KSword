#include "ParameterSections.h"

#include "Controls.h"
#include "Dpi.h"
#include "ExportUtil.h"
#include "IconButton.h"
#include "MenuUtil.h"
#include "ParameterWorkspace.h"
#include "Theme.h"

#include <commctrl.h>
#include <windowsx.h>

#include <algorithm>
#include <memory>
#include <vector>

namespace Ksword::Ui {
namespace {

// 窗口类名。
constexpr wchar_t kFoldSectionClass[] = L"KswordARKLight.ParameterFoldSection";
constexpr wchar_t kStatusLineClass[] = L"KswordARKLight.ParameterStatusLine";
// 折叠分区尺寸（DIP）：标题行高度、正文缩进、正文上下留白。
constexpr int kFoldHeaderHeightDips = 26;
constexpr int kFoldTextIndentDips = 20;
constexpr int kFoldTextTopGapDips = 2;
constexpr int kFoldTextBottomGapDips = 6;
// kStatusToolId 是状态行悬停提示工具编号；kCopyStatusMenuId 是右键复制命令编号。
constexpr UINT_PTR kStatusToolId = 1;
constexpr UINT kCopyStatusMenuId = 1;
// kStatusSuccessColor 是成功状态文字颜色（主题里没有成功色）。
constexpr COLORREF kStatusSuccessColor = RGB(46, 125, 50);
// kMinInlineStatusWidthDips 是状态行与按钮同行时的最小宽度，不足时另起一行。
constexpr int kMinInlineStatusWidthDips = 160;

// ---------------------------------------------------------------------------
// 可折叠分区
// ---------------------------------------------------------------------------

// FoldCreateParams 是传给 WM_NCCREATE 的创建参数。
struct FoldCreateParams {
    int id = 0;                          // 控件 ID。
    const std::wstring* title = nullptr; // 标题。
    const std::wstring* text = nullptr;  // 说明正文。
    bool expanded = false;               // 初始是否展开。
};

// FoldState 是折叠分区实例状态。
struct FoldState {
    HWND hwnd = nullptr;         // 分区自身。
    int notifyId = 0;            // 控件 ID。
    std::wstring title;          // 标题。
    std::wstring text;           // 说明正文。
    bool expanded = false;       // 是否展开。
    bool focused = false;        // 是否有键盘焦点。
    bool showFocusCue = false;   // 是否显示焦点框（只在键盘导航时显示，鼠标点击不显示）。
    bool mouseDown = false;      // 本次获得焦点是否来自鼠标。
};

// FoldFromWindow 取出折叠分区状态。
FoldState* FoldFromWindow(HWND hwnd)
{
    return hwnd ? reinterpret_cast<FoldState*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA)) : nullptr;
}

// MeasureFoldText 计算正文在给定宽度下的高度；正文为空时返回 0。
int MeasureFoldText(HWND hwnd, const std::wstring& text, const int width)
{
    if (text.empty() || width <= 0) {
        return 0;
    }
    HDC dc = ::GetDC(hwnd);
    HGDIOBJ oldFont = ::SelectObject(dc, SystemUIFont());
    RECT rect{ 0, 0, width, 0 }; // DT_CALCRECT 写回高度。
    ::DrawTextW(dc, text.c_str(), static_cast<int>(text.size()), &rect,
        DT_CALCRECT | DT_LEFT | DT_WORDBREAK | DT_NOPREFIX | DT_EDITCONTROL);
    ::SelectObject(dc, oldFont);
    ::ReleaseDC(hwnd, dc);
    return static_cast<int>(rect.bottom - rect.top);
}

// ToggleFold 切换展开状态并通知父窗口重新布局。
void ToggleFold(FoldState& state)
{
    state.expanded = !state.expanded;
    ::InvalidateRect(state.hwnd, nullptr, TRUE);
    HWND parent = ::GetParent(state.hwnd); // 参数正文画布会把通知转发给页面。
    if (parent && state.notifyId != 0) {
        ::SendMessageW(parent, WM_COMMAND, MAKEWPARAM(state.notifyId, kParameterFoldToggled),
            reinterpret_cast<LPARAM>(state.hwnd));
    }
}

// PaintFold 绘制标题行（箭头、标题、细分隔线）与展开后的正文。
void PaintFold(const FoldState& state, HDC dc)
{
    RECT client{}; // 分区客户区。
    ::GetClientRect(state.hwnd, &client);
    ::FillRect(dc, &client, AppTheme().windowBrush());
    const int headerHeight = Scale(kFoldHeaderHeightDips); // 标题行高度。

    // 箭头：折叠向右、展开向下。
    RECT chevron{ 0, 0, Scale(18), headerHeight };
    DrawTextLine(dc, state.expanded ? kGlyphChevronDown : kGlyphChevronRight, chevron, AppTheme().mutedTextColor,
        IconGlyphFont(), DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

    // 标题：量出宽度，用于在其后画分隔线。
    HGDIOBJ oldFont = ::SelectObject(dc, SystemUIFont());
    SIZE titleSize{}; // 标题文字尺寸。
    ::GetTextExtentPoint32W(dc, state.title.c_str(), static_cast<int>(state.title.size()), &titleSize);
    ::SelectObject(dc, oldFont);
    const int titleLeft = Scale(kFoldTextIndentDips); // 标题左端（与正文缩进对齐）。
    const int titleRight = (std::min)(static_cast<int>(client.right), titleLeft + static_cast<int>(titleSize.cx));
    RECT titleRect{ titleLeft, 0, titleRight, headerHeight };
    DrawTextLine(dc, state.title, titleRect, AppTheme().textColor, SystemUIFont(),
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

    // 细分隔线：标题之后到右边缘，作为分区边界（不画外框）。
    if (titleRight + Scale(8) < client.right) {
        RECT line{ titleRight + Scale(8), headerHeight / 2, client.right, headerHeight / 2 + 1 };
        HBRUSH lineBrush = ::CreateSolidBrush(AppTheme().borderColor);
        ::FillRect(dc, &line, lineBrush);
        ::DeleteObject(lineBrush);
    }

    // 键盘焦点框：只在键盘导航进入时显示。
    if (state.focused && state.showFocusCue) {
        RECT focus{ 0, Scale(2), titleRight + Scale(4), headerHeight - Scale(2) };
        ::DrawFocusRect(dc, &focus);
    }

    // 正文：展开时在标题下方按宽度换行。
    if (state.expanded && !state.text.empty()) {
        RECT textRect{ titleLeft, headerHeight + Scale(kFoldTextTopGapDips), client.right, client.bottom };
        const int oldMode = ::SetBkMode(dc, TRANSPARENT);
        const COLORREF oldColor = ::SetTextColor(dc, AppTheme().mutedTextColor);
        HGDIOBJ previousFont = ::SelectObject(dc, SystemUIFont());
        ::DrawTextW(dc, state.text.c_str(), static_cast<int>(state.text.size()), &textRect,
            DT_LEFT | DT_WORDBREAK | DT_NOPREFIX | DT_EDITCONTROL);
        ::SelectObject(dc, previousFont);
        ::SetTextColor(dc, oldColor);
        ::SetBkMode(dc, oldMode);
    }
}

// FoldProc 是折叠分区窗口过程。
LRESULT CALLBACK FoldProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam)
{
    FoldState* state = FoldFromWindow(hwnd);
    switch (message) {
    case WM_NCCREATE: {
        const auto* create = reinterpret_cast<const CREATESTRUCTW*>(lParam);
        const auto* params = create ? static_cast<const FoldCreateParams*>(create->lpCreateParams) : nullptr;
        if (!params) {
            return FALSE;
        }
        auto owned = std::make_unique<FoldState>();
        owned->hwnd = hwnd;
        owned->notifyId = params->id;
        owned->title = params->title ? *params->title : std::wstring();
        owned->text = params->text ? *params->text : std::wstring();
        owned->expanded = params->expanded;
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(owned.release()));
        break;
    }
    case WM_LBUTTONDOWN:
        if (state) {
            // 只有点在标题行才切换；点在正文上只获得焦点，方便滚轮滚动。
            state->mouseDown = true;
            ::SetFocus(hwnd);
            state->mouseDown = false;
            if (GET_Y_LPARAM(lParam) < Scale(kFoldHeaderHeightDips)) {
                ToggleFold(*state);
            }
            return 0;
        }
        break;
    case WM_KEYDOWN:
        if (state && (wParam == VK_SPACE || wParam == VK_RETURN)) {
            ToggleFold(*state);
            return 0;
        }
        break;
    case WM_GETDLGCODE: {
        // 只要回车与空格（用于切换展开）；Tab 等导航键仍交给对话框管理器。
        const auto* pending = reinterpret_cast<const MSG*>(lParam); // 待处理的按键消息（可能为空）。
        if (pending && pending->message == WM_KEYDOWN &&
            (pending->wParam == VK_RETURN || pending->wParam == VK_SPACE)) {
            return DLGC_WANTMESSAGE;
        }
        return DLGC_WANTCHARS;
    }
    case WM_SETFOCUS:
        if (state) {
            state->focused = true;
            state->showFocusCue = !state->mouseDown;
            ::InvalidateRect(hwnd, nullptr, TRUE);
        }
        return 0;
    case WM_KILLFOCUS:
        if (state) {
            state->focused = false;
            state->showFocusCue = false;
            ::InvalidateRect(hwnd, nullptr, TRUE);
        }
        return 0;
    case WM_SETCURSOR:
        // 标题行显示手形光标，提示可以点击展开。
        if (reinterpret_cast<HWND>(wParam) == hwnd && LOWORD(lParam) == HTCLIENT) {
            POINT cursor{}; // 光标在本控件中的位置。
            ::GetCursorPos(&cursor);
            ::ScreenToClient(hwnd, &cursor);
            ::SetCursor(::LoadCursorW(nullptr, cursor.y < Scale(kFoldHeaderHeightDips) ? IDC_HAND : IDC_ARROW));
            return TRUE;
        }
        break;
    case WM_MOUSEWHEEL:
        // 滚轮交给父窗口（参数正文画布会再转给滚动视口）。
        return ::SendMessageW(::GetParent(hwnd), message, wParam, lParam);
    case WM_ERASEBKGND:
        return 1;
    case WM_PAINT: {
        PAINTSTRUCT paint{};
        HDC dc = ::BeginPaint(hwnd, &paint);
        if (state) {
            PaintFold(*state, dc);
        }
        ::EndPaint(hwnd, &paint);
        return 0;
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

// ---------------------------------------------------------------------------
// 动作栏状态行
// ---------------------------------------------------------------------------

// StatusCreateParams 是传给 WM_NCCREATE 的创建参数。
struct StatusCreateParams {
    int id = 0; // 控件 ID。
};

// StatusState 是状态行实例状态。
struct StatusState {
    HWND hwnd = nullptr;                              // 状态行自身。
    HWND tooltip = nullptr;                           // 悬停提示。
    ParameterStatusKind kind = ParameterStatusKind::Hint; // 状态种类。
    std::wstring text;                                // 状态文字。
    std::wstring tipText;                             // 提示文字缓冲。
};

// StatusFromWindow 取出状态行状态。
StatusState* StatusFromWindow(HWND hwnd)
{
    return hwnd ? reinterpret_cast<StatusState*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA)) : nullptr;
}

// StatusGlyph 返回状态种类对应的图标。
const wchar_t* StatusGlyph(const ParameterStatusKind kind)
{
    switch (kind) {
    case ParameterStatusKind::Blocked:
        return kGlyphBlocked;
    case ParameterStatusKind::Running:
        return kGlyphRunning;
    case ParameterStatusKind::Success:
        return kGlyphSuccess;
    case ParameterStatusKind::Failure:
        return kGlyphError;
    case ParameterStatusKind::Hint:
        break;
    }
    return kGlyphInfo;
}

// StatusColor 返回状态种类对应的文字颜色。
COLORREF StatusColor(const ParameterStatusKind kind)
{
    switch (kind) {
    case ParameterStatusKind::Running:
        return AppTheme().textColor;
    case ParameterStatusKind::Success:
        return kStatusSuccessColor;
    case ParameterStatusKind::Failure:
        return AppTheme().dangerColor;
    case ParameterStatusKind::Hint:
    case ParameterStatusKind::Blocked:
        break;
    }
    return AppTheme().mutedTextColor;
}

// UpdateStatusToolRect 让悬停提示覆盖整个状态行。
void UpdateStatusToolRect(StatusState& state)
{
    if (!state.tooltip) {
        return;
    }
    TOOLINFOW tool{};
    tool.cbSize = sizeof(tool);
    tool.hwnd = state.hwnd;
    tool.uId = kStatusToolId;
    ::GetClientRect(state.hwnd, &tool.rect);
    ::SendMessageW(state.tooltip, TTM_NEWTOOLRECTW, 0, reinterpret_cast<LPARAM>(&tool));
}

// PaintStatus 绘制图标与单行文字。
void PaintStatus(const StatusState& state, HDC dc)
{
    RECT client{}; // 状态行客户区。
    ::GetClientRect(state.hwnd, &client);
    ::FillRect(dc, &client, AppTheme().windowBrush());
    if (state.text.empty()) {
        return;
    }
    const COLORREF color = StatusColor(state.kind); // 文字与图标颜色。
    RECT glyphRect{ client.left, client.top, client.left + Scale(18), client.bottom };
    DrawTextLine(dc, StatusGlyph(state.kind), glyphRect, color, IconGlyphFont(),
        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    RECT textRect{ client.left + Scale(22), client.top, client.right, client.bottom };
    DrawTextLine(dc, state.text, textRect, color, SystemUIFont(), DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
}

// StatusProc 是状态行窗口过程。
LRESULT CALLBACK StatusProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam)
{
    StatusState* state = StatusFromWindow(hwnd);
    switch (message) {
    case WM_NCCREATE: {
        const auto* create = reinterpret_cast<const CREATESTRUCTW*>(lParam);
        if (!create || !create->lpCreateParams) {
            return FALSE;
        }
        auto owned = std::make_unique<StatusState>();
        owned->hwnd = hwnd;
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(owned.release()));
        break;
    }
    case WM_CREATE:
        if (state) {
            state->tooltip = CreateToolTipHost(hwnd);
            if (state->tooltip) {
                TOOLINFOW tool{};
                tool.cbSize = sizeof(tool);
                tool.uFlags = TTF_SUBCLASS;
                tool.hwnd = hwnd;
                tool.uId = kStatusToolId;
                tool.lpszText = LPSTR_TEXTCALLBACKW;
                ::SendMessageW(state->tooltip, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&tool));
            }
        }
        return 0;
    case WM_SIZE:
        if (state) {
            UpdateStatusToolRect(*state);
            ::InvalidateRect(hwnd, nullptr, TRUE);
        }
        return 0;
    case WM_NOTIFY: {
        auto* header = reinterpret_cast<NMHDR*>(lParam);
        if (state && header && header->hwndFrom == state->tooltip && header->code == TTN_GETDISPINFOW &&
            header->idFrom == kStatusToolId) {
            auto* info = reinterpret_cast<NMTTDISPINFOW*>(lParam);
            state->tipText = state->text;
            info->lpszText = state->tipText.data();
            return 0;
        }
        break;
    }
    case WM_CONTEXTMENU:
        if (state) {
            POINT point{ GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) }; // 菜单位置。
            if (point.x == -1 && point.y == -1) {
                RECT rect{};
                ::GetWindowRect(hwnd, &rect);
                point = POINT{ rect.left + Scale(16), rect.top + Scale(8) };
            }
            std::vector<PopupMenuItem> items;
            items.push_back(MakeMenuItem(kCopyStatusMenuId, L"复制状态文字", !state->text.empty(), L"没有状态文字"));
            if (ShowPopupMenuForCommand(hwnd, point, items) == kCopyStatusMenuId) {
                CopyTextToClipboard(hwnd, state->text, L"动作状态");
            }
            return 0;
        }
        break;
    case WM_ERASEBKGND:
        return 1;
    case WM_PAINT: {
        PAINTSTRUCT paint{};
        HDC dc = ::BeginPaint(hwnd, &paint);
        if (state) {
            PaintStatus(*state, dc);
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

// EnsureClass 注册一个窗口类（只注册一次）。入参：类名、窗口过程、默认光标；返回是否可用。
bool EnsureClass(const wchar_t* className, WNDPROC procedure, LPCWSTR cursor)
{
    WNDCLASSW windowClass{};
    windowClass.lpfnWndProc = procedure;
    windowClass.hInstance = ::GetModuleHandleW(nullptr);
    windowClass.hCursor = ::LoadCursorW(nullptr, cursor);
    windowClass.hbrBackground = nullptr;
    windowClass.lpszClassName = className;
    return ::RegisterClassW(&windowClass) != 0 || ::GetLastError() == ERROR_CLASS_ALREADY_EXISTS;
}

} // namespace

HWND CreateParameterFoldSection(HWND parent, const int id, const std::wstring& title, const std::wstring& text,
    const bool expanded)
{
    static const bool registered = EnsureClass(kFoldSectionClass, FoldProc, IDC_ARROW); // 窗口类只注册一次。
    if (!parent || !registered) {
        return nullptr;
    }
    FoldCreateParams params; // 只在创建期间使用的参数。
    params.id = id;
    params.title = &title;
    params.text = &text;
    params.expanded = expanded;
    return ::CreateWindowExW(0, kFoldSectionClass, title.c_str(), WS_CHILD | WS_VISIBLE | WS_TABSTOP,
        0, 0, 1, Scale(kFoldHeaderHeightDips), parent,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), ::GetModuleHandleW(nullptr), &params);
}

int ParameterFoldSectionHeight(HWND section, const int width)
{
    const FoldState* state = FoldFromWindow(section);
    const int header = Scale(kFoldHeaderHeightDips); // 标题行高度。
    if (!state || !state->expanded || state->text.empty()) {
        return header;
    }
    const int textHeight = MeasureFoldText(section, state->text, width - Scale(kFoldTextIndentDips)); // 正文高度。
    return header + Scale(kFoldTextTopGapDips) + textHeight + Scale(kFoldTextBottomGapDips);
}

bool IsParameterFoldSectionExpanded(HWND section)
{
    const FoldState* state = FoldFromWindow(section);
    return state != nullptr && state->expanded;
}

void SetParameterFoldSectionExpanded(HWND section, const bool expanded)
{
    FoldState* state = FoldFromWindow(section);
    if (!state || state->expanded == expanded) {
        return;
    }
    state->expanded = expanded;
    ::InvalidateRect(section, nullptr, TRUE);
}

void SetParameterFoldSectionText(HWND section, const std::wstring& text)
{
    FoldState* state = FoldFromWindow(section);
    if (!state) {
        return;
    }
    state->text = text;
    ::InvalidateRect(section, nullptr, TRUE);
}

HWND CreateParameterStatusLine(HWND parent, const int id)
{
    static const bool registered = EnsureClass(kStatusLineClass, StatusProc, IDC_ARROW); // 窗口类只注册一次。
    if (!parent || !registered) {
        return nullptr;
    }
    StatusCreateParams params; // 只在创建期间使用的参数。
    params.id = id;
    return ::CreateWindowExW(0, kStatusLineClass, L"", WS_CHILD | WS_VISIBLE,
        0, 0, 1, Scale(22), parent,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), ::GetModuleHandleW(nullptr), &params);
}

void SetParameterStatus(HWND line, const ParameterStatusKind kind, const std::wstring& text)
{
    StatusState* state = StatusFromWindow(line);
    if (!state) {
        return;
    }
    // 内容没变时不重绘，避免定时刷新时闪烁。
    if (state->kind == kind && state->text == text) {
        return;
    }
    state->kind = kind;
    state->text = text;
    ::InvalidateRect(line, nullptr, TRUE);
}

ParameterStatusKind GetParameterStatusKind(HWND line)
{
    const StatusState* state = StatusFromWindow(line);
    return state && !state->text.empty() ? state->kind : ParameterStatusKind::Hint;
}

int LayoutParameterActionsWithStatus(std::span<const HWND> controls, HWND statusLine, const int x, const int y,
    const int width, const int preferredWidth, const int rowHeight, const int gap, const bool arrange)
{
    // 没有按钮时状态行独占一行。
    if (controls.empty()) {
        if (!statusLine) {
            return 0;
        }
        if (arrange) {
            ::MoveWindow(statusLine, x, y, (std::max)(1, width), rowHeight, TRUE);
        }
        return rowHeight;
    }

    // 与 LayoutParameterActions 相同的列数算法，用来找出最后一行按钮的右端。
    const int available = (std::max)(1, width);                       // 可用宽度。
    const int count = static_cast<int>(controls.size());              // 按钮数量。
    const int columns = (std::min)(count, (std::max)(1, (available + gap) / (preferredWidth + gap))); // 每行按钮数。
    const int buttonWidth = (std::min)(preferredWidth, (std::max)(1, (available - (columns - 1) * gap) / columns)); // 按钮宽度。
    const int rows = (count + columns - 1) / columns;                 // 按钮行数。
    const int lastRowCount = count - (rows - 1) * columns;            // 最后一行按钮数。
    const int buttonsHeight = LayoutParameterActions(controls, x, y, width, preferredWidth, rowHeight, gap, arrange);
    if (!statusLine) {
        return buttonsHeight;
    }

    // 最后一行右侧剩余宽度足够时状态行与按钮同行，否则另起一行。
    const int lastRowRight = x + lastRowCount * (buttonWidth + gap) - gap; // 最后一行按钮右端。
    const int inlineLeft = lastRowRight + gap;                              // 同行时状态行左端。
    const int inlineWidth = x + width - inlineLeft;                         // 同行时状态行宽度。
    if (inlineWidth >= Scale(kMinInlineStatusWidthDips)) {
        if (arrange) {
            ::MoveWindow(statusLine, inlineLeft, y + (rows - 1) * (rowHeight + gap), inlineWidth, rowHeight, TRUE);
        }
        return buttonsHeight;
    }
    if (arrange) {
        ::MoveWindow(statusLine, x, y + buttonsHeight + gap, (std::max)(1, width), rowHeight, TRUE);
    }
    return buttonsHeight + gap + rowHeight;
}

} // namespace Ksword::Ui
