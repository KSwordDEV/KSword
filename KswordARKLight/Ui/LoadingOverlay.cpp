#include "LoadingOverlay.h"

#include "Controls.h"
#include "Dpi.h"
#include "Theme.h"

#include <commctrl.h>

#include <algorithm>
#include <cmath>

// 说明：本文件刻意不依赖本轮新增的 IconButton / AddressInput，提示窗口与千位分隔在下面本地实现，
// 这样新文件登记进工程之前，已登记的 LoadingOverlay.cpp 也能单独链接通过。

namespace Ksword::Ui {
namespace {

// CreateOverlayToolTip 为遮罩创建悬停提示窗口；遮罩 WM_DESTROY 时销毁。返回提示窗口或 nullptr。
HWND CreateOverlayToolTip(HWND overlay)
{
    HWND tooltip = ::CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, nullptr,
        WS_POPUP | TTS_ALWAYSTIP | TTS_NOPREFIX,
        CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT,
        overlay, nullptr, ::GetModuleHandleW(nullptr), nullptr);
    if (tooltip) {
        ::SendMessageW(tooltip, TTM_SETMAXTIPWIDTH, 0, Scale(420));
    }
    return tooltip;
}

// SetOverlayButtonTip 给遮罩内按钮登记或移除悬停释义（先删后加，重复设置不会叠加）。
void SetOverlayButtonTip(HWND tooltip, HWND button, const std::wstring& text)
{
    if (!tooltip || !button) {
        return;
    }
    TOOLINFOW tool{};          // 以按钮句柄为编号的提示工具。
    tool.cbSize = sizeof(tool);
    tool.uFlags = TTF_IDISHWND | TTF_SUBCLASS;
    tool.hwnd = ::GetParent(button);
    tool.uId = reinterpret_cast<UINT_PTR>(button);
    ::SendMessageW(tooltip, TTM_DELTOOLW, 0, reinterpret_cast<LPARAM>(&tool));
    if (text.empty()) {
        return;
    }
    std::wstring copy = text;  // TOOLINFOW 需要可写指针，控件内部会复制。
    tool.lpszText = copy.data();
    ::SendMessageW(tooltip, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&tool));
}

// GroupDigits 把计数写成带千位分隔符的十进制，例如 1234567 → “1,234,567”。
std::wstring GroupDigits(const std::uint64_t value)
{
    const std::wstring digits = std::to_wstring(value); // 原始十进制文本。
    std::wstring grouped;                               // 加分隔符后的文本。
    for (std::size_t index = 0; index < digits.size(); ++index) {
        if (index != 0U && (digits.size() - index) % 3U == 0U) {
            grouped.push_back(L',');
        }
        grouped.push_back(digits[index]);
    }
    return grouped;
}

constexpr wchar_t kLoadingOverlayClass[] = L"KswordARKLight.LoadingOverlay";
constexpr UINT_PTR kSpinnerTimer = 1;
constexpr UINT kSpinnerIntervalMilliseconds = 80;

// 遮罩内部按钮的子控件编号：两个空态动作按钮 + 一个取消按钮。
constexpr int kFirstActionButtonId = 1;
constexpr int kCancelButtonId = 3;
// kMaxOverlayActions 是空态最多显示的按钮数。
constexpr std::size_t kMaxOverlayActions = 2;

// OverlayMode 是遮罩当前的显示模式。
enum class OverlayMode {
    Plain,     // 旧接口：一行文字 + 可选转圈。
    Empty,     // 空态/错误态：主句 + 次句 + 按钮，无转圈。
    Progress   // 分阶段进度：转圈 + 进度文字 + 细进度条 + 可选取消。
};

struct LoadingOverlayState final {
    std::wstring message = L"正在加载…";
    unsigned int phase = 0;
    // spinner is false for settled non-results: the text still shows, the ring
    // does not turn, and no timer runs.
    bool spinner = true;
    OverlayMode mode = OverlayMode::Plain;             // 当前模式。
    OverlayEmptyState empty;                           // 空态内容（mode == Empty 时有效）。
    OverlayProgress progress;                          // 进度内容（mode == Progress 时有效）。
    bool cancelRequested = false;                      // 进度模式下用户是否已点过取消。
    HWND actionButtons[kMaxOverlayActions] = {};       // 空态动作按钮（按需创建）。
    HWND cancelButton = nullptr;                       // 进度取消按钮（按需创建）。
    HWND tooltip = nullptr;                            // 按钮悬停提示（按需创建）。
};

// OverlayLayout 是一次布局计算的结果，绘制与按钮摆放共用，保证两者对齐。
struct OverlayLayout {
    bool spinning = false;    // 是否画转圈。
    int centerX = 0;          // 转圈中心 X。
    int centerY = 0;          // 转圈中心 Y。
    RECT textRect{};          // 主文字区域。
    RECT detailRect{};        // 次句区域（空态）。
    RECT barRect{};           // 进度条区域（进度模式且有进度时）。
    RECT buttonRects[kMaxOverlayActions + 1] = {}; // 按钮区域：空态最多两个，进度模式一个取消。
    int buttonCount = 0;      // 实际按钮数。
};

// TextWidth 返回一段文字在界面字体下的像素宽度。
int TextWidth(HDC dc, const std::wstring& text)
{
    SIZE size{}; // 文字尺寸。
    HGDIOBJ oldFont = ::SelectObject(dc, SystemUIFont());
    ::GetTextExtentPoint32W(dc, text.c_str(), static_cast<int>(text.size()), &size);
    ::SelectObject(dc, oldFont);
    return static_cast<int>(size.cx);
}

// ButtonWidth 按文字计算按钮宽度（有最小宽度，避免“重试”按钮太窄）。
int ButtonWidth(HDC dc, const std::wstring& text)
{
    return (std::max)(Scale(80), TextWidth(dc, text) + Scale(28));
}

// MeasureDetailHeight 计算次句在给定宽度下的高度，最多两行。
int MeasureDetailHeight(HDC dc, const std::wstring& text, const int width)
{
    if (text.empty() || width <= 0) {
        return 0;
    }
    RECT rect{ 0, 0, width, 0 }; // DT_CALCRECT 会把高度写回 bottom。
    HGDIOBJ oldFont = ::SelectObject(dc, SystemUIFont());
    ::DrawTextW(dc, text.c_str(), static_cast<int>(text.size()), &rect,
        DT_CALCRECT | DT_CENTER | DT_WORDBREAK | DT_NOPREFIX | DT_EDITCONTROL);
    TEXTMETRICW metrics{}; // 用于限制最多两行。
    ::GetTextMetricsW(dc, &metrics);
    ::SelectObject(dc, oldFont);
    const int lineHeight = static_cast<int>(metrics.tmHeight + metrics.tmExternalLeading); // 单行高度。
    return (std::min)(static_cast<int>(rect.bottom - rect.top), lineHeight * 2);
}

// ProgressFraction 返回进度条应显示的比例；没有可用进度时返回负数。
double ProgressFraction(const OverlayProgress& progress)
{
    if (progress.fraction >= 0.0) {
        return (std::min)(1.0, progress.fraction);
    }
    // 只知道步骤时按“已完成的步骤数 / 总步数”画进度。
    if (progress.stepCount > 0 && progress.stepIndex > 0) {
        return (std::min)(1.0, static_cast<double>(progress.stepIndex - 1) / static_cast<double>(progress.stepCount));
    }
    return -1.0;
}

// ComputeLayout 根据模式计算各元素位置。入参：dc 用于量文字；rect 为遮罩客户区；state 为当前状态。
OverlayLayout ComputeLayout(HDC dc, const RECT& rect, const LoadingOverlayState& state)
{
    OverlayLayout layout;
    layout.centerX = (rect.left + rect.right) / 2;
    const int contentWidth = (std::max)(1, (std::min)(static_cast<int>(rect.right - rect.left) - Scale(24), Scale(560))); // 文字可用宽度。
    const int lineHeight = Scale(22);   // 单行文字高度。
    const int buttonHeight = Scale(26); // 按钮高度。
    const int gap = Scale(10);          // 元素间距。

    // 普通模式：与原实现完全一致（转圈在上、文字在下；不转圈时文字居中）。
    if (state.mode == OverlayMode::Plain) {
        layout.spinning = state.spinner;
        layout.centerY = layout.spinning
            ? (std::max)(static_cast<int>(rect.top) + 22, static_cast<int>((rect.top + rect.bottom) / 2) - 14)
            : static_cast<int>((rect.top + rect.bottom) / 2);
        layout.textRect = layout.spinning
            ? RECT{ rect.left + 12, layout.centerY + 24, rect.right - 12, (std::min)(static_cast<int>(rect.bottom - 8), layout.centerY + 52) }
            : RECT{ rect.left + 12, layout.centerY - 14, rect.right - 12, layout.centerY + 14 };
        return layout;
    }

    // 空态：主句 + 次句 + 按钮行，整体垂直居中。
    if (state.mode == OverlayMode::Empty) {
        const int detailHeight = MeasureDetailHeight(dc, state.empty.detail, contentWidth); // 次句高度。
        layout.buttonCount = static_cast<int>((std::min)(state.empty.actions.size(), kMaxOverlayActions));
        const int total = lineHeight + (detailHeight > 0 ? Scale(4) + detailHeight : 0) +
            (layout.buttonCount > 0 ? gap + buttonHeight : 0); // 内容总高度。
        int top = (std::max)(static_cast<int>(rect.top) + Scale(8), static_cast<int>((rect.top + rect.bottom) / 2) - total / 2);
        layout.textRect = RECT{ layout.centerX - contentWidth / 2, top, layout.centerX + contentWidth / 2, top + lineHeight };
        top += lineHeight;
        if (detailHeight > 0) {
            top += Scale(4);
            layout.detailRect = RECT{ layout.centerX - contentWidth / 2, top, layout.centerX + contentWidth / 2, top + detailHeight };
            top += detailHeight;
        }
        if (layout.buttonCount > 0) {
            top += gap;
            int widths[kMaxOverlayActions] = {}; // 各按钮宽度。
            int rowWidth = 0;                    // 按钮行总宽度。
            for (int index = 0; index < layout.buttonCount; ++index) {
                widths[index] = ButtonWidth(dc, state.empty.actions[static_cast<std::size_t>(index)].text);
                rowWidth += widths[index] + (index > 0 ? Scale(8) : 0);
            }
            int left = layout.centerX - rowWidth / 2; // 按钮行左端，整行居中。
            for (int index = 0; index < layout.buttonCount; ++index) {
                layout.buttonRects[index] = RECT{ left, top, left + widths[index], top + buttonHeight };
                left += widths[index] + Scale(8);
            }
        }
        return layout;
    }

    // 进度模式：转圈 + 进度文字 + 细进度条 + 取消按钮。
    layout.spinning = true;
    const bool hasBar = ProgressFraction(state.progress) >= 0.0;                         // 是否画进度条。
    const bool hasCancel = state.progress.cancelCommandId != 0 || static_cast<bool>(state.progress.onCancel); // 是否有取消按钮。
    const int spinnerBlock = Scale(28);                                                  // 转圈占用高度。
    const int total = spinnerBlock + gap + lineHeight + (hasBar ? Scale(6) + Scale(4) : 0) +
        (hasCancel ? gap + buttonHeight : 0);                                            // 内容总高度。
    int top = (std::max)(static_cast<int>(rect.top) + Scale(8), static_cast<int>((rect.top + rect.bottom) / 2) - total / 2);
    layout.centerY = top + spinnerBlock / 2;
    top += spinnerBlock + gap;
    layout.textRect = RECT{ layout.centerX - contentWidth / 2, top, layout.centerX + contentWidth / 2, top + lineHeight };
    top += lineHeight;
    if (hasBar) {
        top += Scale(6);
        const int barWidth = (std::min)(contentWidth, Scale(320)); // 细进度条宽度。
        layout.barRect = RECT{ layout.centerX - barWidth / 2, top, layout.centerX + barWidth / 2, top + Scale(4) };
        top += Scale(4);
    }
    if (hasCancel) {
        top += gap;
        const std::wstring cancelText = state.cancelRequested ? std::wstring(L"正在取消…") : state.progress.cancelText;
        const int width = ButtonWidth(dc, cancelText);
        layout.buttonRects[0] = RECT{ layout.centerX - width / 2, top, layout.centerX + width / 2, top + buttonHeight };
        layout.buttonCount = 1;
    }
    return layout;
}

// EnsureChildButton 按需创建遮罩内的原生按钮。
HWND EnsureChildButton(HWND overlay, HWND& slot, const int id)
{
    if (!slot) {
        slot = ::CreateWindowExW(0, L"BUTTON", L"", WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON,
            0, 0, 0, 0, overlay, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), ::GetModuleHandleW(nullptr), nullptr);
        if (slot) {
            ::SendMessageW(slot, WM_SETFONT, reinterpret_cast<WPARAM>(SystemUIFont()), TRUE);
        }
    }
    return slot;
}

// ArrangeButtons 按当前模式显示/隐藏/摆放内部按钮。
void ArrangeButtons(HWND overlay, LoadingOverlayState& state)
{
    RECT rect{}; // 遮罩客户区。
    ::GetClientRect(overlay, &rect);
    HDC dc = ::GetDC(overlay);
    const OverlayLayout layout = ComputeLayout(dc, rect, state);
    ::ReleaseDC(overlay, dc);

    // 空态按钮：模式不是空态或超出数量的全部隐藏。
    for (std::size_t index = 0; index < kMaxOverlayActions; ++index) {
        const bool visible = state.mode == OverlayMode::Empty && static_cast<int>(index) < layout.buttonCount;
        if (!visible) {
            if (state.actionButtons[index]) {
                ::ShowWindow(state.actionButtons[index], SW_HIDE);
            }
            continue;
        }
        HWND button = EnsureChildButton(overlay, state.actionButtons[index], kFirstActionButtonId + static_cast<int>(index));
        if (!button) {
            continue;
        }
        const OverlayAction& action = state.empty.actions[index];
        ::SetWindowTextW(button, action.text.c_str());
        const RECT& area = layout.buttonRects[index];
        ::MoveWindow(button, area.left, area.top, area.right - area.left, area.bottom - area.top, TRUE);
        ::ShowWindow(button, SW_SHOW);
        // 有释义时登记悬停提示；提示窗口按需创建。
        if (!action.tip.empty() && !state.tooltip) {
            state.tooltip = CreateOverlayToolTip(overlay);
        }
        SetOverlayButtonTip(state.tooltip, button, action.tip);
    }

    // 取消按钮：只在进度模式且调用方提供了取消方式时显示。
    const bool cancelVisible = state.mode == OverlayMode::Progress && layout.buttonCount > 0;
    if (!cancelVisible) {
        if (state.cancelButton) {
            ::ShowWindow(state.cancelButton, SW_HIDE);
        }
        return;
    }
    HWND cancel = EnsureChildButton(overlay, state.cancelButton, kCancelButtonId);
    if (!cancel) {
        return;
    }
    ::SetWindowTextW(cancel, state.cancelRequested ? L"正在取消…" : state.progress.cancelText.c_str());
    ::EnableWindow(cancel, state.cancelRequested ? FALSE : TRUE);
    const RECT& area = layout.buttonRects[0];
    ::MoveWindow(cancel, area.left, area.top, area.right - area.left, area.bottom - area.top, TRUE);
    ::ShowWindow(cancel, SW_SHOW);
}

// PaintSpinner 画十二点转圈（与原实现相同的样式）。
void PaintSpinner(HDC dc, const int centerX, const int centerY, const unsigned int phase)
{
    for (unsigned int index = 0; index < 12U; ++index) {
        const unsigned int age = (index + 12U - phase) % 12U;
        const int intensity = 70 + static_cast<int>((11U - age) * 14U);
        HPEN dot = ::CreatePen(PS_SOLID, 3, RGB(intensity / 2, intensity, std::min(255, intensity + 35)));
        const double angle = static_cast<double>(index) * 3.14159265358979323846 / 6.0;
        const int x = centerX + static_cast<int>(std::cos(angle) * 12.0);
        const int y = centerY + static_cast<int>(std::sin(angle) * 12.0);
        HGDIOBJ old = ::SelectObject(dc, dot);
        ::MoveToEx(dc, x, y, nullptr);
        ::LineTo(dc, x + 1, y + 1);
        ::SelectObject(dc, old);
        ::DeleteObject(dot);
    }
}

// PaintProgressBar 画细轨道进度条：底轨用边框色，已完成部分用强调色。
void PaintProgressBar(HDC dc, const RECT& bar, const double fraction)
{
    HBRUSH track = ::CreateSolidBrush(AppTheme().borderColor); // 底轨颜色。
    ::FillRect(dc, &bar, track);
    ::DeleteObject(track);
    RECT filled = bar; // 已完成部分。
    filled.right = bar.left + static_cast<LONG>(std::lround(static_cast<double>(bar.right - bar.left) * fraction));
    if (filled.right > filled.left) {
        ::FillRect(dc, &filled, AppTheme().accentBrush());
    }
}

// PaintOverlay 绘制遮罩全部内容。
void PaintOverlay(HWND hwnd, HDC dc, const LoadingOverlayState* state)
{
    RECT rect{};
    ::GetClientRect(hwnd, &rect);
    ::FillRect(dc, &rect, AppTheme().panelBrush());

    HPEN border = ::CreatePen(PS_SOLID, 1, AppTheme().borderColor);
    HGDIOBJ previousPen = ::SelectObject(dc, border);
    HGDIOBJ previousBrush = ::SelectObject(dc, ::GetStockObject(HOLLOW_BRUSH));
    ::Rectangle(dc, rect.left, rect.top, rect.right, rect.bottom);
    ::SelectObject(dc, previousBrush);
    ::SelectObject(dc, previousPen);
    ::DeleteObject(border);

    LoadingOverlayState fallback; // 状态缺失时按默认“正在加载…”绘制。
    const LoadingOverlayState& current = state ? *state : fallback;
    const OverlayLayout layout = ComputeLayout(dc, rect, current);
    if (layout.spinning) {
        PaintSpinner(dc, layout.centerX, layout.centerY, current.phase);
    }

    // 主文字：普通模式用原消息；空态失败用危险色；进度模式用步骤文字。
    std::wstring text = current.message;                   // 主文字内容。
    COLORREF color = AppTheme().mutedTextColor;            // 主文字颜色。
    if (current.mode == OverlayMode::Empty) {
        text = current.empty.message;
        color = current.empty.error ? AppTheme().dangerColor : AppTheme().textColor;
    } else if (current.mode == OverlayMode::Progress) {
        text = FormatOverlayProgressText(current.progress);
        color = AppTheme().textColor;
    }
    DrawTextLine(dc, text, layout.textRect, color, SystemUIFont(), DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

    // 次句：最多两行，居中换行。
    if (current.mode == OverlayMode::Empty && layout.detailRect.bottom > layout.detailRect.top) {
        RECT detailRect = layout.detailRect; // DrawTextW 需要可写矩形。
        const int oldMode = ::SetBkMode(dc, TRANSPARENT);
        const COLORREF oldColor = ::SetTextColor(dc, AppTheme().mutedTextColor);
        HGDIOBJ oldFont = ::SelectObject(dc, SystemUIFont());
        ::DrawTextW(dc, current.empty.detail.c_str(), static_cast<int>(current.empty.detail.size()), &detailRect,
            DT_CENTER | DT_WORDBREAK | DT_NOPREFIX | DT_EDITCONTROL);
        ::SelectObject(dc, oldFont);
        ::SetTextColor(dc, oldColor);
        ::SetBkMode(dc, oldMode);
    }

    // 进度条：只有能算出比例时才画，避免假装知道进度。
    if (current.mode == OverlayMode::Progress && layout.barRect.right > layout.barRect.left) {
        PaintProgressBar(dc, layout.barRect, ProgressFraction(current.progress));
    }
}

// ResetToPlain 回到普通模式：隐藏全部内部按钮、清掉取消状态。
// 从未创建过按钮的遮罩（全部旧调用方）不做任何额外布局，行为与扩展前完全相同。
void ResetToPlain(HWND overlay, LoadingOverlayState& state)
{
    state.mode = OverlayMode::Plain;
    state.cancelRequested = false;
    const bool hasButtons = state.actionButtons[0] || state.actionButtons[1] || state.cancelButton; // 是否创建过内部按钮。
    if (hasButtons) {
        ArrangeButtons(overlay, state);
    }
}

LRESULT CALLBACK LoadingOverlayProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam) {
    auto* state = reinterpret_cast<LoadingOverlayState*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    switch (message) {
    case WM_NCCREATE: {
        const auto* create = reinterpret_cast<const CREATESTRUCTW*>(lParam);
        state = static_cast<LoadingOverlayState*>(create->lpCreateParams);
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(state));
        return TRUE;
    }
    case WM_TIMER:
        if (state && wParam == kSpinnerTimer) {
            state->phase = (state->phase + 1U) % 12U;
            ::InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        }
        break;
    case WM_SIZE:
        if (state) {
            ArrangeButtons(hwnd, *state);
        }
        return 0;
    case WM_COMMAND:
        if (state && HIWORD(wParam) == BN_CLICKED) {
            const int childId = LOWORD(wParam); // 被点击的内部按钮编号。
            HWND parent = ::GetParent(hwnd);    // 业务页面。
            // 空态动作：原样转成父窗口的命令，页面沿用原有命令分支。
            if (childId >= kFirstActionButtonId && childId < kFirstActionButtonId + static_cast<int>(kMaxOverlayActions)) {
                const std::size_t index = static_cast<std::size_t>(childId - kFirstActionButtonId);
                if (state->mode == OverlayMode::Empty && index < state->empty.actions.size() && parent) {
                    const int commandId = state->empty.actions[index].commandId;
                    ::SendMessageW(parent, WM_COMMAND, MAKEWPARAM(commandId, BN_CLICKED), reinterpret_cast<LPARAM>(hwnd));
                }
                return 0;
            }
            // 取消：只响应一次，之后按钮保持“正在取消…”直到页面切换模式。
            if (childId == kCancelButtonId && state->mode == OverlayMode::Progress && !state->cancelRequested) {
                state->cancelRequested = true;
                ArrangeButtons(hwnd, *state);
                if (state->progress.onCancel) {
                    const std::function<void()> callback = state->progress.onCancel; // 复制一份，回调里重设进度也安全。
                    callback();
                } else if (state->progress.cancelCommandId != 0 && parent) {
                    ::SendMessageW(parent, WM_COMMAND, MAKEWPARAM(state->progress.cancelCommandId, BN_CLICKED),
                        reinterpret_cast<LPARAM>(hwnd));
                }
                return 0;
            }
        }
        break;
    case WM_SETCURSOR:
        // 只处理遮罩自身区域：加载中保持等待光标，空态/错误态用普通箭头，按钮上由按钮自己决定。
        if (state && reinterpret_cast<HWND>(wParam) == hwnd && LOWORD(lParam) == HTCLIENT) {
            const bool waiting = state->mode == OverlayMode::Progress || (state->mode == OverlayMode::Plain && state->spinner);
            ::SetCursor(::LoadCursorW(nullptr, waiting ? IDC_WAIT : IDC_ARROW));
            return TRUE;
        }
        break;
    case WM_ERASEBKGND:
        return 1;
    case WM_PAINT: {
        PAINTSTRUCT paint{};
        HDC dc = ::BeginPaint(hwnd, &paint);
        PaintOverlay(hwnd, dc, state);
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
        ::KillTimer(hwnd, kSpinnerTimer);
        delete state;
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        return 0;
    default:
        break;
    }
    return ::DefWindowProcW(hwnd, message, wParam, lParam);
}

bool EnsureLoadingOverlayClass() {
    static bool registered = false;
    if (registered) {
        return true;
    }
    WNDCLASSW windowClass{};
    windowClass.lpfnWndProc = LoadingOverlayProc;
    windowClass.hInstance = ::GetModuleHandleW(nullptr);
    windowClass.hCursor = ::LoadCursorW(nullptr, IDC_WAIT);
    windowClass.hbrBackground = AppTheme().panelBrush();
    windowClass.lpszClassName = kLoadingOverlayClass;
    registered = ::RegisterClassW(&windowClass) != 0 || ::GetLastError() == ERROR_CLASS_ALREADY_EXISTS;
    return registered;
}

// StateFromOverlay 取出遮罩状态；句柄为空或不是遮罩时返回 nullptr。
LoadingOverlayState* StateFromOverlay(HWND overlay)
{
    return overlay ? reinterpret_cast<LoadingOverlayState*>(::GetWindowLongPtrW(overlay, GWLP_USERDATA)) : nullptr;
}

// ShowOverlayWindow 把遮罩置顶显示并按需启停转圈计时器。
void ShowOverlayWindow(HWND overlay, const bool spinning)
{
    if (spinning) {
        ::SetTimer(overlay, kSpinnerTimer, kSpinnerIntervalMilliseconds, nullptr);
    } else {
        ::KillTimer(overlay, kSpinnerTimer);
    }
    ::SetWindowPos(overlay, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW);
    ::InvalidateRect(overlay, nullptr, TRUE);
}

} // namespace

HWND CreateLoadingOverlay(HWND parent, const int id, const RECT& bounds) {
    if (!parent || !EnsureLoadingOverlayClass()) {
        return nullptr;
    }
    auto* state = new LoadingOverlayState{};
    // WS_CLIPCHILDREN：空态/取消按钮存在时，遮罩重绘不会盖住按钮造成闪烁。
    HWND overlay = ::CreateWindowExW(0, kLoadingOverlayClass, L"", WS_CHILD | WS_CLIPSIBLINGS | WS_CLIPCHILDREN,
        bounds.left, bounds.top, std::max(1L, bounds.right - bounds.left), std::max(1L, bounds.bottom - bounds.top),
        parent, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), ::GetModuleHandleW(nullptr), state);
    if (!overlay) {
        delete state;
    }
    return overlay;
}

void SetLoadingOverlay(HWND overlay, const bool visible, const std::wstring& message, const bool spinner) {
    auto* state = StateFromOverlay(overlay);
    if (!overlay || !state) {
        return;
    }
    if (!message.empty()) {
        state->message = message;
    }
    state->spinner = spinner;
    // 旧接口一律回到普通模式，保证老调用方看到的与扩展前一致。
    ResetToPlain(overlay, *state);
    if (visible) {
        // The timer is the only thing that makes the ring move, so a settled
        // state must not leave a stale one running.
        ShowOverlayWindow(overlay, spinner);
    } else {
        ::KillTimer(overlay, kSpinnerTimer);
        ::ShowWindow(overlay, SW_HIDE);
    }
}

void ShowLoadingOverlayEmptyState(HWND overlay, const OverlayEmptyState& emptyState)
{
    auto* state = StateFromOverlay(overlay);
    if (!state) {
        return;
    }
    state->mode = OverlayMode::Empty;
    state->empty = emptyState;
    state->cancelRequested = false;
    state->spinner = false;
    ArrangeButtons(overlay, *state);
    ShowOverlayWindow(overlay, false);
}

void ShowLoadingOverlayProgress(HWND overlay, const OverlayProgress& progress)
{
    auto* state = StateFromOverlay(overlay);
    if (!state) {
        return;
    }
    // 从其它模式进入进度模式时清掉旧的取消状态；进度模式内的连续更新保留“正在取消…”。
    if (state->mode != OverlayMode::Progress) {
        state->cancelRequested = false;
    }
    state->mode = OverlayMode::Progress;
    state->progress = progress;
    state->spinner = true;
    ArrangeButtons(overlay, *state);
    ShowOverlayWindow(overlay, true);
}

std::wstring FormatOverlayProgressText(const OverlayProgress& progress)
{
    std::wstring text; // 用“ · ”连接的各段文字。
    // 第一段：第 k/N 步。
    if (progress.stepCount > 0 && progress.stepIndex > 0) {
        text = L"第 " + std::to_wstring((std::min)(progress.stepIndex, progress.stepCount)) + L"/" +
            std::to_wstring(progress.stepCount) + L" 步";
    }
    // 第二段：阶段名。
    if (!progress.stageName.empty()) {
        text += text.empty() ? progress.stageName : L" · " + progress.stageName;
    }
    // 第三段：已读条数。
    if (progress.itemsKnown) {
        const std::wstring items = L"已读 " + GroupDigits(progress.itemsRead) + L" " + progress.itemUnit;
        text += text.empty() ? items : L" · " + items;
    }
    return text.empty() ? std::wstring(L"正在加载…") : text;
}

} // namespace Ksword::Ui
