#include "PickerCommon.h"

#include "Controls.h"
#include "Dpi.h"
#include "Theme.h"

#include <commctrl.h>

#include <algorithm>
#include <cwctype>

namespace Ksword::Ui::PickerDetail {
namespace {

// kDropListVisibleItems 是下拉列表一次显示的行数；更多项通过滚动查看。
constexpr int kDropListVisibleItems = 14;

// kDropListHeightDips 是给下拉框指定的总高度（含下拉列表），旧版通用控件按它决定列表高度。
constexpr int kDropListHeightDips = 320;

// kRowGapDips 是输入区与刷新按钮、输入区与状态行之间的间距。
constexpr int kRowGapDips = 4;

// kStatusHeightDips 是状态行高度。
constexpr int kStatusHeightDips = 18;

} // namespace

std::wstring LowerPickerText(std::wstring text)
{
    // 逐字符转小写；中文等无大小写字符保持不变。
    std::transform(text.begin(), text.end(), text.begin(), [](const wchar_t ch) {
        return static_cast<wchar_t>(std::towlower(ch));
    });
    return text;
}

std::wstring TrimPickerText(const std::wstring& text)
{
    std::size_t begin = 0;          // 第一个非空白字符位置。
    std::size_t end = text.size();  // 最后一个非空白字符之后的位置。
    while (begin < end && std::iswspace(text[begin]) != 0) {
        ++begin;
    }
    while (end > begin && std::iswspace(text[end - 1U]) != 0) {
        --end;
    }
    return text.substr(begin, end - begin);
}

bool IsDecimalText(const std::wstring& text)
{
    if (text.empty()) {
        return false;
    }
    return std::all_of(text.begin(), text.end(), [](const wchar_t ch) { return ch >= L'0' && ch <= L'9'; });
}

std::wstring LeafNameFromPath(const std::wstring& path)
{
    const std::size_t separator = path.find_last_of(L"\\/"); // 最后一个路径分隔符位置。
    return separator == std::wstring::npos ? path : path.substr(separator + 1U);
}

HWND CreatePickerCombo(HWND parent, const int id, const std::wstring& cue)
{
    // CBS_DROPDOWN 可输入搜索；CBS_AUTOHSCROLL 让长文字可横向滚动；不排序，保持调用方给的顺序。
    HWND combo = ::CreateWindowExW(0, WC_COMBOBOXW, L"",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWN | CBS_AUTOHSCROLL,
        0, 0, Scale(160), Scale(kDropListHeightDips), parent,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), ::GetModuleHandleW(nullptr), nullptr);
    if (!combo) {
        return nullptr;
    }
    ::SendMessageW(combo, WM_SETFONT, reinterpret_cast<WPARAM>(SystemUIFont()), TRUE);
    // 通用控件 v6：固定下拉可见行数，并在空输入时显示灰色提示。
    ::SendMessageW(combo, CB_SETMINVISIBLE, kDropListVisibleItems, 0);
    if (!cue.empty()) {
        ::SendMessageW(combo, CB_SETCUEBANNER, 0, reinterpret_cast<LPARAM>(cue.c_str()));
    }
    return combo;
}

std::size_t FillPickerCombo(HWND combo, const std::vector<PickerChoice>& choices, const std::wstring& query,
    const std::wstring& keepText)
{
    if (!combo) {
        return 0;
    }
    const std::wstring lowered = LowerPickerText(TrimPickerText(query)); // 小写搜索词。
    std::size_t added = 0;                                               // 实际加入的项数。

    // 重建期间关闭重绘，避免几百项逐条闪烁。
    ::SendMessageW(combo, WM_SETREDRAW, FALSE, 0);
    ::SendMessageW(combo, CB_RESETCONTENT, 0, 0);
    for (const PickerChoice& choice : choices) {
        if (!lowered.empty() && choice.searchKey.find(lowered) == std::wstring::npos) {
            continue;
        }
        const LRESULT item = ::SendMessageW(combo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(choice.label.c_str()));
        if (item == CB_ERR || item == CB_ERRSPACE) {
            continue;
        }
        ::SendMessageW(combo, CB_SETITEMDATA, static_cast<WPARAM>(item), static_cast<LPARAM>(choice.sourceIndex));
        ++added;
    }
    // CB_RESETCONTENT 会清空编辑区，这里恢复用户正在输入的文字和光标。
    SetPickerComboText(combo, keepText);
    ::SendMessageW(combo, WM_SETREDRAW, TRUE, 0);
    ::InvalidateRect(combo, nullptr, TRUE);
    return added;
}

bool SelectedPickerSource(HWND combo, std::size_t& sourceIndex)
{
    if (!combo) {
        return false;
    }
    const LRESULT selected = ::SendMessageW(combo, CB_GETCURSEL, 0, 0); // 当前选中项下标。
    if (selected == CB_ERR) {
        return false;
    }
    const LRESULT data = ::SendMessageW(combo, CB_GETITEMDATA, static_cast<WPARAM>(selected), 0); // 该项记录的快照下标。
    if (data == CB_ERR) {
        return false;
    }
    sourceIndex = static_cast<std::size_t>(data);
    return true;
}

void SetPickerComboText(HWND combo, const std::wstring& text)
{
    if (!combo) {
        return;
    }
    ::SetWindowTextW(combo, text.c_str());
    const auto caret = static_cast<WORD>((std::min)(text.size(), static_cast<std::size_t>(0xFFFF))); // 光标位置（末尾）。
    ::SendMessageW(combo, CB_SETEDITSEL, 0, MAKELPARAM(caret, caret));
}

std::wstring PickerComboText(HWND combo)
{
    if (!combo) {
        return {};
    }
    const int length = ::GetWindowTextLengthW(combo); // 编辑区文字长度。
    if (length <= 0) {
        return {};
    }
    std::wstring text(static_cast<std::size_t>(length) + 1U, L'\0'); // 读取缓冲。
    const int copied = ::GetWindowTextW(combo, text.data(), length + 1);
    text.resize(static_cast<std::size_t>(copied > 0 ? copied : 0));
    return text;
}

int PickerFieldHeight(HWND combo)
{
    RECT rect{}; // 下拉框收起时的窗口矩形，高度即输入区高度。
    if (combo && ::GetWindowRect(combo, &rect) && rect.bottom > rect.top) {
        return static_cast<int>(rect.bottom - rect.top);
    }
    return Scale(24);
}

int PickerStatusHeight()
{
    return Scale(kStatusHeightDips);
}

void LayoutPicker(HWND picker, HWND combo, HWND refresh, const bool showStatus, RECT& statusRect)
{
    statusRect = RECT{};
    if (!picker || !combo) {
        return;
    }
    RECT client{}; // 选择控件客户区。
    ::GetClientRect(picker, &client);
    const int width = static_cast<int>(client.right - client.left); // 可用宽度。
    const int fieldHeight = PickerFieldHeight(combo);                // 输入区高度。
    const int gap = Scale(kRowGapDips);                              // 子控件间距。
    const int buttonWidth = refresh ? fieldHeight : 0;               // 刷新按钮为正方形。

    // 第一行：下拉框占满剩余宽度，刷新按钮靠右。
    const int comboWidth = (std::max)(Scale(60), width - (refresh ? buttonWidth + gap : 0));
    ::MoveWindow(combo, 0, 0, comboWidth, Scale(kDropListHeightDips), TRUE);
    if (refresh) {
        ::MoveWindow(refresh, comboWidth + gap, 0, buttonWidth, fieldHeight, TRUE);
    }
    // 第二行：状态文字，由控件自己绘制，不另建 STATIC。
    if (showStatus) {
        statusRect.left = 0;
        statusRect.top = fieldHeight + gap;
        statusRect.right = width;
        statusRect.bottom = statusRect.top + PickerStatusHeight();
    }
}

int PreferredPickerHeight(HWND combo, const bool showStatus)
{
    const int fieldHeight = PickerFieldHeight(combo); // 输入区高度。
    return showStatus ? fieldHeight + Scale(kRowGapDips) + PickerStatusHeight() : fieldHeight;
}

void PaintPicker(HDC dc, const RECT& client, const bool panelBackground, const RECT& statusRect,
    const std::wstring& text, const PickerStatusTone tone)
{
    // 先填底色：参数区默认是窗口底色，放在面板/卡片上时用面板底色。
    ::FillRect(dc, &client, panelBackground ? AppTheme().panelBrush() : AppTheme().windowBrush());
    if (statusRect.bottom <= statusRect.top || text.empty()) {
        return;
    }
    COLORREF color = AppTheme().mutedTextColor; // 状态文字颜色。
    if (tone == PickerStatusTone::Normal) {
        color = AppTheme().textColor;
    } else if (tone == PickerStatusTone::Error) {
        color = AppTheme().dangerColor;
    }
    DrawTextLine(dc, text, statusRect, color, SystemUIFont(), DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
}

} // namespace Ksword::Ui::PickerDetail
