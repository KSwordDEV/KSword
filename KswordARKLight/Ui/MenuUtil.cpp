#include "MenuUtil.h"

#include <utility>

namespace Ksword::Ui {

namespace {

// EscapeMenuMnemonic 把文本里的 & 写成 &&，避免禁用原因中的 & 被当成助记符吞掉。
// 入参：原因文本；返回可安全放进菜单文字的文本。
std::wstring EscapeMenuMnemonic(const std::wstring& text)
{
    std::wstring escaped;             // 转义后的文本。
    escaped.reserve(text.size());
    for (const wchar_t ch : text) {
        escaped.push_back(ch);
        if (ch == L'&') {
            escaped.push_back(L'&');
        }
    }
    return escaped;
}

} // namespace

std::wstring MenuItemDisplayText(const PopupMenuItem& item)
{
    // 可用项、分隔线或没有原因的禁用项都保持原文字，旧调用方看到的完全一致。
    if (item.separator || item.enabled || item.disabledReason.empty()) {
        return item.text;
    }
    const std::wstring reason = L"（" + EscapeMenuMnemonic(item.disabledReason) + L"）"; // 括号包住的原因。
    // 有快捷键提示时把原因插在 \t 之前，快捷键仍右对齐显示。
    const std::size_t tab = item.text.find(L'\t');
    if (tab == std::wstring::npos) {
        return item.text + reason;
    }
    return item.text.substr(0, tab) + reason + item.text.substr(tab);
}

PopupMenuItem MakeDisabledMenuItem(const UINT id, std::wstring text, std::wstring reason)
{
    PopupMenuItem item;                     // 待返回的菜单描述。
    item.id = id;
    item.text = std::move(text);
    item.enabled = false;
    item.disabledReason = std::move(reason);
    return item;
}

PopupMenuItem MakeMenuItem(const UINT id, std::wstring text, const bool enabled, std::wstring reasonWhenDisabled)
{
    PopupMenuItem item;                     // 待返回的菜单描述。
    item.id = id;
    item.text = std::move(text);
    item.enabled = enabled;
    // 只有真正禁用时才记录原因，避免可用项误带说明。
    if (!enabled) {
        item.disabledReason = std::move(reasonWhenDisabled);
    }
    return item;
}

HMENU BuildPopupMenu(const std::vector<PopupMenuItem>& items) {
    // This helper only converts descriptors to a native HMENU. The caller keeps
    // ownership and can still modify the menu with raw Win32 APIs before showing.
    HMENU menu = ::CreatePopupMenu();
    if (!menu) {
        return nullptr;
    }

    for (const PopupMenuItem& item : items) {
        if (item.separator) {
            ::AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
            continue;
        }

        UINT flags = MF_STRING;
        if (!item.enabled) {
            flags |= MF_GRAYED;
        }
        if (item.checked) {
            flags |= MF_CHECKED;
        }
        // 禁用且带原因的项显示“文字（原因）”；其余项文字不变。
        const std::wstring displayText = MenuItemDisplayText(item);
        ::AppendMenuW(menu, flags, item.id, displayText.c_str());
    }

    return menu;
}

UINT TrackPopupMenuForCommand(HWND owner, HMENU menu, POINT screenPoint, UINT extraFlags) {
    // TrackPopupMenu returns zero on cancel. The helper does not translate the
    // command into callbacks so feature pages can keep their own command switch.
    if (!owner || !menu) {
        return 0;
    }
    return static_cast<UINT>(::TrackPopupMenu(
        menu,
        TPM_RETURNCMD | TPM_RIGHTBUTTON | extraFlags,
        screenPoint.x,
        screenPoint.y,
        0,
        owner,
        nullptr));
}

UINT ShowPopupMenuForCommand(HWND owner, POINT screenPoint, const std::vector<PopupMenuItem>& items, UINT extraFlags) {
    // Build/show/destroy is the common right-click path. The selected command id
    // is returned to the caller, while HMENU lifetime stays local to this helper.
    HMENU menu = BuildPopupMenu(items);
    if (!menu) {
        return 0;
    }

    const UINT command = TrackPopupMenuForCommand(owner, menu, screenPoint, extraFlags);
    ::DestroyMenu(menu);
    return command;
}

} // namespace Ksword::Ui
