#pragma once

#include "../Core/Win32Lean.h"

#include <string>
#include <vector>

namespace Ksword::Ui {

// PopupMenuItem describes one popup menu entry. It maps directly to AppendMenuW
// and intentionally does not introduce a menu command framework.
struct PopupMenuItem {
    UINT id = 0;             // Command id returned by TrackPopupMenu.
    std::wstring text;       // Visible item text; ignored for separators.
    bool separator = false;  // true creates a separator.
    bool enabled = true;     // false creates a disabled item.
    bool checked = false;    // true adds MF_CHECKED.
    // disabledReason 用途：菜单项灰显时告诉用户为什么不可用（如“未选中事件”“需要先打开项目”）。
    // 默认空，旧调用方行为不变；enabled=false 且非空时，菜单文字显示为“原文字（原因）”，
    // 快捷键提示（\t 之后的部分）保持在最右侧。
    std::wstring disabledReason;
};

// MenuItemDisplayText 返回某个菜单项实际显示的文字：可用或无原因时返回原文字，
// 灰显且有原因时返回“原文字（原因）”。调用方式：MenuItemDisplayText(item)；
// 入参为菜单描述；返回显示文本（原因中的 & 已转义，不会变成助记符）。
std::wstring MenuItemDisplayText(const PopupMenuItem& item);

// MakeDisabledMenuItem 生成一个带禁用原因的菜单项，省得调用方逐字段赋值。
// 调用方式：items.push_back(MakeDisabledMenuItem(kCmdCopyPid, L"复制 PID", L"该事件没有进程"))；
// 入参：命令 ID、菜单文字、禁用原因；返回 enabled=false 的菜单描述。
PopupMenuItem MakeDisabledMenuItem(UINT id, std::wstring text, std::wstring reason);

// MakeMenuItem 按条件生成可用或带原因的禁用菜单项。
// 调用方式：items.push_back(MakeMenuItem(kCmdOpen, L"打开进程详情", hasPid, L"该事件没有进程"))；
// 入参：命令 ID、菜单文字、是否可用、不可用时的原因；返回菜单描述。
PopupMenuItem MakeMenuItem(UINT id, std::wstring text, bool enabled, std::wstring reasonWhenDisabled = {});

// BuildPopupMenu creates an HMENU from item descriptors. Inputs are descriptors;
// processing appends each item; output is an HMENU that caller must destroy.
HMENU BuildPopupMenu(const std::vector<PopupMenuItem>& items);

// TrackPopupMenuForCommand shows a popup and returns the selected command id.
// Inputs are owner, menu and screen point; processing uses TPM_RETURNCMD; output
// is command id or 0 when cancelled.
UINT TrackPopupMenuForCommand(HWND owner, HMENU menu, POINT screenPoint, UINT extraFlags = 0);

// ShowPopupMenuForCommand builds, shows and destroys a popup menu in one call.
// Inputs are owner, screen point and item descriptors; output is selected id.
UINT ShowPopupMenuForCommand(HWND owner, POINT screenPoint, const std::vector<PopupMenuItem>& items, UINT extraFlags = 0);

} // namespace Ksword::Ui
