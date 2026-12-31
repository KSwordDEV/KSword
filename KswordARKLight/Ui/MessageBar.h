#pragma once

#include "../Core/Win32Lean.h"

#include <string>

namespace Ksword::Ui {

// 消息条发给父窗口的 WM_COMMAND 通知码（HIWORD），LOWORD 为消息条控件 ID。
// 显示或隐藏后发送，父窗口据此重新布局（例如把结果区上移或下移）。
inline constexpr WORD kMessageBarVisibilityChanged = 0x7A21;

// MessageLevel 是消息级别，决定底色、左侧色条与图标。
enum class MessageLevel {
    Info,     // 信息：中性说明。
    Success,  // 成功：操作完成。
    Warning,  // 警告：部分完成、需要注意。
    Error     // 错误：操作失败。
};

// MessageBarContent 是一条页内消息。
// 文案规范：结论在前；失败时先写发生了什么，再写能做什么，原始错误码放在末尾括号里。
struct MessageBarContent {
    MessageLevel level = MessageLevel::Info; // 级别。
    std::wstring text;                       // 一行文字；过长时截断，悬停可看全文，右键可复制。
    int actionCommandId = 0;                 // 可选动作按钮的命令 ID；0 表示不显示按钮。
    std::wstring actionText;                 // 动作按钮文字，如“重试”“打开项目”。
    bool closable = true;                    // 是否显示关闭按钮。
};

// CreateMessageBar 创建页内消息条（初始隐藏）。
// 调用方式：
//   page.messageBar = CreateMessageBar(page.hwnd, kMessageBarId, 0, 0, width, MessageBarPreferredHeight());
//   // 布局：if (IsMessageBarShown(page.messageBar)) { MoveWindow(...); y += MessageBarPreferredHeight() + gap; }
// 点击动作按钮时父窗口收到 WM_COMMAND(MAKEWPARAM(actionCommandId, BN_CLICKED), 消息条句柄)；
// 显示/隐藏时父窗口收到 WM_COMMAND(MAKEWPARAM(id, kMessageBarVisibilityChanged), 消息条句柄)。
// 入参：parent 父窗口；id 控件 ID；x/y/width/height 位置尺寸。返回控件句柄，失败返回 nullptr。
HWND CreateMessageBar(HWND parent, int id, int x, int y, int width, int height);

// MessageBarPreferredHeight 返回消息条建议高度（按当前 DPI）。
int MessageBarPreferredHeight();

// ShowMessageBar 显示一条消息（替换上一条）。
void ShowMessageBar(HWND bar, const MessageBarContent& content);

// ShowMessageBar 的便捷重载：只有级别和文字，带关闭按钮、无动作按钮。
void ShowMessageBar(HWND bar, MessageLevel level, const std::wstring& text);

// HideMessageBar 隐藏消息条（与用户点关闭效果相同，也会发可见性通知）。
void HideMessageBar(HWND bar);

// IsMessageBarShown 返回消息条当前是否显示。
bool IsMessageBarShown(HWND bar);

// GetMessageBarLevel 返回当前消息级别；隐藏时返回 false。
// 用途：页面实现“失败优先于进行中、进行中优先于完成”时，可先读出当前级别再决定是否覆盖。
bool GetMessageBarLevel(HWND bar, MessageLevel& level);

} // namespace Ksword::Ui
