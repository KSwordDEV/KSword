#pragma once

#include "../Core/Win32Lean.h"

#include <span>
#include <string>

namespace Ksword::Ui {

// ParameterWorkspace 的扩展：可折叠分区与动作栏旁的固定状态行。
// ParameterWorkspace.h 已包含本头文件，页面包含 ParameterWorkspace.h 即可使用。

// 可折叠分区发给父窗口的 WM_COMMAND 通知码（HIWORD），LOWORD 为分区控件 ID。
// 收到后页面重新计算参数正文自然高度并调用 ParameterWorkspace::Layout。
inline constexpr WORD kParameterFoldToggled = 0x7A31;

// CreateParameterFoldSection 创建一个可折叠分区：标题行（箭头 + 标题 + 细分隔线）+ 可选说明正文。
// 用法一（长说明）：text 填说明文字，展开后显示多行正文。
// 用法二（低频参数）：text 留空，页面把低频参数控件放在分区下方，按 IsParameterFoldSectionExpanded 显示或隐藏。
// 调用方式：
//   page.helpSection = CreateParameterFoldSection(workspace.Body(), kHelpSectionId, L"说明", helpText, false);
//   // 布局时：int h = ParameterFoldSectionHeight(page.helpSection, width); MoveWindow(page.helpSection, x, y, width, h, TRUE);
// 鼠标点击标题行或键盘空格/回车切换展开；切换后父窗口收到 kParameterFoldToggled。
// 入参：parent 一般为 ParameterWorkspace::Body()（其 WM_COMMAND 会转发给页面）；id 控件 ID；
//       title 标题；text 说明正文（可空）；expanded 初始是否展开。返回控件句柄，失败返回 nullptr。
HWND CreateParameterFoldSection(HWND parent, int id, const std::wstring& title, const std::wstring& text, bool expanded);

// ParameterFoldSectionHeight 返回分区在给定宽度下的自然高度（折叠时只有标题行）。
int ParameterFoldSectionHeight(HWND section, int width);

// IsParameterFoldSectionExpanded 返回分区是否展开。
bool IsParameterFoldSectionExpanded(HWND section);

// SetParameterFoldSectionExpanded 设置展开状态（不发通知，调用方随后自行重新布局）。
void SetParameterFoldSectionExpanded(HWND section, bool expanded);

// SetParameterFoldSectionText 替换说明正文（不发通知）。
void SetParameterFoldSectionText(HWND section, const std::wstring& text);

// ParameterStatusKind 是动作栏状态行的种类，决定图标与颜色。
enum class ParameterStatusKind {
    Hint,     // 提示（灰色），例如“选择进程后可开始监控”。
    Blocked,  // 不可用原因（灰色 + 锁图标），例如“需要先打开项目”。
    Running,  // 进行中，例如“正在启动监控…”。
    Success,  // 最近一次操作成功。
    Failure   // 最近一次操作失败（危险色），原始错误码放在末尾括号里。
};

// CreateParameterStatusLine 创建动作栏旁的固定状态行（单行，过长截断，悬停看全文，右键可复制）。
// 调用方式：page.actionStatus = CreateParameterStatusLine(page.hwnd, kActionStatusId);
// 入参：parent 一般为页面本身（与固定动作按钮同一父窗口）；id 控件 ID。
HWND CreateParameterStatusLine(HWND parent, int id);

// SetParameterStatus 更新状态行内容；text 为空时清空显示。
void SetParameterStatus(HWND line, ParameterStatusKind kind, const std::wstring& text);

// GetParameterStatusKind 返回当前状态种类（状态行为空时返回 Hint）。
ParameterStatusKind GetParameterStatusKind(HWND line);

// LayoutParameterActionsWithStatus 摆放固定动作按钮，并把状态行放在最后一行按钮右侧；
// 剩余宽度不足时状态行另起一行。arrange=false 只计算高度。
// 入参与 LayoutParameterActions 相同，多一个 statusLine（可为空）；返回动作区总高度。
int LayoutParameterActionsWithStatus(std::span<const HWND> controls, HWND statusLine, int x, int y, int width,
    int preferredWidth, int rowHeight, int gap, bool arrange = true);

} // namespace Ksword::Ui
