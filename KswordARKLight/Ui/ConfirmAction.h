#pragma once

#include "../Core/Win32Lean.h"

#include <string>
#include <vector>

namespace Ksword::Ui {

// ConfirmTarget 描述确认框里的一行目标，例如 {L"进程", L"notepad.exe (1234) · 启动于 …"}。
// label 为空时只显示 value。
struct ConfirmTarget {
    std::wstring label;  // 目标类别：进程 / 路径 / 地址 / 服务 / 项目……
    std::wstring value;  // 目标的具体值。
};

// ConfirmRisk 决定图标与语气：High 用警告图标，Normal 用信息图标。
enum class ConfirmRisk {
    Normal,
    High
};

// ConfirmActionRequest 是一次确认的全部内容。
// 文案规范：写清目标、会发生什么、能否撤销；主按钮写动作本身（如“挂起进程”），不写“确定”。
struct ConfirmActionRequest {
    std::wstring title;                  // 窗口标题，一般就是动作名，例如“挂起进程”。
    std::wstring heading;                // 主说明（大字），例如“挂起 notepad.exe？”；空时用 title + “？”。
    std::vector<ConfirmTarget> targets;  // 目标多行：名称/PID/路径/地址等。
    std::wstring consequence;            // 会发生什么，例如“进程的所有线程会暂停，界面会失去响应。”
    std::wstring reversibility;          // 能否撤销，例如“可以用“继续进程”恢复。”或“此操作不可撤销。”
    std::wstring confirmText;            // 主按钮文字 = 动作本身；空时用 title。
    std::wstring cancelText = L"取消";   // 取消按钮文字。
    ConfirmRisk risk = ConfirmRisk::High; // 风险级别。
    bool defaultToCancel = true;          // 默认焦点是否在取消（误按回车不会执行）。
    std::wstring verificationText;        // 可选：非空时显示复选框，勾选后主按钮才可点击。
};

// ConfirmAction 弹出确认框并返回用户是否确认。
// 调用方式：
//   ConfirmActionRequest request;
//   request.title = L"挂起进程";
//   request.heading = L"挂起 " + name + L"？";
//   request.targets = {{L"进程", FormatProcessIdentity(name, pid, creation)}, {L"路径", path}};
//   request.consequence = L"该进程的所有线程会暂停，窗口会失去响应。";
//   request.reversibility = L"可以随时用“继续进程”恢复。";
//   request.confirmText = L"挂起进程";
//   if (!ConfirmAction(page.hwnd, request)) return;
// 入参：owner 为所属窗口（确认框居中于其顶层窗口并模态）；request 为内容。
// 返回：点击主按钮为 true；取消、关闭、Esc 或出错为 false。
// 实现：优先用 TaskDialogIndirect（需要 comctl32 v6，KswordARKLight 的清单已声明）；
//       取不到时退回 MessageBoxW(MB_YESNO | MB_DEFBUTTON2 | 图标)。
bool ConfirmAction(HWND owner, const ConfirmActionRequest& request);

// BuildConfirmActionText 把目标、后果与撤销说明拼成正文（确认框正文与日志共用同一份文字）。
// 入参：request；返回多行文本，不含 heading。
std::wstring BuildConfirmActionText(const ConfirmActionRequest& request);

} // namespace Ksword::Ui
