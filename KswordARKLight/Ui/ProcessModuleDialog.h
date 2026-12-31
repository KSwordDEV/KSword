#pragma once

#include "../Core/Win32Lean.h"
#include "ModulePicker.h"
#include "ProcessPicker.h"

#include <cstdint>
#include <string>

namespace Ksword::Ui {

// ProcessModuleChoice 是“选进程 + 选模块”对话框的结果：进程身份与该进程中的一个模块。
struct ProcessModuleChoice {
    ProcessPickerSelection process; // 进程：PID + 创建时间 + 名称/路径。
    ModulePickerSelection module;   // 模块：路径、基址、大小（processId 与 process.processId 一致）。
};

// ProcessModuleDialogOptions 是对话框选项。
struct ProcessModuleDialogOptions {
    std::wstring title = L"选择进程和模块";     // 窗口标题。
    std::wstring confirmText = L"选择";          // 确认按钮文字（可改成动作本身，如“添加断点模块”）。
    DWORD initialProcessId = 0;                  // 可选：预填的进程 PID。
    std::uint64_t initialProcessCreationTime100ns = 0; // 可选：预填进程的创建时间（非 0 时立即锁定）。
    std::wstring preferredModule;                // 可选：预选模块名或路径（如 L"ntdll.dll"）。
};

// ShowProcessModuleDialog 弹出模态对话框，一步选出进程与模块。
// 调用方式：
//   ProcessModuleDialogOptions options;
//   options.preferredModule = L"ntdll.dll";
//   ProcessModuleChoice choice;
//   if (ShowProcessModuleDialog(page.hwnd, choice, options)) {
//       UseModule(choice.process.processId, choice.process.creationTime100ns, choice.module.modulePath, choice.module.baseAddress);
//   }
// 对话框里：上方选进程（选中后自动在后台读取模块），下方选模块，底部状态行显示缺什么或出错原因。
// 回车 = 确认，Esc = 取消。确认时会再解析一次输入（纯 PID、唯一名称、0x 地址都可以）。
// 入参：owner 所属窗口（对话框期间其顶层窗口被禁用）；choice 接收结果；options 选项。
// 返回：用户确认且进程与模块都已确定时为 true；取消或关闭为 false（choice 不变）。
bool ShowProcessModuleDialog(HWND owner, ProcessModuleChoice& choice, const ProcessModuleDialogOptions& options = {});

} // namespace Ksword::Ui
