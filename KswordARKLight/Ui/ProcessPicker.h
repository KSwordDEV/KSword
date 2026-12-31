#pragma once

#include "../Core/Win32Lean.h"
#include "PickerCommon.h"

#include <cstdint>
#include <string>

namespace Ksword::Ui {

// 选进程控件发给父窗口的 WM_COMMAND 通知码（HIWORD(wParam)），LOWORD 为控件 ID，lParam 为控件句柄。
inline constexpr WORD kProcessPickerSelectionChanged = 0x7A01; // 锁定的进程变了（选中、清除或改动输入）。
inline constexpr WORD kProcessPickerListChanged = 0x7A02;      // 候选列表读取完成（成功、为空或失败）。

// ProcessPickerSelection 是选中的进程：PID + 创建时间（FILETIME 100ns）唯一确定一个进程实例。
struct ProcessPickerSelection {
    DWORD processId = 0;                  // 进程 ID。
    std::uint64_t creationTime100ns = 0;  // 进程创建时间（UTC FILETIME，100ns）；0 表示未知。
    std::wstring imageName;               // 映像名，例如 notepad.exe；可能为空。
    std::wstring imagePath;               // 完整路径；无权限时为空。

    // valid 判断是否真的选中了进程（PID 非 0）。
    bool valid() const noexcept { return processId != 0U; }
};

// ProcessPickerOptions 是创建选进程控件时的选项。
struct ProcessPickerOptions {
    bool excludeSelf = true;          // 不列出 KswordARKLight 自身。
    bool excludeSystem = true;        // 不列出 PID 0（Idle）与 PID 4（System）。
    bool requireCreationTime = true;  // 只列出能读到创建时间的进程（锁定实例必须有创建时间）。
    bool autoRefresh = true;          // 首次显示时自动在后台读取进程列表。
    bool showStatus = true;           // 是否在下拉框下方显示一行状态（读取中 / 失败原因 / 所选路径）。
    bool panelBackground = false;     // 放在面板/卡片上时设为 true，使底色一致。
    std::wstring cueText = L"输入进程名或 PID 搜索"; // 输入框为空时的灰色提示。
};

// CreateProcessPicker 创建选进程控件：可搜索下拉框 + 刷新按钮 + 可选状态行。
// 调用方式：
//   page.processPicker = CreateProcessPicker(body, kProcessPickerId, x, y, width, 0);
//   // 布局时：MoveWindow(page.processPicker, x, y, w, ProcessPickerPreferredHeight(page.processPicker), TRUE);
// 候选显示“名称 (PID) · 启动于 yyyy-MM-dd HH:mm:ss”。首次显示时在后台线程读取进程列表，不阻塞界面；
// 空列表与读取失败分别显示。父窗口在 WM_COMMAND 中按 kProcessPickerSelectionChanged 等通知码处理。
// 入参：parent 父窗口；id 控件 ID；x/y/width/height 位置尺寸（height 传 0 时自动取建议高度）；options 选项。
// 返回：控件句柄，失败返回 nullptr。
HWND CreateProcessPicker(HWND parent, int id, int x, int y, int width, int height,
    const ProcessPickerOptions& options = {});

// ProcessPickerPreferredHeight 返回控件建议高度（随字体、DPI、是否显示状态行变化）。
int ProcessPickerPreferredHeight(HWND picker);

// GetProcessPickerSelection 读取已锁定的进程（用户从列表选中，或预填/解析后锁定）。
// 返回：已锁定为 true；用户只输入了文字还没解析时为 false（提交前请用 ResolveProcessPickerSelection）。
bool GetProcessPickerSelection(HWND picker, ProcessPickerSelection& selection);

// ResolveProcessPickerSelection 在提交动作前解析输入并锁定进程：
//   已从列表选中 → 直接返回；输入纯数字 → 按 PID 在列表中查找，不在列表时直接读取该 PID 的创建时间；
//   输入名称 → 恰好匹配一个进程时锁定，零个或多个时返回中文原因。
// 调用方式：
//   ProcessPickerSelection target; std::wstring error;
//   if (!ResolveProcessPickerSelection(page.processPicker, target, &error)) { ShowError(error); return; }
// 返回：成功为 true。成功时不会再发 kProcessPickerSelectionChanged（调用方已知）。
bool ResolveProcessPickerSelection(HWND picker, ProcessPickerSelection& selection, std::wstring* error = nullptr);

// SetProcessPickerPid 预填一个进程。
// 入参：processId 为 PID；creationTime100ns 非 0 时立即按“PID + 创建时间”锁定，
//       为 0 时等列表读到后按 PID 匹配（找不到则状态行提示）；notifyParent 是否发送选中变化通知。
void SetProcessPickerPid(HWND picker, DWORD processId, std::uint64_t creationTime100ns = 0,
    bool notifyParent = false);

// ClearProcessPickerSelection 清除锁定与输入文字（不发通知）。
void ClearProcessPickerSelection(HWND picker);

// RefreshProcessPicker 在后台重新读取进程列表（读取中重复调用会合并）。
void RefreshProcessPicker(HWND picker);

// GetProcessPickerListState 返回候选列表状态；detail 非空时接收说明文字（失败原因或候选数量）。
PickerListState GetProcessPickerListState(HWND picker, std::wstring* detail = nullptr);

} // namespace Ksword::Ui
