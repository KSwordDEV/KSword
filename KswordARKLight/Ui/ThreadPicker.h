#pragma once

#include "../Core/Win32Lean.h"
#include "PickerCommon.h"

#include <cstdint>
#include <string>

namespace Ksword::Ui {

// 选线程控件发给父窗口的 WM_COMMAND 通知码（HIWORD(wParam)），LOWORD 为控件 ID，lParam 为控件句柄。
inline constexpr WORD kThreadPickerSelectionChanged = 0x7A11; // 锁定的线程变了。
inline constexpr WORD kThreadPickerListChanged = 0x7A12;      // 线程列表读取完成（成功、为空或失败）。

// ThreadPickerSelection 是选中的线程：TID + 线程创建时间唯一确定一个线程实例。
struct ThreadPickerSelection {
    DWORD threadId = 0;                         // 线程 ID。
    std::uint64_t creationTime100ns = 0;        // 线程创建时间（UTC FILETIME，100ns）。
    std::uint64_t startAddress = 0;             // 起始地址（Win32 起始地址）。
    bool startAddressKnown = false;             // 起始地址是否读到。
    DWORD processId = 0;                        // 所属进程 PID。
    std::uint64_t processCreationTime100ns = 0; // 所属进程创建时间（来自 SetThreadPickerProcess）。

    // valid 判断是否真的选中了线程。
    bool valid() const noexcept { return threadId != 0U; }
};

// ThreadPickerOptions 是创建选线程控件时的选项。
struct ThreadPickerOptions {
    bool showStatus = true;        // 是否在下拉框下方显示一行状态。
    bool panelBackground = false;  // 放在面板/卡片上时设为 true。
    std::wstring cueText = L"输入 TID 或起始地址搜索"; // 输入框为空时的灰色提示。
};

// CreateThreadPicker 创建选线程控件：可搜索下拉框 + 刷新按钮 + 可选状态行。
// 调用方式：
//   page.threadPicker = CreateThreadPicker(body, kThreadPickerId, x, y, width, 0);
//   // 进程选定后：
//   SetThreadPickerProcess(page.threadPicker, process.processId, process.creationTime100ns);
// 候选显示“TID 1234 · 启动于 yyyy-MM-dd HH:mm:ss · 起始 0x7FF6…”（起始地址读不到时不显示）。
// 线程列表在后台线程读取；读不到启动时间的线程无法唯一锁定，不列入候选，并在状态行说明数量。
// 入参：parent 父窗口；id 控件 ID；x/y/width/height 位置尺寸（height 传 0 时自动取建议高度）；options 选项。
HWND CreateThreadPicker(HWND parent, int id, int x, int y, int width, int height,
    const ThreadPickerOptions& options = {});

// ThreadPickerPreferredHeight 返回控件建议高度。
int ThreadPickerPreferredHeight(HWND picker);

// SetThreadPickerProcess 指定要列出线程的进程，并立即在后台读取。
// 入参：processId 为 0 时清空列表并提示“先选择进程”；processCreationTime100ns 非 0 时会核对进程身份，
//       PID 已被其它进程复用时显示失败原因而不是列出别人的线程。
void SetThreadPickerProcess(HWND picker, DWORD processId, std::uint64_t processCreationTime100ns);

// SetThreadPickerTid 预填一个线程；creationTime100ns 非 0 时立即锁定，为 0 时等列表读到后按 TID 匹配。
void SetThreadPickerTid(HWND picker, DWORD threadId, std::uint64_t creationTime100ns = 0, bool notifyParent = false);

// GetThreadPickerSelection 读取已锁定的线程；只输入了文字还没解析时返回 false。
bool GetThreadPickerSelection(HWND picker, ThreadPickerSelection& selection);

// ResolveThreadPickerSelection 提交前解析输入：已选中直接返回；输入纯数字按 TID 在列表中查找；
// 输入其它文字时恰好匹配一个候选才锁定。失败时 error 返回中文原因。
bool ResolveThreadPickerSelection(HWND picker, ThreadPickerSelection& selection, std::wstring* error = nullptr);

// ClearThreadPickerSelection 清除锁定与输入文字（不发通知）。
void ClearThreadPickerSelection(HWND picker);

// RefreshThreadPicker 重新读取当前进程的线程列表。
void RefreshThreadPicker(HWND picker);

// GetThreadPickerListState 返回线程列表状态；detail 非空时接收说明文字。
PickerListState GetThreadPickerListState(HWND picker, std::wstring* detail = nullptr);

} // namespace Ksword::Ui
