#pragma once

#include "../Core/Win32Lean.h"
#include "PickerCommon.h"

#include <cstdint>
#include <string>

namespace Ksword::Ui {

// 选模块控件发给父窗口的 WM_COMMAND 通知码（HIWORD(wParam)），LOWORD 为控件 ID，lParam 为控件句柄。
inline constexpr WORD kModulePickerSelectionChanged = 0x7A41; // 锁定的模块变了（选中、清除、预选命中或改动输入）。
inline constexpr WORD kModulePickerListChanged = 0x7A42;      // 模块列表读取完成（成功、为空或失败）。

// ModulePickerSelection 是选中的模块。
struct ModulePickerSelection {
    std::wstring moduleName;                    // 模块文件名，如 ntdll.dll；路径读不到时为“未知模块”。
    std::wstring modulePath;                    // 完整路径；读不到时为空（pathKnown=false）。
    std::uint64_t baseAddress = 0;              // 模块基址。
    std::uint32_t imageSize = 0;                // 映像大小（字节）；读不到时为 0（sizeKnown=false）。
    bool pathKnown = false;                     // 是否读到了完整路径。
    bool sizeKnown = false;                     // 是否读到了基址与大小（读不到时基址取模块句柄值）。
    DWORD processId = 0;                        // 所属进程 PID。
    std::uint64_t processCreationTime100ns = 0; // 所属进程创建时间（来自 SetModulePickerProcess）。

    // valid 判断是否真的选中了模块。
    bool valid() const noexcept { return baseAddress != 0U; }

    // containsAddress 判断地址是否落在该模块映像范围内；大小未知时返回 false。
    bool containsAddress(const std::uint64_t address) const noexcept
    {
        return sizeKnown && address >= baseAddress && address - baseAddress < imageSize;
    }
};

// ModulePickerOptions 是创建选模块控件时的选项。
struct ModulePickerOptions {
    bool showStatus = true;        // 是否在下拉框下方显示一行状态（读取中 / 失败原因 / 所选模块路径）。
    bool panelBackground = false;  // 放在面板/卡片上时设为 true。
    std::wstring cueText = L"输入模块名、路径或 0x 地址搜索"; // 输入框为空时的灰色提示。
};

// CreateModulePicker 创建选模块控件：可搜索下拉框 + 刷新按钮 + 可选状态行。
// 调用方式：
//   page.modulePicker = CreateModulePicker(body, kModulePickerId, x, y, width, 0);
//   SetModulePickerPreferredModule(page.modulePicker, L"ntdll.dll");          // 可选：预选同名模块
//   SetModulePickerProcess(page.modulePicker, process.processId, process.creationTime100ns);
// 候选显示“ntdll.dll · 0x7FFA12340000 · 1.94 MB · C:\Windows\System32\ntdll.dll”，按模块名排序；
// 模块列表在后台线程读取，读取前后各核对一次进程身份；空列表与读取失败分别显示。
// 入参：parent 父窗口；id 控件 ID；x/y/width/height 位置尺寸（height 传 0 时自动取建议高度）；options 选项。
// 返回：控件句柄，失败返回 nullptr。
HWND CreateModulePicker(HWND parent, int id, int x, int y, int width, int height,
    const ModulePickerOptions& options = {});

// ModulePickerPreferredHeight 返回控件建议高度。
int ModulePickerPreferredHeight(HWND picker);

// SetModulePickerProcess 指定要列出模块的进程，并立即在后台读取。
// 入参：processId 为 0 时清空列表并提示“先选择进程”；processCreationTime100ns 非 0 时读取前后核对进程身份，
//       PID 已被其它进程复用时显示原因而不是列出别人的模块。换进程会清除当前锁定，但保留预选模块名。
void SetModulePickerProcess(HWND picker, DWORD processId, std::uint64_t processCreationTime100ns);

// SetModulePickerPreferredModule 设置预选模块：每次列表读到且还没有锁定模块时，自动选中同名模块。
// 入参：nameOrPath 为模块名（如 ntdll.dll，不区分大小写）或完整路径（含 \ 时先按路径精确匹配，再按文件名匹配）；
//       空字符串取消预选。同名模块不止一个时不自动选，状态行提示从列表中选择。
//       用户手动选中某个模块后，预选名自动更新为该模块名，换进程时继续预选同名模块。
//       列表已读到且立即命中时，notifyParent 决定是否发送 kModulePickerSelectionChanged；
//       列表之后才读到并命中时一定发送（这时页面无法同步得知结果）。
void SetModulePickerPreferredModule(HWND picker, const std::wstring& nameOrPath, bool notifyParent = false);

// GetModulePickerSelection 读取已锁定的模块；只输入了文字还没解析时返回 false。
bool GetModulePickerSelection(HWND picker, ModulePickerSelection& selection);

// ResolveModulePickerSelection 提交前解析输入：已选中直接返回；输入“0x…”地址时选中包含该地址的模块；
// 输入名称时完全同名且唯一、或按显示文字/路径包含恰好一个时锁定；否则 error 返回中文原因。
bool ResolveModulePickerSelection(HWND picker, ModulePickerSelection& selection, std::wstring* error = nullptr);

// ClearModulePickerSelection 清除锁定与输入文字（不发通知，不改预选名）。
void ClearModulePickerSelection(HWND picker);

// RefreshModulePicker 重新读取当前进程的模块列表。
void RefreshModulePicker(HWND picker);

// GetModulePickerListState 返回模块列表状态；detail 非空时接收说明文字。
PickerListState GetModulePickerListState(HWND picker, std::wstring* detail = nullptr);

} // namespace Ksword::Ui
