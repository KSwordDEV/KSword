#pragma once

#include "../../Core/Win32Lean.h"

#include <cstdint>
#include <string>

namespace Ksword::Features::BehaviorAnalysis {

// ModuleExportDialogRequest 是“选择导出函数”窗口要列出的模块（只含值）。
struct ModuleExportDialogRequest {
    DWORD processId = 0;                          // 模块所在进程 PID；0 表示只解析文件，不核对进程。
    std::uint64_t processCreationTime100ns = 0;   // 进程创建时间；processId 非 0 时解析前后核对身份。
    std::wstring moduleName;                      // 模块文件名，只用于显示。
    std::wstring modulePath;                      // 模块完整路径，从这个文件解析导出表。
    std::uint64_t moduleBase = 0;                 // 模块加载基址，只用于显示。
    std::uint32_t moduleSize = 0;                 // 已加载映像大小；非 0 时与文件头比对，不一致时提醒。
    std::wstring preferredExport;                 // 可选：期望的导出名（区分大小写）或十六进制偏移，载入后自动选中。
    bool needName = false;                        // true：调用方要填导出名，只按序号导出的项不可选；false：填模块内偏移。
};

// ModuleExportDialogChoice 是用户选中的导出函数（已确认位于本模块的可执行节）。
struct ModuleExportDialogChoice {
    std::wstring name;         // 导出名；只按序号导出时为空。
    std::uint32_t ordinal = 0; // 导出序号。
    std::uint32_t rva = 0;     // 导出函数在模块内的偏移。
};

// ShowModuleExportDialog 弹出模态窗口，列出模块的导出函数供选择（用于填写模块内偏移，或 needName 时填写导出名）。
// 调用方式：
//   ModuleExportDialogRequest request;
//   request.processId = pid; request.processCreationTime100ns = creation;
//   request.moduleName = L"kernel32.dll"; request.modulePath = path; request.moduleSize = size;
//   ModuleExportDialogChoice choice;
//   if (ShowModuleExportDialog(hwnd, request, choice)) UseOffset(choice.rva);
// 窗口里：上方显示模块与筛选框，中间是导出函数表（后台线程从磁盘模块文件解析，不读目标进程内存），
// 底部状态行显示读取进度、失败原因或所选项能否使用；转发导出和数据导出可以看到但不能选用。
// 回车 = 确认，Esc = 取消，双击可用的行直接确认。
// 入参：owner 所属窗口（对话框期间其顶层窗口被禁用）；request 要列出的模块；choice 接收结果。
// 返回：用户选中可用的导出并确认时为 true；取消、关闭或读取失败后关闭为 false（choice 不变）。
bool ShowModuleExportDialog(HWND owner, const ModuleExportDialogRequest& request, ModuleExportDialogChoice& choice);

} // namespace Ksword::Features::BehaviorAnalysis
