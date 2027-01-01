#pragma once

// ============================================================
// ModuleExportList.h
// 作用：
// 1) 列出某个已加载模块的导出函数（名称、序号、RVA、是否转发、是否位于可执行节）；
// 2) 只从磁盘上的模块文件解析导出表，不读取目标进程内存；
// 3) 给了 PID + 创建时间时，解析前后各核对一次进程身份，进程退出或 PID 被复用时不返回列表。
// 依赖：复用 Qt-free 的 ks::file::AnalyzePeFile（Ksword5.1/Ksword5.1/ksword/file/pe_analyzer.*）。
// 调用方式（必须在工作线程调用，解析大文件可能耗时数百毫秒）：
//   ModuleExportListRequest request;
//   request.pid = pid; request.creation = creation;          // 可为 0，表示只解析文件
//   request.modulePath = L"C:\\Windows\\System32\\kernel32.dll";
//   request.moduleSize = loadedImageSize;                    // 可为 0，表示不比对映像大小
//   const auto result = ListModuleExports(request, [&] { return token.isCanceled(); });
//   if (result.status == ModuleExportListStatus::Ok) { for (const auto& item : result.exports) { ... } }
// ============================================================

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace ks::cli::behavior_analysis::control {

// ModuleExportEntry：导出表里的一项；同一序号有多个名称时每个名称各占一项。
struct ModuleExportEntry {
    std::wstring name;          // 导出名；只按序号导出时为空。
    std::uint32_t ordinal = 0;  // 导出序号（已加上导出表的 Base）。
    std::uint32_t rva = 0;      // 导出地址的 RVA；转发导出时指向转发字符串，不是代码。
    bool forwarded = false;     // 是否转发到其它模块（本模块里没有对应代码）。
    std::wstring forwarder;     // 转发目标原文，例如 L"NTDLL.RtlAllocateHeap"；读不到时为空。
    bool executable = false;    // RVA 是否落在带执行属性的节内（执行断点只接受这种导出）。
};

// ModuleExportListStatus：一次解析的结果类别，界面据此写出原因。
enum class ModuleExportListStatus {
    Ok,              // 解析成功；exports 可能为空（模块没有导出函数）。
    InvalidRequest,  // 模块路径为空、过长或包含空字符。
    ProcessGone,     // 进程已退出，或 PID 已被其它进程复用（创建时间不符）。
    ProcessAccess,   // 打不开进程核对身份；win32Error 为原始错误码。
    FileOpenFailed,  // 打不开磁盘上的模块文件；win32Error 为原始错误码。
    NotPe,           // 文件不是有效的 PE 映像。
    ReadFailed,      // 读取或解析文件失败；win32Error 为能取到的原始错误码，取不到时为 0。
    Canceled,        // 调用方取消（例如用户已换了模块）。
};

// ModuleExportListRequest：解析请求，只含值，可以复制到工作线程。
struct ModuleExportListRequest {
    std::uint32_t pid = 0;        // 目标进程 PID；0 表示不核对进程，只解析文件。
    std::uint64_t creation = 0;   // 目标进程创建时间（FILETIME，100ns）；pid 非 0 时必须非 0。
    std::wstring modulePath;      // 模块在磁盘上的完整路径。
    std::uint64_t moduleBase = 0; // 模块当前加载基址；只随结果回传给界面，本函数不读该地址。
    std::uint32_t moduleSize = 0; // 已加载映像大小；非 0 时与文件头的 SizeOfImage 比对。
};

// ModuleExportListResult：解析结果。
struct ModuleExportListResult {
    ModuleExportListStatus status = ModuleExportListStatus::ReadFailed; // 结果类别。
    std::uint32_t win32Error = 0;            // 失败时的原始 Win32 错误码；没有时为 0。
    std::vector<ModuleExportEntry> exports;  // 导出项：先按名称排序，无名称项按序号排在最后。
    bool hasExportDirectory = false;         // 文件里是否有导出目录；false 表示模块本来就没有导出。
    bool truncated = false;                  // 导出项超过解析上限，只列出了一部分。
    bool malformed = false;                  // 导出表部分损坏，只列出了能读到的项。
    bool imageSizeMismatch = false;          // 磁盘文件的映像大小与已加载模块不同（文件可能已被替换）。
    std::uint32_t fileImageSize = 0;         // 磁盘文件头里的 SizeOfImage。
};

// ListModuleExports：
// - 作用：按请求核对进程身份后，从磁盘模块文件解析导出表并展开成逐名称的列表；
// - 入参 request：见 ModuleExportListRequest；canceled：可空，返回 true 时尽快停止并返回 Canceled；
// - 返回：ModuleExportListResult；不抛出异常（内存不足除外），不修改目标进程，不读取目标进程内存。
ModuleExportListResult ListModuleExports(const ModuleExportListRequest& request,
    const std::function<bool()>& canceled);

} // namespace ks::cli::behavior_analysis::control
