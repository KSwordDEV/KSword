#pragma once

// ============================================================
// ProcessModulePickerDialog.h
// 作用：
// 1) 断点页“选进程 → 列出模块 → 选模块”的共用选择窗：用共享进程选择器选目标，
//    后台按 PID + 启动时间枚举已加载模块，用户从列表选一个模块；
// 2) 传入期望的模块名时自动选中同名模块，不再要求用户去磁盘找同名文件；
// 3) 只读枚举，不附加调试、不修改目标进程；
// 4) 调用方需要导出函数时（exportUse 不为 None），选中模块后在右侧列出它的导出函数，
//    导出表从磁盘上的模块文件解析（后台线程），选中一项会一并带回；不选也可以，回到页面再手填。
// 调用方式：
//   const auto picked = PickProcessModule(this, pid, creation, QStringLiteral("example.dll"));
//   if (picked) { picked->modulePath; picked->pid; picked->creation; }
//   // 需要导出函数时：
//   const auto withExport = PickProcessModule(this, pid, creation, QStringLiteral("example.dll"),
//       ModuleExportUse::Rva, QStringLiteral("ExampleFunction"));
//   if (withExport && withExport->exportEntry) { withExport->exportEntry->rva; }
// ============================================================

#include <QString>
#include <cstdint>
#include <optional>

class QWidget;

namespace ks::behavior_analysis
{
    // ModuleExportUse：调用页要把导出函数用作什么，决定哪些导出项可以选。
    enum class ModuleExportUse
    {
        None, // 不列导出函数，只选模块（原有行为）。
        Name, // 带回导出名：只按序号导出、转发导出和数据导出不可选。
        Rva,  // 带回模块内偏移（RVA）：转发导出和数据导出不可选。
    };

    // PickedModuleExport：用户在选择窗里选中的导出函数（已确认位于本模块的可执行节）。
    struct PickedModuleExport
    {
        QString name; // 导出名；只按序号导出时为空。
        std::uint32_t ordinal = 0; // 导出序号。
        std::uint32_t rva = 0; // 导出函数在模块内的偏移。
    };

    // PickedProcessModule：用户在选择窗里确认的进程实例与模块。
    struct PickedProcessModule
    {
        std::uint32_t pid = 0; // 目标进程 PID。
        std::uint64_t creation = 0; // 目标进程创建时间（FILETIME），与 PID 一起锁定实例。
        QString processName; // 进程名，用于显示。
        QString moduleName; // 模块文件名。
        QString modulePath; // 模块完整路径，供断点绑定使用。
        std::uint64_t baseAddress = 0; // 模块当前加载基址。
        std::uint32_t sizeBytes = 0; // 模块映像大小。
        std::optional<PickedModuleExport> exportEntry; // 一并选中的导出函数；没选或 exportUse 为 None 时为空。
    };

    // PickProcessModule：
    // - 作用：打开模态选择窗，让用户选进程并从已加载模块中选一个，按需再选一个导出函数；
    // - 入参 parent：父窗口；pid / creation：预先选中的进程（0 表示由用户选择）；
    //   preferredModule：期望的模块文件名，非空时列表载入后自动选中同名模块；
    //   exportUse：是否列出导出函数及其用途，默认 None 保持原有行为；
    //   preferredExport：期望的导出名（区分大小写）或十六进制 RVA，导出列表载入后自动选中；
    // - 返回：用户点“使用此模块”时返回所选结果；取消、关闭或未选择时返回空。
    std::optional<PickedProcessModule> PickProcessModule(QWidget* parent, std::uint32_t pid,
        std::uint64_t creation, const QString& preferredModule = QString(),
        ModuleExportUse exportUse = ModuleExportUse::None, const QString& preferredExport = QString());
}
