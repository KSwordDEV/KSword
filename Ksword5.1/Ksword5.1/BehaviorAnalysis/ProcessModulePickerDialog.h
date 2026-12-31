#pragma once

// ============================================================
// ProcessModulePickerDialog.h
// 作用：
// 1) 断点页“选进程 → 列出模块 → 选模块”的共用选择窗：用共享进程选择器选目标，
//    后台按 PID + 启动时间枚举已加载模块，用户从列表选一个模块；
// 2) 传入期望的模块名时自动选中同名模块，不再要求用户去磁盘找同名文件；
// 3) 只读枚举，不附加调试、不修改目标进程。
// 调用方式：
//   const auto picked = PickProcessModule(this, pid, creation, QStringLiteral("example.dll"));
//   if (picked) { picked->modulePath; picked->pid; picked->creation; }
// ============================================================

#include <QString>
#include <cstdint>
#include <optional>

class QWidget;

namespace ks::behavior_analysis
{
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
    };

    // PickProcessModule：
    // - 作用：打开模态选择窗，让用户选进程并从已加载模块中选一个；
    // - 入参 parent：父窗口；pid / creation：预先选中的进程（0 表示由用户选择）；
    //   preferredModule：期望的模块文件名，非空时列表载入后自动选中同名模块；
    // - 返回：用户点“使用此模块”时返回所选结果；取消、关闭或未选择时返回空。
    std::optional<PickedProcessModule> PickProcessModule(QWidget* parent, std::uint32_t pid,
        std::uint64_t creation, const QString& preferredModule = QString());
}
