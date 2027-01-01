#pragma once

// ============================================================
// ProcessScannerEntry.h
// 作用：
// - 给进程列表右键菜单和进程详情“模块”页右键菜单提供同一个“用扫描器分析映像”入口；
// - 扫描器（PE/ELF 结构解析、攻击路径检测、字节编辑）原先只能从文件页进入，这里让进程页也能直达；
// - 弹菜单时冻结文件路径并判定能否交给扫描器：多选、路径为空或文件不存在时灰显，悬停说明原因；
// - 点击后经 UI/MainWindowNavigation.h 的 RequestOpenFileInScanner 把路径交给杂项“扫描器”页
//   （只预填路径，用户点“扫描”才开始分析），再把主窗口带到前台。
// 调用方式：
// 1) 弹菜单前调用 ResolveScannerMenuTarget 冻结目标；
// 2) 调用 AddScannerMenuAction 把动作追加到菜单当前位置；
// 3) exec 返回该动作时，用冻结的 filePath 调用 OpenFileInScannerFromMenu。
// ============================================================

#include <QIcon>
#include <QString>

class QAction;
class QMenu;

namespace process_scanner_entry
{
    // ScannerMenuTarget 作用：一次菜单弹出时冻结的扫描目标。
    struct ScannerMenuTarget
    {
        QString filePath;          // filePath：可交给扫描器的本地文件路径（本机分隔符）；不可用时为空。
        QString unavailableReason; // unavailableReason：不可用的原因（已按当前语言取词），可用时为空。
    };

    // ResolveScannerMenuTarget 作用：
    // - 在弹菜单前判定这个文件能不能交给扫描器，并冻结路径；
    // - 调用方式：进程菜单传进程映像路径和所选进程数，模块菜单传模块路径和 1；
    // - 入参 filePath：候选文件路径，可以为空；首尾空白会被去掉；
    // - 入参 selectionCount：本次菜单作用的对象数量；扫描器一次只分析一个文件，大于 1 时判为不可用；
    // - 返回：可用时 filePath 非空、unavailableReason 为空；不可用时 filePath 为空、unavailableReason 写明原因。
    ScannerMenuTarget ResolveScannerMenuTarget(const QString& filePath, int selectionCount);

    // AddScannerMenuAction 作用：
    // - 在 menu 末尾追加“用扫描器分析映像”，并按 target 设置可用状态与悬停说明；
    // - 调用方式：在菜单里希望出现的位置调用（动作按添加顺序排列）；
    // - 入参 menu：目标菜单，为空时返回 nullptr；
    // - 入参 icon：菜单图标，由调用方按所在菜单的着色方式生成；
    // - 入参 target：ResolveScannerMenuTarget 的结果；
    // - 入参 availableToolTip：可用时的悬停说明（调用方已取词）；
    // - 返回：新建的动作，供调用方在 exec 返回后比较；父对象为 menu，随菜单析构。
    QAction* AddScannerMenuAction(
        QMenu* menu,
        const QIcon& icon,
        const ScannerMenuTarget& target,
        const QString& availableToolTip);

    // OpenFileInScannerFromMenu 作用：
    // - 把冻结的路径交给杂项“扫描器”页，并把主窗口带到前台；
    // - 进程详情窗口是独立顶层窗口，主窗口可能被它挡住，切页后需要显式带到前台；
    // - 入参 filePath：ResolveScannerMenuTarget 给出的路径；空路径直接返回 false；
    // - 返回：是否找到主窗口并排队了跳转；找不到主窗口时跳转入口自己写日志。
    bool OpenFileInScannerFromMenu(const QString& filePath);
}
