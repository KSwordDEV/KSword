#pragma once
// ============================================================
// KernelAddressMenuActions.h
// 作用：
// - 给内核结果表（SSDT、Inline Hook、回调、IoTimer、派遣函数等）的右键菜单
//   统一追加“反汇编此处”“在驱动页定位模块”两项；
// - 每张表只负责在弹菜单前把这一行的地址和模块冻结成 KernelAddressJumpTarget，
//   菜单项的启用、悬停说明和点击后的跳转都由这里处理，各页不再各写一套。
// 调用方式：
//   ks::ui::KernelAddressJumpTarget target;      // 弹菜单前冻结
//   target.address = row.handlerAddress;
//   target.description = QStringLiteral("SSDT / NtOpenProcess");
//   target.moduleText = row.moduleName;
//   ks::ui::AppendKernelAddressActions(menu, this, target);
//   menu.exec(...);                               // 点击后由菜单项自己完成跳转
// ============================================================

#include <QString>

#include <cstdint>

class QAction;
class QMenu;
class QWidget;

namespace ks::ui
{
    // KernelAddressJumpTarget：
    // - 作用：一行结果的跳转目标，必须在菜单弹出前从当前行冻结；
    // - address：要反汇编的地址；不在内核地址半区时“反汇编此处”禁用；
    // - description：反汇编窗口里显示的来源说明，例如“SSDT / NtOpenProcess / 当前地址”；
    // - moduleText：地址所属模块的名称或完整路径；为空时“在驱动页定位模块”禁用。
    struct KernelAddressJumpTarget
    {
        std::uint64_t address = 0;   // address：要反汇编的内核地址，0 表示这一行没有地址。
        QString description;         // description：反汇编窗口的来源说明。
        QString moduleText;          // moduleText：所属模块名或路径，用于驱动页“内核模块”过滤。
    };

    // KernelAddressMenuActions：
    // - 作用：AppendKernelAddressActions 返回的两项菜单动作，调用方一般不需要再处理；
    // - 需要在某些行上额外改写悬停说明或隐藏时，可以通过这两个指针访问。
    struct KernelAddressMenuActions
    {
        QAction* disassembleAction = nullptr;  // disassembleAction：“反汇编此处”。
        QAction* locateModuleAction = nullptr; // locateModuleAction：“在驱动页定位模块”。
    };

    // AppendKernelAddressActions：
    // - 作用：在 menu 末尾追加“反汇编此处”“在驱动页定位模块”，并把点击处理接好；
    // - 入参 menu：目标右键菜单（栈上或堆上均可，动作归菜单所有）；
    // - 入参 dialogParent：反汇编窗口的父控件，通常传当前页面 this；页面销毁后点击会被忽略；
    // - 入参 target：弹菜单前冻结的跳转目标，按值保存，点击时不再读取表格；
    // - 入参 addSeparator：为 true 时先加一条分隔线，把这两项和页面自己的动作分开；
    // - 返回：两项动作的指针。地址无效或没有模块时对应项禁用，并在悬停说明里写原因。
    KernelAddressMenuActions AppendKernelAddressActions(
        QMenu& menu,
        QWidget* dialogParent,
        const KernelAddressJumpTarget& target,
        bool addSeparator = true);

    // OpenKernelAddressDisassembly：
    // - 作用：双击结果行时直接打开反汇编；地址不在内核半区时什么都不做并返回 false；
    // - 入参 dialogParent：反汇编窗口的父控件；
    // - 入参 target：要打开的跳转目标；
    // - 返回：是否打开了反汇编窗口。
    bool OpenKernelAddressDisassembly(QWidget* dialogParent, const KernelAddressJumpTarget& target);
}
