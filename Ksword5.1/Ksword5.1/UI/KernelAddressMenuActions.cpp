#include "KernelAddressMenuActions.h"

#include "KernelDisassemblyDialog.h"
#include "MainWindowNavigation.h"
#include "../Internationalization/LanguageManager.h"

#include <QAction>
#include <QIcon>
#include <QMenu>
#include <QObject>
#include <QPointer>
#include <QWidget>

// ============================================================
// KernelAddressMenuActions.cpp
// 作用：
// - 实现内核结果表共用的“反汇编此处”“在驱动页定位模块”两项右键动作；
// - 反汇编只读打开 KernelDisassemblyDialog；定位模块通过 MainWindowNavigation
//   切到驱动页“内核模块”并填入过滤词，两者都不会修改内核数据。
// ============================================================

namespace ks::ui
{
    KernelAddressMenuActions AppendKernelAddressActions(
        QMenu& menu,
        QWidget* const dialogParent,
        const KernelAddressJumpTarget& target,
        const bool addSeparator)
    {
        // actions：返回给调用方的两项动作指针。
        KernelAddressMenuActions actions;

        // 两项动作的禁用原因写在悬停说明里，菜单必须打开 tooltip 显示。
        menu.setToolTipsVisible(true);
        if (addSeparator)
        {
            menu.addSeparator();
        }

        // ---- 反汇编此处：只接受内核半区地址，用户态地址交给各页自己的入口 ----
        // canDisassemble：这一行的地址能否用内核反汇编窗口打开。
        const bool canDisassemble = target.address != 0U && IsKernelAddress(target.address);
        actions.disassembleAction = menu.addAction(
            QIcon(QStringLiteral(":/Icon/process_details.svg")),
            ks::i18n::sourceText(QStringLiteral("反汇编此处")));
        actions.disassembleAction->setEnabled(canDisassemble);
        actions.disassembleAction->setToolTip(canDisassemble
            ? ks::i18n::sourceText(QStringLiteral("只读打开这个地址的反汇编，不修改内核内存"))
            : ks::i18n::sourceText(QStringLiteral("此行没有可查看的内核地址")));

        // ---- 在驱动页定位模块：按模块名过滤驱动页“内核模块”列表 ----
        // moduleText：去掉首尾空白后的模块名或路径。
        const QString moduleText = target.moduleText.trimmed();
        actions.locateModuleAction = menu.addAction(
            QIcon(QStringLiteral(":/Icon/process_list.svg")),
            ks::i18n::sourceText(QStringLiteral("在驱动页定位模块")));
        actions.locateModuleAction->setEnabled(!moduleText.isEmpty());
        actions.locateModuleAction->setToolTip(!moduleText.isEmpty()
            ? ks::i18n::sourceText(QStringLiteral("切到驱动页的内核模块列表，按 %1 过滤")).arg(moduleText)
            : ks::i18n::sourceText(QStringLiteral("此行没有记录所属模块")));

        // guardParent：页面可能在菜单关闭前被销毁，点击时先确认父控件还在。
        const QPointer<QWidget> guardParent(dialogParent);
        // frozenTarget：按值保存的跳转目标，点击时不再读取表格当前行。
        const KernelAddressJumpTarget frozenTarget = target;

        QObject::connect(actions.disassembleAction, &QAction::triggered, actions.disassembleAction,
            [guardParent, frozenTarget]()
            {
                if (guardParent.isNull())
                {
                    return;
                }
                OpenKernelAddressDisassembly(guardParent.data(), frozenTarget);
            });

        QObject::connect(actions.locateModuleAction, &QAction::triggered, actions.locateModuleAction,
            [moduleText]()
            {
                // 跳转异步完成；找不到主窗口时导航入口自己记日志。
                RequestFocusDriverKernelModule(moduleText);
            });

        return actions;
    }

    bool OpenKernelAddressDisassembly(QWidget* const dialogParent, const KernelAddressJumpTarget& target)
    {
        // 只打开内核半区地址；0 或用户态地址直接返回，由调用方决定是否另作处理。
        if (target.address == 0U || !IsKernelAddress(target.address))
        {
            return false;
        }
        KernelDisassemblyDialog::openKernelAddress(dialogParent, target.address, target.description);
        return true;
    }
}
