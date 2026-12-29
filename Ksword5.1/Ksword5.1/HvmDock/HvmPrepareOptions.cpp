// HvmPrepareOptions.cpp
//
// 准备前选项的唯一实现。下面每个 request* 函数都是从标题栏 HVM 右键菜单的点击回调
// 原样搬过来的：互斥判断、写权限前置、高危确认与提示文字逐字未改，只是把
// "把菜单项勾回去"换成了"返回真实值"，由调用方（菜单项或复选框）自己重设勾选。

#include "HvmPrepareOptions.h"

#include "../Framework.h"
#include "../Framework/DestructiveActionConfirmation.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/HvmControl.h"
#include "../UI/HvmWriteAccessGate.h"

#include <QMessageBox>

namespace
{
    // optionLogName：把选项名转成不需要翻译的日志标识。
    // - 调用方式：requestHvmPrepareOption 写日志时调用；
    // - 传入 option：哪一项；返回：小写 ASCII 名字（小写下划线形式不会被语言包抽取）。
    const char* optionLogName(const ks::ui::HvmPrepareOption option)
    {
        switch (option)
        {
        case ks::ui::HvmPrepareOption::NestedAllowed:
            return "nested_allowed";
        case ks::ui::HvmPrepareOption::NestedDispatch:
            return "nested_dispatch";
        case ks::ui::HvmPrepareOption::HideHypervisor:
            return "hide_hypervisor";
        case ks::ui::HvmPrepareOption::LocalEpt:
            return "local_ept";
        case ks::ui::HvmPrepareOption::EptpSwitch:
            return "eptp_switch";
        case ks::ui::HvmPrepareOption::WriteAccess:
            return "write_access";
        case ks::ui::HvmPrepareOption::Ve:
            return "ve";
        case ks::ui::HvmPrepareOption::VmFunc:
            return "vm_func";
        }
        return "unknown";
    }

    // requestNestedDispatch：开关「允许来宾嵌套（作为宿主）」。
    // - 传入 parent：弹框父窗口；checked：想要的新值；backend：当前后端；
    // - 无返回值，结果由调用方重新读取设置得到。
    void requestNestedDispatch(QWidget* const parent, const bool checked, const unsigned long backend)
    {
        if (!checked)
        {
            ksword::hvm::setNestedDispatchEnabled(false);
            return;
        }
        // 互斥是驱动的硬拒绝：嵌套要把来宾的 EPT 层次和我们的合成成一个指针，
        // 而私有根会让这个合成变成处理器相关的。同时请求会被判
        // STATUS_INVALID_PARAMETER，而那条回答只说"请求不合法"，不指哪一位。
        if (backend == KSWORD_ARK_HVM_BACKEND_VMX && ksword::hvm::isLocalEptEnabled())
        {
            QMessageBox::warning(
                parent,
                ks::i18n::sourceText(QStringLiteral("嵌套派发与私有 EPT 互斥")),
                ks::i18n::sourceText(QStringLiteral("嵌套派发与每处理器私有 EPT 不能同时开启，驱动会拒绝。请先关闭「每处理器私有 EPT」。")));
            return;
        }
        // 写权限前置：放开一个来宾可见的、能改变它自己执行环境的能力，
        // 与 VMFUNC 同类。
        if (!ksword::hvm::isWriteAccessEnabled())
        {
            QMessageBox::warning(
                parent,
                ks::i18n::sourceText(QStringLiteral("嵌套派发需要先开启写权限")),
                ks::i18n::sourceText(QStringLiteral("嵌套派发会向来宾开放 VMX 或 SVM 能力，属于写权限门管辖的范围。请先打开「允许 R-1 写操作」。")));
            return;
        }
        // 统一高危确认：确认文字随后端变化，suppressionKey 与菜单原来用的一致。
        const bool confirmed = ks::ui::confirmDestructiveAction(
            parent,
            QStringLiteral("HvmEnableNestedDispatch"),
            ks::i18n::sourceText(QStringLiteral("允许来宾嵌套")),
            ks::i18n::sourceText(QStringLiteral("本机全部 ring 0 代码")),
            backend == KSWORD_ARK_HVM_BACKEND_SVM
                ? ks::i18n::sourceText(QStringLiteral("AMD 来宾将获得实验性嵌套 SVM 能力，通过 VMCB 反射与 NPT 合成运行内层代码。每核需要额外资源；完整内层系统兼容性及性能尚未验收。"))
                : ks::i18n::sourceText(QStringLiteral("开启后，本机任何 ring 0 代码都能在 KSword 之下启动虚拟机，KSword 只能看到其退出事件，看不到内部运行内容。每核需额外占用若干内存页，来宾频繁进出 L2 时开销较大。")));
        if (!confirmed)
        {
            return;
        }
        ksword::hvm::setNestedDispatchEnabled(true);
    }

    // requestLocalEpt：开关「每处理器私有 EPT」。
    // 私有 EPT 不放开能力，只是让已有的视图/授权在多核上安全，所以不走高风险确认——
    // 真正危险的是视图本身，那由写权限门管。
    // - 传入 parent：弹框父窗口；checked：想要的新值。
    void requestLocalEpt(QWidget* const parent, const bool checked)
    {
        // 互斥不是偏好而是驱动的硬拒绝：与 EPTP 切换后端同时请求会在任何
        // 分配之前被判 INVALID_REQUEST。这里拦下来并说明原因，比让用户攒出
        // 一个必然失败的组合再去猜协议状态码强。
        if (checked && ksword::hvm::isEptpSwitchEnabled())
        {
            QMessageBox::warning(
                parent,
                ks::i18n::sourceText(QStringLiteral("私有 EPT 与 EPTP 切换后端互斥")),
                ks::i18n::sourceText(QStringLiteral("EPTP 切换后端靠在多份 EPT 层次之间换 EPTP 来做视图，私有 EPT 则要给每个处理器各自一份层次，两者对层次的用法冲突，驱动会在分配任何资源之前拒绝同时请求。请先关掉「EPT 分离视图用 EPTP 切换后端」。")));
            return;
        }
        /*
         * 与 VMFUNC 也互斥。
         *
         * 漏掉的后果比"少一次提示"重：驱动确实会拒绝这个组合，但它返回的
         * STATUS_INVALID_PARAMETER 在 START_RESIDENT 上没有对应的状态映射，
         * 报成 RENDEZVOUS_FAILED —— 一个与真因毫无关系的名字，会把人引到
         * 多核同步那边去查。
         */
        if (checked && ksword::hvm::isVmFuncEnabled())
        {
            QMessageBox::warning(
                parent,
                ks::i18n::sourceText(QStringLiteral("私有 EPT 与 VMFUNC 互斥")),
                ks::i18n::sourceText(QStringLiteral("VMFUNC 要求所有处理器共享同一份 EPTP list，而私有 EPT 要给每个处理器各自一份层次，驱动会拒绝同时请求。请先关掉「武装 VMFUNC / EPTP 切换」。")));
            return;
        }
        // 与嵌套派发也互斥，方向必须补齐：从这一侧进来的人同样会撞上
        // 那句不指出哪一位的"请求不合法"。
        if (checked && ksword::hvm::isNestedDispatchEnabled())
        {
            QMessageBox::warning(
                parent,
                ks::i18n::sourceText(QStringLiteral("私有 EPT 与嵌套派发互斥")),
                ks::i18n::sourceText(QStringLiteral("嵌套派发与每处理器私有 EPT 不能同时开启，驱动会拒绝。请先关闭「允许来宾嵌套（作为宿主）」。")));
            return;
        }
        ksword::hvm::setLocalEptEnabled(checked);
    }

    // requestEptpSwitch：开关「EPT 分离视图用 EPTP 切换后端」。
    // 这一项选的是"用哪套机器装视图"。关掉时行为与默认后端逐字节相同，所以不走高风险确认。
    // - 传入 parent：弹框父窗口；checked：想要的新值。
    void requestEptpSwitch(QWidget* const parent, const bool checked)
    {
        if (!checked)
        {
            ksword::hvm::setEptpSwitchEnabled(false);
            return;
        }
        // 与私有 EPT、VMFUNC 互斥，驱动会在分配资源前拒绝。
        if (ksword::hvm::isLocalEptEnabled() || ksword::hvm::isVmFuncEnabled())
        {
            QMessageBox::warning(
                parent,
                ks::i18n::sourceText(QStringLiteral("EPTP 切换后端与私有 EPT、VMFUNC 互斥")),
                ks::i18n::sourceText(QStringLiteral("EPTP 切换后端不能与每处理器私有 EPT 或 VMFUNC 同时开启，驱动会在分配资源前拒绝。请先关闭「每处理器私有 EPT」和「武装 VMFUNC 视图切换」。")));
            return;
        }
        ksword::hvm::setEptpSwitchEnabled(true);
    }

    // requestWriteAccess：开关「允许 R-1 写操作」。
    // 打开写权限等于解锁一整类可改写系统状态的能力，必须确认一次。
    // 确认文案与 suppressionKey 只存在于 HvmWriteAccessGate 一处，这里不另拼。
    // - 传入 parent：弹框父窗口；checked：想要的新值。
    void requestWriteAccess(QWidget* const parent, const bool checked)
    {
        if (!checked)
        {
            ksword::hvm::setWriteAccessEnabled(false);
            return;
        }
        (void)ks::ui::requestHvmWriteAccess(parent);
    }

    // requestVe：开关「武装 #VE 反射」。
    // 本模块唯一一个「配错就是当场蓝屏」的开关，门禁因此比写权限更多：
    // guest 就是正在跑的这台 Windows，它的 IDT[20] 没有 #VE 处理程序。
    // - 传入 parent：弹框父窗口；checked：想要的新值。
    void requestVe(QWidget* const parent, const bool checked)
    {
        if (!checked)
        {
            ksword::hvm::setVeEnabled(false);
            return;
        }
        // 门禁一：裸机宿主机上不给开。#VE 配错的代价是整台机器立刻重启，
        // 唯一可以承受这个代价的地方是虚拟机里。
        if (!ksword::hvm::isNestedAllowed())
        {
            QMessageBox::warning(
                parent,
                ks::i18n::sourceText(QStringLiteral("#VE 需要先进入嵌套模式")),
                ks::i18n::sourceText(QStringLiteral("#VE 只能在嵌套模式下武装，也就是只能在虚拟机里。配错的代价是整台机器立刻 triple fault 重启，这个代价只有虚拟机承受得起。请先打开「允许嵌套运行（作为 L1）」。")));
            return;
        }
        // 门禁二：写权限是前置，#VE 属于会改变 guest 可见行为的一类能力。
        if (!ksword::hvm::isWriteAccessEnabled())
        {
            QMessageBox::warning(
                parent,
                ks::i18n::sourceText(QStringLiteral("#VE 需要先开启写权限")),
                ks::i18n::sourceText(QStringLiteral("武装 #VE 会改变 guest 可见的异常行为，属于写权限门管辖的范围。请先打开「允许 R-1 写操作」。")));
            return;
        }
        // 门禁三：标准高风险确认。
        const bool confirmed = ks::ui::confirmDestructiveAction(
            parent,
            QStringLiteral("HvmEnableVe"),
            ks::i18n::sourceText(QStringLiteral("武装 #VE 反射")),
            ks::i18n::sourceText(QStringLiteral("当前虚拟机的运行中内核")),
            ks::i18n::sourceText(QStringLiteral("#VE 会把 EPT violation 变成来宾内的 20 号异常。当前 Windows 没有 #VE 处理程序，一旦投递，虚拟机会立即三重故障重启，且不留崩溃转储。")));
        if (!confirmed)
        {
            return;
        }
        // 门禁四：最后一次，默认落在取消上。
        const auto answer = QMessageBox::warning(
            parent,
            ks::i18n::sourceText(QStringLiteral("确认武装 #VE")),
            ks::i18n::sourceText(QStringLiteral("武装后只是打开控制位，驱动仍有两道保护阻止实际投递 #VE。要真正收到 #VE，需在来宾内安装处理程序并解除保护，KSword 不提供这些步骤。确定要武装吗？")),
            QMessageBox::Yes | QMessageBox::Cancel,
            QMessageBox::Cancel);
        // armed：用户在最后一道确认里是否选了“是”。
        const bool armed = answer == QMessageBox::Yes;
        ksword::hvm::setVeEnabled(armed);
    }

    // requestVmFunc：开关「武装 VMFUNC 视图切换」。
    // 不会蓝屏，但会把 EPTP list 里的每个域发布给任意 ring 3 线程。
    // - 传入 parent：弹框父窗口；checked：想要的新值。
    void requestVmFunc(QWidget* const parent, const bool checked)
    {
        if (!checked)
        {
            ksword::hvm::setVmFuncEnabled(false);
            return;
        }
        // 与 EPTP 切换后端互斥：VMFUNC 要所有处理器共享同一份 EPTP list，
        // 而 EPTP 切换后端要在多份层次之间换 EPTP，驱动会直接拒绝这个组合。
        if (ksword::hvm::isEptpSwitchEnabled())
        {
            QMessageBox::warning(
                parent,
                ks::i18n::sourceText(QStringLiteral("VMFUNC 与 EPTP 切换后端互斥")),
                ks::i18n::sourceText(QStringLiteral("VMFUNC 要求所有处理器共享同一份 EPTP list，而 EPTP 切换后端要在多份 EPT 层次之间换 EPTP，驱动会在分配任何资源之前拒绝同时请求。请先关掉「EPT 分离视图用 EPTP 切换后端」。")));
            return;
        }
        // 与私有 EPT 也互斥：驱动的拒绝会以 RENDEZVOUS_FAILED 这个与真因无关的
        // 名字出现，在这里拦下更省事。
        if (ksword::hvm::isLocalEptEnabled())
        {
            QMessageBox::warning(
                parent,
                ks::i18n::sourceText(QStringLiteral("VMFUNC 与私有 EPT 互斥")),
                ks::i18n::sourceText(QStringLiteral("VMFUNC 要求所有处理器共享同一份 EPTP list，而私有 EPT 要给每个处理器各自一份层次，驱动会拒绝同时请求。请先关掉「每处理器私有 EPT」。")));
            return;
        }
        // 写权限前置：武装一个 guest 可见的切换接口属于改变系统行为。
        if (!ksword::hvm::isWriteAccessEnabled())
        {
            QMessageBox::warning(
                parent,
                ks::i18n::sourceText(QStringLiteral("VMFUNC 需要先开启写权限")),
                ks::i18n::sourceText(QStringLiteral("武装 VMFUNC 会让 guest 获得一个驱动观测不到的视图切换能力，属于写权限门管辖的范围。请先打开「允许 R-1 写操作」。")));
            return;
        }
        // 统一高危确认，确认与否直接决定最终值。
        const bool confirmed = ks::ui::confirmDestructiveAction(
            parent,
            QStringLiteral("HvmEnableVmFunc"),
            ks::i18n::sourceText(QStringLiteral("武装 VMFUNC 视图切换")),
            ks::i18n::sourceText(QStringLiteral("EPTP list 中的全部执行域")),
            ks::i18n::sourceText(QStringLiteral("VMFUNC 不做 CPL 检查：武装之后，任意进程里的任意用户态线程都能用一条指令切换当前使用的 EPT 视图，不产生 VM exit，驱动也不会被通知。域只能被拿掉权限，所以切过去拿不到新的访问权，但这仍然是一个你观测不到的状态变化。")));
        ksword::hvm::setVmFuncEnabled(confirmed);
    }
}

namespace ks::ui
{
    QString hvmPrepareOptionText(const HvmPrepareOption option, const unsigned long backend)
    {
        // amd：AMD 后端上来宾嵌套换成 SVM 的说法，其余各项文字与后端无关。
        const bool amd = backend == KSWORD_ARK_HVM_BACKEND_SVM;
        switch (option)
        {
        case HvmPrepareOption::NestedAllowed:
            return ks::i18n::sourceText(QStringLiteral("允许嵌套运行（作为 L1）"));
        case HvmPrepareOption::NestedDispatch:
            return amd
                ? ks::i18n::sourceText(QStringLiteral("允许来宾嵌套 SVM（实验性）"))
                : ks::i18n::sourceText(QStringLiteral("允许来宾嵌套（作为宿主）"));
        case HvmPrepareOption::HideHypervisor:
            return ks::i18n::sourceText(QStringLiteral("对来宾用户态隐藏 Hypervisor 身份"));
        case HvmPrepareOption::LocalEpt:
            return ks::i18n::sourceText(QStringLiteral("每处理器私有 EPT（多核可用视图）"));
        case HvmPrepareOption::EptpSwitch:
            return ks::i18n::sourceText(QStringLiteral("EPT 分离视图用 EPTP 切换后端"));
        case HvmPrepareOption::WriteAccess:
            return ks::i18n::sourceText(QStringLiteral("允许 R-1 写操作"));
        case HvmPrepareOption::Ve:
            return ks::i18n::sourceText(QStringLiteral("武装 #VE 反射（危险）"));
        case HvmPrepareOption::VmFunc:
            return ks::i18n::sourceText(QStringLiteral("武装 VMFUNC 视图切换"));
        }
        return QString();
    }

    QString hvmPrepareOptionToolTip(const HvmPrepareOption option, const unsigned long backend)
    {
        // amd：嵌套两项的说明按后端分别写，AMD 与 Intel 的前提和代价不同。
        const bool amd = backend == KSWORD_ARK_HVM_BACKEND_SVM;
        switch (option)
        {
        case HvmPrepareOption::NestedAllowed:
            return amd
                ? ks::i18n::sourceText(QStringLiteral("裸机无需外层嵌套许可。作为来宾运行时仅支持显式允许的 VMware 外层；Hyper-V/VBS 和未知外层不会因打开此选项而获准。"))
                : ks::i18n::sourceText(QStringLiteral("在虚拟机内或开着 VBS/HVCI 的机器上，KSwordVM 只能作为 L1 运行：每条 VMX 操作都由外层 hypervisor 模拟，性能明显下降，可用能力也只剩外层愿意暴露的那部分。"));
        case HvmPrepareOption::NestedDispatch:
            return amd
                ? ks::i18n::sourceText(QStringLiteral("在 AMD 上启用实验性 VMCB 分派、退出反射与 NPT 合成。必须在准备资源前选择；改变后先停止、释放并重新准备。本开关不持久化，内层系统启动尚未验收。"))
                : ks::i18n::sourceText(QStringLiteral("允许 VMware、WSL2 等在 KSword 之下运行虚拟机；关闭时它们无法启动虚拟机。与每处理器私有 EPT 互斥，此设置不保存。"));
        case HvmPrepareOption::HideHypervisor:
            return ks::i18n::sourceText(QStringLiteral("启动常驻时生效，需要先允许来宾嵌套。此设置不保存。"));
        case HvmPrepareOption::LocalEpt:
            return ks::i18n::sourceText(QStringLiteral("给每个处理器一份私有 EPT 层次，翻转只落在取到 exit 的那个处理器上。打开后才能在多核机器上安装 EPT 视图；关着时视图仍然只能在单核拓扑安装。与 VMFUNC、嵌套 VMX 互斥，且每核要多花若干页。"));
        case HvmPrepareOption::EptpSwitch:
            return ks::i18n::sourceText(QStringLiteral("改用 EPTP 切换安装 EPT 视图，不需要 MTF 和 VMFUNC，适合拿不到 MTF 的嵌套 Hyper-V 来宾。与私有 EPT、VMFUNC 互斥；修改后需重新准备资源。"));
        case HvmPrepareOption::WriteAccess:
            return ks::i18n::sourceText(QStringLiteral("关闭时 HVM 只做观测，改写类功能不可用；打开前需要确认，设置会保存。"));
        case HvmPrepareOption::Ve:
            return ks::i18n::sourceText(QStringLiteral("把 EPT violation 反射为来宾的 #VE（向量 20）。驱动另有两道保护阻止实际投递。此设置不保存，重启 KSword 后恢复关闭。"));
        case HvmPrepareOption::VmFunc:
            return ks::i18n::sourceText(QStringLiteral("武装后，来宾内任意 ring 3 线程都能用 VMFUNC 切换 EPT 视图（只能收紧权限），不产生 VM exit，驱动无法察觉。此设置不保存。"));
        }
        return QString();
    }

    bool isHvmPrepareOptionIntelOnly(const HvmPrepareOption option)
    {
        // 与右键菜单原来按 Intel 后端显示的那一组逐项一致。
        switch (option)
        {
        case HvmPrepareOption::HideHypervisor:
        case HvmPrepareOption::LocalEpt:
        case HvmPrepareOption::EptpSwitch:
        case HvmPrepareOption::Ve:
        case HvmPrepareOption::VmFunc:
            return true;
        case HvmPrepareOption::NestedAllowed:
        case HvmPrepareOption::NestedDispatch:
        case HvmPrepareOption::WriteAccess:
            return false;
        }
        return false;
    }

    bool isHvmPrepareOptionChecked(const HvmPrepareOption option)
    {
        // 每项直接读 HvmControl 的权威来源，不在界面上另存一份。
        switch (option)
        {
        case HvmPrepareOption::NestedAllowed:
            return ksword::hvm::isNestedAllowed();
        case HvmPrepareOption::NestedDispatch:
            return ksword::hvm::isNestedDispatchEnabled();
        case HvmPrepareOption::HideHypervisor:
            return ksword::hvm::isHypervisorHidden();
        case HvmPrepareOption::LocalEpt:
            return ksword::hvm::isLocalEptEnabled();
        case HvmPrepareOption::EptpSwitch:
            return ksword::hvm::isEptpSwitchEnabled();
        case HvmPrepareOption::WriteAccess:
            return ksword::hvm::isWriteAccessEnabled();
        case HvmPrepareOption::Ve:
            return ksword::hvm::isVeEnabled();
        case HvmPrepareOption::VmFunc:
            return ksword::hvm::isVmFuncEnabled();
        }
        return false;
    }

    bool requestHvmPrepareOption(
        QWidget* const parent,
        const HvmPrepareOption option,
        const bool checked,
        const unsigned long backend)
    {
        // 按项分派到各自的检查；嵌套运行与隐藏身份没有前置检查，直接写入。
        switch (option)
        {
        case HvmPrepareOption::NestedAllowed:
            // 嵌套模式不改写任何系统状态，所以不走高风险确认。
            ksword::hvm::setNestedAllowed(checked);
            break;
        case HvmPrepareOption::NestedDispatch:
            requestNestedDispatch(parent, checked, backend);
            break;
        case HvmPrepareOption::HideHypervisor:
            ksword::hvm::setHypervisorHidden(checked);
            break;
        case HvmPrepareOption::LocalEpt:
            requestLocalEpt(parent, checked);
            break;
        case HvmPrepareOption::EptpSwitch:
            requestEptpSwitch(parent, checked);
            break;
        case HvmPrepareOption::WriteAccess:
            requestWriteAccess(parent, checked);
            break;
        case HvmPrepareOption::Ve:
            requestVe(parent, checked);
            break;
        case HvmPrepareOption::VmFunc:
            requestVmFunc(parent, checked);
            break;
        }

        // applied：检查与确认结束后的真实值，被拦下或取消时就是原值。
        const bool applied = isHvmPrepareOptionChecked(option);
        kLogEvent optionEvent;
        info << optionEvent
            << "[HVM] 准备前选项变更 option="
            << optionLogName(option)
            << " requested="
            << (checked ? 1 : 0)
            << " applied="
            << (applied ? 1 : 0)
            << eol;
        return applied;
    }
}
