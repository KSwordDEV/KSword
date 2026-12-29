#pragma once

// HvmPrepareOptions：准备资源之前要选定的 HVM 选项（嵌套、私有 EPT、写权限、#VE、VMFUNC 等）。
//
// 这些选项原先只存在于标题栏 HVM 按钮的右键菜单里，菜单项的点击回调同时承载了
// 互斥检查、写权限前置与高危确认。「虚拟化」页的控制子页也要能改同一组设置，
// 如果两个入口各写一遍检查，迟早会有一边漏掉一条互斥或一次确认。
//
// 所以显示文字、提示、当前值与"请求改成某个值"的完整检查都收在这一处：
// - 右键菜单：MainWindow::showHvmMenu 用这里的文字建菜单项，点击时调用 requestHvmPrepareOption；
// - 控制子页：HvmDock 的「准备前选项」复选框把请求交给 MainWindow，MainWindow 同样调用 requestHvmPrepareOption。
// 两个入口只负责各自的可用性与刷新，真正改设置的路径只有一条。

#include <QString>

class QWidget;

namespace ks::ui
{
    // HvmPrepareOption：一项准备前选项。枚举顺序就是菜单项与复选框的排列顺序。
    enum class HvmPrepareOption
    {
        NestedAllowed,  // 允许嵌套运行（作为 L1）：我们跑在别的 hypervisor 底下。
        NestedDispatch, // 允许来宾嵌套（作为宿主）：别人跑在我们底下。
        HideHypervisor, // 对来宾用户态隐藏 Hypervisor 身份，依赖来宾嵌套。
        LocalEpt,       // 每处理器私有 EPT，Intel 专属。
        EptpSwitch,     // EPT 分离视图用 EPTP 切换后端，Intel 专属。
        WriteAccess,    // 允许 R-1 写操作，两种后端通用。
        Ve,             // 武装 #VE 反射，Intel 专属。
        VmFunc          // 武装 VMFUNC 视图切换，Intel 专属。
    };

    // kHvmPrepareOptions：按显示顺序列出全部选项，供复选框组循环创建。
    inline constexpr HvmPrepareOption kHvmPrepareOptions[] = {
        HvmPrepareOption::NestedAllowed,
        HvmPrepareOption::NestedDispatch,
        HvmPrepareOption::HideHypervisor,
        HvmPrepareOption::LocalEpt,
        HvmPrepareOption::EptpSwitch,
        HvmPrepareOption::WriteAccess,
        HvmPrepareOption::Ve,
        HvmPrepareOption::VmFunc
    };

    // hvmPrepareOptionText：选项的显示文字。
    // - 调用方式：菜单项文字与复选框文字都从这里取，保证两处叫同一个名字；
    // - 传入 option：哪一项；backend：KSWORD_ARK_HVM_BACKEND_*，AMD 上来宾嵌套换成 SVM 的说法；
    // - 返回：已本地化的文字。
    QString hvmPrepareOptionText(HvmPrepareOption option, unsigned long backend);

    // hvmPrepareOptionToolTip：选项的说明，作为菜单项提示和复选框悬停提示的底稿。
    // - 传入 option、backend：同上；
    // - 返回：已本地化的说明，没有说明时返回空串。
    QString hvmPrepareOptionToolTip(HvmPrepareOption option, unsigned long backend);

    // isHvmPrepareOptionIntelOnly：这一项是否只对 Intel VMX/EPT 后端生效。
    // - 调用方式：菜单据此隐藏、控制子页据此置灰；
    // - 返回：true 表示 AMD 和未知后端上不可用。
    bool isHvmPrepareOptionIntelOnly(HvmPrepareOption option);

    // isHvmPrepareOptionChecked：读取这一项当前的真实设置。
    // - 调用方式：建菜单项或刷新复选框时调用，只读进程内状态或 QSettings，不发 IOCTL；
    // - 返回：true 表示当前已开启。
    bool isHvmPrepareOptionChecked(HvmPrepareOption option);

    // requestHvmPrepareOption：请求把一项改成 checked，并执行该项全部互斥检查、写权限前置和高危确认。
    // - 调用方式：只能在 UI 线程调用，因为可能弹出警告框和确认框；菜单和控制子页都走这里；
    // - 传入 parent：弹框的父窗口；option：哪一项；checked：用户想要的新值；
    //   backend：KSWORD_ARK_HVM_BACKEND_*，部分互斥与确认文字随后端变化；
    // - 返回：处理完之后这一项的真实值。被拦下或用户取消时返回原值，调用方据此重设勾选。
    bool requestHvmPrepareOption(
        QWidget* parent,
        HvmPrepareOption option,
        bool checked,
        unsigned long backend);
}
