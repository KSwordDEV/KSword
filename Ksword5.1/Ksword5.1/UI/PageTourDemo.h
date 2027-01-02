#pragma once

// ============================================================
// PageTourDemo.h
// 作用：逐页引导里的“切换演示”——讲到某个预设、视图或选项时，引导直接把它切出来给用户看，
//       引导结束（走完、跳过或中止）后恢复引导开始前的状态，不写入用户设置。
// 用法：
// - 页面代码在目标控件上登记演示：
//     ks::ui::RegisterPageTourDemo(combo, {show, restore, area});
//   show(value)：切到 value 对应的状态（只改显示，不保存设置）；restore()：恢复进入第一步演示前的状态；
//   area(host)：可选，演示步骤的光圈范围（宿主坐标），例如把下拉框和它影响的表头一起圈出来。
// - 引导表的目标名写成 “目标名#值”，例如 "ProcessDockViewModeCombo#memory"：
//   进入这一步时调用 show("memory")，整段引导结束后对每个演示过的控件调用一次 restore()。
// - A/B/C 列组页面直接用 RegisterColumnPresetTourDemo，目标名写 “目标名#a / #b / #c”。
// 约束：show 与 restore 只能改界面显示状态，不得保存设置、发起耗时查询或改变业务数据。
// 线程：只在 GUI 线程调用。
// ============================================================

#include <QList>
#include <QRect>
#include <QString>

#include <functional>

class QAbstractButton;
class QTableView;
class QWidget;

namespace ks::ui
{
    // PageTourDemo：一个控件上登记的切换演示。
    struct PageTourDemo
    {
        std::function<void(const QString& value)> show; // 切到指定值给用户看（不保存设置）。
        std::function<void()> restore;                  // 恢复引导开始前的状态。
        std::function<QRect(QWidget* host)> area;       // 可选：演示步骤的光圈范围（宿主坐标）；为空时圈住目标控件。
    };

    // RegisterPageTourDemo：
    // - 作用：在 target 上登记（或替换）切换演示；演示随 target 销毁；
    // - 传入 target：引导表里写的目标控件；demo：演示回调。target 为空时什么都不做。
    void RegisterPageTourDemo(QWidget* target, PageTourDemo demo);

    // FindPageTourDemo：
    // - 作用：取 target 上登记的切换演示；
    // - 传出：演示指针（与 target 同生命周期）；没有登记或 target 为空时返回 nullptr。
    const PageTourDemo* FindPageTourDemo(const QWidget* target);

    // RegisterColumnPresetTourDemo：
    // - 作用：给“A/B/C 列组按钮 + 表格”这类页面登记切换演示。引导表目标名写成 “目标名#a”“#b”“#c”，
    //   进入这一步时按下对应字母按钮，用户直接看到这组列；整段引导结束后恢复原来的列组或自定义列。
    // - 传入 target：引导表里写的目标控件；buttons：按 A、B、C 顺序排列的列组按钮；
    //   tables：受列组影响的表格，恢复自定义列时逐列还原显隐，光圈也会圈住其中可见表格的表头；
    //   markCustom：可选。引导开始前是自定义列时，恢复列显隐后由它把按钮改回“无选中”；
    //   为空时逐个取消按钮选中（适用于不在互斥按钮组里的按钮）。
    // - 约束：调用方保证按下列组按钮只切换列显隐，不保存设置、不发起查询。
    void RegisterColumnPresetTourDemo(
        QWidget* target,
        const QList<QAbstractButton*>& buttons,
        const QList<QTableView*>& tables,
        std::function<void()> markCustom = {});

    // SplitPageTourTarget：
    // - 作用：把引导表里的目标名拆成“查找名”与“演示值”；
    // - 例：SplitPageTourTarget("ProcessDockViewModeCombo#memory", &name, &value) → name = "ProcessDockViewModeCombo"，value = "memory"；
    //   没有 “#” 时 value 为空。
    void SplitPageTourTarget(const QString& target, QString* name, QString* value);
}
