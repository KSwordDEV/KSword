#pragma once

// ============================================================
// ProcessProgressStrips.h
// 作用：
// 1) 进程详情“模块”页三类后台操作（模块刷新、DLL 劫持检测、注入检查）共用的页内进度行：
//    每类操作一条共享 InlineProgressStrip，挂在模块状态标签下方，跨次运行复用，空闲时隐藏不占位；
// 2) 为没有 AsyncOperation 令牌的 QRunnable 扫描提供“本次运行取消标记”：
//    用户点进度行的取消按钮、或所在窗口销毁时置位，后台扫描在步骤之间读取；
// 3) 进程列表判定说明条下方的“签名校验 n/N”进度：只在已校验数量确实增长时显示，
//    周期刷新不登记 kPro 任务，停滞或暂停刷新后自动收起。
// 说明：状态只保存在进度行控件自身（动态属性与子对象），宿主类头文件无需新增成员。
// ============================================================

#include <atomic>
#include <memory>

class QBoxLayout;
class QWidget;

namespace ks::ui
{
    class InlineProgressStrip;
}

namespace process_progress_strips
{
    // ModuleTabTask 作用：区分模块页上三类可同时运行的后台操作，每类各占一条进度行。
    enum class ModuleTabTask : int
    {
        ModuleRefresh = 1,   // ModuleRefresh：模块列表刷新（可选签名校验）。
        DllHijack = 2,       // DllHijack：DLL 劫持候选检测。
        InjectionTrace = 3   // InjectionTrace：快速/深度注入检查。
    };

    // RunCancelFlag 作用：一次后台扫描的取消标记；UI 线程置位，worker 线程只读。
    using RunCancelFlag = std::shared_ptr<std::atomic_bool>;

    // FindModuleTabStrip 作用：查找模块页上某类操作已创建的进度行。
    // 调用方式：进度回调、完成回调里调用；只遍历模块页的直接子控件，开销很小。
    // 传入：moduleTab 为模块页容器；task 为操作类别。
    // 传出：找到返回进度行；模块页为空或尚未创建时返回 nullptr。
    ks::ui::InlineProgressStrip* FindModuleTabStrip(QWidget* moduleTab, ModuleTabTask task);

    // EnsureModuleTabStrip 作用：查找或创建某类操作的进度行，并插到状态标签（及已有进度行）之后。
    // 调用方式：操作开始时调用一次，随后对返回值调用 start()/setCancelHandler()。
    // 传入：moduleTab 为模块页容器；moduleLayout 为模块页总布局；anchor 为模块状态标签；task 为操作类别。
    // 传出：进度行指针；模块页尚未构建（容器、布局或标签为空）时返回 nullptr，调用方照常执行业务。
    ks::ui::InlineProgressStrip* EnsureModuleTabStrip(
        QWidget* moduleTab,
        QBoxLayout* moduleLayout,
        QWidget* anchor,
        ModuleTabTask task);

    // BeginStripRunCancel 作用：为进度行的本次运行创建新的取消标记。
    // 调用方式：提交后台扫描前调用，把返回的标记按值交给 worker；
    //          进度行（随所在窗口）销毁时标记自动置位，后台扫描随即提前结束。
    // 传入：strip 为本次运行使用的进度行，可为空（此时仍返回一个独立标记，只是不随窗口销毁置位）。
    // 传出：新的取消标记，初始为 false。上一轮遗留的标记会先被置位并移除。
    RunCancelFlag BeginStripRunCancel(ks::ui::InlineProgressStrip* strip);

    // EndStripRunCancel 作用：本次运行结束（或窗口析构）时移除取消标记持有者。
    // 调用方式：完成回调与窗口析构中调用；移除时会把该轮标记置位，对已结束的扫描没有影响。
    // 传入：strip 为进度行，可为空。
    void EndStripRunCancel(ks::ui::InlineProgressStrip* strip);

    // UpdateSignatureFillProgress 作用：按本轮统计刷新进程列表的“签名校验 n/N”进度行。
    // 调用方式：进程列表摘要重算时调用（每次表格重建末尾）；只在已校验数增长时显示，
    //          全部校验完成、没有可校验项或连续若干个刷新周期没有进展时收起。
    // 传入：page 为进程列表页容器；pageLayout 为页主布局；anchor 为判定说明条（进度行插在它后面）；
    //      verifiedCount 为已完成签名校验的进程数；checkableCount 为有映像路径、需要校验的进程数；
    //      refreshIntervalMs 为当前刷新间隔毫秒数，用于推算“停滞”判断窗口。
    // 传出：无。
    void UpdateSignatureFillProgress(
        QWidget* page,
        QBoxLayout* pageLayout,
        QWidget* anchor,
        int verifiedCount,
        int checkableCount,
        int refreshIntervalMs);
}
