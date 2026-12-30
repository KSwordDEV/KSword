#pragma once

// ============================================================
// KernelScanProgress.h
// 作用：
// 1) 给 KernelDock 中直接使用 std::thread / QThreadPool 的后台查询提供统一的页内进度投递；
// 2) UI 线程侧：beginStripRun 开始一轮并分配“代次”，finishStripRun 只结束仍属于本轮的进度行；
// 3) 工作线程侧：ThrottledProgressRelay 约每 100ms 合并一次计数，阶段切换和完成立即投递；
//    投递经 Qt::QueuedConnection 回到 UI 线程，再按代次丢弃已被新一轮取代的迟到更新；
// 4) 工作线程从不触碰控件，也不调用语言管理器；阶段文字一律传中文源文，由进度行在 UI 线程翻译。
//
// 调用方式（UI 线程）：
//   const std::uint64_t generation = ksword::kernel_progress::beginStripRun(strip, QStringLiteral("正在枚举…"), 0);
//   ksword::kernel_progress::ThrottledProgressRelay relay(strip, generation, 2);
//   std::thread([relay]() mutable { relay.report(i, total, QStringLiteral("…"), 1); ... }).detach();
//   // 结果回到 UI 线程后：
//   ksword::kernel_progress::finishStripRun(strip, generation);
// ============================================================

#include "../UI/AsyncOperation.h" // ks::ui::AsyncProgress：投递给进度行的进度快照。

#include <QPointer>
#include <QString>
#include <QStringList>
#include <QtGlobal>

#include <chrono>  // std::chrono::steady_clock：工作线程侧节流计时。
#include <cstdint> // std::uint64_t：运行代次。
#include <vector>  // std::vector：命名空间快照行。

class QWidget;
struct KernelDeviceDriverObjectEntry;

namespace ks::ui
{
    class InlineProgressStrip;
}

namespace ksword::kernel_progress
{
    // beginStripRun 作用：在 UI 线程开始一轮新的页内进度，并返回本轮代次。
    // 调用方式：提交后台任务前调用；返回值交给 ThrottledProgressRelay 与 finishStripRun。
    // 传入：strip 为页面已有的进度行（可空）；stageSource 为第一阶段中文源文；total <= 0 表示总量未知。
    // 返回：本轮代次（从 1 递增）；strip 为空时返回 0，后续调用全部安全忽略。
    std::uint64_t beginStripRun(ks::ui::InlineProgressStrip* strip, const QString& stageSource, qint64 total = 0);

    // isStripRunCurrent 作用：判断进度行当前显示的是否仍是指定代次的这一轮。
    // 调用方式：UI 线程里处理迟到回调前调用。
    // 传入：strip 为进度行；generation 为 beginStripRun 的返回值。
    // 返回：进度行仍在运行且代次一致时返回 true。
    bool isStripRunCurrent(const ks::ui::InlineProgressStrip* strip, std::uint64_t generation);

    // finishStripRun 作用：结束指定代次的进度行；代次已被新一轮取代时不做任何事。
    // 调用方式：成功、失败、取消的结果回到 UI 线程时调用；可以重复调用。
    // 传入：strip 为进度行（可空）；generation 为本轮代次。
    void finishStripRun(ks::ui::InlineProgressStrip* strip, std::uint64_t generation);

    // findPageProgressStrip 作用：在页面子树中找到唯一的页内进度行。
    // 调用方式：不方便在页面类里新增成员时（例如 KernelDock 的大页面）按页面查找。
    // 传入：page 为承载进度行的页面根控件。
    // 返回：找到的进度行；没有时返回 nullptr。
    ks::ui::InlineProgressStrip* findPageProgressStrip(QWidget* page);

    // collectUniqueDriverObjectPaths 作用：从命名空间快照中挑出去重后的 \\Driver 对象路径。
    // 调用方式：按 DriverObject 逐个查询的页面（DriverStartIo、IOCTL 派遣表）在工作线程里先调用一次，
    //          结果既是进度总量，也是随后逐个查询的顺序；可在任意线程调用，不访问控件。
    // 传入：objectRows 为 runKernelDeviceDriverObjectsSnapshotTask 返回的对象行。
    // 返回：按原枚举顺序排列、按大小写折叠去重的 DriverObject 路径（已去掉首尾空白）。
    QStringList collectUniqueDriverObjectPaths(const std::vector<KernelDeviceDriverObjectEntry>& objectRows);

    // ThrottleGate：工作线程侧的节流判断，约 100ms 放行一次。
    // - ThrottledProgressRelay 内部使用；需要自定义投递内容的页面（例如把计数写进阶段文字）也可直接复用；
    // - 同一实例只在一个工作线程里使用，不需要加锁。
    class ThrottleGate final
    {
    public:
        // tryPass 作用：判断本次是否应当投递。
        // 传入：force 为 true 时总是放行（阶段切换、完成等必须立即显示的更新）。
        // 返回：true 表示应当投递，并记录本次放行时间；false 表示距离上次放行不足节流间隔。
        bool tryPass(bool force);

    private:
        bool m_hasPassed = false;                               // m_hasPassed：是否已经放行过至少一次。
        std::chrono::steady_clock::time_point m_lastPassTime{}; // m_lastPassTime：上一次放行的时间点。
    };

    // ThrottledProgressRelay：工作线程侧的进度节流投递器。
    // - 在 UI 线程构造（保存进度行的 QPointer 与本轮代次），然后按值移入工作线程；
    // - 同一实例只在一个工作线程里使用，不需要加锁；
    // - report 可以每处理一项就调用，内部按约 100ms 合并，阶段切换与完成立即投递。
    class ThrottledProgressRelay final
    {
    public:
        // 构造函数作用：绑定进度行、代次与阶段总数。
        // 传入：strip 为进度行；generation 为 beginStripRun 返回的代次；stageCount 为阶段总数，<= 0 表示不分阶段。
        ThrottledProgressRelay(ks::ui::InlineProgressStrip* strip, std::uint64_t generation, int stageCount);

        // report 作用：报告当前进度；可在工作线程中高频调用。
        // 传入：done 为已完成量；total 为总量（<= 0 表示未知）；
        //       stageSource 为当前阶段中文源文（固定字面量）；stageIndex 为从 0 开始的阶段序号，-1 表示不分阶段。
        void report(qint64 done, qint64 total, const QString& stageSource, int stageIndex);

    private:
        // post 作用：把一份进度快照排队投递到 UI 线程，并在那里按代次核对后交给进度行。
        // 传入：progress 为待投递的进度快照。
        void post(const ks::ui::AsyncProgress& progress);

        QPointer<ks::ui::InlineProgressStrip> m_strip; // m_strip：目标进度行；页面销毁后自动变空。
        std::uint64_t m_generation = 0;                // m_generation：本轮代次，用于丢弃迟到更新。
        int m_stageCount = -1;                         // m_stageCount：阶段总数，-1 表示不分阶段。
        bool m_hasPosted = false;                      // m_hasPosted：是否已经投递过至少一次。
        ThrottleGate m_gate;                           // m_gate：普通计数更新的节流判断。
        qint64 m_lastDone = -1;                        // m_lastDone：上一次投递的已完成量。
        qint64 m_lastTotal = -1;                       // m_lastTotal：上一次投递的总量。
        int m_lastStageIndex = -2;                     // m_lastStageIndex：上一次投递的阶段序号。
        QString m_lastStageSource;                     // m_lastStageSource：上一次投递的阶段源文。
    };
}
