#pragma once

// ============================================================
// DiskTaskProgress.h
// 作用：
// 1) 为磁盘编辑器里耗时数分钟的后台任务（范围搜索/哈希/导出/导入/对比/读扫、
//    原始文件导出与原始 PE 读取）提供统一的“进度 + 取消”控制结构；
// 2) 后台线程只调用 DiskJobControl::reportProgress / cancelRequested，
//    绝不触碰任何 Qt 控件；界面投递由调用方在回调里自行完成；
// 3) DiskProgressThrottle 把逐块进度节流到约 100ms 一次，避免事件队列被刷满；
// 4) FormatDiskByteStage 只在 UI 线程调用，翻译阶段模板后填入已处理/总字节数。
// ============================================================

#include <QString>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>

namespace ks::misc
{
    // DiskCancelFlag：界面与后台线程共享的取消标志；为空表示该任务不支持取消。
    using DiskCancelFlag = std::shared_ptr<std::atomic_bool>;

    // DiskJobControl 作用：
    // - 一次后台任务的控制句柄，按值拷贝进工作线程；
    // - progress 由后台线程调用，参数为已处理字节与总字节（总字节为 0 表示未知）；
    // - cancelFlag 非空时，后台循环在每个数据块边界检查一次。
    // 调用方式：
    //   DiskJobControl control;
    //   control.progress = [](std::uint64_t done, std::uint64_t total) { ...节流后投递... };
    //   control.cancelFlag = std::make_shared<std::atomic_bool>(false);
    struct DiskJobControl
    {
        std::function<void(std::uint64_t, std::uint64_t)> progress; // progress：后台线程进度回调，可为空。
        DiskCancelFlag cancelFlag;                                   // cancelFlag：共享取消标志，可为空。

        // cancelRequested 作用：返回界面是否已请求停止。
        // 返回：cancelFlag 为空时恒为 false；否则为标志的当前值。
        bool cancelRequested() const noexcept;

        // reportProgress 作用：把进度交给回调（回调为空时忽略）。
        // 传入：doneBytes 为已处理字节；totalBytes 为计划总字节，0 表示未知。
        void reportProgress(std::uint64_t doneBytes, std::uint64_t totalBytes) const;
    };

    // DiskProgressThrottle 作用：
    // - 后台线程每处理一个块就调用 shouldPost，返回 true 时才向界面投递；
    // - 首次调用与完成（done >= total 且 total > 0）总是放行，其余至少间隔 intervalMs。
    // 调用方式：放进 shared_ptr 由进度回调捕获，只在同一个工作线程里使用。
    class DiskProgressThrottle final
    {
    public:
        // 构造函数：intervalMs 为两次投递之间的最小间隔（毫秒）。
        explicit DiskProgressThrottle(int intervalMs = 100);

        // shouldPost 作用：判断本次进度是否需要投递到界面。
        // 传入：doneBytes 已处理字节；totalBytes 总字节（0 表示未知）。
        // 返回：true 表示调用方应立即投递，并已记录本次投递时间。
        bool shouldPost(std::uint64_t doneBytes, std::uint64_t totalBytes);

    private:
        std::chrono::steady_clock::time_point m_lastPost; // m_lastPost：上次放行的时间点。
        std::chrono::milliseconds m_interval;             // m_interval：最小投递间隔。
        bool m_posted = false;                            // m_posted：是否已经放行过至少一次。
    };

    // FormatDiskByteStage 作用：生成“阶段 + 已处理/总量”的进度文字。
    // 调用方式：只在 UI 线程调用；templateSource 为带 %1/%2 的中文源文模板，
    //           函数先按当前语言翻译模板，再填入格式化后的字节数。
    // 传入：doneBytes 已处理字节；totalBytes 总字节，0 时只显示已处理字节。
    // 返回：已翻译的阶段文字，可直接交给 InlineProgressStrip::setStage。
    QString FormatDiskByteStage(const QString& templateSource, std::uint64_t doneBytes, std::uint64_t totalBytes);
}
