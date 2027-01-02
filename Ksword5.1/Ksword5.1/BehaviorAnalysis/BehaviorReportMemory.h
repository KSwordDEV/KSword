#pragma once

// ============================================================
// BehaviorReportMemory.h
// 作用：行为报告的内存加载链部分。
// - ReportMemoryEventFromRow：把一条已核验的 API 记录里的内存生命周期、节映射、建线程、
//   恢复上下文字段换成 shared/evidence/BehaviorMemoryChain 的分析输入；
// - ReportMemoryTracker：收集器逐条记录这些调用，结束时按区域串起来，输出加载链结论。
// 用途：报告不再把“进程对自身的内存操作”一律折叠成常见活动；
//       只要调用按区域构成分配 → 改为可执行 → 执行，或反复切换保护，就作为高危或可疑结论单独列出。
// 线程：读取工作线程内调用；不访问 QObject，不调用 LanguageManager。
// ============================================================

#include "BehaviorReportRowFacts.h"

#include <QtGlobal>

#include <optional>
#include <vector>

namespace ks::behavior_analysis::report
{
    // ReportMemoryEventFromRow：
    // - 作用：读取一条 API 记录里已采的内存与执行类字段；
    // - 传入 row：已核验的采样记录（只在调用期间借用）；
    // - 传出：内存加载链分析输入；不是这类调用或关键字段都没采时返回空。
    std::optional<Ksword::Evidence::MemoryChain::MemoryEvent> ReportMemoryEventFromRow(const SegmentRow& row);

    // ReportMemoryTracker：逐条收集内存与执行类调用，结束时输出加载链结论。
    // 调用方式：收集器在每条已提交记录上调用 observe，全部读完后调用一次 finish。
    class ReportMemoryTracker
    {
    public:
        // observe：记录一条调用；facts.memory 为空时不做任何事。wall 是这条记录的 FILETIME（未知为 0）。
        void observe(const ReportRowFacts& facts, quint64 wall);

        // finish：运行加载链分析，把结论、调用数、截断标记写入 data。
        void finish(ReportData& data);

    private:
        std::vector<Ksword::Evidence::MemoryChain::MemoryEvent> m_events; // 分析输入（与 m_calls 一一对应）。
        std::vector<ReportMemoryCall> m_calls;                             // 报告展示用的调用摘要。
        quint64 m_total = 0;                                               // 见到的内存与执行类调用总数。
        bool m_truncated = false;                                          // 超出上限后停止收集。
    };
}
