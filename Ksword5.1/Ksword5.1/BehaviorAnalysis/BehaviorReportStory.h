#pragma once

// ============================================================
// BehaviorReportStory.h
// 作用：把已汇总的报告数据排成“行为概览”的主线：
//   进程启动 → 子进程 → 按进程合并的网络外联 → 每条内存加载链 → 时间线上的文件、注册表、服务、
//   跨进程等关键行为，按时间先后排列。每个节点只记下标，HTML 再按节点种类画出后果分支。
// 调用方式：收集器 finish、路径整理与判定计算之后调用 BuildReportStory(data)。
// 线程：读取工作线程内调用；不访问 QObject，不调用 LanguageManager。
// ============================================================

#include "BehaviorReportModel.h"

namespace ks::behavior_analysis::report
{
    // BuildReportStory：
    // - 作用：生成 data.story（最多 kReportStoryLimit 个节点）与 data.storyCandidates；
    // - 传入/传出 data：已填好进程树、网络、内存加载链与时间线的报告数据。
    void BuildReportStory(ReportData& data);

    // ReportStoryAnchor：行为树里某个节点的锚点 id（HTML 用同一套 id 让概览分支跳到完整行为树）。
    // - kind：节点种类键（process / network / memory / files / registry / threads / modules / services / self / finding）；
    // - pid：所属进程；index：同种类内的下标（只有 finding 使用，其它传 -1）。
    QString ReportStoryAnchor(const QString& kind, quint32 pid, int index = -1);
}
