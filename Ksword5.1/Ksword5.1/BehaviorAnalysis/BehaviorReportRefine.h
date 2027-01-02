#pragma once

// ============================================================
// BehaviorReportRefine.h
// 作用：报告汇总完成后的整理（在后台线程、写文件之前调用）：
// - RefineReportPaths：从采样本身推出 “\Device\HarddiskVolumeN → 盘符” 的对应，
//   把同一文件的设备路径、盘符路径、只有文件名的写法合并成一条，并把被当作文件打开的目录折叠；
// - SortReportIocList：IOC 清单的统一排序（值得关注的在前）并重算常见活动的原因计数；
// - BuildReportHighlights：从汇总结果生成“行为要点”（语言无关的键、计数与示例）。
// 推断规则：只有同一段卷内路径同时以设备写法和盘符写法出现、且对应唯一时才建立映射，
//          不查询当前机器的卷（报告可能在另一台机器上生成）。
// 线程：任意线程可用；不访问 QObject，不调用 LanguageManager。
// ============================================================

#include "BehaviorReportModel.h"

namespace ks::behavior_analysis::report
{
    // RefineReportPaths：推出卷映射并合并文件、进程、模块清单里同一路径的不同写法。
    void RefineReportPaths(ReportData& data);

    // SortReportIocList：值得关注的条目按首次时间在前，常见活动按原因与次数在后；重算 routineByReason。
    void SortReportIocList(ReportIocList& list);

    // BuildReportHighlights：生成行为要点写入 data.highlights（调用前 IOC、网络、进程、规则统计都已就绪）。
    void BuildReportHighlights(ReportData& data);
}
