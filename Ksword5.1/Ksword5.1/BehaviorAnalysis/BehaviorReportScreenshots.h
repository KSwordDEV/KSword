#pragma once

// ============================================================
// BehaviorReportScreenshots.h
// 作用：把采集期间保存的窗口截图放进报告。
// 线程：只在报告的后台线程调用；不访问界面、不调用翻译。
// ============================================================

#include "BehaviorReportExport.h"
#include "BehaviorReportModel.h"

namespace ks::behavior_analysis::report
{
    // CollectReportScreenshots：读取采样的窗口截图，写入 data.screenshots；必须在进程树生成之后调用。
    // 报告只内嵌前面若干张，并按报告宽度缩小；原图留在项目文件里。
    // 返回：false 表示用户取消。没有截图时直接返回 true。
    bool CollectReportScreenshots(const ReportRequest& request, const CancelCheck& isCanceled, ReportData& data);
}
