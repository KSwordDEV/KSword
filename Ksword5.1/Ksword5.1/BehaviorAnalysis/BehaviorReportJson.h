#pragma once

// ============================================================
// BehaviorReportJson.h
// 作用：BuildBehaviorReportJson：ReportData → 语言无关的 JSON 文档（键名英文，schema "ksword.behavior-report/v2"）。
// 两份报告文件的写入与提交在 BehaviorReportFileWrite.h（WriteBehaviorReportFiles）。
// 线程：后台线程调用；不访问界面、不调用翻译。
// ============================================================

#include "BehaviorReportModel.h"

#include <QByteArray>
#include <QString>

namespace ks::behavior_analysis::report
{
    // kReportJsonSchema：报告 JSON 的格式标识。
    inline constexpr char kReportJsonSchema[] = "ksword.behavior-report/v2";

    // BuildBehaviorReportJson：生成完整 JSON 文档（IOC、命中、时间线的完整值都在这里）。
    Ksword::Evidence::JsonValue BuildBehaviorReportJson(const ReportData& data);
}
