#pragma once

// ============================================================
// BehaviorReportHtml.h
// 作用：ReportData → 单文件 HTML 报告（UTF-8，样式内嵌、无脚本、带 CSP、可打印成 PDF）。
// 安全：样本里的全部内容（路径、命令行、注册表键、域名、规则依据等）只经 ReportHtmlText
//      转义后放进元素文本，不进属性，不拼链接。
// 翻译：标签用 UI 线程冻结的 SourceTextSnapshot 翻译；本模块不调用 LanguageManager。
// 线程：后台线程调用。
// ============================================================

#include "BehaviorReportModel.h"
#include "../Internationalization/LanguageManager.h"

#include <QByteArray>
#include <QString>

namespace ks::behavior_analysis::report
{
    // BuildBehaviorReportHtml：生成单文件 HTML（UTF-8 字节）；texts 由 UI 线程提前冻结。
    QByteArray BuildBehaviorReportHtml(const ReportData& data, const ks::i18n::SourceTextSnapshot& texts);

    // ReportHtmlText：报告里唯一的不可信文本出口。
    // - HTML 转义 & < > " 以及单引号（&#39;）；
    // - 控制字符（保留 \t \n \r）、DEL、C1 控制字符、孤立代理项替换为可见标记 [U+XXXX]；
    // - 双向控制符与零宽字符替换为可见标记，防止 “exe.txt” 一类文件名伪装。
    QString ReportHtmlText(const QString& value);
}
