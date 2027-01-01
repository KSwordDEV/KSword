#pragma once

// ============================================================
// BehaviorReportJson.h
// 作用：
// 1) BuildBehaviorReportJson：ReportData → 语言无关的 JSON 文档（键名英文，schema "ksword.behavior-report/v1"）；
// 2) WriteBehaviorReportFiles：用 QSaveFile 写 HTML 与 JSON 两份文件，任一失败两份都不提交。
// 线程：后台线程调用；不访问界面、不调用翻译。
// ============================================================

#include "BehaviorReportModel.h"

#include <QByteArray>
#include <QString>

namespace ks::behavior_analysis::report
{
    // kReportJsonSchema：报告 JSON 的格式标识。
    inline constexpr char kReportJsonSchema[] = "ksword.behavior-report/v1";

    // BuildBehaviorReportJson：生成完整 JSON 文档（IOC、命中、时间线的完整值都在这里）。
    Ksword::Evidence::JsonValue BuildBehaviorReportJson(const ReportData& data);

    // ReportWriteResult：写文件的结果。
    struct ReportWriteResult
    {
        bool saved = false;       // 两份文件都已提交。
        bool canceled = false;    // 写入途中被取消（两份都没有提交）。
        QString htmlPath;         // HTML 目标路径。
        QString jsonPath;         // JSON 目标路径。
        QString error;            // 失败环节键：html-open / json-open / html-write / json-write / json-commit / html-commit。
        QString errorText;        // 文件系统返回的原因文字（Qt 提供）。
        quint32 errorCode = 0;    // 失败时的 Win32 错误码，0 表示未知。
        int fileError = 0;        // QFileDevice::FileError 数值，Win32 错误码未知时作为参考。
    };

    // WriteBehaviorReportFiles：先把两份内容都写进临时文件，再依次提交；
    // JSON 提交后 HTML 提交失败时删除刚提交的 JSON，保证两份文件同在或同不在。
    ReportWriteResult WriteBehaviorReportFiles(const QString& htmlPath, const QString& jsonPath,
        const QByteArray& html, const Ksword::Evidence::JsonValue& json, const CancelCheck& isCanceled);
}
