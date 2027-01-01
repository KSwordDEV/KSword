#pragma once

// ============================================================
// BehaviorReportFileWrite.h
// 作用：把行为分析报告的 HTML 与 JSON 两份文件一起写到磁盘。
// 做法：两份内容都先写进目标同目录的临时文件并刷到磁盘；确认都写好后再按固定顺序改名：
//   旧 JSON → 备份名，旧 HTML → 备份名，新 JSON → 目标名，新 HTML → 目标名，最后删除两份备份。
//   任何一步改名失败，都把已经改过的名字逐个改回去，磁盘上保持“两份都是旧的”；
//   全部成功则“两份都是新的”。改不回去的旧文件保留在备份名下，路径写进结果，旧文件不会丢失。
// 调用方式：后台线程调用
//   auto write = WriteBehaviorReportFiles(htmlPath, jsonPath, htmlBytes, jsonDocument, isCanceled);
//   write.saved 为真表示两份新文件都已就位；失败时看 error / errorCode / unrestored / leftovers。
// 线程：不访问界面、不调用翻译。
// ============================================================

#include "BehaviorReportModel.h"

#include <QByteArray>
#include <QString>
#include <QStringList>

namespace ks::behavior_analysis::report
{
    // ReportWriteResult：写两份报告文件的结果（只含值，可跨线程传递）。
    struct ReportWriteResult
    {
        bool saved = false;          // 两份新文件都已放到目标位置。
        bool canceled = false;       // 开始改名前被取消（目标位置没有任何变化）。
        QString htmlPath;            // HTML 目标路径。
        QString jsonPath;            // JSON 目标路径。
        // error：失败环节键，格式为“html-”或“json-”加环节：
        //   open（无法创建临时文件或查询目标）/ write（写入或刷盘失败）/
        //   readonly（目标是只读文件，不替换）/ commit（旧文件改名备份或新文件改名就位失败）。
        QString error;
        QString errorText;           // 系统给出的原因文字（按系统语言），可为空。
        quint32 errorCode = 0;       // 失败时的 Win32 错误码，0 表示未知或不适用。
        QStringList unrestored;      // 没能改回原名的旧文件当前所在路径（备份名），与 unrestoredTargets 一一对应。
        QStringList unrestoredTargets; // 上面每个旧文件原来的路径，用户把备份改回这个名字即可恢复。
        QStringList leftovers;       // 没能删除的多余文件（临时文件，或成功后已被替换下来的旧文件），可手动删除。
    };

    // WriteBehaviorReportFiles：
    // - 作用：按上面的顺序写入并提交两份报告文件；
    // - 入参 htmlPath / jsonPath：两份目标的绝对路径；html：HTML 字节；json：JSON 文档（流式写出）；
    //   isCanceled：取消查询（可为空），只在开始改名前生效；
    // - 返回：写入结果；失败时目标位置保持原样（旧文件改不回原名时见 unrestored）。
    ReportWriteResult WriteBehaviorReportFiles(const QString& htmlPath, const QString& jsonPath,
        const QByteArray& html, const Ksword::Evidence::JsonValue& json, const CancelCheck& isCanceled);
}
