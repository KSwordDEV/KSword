#pragma once

// ============================================================
// BehaviorReportSignatures.h
// 作用：把命中规则与内存加载链合并成一份“行为签名”清单，并据此生成 ATT&CK 矩阵与威胁分。
// - 一条签名对应一条命中规则，或一种内存加载模式；同一签名的多次命中合并计数；
// - 矩阵按技术编号归并，编号与战术取 shared/evidence/AttackCatalog 的现行目录；
// - 威胁分由 shared/evidence/BehaviorScore 按签名级别计算，贡献写回每条签名。
// 调用方式：收集器算完规则统计、内存加载链与判定之后调用 BuildReportSignatures(data)。
// 线程：读取工作线程内调用；不访问 QObject，不调用 LanguageManager。
// ============================================================

#include "BehaviorReportModel.h"

namespace ks::behavior_analysis::report
{
    // BuildReportSignatures：
    // - 作用：填写 data.signatures、data.attack、data.attackVersion 与 data.score；
    // - 传入/传出 data：已填好 hits、ruleStats、memoryFindings 的报告数据。
    void BuildReportSignatures(ReportData& data);
}
