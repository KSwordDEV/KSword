#pragma once

// ============================================================
// ProcessCrossViewVerdict.h
// 作用：进程›Process Cross-View 页（进程 / 线程两张来源矩阵）的判定分级数据与文字函数。
// - 判定规则与 ARK 风险中心、首页深度体检同一条链：
//   ComparableAnomalies（只保留两侧来源都真实查询成功时才成立的异常位）
//   → ArkCrossViewRiskScore / ArkCrossViewNoticeFlags → ClassifyArkRiskVerdict；
//   阈值只在 shared/evidence/ArkRiskScore.h，本页不写分数线；
// - 本页额外区分两种风险中心不出行的记录（页面如实显示，不冒充可信）：
//   驱动没有报告任何异常位 → “正常”；报告了异常位但一个都不可比较 → “无法检查”；
// - 分级函数是纯函数，不读主题与语言，在后台查询线程上调用；结果按行下标与缓存一一对应。
// ============================================================

#include "../ArkDriverClient/ArkDriverTypes.h"
#include "../UI/VerdictAdapters.h"

#include <QString>
#include <QtGlobal>

#include <cstdint>
#include <vector>

namespace ksword::detection
{
    // CrossViewVerdictKind 作用：一条交叉视图记录的判定来源。
    enum class CrossViewVerdictKind : int
    {
        Normal = 0,   // Normal：驱动没有报告任何异常位，判定“正常”。
        Unverifiable, // Unverifiable：有原始异常位，但采集不完整或来源能力缺失，一个都不可比较，判定“无法检查”。
        Scored        // Scored：有可比较异常位，按 ArkRiskScore 评分判定（高危 / 可疑 / 提示 / 低风险）。
    };

    // CrossViewRowVerdict 作用：一条交叉视图记录的判定结果，与缓存行按同一下标对应。
    struct CrossViewRowVerdict
    {
        CrossViewVerdictKind kind = CrossViewVerdictKind::Normal; // kind：判定来源。
        // arkVerdict：kind 为 Scored 时的风险判定；其它来源不读这个字段。
        Ksword::Evidence::ArkRiskVerdict arkVerdict = Ksword::Evidence::ArkRiskVerdict::LowRisk;
        std::uint32_t comparableFlags = 0U; // comparableFlags：参与评分的可比较异常位（原始位仍在缓存行里）。
    };

    // CrossViewVerdictTally 作用：一张来源矩阵的判定计数（整份缓存，不受筛选与文字搜索影响）。
    struct CrossViewVerdictTally
    {
        int total = 0;        // total：缓存中的记录总数（“全部”标签计数）。
        int anomaly = 0;      // anomaly：驱动报告了任意原始异常位的记录数（“异常”标签计数，等于旧“仅异常”的行集合）。
        int attention = 0;    // attention：判定为可疑或高危的记录数（“需关注”标签计数）。
        int danger = 0;       // danger：高危记录数。
        int suspicious = 0;   // suspicious：可疑记录数。
        int notice = 0;       // notice：提示记录数（只有 PID 字段不一致这类提示位，不计入需关注）。
        int lowRisk = 0;      // lowRisk：有可比较异常但评分低于可疑线、也没有提示位的记录数。
        int unverifiable = 0; // unverifiable：有原始异常位但一个都不可比较的记录数（“无法检查”标签计数）。
    };

    // CrossViewVerdictSnapshot 作用：一次刷新的全部判定结果，由后台线程生成后整体交给界面线程。
    struct CrossViewVerdictSnapshot
    {
        std::vector<CrossViewRowVerdict> processVerdicts; // processVerdicts：与进程缓存同下标的判定。
        std::vector<CrossViewRowVerdict> threadVerdicts;  // threadVerdicts：与线程缓存同下标的判定。
        CrossViewVerdictTally processTally;               // processTally：进程来源矩阵的判定计数。
        CrossViewVerdictTally threadTally;                // threadTally：线程来源矩阵的判定计数。
        qint64 elapsedMs = -1;                            // elapsedMs：两次驱动查询的总耗时毫秒，未知为 -1。
    };

    // ClassifyCrossViewSnapshot 作用：给一次刷新的进程 / 线程交叉视图结果逐行判定并计数。
    // - 调用方式：后台查询线程拿到两份结果后、移交界面线程之前调用一次；
    // - 入参 processResult / threadResult：驱动返回的完整结果（只读，不复制行数据）；
    // - 入参 elapsedMs：两次查询的耗时毫秒，原样写入返回值；
    // - 返回：判定快照，判定向量与两份结果的 entries 按下标一一对应。
    CrossViewVerdictSnapshot ClassifyCrossViewSnapshot(
        const ark::ProcessCrossViewResult& processResult,
        const ark::ThreadCrossViewResult& threadResult,
        qint64 elapsedMs);

    // CrossViewVerdictLevel 作用：判定结果 → 界面统一判定等级。
    // - Normal → 可信（Trusted）；Unverifiable → 无法检查；Scored → VerdictLevelFromArkRiskVerdict；
    // - 纯函数，任何线程可调用。
    ks::ui::VerdictLevel CrossViewVerdictLevel(const CrossViewRowVerdict& verdict);

    // CrossViewVerdictSourceText 作用：判定列短文字的中文源串（未翻译）。
    // - Normal →“正常”；Unverifiable →“无法检查”；Scored → 风险中心同款文字（高危 / 可疑 / 提示 / 低风险）；
    // - 调用方式：界面线程用 ks::i18n::sourceText 翻译后写进判定单元格。
    QString CrossViewVerdictSourceText(const CrossViewRowVerdict& verdict);

    // CrossViewVerdictMatchesFilter 作用：判断一条记录是否属于某个判定筛选。
    // - 入参 verdict：该行判定；filterId：筛选 id（all / attention / anomaly / unverifiable）；
    // - 返回：all、空串与未知 id 一律 true；attention 按 ks::ui::IsAttentionVerdict；
    //   anomaly 为驱动报告了任意原始异常位；unverifiable 为“无法检查”。
    bool CrossViewVerdictMatchesFilter(const CrossViewRowVerdict& verdict, const QString& filterId);

    // cross_view_text：交叉视图页表格、详情区、说明条与页底摘要共用的文字函数（原样迁移自交叉视图页）。
    namespace cross_view_text
    {
        // anomalyText 作用：KSWORD_ARK_CROSSVIEW_ANOMALY_* 位 → 短标签（中文源串，多个用“ | ”连接）。
        // 入参 flags：异常位集合；返回：没有异常时返回“正常”。
        QString anomalyText(std::uint32_t flags);

        // sourceYesNo 作用：来源矩阵某一位是否命中 → “是” / “-”。
        // 入参 sourceMask：行的来源位；bit：要检查的 KSWORD_ARK_CROSSVIEW_SOURCE_* 位。
        QString sourceYesNo(std::uint32_t sourceMask, std::uint32_t bit);

        // friendlyDriverDetail 作用：把驱动返回的原始说明转换成可读短句（协议失败、不支持、能力缺失等）。
        // 入参 rawDetail：驱动原始 detail 或 IO 消息；返回：可读说明，未知内容截断到 180 字。
        QString friendlyDriverDetail(const QString& rawDetail);
    }
}
