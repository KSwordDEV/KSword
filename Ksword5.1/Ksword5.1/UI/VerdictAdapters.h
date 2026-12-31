#pragma once

// ============================================================
// VerdictAdapters.h
// 作用：把 shared/evidence 的 ARK 风险判定（ArkRiskVerdict）映射成界面统一判定等级与判定文字，
//      让进程交叉视图、内存证据、内核钩子等页面与风险中心、首页体检用同一套分级。
// 约定：
// - 阈值只在 shared/evidence/ArkRiskScore.h，页面不要再写 50/70；
// - 本文件的函数都是纯函数，不读主题与语言，工作线程可调用。
// ============================================================

#include "VerdictPresentation.h"

#include "../../../shared/evidence/ArkRiskScore.h"

#include <QString>

namespace ks::ui
{
    // VerdictLevelFromArkRiskVerdict 作用：ARK 风险判定 → 界面判定等级。
    // - Danger→Danger、Suspicious→Suspicious、Notice→Notice、LowRisk→Trusted；
    // - Unavailable（状态行：来源查询失败或驱动不支持）与超出范围的值→Unverifiable。
    VerdictLevel VerdictLevelFromArkRiskVerdict(Ksword::Evidence::ArkRiskVerdict verdict) noexcept;

    // ArkRiskVerdictSourceText 作用：ARK 风险判定的判定短文字中文源串（未翻译）。
    // - Danger→“高危”、Suspicious→“可疑”、Notice→“提示”、LowRisk→“低风险”、Unavailable→“无法检查”；
    // - 与风险中心判定列文字一致；界面线程用 ks::i18n::sourceText 翻译，
    //   KernelDock 工作线程用 resultTexts->sourceText 翻译。
    QString ArkRiskVerdictSourceText(Ksword::Evidence::ArkRiskVerdict verdict);
}
