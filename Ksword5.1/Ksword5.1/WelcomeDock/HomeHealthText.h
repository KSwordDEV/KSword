#pragma once

// ============================================================
// HomeHealthText.h
// 作用：把首页体检的数字结果翻译成界面文字。只能在界面线程调用
//      （内部走 LanguageManager）。语言切换后重新调用即可得到新语言文字。
// 文案约束：结论在前、短句；不写“系统安全”等无证据结论，没有发现时写“未发现…”，
//          并在说明里带上检查范围。
// ============================================================

#include "HomeHealthTypes.h"

#include <QString>

namespace ks::home
{
    // CategoryPresentation：一张卡片要显示的判定等级、结论句与说明。
    struct CategoryPresentation
    {
        ks::ui::VerdictLevel level = ks::ui::VerdictLevel::NotChecked; // 结论颜色。
        QString headline; // 结论句。
        QString detail;   // 说明：范围、计数或失败原因。
    };

    // HealthCategoryTitle 作用：返回类别标题，如“进程签名”“内核钩子”。
    QString HealthCategoryTitle(HealthCategory category);

    // PresentHealthCategory 作用：根据类别结果生成卡片内容。
    // 入参 result：类别结果；maxFindingLevel：该类别发现中最高的判定等级（无发现传 Trusted）；
    // 入参 running：该类别是否正在检查。
    CategoryPresentation PresentHealthCategory(const HealthCategoryResult& result,
        ks::ui::VerdictLevel maxFindingLevel, bool running);

    // HealthFindingVerdictText 作用：返回发现的徽章短文字，如“无签名”“隐藏”“高危”。
    QString HealthFindingVerdictText(const HealthFinding& finding);

    // HealthFindingReasonText 作用：返回发现的原因说明。
    QString HealthFindingReasonText(const HealthFinding& finding);
}
