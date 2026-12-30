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
    // CategoryPresentation：一张卡片要显示的判定等级、结论句与说明，以及检查中的进度条。
    struct CategoryPresentation
    {
        ks::ui::VerdictLevel level = ks::ui::VerdictLevel::NotChecked; // 结论颜色。
        QString headline; // 结论句。
        QString detail;   // 说明：范围、计数或失败原因。
        bool showProgress = false;   // showProgress：是否显示细进度条（只在检查中为 true）。
        qint64 progressDone = 0;     // progressDone：进度条已完成量。
        qint64 progressTotal = 0;    // progressTotal：进度条总量，<= 0 表示未知。
        int progressStageIndex = -1; // progressStageIndex：正在执行的阶段（从 0 开始），-1 表示无。
        int progressStageCount = -1; // progressStageCount：阶段总数，-1 表示无。
    };

    // HealthCategoryTitle 作用：返回类别标题，如“进程签名”“内核钩子”。
    QString HealthCategoryTitle(HealthCategory category);

    // PresentHealthCategory 作用：根据类别结果生成卡片内容。
    // 入参 result：类别结果；maxFindingLevel：该类别发现中最高的判定等级（无发现传 Trusted）；
    // 入参 running：该类别是否正在检查；progress：检查中的最新进度，可为空（尚未收到进度）。
    CategoryPresentation PresentHealthCategory(const HealthCategoryResult& result,
        ks::ui::VerdictLevel maxFindingLevel, bool running, const HealthCategoryProgress* progress = nullptr);

    // HealthEnumerationSeparator 作用：并列名词之间的分隔符，中文界面用顿号，其它语言用半角逗号加空格。
    // 调用方式：拼接“启动项、驱动签名”这类并列列表时使用；只能在界面线程调用。
    QString HealthEnumerationSeparator();

    // HealthFindingVerdictText 作用：返回发现的徽章短文字，如“无签名”“隐藏”“高危”。
    QString HealthFindingVerdictText(const HealthFinding& finding);

    // HealthFindingReasonText 作用：返回发现的原因说明。
    QString HealthFindingReasonText(const HealthFinding& finding);
}
