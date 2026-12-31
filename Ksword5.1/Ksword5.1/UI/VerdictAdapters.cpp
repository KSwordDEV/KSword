#include "VerdictAdapters.h"

// ============================================================
// VerdictAdapters.cpp
// 作用：VerdictAdapters.h 的实现——ARK 风险判定到界面判定等级与判定文字的映射。
// 规则与风险中心逐条一致：
// - 等级映射同 MonitorDock::arkRiskVerdictLevel；
// - 判定文字同风险中心判定列（MonitorDock.ArkRiskCenter.cpp 的 arkRiskVerdictSourceText）。
// 风险中心本身不改动；两处规则需要同时修改时请一起核对。
// 全部是纯函数，不读主题与语言，工作线程可调用。
// ============================================================

namespace ks::ui
{
    VerdictLevel VerdictLevelFromArkRiskVerdict(const Ksword::Evidence::ArkRiskVerdict verdict) noexcept
    {
        // 输入：ARK 风险判定。
        // 处理：逐级映射成界面判定等级；低风险对应“可信”一级（判定文字仍写“低风险”）。
        // 返回：界面判定等级。
        switch (verdict)
        {
        case Ksword::Evidence::ArkRiskVerdict::Danger:
            return VerdictLevel::Danger;
        case Ksword::Evidence::ArkRiskVerdict::Suspicious:
            return VerdictLevel::Suspicious;
        case Ksword::Evidence::ArkRiskVerdict::Notice:
            return VerdictLevel::Notice;
        case Ksword::Evidence::ArkRiskVerdict::LowRisk:
            return VerdictLevel::Trusted;
        case Ksword::Evidence::ArkRiskVerdict::Unavailable:
            break;
        }
        // 状态行（来源查询失败或驱动不支持）与超出范围的值都按“无法检查”。
        return VerdictLevel::Unverifiable;
    }

    QString ArkRiskVerdictSourceText(const Ksword::Evidence::ArkRiskVerdict verdict)
    {
        // 输入：ARK 风险判定。
        // 处理：映射成判定短文字的中文源串（五个词条在语言包中都已存在），不在这里翻译。
        // 返回：中文源串；界面线程用 ks::i18n::sourceText 翻译，KernelDock 工作线程用 resultTexts 翻译。
        switch (verdict)
        {
        case Ksword::Evidence::ArkRiskVerdict::Danger:
            return QStringLiteral("高危");
        case Ksword::Evidence::ArkRiskVerdict::Suspicious:
            return QStringLiteral("可疑");
        case Ksword::Evidence::ArkRiskVerdict::Notice:
            return QStringLiteral("提示");
        case Ksword::Evidence::ArkRiskVerdict::LowRisk:
            return QStringLiteral("低风险");
        case Ksword::Evidence::ArkRiskVerdict::Unavailable:
            break;
        }
        // 状态行与超出范围的值都显示“无法检查”。
        return QStringLiteral("无法检查");
    }
}
