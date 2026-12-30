// ============================================================
// shared/usermode/backend/startup/StartupHiddenVerdict.cpp
// 命名空间：ks::r3::startup
// 作用：实现 StartupHiddenVerdict.h 声明的隐藏项判定分组、风险等级、CLI 令牌与显示文字。
// 说明：只依赖 StartupTypes.h，不引入 Windows/注册表依赖，KswordCLI 的离线测试夹具可以单独编译本文件。
// ============================================================

#include "StartupHiddenVerdict.h"

namespace ks::r3::startup
{
    StartupHiddenVerdict ClassifyHiddenSourceType(const std::string& sourceTypeText)
    {
        // 1) 确认隐藏：两种视图对不上且有直接证据。
        if (sourceTypeText == "Hidden-MaskedRegistryValue"
            || sourceTypeText == "Hidden-MaskedRegistryKey"
            || sourceTypeText == "Hidden-GhostScheduledTask")
        {
            return StartupHiddenVerdict::Hidden;
        }

        // 2) 计划任务的细分原因由后端写进 sourceTypeText，这里不解析位置或证据文字。
        if (sourceTypeText == "Hidden-GhostScheduledTaskSuspect")
        {
            return StartupHiddenVerdict::HiddenSuspect;
        }
        if (sourceTypeText == "Hidden-RestrictedScheduledTask")
        {
            return StartupHiddenVerdict::Restricted;
        }
        if (sourceTypeText == "Hidden-ScheduledTaskSdAnomaly")
        {
            return StartupHiddenVerdict::Anomaly;
        }
        if (sourceTypeText == "Hidden-OrphanTaskCacheEntry" || sourceTypeText == "Hidden-DanglingTaskTreeLeaf")
        {
            return StartupHiddenVerdict::Residue;
        }

        // 3) 扫描能力缺失或覆盖不全的诊断行，以及拒绝访问导致无法比对的键。
        if (sourceTypeText == "Hidden-ScannerUnavailable"
            || sourceTypeText == "Hidden-ScannerTruncated"
            || sourceTypeText == "Hidden-AclBlockedKey")
        {
            return StartupHiddenVerdict::ScanStatus;
        }

        // 4) 其余子类型（COM 劫持、启动文件夹重定向、未登记服务、拒绝 ACE 等）都是疑似隐藏。
        return StartupHiddenVerdict::HiddenSuspect;
    }

    StartupHiddenVerdict ClassifyHiddenEntry(const StartupEntry& entry)
    {
        // 只有隐藏项交叉检查记录才有判定分组；其它分类交给各前端原有的签名/风险显示。
        if (entry.category != StartupCategory::Hidden)
        {
            return StartupHiddenVerdict::NotHidden;
        }
        return ClassifyHiddenSourceType(entry.sourceTypeText);
    }

    StartupRiskLevel HiddenVerdictRiskLevel(const StartupHiddenVerdict verdict)
    {
        switch (verdict)
        {
        case StartupHiddenVerdict::Hidden:
            // 只有确认隐藏才是最高等级。
            return StartupRiskLevel::Critical;
        case StartupHiddenVerdict::HiddenSuspect:
            // 疑似隐藏值得核对，但不显示成最高等级。
            return StartupRiskLevel::Elevated;
        case StartupHiddenVerdict::Restricted:
        case StartupHiddenVerdict::ScanStatus:
        case StartupHiddenVerdict::Anomaly:
        case StartupHiddenVerdict::Residue:
        case StartupHiddenVerdict::NotHidden:
        default:
            // 无法下隐藏结论的记录都取最低等级。
            return StartupRiskLevel::Normal;
        }
    }

    std::string HiddenVerdictToken(const StartupHiddenVerdict verdict)
    {
        switch (verdict)
        {
        case StartupHiddenVerdict::Hidden:
            return "hidden";
        case StartupHiddenVerdict::HiddenSuspect:
            return "suspected-hidden";
        case StartupHiddenVerdict::Restricted:
            return "cannot-check";
        case StartupHiddenVerdict::ScanStatus:
            return "scan-incomplete";
        case StartupHiddenVerdict::Anomaly:
            return "registry-anomaly";
        case StartupHiddenVerdict::Residue:
            return "residue";
        case StartupHiddenVerdict::NotHidden:
        default:
            return std::string();
        }
    }

    std::string HiddenVerdictDisplayText(const StartupHiddenVerdict verdict)
    {
        switch (verdict)
        {
        case StartupHiddenVerdict::Hidden:
            return "隐藏";
        case StartupHiddenVerdict::HiddenSuspect:
            return "疑似隐藏";
        case StartupHiddenVerdict::Restricted:
        case StartupHiddenVerdict::ScanStatus:
            // 无权读取的计划任务与扫描状态行都叫“无法检查”，与主程序页底摘要、首页启动项行一致。
            return "无法检查";
        case StartupHiddenVerdict::Anomaly:
            return "注册表异常";
        case StartupHiddenVerdict::Residue:
            return "残留";
        case StartupHiddenVerdict::NotHidden:
        default:
            return std::string();
        }
    }
}
