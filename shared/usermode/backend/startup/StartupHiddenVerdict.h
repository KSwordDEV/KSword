#pragma once

// ============================================================
// shared/usermode/backend/startup/StartupHiddenVerdict.h
// 命名空间：ks::r3::startup
// 作用：
// - 隐藏项交叉检查记录（StartupCategory::Hidden）的判定分组，是后端风险等级、
//   KswordARKLight 状态列与 KswordCLI hiddenVerdict 字段的唯一来源；
// - 分组口径与主程序 StartupDock/StartupVerdict.cpp 的 ClassifyHiddenEntry 一致：
//     * 确认隐藏（原生注册表名称被遮蔽、计划任务删 SD 且接口确认不列出）：Hidden / Critical；
//     * 疑似隐藏（计划任务疑似隐藏、COM 劫持、启动文件夹重定向、未登记服务、拒绝 ACE 等）：HiddenSuspect / Elevated；
//     * 当前账户读不到的计划任务：Restricted（无法检查）/ Normal；
//     * 扫描能力缺失或覆盖不全、键拒绝访问：ScanStatus（无法检查）/ Normal；
//     * 接口仍列出但缓存缺 SD：Anomaly（注册表异常）/ Normal；
//     * 孤立或缺失的计划任务缓存定义：Residue（残留）/ Normal。
// 调用方式：纯计算，可在任何线程调用；增删隐藏项子类型时这里与主程序 ClassifyHiddenEntry 一起修改。
// ============================================================

#include "StartupTypes.h" // StartupEntry / StartupCategory / StartupRiskLevel。

#include <string> // std::string：UTF-8 子类型、令牌与显示文字。

namespace ks::r3::startup
{
    // StartupHiddenVerdict：一条隐藏项交叉检查记录的判定分组。
    enum class StartupHiddenVerdict : int
    {
        NotHidden = 0, // NotHidden：不是隐藏项交叉检查记录（其它启动项分类）。
        Hidden,        // Hidden：确认隐藏，两种视图对不上且有直接证据，是唯一的高危结论。
        HiddenSuspect, // HiddenSuspect：疑似隐藏，值得核对，但证据不足以下隐藏结论。
        Restricted,    // Restricted：无法检查，当前账户无权读取这一项（计划任务）。
        ScanStatus,    // ScanStatus：无法检查，扫描能力缺失或覆盖不全的诊断行，不是启动项本身。
        Anomaly,       // Anomaly：注册表异常，缓存与系统列表不一致，但系统仍能正常列出这一项。
        Residue        // Residue：残留，孤立或缺失的计划任务缓存定义，不会被执行。
    };

    // ClassifyHiddenSourceType：
    // - 作用：按后端稳定的隐藏项子类型（sourceTypeText）给出判定分组；
    // - 调用方式：StartupHidden.cpp 构造记录时与前端显示时都调用同一函数；
    // - 传入：sourceTypeText 为 Hidden-* 子类型，例如 Hidden-RestrictedScheduledTask；
    // - 传出：StartupHiddenVerdict；未登记的 Hidden-* 子类型按疑似隐藏处理，不会被当成高危。
    StartupHiddenVerdict ClassifyHiddenSourceType(const std::string& sourceTypeText);

    // ClassifyHiddenEntry：
    // - 作用：对一条后端记录给出判定分组；非 Hidden 分类返回 NotHidden；
    // - 调用方式：Light/CLI 适配层对每条记录调用；
    // - 传入：entry 为后端记录；
    // - 传出：StartupHiddenVerdict。
    StartupHiddenVerdict ClassifyHiddenEntry(const StartupEntry& entry);

    // HiddenVerdictRiskLevel：
    // - 作用：判定分组对应的风险等级：Hidden 为 Critical，HiddenSuspect 为 Elevated，其余为 Normal；
    // - 调用方式：StartupHidden.cpp 写 riskLevel 时调用；
    // - 传入：verdict 为判定分组；
    // - 传出：StartupRiskLevel；NotHidden 返回 Normal（调用方不应对非隐藏记录使用）。
    StartupRiskLevel HiddenVerdictRiskLevel(StartupHiddenVerdict verdict);

    // HiddenVerdictToken：
    // - 作用：判定分组的稳定机器令牌，供 KswordCLI 的 hiddenVerdict 字段使用；
    // - 传入：verdict 为判定分组；
    // - 传出：ASCII 令牌：hidden、suspected-hidden、cannot-check、scan-incomplete、registry-anomaly、residue；
    //        NotHidden 返回空串（CLI 输出 null）。
    std::string HiddenVerdictToken(StartupHiddenVerdict verdict);

    // HiddenVerdictDisplayText：
    // - 作用：判定分组的中文显示文字，供 Light 状态列与 CLI hiddenVerdictDisplay 字段使用；
    // - 传入：verdict 为判定分组；
    // - 传出：UTF-8 文字：隐藏、疑似隐藏、无法检查（Restricted 与 ScanStatus 共用）、注册表异常、残留；
    //        NotHidden 返回空串。
    std::string HiddenVerdictDisplayText(StartupHiddenVerdict verdict);
}
