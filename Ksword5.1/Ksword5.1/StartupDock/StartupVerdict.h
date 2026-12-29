#pragma once

// ============================================================
// StartupVerdict.h
// 作用：启动项的统一判定（可信 / 无签名 / 签名不可信 / 映像劫持 / 隐藏 / 残留），
//      供启动项页的判定列、筛选标签、页内说明与首页体检共用，口径一致。
// 说明：签名结论读后端 signatureState；“隐藏”类按后端 sourceTypeText 区分具体手法分级，
//      计划任务缓存残留、扫描状态行不当作隐藏威胁。
// ============================================================

#include "../ksword/startup/startup.h"
#include "../UI/VerdictPresentation.h"

#include <QString>

namespace ks::startup_ui
{
    // StartupVerdictKind 作用：启动项判定类别，按严重度从低到高排列。
    enum class StartupVerdictKind : int
    {
        Unknown = 0,  // 无法判断（没有映像路径、签名未知）。
        Trusted,      // 签名受信任。
        Unsigned,     // 有映像但没有签名信息。
        Untrusted,    // 签名不受信任。
        ImageHijack,  // 高危映像劫持项。
        Hidden,       // 确认的隐藏手法：原生注册表可见而 Win32 看不到、计划任务被删 SD。
        HiddenSuspect,// 疑似隐藏：任务 API 不返回、COM/启动文件夹重定向、未登记服务、拒绝访问 ACE 等。
        Residue,      // 残留：计划任务缓存里没有任务指向的定义，通常是升级/卸载遗留，不会执行。
        ScanStatus    // 扫描状态：某项检查无法进行或被截断，不是启动项本身的问题。
    };

    // StartupVerdictIsHidden 作用：是否属于“隐藏”筛选（确认隐藏与疑似隐藏）。
    bool StartupVerdictIsHidden(StartupVerdictKind kind);

    // ClassifyStartupEntry 作用：按后端记录计算判定类别；纯计算，可在任何线程调用。
    StartupVerdictKind ClassifyStartupEntry(const ks::startup::StartupEntry& entry);

    // StartupVerdictLevel 作用：判定类别对应的统一判定等级（决定徽章颜色）。
    ks::ui::VerdictLevel StartupVerdictLevel(StartupVerdictKind kind);

    // StartupVerdictNeedsAttention 作用：是否计入“需关注”（签名不可信、映像劫持、隐藏）。
    bool StartupVerdictNeedsAttention(StartupVerdictKind kind);

    // StartupVerdictText 作用：判定徽章短文字（当前语言），只能在界面线程调用。
    QString StartupVerdictText(StartupVerdictKind kind);

    // StartupVerdictReason 作用：判定原因说明（当前语言），用于判定列悬停提示。
    QString StartupVerdictReason(StartupVerdictKind kind);

    // StartupVerdictGuidance：页内说明条的内容（当前语言）。
    struct StartupVerdictGuidance
    {
        QString why;    // why：为什么被标出，优先引用后端采集到的具体证据（路径、注册表位置、原因原文）。
        QString advice; // advice：建议怎么处理，含风险与后果。
    };

    // BuildStartupVerdictGuidance 作用：按判定类别与后端记录生成页内说明；只能在界面线程调用。
    // - 入参 kind：ClassifyStartupEntry 的结果；entry：后端记录（取 detailText、riskReasonText、路径等证据）；
    // - 返回：可信/未知类别返回空说明，调用方据此隐藏说明条。
    StartupVerdictGuidance BuildStartupVerdictGuidance(StartupVerdictKind kind, const ks::startup::StartupEntry& entry);
}
