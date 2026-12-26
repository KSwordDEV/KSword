#pragma once

// ============================================================
// StartupVerdict.h
// 作用：启动项的统一判定（可信 / 无签名 / 签名不可信 / 映像劫持 / 隐藏），
//      供启动项页的判定列、筛选标签与计数共用，口径与首页体检一致。
// 说明：后端签名字段仍是显示文本（"Company (Trusted|Untrusted)"），这里集中解析一次，
//      页面不再各自做子串判断。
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
        Hidden        // 只在一种系统视图中可见。
    };

    // ClassifyStartupEntry 作用：按后端记录计算判定类别；纯计算，可在任何线程调用。
    StartupVerdictKind ClassifyStartupEntry(const ks::startup::StartupEntry& entry);

    // StartupVerdictLevel 作用：判定类别对应的统一判定等级（决定徽章颜色）。
    ks::ui::VerdictLevel StartupVerdictLevel(StartupVerdictKind kind);

    // StartupVerdictNeedsAttention 作用：是否计入“需关注”（签名不可信、映像劫持、隐藏）。
    bool StartupVerdictNeedsAttention(StartupVerdictKind kind);

    // StartupVerdictText 作用：判定徽章短文字（当前语言），只能在界面线程调用。
    QString StartupVerdictText(StartupVerdictKind kind);

    // StartupVerdictReason 作用：判定原因说明（当前语言），用于徽章悬停提示。
    QString StartupVerdictReason(StartupVerdictKind kind);
}
