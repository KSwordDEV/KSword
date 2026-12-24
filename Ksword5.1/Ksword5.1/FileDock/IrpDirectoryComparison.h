#pragma once

#include <vector>

// ============================================================
// IrpDirectoryComparison.h
// 作用：判断 R0 IRP 目录枚举的两份视图能否安全求名称差集。
//
// 目录枚举可能在三种情况下只拿到子集：
// - 驱动 queryStatus 为 PARTIAL；
// - 客户端达到 R3 总行预算（capped）；
// - 名称被截断，转换阶段记为 partial。
// 任一侧不完整时，两次请求可能返回不同子集，名称差集会把普通条目
// 误报成“疑似隐藏”。此判据不依赖 Qt/Win32，供解析器与离线测试共用。
// ============================================================

namespace ks::file
{
    struct IrpDirectoryViewState final
    {
        bool statusComplete = false;      // queryStatus 为 OK，而不是 PARTIAL。
        bool capped = false;              // 达到总行预算。
        bool conversionPartial = false;   // 名称截断或空名称等转换缺口。

        bool complete() const noexcept
        {
            return statusComplete && !capped && !conversionPartial;
        }
    };

    // IrpViewIssue 标示单个视图不完整的具体原因，供 UI 逐项披露。
    enum class IrpViewIssue
    {
        QueryStatusPartial, // 驱动返回 PARTIAL。
        Capped,             // 达到 R3 总行预算。
        NameTruncated       // 名称截断或空名称。
    };

    inline std::vector<IrpViewIssue> irpViewIssues(
        const IrpDirectoryViewState& view)
    {
        std::vector<IrpViewIssue> issues;
        if (!view.statusComplete)
        {
            issues.push_back(IrpViewIssue::QueryStatusPartial);
        }
        if (view.capped)
        {
            issues.push_back(IrpViewIssue::Capped);
        }
        if (view.conversionPartial)
        {
            issues.push_back(IrpViewIssue::NameTruncated);
        }
        return issues;
    }

    // IrpComparisonOutcome 决定来源详情应展示哪一种对照结论。
    enum class IrpComparisonOutcome
    {
        NotApplicable, // 非 R0 IRP 对照。
        Fallback,      // 已回退到栈顶，本次未绕过过滤层。
        Incomplete,    // 任一侧不完整或对照失败。
        HiddenEntries, // 对照完整且存在栈顶不可见条目。
        Complete       // 对照完整，无栈顶不可见条目。
    };

    inline IrpComparisonOutcome irpComparisonOutcome(
        const bool applicable,
        const bool layerBypassed,
        const bool comparisonComplete,
        const bool hasSuspiciousNames) noexcept
    {
        if (!applicable) return IrpComparisonOutcome::NotApplicable;
        if (!layerBypassed) return IrpComparisonOutcome::Fallback;
        if (!comparisonComplete) return IrpComparisonOutcome::Incomplete;
        return hasSuspiciousNames
            ? IrpComparisonOutcome::HiddenEntries
            : IrpComparisonOutcome::Complete;
    }

    // shouldClearIrpComparisonOnFailure 作用：
    // - 刷新失败时 FileDock 会保留上一份快照的条目与来源摘要；
    // - 对照状态、原因和疑似条目都属于同一份快照，只有没有可保留的
    //   显示快照时才清空，不能在失败分支无条件丢弃。
    inline bool shouldClearIrpComparisonOnFailure(
        const bool hasRetainedSnapshot) noexcept
    {
        return !hasRetainedSnapshot;
    }

    // canCompareIrpDirectoryViews 作用：
    // - 只有绕过层与栈顶两侧都是完整快照时，才允许发布名称差集。
    inline bool canCompareIrpDirectoryViews(
        const IrpDirectoryViewState& bypassView,
        const IrpDirectoryViewState& topView) noexcept
    {
        return bypassView.complete() && topView.complete();
    }
}
