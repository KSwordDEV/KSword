#pragma once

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

    // canCompareIrpDirectoryViews 作用：
    // - 只有绕过层与栈顶两侧都是完整快照时，才允许发布名称差集。
    inline bool canCompareIrpDirectoryViews(
        const IrpDirectoryViewState& bypassView,
        const IrpDirectoryViewState& topView) noexcept
    {
        return bypassView.complete() && topView.complete();
    }
}
