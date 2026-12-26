#pragma once

// ============================================================
// HomeHealthChecks.h
// 作用：首页体检的后台检查入口。全部函数只能在后台线程调用，
//      只产出数字和原始数据（HomeHealthTypes.h），不碰任何界面对象，
//      也不调用 LanguageManager。
// 复用：
// - 轻量项：ks::process 进程枚举与签名校验、ksword::detection 快速进程视图、
//   ks::startup 启动项枚举、DriverDock 的驱动签名校验、R3 代码完整性查询；
// - 深度项：MonitorDock::collectArkRiskEntries（ARK 风险中心九路只读来源）。
// ============================================================

#include "HomeHealthTypes.h"

namespace ks::ui
{
    class AsyncOperationToken;
}

namespace ks::home
{
    // ProbeDriverAvailableSilently 作用：
    // - 静默探测 KswordARK 驱动设备能否打开，不触发全局“需要启用 R0”提示；
    // - 返回 true 表示驱动可用。
    bool ProbeDriverAvailableSilently();

    // RunHealthChecks 作用：
    // - 按请求依次执行轻量检查与深度检查，汇总成一份报告；
    // - 入参 request：本次要跑哪些检查；token：取消令牌；
    // - 返回：完整报告（取消时 canceled=true，已完成的类别照常保留）。
    HealthCheckReport RunHealthChecks(const HealthCheckRequest& request, const ks::ui::AsyncOperationToken& token);

    // RunLightHealthChecks 作用：执行五个不需要驱动的类别，写入 report 对应位置。
    void RunLightHealthChecks(HealthCheckReport& report, const ks::ui::AsyncOperationToken& token);

    // RunDeepHealthChecks 作用：执行五个需要驱动的类别；驱动不可用时全部标为 NeedsDriver。
    void RunDeepHealthChecks(HealthCheckReport& report, const QString& sessionBootId,
        const ks::ui::AsyncOperationToken& token);

    // SortHealthFindings 作用：按判定严重度降序、再按类别顺序排序“需要关注”列表。
    void SortHealthFindings(QVector<HealthFinding>& findings);
}
