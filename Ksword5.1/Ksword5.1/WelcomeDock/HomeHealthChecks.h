#pragma once

// ============================================================
// HomeHealthChecks.h
// 作用：首页体检的后台检查入口。全部函数只能在后台线程调用，
//      只产出数字和原始数据（HomeHealthTypes.h），不碰任何界面对象，
//      也不调用 LanguageManager。
// 复用：
// - 轻量项：ks::process 进程枚举与签名校验、ksword::detection 快速进程视图、
//   ks::startup 启动项枚举、DriverDock 的驱动签名校验、R3 代码完整性查询；
// - 深度项：MonitorDock::collectArkRiskEntries（ARK 风险中心九路只读来源）；每次采集都发布到
//   风险中心共享快照，点首页内核行打开的风险中心分组直接显示快照里最新的结果，不再重复扫描；
//   首页这次采集完整结束、之后也没有新的采集时，那就是这一次的同一批条目。
//   条目判定（高危/可疑/提示/低风险）与来源组由采集线程算好，首页与风险中心读同一个值。
// 进度：调用方可传入 HealthCheckSink，后台在各类别循环里报告进度，
//      每个类别一结束就把该类别结果单独交出，界面可以边查边显示。
// ============================================================

#include "HomeHealthTypes.h"

#include <QString>
#include <QVector>

#include <functional>

namespace ks::ui
{
    class AsyncOperationToken;
}

namespace ks::home
{
    // HealthCheckSink 作用：后台检查向调用方报告进度与单类结果的回调集合。
    // 约束：
    // - 两个回调都可能在多个后台线程上并发调用，实现方必须自行保证线程安全；
    // - 回调只接收纯值，不得访问界面对象，也不得调用 LanguageManager；
    // - 任一回调为空时对应报告直接跳过。
    struct HealthCheckSink
    {
        // progress：某个类别的最新进度；同一类别可高频调用，实现方按“最新值”合并即可。
        std::function<void(const HealthCategoryProgress&)> progress;
        // categoryFinished：某个类别检查结束（含取消、失败），参数为该类别结果与该类别的发现。
        std::function<void(const HealthCategoryResult&, const QVector<HealthFinding>&)> categoryFinished;
    };

    // ProbeDriverAvailableSilently 作用：
    // - 静默探测 KswordARK 驱动设备能否打开，不触发全局“需要启用 R0”提示；
    // - 返回 true 表示驱动可用。
    bool ProbeDriverAvailableSilently();

    // RunHealthChecks 作用：
    // - 按请求执行轻量检查与深度检查，汇总成一份报告；
    // - 入参 request：本次要跑哪些检查；token：取消令牌；sink：进度与单类结果回调，可为空；
    // - 返回：完整报告（取消时 canceled=true，已完成的类别照常保留）。
    HealthCheckReport RunHealthChecks(const HealthCheckRequest& request, const ks::ui::AsyncOperationToken& token,
        const HealthCheckSink& sink = HealthCheckSink{});

    // RunLightHealthChecks 作用：执行五个不需要驱动的类别，写入 report 对应位置。
    // 调用方式：系统防护先在当前线程执行，其余四类在受限的专用线程上并发执行，全部结束后才返回。
    // 入参 report：输出报告；token：取消令牌；sink：进度与单类结果回调。
    void RunLightHealthChecks(HealthCheckReport& report, const ks::ui::AsyncOperationToken& token,
        const HealthCheckSink& sink = HealthCheckSink{});

    // RunDeepHealthChecks 作用：执行五个需要驱动的类别；驱动不可用时全部标为 NeedsDriver，
    //      并向风险中心共享快照发布“驱动不可用”（不发起查询，也不触发全局“需要启用 R0”提示）。
    // 调用方式：九路内核来源串行查询；每个类别的来源查完即通过 sink 交出该类别结果；
    //          采集结果（含取消后的部分结果）由 collectArkRiskEntries 发布到共享快照。
    // 计数：每个类别只数本来源组的非状态行；高危/可疑计入 attention，提示计入 notice，低风险计入 counters[0]，
    //      无法检查计入 unverifiable 并把类别记为不完整（来源本身失败时另置 DeepCategorySourceIncomplete）。
    // 入参 report：输出报告；sessionBootId：风险条目会话身份；token：取消令牌；sink：进度与单类结果回调。
    void RunDeepHealthChecks(HealthCheckReport& report, const QString& sessionBootId,
        const ks::ui::AsyncOperationToken& token, const HealthCheckSink& sink = HealthCheckSink{});

    // SortHealthFindings 作用：按判定严重度降序、再按类别顺序排序“需要关注”列表。
    void SortHealthFindings(QVector<HealthFinding>& findings);
}
