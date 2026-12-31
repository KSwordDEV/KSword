#include "HomeHealthChecks.h"
#include "HomeHealthCheckSupport.h"

#include "../UI/AsyncOperation.h"
#include "../ArkDriverClient/ArkDriverClient.h"
#include "../MonitorDock/MonitorDock.h"
#include "../../../shared/evidence/ArkRiskScore.h"

#include <QDateTime>
#include <QElapsedTimer>
#include <QString>

#include <algorithm>
#include <array>
#include <vector>

namespace ks::home
{
    namespace
    {
        // ArkRiskSourceGroup：风险中心共享判定层的来源组枚举的简写。
        using ArkRiskSourceGroup = Ksword::Evidence::ArkRiskSourceGroup;

        // 第一个深度类别的下标；深度类别在 HealthCategory 中连续排列到末尾。
        constexpr int kFirstDeepIndex = static_cast<int>(HealthCategory::KernelCrossView);

        // 跳转目标常量：深度类别与深度发现统一去 ARK 风险中心（与监控 Dock 页面目录登记一致）。
        const QString kDockMonitor = QStringLiteral("monitor");
        const QString kPageMonitorRisk = QStringLiteral("ark-risk");

        // DeepCategoryOutcome：由来源状态与条目算出的一个深度类别结果。
        struct DeepCategoryOutcome
        {
            detail::CategoryOutcome outcome; // outcome：类别结果与发现。
            bool driverMissing = false;      // driverMissing：失败原因是驱动设备打不开（中途被卸载）。
        };

        // sourceGroupForCategory 作用：把首页深度类别映射到风险中心来源组（风险中心分组筛选用同一组）。
        // 调用方式：纯计算，任意线程可用。
        // 入参 category：首页类别；groupOut：输出来源组，只在返回 true 时写入。
        // 返回：category 属于五个深度类别时为 true，其它类别返回 false。
        bool sourceGroupForCategory(const HealthCategory category, ArkRiskSourceGroup& groupOut)
        {
            switch (category)
            {
            case HealthCategory::KernelCrossView:
                groupOut = ArkRiskSourceGroup::CrossView;
                return true;
            case HealthCategory::KernelHooks:
                groupOut = ArkRiskSourceGroup::Hooks;
                return true;
            case HealthCategory::KernelCallbacks:
                groupOut = ArkRiskSourceGroup::Callbacks;
                return true;
            case HealthCategory::DriverIntegrity:
                groupOut = ArkRiskSourceGroup::DriverIntegrity;
                return true;
            case HealthCategory::KernelMemory:
                groupOut = ArkRiskSourceGroup::Memory;
                return true;
            default:
                return false;
            }
        }

        // categoryForSourceGroup 作用：把风险中心来源组映射回首页深度类别。
        // 入参 group：来源组；返回：对应的深度类别，“其它”组（写入审计）不属于首页五类，返回 Count。
        HealthCategory categoryForSourceGroup(const ArkRiskSourceGroup group)
        {
            switch (group)
            {
            case ArkRiskSourceGroup::CrossView:
                return HealthCategory::KernelCrossView;
            case ArkRiskSourceGroup::Hooks:
                return HealthCategory::KernelHooks;
            case ArkRiskSourceGroup::Callbacks:
                return HealthCategory::KernelCallbacks;
            case ArkRiskSourceGroup::DriverIntegrity:
                return HealthCategory::DriverIntegrity;
            case ArkRiskSourceGroup::Memory:
                return HealthCategory::KernelMemory;
            case ArkRiskSourceGroup::Other:
            default:
                return HealthCategory::Count;
            }
        }

        // targetForSourceGroup 作用：深度发现的“查看”去向：ARK 风险中心，筛选到本类别的来源组。
        // 落地分组标签与首页这一行按同一规则计数（不含状态行）；快照就是首页这一次采集时计数一致。
        // 入参 group：来源组；返回：去向（dockKey/pageId/filterId）。
        HealthNavigationTarget targetForSourceGroup(const ArkRiskSourceGroup group)
        {
            HealthNavigationTarget target;
            target.dockKey = kDockMonitor;
            target.pageId = kPageMonitorRisk;
            target.filterId = QString::fromLatin1(Ksword::Evidence::ArkRiskSourceGroupFilterId(group));
            return target;
        }

        // markDeepCategories 作用：把五个深度类别统一置为同一状态（需要驱动、取消等）。
        void markDeepCategories(HealthCheckReport& report, const HealthState state)
        {
            for (int index = kFirstDeepIndex; index < kHealthCategoryCount; ++index)
            {
                report.categories[static_cast<std::size_t>(index)].category = static_cast<HealthCategory>(index);
                report.categories[static_cast<std::size_t>(index)].state = state;
            }
        }

        // computeDeepCategory 作用：按一个类别的来源状态与条目算出类别结果，采集途中与采集结束共用同一规则。
        // 规则：同一类别有两路来源时，任一路成功即可得到结果，两路都失败才算失败；
        //      一路失败另一路成功、成功来源覆盖不完整，或采集被取消时本类别还有来源没查到，记为不完整。
        // 条目统计与风险中心分组标签同一规则：只数本来源组的非状态行，判定取采集线程上算好的 entry.verdict。
        // 入参 category：深度类别；sources/entries：截至目前的来源状态与条目；collectionCanceled：采集是否被取消。
        // 返回：类别结果、发现与“驱动设备打不开”标记；category 不是深度类别时只返回“未检查”。
        DeepCategoryOutcome computeDeepCategory(const HealthCategory category,
            const std::vector<MonitorDock::ArkRiskSourceStatus>& sources,
            const std::vector<MonitorDock::ArkRiskCenterEntry>& entries,
            const bool collectionCanceled)
        {
            DeepCategoryOutcome deep;
            HealthCategoryResult& result = deep.outcome.result;
            result.category = category;
            ArkRiskSourceGroup group = ArkRiskSourceGroup::Other; // group：本类别对应的风险中心来源组。
            if (!sourceGroupForCategory(category, group))
            {
                // 调用方只传五个深度类别；其它类别没有来源组，保持“未检查”。
                return deep;
            }

            // ---- 来源状态计数：已记录、成功、失败、不支持、设备打不开、覆盖不完整 ----
            int recordedSources = 0;      // recordedSources：本来源组已记录的来源数（成功与失败都算）。
            int okSources = 0;            // okSources：查询成功的来源数。
            int failedSources = 0;        // failedSources：查询失败的来源数。
            int unsupportedSources = 0;   // unsupportedSources：失败原因是驱动不支持的来源数。
            int deviceMissingSources = 0; // deviceMissingSources：失败原因是驱动设备打不开的来源数。
            int partialSources = 0;       // partialSources：成功但覆盖不完整的来源数。
            for (const MonitorDock::ArkRiskSourceStatus& source : sources)
            {
                if (source.sourceGroup != group)
                {
                    continue;
                }
                ++recordedSources;
                if (source.ok)
                {
                    ++okSources;
                    if (source.partial)
                    {
                        ++partialSources;
                    }
                    continue;
                }
                ++failedSources;
                if (source.unsupported)
                {
                    ++unsupportedSources;
                }
                if (source.deviceMissing)
                {
                    ++deviceMissingSources;
                }
                result.win32Error = static_cast<std::uint32_t>(source.win32Error);
            }

            // ---- 类别状态：三类失败原因给出的恢复入口不同，不能都显示成“检查失败” ----
            if (okSources == 0 && failedSources == 0)
            {
                // 采集中途取消，该类别的来源一个都没查到。
                result.state = collectionCanceled ? HealthState::Canceled : HealthState::NotChecked;
            }
            else if (okSources == 0)
            {
                if (unsupportedSources == failedSources)
                {
                    result.state = HealthState::Unsupported;
                    result.win32Error = 0;
                }
                else if (deviceMissingSources > 0)
                {
                    result.state = HealthState::NeedsDriver;
                    deep.driverMissing = true;
                }
                else
                {
                    result.state = HealthState::Failed;
                }
            }
            else if (failedSources > 0 || partialSources > 0
                || (collectionCanceled && recordedSources < Ksword::Evidence::ArkRiskSourceGroupExpectedSources(group)))
            {
                // 有来源失败、成功的来源覆盖不完整，或取消时本类别还有来源没查到：
                // 结果不完整，不能显示成干净的完整扫描（风险中心同一次采集也标为不完整）。
                result.state = HealthState::Partial;
                result.flags |= DeepCategorySourceIncomplete;
            }
            else
            {
                result.state = HealthState::Done;
            }

            // ---- 逐条统计风险条目：与风险中心分组标签同一批（本来源组的非状态行） ----
            // 判定在采集线程上随条目算好，首页与风险中心读同一个值（驱动 / CPU 完整性与回调来自共享判定表，
            // CPU / IDT 只由“CPU 完整性”一路采集，不会计两遍）：
            // 高危/可疑计入需要关注，提示计入提示，低风险只计入 counters[0]，非状态行的“无法检查”计入 unverifiable。
            const HealthNavigationTarget target = targetForSourceGroup(group); // target：本类别发现的“查看”去向。
            for (const MonitorDock::ArkRiskCenterEntry& entry : entries)
            {
                Ksword::Evidence::ArkRiskRowFacts facts; // facts：判定层计数所需的行事实（来源组、判定、是否状态行）。
                facts.group = entry.sourceGroup;
                facts.verdict = entry.verdict;
                facts.statusRow = entry.statusRow;
                if (!Ksword::Evidence::ArkRiskRowCountsInGroup(facts, group))
                {
                    continue;
                }
                ++result.total;
                ++result.checked;
                if (entry.verdict == Ksword::Evidence::ArkRiskVerdict::Unavailable)
                {
                    // 非状态行的“无法检查”：这一项检查没做成，不能算进低风险（与驱动签名类别一样计入 unverifiable）。
                    ++result.unverifiable;
                    continue;
                }
                if (!Ksword::Evidence::ArkRiskVerdictIsFlagged(entry.verdict))
                {
                    // counters[0]：判定为低风险的条目数，只在说明里显示。
                    ++result.counters[0];
                    continue;
                }
                HealthFinding finding;
                finding.category = category;
                finding.level = MonitorDock::arkRiskVerdictLevel(entry.verdict);
                // 高危与可疑计入需要关注、提示计入提示，与首页其它类别同一条计数规则。
                detail::CountFindingLevel(result, finding.level);
                finding.reason = HealthReason::KernelRiskEntry;
                finding.objectText = entry.title;
                finding.locationText = entry.detail;
                finding.sourceText = entry.sourceName;
                finding.target = target;
                deep.outcome.findings.push_back(finding);
            }

            // ---- 有“无法检查”的行：这一类有检查没做成，状态与其它类别一样记为不完整 ----
            // 首页结论按状态统计“有 N 类未查完”，卡片也按状态写“检查不完整”，两处必须用同一个判断。
            if (result.unverifiable > 0 && result.state == HealthState::Done)
            {
                result.state = HealthState::Partial;
            }
            return deep;
        }

        // DeepStreamState：采集途中按类别先行交出结果所需的累计状态（只在采集线程上读写）。
        struct DeepStreamState
        {
            std::array<bool, kHealthCategoryCount> streamed{};  // streamed：该类别是否已先行交出结果。
            // sampledAt：该类别首次收齐数据、先行交出结果的时刻；最终合并沿用它，没有先行交出时无效。
            std::array<QDateTime, kHealthCategoryCount> sampledAt{};
            std::array<qint64, kHealthCategoryCount> elapsed{}; // elapsed：该类别各路来源累计耗时毫秒。
            qint64 lastSourceDoneMs = 0;                        // lastSourceDoneMs：上一路来源结束时刻。
        };
    }

    bool ProbeDriverAvailableSilently()
    {
        // openSilently 不触发全局“需要启用 R0”提示，只回答驱动设备能否打开。
        const ksword::ark::DriverClient client;
        return client.openSilently().isValid();
    }

    void RunDeepHealthChecks(HealthCheckReport& report, const QString& sessionBootId,
        const ks::ui::AsyncOperationToken& token, const HealthCheckSink& sink)
    {
        report.ranDeep = true;
        report.driverAvailable = ProbeDriverAvailableSilently();
        if (!report.driverAvailable)
        {
            // 驱动未加载：不发起任何深度查询（因此不会触发全局“需要启用 R0”提示），界面据此显示“需要驱动”和“加载驱动”入口。
            // 同时向风险中心共享快照发布“驱动不可用”，风险中心页与首页显示同一个“需要驱动”状态；
            // 首页不接触任何 MonitorDock 实例，监控 Dock 还没创建时由共享快照保留到它首次创建。
            MonitorDock::publishArkRiskDriverUnavailable(MonitorDock::ArkRiskSnapshotOrigin::HomeDeepCheck);
            markDeepCategories(report, HealthState::NeedsDriver);
            for (int index = kFirstDeepIndex; index < kHealthCategoryCount; ++index)
            {
                detail::CategoryOutcome outcome;
                outcome.result = report.categories[static_cast<std::size_t>(index)];
                detail::NotifyCategoryFinished(sink, outcome);
            }
            return;
        }
        if (token.isCanceled())
        {
            markDeepCategories(report, HealthState::Canceled);
            report.canceled = true;
            return;
        }

        // 初始进度：九路来源还没开始，五个类别都显示 0/总数（总数在第一路回报后才精确）。
        QElapsedTimer timer;
        timer.start();
        DeepStreamState stream;
        for (int index = kFirstDeepIndex; index < kHealthCategoryCount; ++index)
        {
            detail::ReportSimpleProgress(sink, static_cast<HealthCategory>(index), 0, 0);
        }

        // 逐来源回调：先给所有未交出的类别报告“已查 n/共 m 路”，再把来源已齐的类别先行交出结果。
        // 先行结果与最终结果用同一规则计算；最终报告仍以排序、固定身份后的完整采集为准。
        // 来源组与判定由采集线程在记录每路来源时写好（progress.partial 已带上），这里只读不算。
        const MonitorDock::ArkRiskProgressCallback onSource =
            [&sink, &stream, &timer](const MonitorDock::ArkRiskCollectionProgress& progress)
            {
                const qint64 nowMs = timer.elapsed();
                const HealthCategory sourceCategory = categoryForSourceGroup(progress.sourceGroup);
                if (sourceCategory != HealthCategory::Count)
                {
                    stream.elapsed[static_cast<std::size_t>(CategoryIndex(sourceCategory))] += nowMs - stream.lastSourceDoneMs;
                }
                stream.lastSourceDoneMs = nowMs;
                for (int index = kFirstDeepIndex; index < kHealthCategoryCount; ++index)
                {
                    if (stream.streamed[static_cast<std::size_t>(index)] || progress.partial == nullptr)
                    {
                        continue;
                    }
                    const HealthCategory category = static_cast<HealthCategory>(index);
                    detail::ReportSimpleProgress(sink, category, progress.doneSources, progress.totalSources);

                    // 本类别已记录的来源数达到本来源组应有路数：数据已齐，先行交出。
                    ArkRiskSourceGroup group = ArkRiskSourceGroup::Other; // group：本类别对应的风险中心来源组。
                    if (!sourceGroupForCategory(category, group))
                    {
                        continue;
                    }
                    const int recorded = static_cast<int>(std::count_if(progress.partial->sources.begin(),
                        progress.partial->sources.end(), [group](const MonitorDock::ArkRiskSourceStatus& source) {
                            return source.sourceGroup == group;
                        }));
                    if (recorded < Ksword::Evidence::ArkRiskSourceGroupExpectedSources(group))
                    {
                        continue;
                    }
                    DeepCategoryOutcome deep = computeDeepCategory(category, progress.partial->sources,
                        progress.partial->entries, false);
                    deep.outcome.result.elapsedMs = stream.elapsed[static_cast<std::size_t>(index)];
                    deep.outcome.result.sampledAt = QDateTime::currentDateTime();
                    stream.sampledAt[static_cast<std::size_t>(index)] = deep.outcome.result.sampledAt;
                    detail::NotifyCategoryFinished(sink, deep.outcome);
                    stream.streamed[static_cast<std::size_t>(index)] = true;
                }
            };
        // 采集并发布：collectArkRiskEntries 把本次结果发布到风险中心共享快照（取消时按来源组与上一份合并），
        // 风险中心页接手快照里最新的结果，不再重复扫描；返回的是本次运行的原始结果，首页按类别自行合并。
        const MonitorDock::ArkRiskCollection collection = MonitorDock::collectArkRiskEntries(
            sessionBootId, MonitorDock::ArkRiskSnapshotOrigin::HomeDeepCheck,
            [&token]() { return token.isCanceled(); }, onSource);

        // finalSampledAt：采集返回（即已发布到共享快照）的时刻；没能先行交出的类别统一用这一个时间，
        // 同一次运行里这些类别的采集时间一致，也与风险中心这份快照的采集时间只差发布本身的耗时。
        const QDateTime finalSampledAt = QDateTime::currentDateTime();

        // 最终结果：用排序、固定身份后的完整采集重新计算每个深度类别，写入报告。
        for (int index = kFirstDeepIndex; index < kHealthCategoryCount; ++index)
        {
            const HealthCategory category = static_cast<HealthCategory>(index);
            DeepCategoryOutcome deep = computeDeepCategory(category, collection.sources, collection.entries,
                collection.canceled);
            deep.outcome.result.elapsedMs = stream.elapsed[static_cast<std::size_t>(index)];
            // 最终合并只更新判定，保留该类别首次收齐数据的时间；没有先行交出的类别取采集返回时刻。
            const QDateTime& sampledAt = stream.sampledAt[static_cast<std::size_t>(index)];
            deep.outcome.result.sampledAt = sampledAt.isValid() ? sampledAt : finalSampledAt;
            if (deep.driverMissing)
            {
                report.driverAvailable = false;
            }
            report.categories[static_cast<std::size_t>(index)] = deep.outcome.result;
            for (const HealthFinding& finding : deep.outcome.findings)
            {
                report.findings.push_back(finding);
            }

            // 采集中途取消而没能先行交出的类别，也交出一次最终状态，界面行不会一直停在“检查中”。
            if (!stream.streamed[static_cast<std::size_t>(index)])
            {
                detail::NotifyCategoryFinished(sink, deep.outcome);
            }
        }
        if (collection.canceled)
        {
            report.canceled = true;
        }
    }
}
