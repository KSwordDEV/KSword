#include "HomeHealthChecks.h"
#include "HomeHealthCheckSupport.h"

#include "../UI/AsyncOperation.h"
#include "../ArkDriverClient/ArkDriverClient.h"
#include "../MonitorDock/MonitorDock.h"

#include <QElapsedTimer>
#include <QJsonObject>
#include <QString>

#include <algorithm>
#include <array>
#include <vector>

namespace ks::home
{
    namespace
    {
        // 风险分数阈值：与风险中心“仅高风险”（>= 50）一致才计入需要关注；
        // 70 以上标为高危，50–69 标为可疑，低于 50 只计入类别总数。
        constexpr double kAttentionScore = 50.0;
        constexpr double kDangerScore = 70.0;

        // 第一个深度类别的下标；深度类别在 HealthCategory 中连续排列到末尾。
        constexpr int kFirstDeepIndex = static_cast<int>(HealthCategory::KernelCrossView);

        // 跳转目标常量：与各 Dock 页面目录登记一致。
        const QString kDockProcess = QStringLiteral("process");
        const QString kDockKernel = QStringLiteral("kernel");
        const QString kDockDriver = QStringLiteral("driver");
        const QString kDockMonitor = QStringLiteral("monitor");
        const QString kPageProcessCrossView = QStringLiteral("cross_view");
        const QString kPageKernelInline = QStringLiteral("audit.inline");
        const QString kPageKernelIat = QStringLiteral("audit.iat");
        const QString kPageKernelCallbacks = QStringLiteral("audit.callbacks");
        const QString kPageDriverIntegrity = QStringLiteral("integrity");
        const QString kPageMonitorRisk = QStringLiteral("ark-risk");

        // DeepCategoryOutcome：由来源状态与条目算出的一个深度类别结果。
        struct DeepCategoryOutcome
        {
            detail::CategoryOutcome outcome; // outcome：类别结果与发现。
            bool driverMissing = false;      // driverMissing：失败原因是驱动设备打不开（中途被卸载）。
        };

        // categoryForSource 作用：把风险中心来源名映射到首页深度类别；不属于五类的来源返回 Count。
        HealthCategory categoryForSource(const QString& sourceName)
        {
            if (sourceName == QStringLiteral("Process Cross-View") || sourceName == QStringLiteral("Thread Cross-View"))
                return HealthCategory::KernelCrossView;
            if (sourceName == QStringLiteral("Inline Hook") || sourceName == QStringLiteral("IAT/EAT Hook"))
                return HealthCategory::KernelHooks;
            if (sourceName == QStringLiteral("Callback"))
                return HealthCategory::KernelCallbacks;
            if (sourceName == QStringLiteral("Driver Integrity") || sourceName == QStringLiteral("CPU Integrity"))
                return HealthCategory::DriverIntegrity;
            if (sourceName == QStringLiteral("Memory Evidence"))
                return HealthCategory::KernelMemory;
            return HealthCategory::Count;
        }

        // expectedSourceCount 作用：每个深度类别对应的来源路数（与 categoryForSource 的映射一致）。
        // 某类别已记录的来源数达到这个值，就说明它的数据已经齐了，可以先行交出结果。
        int expectedSourceCount(const HealthCategory category)
        {
            switch (category)
            {
            case HealthCategory::KernelCrossView:
            case HealthCategory::KernelHooks:
            case HealthCategory::DriverIntegrity:
                return 2;
            case HealthCategory::KernelCallbacks:
            case HealthCategory::KernelMemory:
                return 1;
            default:
                return 0;
            }
        }

        // targetForSource 作用：深度发现的“查看”去向，按来源选择最贴近的深层页面。
        HealthNavigationTarget targetForSource(const QString& sourceName)
        {
            HealthNavigationTarget target;
            const HealthCategory category = categoryForSource(sourceName);
            switch (category)
            {
            case HealthCategory::KernelCrossView:
                target.dockKey = kDockProcess;
                target.pageId = kPageProcessCrossView;
                break;
            case HealthCategory::KernelHooks:
                target.dockKey = kDockKernel;
                target.pageId = sourceName == QStringLiteral("IAT/EAT Hook") ? kPageKernelIat : kPageKernelInline;
                break;
            case HealthCategory::KernelCallbacks:
                target.dockKey = kDockKernel;
                target.pageId = kPageKernelCallbacks;
                break;
            case HealthCategory::DriverIntegrity:
                target.dockKey = kDockDriver;
                target.pageId = kPageDriverIntegrity;
                break;
            case HealthCategory::KernelMemory:
            default:
                target.dockKey = kDockMonitor;
                target.pageId = kPageMonitorRisk;
                break;
            }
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
        //      一路失败另一路成功、或成功来源覆盖不完整，记为不完整。
        // 入参 category：深度类别；sources/entries：截至目前的来源状态与条目；collectionCanceled：采集是否被取消。
        // 返回：类别结果、发现与“驱动设备打不开”标记。
        DeepCategoryOutcome computeDeepCategory(const HealthCategory category,
            const std::vector<MonitorDock::ArkRiskSourceStatus>& sources,
            const std::vector<MonitorDock::ArkRiskCenterEntry>& entries,
            const bool collectionCanceled)
        {
            DeepCategoryOutcome deep;
            HealthCategoryResult& result = deep.outcome.result;
            result.category = category;

            // ---- 来源状态计数：成功、失败、不支持、设备打不开、覆盖不完整 ----
            int okSources = 0;
            int failedSources = 0;
            int unsupportedSources = 0;
            int deviceMissingSources = 0;
            int partialSources = 0;
            for (const MonitorDock::ArkRiskSourceStatus& source : sources)
            {
                if (categoryForSource(source.sourceName) != category)
                {
                    continue;
                }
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
            else if (failedSources > 0 || partialSources > 0)
            {
                // 有来源失败，或成功的来源覆盖不完整：结果不完整，不能显示成干净的完整扫描。
                result.state = HealthState::Partial;
            }
            else
            {
                result.state = HealthState::Done;
            }

            // ---- 逐条统计风险条目；来源失败时写入的状态行（payload 带 unsupported 键）不计入 ----
            for (const MonitorDock::ArkRiskCenterEntry& entry : entries)
            {
                if (categoryForSource(entry.sourceName) != category
                    || entry.payload.contains(QStringLiteral("unsupported")))
                {
                    continue;
                }
                ++result.total;
                ++result.checked;
                if (entry.riskScore < kAttentionScore)
                {
                    // counters[0]：低于关注阈值的低风险条目数，只在说明里显示。
                    ++result.counters[0];
                    continue;
                }
                HealthFinding finding;
                finding.category = category;
                finding.level = entry.riskScore >= kDangerScore ? ks::ui::VerdictLevel::Danger : ks::ui::VerdictLevel::Suspicious;
                // 高危与可疑按同一条“需要关注”规则计数。
                detail::CountFindingLevel(result, finding.level);
                finding.reason = HealthReason::KernelRiskEntry;
                finding.objectText = entry.title;
                finding.locationText = entry.detail;
                finding.sourceText = entry.sourceName;
                finding.target = targetForSource(entry.sourceName);
                deep.outcome.findings.push_back(finding);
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
            // 驱动未加载：不发起任何深度查询，界面据此显示“需要驱动”和“加载驱动”入口。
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
        const MonitorDock::ArkRiskProgressCallback onSource =
            [&sink, &stream, &timer](const MonitorDock::ArkRiskCollectionProgress& progress)
            {
                const qint64 nowMs = timer.elapsed();
                const HealthCategory sourceCategory = categoryForSource(progress.sourceName);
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

                    // 本类别已记录的来源数达到应有路数：数据已齐，先行交出。
                    const int recorded = static_cast<int>(std::count_if(progress.partial->sources.begin(),
                        progress.partial->sources.end(), [category](const MonitorDock::ArkRiskSourceStatus& source) {
                            return categoryForSource(source.sourceName) == category;
                        }));
                    if (recorded < expectedSourceCount(category))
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
        const MonitorDock::ArkRiskCollection collection = MonitorDock::collectArkRiskEntries(
            sessionBootId, token.generation(), [&token]() { return token.isCanceled(); }, onSource);

        // 最终结果：用排序、固定身份后的完整采集重新计算每个深度类别，写入报告。
        for (int index = kFirstDeepIndex; index < kHealthCategoryCount; ++index)
        {
            const HealthCategory category = static_cast<HealthCategory>(index);
            DeepCategoryOutcome deep = computeDeepCategory(category, collection.sources, collection.entries,
                collection.canceled);
            deep.outcome.result.elapsedMs = stream.elapsed[static_cast<std::size_t>(index)];
            // 最终合并只更新判定，保留该类别首次收齐数据的时间。
            const QDateTime& sampledAt = stream.sampledAt[static_cast<std::size_t>(index)];
            deep.outcome.result.sampledAt = sampledAt.isValid() ? sampledAt : QDateTime::currentDateTime();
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
