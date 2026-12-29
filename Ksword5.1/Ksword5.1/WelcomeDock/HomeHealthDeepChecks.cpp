#include "HomeHealthChecks.h"

#include "../UI/AsyncOperation.h"
#include "../ArkDriverClient/ArkDriverClient.h"
#include "../MonitorDock/MonitorDock.h"

#include <QJsonObject>
#include <QString>

namespace ks::home
{
    namespace
    {
        // 风险分数阈值：与风险中心“仅高风险”（>= 50）一致才计入需要关注；
        // 70 以上标为高危，50–69 标为可疑，低于 50 只计入类别总数。
        constexpr double kAttentionScore = 50.0;
        constexpr double kDangerScore = 70.0;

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
            for (int index = CategoryIndex(HealthCategory::KernelCrossView); index < kHealthCategoryCount; ++index)
            {
                report.categories[index].category = static_cast<HealthCategory>(index);
                report.categories[index].state = state;
            }
        }
    }

    bool ProbeDriverAvailableSilently()
    {
        // openSilently 不触发全局“需要启用 R0”提示，只回答驱动设备能否打开。
        const ksword::ark::DriverClient client;
        return client.openSilently().isValid();
    }

    void RunDeepHealthChecks(HealthCheckReport& report, const QString& sessionBootId,
        const ks::ui::AsyncOperationToken& token)
    {
        report.ranDeep = true;
        report.driverAvailable = ProbeDriverAvailableSilently();
        if (!report.driverAvailable)
        {
            // 驱动未加载：不发起任何深度查询，界面据此显示“需要驱动”和“加载驱动”入口。
            markDeepCategories(report, HealthState::NeedsDriver);
            return;
        }
        if (token.isCanceled())
        {
            markDeepCategories(report, HealthState::Canceled);
            report.canceled = true;
            return;
        }

        const MonitorDock::ArkRiskCollection collection = MonitorDock::collectArkRiskEntries(
            sessionBootId, token.generation(), [&token]() { return token.isCanceled(); });

        // 先按来源状态设置类别：同一类别有两路来源时，任一路成功即可得到结果，
        // 两路都失败才算失败；有一路失败另一路成功记为不完整。
        // okSources/failedSources：每个类别成功、失败的来源数；
        // unsupportedSources：失败来源中“驱动不支持”的个数；deviceMissingSources：失败来源中驱动设备打不开的个数。
        std::array<int, kHealthCategoryCount> okSources{};
        std::array<int, kHealthCategoryCount> failedSources{};
        std::array<int, kHealthCategoryCount> unsupportedSources{};
        std::array<int, kHealthCategoryCount> deviceMissingSources{};
        // partialSources：查询成功但覆盖不完整的来源数（交叉视图状态非 OK、被截断或缺少采集能力）。
        std::array<int, kHealthCategoryCount> partialSources{};
        for (const MonitorDock::ArkRiskSourceStatus& source : collection.sources)
        {
            const HealthCategory category = categoryForSource(source.sourceName);
            if (category == HealthCategory::Count) continue;
            if (source.ok)
            {
                ++okSources[CategoryIndex(category)];
                if (source.partial)
                {
                    ++partialSources[CategoryIndex(category)];
                }
            }
            else
            {
                ++failedSources[CategoryIndex(category)];
                if (source.unsupported)
                {
                    ++unsupportedSources[CategoryIndex(category)];
                }
                if (source.deviceMissing)
                {
                    ++deviceMissingSources[CategoryIndex(category)];
                }
                report.categories[CategoryIndex(category)].win32Error = static_cast<std::uint32_t>(source.win32Error);
            }
        }
        for (int index = CategoryIndex(HealthCategory::KernelCrossView); index < kHealthCategoryCount; ++index)
        {
            HealthCategoryResult& result = report.categories[index];
            result.category = static_cast<HealthCategory>(index);
            if (okSources[index] == 0 && failedSources[index] == 0)
            {
                // 采集中途取消，该类别的来源一个都没查到。
                result.state = collection.canceled ? HealthState::Canceled : HealthState::NotChecked;
            }
            else if (okSources[index] == 0)
            {
                // 一路都没成功时区分原因：全部是驱动不支持 → 不支持；驱动设备打不开（中途被卸载）→ 需要驱动；
                // 其余才是查询失败。三者给出的恢复入口不同，不能都显示成“检查失败”。
                if (unsupportedSources[index] == failedSources[index])
                {
                    result.state = HealthState::Unsupported;
                    result.win32Error = 0;
                }
                else if (deviceMissingSources[index] > 0)
                {
                    result.state = HealthState::NeedsDriver;
                    report.driverAvailable = false;
                }
                else
                {
                    result.state = HealthState::Failed;
                }
            }
            else if (failedSources[index] > 0 || partialSources[index] > 0)
            {
                // 有来源失败，或成功的来源覆盖不完整：结果不完整，不能显示成干净的完整扫描。
                result.state = HealthState::Partial;
            }
            else
            {
                result.state = HealthState::Done;
            }
        }

        // 再逐条统计风险条目；来源失败时写入的状态行（payload 带 unsupported 键）不计入。
        for (const MonitorDock::ArkRiskCenterEntry& entry : collection.entries)
        {
            const HealthCategory category = categoryForSource(entry.sourceName);
            if (category == HealthCategory::Count || entry.payload.contains(QStringLiteral("unsupported")))
            {
                continue;
            }
            HealthCategoryResult& result = report.categories[CategoryIndex(category)];
            ++result.total;
            ++result.checked;
            if (entry.riskScore < kAttentionScore)
            {
                // counters[0]：低于关注阈值的低风险条目数，只在说明里显示。
                ++result.counters[0];
                continue;
            }
            ++result.attention;
            HealthFinding finding;
            finding.category = category;
            finding.level = entry.riskScore >= kDangerScore ? ks::ui::VerdictLevel::Danger : ks::ui::VerdictLevel::Suspicious;
            finding.reason = HealthReason::KernelRiskEntry;
            finding.objectText = entry.title;
            finding.locationText = entry.detail;
            finding.sourceText = entry.sourceName;
            finding.target = targetForSource(entry.sourceName);
            report.findings.push_back(finding);
        }
        if (collection.canceled)
        {
            report.canceled = true;
        }
    }
}
