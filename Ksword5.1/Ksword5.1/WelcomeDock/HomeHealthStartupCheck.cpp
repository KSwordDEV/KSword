#include "HomeHealthCheckSupport.h"

#include "../UI/AsyncOperation.h"
#include "../ksword/startup/startup.h"
#include "../StartupDock/StartupVerdict.h"

#include <QString>

#include <cstddef>
#include <mutex>
#include <vector>

namespace ks::home::detail
{
    namespace
    {
        // StartupProgressState：启动项枚举过程中的进度累计。
        // 后端目前按阶段串行回调；这里仍用互斥量保护，后端以后并行化阶段时也不会出现数据竞争。
        struct StartupProgressState
        {
            std::mutex mutex;           // mutex：保护下面的累计值。
            qint64 listedEntries = 0;   // listedEntries：已完成阶段累计列出的条目数。
            int stageIndex = -1;        // stageIndex：正在执行的阶段序号（从 0 开始）。
            int stageCount = -1;        // stageCount：阶段总数。
            int stageId = -1;           // stageId：正在执行的阶段（StartupEnumerationStage 的整数值）。
        };

        // reportStartupProgress 作用：把当前累计值作为启动项进度报告出去（调用方已持锁取值）。
        // 入参 sink：回调集合；listed/stageIndex/stageCount/stageId：当前累计值。
        void reportStartupProgress(const HealthCheckSink& sink, const qint64 listed, const int stageIndex,
            const int stageCount, const int stageId)
        {
            // 总量未知：done 写已列出条目数，total 保持 0，阶段字段描述“第几步/共几步”。
            HealthCategoryProgress progress;
            progress.category = HealthCategory::Startup;
            progress.done = listed;
            progress.total = 0;
            progress.stageIndex = stageIndex;
            progress.stageCount = stageCount;
            progress.stageId = stageId;
            ReportCategoryProgress(sink, progress);
        }
    }

    CategoryOutcome RunStartupCategory(const ks::ui::AsyncOperationToken& token, const HealthCheckSink& sink)
    {
        // 枚举全部启动项，按启动项页同一套判定（StartupVerdict）分级统计。
        // counters 下标见 StartupCounterSlot；只有可疑与高危计入 attention；无签名、残留与注册表异常计入 notice；
        // 扫描状态行与无权读取的计划任务计入 unverifiable 并标记不完整。
        CategoryOutcome outcome;
        HealthCategoryResult& result = outcome.result;
        result.category = HealthCategory::Startup;
        if (token.isCanceled())
        {
            result.state = HealthState::Canceled;
            return outcome;
        }

        // 进度回调：阶段开始时报告“第几步”，阶段结束时累加已列出条目数。
        StartupProgressState progressState;
        const auto stageStarted = [&progressState, &sink](const ks::startup::StartupEnumerationStage stage,
            const std::size_t stageIndex, const std::size_t stageCount)
        {
            std::lock_guard<std::mutex> lock(progressState.mutex);
            progressState.stageIndex = static_cast<int>(stageIndex);
            progressState.stageCount = static_cast<int>(stageCount);
            progressState.stageId = static_cast<int>(stage);
            reportStartupProgress(sink, progressState.listedEntries, progressState.stageIndex,
                progressState.stageCount, progressState.stageId);
        };
        const auto stageFinished = [&progressState, &sink](const ks::startup::StartupEnumerationStage,
            const std::size_t, const std::size_t, const std::vector<ks::startup::StartupEntry>& stageEntries)
        {
            std::lock_guard<std::mutex> lock(progressState.mutex);
            progressState.listedEntries += static_cast<qint64>(stageEntries.size());
            reportStartupProgress(sink, progressState.listedEntries, progressState.stageIndex,
                progressState.stageCount, progressState.stageId);
        };
        const std::vector<ks::startup::StartupEntry> entries = ks::startup::EnumerateAllStartupEntries(
            ks::startup::StartupEnumerationProgressCallback(stageStarted),
            ks::startup::StartupEnumerationStageResultCallback(stageFinished),
            [&token]() { return token.isCanceled(); });
        if (token.isCanceled())
        {
            result.state = HealthState::Canceled;
            return outcome;
        }

        for (const ks::startup::StartupEntry& entry : entries)
        {
            ++result.total;
            ++result.checked;
            // 与启动项页共用判定：每条只取一个类别，按类别决定原因、去向与是否计入需关注。
            const ks::startup_ui::StartupVerdictKind kind = ks::startup_ui::ClassifyStartupEntry(entry);
            HealthReason reason = HealthReason::StartupUntrustedSignature;
            QString pageId = kPageStartupOverview;
            QString filterId;
            switch (kind)
            {
            case ks::startup_ui::StartupVerdictKind::Hidden:
                reason = HealthReason::StartupHidden;
                pageId = kPageStartupHidden;
                filterId = kFilterHidden;
                ++result.counters[StartupCounterHidden];
                break;
            case ks::startup_ui::StartupVerdictKind::HiddenSuspect:
                reason = HealthReason::StartupHiddenSuspect;
                pageId = kPageStartupHidden;
                filterId = kFilterHidden;
                ++result.counters[StartupCounterHiddenSuspect];
                break;
            case ks::startup_ui::StartupVerdictKind::ImageHijack:
                reason = HealthReason::StartupImageHijack;
                pageId = kPageStartupImageHijack;
                ++result.counters[StartupCounterImageHijack];
                break;
            case ks::startup_ui::StartupVerdictKind::Untrusted:
                reason = HealthReason::StartupUntrustedSignature;
                filterId = kFilterUntrusted;
                ++result.counters[StartupCounterUntrusted];
                break;
            case ks::startup_ui::StartupVerdictKind::Residue:
                // 残留只计数，判定等级为提示：按同一规则计入 notice，不列入需关注。
                ++result.counters[StartupCounterResidue];
                CountFindingLevel(result, ks::startup_ui::StartupVerdictLevel(kind));
                continue;
            case ks::startup_ui::StartupVerdictKind::Anomaly:
                // 计划任务缓存缺 SD 但接口仍列出：注册表异常，等级为提示，不算隐藏、不计入需关注。
                ++result.counters[StartupCounterAnomaly];
                CountFindingLevel(result, ks::startup_ui::StartupVerdictLevel(kind));
                continue;
            case ks::startup_ui::StartupVerdictKind::Unsigned:
                // 有映像但没有签名：等级为提示，与进程签名的“无签名”一样计入 notice，不列入需关注。
                ++result.counters[StartupCounterUnsigned];
                CountFindingLevel(result, ks::startup_ui::StartupVerdictLevel(kind));
                continue;
            case ks::startup_ui::StartupVerdictKind::Restricted:
                // 计划任务存在但当前账户无权读取：无法检查，不算隐藏、不计入需关注。
                ++result.counters[StartupCounterRestricted];
                ++result.unverifiable;
                continue;
            case ks::startup_ui::StartupVerdictKind::ScanStatus:
                // 扫描状态行不是启动项：从总数里扣除，记为无法检查。
                --result.total;
                --result.checked;
                ++result.unverifiable;
                continue;
            default:
                // 可信、未知：不计入任何首页计数。
                continue;
            }

            // 需关注：隐藏、疑似隐藏、映像劫持、签名不可信各生成一条发现；
            // 计数按判定等级走同一条“需要关注”规则（这四类都是可疑或高危）。
            HealthFinding finding;
            finding.category = HealthCategory::Startup;
            finding.level = ks::startup_ui::StartupVerdictLevel(kind);
            CountFindingLevel(result, finding.level);
            finding.reason = reason;
            finding.objectText = QString::fromUtf8(entry.itemNameText.c_str());
            finding.locationText = QString::fromUtf8(
                (entry.imagePathText.empty() ? entry.locationText : entry.imagePathText).c_str());
            finding.target.dockKey = kDockStartup;
            finding.target.pageId = pageId;
            finding.target.filterId = filterId;
            outcome.findings.push_back(finding);
        }
        result.state = result.unverifiable > 0 ? HealthState::Partial : HealthState::Done;
        return outcome;
    }
}
