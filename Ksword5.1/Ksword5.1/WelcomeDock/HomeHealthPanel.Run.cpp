// ============================================================
// HomeHealthPanel.Run.cpp
// 作用：HomeHealthPanel 的运行部分：提交体检、逐类先行结果、进度合并刷新、
//      手动体检任务卡片进度、最终结果合并与取消收尾。界面构建与呈现在 HomeHealthPanel.cpp。
// 线程：本文件的成员函数全部在界面线程执行；后台只经 HealthProgressRelay 投递纯值。
// ============================================================

#include "HomeHealthPanel.h"

#include "HomeHealthChecks.h"
#include "HomeHealthProgress.h"
#include "HomeHealthText.h"

#include "../Framework.h"
#include "../Internationalization/LanguageManager.h"
#include "../MonitorDock/MonitorDock.h"
#include "../UI/AsyncOperation.h"

#include <QDateTime>
#include <QPointer>
#include <QTimer>

#include <algorithm>
#include <cmath>
#include <exception>
#include <string>
#include <utility>

namespace ks::home
{
    namespace
    {
        // runText 作用：按当前语言翻译一条源文案（不用 tr，避免与 QObject::tr 同名）。
        QString runText(const QString& sourceText)
        {
            return ks::i18n::sourceText(sourceText);
        }

        // kProgressTaskCap：任务卡片在最终结果到达前的最大比例；kPro 收到 1.0 会自动隐藏卡片。
        constexpr double kProgressTaskCap = 0.99;

        // categoryWeight 作用：手动体检任务卡片的加权进度里各类别的权重（按实测耗时估计，只影响进度条走速）。
        // 入参 category：类别；返回：权重（正数）。
        double categoryWeight(const HealthCategory category)
        {
            switch (category)
            {
            case HealthCategory::Startup:
                return 6.0;
            case HealthCategory::ProcessSignature:
            case HealthCategory::DriverSignature:
                return 4.0;
            case HealthCategory::KernelCrossView:
            case HealthCategory::KernelHooks:
            case HealthCategory::DriverIntegrity:
                return 2.0;
            case HealthCategory::HiddenProcessFast:
            case HealthCategory::SystemProtection:
            case HealthCategory::KernelCallbacks:
            case HealthCategory::KernelMemory:
            default:
                return 1.0;
            }
        }

        // categoryFraction 作用：一个仍在检查的类别的完成比例（0~1）；没有可换算的数字时返回 0。
        // 入参 progress：最新进度；返回：完成比例。
        double categoryFraction(const HealthCategoryProgress& progress)
        {
            if (progress.total > 0)
            {
                const qint64 done = std::clamp<qint64>(progress.done, 0, progress.total);
                return static_cast<double>(done) / static_cast<double>(progress.total);
            }
            if (progress.stageIndex >= 0 && progress.stageCount > 0)
            {
                const int finishedStages = std::min(progress.stageIndex, progress.stageCount);
                return static_cast<double>(finishedStages) / static_cast<double>(progress.stageCount);
            }
            return 0.0;
        }
    }

    void HomeHealthPanel::runChecks(const bool runLight, const bool runDeep, const bool manual)
    {
        if (m_operation == nullptr || (!runLight && !runDeep))
        {
            return;
        }
        if (m_operation->isBusy())
        {
            // 已有检查在跑：不叠加新的采集，用户可以先取消再重试。
            return;
        }

        // ---- 请求与本次运行的界面状态 ----
        HealthCheckRequest request;
        request.runLight = runLight;
        request.runDeep = runDeep;
        // 风险条目的会话身份必须在界面线程取得，后台直接使用值。
        request.sessionBootId = MonitorDock::arkRiskCollectionSessionBootId();
        const std::uint64_t ticket = ++m_runTicket;
        m_runActive = true;
        // 新一次运行开始：“最近一次运行被取消”的说明先清除，结束时按本次结果重新设置。
        m_report.canceled = false;
        // 先行投递可能在最终报告被取消时保留下来，不能沿用上一轮耗时；
        // 只有本次完整结束的报告才写回耗时（见 applyReport），取消时保持 -1，摘要行据此不显示用时。
        m_report.elapsedMs = -1;
        for (int index = 0; index < kHealthCategoryCount; ++index)
        {
            const bool inRun = IsDeepHealthCategory(static_cast<HealthCategory>(index)) ? runDeep : runLight;
            m_categoryInRun[static_cast<std::size_t>(index)] = inRun;
            m_categoryRunning[static_cast<std::size_t>(index)] = inRun;
            // 本次是否得到新结果：开始时全部清零，合并到新结果时置位；旧结果标记留到运行结束再判断。
            m_categoryRefreshed[static_cast<std::size_t>(index)] = false;
            m_categoryHasProgress[static_cast<std::size_t>(index)] = false;
            m_categoryProgress[static_cast<std::size_t>(index)] = HealthCategoryProgress{};
            m_categoryProgress[static_cast<std::size_t>(index)].category = static_cast<HealthCategory>(index);
        }

        // ---- 进度中转：两个界面回调都按票据校验，过期运行的投递一律丢弃 ----
        const QPointer<HomeHealthPanel> guard(this);
        m_relay = std::make_shared<HealthProgressRelay>(
            m_streamDispatcher,
            [guard, ticket]()
            {
                if (guard != nullptr && guard->m_runTicket == ticket)
                {
                    guard->scheduleStreamDrain();
                }
            },
            [guard, ticket](const HealthCategoryResult& result, const QVector<HealthFinding>& findings)
            {
                if (guard != nullptr)
                {
                    guard->applyStreamedCategory(ticket, result, findings);
                }
            });
        const HealthCheckSink sink = HealthProgressRelay::makeSink(m_relay);

        // ---- 任务卡片：只有用户手动触发的检查才登记；首次显示的自动检查保持安静 ----
        if (manual && m_progressTaskId == 0)
        {
            m_progressTaskId = kPro.add(this, runText(QStringLiteral("本机体检")).toStdString(),
                runText(QStringLiteral("正在检查")).toStdString());
            kPro.set(m_progressTaskId, runText(QStringLiteral("正在检查")).toStdString(), 0,
                kProgress::kIndeterminateProgress);
            m_progressTaskPercent = -1;
            m_progressTaskDoneCategories = -1;
        }
        refreshPresentation();

        // ---- 提交：worker 只持有请求值与进度回调（共享中转对象），不借用任何界面对象 ----
        m_operation->submit<HealthCheckRequest, HealthCheckReport>(
            request,
            [sink](const HealthCheckRequest& value, const ks::ui::AsyncOperationToken& token) {
                return RunHealthChecks(value, token, sink);
            },
            [this](const HealthCheckReport& report, std::uint64_t) {
                applyReport(report);
                return true;
            },
            [this](std::exception_ptr) {
                // 后台异常：仍在检查的类别标为失败，先行结束的类别与其它类别保留原结果。
                for (int index = 0; index < kHealthCategoryCount; ++index)
                {
                    if (isCategoryRunning(index))
                    {
                        m_report.categories[static_cast<std::size_t>(index)].state = HealthState::Failed;
                    }
                }
                markStaleCategories();
                endRun();
                m_hasReport = true;
                finishProgressTask(false, false);
                refreshPresentation();
            });
    }

    bool HomeHealthPanel::mergeCategoryResult(const HealthCategoryResult& incoming)
    {
        // 合并规则：本次真正查到结果的类别（不是“未检查/已取消”）才覆盖旧结果；
        // 没查到时保留上次结果（连同它的 sampledAt），以前也没有结果才如实显示“已取消/未检查”。
        const int index = CategoryIndex(incoming.category);
        if (index < 0 || index >= kHealthCategoryCount)
        {
            return false;
        }
        const std::size_t slot = static_cast<std::size_t>(index); // slot：该类别在各逐类数组中的下标。
        HealthCategoryResult& current = m_report.categories[slot];
        const bool hasResult = incoming.state != HealthState::NotChecked && incoming.state != HealthState::Canceled;
        if (hasResult)
        {
            // 新结果：采集时间随结果一起覆盖（由后台检查写入 sampledAt，是唯一来源）；
            // 个别路径没写时间时取送达时刻补上，保证显示结论的行都有采集时间。
            current = incoming;
            if (!current.sampledAt.isValid())
            {
                current.sampledAt = QDateTime::currentDateTime();
            }
            // 标记本次已刷新，这一行不再是旧结果。
            m_categoryRefreshed[slot] = true;
            m_categoryStale[slot] = false;
            return true;
        }
        if (current.state == HealthState::NotChecked)
        {
            current = incoming;
        }
        return false;
    }

    void HomeHealthPanel::markStaleCategories()
    {
        // 本次运行包含、却没有得到新结果的类别：仍显示以前的完整或不完整结论时标为旧结果，
        // 显示“已取消/未检查”等没有结论的状态时不标；得到新结果的类别已在合并时清除标记。
        for (int index = 0; index < kHealthCategoryCount; ++index)
        {
            const std::size_t slot = static_cast<std::size_t>(index); // slot：逐类数组下标。
            if (!m_categoryInRun[slot] || m_categoryRefreshed[slot])
            {
                continue;
            }
            const HealthState state = m_report.categories[slot].state; // state：该类别当前显示的状态。
            m_categoryStale[slot] = state == HealthState::Done || state == HealthState::Partial;
        }
    }

    void HomeHealthPanel::applyStreamedCategory(const std::uint64_t ticket, const HealthCategoryResult& result,
        const QVector<HealthFinding>& findings)
    {
        // 只采用当前运行的投递；取消后迟到的先行结果仍属于本次运行，照常采用，已查完的类别不会丢失。
        const int index = CategoryIndex(result.category);
        if (ticket != m_runTicket || index < 0 || index >= kHealthCategoryCount
            || !m_categoryInRun[static_cast<std::size_t>(index)])
        {
            return;
        }

        // 合并这一类的结果（采集时间随结果带来）；覆盖时同步替换这一类的发现，其余类别的发现不动。
        if (mergeCategoryResult(result))
        {
            QVector<HealthFinding> merged;
            merged.reserve(m_report.findings.size() + findings.size());
            for (const HealthFinding& finding : m_report.findings)
            {
                if (finding.category != result.category)
                {
                    merged.push_back(finding);
                }
            }
            for (const HealthFinding& finding : findings)
            {
                merged.push_back(finding);
            }
            SortHealthFindings(merged);
            m_report.findings = std::move(merged);
            m_hasReport = true;
        }

        // 这一类不再显示进度；刷新呈现与任务卡片。
        m_categoryRunning[static_cast<std::size_t>(index)] = false;
        refreshPresentation();
        updateProgressTask();
    }

    void HomeHealthPanel::scheduleStreamDrain()
    {
        // 已在等待时不重复启动：100ms 内的多次进度合并成一次界面刷新。
        if (m_progressTimer != nullptr && !m_progressTimer->isActive())
        {
            m_progressTimer->start();
        }
    }

    void HomeHealthPanel::drainStreamProgress()
    {
        // 取走最新进度；已结束或不属于本次运行的类别忽略迟到进度。
        if (!m_relay || !m_runActive)
        {
            return;
        }
        const std::vector<HealthCategoryProgress> batch = m_relay->takeProgress();
        bool changed = false;
        for (const HealthCategoryProgress& progress : batch)
        {
            const int index = CategoryIndex(progress.category);
            if (!isCategoryRunning(index))
            {
                continue;
            }
            m_categoryProgress[static_cast<std::size_t>(index)] = progress;
            m_categoryHasProgress[static_cast<std::size_t>(index)] = true;
            changed = true;
        }
        if (!changed)
        {
            return;
        }
        refreshPresentation();
        updateProgressTask();
    }

    void HomeHealthPanel::updateProgressTask()
    {
        // 自动体检没有任务卡片；手动体检按各类别权重累加完成比例。
        if (m_progressTaskId == 0 || !m_runActive)
        {
            return;
        }
        double weightTotal = 0.0;
        double weightDone = 0.0;
        int runCategories = 0;
        int finishedCategories = 0;
        for (int index = 0; index < kHealthCategoryCount; ++index)
        {
            if (!m_categoryInRun[static_cast<std::size_t>(index)])
            {
                continue;
            }
            const double weight = categoryWeight(static_cast<HealthCategory>(index));
            weightTotal += weight;
            ++runCategories;
            if (!isCategoryRunning(index))
            {
                // 已结束（含失败、取消）的类别按全部完成计入。
                weightDone += weight;
                ++finishedCategories;
            }
            else if (m_categoryHasProgress[static_cast<std::size_t>(index)])
            {
                weightDone += weight * categoryFraction(m_categoryProgress[static_cast<std::size_t>(index)]);
            }
        }
        if (weightTotal <= 0.0)
        {
            return;
        }

        // 只在百分比或已完成类别数变化时写入，避免高频进度反复刷新卡片。
        const double fraction = std::min(kProgressTaskCap, weightDone / weightTotal);
        const int percent = static_cast<int>(std::floor(fraction * 100.0));
        if (percent == m_progressTaskPercent && finishedCategories == m_progressTaskDoneCategories)
        {
            return;
        }
        m_progressTaskPercent = percent;
        m_progressTaskDoneCategories = finishedCategories;
        const QString stepText = runText(QStringLiteral("已完成 %1/%2 类")).arg(finishedCategories).arg(runCategories);
        kPro.set(m_progressTaskId, stepText.toStdString(), 0, static_cast<float>(fraction));
    }

    void HomeHealthPanel::endRun()
    {
        // 运行结束（最终结果、异常或取消）：清除逐类运行标记与进度，停止合并定时器并释放中转。
        m_runActive = false;
        m_categoryRunning.fill(false);
        m_categoryHasProgress.fill(false);
        if (m_progressTimer != nullptr)
        {
            m_progressTimer->stop();
        }
        m_relay.reset();
    }

    void HomeHealthPanel::applyReport(const HealthCheckReport& report)
    {
        // 最终结果以它为准：按类别逐个合并（规则同先行结果），再统一替换被覆盖类别的发现。
        std::array<bool, kHealthCategoryCount> replaced{};
        for (int index = 0; index < kHealthCategoryCount; ++index)
        {
            const HealthCategory category = static_cast<HealthCategory>(index);
            const bool ranSide = IsDeepHealthCategory(category) ? report.ranDeep : report.ranLight;
            if (!ranSide)
            {
                continue;
            }
            // 各类别的 sampledAt 由后台写入：轻量类别为查完时刻，深度类别为首次收齐数据的时刻。
            replaced[static_cast<std::size_t>(index)] =
                mergeCategoryResult(report.categories[static_cast<std::size_t>(index)]);
        }
        // 没有得到新结果、仍显示以前结论的类别标为旧结果（报告被取消时才会出现）。
        markStaleCategories();

        // 发现：未被覆盖的类别保留旧发现，被覆盖的类别换成本次发现。
        QVector<HealthFinding> merged;
        for (const HealthFinding& finding : m_report.findings)
        {
            if (!replaced[static_cast<std::size_t>(CategoryIndex(finding.category))])
            {
                merged.push_back(finding);
            }
        }
        for (const HealthFinding& finding : report.findings)
        {
            if (replaced[static_cast<std::size_t>(CategoryIndex(finding.category))])
            {
                merged.push_back(finding);
            }
        }
        SortHealthFindings(merged);
        m_report.findings = std::move(merged);

        // 报告级字段：完成时间、总耗时、提权状态以本次为准。
        m_report.ranLight = m_report.ranLight || report.ranLight;
        m_report.ranDeep = m_report.ranDeep || report.ranDeep;
        m_report.elevated = report.elevated;
        m_report.canceled = report.canceled;
        m_report.finishedAt = report.finishedAt;
        m_report.elapsedMs = report.canceled ? -1 : report.elapsedMs;
        // 每份报告都带有本次静默探测的驱动状态，内核检查行以最近一次为准。
        m_driverKnownAvailable = report.driverAvailable;
        m_driverProbed = true;

        logCategoryTiming(report);
        endRun();
        m_hasReport = true;
        finishProgressTask(!report.canceled, report.canceled);
        refreshPresentation();
    }

    void HomeHealthPanel::handleDroppedRequest()
    {
        // 被取消的请求：仍在检查的类别标为“已取消”（以前有结果的保留），先行结束的类别照常显示结论，
        // 任务卡片按取消结束。票据不变：取消前已查完、稍后才送达的类别结果仍会被采用。
        for (int index = 0; index < kHealthCategoryCount; ++index)
        {
            HealthCategoryResult& result = m_report.categories[static_cast<std::size_t>(index)];
            if (isCategoryRunning(index) && result.state != HealthState::Done && result.state != HealthState::Partial)
            {
                result.state = HealthState::Canceled;
            }
        }
        // 记下“最近一次运行被取消”：结论行与摘要行据此写明，保留的旧结果按行写出采集时间。
        // 首次自动检查在任何结果送达前就被取消时也要有这份说明，所以同时视为已有报告。
        m_report.canceled = true;
        m_hasReport = true;
        markStaleCategories();
        endRun();
        finishProgressTask(false, true);
        refreshPresentation();
    }

    void HomeHealthPanel::finishProgressTask(const bool success, const bool canceled)
    {
        // 手动体检的任务卡片在这里显式结束：成功、失败或取消。
        if (m_progressTaskId == 0)
        {
            return;
        }
        kProgressState state = kProgressState::Failure;
        QString stepText = runText(QStringLiteral("检查失败"));
        if (canceled)
        {
            state = kProgressState::Canceled;
            stepText = runText(QStringLiteral("已取消"));
        }
        else if (success)
        {
            state = kProgressState::Success;
            stepText = runText(QStringLiteral("检查完成"));
        }
        kPro.finish(m_progressTaskId, state, stepText.toStdString());
        m_progressTaskId = 0;
        m_progressTaskPercent = -1;
        m_progressTaskDoneCategories = -1;
    }

    void HomeHealthPanel::logCategoryTiming(const HealthCheckReport& report) const
    {
        // 只记录本次实际运行的类别；类别名用固定的小写标识（不是界面文字），便于跨语言比对日志。
        static const char* const kCategoryKeys[kHealthCategoryCount] = {
            "process_signature", "hidden_process_fast", "startup", "driver_signature", "system_protection",
            "kernel_cross_view", "kernel_hooks", "kernel_callbacks", "driver_integrity", "kernel_memory"
        };
        std::string timing;
        for (int index = 0; index < kHealthCategoryCount; ++index)
        {
            const HealthCategory category = static_cast<HealthCategory>(index);
            const bool ranSide = IsDeepHealthCategory(category) ? report.ranDeep : report.ranLight;
            if (!ranSide)
            {
                continue;
            }
            const HealthCategoryResult& result = report.categories[static_cast<std::size_t>(index)];
            timing += " ";
            timing += kCategoryKeys[index];
            timing += "_ms=";
            timing += std::to_string(result.elapsedMs);
        }

        // 一次体检一条日志：总耗时在前，各类别耗时在后（形如 home_health.timing total_ms=… startup_ms=…）。
        kLogEvent timingEvent;
        info << timingEvent << "home_health.timing" << " total_ms=" << report.elapsedMs << timing << eol;
    }
}
