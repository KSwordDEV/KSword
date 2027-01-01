#include "../Framework.h"
#include "OfflineSegmentOverview.h"
#include "PassiveApiCapturePane.h"
#include "ToolbarCapabilities.h"
#include "BehaviorAnalysisStartPanel.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/FlowLayout.h"
#include "../UI/ThemeAccentIcon.h"
#include "../UI/ToolbarMetrics.h"
#include "../theme.h"

#include <QPushButton>
#include <QDir>
#include <QFileInfo>

namespace ks::behavior_analysis
{
    using ks::i18n::sourceText;

    // 只比较已经发布的归属；另一历史sample读取在途时，旧结果尚未替换也立即撤销实时资格。
    bool OfflineSegmentOverview::controlSampleMatchesSelection(const QString& directory,
        const QString& projectId, const QString& sampleId) const
    {
        if (sampleId.isEmpty() || projectId.isEmpty() || directory.isEmpty() ||
            m_projectId != projectId ||
            QDir::cleanPath(QFileInfo(m_projectManifest).absolutePath()).compare(
                QDir::cleanPath(directory), Qt::CaseInsensitive) != 0)
        {
            return false;
        }
        if (m_apiCaptureToggle->isChecked() || captureViewPending())
        {
            // 显式实时入口不把项目目录中保留的旧行误作正在查看的历史结果；
            // 运行屏在本次监控第一批记录到达前显示的是监控状态（不显示旧结果），同样视为查看当前监控。
            return true;
        }
        if (m_reading && m_lastSampleRequest &&
            (m_lastSampleRequest->projectId != projectId || m_lastSampleRequest->sample.id != sampleId))
        {
            return false;
        }
        // 结果页以实际显示的不可变快照为准；首次显示前才使用目录选择。
        return m_snapshot ? m_snapshot->projectId == projectId && m_snapshot->sampleId == sampleId :
            m_sampleId.isEmpty() || m_sampleId == sampleId;
    }

    // API归属来自当前请求，不能以最近成功归档补齐失败或新启动轮次。
    bool OfflineSegmentOverview::apiSessionMatchesSelection() const
    {
        const auto sample = m_apiCapture ? m_apiCapture->currentReceipt().sample : nullptr; // 保留本次回投的采样值。
        return sample && controlSampleMatchesSelection(QFileInfo(sample->manifestPath).absolutePath(),
            sample->projectId, sample->sample.id);
    }

    // 由总览创建API参数宿主后调用：常用会话动作（添加、暂停、继续、结束）放进页内会话行，
    // 断网/恢复网络与选中对象动作留在浮动调试工具条的动作带。
    void OfflineSegmentOverview::createApiSessionActions(ks::ui::FlowLayout* actions)
    {
        auto* parent = actions->parentWidget(); // 调试动作带；会话行按钮稍后由 createSessionBar 重新放置。
        m_pauseCapture = new QPushButton(sourceText(QStringLiteral("暂停全部")), parent);
        m_continueCapture = new QPushButton(sourceText(QStringLiteral("继续全部")), parent);
        m_endCapture = new QPushButton(sourceText(QStringLiteral("结束监控")), parent);
        m_disconnectTargets = new QPushButton(parent);
        m_restoreTargetNetwork = new QPushButton(parent);
        m_addTarget = new QPushButton(sourceText(QStringLiteral("添加目标")), parent); // 新建和运行中添加共用五种起点面板。
        m_addTarget->setObjectName(QStringLiteral("behavior_analysis_add_target"));
        ks::ui::SetThemeButtonIcon(m_addTarget, QIcon(QStringLiteral(":/Icon/behavior_analysis_add_range.svg")));
        m_pauseCapture->setObjectName(QStringLiteral("behavior_analysis_capture_pause_all"));
        m_continueCapture->setObjectName(QStringLiteral("behavior_analysis_capture_continue_all"));
        m_endCapture->setObjectName(QStringLiteral("behavior_analysis_capture_end"));
        m_disconnectTargets->setObjectName(QStringLiteral("behavior_analysis_capture_disconnect_network"));
        m_restoreTargetNetwork->setObjectName(QStringLiteral("behavior_analysis_capture_restore_network"));
        ks::ui::SetThemeButtonIcon(m_pauseCapture, QIcon(QStringLiteral(":/Icon/process_suspend.svg")));
        ks::ui::SetThemeButtonIcon(m_continueCapture, QIcon(QStringLiteral(":/Icon/behavior_analysis_global_continue.svg")));
        ks::ui::SetThemeButtonIcon(m_endCapture, QIcon(QStringLiteral(":/Icon/process_stop.svg")));
        ks::ui::ApplyFlatButtonTheme(m_endCapture, ks::ui::FlatButtonTone::Danger, ks::ui::FlatButtonAppearance::Auto);
        ks::ui::SetThemeButtonIcon(m_disconnectTargets, QIcon(QStringLiteral(":/Icon/behavior_analysis_network_off.svg")));
        ks::ui::SetThemeButtonIcon(m_restoreTargetNetwork, QIcon(QStringLiteral(":/Icon/behavior_analysis_network_on.svg")));
        // 网络动作只有图标（图标唯一），留在调试工具条；其余四个带文字的按钮由会话行放置。
        for (auto* button : {m_disconnectTargets, m_restoreTargetNetwork})
        {
            KswordTheme::ApplyStandardIconButtonMetrics(button);
            actions->addWidget(button);
        }
        // 暂停全部：确认目标后挂起当前监控的全部目标进程，可用“继续全部”恢复。
        connect(m_pauseCapture, &QPushButton::clicked, this, [this]()
        {
            if (!apiSessionMatchesSelection())
            {
                return;
            }
            if (!confirmSessionAction(sourceText(QStringLiteral("暂停全部")),
                sourceText(QStringLiteral("暂停当前监控中的全部目标进程？")),
                sourceText(QStringLiteral("这些进程会停止响应，直到点“继续全部”。"))))
            {
                return;
            }
            if (apiSessionMatchesSelection()) // 确认框期间会话可能已变化，执行前再核对一次。
            {
                m_apiCapture->requestTransferPause(true);
            }
        });
        connect(m_addTarget, &QPushButton::clicked, this, &OfflineSegmentOverview::showAddTarget);
        // 继续全部：只归还“暂停全部”造成的挂起，不需要确认。
        connect(m_continueCapture, &QPushButton::clicked, this, [this]()
        {
            if (apiSessionMatchesSelection())
            {
                m_apiCapture->requestTransferPause(false);
            }
        });
        // 结束监控：确认后停止监控并保存；启动阶段也可用它取消。“仅 ETW”监控走原 ETW 会话的停止入口。
        // 收尾待重试时按钮显示“重试收尾”，点击直接重试，不再弹“结束当前监控？”确认（监控已经停止）。
        // 不能执行时把原因写进会话行下方的说明区，不让点击静默无效。
        connect(m_endCapture, &QPushButton::clicked, this, [this]()
        {
            if ((m_liveBusy || m_liveRecovery) && !m_apiCapture->busy())
            {
                // “仅 ETW”没有注入、也不会挂起进程，结束只是停止记录并保存，不需要确认；不能执行时 stopLive 写原因。
                stopLive();
                return;
            }
            const bool retryCleanup = m_apiCapture->endPhase() == CaptureEndPhase::CleanupPending; // 收尾待重试。
            const bool canStop = m_apiCapture->toolbarState().canStop; // 不可执行时跳过确认，直接写原因。
            if (!retryCleanup && canStop && !confirmSessionAction(sourceText(QStringLiteral("结束监控")),
                sourceText(QStringLiteral("结束当前监控？")),
                sourceText(QStringLiteral("监控停止并保存已记录的内容，被监控暂停的进程会恢复运行。这次采样结束后不能继续，需要重新开始监控。"))))
            {
                return;
            }
            // 停止原worker请求及清退，登记sample前也可取消；确认框期间状态可能已变化，返回值写出不能执行的原因。
            showCaptureEndFeedback(m_apiCapture->stopCapture());
        });
        // 断开网络：确认后阻止目标进程建立新连接，可用“恢复网络”撤销。
        connect(m_disconnectTargets, &QPushButton::clicked, this, [this]()
        {
            if (!apiSessionMatchesSelection())
            {
                return;
            }
            if (!confirmSessionAction(sourceText(QStringLiteral("断开网络")),
                sourceText(QStringLiteral("断开当前监控中全部目标进程的网络？")),
                sourceText(QStringLiteral("这些进程的新网络连接会被阻止，已有连接可能中断；点“恢复网络”撤销。"))))
            {
                return;
            }
            if (apiSessionMatchesSelection())
            {
                m_apiCapture->requestNetworkIsolation(true);
            }
        });
        connect(m_restoreTargetNetwork, &QPushButton::clicked, this, [this]()
        {
            if (apiSessionMatchesSelection())
            {
                m_apiCapture->requestNetworkIsolation(false);
            }
        });
        createSelectedObjectActions(actions); // 选中对象动作与全局动作共用原工具带、同一图对象身份。
        ks::ui::NormalizeToolbarLayout(actions);
        updateApiSessionActions();
    }

    // 原进度与选择变化共用本函数；同sample归档前缀保留资格，另一历史sample不能借当前owner操作。
    // 可用时悬停提示写动作和后果，不可用时写原因和下一步。
    void OfflineSegmentOverview::updateApiSessionActions()
    {
        if (!m_pauseCapture || !m_apiCapture)
        {
            return;
        }
        const auto state = m_apiCapture->toolbarState(); // 来自同一请求的真实UI资格。
        const bool sameSample = apiSessionMatchesSelection(); // 按钮和点击使用同一冻结归属判断。
        const bool busy = m_apiCapture->busy(); // 是否有正在进行的监控。
        const bool mismatch = !sameSample && m_apiCapture->currentReceipt().sample; // 正在查看的不是当前监控的采样。
        const auto mismatchText = sourceText(QStringLiteral("正在查看的不是当前监控的采样；点“恢复实时”回到当前监控后再操作。"));
        const auto idleText = sourceText(QStringLiteral("没有正在进行的监控。"));

        // 添加目标：沿用原提交资格与原因。
        const auto submitReason = m_apiCapture->targetSubmissionDisabledReason(); // 按钮和实际提交共享原状态及项目核验。
        const bool canSubmit = submitReason.isEmpty();
        m_addTarget->setText(sourceText(QStringLiteral("添加目标")));
        m_addTarget->setAccessibleName(m_addTarget->text());
        m_addTarget->setEnabled(canSubmit);
        m_addTarget->setToolTip(canSubmit ? sourceText(QStringLiteral("添加要一起监控的进程或程序。")) : submitReason);
        m_startPanel->setSubmissionEnabled(canSubmit, submitReason);
        m_startPanel->setAddingTarget(busy); // 运行中同一开始页明确改为追加，避免误解成第二次采样。
        // 状态摘要：API 监控进行中显示其回执；否则若最近一次是“仅 ETW”监控（或其启动被拒绝），显示 ETW 状态。
        const bool showEtwStatus = !busy && !m_liveFeedback.isEmpty() && (m_live || m_liveBusy || m_liveRecovery ||
            m_startPanel->activeKind() == AnalysisStartKind::EtwProvider);
        m_startPanel->setStatusText(showEtwStatus ? m_liveFeedback : m_apiCapture->summary());

        // 暂停全部 / 继续全部 / 结束监控。
        m_pauseCapture->setEnabled(sameSample && state.canPause);
        m_continueCapture->setEnabled(sameSample && state.canContinue);
        const bool etwSession = (m_liveBusy || m_liveRecovery) && !busy; // 正在进行或待收尾的“仅 ETW”监控。
        const bool etwCanStop = etwSession && toolbarCapabilities().stopCapture.enabled(); // ETW 会话的停止资格。
        const auto end = captureEndView(); // 结束阶段：决定“结束监控”按钮的可用性、文字、图标与悬停说明。
        const bool ending = end.phase == CaptureEndPhase::Stopping || end.phase == CaptureEndPhase::CleanupRetrying; // 正在结束。
        const bool retryCleanup = end.phase == CaptureEndPhase::CleanupPending; // 收尾待重试。
        // 原请求启动取消与清退独立于当前显示的历史sample；正在结束（含监控因时长到期或目标退出自行结束）时灰显。
        m_endCapture->setEnabled((state.canStop || etwCanStop) && !ending);
        m_pauseCapture->setText(sourceText(QStringLiteral("暂停全部")));
        m_continueCapture->setText(sourceText(QStringLiteral("继续全部")));
        m_endCapture->setText(ending ? sourceText(QStringLiteral("正在结束…"))
            : retryCleanup ? sourceText(QStringLiteral("重试收尾")) : sourceText(QStringLiteral("结束监控")));
        // 重试收尾换用刷新图标；只在切换时重设，重复刷新不重建图标。
        if (m_endCapture->property("ksword_end_capture_retry_icon").toBool() != retryCleanup)
        {
            m_endCapture->setProperty("ksword_end_capture_retry_icon", retryCleanup);
            ks::ui::SetThemeButtonIcon(m_endCapture, QIcon(retryCleanup
                ? QStringLiteral(":/Icon/process_refresh.svg") : QStringLiteral(":/Icon/process_stop.svg")));
        }
        m_pauseCapture->setAccessibleName(m_pauseCapture->text());
        m_continueCapture->setAccessibleName(m_continueCapture->text());
        m_endCapture->setAccessibleName(m_endCapture->text());
        m_pauseCapture->setToolTip(m_pauseCapture->isEnabled()
            ? sourceText(QStringLiteral("挂起当前监控中的全部目标进程；点“继续全部”恢复。"))
            : mismatch ? mismatchText : !busy ? idleText
            : sourceText(QStringLiteral("目标进程已经暂停，或还没有可暂停的进程。")));
        m_continueCapture->setToolTip(m_continueCapture->isEnabled()
            ? sourceText(QStringLiteral("恢复被“暂停全部”挂起的进程。"))
            : mismatch ? mismatchText : !busy ? idleText
            : sourceText(QStringLiteral("没有被“暂停全部”挂起的进程。")));
        // 悬停说明：正在结束写当前步骤；收尾待重试写重试会做什么；不可用时写原因。
        QString endTip; // “结束监控”按钮的悬停说明。
        if (ending)
        {
            endTip = sourceText(QStringLiteral("监控正在结束，当前步骤：%1。")).arg(end.step);
        }
        else if (retryCleanup && m_endCapture->isEnabled())
        {
            endTip = end.api ? sourceText(QStringLiteral("重新尝试没完成的收尾项；完成前不能开始新的监控。"))
                : sourceText(QStringLiteral("重试结束上次的 ETW 监控。"));
        }
        else if (m_endCapture->isEnabled())
        {
            endTip = etwCanStop ? sourceText(QStringLiteral("停止记录 ETW 事件并保存已记录的内容。"))
                : sourceText(QStringLiteral("结束监控并保存记录；被暂停的进程会恢复运行。"));
        }
        else if (m_apiCapture->targetPreparationPending() && !busy)
        {
            endTip = sourceText(QStringLiteral("正在准备目标，准备完成后才能结束监控。"));
        }
        else
        {
            endTip = idleText;
        }
        m_endCapture->setToolTip(endTip);

        // 断开网络 / 恢复网络：附上原控制器的网络状态。
        m_disconnectTargets->setEnabled(sameSample && state.canDisconnect);
        m_restoreTargetNetwork->setEnabled(sameSample && state.canRestoreNetwork);
        const auto disconnect = sourceText(QStringLiteral("断开网络")); // 动作范围仅当前worker核验成员。
        const auto restore = sourceText(QStringLiteral("恢复网络"));
        m_disconnectTargets->setAccessibleName(disconnect);
        m_restoreTargetNetwork->setAccessibleName(restore);
        const auto networkStatus = state.networkStatus.isEmpty() ? QString() : QLatin1Char('\n') + state.networkStatus; // 原控制器的网络状态。
        m_disconnectTargets->setToolTip((m_disconnectTargets->isEnabled()
            ? sourceText(QStringLiteral("断开网络：阻止目标进程建立新的网络连接。"))
            : mismatch ? mismatchText : !busy ? idleText
            : sourceText(QStringLiteral("没有可以断开网络的目标进程。"))) + networkStatus);
        m_restoreTargetNetwork->setToolTip((m_restoreTargetNetwork->isEnabled()
            ? sourceText(QStringLiteral("恢复网络：撤销本次监控设置的网络阻断。"))
            : mismatch ? mismatchText : !busy ? idleText
            : sourceText(QStringLiteral("网络没有被断开。"))) + networkStatus);
        updateSelectedObjectActions(); // 当前原worker能力变化立即反映到选中对象工具条。
        updateSessionBar(); // 挂起计数与会话行状态同步刷新。
    }
}
