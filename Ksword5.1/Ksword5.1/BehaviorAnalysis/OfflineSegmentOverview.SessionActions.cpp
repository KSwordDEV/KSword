#include "../Framework.h"
#include "OfflineSegmentOverview.h"
#include "PassiveApiCapturePane.h"
#include "BehaviorAnalysisStartPanel.h"
#include "../Internationalization/LanguageManager.h"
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
        if (m_apiCaptureToggle->isChecked())
        {
            return true; // 显式实时入口不把项目目录中保留的旧行误作正在查看的历史结果。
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

    // 由总览创建API参数宿主后调用；三个按钮随同一动作带浮出，不移动业务控制器。
    void OfflineSegmentOverview::createApiSessionActions(ks::ui::FlowLayout* actions)
    {
        auto* parent = actions->parentWidget(); // 原浮动工具条按钮的唯一宿主。
        m_pauseCapture = new QPushButton(parent);
        m_continueCapture = new QPushButton(parent);
        m_endCapture = new QPushButton(parent);
        m_disconnectTargets = new QPushButton(parent);
        m_restoreTargetNetwork = new QPushButton(parent);
        m_addTarget = new QPushButton(parent); // 新建和运行中添加共用五种起点面板。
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
        ks::ui::SetThemeButtonIcon(m_disconnectTargets, QIcon(QStringLiteral(":/Icon/behavior_analysis_network_off.svg")));
        ks::ui::SetThemeButtonIcon(m_restoreTargetNetwork, QIcon(QStringLiteral(":/Icon/behavior_analysis_network_on.svg")));
        // 首项提供全局挂起；添加对象紧随暂停和继续按钮，仍可直接使用。
        for (auto* button : {m_pauseCapture, m_continueCapture, m_addTarget, m_disconnectTargets, m_restoreTargetNetwork, m_endCapture}) // 保持共享自然尺寸和浮窗布局。
        {
            KswordTheme::ApplyStandardIconButtonMetrics(button);
            actions->addWidget(button);
        }
        connect(m_pauseCapture, &QPushButton::clicked, this, [this]()
        {
            if (apiSessionMatchesSelection())
            {
                m_apiCapture->requestTransferPause(true);
            }
        });
        connect(m_addTarget, &QPushButton::clicked, this, &OfflineSegmentOverview::showAddTarget);
        connect(m_continueCapture, &QPushButton::clicked, this, [this]()
        {
            if (apiSessionMatchesSelection())
            {
                m_apiCapture->requestTransferPause(false);
            }
        });
        connect(m_endCapture, &QPushButton::clicked, this, [this]()
        {
            m_apiCapture->stopCapture(); // 停止原worker请求及清退，登记sample前也可取消；不读取历史所选对象。
        });
        connect(m_disconnectTargets, &QPushButton::clicked, this, [this]()
        {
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
    void OfflineSegmentOverview::updateApiSessionActions()
    {
        if (!m_pauseCapture || !m_apiCapture)
        {
            return;
        }
        const auto state = m_apiCapture->toolbarState(); // 来自同一请求的真实UI资格。
        const bool sameSample = apiSessionMatchesSelection(); // 按钮和点击使用同一冻结归属判断。
        const auto add = sourceText(QStringLiteral("添加监控对象")); // 原工具条同款按钮，不新增图标资源。
        m_addTarget->setAccessibleName(add);
        m_addTarget->setToolTip(add);
        const auto submitReason = m_apiCapture->targetSubmissionDisabledReason(); // 按钮和实际提交共享原状态及项目核验。
        const bool canSubmit = submitReason.isEmpty();
        m_addTarget->setEnabled(canSubmit);
        m_addTarget->setToolTip(canSubmit ? add : add + u'\n' + submitReason);
        m_startPanel->setSubmissionEnabled(canSubmit, submitReason);
        m_startPanel->setAddingTarget(m_apiCapture->busy()); // 运行中同一开始页明确改为追加，避免误解成第二次采样。
        m_startPanel->setStatusText(m_apiCapture->summary()); // 回执来自原owner，不把下一轮参数当实际状态。
        m_pauseCapture->setEnabled(sameSample && state.canPause);
        m_continueCapture->setEnabled(sameSample && state.canContinue);
        m_endCapture->setEnabled(state.canStop); // 原请求启动取消与清退独立于当前显示的历史sample。
        m_disconnectTargets->setEnabled(sameSample && state.canDisconnect);
        m_restoreTargetNetwork->setEnabled(sameSample && state.canRestoreNetwork);
        const auto pause = sourceText(QStringLiteral("暂停全部成员")); // 对当前采样的全部已接管成员操作。
        const auto resume = sourceText(QStringLiteral("继续全部成员"));
        const auto finish = sourceText(QStringLiteral("结束当前采样"));
        m_pauseCapture->setAccessibleName(pause);
        m_continueCapture->setAccessibleName(resume);
        m_endCapture->setAccessibleName(finish);
        m_pauseCapture->setToolTip(sourceText(QStringLiteral("挂起当前采样的全部分析目标；实际挂起状态见会话回执。")));
        m_continueCapture->setToolTip(sourceText(QStringLiteral("恢复当前采样由全局暂停持有的目标，并继续追踪。")));
        m_endCapture->setToolTip(sourceText(QStringLiteral("结束当前采样，恢复自有停止状态并完成归档；不作用于历史选择。")));
        const auto disconnect = sourceText(QStringLiteral("断开分析目标网络")); // 动作范围仅当前worker核验成员。
        const auto restore = sourceText(QStringLiteral("恢复分析目标网络"));
        m_disconnectTargets->setAccessibleName(disconnect);
        m_restoreTargetNetwork->setAccessibleName(restore);
        m_disconnectTargets->setToolTip(disconnect + QLatin1Char('\n') + state.networkStatus);
        m_restoreTargetNetwork->setToolTip(restore + QLatin1Char('\n') + state.networkStatus);
        if (!sameSample && m_apiCapture->currentReceipt().sample)
        {
            const auto reason = sourceText(QStringLiteral("当前显示的采样与活动会话不匹配，请返回当前活动采样后操作。")); // 只解释依赖sample的控制动作。
            for (auto* button : {m_pauseCapture, m_continueCapture, m_disconnectTargets, m_restoreTargetNetwork})
            {
                button->setToolTip(button->toolTip() + QLatin1Char('\n') + reason);
            }
        }
        updateSelectedObjectActions(); // 当前原worker能力变化立即反映到选中对象工具条。
    }
}
