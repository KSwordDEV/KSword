#include "../Framework.h"
#include "OfflineSegmentOverview.h"
#include "DataWriteWatchPage.h"
#include "PassiveApiCapturePane.h"
#include "ProcessGroupPage.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/FlowLayout.h"
#include "../UI/ThemeAccentIcon.h"
#include "../UI/ToolbarMetrics.h"
#include "../theme.h"

#include <QPointer>
#include <QPushButton>
#include <QDir>
#include <QFileInfo>
#include <array>

namespace ks::behavior_analysis
{
    namespace
    {
        using ks::i18n::sourceText;
        struct NativeActionEntry
        {
            DataWatchToolbarAction action; // 固定原生操作，不依赖按钮索引或翻译文本。
            const char* name; // 稳定对象名，供工具条查找当前动作。
            const char* icon; // 项目主题SVG资源。
            QString text; // 使用QStringLiteral登记可翻译的动作名称。
        };
        const std::array kNativeActions{
            NativeActionEntry{DataWatchToolbarAction::Pause, "behavior_analysis_native_pause", ":/Icon/process_pause.svg", QStringLiteral("主动暂停原执行会话")},
            NativeActionEntry{DataWatchToolbarAction::Continue, "behavior_analysis_native_continue", ":/Icon/process_start.svg", QStringLiteral("继续原生停点")},
            NativeActionEntry{DataWatchToolbarAction::OverCall, "behavior_analysis_native_over", ":/Icon/behavior_analysis_step_over.svg", QStringLiteral("逐过程（机器指令步过）")},
            NativeActionEntry{DataWatchToolbarAction::Into, "behavior_analysis_native_into", ":/Icon/behavior_analysis_step_into.svg", QStringLiteral("逐语句（机器指令步入）")},
            NativeActionEntry{DataWatchToolbarAction::Out, "behavior_analysis_native_out", ":/Icon/behavior_analysis_step_out.svg", QStringLiteral("跳出可信调用帧")},
            NativeActionEntry{DataWatchToolbarAction::CancelStep, "behavior_analysis_native_cancel_step", ":/Icon/behavior_analysis_cancel_step.svg", QStringLiteral("取消原生步进")},
            NativeActionEntry{DataWatchToolbarAction::DumpMemory, "behavior_analysis_native_memory_dump", ":/Icon/behavior_analysis_memory_dump.svg", QStringLiteral("转储当前停点内存范围")},
            NativeActionEntry{DataWatchToolbarAction::Close, "behavior_analysis_native_detach", ":/Icon/behavior_analysis_untrack.svg", QStringLiteral("脱离写入／执行监控")}
        };
        struct GroupActionEntry
        {
            ProcessGroupToolbarAction action; // 与原集合页按钮一一对应。
            const char* name; // 稳定对象名。
            const char* icon; // 统一主题资源。
            QString text; // 动作明确说明全集或原集合表选区。
        };
        const std::array kGroupActions{
            GroupActionEntry{ProcessGroupToolbarAction::PauseAll, "behavior_analysis_global_pause", ":/Icon/process_suspend.svg", QStringLiteral("全局暂停（本集合）")},
            GroupActionEntry{ProcessGroupToolbarAction::ContinueAll, "behavior_analysis_global_continue", ":/Icon/behavior_analysis_global_continue.svg", QStringLiteral("全局继续（本集合）")},
            GroupActionEntry{ProcessGroupToolbarAction::PauseSelected, "behavior_analysis_selected_pause", ":/Icon/process_pause.svg", QStringLiteral("暂停集合选中成员")},
            GroupActionEntry{ProcessGroupToolbarAction::ContinueSelected, "behavior_analysis_selected_continue", ":/Icon/process_start.svg", QStringLiteral("继续集合选中成员")},
            GroupActionEntry{ProcessGroupToolbarAction::Recover, "behavior_analysis_group_recover", ":/Icon/process_refresh.svg", QStringLiteral("重试原集合继续票据")},
            GroupActionEntry{ProcessGroupToolbarAction::Close, "behavior_analysis_group_detach", ":/Icon/process_stop.svg", QStringLiteral("清退本集合原生控制")}
        };
    }

    // 输入原页面端口，在现有可浮出工具条加入实际动作，保持原按钮与停点所有权。
    void OfflineSegmentOverview::setNativeWatchToolbar(std::shared_ptr<DataWatchToolbarPort> toolbar)
    {
        if (m_nativeWatch || !toolbar)
        {
            return;
        }
        m_nativeWatch = std::move(toolbar);
        m_nativeWatch->readCaptureExecution = [page = QPointer<OfflineSegmentOverview>(this)](
            std::uint32_t pid, std::uint64_t creation) -> std::optional<CaptureExecutionSnapshot>
        {
            if (!page || !page->m_apiCapture || !page->apiSessionMatchesSelection())
            {
                return std::nullopt;
            }
            return page->m_apiCapture->captureExecution(pid, creation);
        };
        m_nativeWatch->captureOwnsTarget = [page = QPointer<OfflineSegmentOverview>(this)](
            std::uint32_t pid, std::uint64_t creation)
        {
            // 查看历史只撤销动作授权；原采集仍占有该实例，不能转而新建独立调试会话。
            return page && page->m_apiCapture && page->m_apiCapture->captureOwnsTarget(pid, creation);
        };
        m_nativeWatch->returnToCaptureSample = [page = QPointer<OfflineSegmentOverview>(this)](
            std::uint32_t pid, std::uint64_t creation)
        {
            // 导航只复用原采集的发布身份；旧草稿、历史行和最近成功归档不能替代占用者。
            if (!page || !page->m_apiCapture || page->m_reading || !pid || !creation ||
                !page->m_nativeWatch->captureOwnsTarget(pid, creation))
            {
                return false;
            }
            const auto receipt = page->m_apiCapture->captureOwnerReceipt(pid, creation); // 冻结实际占用者的已发布回执。
            const auto sample = receipt ? receipt->sample : nullptr; // retained清退来源不能借当前另一轮或最近归档身份。
            if (!sample || sample->projectId != page->m_projectId ||
                sample->manifestPath != page->m_projectManifest)
            {
                return false; // 不静默切换项目或覆盖项目编辑器的未保存草稿。
            }
            if (!page->followApiSample(*receipt, pid, creation))
            {
                return false; // 停采后也只回到这个占用者，不借最近成功的另一采样冒充已返回。
            }
            if (page->activateOverview)
            {
                page->activateOverview(); // 只切已存在的Tab，不重建断点编辑器。
            }
            return true;
        };
        m_nativeWatch->requestCaptureExecution = [page = QPointer<OfflineSegmentOverview>(this)](
            const CaptureExecutionSnapshot& shown, Ksword::BehaviorAnalysis::ApiTransferControl::ExecutionAction action,
            const QString& modulePath, std::optional<std::uint32_t> rva, const QString& exactExport)
            -> std::optional<Ksword::BehaviorAnalysis::ApiTransferControl::ExecutionRequest>
        {
            if (!page || !page->m_apiCapture || !page->apiSessionMatchesSelection())
            {
                return std::nullopt;
            }
            return page->m_apiCapture->requestCaptureExecution(shown, action, modulePath, rva, exactExport);
        }; // 入口按当前同采样核验，原pane和worker继续核验完整owner及停止票据。
        m_nativeWatch->readCaptureExecutionState = [page = QPointer<OfflineSegmentOverview>(this)](
            const CaptureExecutionSnapshot& shown) -> std::optional<Ksword::BehaviorAnalysis::ApiTransferControl::ExecutionState>
        {
            // 旧结果来源独立保留，切换历史不阻断最后回执读取，也不开放实时动作。
            return page && page->m_apiCapture ? page->m_apiCapture->captureExecutionState(shown) : std::nullopt;
        };
        installPropagationActions(); // 传播图与工具条转交同一个已发布原生owner。
        auto* actions = static_cast<ks::ui::FlowLayout*>(m_actionStrip->layout()); // 复用原动作带的窄窗换行。
        for (const auto& entry : kNativeActions)
        {
            auto* button = new QPushButton(m_actionStrip); // 只创建UI动作，原owner位于写入停点页。
            button->setObjectName(QString::fromLatin1(entry.name));
            KswordTheme::ApplyStandardIconButtonMetrics(button);
            ks::ui::SetThemeButtonIcon(button, QIcon(QString::fromLatin1(entry.icon)));
            actions->addWidget(button);
            m_nativeWatchButtons.push_back(button);
            connect(button, &QPushButton::clicked, this, [this, action = entry.action]
            {
                if (m_nativeWatch && m_nativeWatch->execute)
                {
                    const auto state = m_nativeWatch->state; // 点击冻结原owner采样，历史选择不能借原停点页执行。
                    if (!controlSampleMatchesSelection(state.projectDirectory, m_projectId, state.sampleId))
                    {
                        return;
                    }
                    m_nativeWatch->execute(action); // 原页面在此刻冻结事件令牌并再次核对资格。
                }
            });
        }
        m_nativeWatch->changed = [page = QPointer<OfflineSegmentOverview>(this)]
        {
            if (page)
            {
                page->updateNativeWatchToolbar();
            }
        };
        ks::ui::NormalizeToolbarLayout(actions);
        updateNativeWatchToolbar();
    }

    // 输入原页面已发布值，输出按钮资格与明确作用对象；不枚举线程或访问调试器。
    void OfflineSegmentOverview::updateNativeWatchToolbar()
    {
        if (!m_nativeWatch)
        {
            return;
        }
        const auto& state = m_nativeWatch->state; // 与原页面同一回投代次的控制资格。
        const bool sameSample = controlSampleMatchesSelection(state.projectDirectory, m_projectId, state.sampleId); // 原生项目以原目录核验。
        for (qsizetype index = 0; index < m_nativeWatchButtons.size(); ++index)
        {
            const auto& entry = kNativeActions[static_cast<std::size_t>(index)];
            auto* button = m_nativeWatchButtons.at(index); // 保留原QPushButton与浮窗宿主关系。
            bool enabled = false;
            switch (entry.action)
            {
            case DataWatchToolbarAction::Pause: enabled = state.canPause; break;
            case DataWatchToolbarAction::Continue: enabled = state.canContinue; break;
            case DataWatchToolbarAction::Into:
            case DataWatchToolbarAction::OverCall: enabled = state.canStep; break;
            case DataWatchToolbarAction::Out: enabled = state.canStepOut; break;
            case DataWatchToolbarAction::CancelStep: enabled = state.canCancel; break;
            case DataWatchToolbarAction::DumpMemory: enabled = state.canDump; break;
            case DataWatchToolbarAction::Close: enabled = state.canClose; break;
            }
            enabled = enabled && sameSample; // 禁用提示与点击资格一致，历史选择不会保留旧按钮的可执行外观。
            const auto name = sourceText(entry.text); // 语言切换只更新文本，不更换控制目标。
            auto hint = name + QLatin1Char('\n') + sourceText(QStringLiteral("作用于断点编辑页显示的原采集或独立会话，不随总览选区改变。"));
            if (!state.target.isEmpty())
            {
                hint += QLatin1Char('\n') + state.target;
            }
            if (entry.action == DataWatchToolbarAction::DumpMemory)
            {
                hint += QLatin1Char('\n') + sourceText(QStringLiteral("使用写入停点页的内存起点和字节数，读取后保存到本会话项目采样；缺页保留部分结果。"));
            }
            if (!sameSample && state.active && !state.projectDirectory.isEmpty() && !state.sampleId.isEmpty())
            {
                hint += QLatin1Char('\n') + sourceText(QStringLiteral("当前显示的采样与活动会话不匹配，请返回当前活动采样后操作。"));
            }
            else if (!enabled)
            {
                hint += QLatin1Char('\n') + sourceText(QStringLiteral("请先在断点编辑页选择活动采集成员或建立独立会话，并等待对应的真实控制状态。"));
            }
            button->setAccessibleName(name);
            button->setToolTip(hint);
            button->setEnabled(enabled && bool(m_nativeWatch->execute));
        }
        // 原生停点页创建的采样也进入同一项目目录；通知只刷新目录，不切换历史视窗。
        if (state.active && !state.sampleId.isEmpty() && state.sampleId != m_nativeAnnouncedSample &&
            !state.projectDirectory.isEmpty() && !m_projectManifest.isEmpty() && !m_projectId.isEmpty() &&
            QDir::cleanPath(state.projectDirectory).compare(
                QDir::cleanPath(QFileInfo(m_projectManifest).absolutePath()), Qt::CaseInsensitive) == 0 &&
            liveSampleRegistered)
        {
            m_nativeAnnouncedSample = state.sampleId;
            liveSampleRegistered(m_projectManifest, m_projectId);
        }
        updateSelectedObjectActions(); // 独立停点owner变化也撤销过时的图工具条资格。
    }

    // 连接现有集合会话。操作使用原页面当前精确令牌，历史归档行不具有控制权。
    void OfflineSegmentOverview::setProcessGroupToolbar(std::shared_ptr<ProcessGroupToolbarPort> toolbar)
    {
        if (m_processGroupToolbar || !toolbar)
        {
            return;
        }
        m_processGroupToolbar = std::move(toolbar);
        auto* actions = static_cast<ks::ui::FlowLayout*>(m_actionStrip->layout()); // 与浮出状态共用同一动作带。
        for (const auto& entry : kGroupActions)
        {
            auto* button = new QPushButton(m_actionStrip); // 按钮不持有原生设备或进程句柄。
            button->setObjectName(QString::fromLatin1(entry.name));
            KswordTheme::ApplyStandardIconButtonMetrics(button);
            ks::ui::SetThemeButtonIcon(button, QIcon(QString::fromLatin1(entry.icon)));
            actions->addWidget(button);
            m_processGroupButtons.push_back(button);
            connect(button, &QPushButton::clicked, this, [this, action = entry.action]
            {
                if (m_processGroupToolbar && m_processGroupToolbar->execute)
                {
                    const auto state = m_processGroupToolbar->state; // 点击冻结集合owner真实归属，不由m_projectId猜测来源。
                    if (!controlSampleMatchesSelection(state.projectDirectory, state.projectId, state.sampleId))
                    {
                        return;
                    }
                    m_processGroupToolbar->execute(action);
                }
            });
        }
        m_processGroupToolbar->changed = [page = QPointer<OfflineSegmentOverview>(this)]
        {
            if (page)
            {
                page->updateProcessGroupToolbar();
            }
        };
        ks::ui::NormalizeToolbarLayout(actions);
        updateProcessGroupToolbar();
    }

    // 按原集合页的已有资格更新各动作，并明确当前全集或选中范围。
    void OfflineSegmentOverview::updateProcessGroupToolbar()
    {
        if (!m_processGroupToolbar)
        {
            return;
        }
        const auto& state = m_processGroupToolbar->state; // 本次集合回投的冻结成员摘要。
        const bool sameSample = controlSampleMatchesSelection(state.projectDirectory, state.projectId, state.sampleId); // 与实际点击共用资格。
        for (qsizetype index = 0; index < m_processGroupButtons.size(); ++index)
        {
            const auto slot = static_cast<std::size_t>(index); // UI目录与固定动作数组保持同序。
            const auto& entry = kGroupActions[slot];
            auto* button = m_processGroupButtons.at(index);
            const auto name = sourceText(entry.text);
            auto hint = name + QLatin1Char('\n') + sourceText(QStringLiteral("作用于进程集合页已核验的实例；选中范围来自该页成员表。"));
            const bool selected = entry.action == ProcessGroupToolbarAction::PauseSelected ||
                entry.action == ProcessGroupToolbarAction::ContinueSelected;
            hint += QLatin1Char('\n') + (selected ? state.selected : state.target);
            if (!sameSample && !state.projectId.isEmpty() && !state.sampleId.isEmpty())
            {
                hint += QLatin1Char('\n') + sourceText(QStringLiteral("当前显示的采样与活动会话不匹配，请返回当前活动采样后操作。"));
            }
            else if (!state.enabled[slot])
            {
                hint += QLatin1Char('\n') + sourceText(QStringLiteral("请先配置并核验进程集合；继续操作需持有对应成员的完整停止令牌。"));
            }
            button->setAccessibleName(name);
            button->setToolTip(hint);
            button->setEnabled(sameSample && state.enabled[slot] && bool(m_processGroupToolbar->execute));
        }
    }
}
