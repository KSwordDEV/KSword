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
            QString text; // ≤8 字的动作名称（可翻译源文）。
            bool showText; // 图标与其它动作相近时保留文字，避免混淆。
        };
        // 断点命中后的调试动作：继续运行、单步、转储与停止控制；名称用调试器常见说法。
        const std::array kNativeActions{
            NativeActionEntry{DataWatchToolbarAction::Pause, "behavior_analysis_native_pause", ":/Icon/process_pause.svg", QStringLiteral("暂停运行"), false},
            NativeActionEntry{DataWatchToolbarAction::Continue, "behavior_analysis_native_continue", ":/Icon/process_start.svg", QStringLiteral("继续运行"), true},
            NativeActionEntry{DataWatchToolbarAction::OverCall, "behavior_analysis_native_over", ":/Icon/behavior_analysis_step_over.svg", QStringLiteral("单步跳过"), false},
            NativeActionEntry{DataWatchToolbarAction::Into, "behavior_analysis_native_into", ":/Icon/behavior_analysis_step_into.svg", QStringLiteral("单步进入"), false},
            NativeActionEntry{DataWatchToolbarAction::Out, "behavior_analysis_native_out", ":/Icon/behavior_analysis_step_out.svg", QStringLiteral("单步跳出"), false},
            NativeActionEntry{DataWatchToolbarAction::CancelStep, "behavior_analysis_native_cancel_step", ":/Icon/behavior_analysis_cancel_step.svg", QStringLiteral("取消单步"), false},
            NativeActionEntry{DataWatchToolbarAction::DumpMemory, "behavior_analysis_native_memory_dump", ":/Icon/behavior_analysis_memory_dump.svg", QStringLiteral("转储内存"), true},
            NativeActionEntry{DataWatchToolbarAction::Close, "behavior_analysis_native_detach", ":/Icon/process_stop.svg", QStringLiteral("停止控制"), true}
        };
        struct GroupActionEntry
        {
            ProcessGroupToolbarAction action; // 与原集合页按钮一一对应。
            const char* name; // 稳定对象名。
            const char* icon; // 统一主题资源。
            QString text; // 动作名称，写明作用范围（集合全部或所选成员）。
        };
        // 进程集合的动作图标与会话动作相近，全部保留文字。
        const std::array kGroupActions{
            GroupActionEntry{ProcessGroupToolbarAction::PauseAll, "behavior_analysis_global_pause", ":/Icon/process_suspend.svg", QStringLiteral("暂停集合")},
            GroupActionEntry{ProcessGroupToolbarAction::ContinueAll, "behavior_analysis_global_continue", ":/Icon/behavior_analysis_global_continue.svg", QStringLiteral("继续集合")},
            GroupActionEntry{ProcessGroupToolbarAction::PauseSelected, "behavior_analysis_selected_pause", ":/Icon/process_pause.svg", QStringLiteral("暂停所选成员")},
            GroupActionEntry{ProcessGroupToolbarAction::ContinueSelected, "behavior_analysis_selected_continue", ":/Icon/process_start.svg", QStringLiteral("继续所选成员")},
            GroupActionEntry{ProcessGroupToolbarAction::Recover, "behavior_analysis_group_recover", ":/Icon/process_refresh.svg", QStringLiteral("重试继续")},
            GroupActionEntry{ProcessGroupToolbarAction::Close, "behavior_analysis_group_detach", ":/Icon/process_stop.svg", QStringLiteral("停止集合控制")}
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
            if (entry.showText)
            {
                button->setText(sourceText(entry.text)); // 易混动作保留文字。
                button->setIconSize(KswordTheme::StandardIconSize());
            }
            else
            {
                KswordTheme::ApplyStandardIconButtonMetrics(button);
            }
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
                page->applyScreen(); // 断点调试开始或结束会改变非运行屏是否保留“调试工具条”入口。
            }
        };
        ks::ui::NormalizeToolbarLayout(actions);
        updateNativeWatchToolbar();
    }

    // 输入原页面已发布值，输出按钮资格与明确作用对象；不枚举线程或访问调试器。
    // 可用时悬停写“做什么 + 后果”，不可用时写原因和下一步。
    void OfflineSegmentOverview::updateNativeWatchToolbar()
    {
        if (!m_nativeWatch)
        {
            return;
        }
        const auto& state = m_nativeWatch->state; // 与原页面同一回投代次的控制资格。
        const bool sameSample = controlSampleMatchesSelection(state.projectDirectory, m_projectId, state.sampleId); // 原生项目以原目录核验。
        const bool mismatch = !sameSample && state.active && !state.projectDirectory.isEmpty() && !state.sampleId.isEmpty(); // 正在看别的采样。
        for (qsizetype index = 0; index < m_nativeWatchButtons.size(); ++index)
        {
            const auto& entry = kNativeActions[static_cast<std::size_t>(index)];
            auto* button = m_nativeWatchButtons.at(index); // 保留原QPushButton与浮窗宿主关系。
            bool enabled = false; // 原页面发布的动作资格。
            QString description; // 可用时的“做什么 + 后果”。
            QString blocked; // 会话已开始但该动作暂不可用的原因。
            switch (entry.action)
            {
            case DataWatchToolbarAction::Pause:
                enabled = state.canPause;
                description = sourceText(QStringLiteral("暂停运行：让正在调试的目标停在当前位置。"));
                blocked = sourceText(QStringLiteral("目标已经停下。"));
                break;
            case DataWatchToolbarAction::Continue:
                enabled = state.canContinue;
                description = sourceText(QStringLiteral("继续运行：从断点继续执行，直到下一次命中。"));
                blocked = sourceText(QStringLiteral("目标没有停在断点上。"));
                break;
            case DataWatchToolbarAction::OverCall:
                enabled = state.canStep;
                description = sourceText(QStringLiteral("单步跳过：执行一条指令，遇到函数调用时整段执行完。"));
                blocked = sourceText(QStringLiteral("目标没有停在断点上。"));
                break;
            case DataWatchToolbarAction::Into:
                enabled = state.canStep;
                description = sourceText(QStringLiteral("单步进入：执行一条指令，遇到函数调用时进入。"));
                blocked = sourceText(QStringLiteral("目标没有停在断点上。"));
                break;
            case DataWatchToolbarAction::Out:
                enabled = state.canStepOut;
                description = sourceText(QStringLiteral("单步跳出：运行到当前函数返回。"));
                blocked = sourceText(QStringLiteral("当前位置无法单步跳出。"));
                break;
            case DataWatchToolbarAction::CancelStep:
                enabled = state.canCancel;
                description = sourceText(QStringLiteral("取消单步：放弃正在进行的单步。"));
                blocked = sourceText(QStringLiteral("没有正在进行的单步。"));
                break;
            case DataWatchToolbarAction::DumpMemory:
                enabled = state.canDump;
                description = sourceText(QStringLiteral("转储内存：按断点页填写的地址和大小读取内存并保存到采样；读不到的页会跳过。"));
                // 断点页已按当前会话算出不可用的具体原因（已翻译）时优先显示它；没有时用通用前提。
                blocked = state.dumpBlockedReason.isEmpty()
                    ? sourceText(QStringLiteral("先在断点页填写要转储的内存地址和大小，并等目标停在断点上。"))
                    : state.dumpBlockedReason;
                break;
            case DataWatchToolbarAction::Close:
                enabled = state.canClose;
                description = sourceText(QStringLiteral("停止控制：结束对目标的断点控制，目标继续运行。"));
                blocked = sourceText(QStringLiteral("没有需要结束的调试控制。"));
                break;
            }
            enabled = enabled && sameSample; // 禁用提示与点击资格一致，历史选择不会保留旧按钮的可执行外观。
            const auto name = sourceText(entry.text); // 语言切换只更新文本，不更换控制目标。
            if (entry.showText)
            {
                button->setText(name);
            }
            QString hint = enabled ? description : name; // 可用写动作说明，不可用先写动作名。
            if (state.pid)
            {
                hint += QLatin1Char('\n') + sourceText(QStringLiteral("目标：PID %1（断点页当前会话）")).arg(state.pid);
            }
            if (mismatch)
            {
                hint += QLatin1Char('\n') + sourceText(QStringLiteral("正在查看的不是当前监控的采样；点“恢复实时”回到当前监控后再操作。"));
            }
            else if (!enabled)
            {
                hint += QLatin1Char('\n') + (state.active ? blocked
                    : sourceText(QStringLiteral("先在断点页启动调试会话，命中断点后可用。")));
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
            auto* button = new QPushButton(sourceText(entry.text), m_actionStrip); // 图标与会话动作相近，保留文字。
            button->setObjectName(QString::fromLatin1(entry.name));
            button->setIconSize(KswordTheme::StandardIconSize());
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
                page->applyScreen(); // 进程集合可用与否会改变非运行屏是否保留“调试工具条”入口。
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
            button->setText(name); // 语言切换时同步按钮文字。
            auto hint = name + QLatin1Char('\n') + sourceText(QStringLiteral("作用于“进程集合”页的成员；“所选成员”指该页表格里选中的行。"));
            const bool selected = entry.action == ProcessGroupToolbarAction::PauseSelected ||
                entry.action == ProcessGroupToolbarAction::ContinueSelected;
            hint += QLatin1Char('\n') + (selected ? state.selected : state.target);
            if (!sameSample && !state.projectId.isEmpty() && !state.sampleId.isEmpty())
            {
                hint += QLatin1Char('\n') + sourceText(QStringLiteral("正在查看的不是当前监控的采样；点“恢复实时”回到当前监控后再操作。"));
            }
            else if (!state.enabled[slot])
            {
                hint += QLatin1Char('\n') + sourceText(QStringLiteral("先在“进程集合”页建好集合并确认成员；“继续”只对被这个集合暂停的成员可用。"));
            }
            button->setAccessibleName(name);
            button->setToolTip(hint);
            button->setEnabled(sameSample && state.enabled[slot] && bool(m_processGroupToolbar->execute));
        }
    }
}
