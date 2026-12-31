#include "../Framework.h"
#include "OfflineSegmentOverview.h"
#include "BehaviorAnalysisPropagationGraph.h"
#include "BehaviorAnalysisPropagationText.h"
#include "AnalysisMemoryRangeDialog.h"
#include "DataWriteWatchPage.h"
#include "OfflineSegmentObjects.h"
#include "PassiveApiCapturePane.h"
#include "../MainWindow.h"
#include "../Framework/DestructiveActionConfirmation.h"
#include "../ProcessDock/ThreadDetailWindow.h"
#include "../ProcessDock/ThreadStackWindow.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/TableInteractionSupport.h"
#include "../UI/ThemedMessageBox.h"
#include "../UI/FlowLayout.h"
#include "../UI/MainWindowNavigation.h"
#include "../UI/ThemeAccentIcon.h"
#include "../UI/UiCommitCoordinator.h"
#include "../theme.h"

#include <QDir>
#include <QFileInfo>
#include <QPushButton>
#include <QTableView>
#include <algorithm>

namespace ks::behavior_analysis
{
    using ks::i18n::sourceText;

    namespace
    {
        // 输入节点独立历史，输出同实例原已纳入范围；无范围则交回原停点页明确参数。
        std::optional<Ksword::Evidence::NativeExecutionSiteDraft> ObservedMemoryRange(
            const PropagationObjectContext& context)
        {
            if (!context.history || !context.snapshot)
            {
                return std::nullopt;
            }
            auto range = Ksword::Evidence::PrepareNativeExecutionSiteDraft(context.history->sourceDocument, true); // 原解析器已检查范围。
            if (!range || range->pid != context.node.pid || range->creationFileTime != context.node.processCreation ||
                QString::fromStdString(range->projectId) != context.snapshot->projectId ||
                QString::fromStdString(range->sampleId) != context.snapshot->sampleId)
            {
                return std::nullopt;
            }
            return range;
        }

        // 输入当前总览，返回原主窗口；只沿真实父链查找，不枚举窗口或初始化第二宿主。
        MainWindow* MainOwner(QWidget* page)
        {
            for (auto* parent = page->parentWidget(); parent; parent = parent->parentWidget())
            {
                if (auto* main = qobject_cast<MainWindow*>(parent))
                {
                    return main;
                }
            }
            return nullptr;
        }

        struct SelectedActionEntry
        {
            PropagationObjectAction action; // 直接调用图的固定动作，不维护第二份成员控制。
            const char* objectName; // UI稳定身份。
            const char* icon; // 原资源库动作图标。
            QString text; // 按钮名称（≤8 字的动词短语）。
            bool showText; // 图标与其它动作相近时保留文字，避免混淆。
        };
        const std::array kSelectedActions{
            SelectedActionEntry{PropagationObjectAction::Suspend, "behavior_analysis_object_pause", ":/Icon/process_suspend.svg", QStringLiteral("挂起选中"), false},
            SelectedActionEntry{PropagationObjectAction::Resume, "behavior_analysis_object_resume", ":/Icon/process_resume.svg", QStringLiteral("恢复选中"), false},
            SelectedActionEntry{PropagationObjectAction::DumpR0, "behavior_analysis_object_dump_r0", ":/Icon/behavior_analysis_memory_dump.svg", QStringLiteral("驱动导出内存…"), true},
            SelectedActionEntry{PropagationObjectAction::DumpR3, "behavior_analysis_object_dump_r3", ":/Icon/behavior_analysis_memory_dump.svg", QStringLiteral("导出内存…"), true},
            SelectedActionEntry{PropagationObjectAction::StopTracking, "behavior_analysis_object_untrack", ":/Icon/behavior_analysis_untrack.svg", QStringLiteral("取消追踪"), false},
            SelectedActionEntry{PropagationObjectAction::ResumeTracking, "behavior_analysis_object_track", ":/Icon/behavior_analysis_track.svg", QStringLiteral("继续追踪"), false}
        };

        // 输入原worker成员与用户选择的强线程，输出完整目标；缺字段不猜测或现场补齐。
        std::optional<Ksword::BehaviorAnalysis::ApiTransferControl::ThreadTarget> SelectedThreadTarget(
            const ApiCaptureMemberState& active, const PropagationNode& node)
        {
            const auto& member = active.member; // owner字段全部来自原活动成员，线程身份全部来自明确所选节点。
            if (!node.tid || node.tid > UINT32_MAX || !node.threadCreation ||
                node.pid != member.pid || node.processCreation != member.creationFileTime ||
                member.sampleId.empty() || member.sessionId.empty() || member.epoch.empty() || member.backendInstanceId.empty())
            {
                return std::nullopt;
            }
            return Ksword::BehaviorAnalysis::ApiTransferControl::ThreadTarget{member.sampleId, member.sessionId,
                member.epoch, member.backendInstanceId, member.pid, member.creationFileTime,
                static_cast<std::uint32_t>(node.tid), node.threadCreation};
        }

        // 线程追踪状态：结论在前，阶段与错误码放在末尾括号里。
        // 入参 state：原worker发布的线程状态（可空）；返回菜单与工具条共用的说明。
        QString ThreadTrackingStatus(const std::optional<Ksword::BehaviorAnalysis::ApiTransferControl::ThreadState>& state)
        {
            using Control = Ksword::BehaviorAnalysis::ApiTransferControl;
            if (state && state->trackingControlSupported)
            {
                QString text = sourceText(state->tracking ? QStringLiteral("此线程正在追踪。") : state->trackingExcluded ?
                    QStringLiteral("此线程已取消追踪。") : QStringLiteral("线程追踪还没准备好，稍后再试。")); // 未就绪与实际排除分开显示。
                if (state->requestRevision != state->appliedRevision && !state->error && !state->trackingError)
                {
                    text += QLatin1Char('\n') + sourceText(QStringLiteral("操作已提交，正在生效。"));
                }
                if (state->sourceScopeIncomplete)
                {
                    // 范围边界写成正面的适用范围说明。
                    text += QLatin1Char('\n') + sourceText(QStringLiteral("取消追踪只停止记录这个线程的 API 调用；整个进程的内存保护和没有线程号的记录仍会保留。"));
                }
                if (state->trackingError)
                {
                    text += QLatin1Char('\n') + sourceText(QStringLiteral("（阶段 %1，错误 %2）"))
                        .arg(QString::fromStdString(state->trackingStage)).arg(state->trackingError);
                }
                return text; // 能力呈现与真实can字段分开，不依据字符串授权菜单。
            }
            QString text = sourceText(QStringLiteral("这个监控方式不支持按线程取消追踪；可以对整个进程取消追踪。"));
            // 恢复只导航到已有操作，不把重新选择解释为已恢复线程追踪能力。
            const auto recovery = state ? state->recovery : Control::ThreadRecovery::ReselectCurrentOwner;
            if (recovery == Control::ThreadRecovery::AwaitCleanup)
            {
                text += QLatin1Char('\n') + sourceText(QStringLiteral("线程暂停正在收尾，完成后再试。"));
            }
            else if (recovery == Control::ThreadRecovery::ResumeOwnedSuspend)
            {
                text += QLatin1Char('\n') + sourceText(QStringLiteral("此线程已被这次监控暂停；点“恢复选中”恢复运行。"));
            }
            else if (recovery == Control::ThreadRecovery::ReselectCurrentOwner)
            {
                text += QLatin1Char('\n') + sourceText(QStringLiteral("监控状态已变化，请重新选中这个线程。"));
            }
            text += QStringLiteral("\n(%1, ERROR_NOT_SUPPORTED %2)")
                .arg(QString::fromStdString(state ? state->trackingStage : Control::kThreadTrackingStage))
                .arg(state ? state->trackingError : Control::kThreadTrackingError);
            return text;
        }

        // 线程控制状态：结论在前，阶段与错误码放在末尾括号里；资格仍直接取can字段。
        QString ThreadControlStatus(const std::optional<Ksword::BehaviorAnalysis::ApiTransferControl::ThreadState>& state)
        {
            if (!state)
            {
                return sourceText(QStringLiteral("正在确认所选线程，稍后再试。")) + QLatin1Char('\n') + ThreadTrackingStatus(state);
            }
            QString text = state->exited ? sourceText(QStringLiteral("线程已退出，只能查看记录。")) :
                state->cleanupPending ? sourceText(QStringLiteral("线程暂停正在收尾，完成后再试。")) :
                !state->active ? sourceText(QStringLiteral("这个线程已不在当前监控中，只能查看记录。")) :
                state->error ? sourceText(QStringLiteral("上次线程操作没有完成，可以重试。")) :
                state->requestRevision != state->appliedRevision ? sourceText(QStringLiteral("操作已提交，正在生效。")) :
                state->suspendOwned ? sourceText(QStringLiteral("此线程已被这次监控暂停；点“恢复选中”恢复运行。")) :
                sourceText(QStringLiteral("此线程没有被这次监控暂停。")); // 不把恢复一次挂起说成线程一定运行。
            if (state->error || state->firstError)
            {
                text += QLatin1Char('\n') + sourceText(QStringLiteral("（阶段 %1，错误 %2，首次错误 %3）"))
                    .arg(QString::fromStdString(state->stage)).arg(state->error).arg(state->firstError);
            }
            text += QLatin1Char('\n') + ThreadTrackingStatus(state); // 工作台所选线程的暂停提示也保留真实追踪能力边界。
            return text;
        }

        // 返回节点的单行显示名：与关系图节点同一写法（“PID · TID · 进程名”），换行改成“ · ”。
        QString NodeLabel(const PropagationNode& node)
        {
            return PropagationNodeLabel(node).replace(QLatin1Char('\n'), QStringLiteral(" · "));
        }
    }

    // 输入菜单冻结节点；只比较原停止组已发布的身份、采样和目录，不读取现场进程。
    PropagationObjectCapabilities OfflineSegmentOverview::propagationCapabilities(
        const PropagationObjectContext& context) const
    {
        PropagationObjectCapabilities result; // 默认无授权，缺少原会话时保留图的已采详情。
        for (auto& capability : result.actions) // 图菜单和浮动工具条共用同一禁用原因。
        {
            capability.reason = sourceText(QStringLiteral("此进程不在当前监控中，只能查看记录。"));
        }
        // 查看详情是只读跳转：历史采样同样可用，不受监控会话授权限制；进程已退出由详情页自己说明。
        {
            auto& details = result.actions[static_cast<std::size_t>(PropagationObjectAction::Details)];
            details.available = context.node.pid && context.node.pid <= UINT32_MAX &&
                (!context.node.tid || context.node.tid <= UINT32_MAX);
            details.reason = details.available ? QString() : sourceText(QStringLiteral("这个对象没有记录进程 PID，无法打开详情。"));
        }
        if (context.node.tid)
        {
            // 历史、缺owner或资格变化时同样保留能力缺口，不显示成可通过等待获得的权限。
            const auto trackingReason = ThreadTrackingStatus(std::nullopt); // 不查询现场或重新提交控制意图。
            result.actions[static_cast<std::size_t>(PropagationObjectAction::StopTracking)].reason = trackingReason;
            result.actions[static_cast<std::size_t>(PropagationObjectAction::ResumeTracking)].reason = trackingReason;
        }
        if (!context.snapshot ||
            context.snapshot != m_snapshot || !m_lastSampleRequest)
        {
            return result;
        }
        const auto& source = *m_lastSampleRequest; // 本次读档冻结的项目，不能用后续项目草稿代替。
        if (source.projectId != context.snapshot->projectId || source.sample.id != context.snapshot->sampleId ||
            source.sample.descriptionHash != context.snapshot->sampleDescriptionHash ||
            QFileInfo(context.snapshot->path).absoluteFilePath().compare(
                QFileInfo(SampleRawSegmentPath(source)).absoluteFilePath(), Qt::CaseInsensitive) != 0 ||
            !controlSampleMatchesSelection(QFileInfo(source.manifestPath).absolutePath(), source.projectId, source.sample.id))
        {
            return result;
        }
        const auto directory = QDir::cleanPath(QFileInfo(source.manifestPath).absolutePath()); // 同采样清单所在目录。
        const auto& node = context.node; // 菜单打开时的已采强实例。
        const auto instance = PropagationStrongInstanceKey(node.pid, node.processCreation,
            node.tid, node.threadCreation); // 工具条与图菜单都必须核对完整实例键。
        if (instance.isEmpty() || instance != node.key)
        {
            return result;
        }
        const bool thread = node.tid != 0; // 线程实时动作必须另有完整Held线程资格。
        const auto enable = [&result](PropagationObjectAction action, bool available)
        {
            auto& capability = result.actions[static_cast<std::size_t>(action)]; // 对应动作的独立资格及说明。
            capability.available = available;
            if (available)
            {
                capability.reason.clear();
            }
        };
        if (m_apiCapture && node.pid <= UINT32_MAX)
        {
            const auto active = m_apiCapture->transferMember(static_cast<quint32>(node.pid), node.processCreation); // 原worker成员，不用历史接管JSON。
            if (active && !active->member.sessionId.empty() && !active->member.epoch.empty() &&
                !active->member.backendInstanceId.empty() && source.projectId == context.snapshot->projectId && active->projectId == source.projectId &&
                QString::fromStdString(active->member.sampleId) == context.snapshot->sampleId &&
                directory.compare(QDir::cleanPath(QFileInfo(active->manifest).absolutePath()), Qt::CaseInsensitive) == 0 &&
                node.key == PropagationStrongInstanceKey(active->member.pid, active->member.creationFileTime,
                    node.tid, node.threadCreation))
            {
                const auto& member = active->member; // 同轮唯一owner发布的当前实际能力。
                const bool heldThread = !thread || std::any_of(member.heldThreads.begin(), member.heldThreads.end(),
                    [&](const auto& held) { return held.tid == node.tid && held.creationFileTime == node.threadCreation; });
                const auto target = thread ? SelectedThreadTarget(*active, node) : std::nullopt; // 查询资格与完整Held线程目录分别管理。
                if (heldThread || target)
                {
                    result.ownerSession = QStringLiteral("api/") + QString::fromStdString(member.sessionId) + QLatin1Char('/')
                        + QString::fromStdString(member.epoch) + QLatin1Char('/') + QString::fromStdString(member.backendInstanceId);
                    result.projectId = active->projectId;
                    result.sampleId = QString::fromStdString(member.sampleId);
                    result.nodeKey = node.key;
                    // “查看详情”在函数开头已按 PID 开放，这里不再收窄。
                    const auto threadState = target ? m_apiCapture->transferThread(*target) : std::nullopt; // 纯内存typed事实，不在刷新时提交Query。
                    enable(PropagationObjectAction::Suspend, thread ? threadState && threadState->canPause : member.canPause);
                    enable(PropagationObjectAction::Resume, thread ? threadState && threadState->canResume : member.canResume);
                    enable(PropagationObjectAction::StopTracking, thread ? threadState && threadState->canStopTracking : member.canStopTracking);
                    enable(PropagationObjectAction::ResumeTracking, thread ? threadState && threadState->canResumeTracking : member.canResumeTracking);
                    if (thread)
                    {
                        const auto status = ThreadControlStatus(threadState); // 菜单现有“查看操作状态”直接消费这些理由。
                        result.actions[static_cast<std::size_t>(PropagationObjectAction::Suspend)].reason = status;
                        result.actions[static_cast<std::size_t>(PropagationObjectAction::Resume)].reason = status;
                        const auto trackingReason = ThreadTrackingStatus(threadState); // 图菜单、事件工作台工具条及状态菜单共用typed原因。
                        result.actions[static_cast<std::size_t>(PropagationObjectAction::StopTracking)].reason = trackingReason;
                        result.actions[static_cast<std::size_t>(PropagationObjectAction::ResumeTracking)].reason = trackingReason;
                    }
                    const bool memory = heldThread && member.tracking && MainOwner(const_cast<OfflineSegmentOverview*>(this)); // 保持原内存读取边界。
                    enable(PropagationObjectAction::DumpR0, memory);
                    enable(PropagationObjectAction::DumpR3, memory);
                    return result;
                }
            }
        }
        if (!m_nativeWatch || !m_nativeWatch->execute)
        {
            return result;
        }
        const auto& state = m_nativeWatch->state; // 原页面回投的同一代状态，不从目标文字解析身份。
        if (!state.active || state.sessionId.isEmpty() || state.epoch.isEmpty() || state.backendInstanceId.isEmpty() ||
            state.sampleId.isEmpty() || state.projectDirectory.isEmpty() ||
            source.projectId != context.snapshot->projectId || state.sampleId != context.snapshot->sampleId ||
            directory.compare(QDir::cleanPath(state.projectDirectory), Qt::CaseInsensitive) != 0)
        {
            return result;
        }

        // 线程动作只接受原owner当前Held的完整线程，不能把任意同进程线程当作停止对象。
        const auto key = PropagationStrongInstanceKey(state.pid, state.creationTime,
            thread ? state.heldTid : 0, thread ? state.heldThreadCreationTime : 0); // 缺字段返回空。
        if (key.isEmpty() || key != node.key)
        {
            return result;
        }
        result.ownerSession = state.sessionId + QLatin1Char('/') + state.epoch
            + QLatin1Char('/') + state.backendInstanceId;
        result.projectId = context.snapshot->projectId;
        result.sampleId = state.sampleId;
        result.nodeKey = key;
        // “查看详情”在函数开头已按 PID 开放，这里不再收窄。
        enable(PropagationObjectAction::Suspend, !thread && state.canPause); // 主动暂停原进程会话。
        enable(PropagationObjectAction::Resume, state.canContinue); // Held线程只放行原责任事件。
        const bool observedRange = ObservedMemoryRange(context).has_value(); // 只有已采精确范围才能直接导出该节点。
        // 两个后端共用原范围草稿：Held对象未归档载荷时也允许显式填写，不把历史范围当作实时读取前提。
        const bool memoryRange = observedRange || state.canDump; // 资格仍来自原强实例与原生会话，不从新选中PID补齐。
        enable(PropagationObjectAction::DumpR0,
            memoryRange && MainOwner(const_cast<OfflineSegmentOverview*>(this))); // 自有R0导出入口负责核验后端与创建时间。
        enable(PropagationObjectAction::DumpR3, memoryRange); // 无已采范围时继续使用原参数弹窗与R3导出器。
        return result;
    }

    // 输入原图节点和动作，点击时再次核对原会话；不将历史选择转成当前PID操作。
    // 挂起与取消追踪只作用于“此进程/此线程”这一个目标，执行前确认；查看详情不需要监控会话授权。
    void OfflineSegmentOverview::executePropagationAction(const PropagationObjectContext& context,
        PropagationObjectAction action, const QString& ownerSession)
    {
        const auto unavailable = [this](const QString& reason = QString()) // 原入口失败反馈，不执行或重试现场动作。
        {
            ks::ui::OpenThemedTextMessage(this, QMessageBox::Information,
                sourceText(QStringLiteral("无法执行")), reason.isEmpty()
                    ? sourceText(QStringLiteral("监控状态已变化，请重新选中对象后再试。")) : reason);
        };
        const auto slot = static_cast<std::size_t>(action); // 与图的固定动作枚举一致。
        // 查看详情：只读跳转，历史采样也可用；进程已退出时由详情页说明。
        if (action == PropagationObjectAction::Details)
        {
            if (!context.node.pid || context.node.pid > UINT32_MAX)
            {
                unavailable(sourceText(QStringLiteral("这个对象没有记录进程 PID，无法打开详情。")));
                return;
            }
            if (context.node.tid && context.node.tid <= UINT32_MAX)
            {
                ThreadStackTarget target; // 完整冻结进程和线程创建代次，原窗口后台再次核验。
                target.processId = static_cast<quint32>(context.node.pid);
                target.threadId = static_cast<quint32>(context.node.tid);
                target.processCreationTime100ns = context.node.processCreation;
                target.threadCreationTime100ns = context.node.threadCreation;
                target.processName = context.node.name;
                ShowThreadDetailWindow(this, target);
            }
            else
            {
                ks::ui::RequestOpenProcessDetail(static_cast<quint32>(context.node.pid), context.node.processCreation);
            }
            return;
        }
        auto capability = propagationCapabilities(context); // 菜单事件循环后状态可能已经变化。
        if (slot >= capability.actions.size() || capability.ownerSession != ownerSession ||
            !capability.actions[slot].available)
        {
            unavailable(slot < capability.actions.size() && capability.ownerSession == ownerSession
                ? capability.actions[slot].reason : QString());
            return;
        }
        // 挂起与取消追踪会影响目标运行或记录：写明目标、后果与撤销方法后再执行。
        if (action == PropagationObjectAction::Suspend || action == PropagationObjectAction::StopTracking)
        {
            const bool suspend = action == PropagationObjectAction::Suspend; // 区分两种确认文字。
            const bool thread = context.node.tid != 0; // 目标是线程还是进程。
            ks::ui::DestructiveConfirmRequest request; // 共享确认框文字。
            request.actionTitle = suspend
                ? (thread ? sourceText(QStringLiteral("挂起线程")) : sourceText(QStringLiteral("挂起进程")))
                : sourceText(QStringLiteral("取消追踪"));
            request.windowTitle = request.actionTitle;
            request.headline = suspend
                ? (thread ? sourceText(QStringLiteral("挂起这个线程？")) : sourceText(QStringLiteral("挂起这个进程？")))
                : (thread ? sourceText(QStringLiteral("不再追踪这个线程？")) : sourceText(QStringLiteral("不再追踪这个进程？")));
            request.targetDescription = NodeLabel(context.node) + QLatin1Char('\n') + PropagationNodeTimeText(context.node); // 名称、PID 与启动时间。
            request.riskDescription = suspend
                ? sourceText(QStringLiteral("目标会停止响应，直到用关系图右键菜单或调试工具条里的“恢复”让它继续运行。"))
                : sourceText(QStringLiteral("之后不再记录它的 API 调用；可以点“继续追踪”恢复。"));
            const QPointer<OfflineSegmentOverview> guarded(this); // 确认框期间页面可能被关闭。
            if (!ks::ui::confirmDestructiveAction(this, request) || !guarded)
            {
                return;
            }
            capability = propagationCapabilities(context); // 确认框期间状态可能变化，执行前再核对一次。
            if (capability.ownerSession != ownerSession || !capability.actions[slot].available)
            {
                unavailable(capability.ownerSession == ownerSession ? capability.actions[slot].reason : QString());
                return;
            }
        }
        if (action == PropagationObjectAction::DumpR0 || action == PropagationObjectAction::DumpR3)
        {
            const auto range = ObservedMemoryRange(context); // 点击时仍只读取冻结来源，不用当前选择替换范围。
            const bool kernel = action == PropagationObjectAction::DumpR0; // 用户选择的通道不在读取失败后切换。
            if (auto* main = MainOwner(this))
            {
                const QPointer<OfflineSegmentOverview> guarded(this); // 参数弹窗期间宿主可能结束或销毁。
                const QPointer<MainWindow> mainOwner(main);
                const auto requested = RequestAnalysisMemoryRange(this, static_cast<quint32>(context.node.pid),
                    context.node.processCreation, kernel, range
                        ? std::optional<AnalysisMemoryRange>{{range->address, range->rangeBytes}} : std::nullopt);
                if (!guarded || !mainOwner || !requested)
                {
                    return;
                }
                // 同采样新段可以推进；仍冻结原对象与owner，不借用后来选中的节点或另一个项目。
                auto current = context; // 仅更新同采样快照资格，目标身份始终来自本次点击。
                if (!m_snapshot || m_snapshot->projectId != context.snapshot->projectId ||
                    m_snapshot->sampleId != context.snapshot->sampleId ||
                    m_snapshot->path != context.snapshot->path ||
                    m_snapshot->sampleDescriptionHash != context.snapshot->sampleDescriptionHash)
                {
                    unavailable(); // 参数弹窗后切换采样不能静默丢弃，也不能借新采样执行。
                    return;
                }
                current.snapshot = m_snapshot;
                const auto latest = propagationCapabilities(current); // 嵌套事件循环结束后重新核对原owner及实例。
                if (latest.ownerSession != ownerSession || !latest.actions[slot].available)
                {
                    unavailable(latest.ownerSession == ownerSession ? latest.actions[slot].reason : QString());
                    return;
                }
                mainOwner->requestAnalysisMemoryDump(static_cast<quint32>(context.node.pid),
                    context.node.processCreation, requested->address, requested->bytes, kernel);
                return;
            }
        }
        if (ownerSession.startsWith(QStringLiteral("api/")))
        {
            const auto member = m_apiCapture->transferMember(static_cast<quint32>(context.node.pid), context.node.processCreation); // 回调前再次取得同实例状态。
            if (!member)
            {
                unavailable(); // 原活动成员消失时保留冻结目标，不转授后来同PID实例。
                return;
            }
            const auto currentSession = QStringLiteral("api/") + QString::fromStdString(member->member.sessionId) + QLatin1Char('/')
                + QString::fromStdString(member->member.epoch) + QLatin1Char('/') + QString::fromStdString(member->member.backendInstanceId);
            if (currentSession != ownerSession)
            {
                unavailable();
                return; // 上一次资格回读后若owner换代，不能用新owner字段补齐旧菜单目标。
            }
            if (context.node.tid)
            {
                const auto target = SelectedThreadTarget(*member, context.node); // 点击重新冻结同一完整线程身份。
                using ThreadAction = Ksword::BehaviorAnalysis::ApiTransferControl::ThreadAction;
                if (target && (action == PropagationObjectAction::StopTracking || action == PropagationObjectAction::ResumeTracking))
                {
                    const auto state = m_apiCapture->transferThread(*target); // 原owner回读已含冻结请求回调，不改并行owner文件。
                    if (!state || !state->requestTracking || !state->requestTracking(action == PropagationObjectAction::ResumeTracking))
                    {
                        unavailable();
                    }
                    return; // 不调用成员StopTracking，也不改变线程的暂停票据。
                }
                const bool accepted = target && (action == PropagationObjectAction::Suspend || action == PropagationObjectAction::Resume) &&
                    m_apiCapture->requestTransferThread(*member, *target,
                        action == PropagationObjectAction::Suspend ? ThreadAction::Pause : ThreadAction::Resume);
                if (!accepted)
                {
                    unavailable();
                }
                return; // 线程动作绝不回退为整进程动作，追踪意图也不消费暂停票据。
            }
            using MemberAction = Ksword::BehaviorAnalysis::ApiTransferControl::MemberAction;
            std::optional<MemberAction> request; // 图动作只转交原成员控制，不调用系统挂起或建立新调试器。
            switch (action)
            {
            case PropagationObjectAction::Suspend: request = MemberAction::Pause; break;
            case PropagationObjectAction::Resume: request = MemberAction::Resume; break;
            case PropagationObjectAction::StopTracking: request = MemberAction::StopTracking; break;
            case PropagationObjectAction::ResumeTracking: request = MemberAction::ResumeTracking; break;
            default: break;
            }
            if (request && !m_apiCapture->requestTransferMember(*member, *request))
            {
                unavailable();
            }
            return;
        }
        const auto execute = m_nativeWatch->execute; // 调用后原页面仍会冻结停止令牌并核验实际资格。
        switch (action)
        {
        case PropagationObjectAction::Suspend:
            execute(DataWatchToolbarAction::Pause);
            return;
        case PropagationObjectAction::Resume:
            execute(DataWatchToolbarAction::Continue);
            return;
        case PropagationObjectAction::DumpR3:
            execute(DataWatchToolbarAction::DumpMemory);
            return;
        default:
            return;
        }
    }

    // 图的回调使用本页最新已发布值，归档前缀live=false也可与仍活动的原会话精确匹配。
    void OfflineSegmentOverview::installPropagationActions()
    {
        if (!m_propagation)
        {
            return;
        }
        PropagationObjectMenuCallbacks callbacks; // 仅适配图动作，不新增采集/原生会话。
        const QPointer<QTableView> table(m_table); // 图与表是同一证据快照，借用原表的提交屏障并保护销毁。
        callbacks.menuInteraction = [table](bool opened)
        {
            auto* coordinator = ks::ui::UiCommitCoordinator::forApplication(); // 应用唯一协调器，不建立新轮询或快照队列。
            if (!table || !coordinator)
            {
                return;
            }
            if (opened)
            {
                coordinator->beginContextMenu(table);
            }
            else
            {
                coordinator->endContextMenu(table); // 原协调器延至菜单动作结束后再提交最新结果。
            }
        };
        callbacks.capabilities = [this](const PropagationObjectContext& context)
        {
            return propagationCapabilities(context);
        };
        callbacks.execute = [this](const PropagationObjectContext& context,
            PropagationObjectAction action, const QString& session)
        {
            executePropagationAction(context, action, session);
        };
        callbacks.selected = [this](const PropagationObjectContext& context)
        {
            const auto previous = m_selectedPropagationObject; // 同采样重建恢复选择也经过本回调，不能自动向新owner发布Query。
            const bool querySelection = !previous || previous->node.key != context.node.key ||
                previous->snapshot == context.snapshot || !context.screenPosition.isNull(); // 新快照同键只重绑结果，不重做查询。
            m_selectedPropagationObject = std::make_shared<const PropagationObjectContext>(context); // 保留请求时对象身份。
            const auto capability = propagationCapabilities(context); // 显式选择先按目录、采样及强实例核验原owner。
            if (querySelection && context.node.tid && capability.ownerSession.startsWith(QStringLiteral("api/")))
            {
                const auto member = m_apiCapture->transferMember(static_cast<quint32>(context.node.pid), context.node.processCreation);
                const auto target = member ? SelectedThreadTarget(*member, context.node) : std::nullopt; // 不由后台遍历所有节点发起Query。
                const auto currentSession = member ? QStringLiteral("api/") + QString::fromStdString(member->member.sessionId) + QLatin1Char('/')
                    + QString::fromStdString(member->member.epoch) + QLatin1Char('/') + QString::fromStdString(member->member.backendInstanceId) : QString{};
                if (target && currentSession == capability.ownerSession)
                {
                    const auto state = m_apiCapture->transferThread(*target); // 明确重新选择才重试失败核验，不增加后台查询。
                    if (state && state->requestQuery && !state->exited && !state->cleanupPending &&
                        (state->error || (state->trackingError && state->trackingError != ERROR_IO_PENDING)))
                    {
                        state->requestQuery(); // 绕过原端侧Query去重，原控制器仍核对完整owner和修订。
                    }
                    else
                    {
                        m_apiCapture->requestTransferThread(*member, *target, Ksword::BehaviorAnalysis::ApiTransferControl::ThreadAction::Query);
                    }
                }
            }
            updateSelectedObjectActions();
        };
        // 进程节点按 PID + 创建时间在采样对象字典里反查唯一编号；采样登记了机器与启动标识时才返回强对象。
        // 线程节点没有对象字典来源，不返回。图在使用前会再次核对采样、PID 与创建时间。
        callbacks.resolveObject = [](const PropagationObjectContext& context) -> std::optional<ObjectSelection>
        {
            if (!context.snapshot || context.node.tid || context.node.pid == 0 || context.node.pid > UINT32_MAX)
            {
                return std::nullopt;
            }
            const auto& objects = context.snapshot->objects; // 节点所属快照的对象字典。
            const auto pid = static_cast<quint32>(context.node.pid); // 节点记录的进程 PID。
            const auto objectId = FindOfflineProcessObjectId(objects, pid, context.node.processCreation); // 唯一编号。
            if (!objectId)
            {
                return std::nullopt;
            }
            ObjectSelection subject; // 字典条目与采样环境组成的强对象。
            subject.sample = {QUuid(context.snapshot->projectId), QUuid(context.snapshot->sampleId)};
            subject.process = ProcessObjectRef{*objectId, objects.machineId, objects.bootId, pid, context.node.processCreation};
            return subject.isValid() ? std::optional<ObjectSelection>(subject) : std::nullopt;
        };
        // 节点菜单的“对象证据”使用真正的子菜单，由证据面板的同一个对象菜单填充。
        // 该项只在 resolveObject 能把节点解析成同采样强对象时出现。
        callbacks.populateEvidenceMenu = [objectMenu = QPointer<ObjectContextMenu>(m_objectMenu)](QMenu* menu,
            const ObjectMenuRef& ref)
        {
            if (objectMenu)
            {
                objectMenu->populate(menu, ref);
            }
        };
        m_propagation->setObjectMenuCallbacks(std::move(callbacks));
        m_propagation->setFileExportCallback([this](std::shared_ptr<const SegmentSnapshot> snapshot, quint64 ordinal, bool xorEncoded)
        {
            exportFileArtifact(std::move(snapshot), ordinal, xorEncoded); // 文件和进程菜单有各自明确的数据身份。
        });
    }

    // 导航：行为分析→浮动调试工具条；只组合共享按钮与既有图动作，不增加业务owner。
    // 目标来自关系图选中的节点，或事件表当前行的进程（两者以最近一次选择为准）。
    void OfflineSegmentOverview::createSelectedObjectActions(ks::ui::FlowLayout* actions)
    {
        for (const auto& entry : kSelectedActions)
        {
            auto* button = new QPushButton(actions->parentWidget()); // 跟随原工具条浮出和归位。
            button->setObjectName(QString::fromLatin1(entry.objectName));
            if (entry.showText)
            {
                button->setText(sourceText(entry.text)); // 与其它导出/转储动作图标相同，保留文字区分。
                button->setIconSize(KswordTheme::StandardIconSize());
            }
            else
            {
                KswordTheme::ApplyStandardIconButtonMetrics(button);
            }
            ks::ui::SetThemeButtonIcon(button, QIcon(QString::fromLatin1(entry.icon)));
            actions->addWidget(button);
            m_selectedObjectButtons.push_back(button);
            connect(button, &QPushButton::clicked, this, [this, action = entry.action]
            {
                const auto context = m_selectedPropagationObject; // 点击冻结，不借后来的选择改写目标。
                if (context)
                {
                    const auto capability = propagationCapabilities(*context); // 原owner当下实际资格。
                    executePropagationAction(*context, action, capability.ownerSession);
                }
            });
        }
        updateSelectedObjectActions();
    }

    // 原采集进度、原生状态及选中对象变化时调用；无新轮询或现场查询。
    // 悬停提示写动作名与目标（名称 + PID），不可用时写原因。
    void OfflineSegmentOverview::updateSelectedObjectActions()
    {
        const auto context = m_selectedPropagationObject; // 同一更新使用同一不可变来源。
        const auto capability = context ? propagationCapabilities(*context) : PropagationObjectCapabilities{};
        for (qsizetype index = 0; index < m_selectedObjectButtons.size(); ++index)
        {
            auto* button = m_selectedObjectButtons.at(index); // 复用真实工具条按钮。
            const auto& entry = kSelectedActions[static_cast<std::size_t>(index)];
            const auto text = sourceText(entry.text); // 动作名称。
            if (entry.showText)
            {
                button->setText(text);
            }
            QString hint = text; // 悬停：动作 + 目标 + 不可用原因。
            if (context)
            {
                hint += QLatin1Char('\n') + sourceText(QStringLiteral("目标：%1")).arg(NodeLabel(context->node));
                hint += QLatin1Char('\n') + PropagationNodeTimeText(context->node); // 启动时间按本地时间显示。
            }
            else
            {
                hint += QLatin1Char('\n') + sourceText(QStringLiteral("先在事件列表或关系图中选中一个进程。"));
            }
            const auto& state = capability.actions[static_cast<std::size_t>(entry.action)]; // 状态与按钮资格始终来自同次回读。
            if (context && (!state.reason.isEmpty() || !state.available))
            {
                hint += QLatin1Char('\n') + (state.reason.isEmpty()
                    ? sourceText(QStringLiteral("此进程不在当前监控中，只能查看记录。")) : state.reason);
            }
            button->setAccessibleName(text);
            button->setToolTip(hint);
            button->setEnabled(state.available);
        }
    }
}
