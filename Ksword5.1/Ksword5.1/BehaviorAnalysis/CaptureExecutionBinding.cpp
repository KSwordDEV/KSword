#include "../Framework.h"
#include "CaptureExecutionBinding.h"
#include "ExecutionGroupFields.h"
#include "NativeExecutionPresentation.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/StructuredFieldView.h"
#include "../UI/FlowLayout.h"
#include "../UI/ThemeAccentIcon.h"
#include "../theme.h"
#include <QFileInfo>
#include <QLabel>
#include <QPushButton>
#include <QVBoxLayout>
#include <algorithm>

namespace ks::behavior_analysis
{
    namespace control = ks::cli::behavior_analysis::control;
    using ks::i18n::sourceText;

    namespace
    {
        // 输入点击时冻结的采集快照及分区名，追加原请求和同修订回执；不读取或控制目标。
        void AppendCaptureRequestFields(ks::ui::FieldDocument& document,
            const CaptureExecutionSnapshot& snapshot, const QString& section)
        {
            const auto& entry = snapshot.entry; // 目标身份始终来自本次点击，而不是后来编辑的草稿。
            document.section(section)
                .field(QStringLiteral("目标 PID"), QString::number(entry.control.pid))
                .field(QStringLiteral("目标创建 FILETIME"), QString::number(entry.control.processCreationTime))
                .field(QStringLiteral("采样 ID"), QString::fromStdString(entry.owner.sampleId))
                .field(QStringLiteral("会话 ID"), QString::fromStdString(entry.owner.sessionId))
                .field(QStringLiteral("后端实例 ID"), QString::fromStdString(entry.owner.backendInstanceId))
                .field(QStringLiteral("诊断阶段"), QString::fromLatin1(entry.control.stage));
            if (entry.control.group)
            {
                document.field(QStringLiteral("停止组 ID"), QString::fromStdString(entry.control.group->groupId))
                    .field(QStringLiteral("状态修订"), QString::number(entry.control.group->stateRevision));
            }
            if (!snapshot.operation)
            {
                return; // 没有原worker回执时不以当前停点补造结果。
            }

            const auto& operation = *snapshot.operation; // 原请求修订、受理状态和原生步进终态分别保留。
            document.field(QStringLiteral("执行动作"), QString::fromLatin1(
                    Ksword::BehaviorAnalysis::ApiTransferControl::ExecutionActionName(operation.request.action)))
                .field(QStringLiteral("模块路径"), QString::fromStdWString(operation.request.modulePath))
                .field(QStringLiteral("模块 RVA"), operation.request.rva
                    ? QStringLiteral("0x%1").arg(*operation.request.rva, 0, 16) : QString())
                .field(QStringLiteral("精确 PE 导出名"), QString::fromStdString(operation.request.exactExport))
                .field(QStringLiteral("请求修订"), QString::number(operation.request.revision))
                .field(QStringLiteral("执行已完成"), operation.completed ? QStringLiteral("是") : QStringLiteral("否"), true)
                .field(QStringLiteral("诊断阶段"), QString::fromStdString(operation.stage))
                .field(QStringLiteral("Win32 错误"), QString::number(operation.error));
            if (operation.step)
            {
                AppendNativeStepFields(document, *operation.step); // 留在原请求分区，避免脱离采样及请求来源。
            }
        }
    }

    CaptureExecutionBinding::CaptureExecutionBinding(QWidget* parent, ks::ui::FlowLayout* actions,
        std::shared_ptr<DataWatchToolbarPort> port, std::function<void()> changed)
        : QWidget(parent), m_port(std::move(port)), m_changed(std::move(changed))
    {
        auto* body = new QVBoxLayout(this); // 参数分区沿用父工作区的边界，不重复增加内边距。
        body->setContentsMargins(0, 0, 0, 0);
        m_status = new QLabel(this);
        m_status->setWordWrap(true);
        m_status->setTextFormat(Qt::PlainText);
        body->addWidget(m_status);
        m_bind = new QPushButton(actions->parentWidget()); // 固定动作栏的同款主题图标。
        m_resume = new QPushButton(actions->parentWidget());
        m_return = new QPushButton(actions->parentWidget()); // 导航与执行分开，返回不会自动继续停点。
        m_bind->setObjectName(QStringLiteral("behavior_analysis_capture_bind_image"));
        m_resume->setObjectName(QStringLiteral("behavior_analysis_capture_resume_image"));
        m_return->setObjectName(QStringLiteral("behavior_analysis_capture_return_sample"));
        for (auto* button : {m_bind, m_resume, m_return})
        {
            KswordTheme::ApplyStandardIconButtonMetrics(button);
            actions->addWidget(button);
        }
        ks::ui::SetThemeButtonIcon(m_bind, QIcon(QStringLiteral(":/Icon/desktop_switch.svg")));
        ks::ui::SetThemeButtonIcon(m_resume, QIcon(QStringLiteral(":/Icon/process_resume.svg")));
        ks::ui::SetThemeButtonIcon(m_return, QIcon(QStringLiteral(":/Icon/desktop_switch.svg")));
        connect(m_bind, &QPushButton::clicked, this, [this] { Submit(false); });
        connect(m_resume, &QPushButton::clicked, this, [this] { Submit(true); });
        connect(m_return, &QPushButton::clicked, this, [this]
        {
            // 点击只使用本页显示的强实例，原总览再次核对实际采样和占用者。
            if (!m_return->isEnabled() || !m_port || !m_port->returnToCaptureSample)
            {
                return;
            }
            if (!m_port->returnToCaptureSample(m_targetPid, m_targetCreation))
            {
                m_status->setText(sourceText(QStringLiteral("暂时无法返回原采集采样；请等待当前读取结束，并在原项目中重试。")));
            }
        });
    }

    void CaptureExecutionBinding::Update(bool imageMode, bool standaloneActive, std::uint32_t pid,
        std::uint64_t creation, const QString& modulePath, std::optional<std::uint32_t> rva,
        const QString& exactExport, bool hasCondition)
    {
        m_module = modulePath;
        m_rva = rva;
        m_export = exactExport;
        m_targetPid = pid; // 保存下一次显式导航的真实草稿身份，不替换已有结果的来源。
        m_targetCreation = creation;
        // 采集所有权属于强进程实例，与模块位置草稿模式无关；换草稿不能开放第二个调试owner。
        m_candidate = m_port && m_port->readCaptureExecution && pid && creation
            ? m_port->readCaptureExecution(pid, creation) : std::nullopt;
        m_ownedTarget = m_candidate.has_value() || (m_port && m_port->captureOwnsTarget && pid && creation &&
            m_port->captureOwnsTarget(pid, creation)); // 历史视图无candidate，但原owner仍占用该实例。
        if (m_candidate)
        {
            m_observed = m_candidate; // 切草稿、停采或浏览历史只撤动作资格，不清空已经显示的现场结果。
        }
        if (m_port && m_port->readCaptureExecutionState)
        {
            // 三个有界请求各自回读原修订；取消受理不能把原步进永久留成Running。
            for (auto* snapshot : {&m_submitted, &m_stepSubmitted, &m_cancelSubmitted})
            {
                if (!*snapshot)
                {
                    continue;
                }
                const auto latest = m_port->readCaptureExecutionState(**snapshot); // 原采集通知内只读内存。
                if (latest)
                {
                    (*snapshot)->operation = latest; // 停采仍保留点击票据，只更新同修订终态。
                }
            }
        }
        const bool pending = m_candidate && m_candidate->operation && !m_candidate->operation->completed; // 原worker在途状态。
        const bool available = m_candidate && !standaloneActive && !pending && m_port->requestCaptureExecution; // 不与独立调试争用。
        m_available = available;
        // Running步进尚未终结时仍保留取消入口，取消只消费相同强身份的原步进请求。
        m_cancelAvailable = m_candidate && !standaloneActive && m_port->requestCaptureExecution &&
            (!pending || (Ksword::BehaviorAnalysis::ApiTransferControl::IsExecutionStep(m_candidate->operation->request.action) &&
                m_candidate->operation->step && m_candidate->entry.control.step &&
                m_candidate->operation->step->state == control::NativeStepState::Running &&
                m_candidate->operation->step->request == m_candidate->entry.control.step->request));
        const bool selector = QFileInfo(modulePath).isAbsolute() && (rva ? *rva != 0 : !exactExport.isEmpty()); // 模块位置草稿。
        const bool bindLive = m_candidate &&
            (control::OwnedExecutionGroup::Matches(m_candidate->entry.control, m_candidate->entry.control) ||
                control::OwnedExecutionGroup::MatchesPause(m_candidate->entry.control, m_candidate->entry.control)); // Bind允许完整Held或运行票据。
        m_bind->setVisible(imageMode);
        m_resume->setVisible(imageMode);
        m_return->setVisible(m_ownedTarget && !m_candidate);
        m_return->setEnabled(m_ownedTarget && !m_candidate && !standaloneActive &&
            m_port && bool(m_port->returnToCaptureSample));
        m_return->setAccessibleName(sourceText(QStringLiteral("返回原采集采样")));
        m_return->setToolTip(sourceText(QStringLiteral("返回占用此实例的原采集采样；保留断点草稿和回执，不继续或新建会话。")));
        setVisible(imageMode || m_ownedTarget);
        m_bind->setEnabled(imageMode && available && bindLive && selector && !hasCondition);
        m_resume->setEnabled(ToolbarState().canContinue); // 普通继续与工具条共用原完整Held及写前推进资格。
        m_bind->setAccessibleName(sourceText(QStringLiteral("绑定到当前采集会话")));
        m_resume->setAccessibleName(sourceText(QStringLiteral("继续当前采集停点")));
        const auto reason = standaloneActive ? sourceText(QStringLiteral("请先关闭本页独立调试会话。")) // 当前草稿不可执行的直接原因。
            : m_ownedTarget && !m_candidate ? sourceText(QStringLiteral("此实例仍由活动采集占用；请返回当前活动采样后操作，不能另建独立调试会话。"))
            : !m_candidate ? sourceText(QStringLiteral("需要当前采样中同一 PID 和创建时间的活动采集成员。"))
            : pending ? sourceText(QStringLiteral("原采集执行请求处理中。"))
            : !imageMode ? sourceText(QStringLiteral("此实例由当前采集会话控制；绑定新位置请使用映像模式，继续和步进沿用当前停点。"))
            : hasCondition ? sourceText(QStringLiteral("采集会话绑定暂不应用条件；请清空条件后绑定。"))
            : !selector ? sourceText(QStringLiteral("请填写模块绝对路径和精确导出名或非零 RVA。"))
            : sourceText(QStringLiteral("绑定沿用原采集所有者，成功后保持暂停；请显式继续。"));
        m_bind->setToolTip(reason);
        m_resume->setToolTip(m_resume->isEnabled() ? sourceText(QStringLiteral("仅继续已显示的原采集停止事件。"))
            : sourceText(QStringLiteral("等待原采集所有者发布可继续的完整停点。")));
        m_status->setText(m_rejected ? sourceText(QStringLiteral("采集执行请求未受理，请刷新当前实例后重试。")) : reason);
    }

    void CaptureExecutionBinding::Submit(bool resume)
    {
        if (!(resume ? m_resume : m_bind)->isEnabled())
        {
            return;
        }
        using Action = Ksword::BehaviorAnalysis::ApiTransferControl::ExecutionAction;
        SubmitExecution(resume ? Action::Resume : Action::BindImage);
    }

    // 从同一份entry生成原页和总览资格；手动暂停不能步进，写前未知指令不能推进。
    DataWatchToolbarState CaptureExecutionBinding::ToolbarState() const
    {
        DataWatchToolbarState state; // 空投影明确撤销旧采集控制资格。
        if (!m_candidate)
        {
            return state;
        }
        const auto& entry = m_candidate->entry; // 原worker已发布的拥有型快照。
        const auto& current = entry.control; // 本次工具条的全部字段使用同一原生代次。
        state.pid = current.pid;
        state.creationTime = current.processCreationTime;
        state.processInstanceId = QString::fromStdString(current.processInstanceId);
        state.sessionId = QString::fromStdString(entry.owner.sessionId);
        state.epoch = QString::fromStdString(entry.owner.epoch);
        state.backendInstanceId = QString::fromStdString(entry.owner.backendInstanceId);
        state.sampleId = QString::fromStdString(entry.owner.sampleId);
        state.projectDirectory = QFileInfo(m_candidate->manifest).absolutePath();
        state.target = QStringLiteral("PID %1 · FILETIME %2").arg(state.pid).arg(state.creationTime);
        state.active = true;
        if (current.group)
        {
            state.groupId = QString::fromStdString(current.group->groupId);
            state.stateRevision = current.group->stateRevision;
        }
        const bool held = control::OwnedExecutionGroup::Matches(current, current); // 不是仅检查Attached或请求成功。
        const auto* write = current.breakpoint && current.breakpoint->imageWritePages && current.breakpoint->imageWrite
            ? &*current.breakpoint->imageWrite : nullptr; // 原停止事件的写前/写后阶段。
        const bool beforeWrite = write && !write->completed;
        state.canContinue = m_available && held && (!beforeWrite || write->advanceSupported);
        state.canStep = state.canContinue && current.stopReason != control::NativeStopReason::ManualPause;
        state.canStepOut = state.canStep && !beforeWrite;
        state.canCancel = m_cancelAvailable && control::OwnedExecutionGroup::MatchesStep(current, current);

        // 停止线程只从原责任事件与冻结强身份交集发布，不按裸TID寻找其它线程。
        const auto* stop = held ? control::DataWatchHeldStop(current) : nullptr;
        if (stop && current.pending && current.pending->event == stop->event)
        {
            const auto thread = std::find_if(current.frozenThreads.begin(), current.frozenThreads.end(),
                [&](const auto& member)
                {
                    return member.identity == stop->actualEventThread && member.tid == current.pending->tid &&
                        member.creationTime && member.identity.processInstanceId == current.processInstanceId;
                });
            if (thread != current.frozenThreads.end())
            {
                state.heldTid = thread->tid;
                state.heldThreadCreationTime = thread->creationTime;
                state.heldThreadInstanceId = QString::fromStdString(thread->identity.threadId);
            }
        }
        return state;
    }

    // 原页按钮和总览共用动作映射，位置参数仅用于BindImage，步进始终携带显示票据。
    bool CaptureExecutionBinding::Execute(DataWatchToolbarAction action)
    {
        using Action = Ksword::BehaviorAnalysis::ApiTransferControl::ExecutionAction;
        const auto state = ToolbarState(); // 点击再次核对当前显示资格，拒绝迟到工具条操作。
        switch (action)
        {
        case DataWatchToolbarAction::Continue:
            return state.canContinue && SubmitExecution(Action::Resume);
        case DataWatchToolbarAction::Into:
            return state.canStep && SubmitExecution(Action::StepInto);
        case DataWatchToolbarAction::OverCall:
            return state.canStep && SubmitExecution(Action::StepOver);
        case DataWatchToolbarAction::Out:
            return state.canStepOut && SubmitExecution(Action::StepOut);
        case DataWatchToolbarAction::CancelStep:
            return state.canCancel && SubmitExecution(Action::CancelStep);
        default:
            return false; // 暂停、结束和内存动作仍属于各自原有采集控制入口。
        }
    }

    // 发布实际请求后立即保留原回执来源；受理不代表步进完成或形成新停止事件。
    bool CaptureExecutionBinding::SubmitExecution(Ksword::BehaviorAnalysis::ApiTransferControl::ExecutionAction action)
    {
        const bool cancel = action == Ksword::BehaviorAnalysis::ApiTransferControl::ExecutionAction::CancelStep;
        if (!(cancel ? m_cancelAvailable : m_available) || !m_candidate || !m_port || !m_port->requestCaptureExecution)
        {
            return false;
        }
        const auto shown = *m_candidate; // 点击冻结完整显示票据与位置，发布后不直接操作进程。
        const bool bind = action == Ksword::BehaviorAnalysis::ApiTransferControl::ExecutionAction::BindImage;
        const auto accepted = m_port->requestCaptureExecution(shown, action, bind ? m_module : QString(),
            bind ? m_rva : std::nullopt, bind ? m_export : QString()); // 唯一发布者实际受理的请求。
        m_rejected = !accepted;
        if (accepted)
        {
            m_submitted = shown;
            Ksword::BehaviorAnalysis::ApiTransferControl::ExecutionState queued; // 冻结这次请求，后续只接收同修订回执。
            queued.request = *accepted;
            m_submitted->operation = std::move(queued);
            if (Ksword::BehaviorAnalysis::ApiTransferControl::IsExecutionStep(action))
            {
                m_stepSubmitted = m_submitted; // 开始新一轮步进，旧取消不能再显示成这轮的取消结果。
                m_cancelSubmitted.reset();
            }
            else if (cancel)
            {
                m_cancelSubmitted = m_submitted; // 取消和被取消的原请求拥有不同revision，不能合并覆盖。
            }
            m_candidate->operation = m_submitted->operation; // 同一帧的后续点击也必须看到在途状态。
            m_available = false;
            m_cancelAvailable = false;
        }
        if (m_changed)
        {
            m_changed(); // 沿原页面回投更新请求状态，后续进度由原采集通知带回。
        }
        return accepted.has_value();
    }

    void CaptureExecutionBinding::AppendFields(ks::ui::FieldDocument& document) const
    {
        // 当前真实状态独立于点击时票据，继续或步进产生新事件后能看到新的完整停止来源。
        const auto* observed = m_candidate ? &*m_candidate : m_observed ? &*m_observed : nullptr; // 只读保留不参与ToolbarState。
        if (observed)
        {
            const auto& current = observed->entry.control; // 只读原worker最后发布值，不查询原生owner或补造清退状态。
            document.section(m_candidate ? QStringLiteral("当前采集停点") : QStringLiteral("最近采集停点（只读）"))
                .field(QStringLiteral("目标 PID"), QString::number(current.pid))
                .field(QStringLiteral("目标创建 FILETIME"), QString::number(current.processCreationTime))
                .field(QStringLiteral("采样 ID"), QString::fromStdString(observed->entry.owner.sampleId))
                .field(QStringLiteral("会话 ID"), QString::fromStdString(observed->entry.owner.sessionId))
                .field(QStringLiteral("后端实例 ID"), QString::fromStdString(observed->entry.owner.backendInstanceId))
                .field(QStringLiteral("诊断阶段"), QString::fromLatin1(current.stage));
            // 原采集拥有的实际绑定、责任事件、寄存器、调用栈及恢复诊断与集合共用规范源。
            AppendNativeControlFields(document, current);
            const auto state = ToolbarState(); // 线程身份取与工具条相同的责任事件交集。
            if (state.heldTid && state.heldThreadCreationTime)
            {
                document.field(QStringLiteral("命中线程 TID"), QString::number(state.heldTid))
                    .field(QStringLiteral("线程创建 FILETIME"), QString::number(state.heldThreadCreationTime));
            }
        }
        if (!m_submitted)
        {
            return;
        }
        AppendCaptureRequestFields(document, *m_submitted, QStringLiteral("采集会话执行控制"));
        // 只省略同一个请求的重复投影，不能仅按revision省略不同owner的历史结果。
        const auto sameRequest = [this](const CaptureExecutionSnapshot& previous)
        {
            return previous.operation && m_submitted->operation &&
                previous.operation->request.revision == m_submitted->operation->request.revision &&
                previous.entry.owner.sampleId == m_submitted->entry.owner.sampleId &&
                previous.entry.owner.sessionId == m_submitted->entry.owner.sessionId &&
                previous.entry.owner.epoch == m_submitted->entry.owner.epoch &&
                previous.entry.owner.backendInstanceId == m_submitted->entry.owner.backendInstanceId &&
                previous.projectId == m_submitted->projectId && previous.manifest == m_submitted->manifest;
        };
        if (m_stepSubmitted && !sameRequest(*m_stepSubmitted))
        {
            AppendCaptureRequestFields(document, *m_stepSubmitted, QStringLiteral("最近采集步进请求"));
        }
        if (m_cancelSubmitted && !sameRequest(*m_cancelSubmitted))
        {
            AppendCaptureRequestFields(document, *m_cancelSubmitted, QStringLiteral("采集步进取消请求"));
        }
    }
}
